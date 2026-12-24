import csv
import ipaddress
import json
import logging
import os
import re
import signal
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from dataclasses import asdict, fields
from db import CHECKS_DIR, connect, disabled_checks, init, is_combined, job_dir, log_path
import nmap_audit as audit
from scanscope.checks import discover as discover_modules, load_checks

logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s: %(message)s')
log = logging.getLogger('worker')
KST = timezone(timedelta(hours=9))
PROGRESS = re.compile(r'^\[\s*(\d+)/(\d+)\]')
# Nmap 실행 제한 시간(시간 단위, .env로 조정). 기본값 0 = 무제한. 중단은 작업 화면의 중단 버튼으로 한다.
NMAP_TIMEOUT = int(float(os.environ.get('NMAP_TIMEOUT_HOURS', '0')) * 3600)            # 주요 포트 5000개
FULL_NMAP_TIMEOUT = int(float(os.environ.get('NMAP_FULL_TIMEOUT_HOURS', '0')) * 3600)  # 전체 포트(-p-)


class JobStopped(Exception):
    """취소(cancel) 또는 서버 종료(shutdown)로 작업을 멈춘다."""
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class State:
    """메인 스레드(점검)와 heartbeat 스레드, 시그널 핸들러가 함께 보는 상태."""
    lock = threading.Lock()
    job_id = None
    stop_reason = None   # None | 'cancel' | 'shutdown'
    interrupted = False  # 이번 작업에 KeyboardInterrupt를 이미 보냈는지
    shutting_down = False
    phase = None
    progress = None


def on_signal(signum, frame):
    reason = 'cancel' if signum == signal.SIGUSR1 else 'shutdown'
    if reason == 'shutdown':
        State.shutting_down = True
    with State.lock:
        if State.job_id is None:
            if reason == 'shutdown':
                raise KeyboardInterrupt
            return
        if State.stop_reason is None or reason == 'shutdown':
            State.stop_reason = reason
        if State.interrupted:
            return
        State.interrupted = True
    # 실행 중인 nmap 대기나 nmap_audit.run()의 점검 루프를 깨운다.
    # nmap_audit.run()은 KeyboardInterrupt를 받으면 그때까지의 결과를 CSV로 저장하고 130을 돌려준다.
    raise KeyboardInterrupt


class JobLogHandler(logging.Handler):
    """nmap_audit 로그를 작업별 job.log에 쓰고 진행률([n/N])을 기록한다."""
    def __init__(self, path):
        super().__init__(logging.INFO)
        self.file = path.open('a', encoding='utf-8', buffering=1)

    def emit(self, record):
        try:
            message = record.getMessage()
            match = PROGRESS.match(message)
            if match:
                State.progress = f'{match.group(1)}/{match.group(2)}'
            stamp = datetime.fromtimestamp(record.created, KST).strftime('%H:%M:%S')
            level = '' if record.levelno < logging.WARNING else f'{record.levelname} '
            self.file.write(f'{stamp} {level}{message}\n')
        except Exception:
            self.handleError(record)

    def close(self):
        self.file.close()
        super().close()


def network_for(ip, bits):
    address = ipaddress.ip_address(ip)
    return str(ipaddress.ip_network(f'{ip}/{min(bits, address.max_prefixlen)}', strict=False))


def set_phase(phase, progress=None):
    State.phase, State.progress = phase, progress


class NmapChunk:
    """병렬로 실행하는 Nmap 한 덩어리(대역 묶음). 출력은 대역 이름을 붙여 job.log에 쓴다."""
    def __init__(self, index, targets, cmd, xml):
        self.index, self.targets, self.cmd, self.xml = index, targets, cmd, xml
        self.label = targets[0] if len(targets) == 1 else f'{targets[0]} 외 {len(targets) - 1}개'
        self.proc = self.reader = None
        self.started = None
        self.ok = False  # Nmap이 정상 종료(0)했는지

    def start(self, base, out, lock):
        self.started = time.monotonic()
        self.proc = subprocess.Popen(self.cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=base, text=True, errors='replace')
        self.reader = threading.Thread(target=self._pump, args=(out, lock), daemon=True, name=f'nmap-{self.index}')
        self.reader.start()

    def _pump(self, out, lock):
        for line in self.proc.stdout:
            line = line.rstrip()
            if line:
                with lock:
                    out.write(f'[{self.label}] {line}\n')

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()

    def kill(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
        if self.proc:
            self.proc.wait()


def split_targets(target, size=256):
    """작업 대상(공백 구분 IP/CIDR)을 Nmap 한 번에 넘길 덩어리로 나눈다.
    /24보다 큰 대역은 /24(IPv6는 /120)로 쪼개고, 작은 대역과 단일 IP는 주소 256개까지 한 덩어리로 묶는다."""
    units = []
    for item in target.split():
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            units.append((item, 1))
            continue
        if net.num_addresses > size:
            units.extend((str(sub), size) for sub in net.subnets(new_prefix=net.max_prefixlen - 8))
        else:
            units.append((str(net), net.num_addresses))
    chunks, current, count = [], [], 0
    for name, n in units:
        if current and count + n > size:
            chunks.append(current)
            current, count = [], 0
        current.append(name)
        count += n
    if current:
        chunks.append(current)
    return chunks


def run_nmap_parallel(chunks, base, jlog, parallel, timeout=NMAP_TIMEOUT):
    """Nmap 덩어리를 최대 parallel개씩 동시에 실행한다. 실패한 덩어리 목록을 돌려준다."""
    jlog.info('Nmap 실행: 대역 덩어리 %d개, 동시 %d개', len(chunks), parallel)
    jlog.info('Nmap 명령 예: %s', ' '.join(chunks[0].cmd))
    pending, running, failed = list(chunks), [], []
    done = 0
    lock = threading.Lock()
    started = time.monotonic()
    State.progress = f'0/{len(chunks)}'
    out = (base / 'job.log').open('a', encoding='utf-8', buffering=1)
    try:
        while pending or running:
            while pending and len(running) < parallel:
                chunk = pending.pop(0)
                jlog.info('Nmap 시작 (대역 %d/%d): %s', chunk.index, len(chunks), ' '.join(chunk.targets))
                chunk.start(base, out, lock)
                running.append(chunk)
            for chunk in [c for c in running if c.proc.poll() is not None]:
                running.remove(chunk)
                chunk.reader.join(5)
                done += 1
                State.progress = f'{done}/{len(chunks)}'
                took = time.monotonic() - chunk.started
                if chunk.proc.returncode == 0:
                    chunk.ok = True
                    jlog.info('Nmap 완료 (%d/%d 끝남): %s (%.0f초)', done, len(chunks), chunk.label, took)
                else:
                    failed.append(chunk)
                    jlog.error('Nmap 실패 (%d/%d 끝남): %s, 종료 코드 %s', done, len(chunks), chunk.label, chunk.proc.returncode)
            if timeout > 0 and time.monotonic() - started > timeout:
                for chunk in running:
                    chunk.kill()
                raise RuntimeError(f'Nmap 실행이 {timeout / 3600:g}시간을 넘어 종료했습니다')
            time.sleep(0.5)
    except KeyboardInterrupt:
        jlog.warning('Nmap을 종료합니다.')
        for chunk in running:
            chunk.stop()
        deadline = time.monotonic() + 5
        for chunk in running:
            try:
                chunk.proc.wait(max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                chunk.kill()
        raise JobStopped(State.stop_reason or 'shutdown')
    finally:
        for chunk in running:
            chunk.kill()
        out.close()
    jlog.info('Nmap 전체 완료 (%.0f초, 실패 %d개)', time.monotonic() - started, len(failed))
    return failed


def allowed_networks():
    return [ipaddress.ip_network(x.strip()) for x in os.environ['ALLOWED_NETWORKS'].split(',') if x.strip()]


def in_allowed(records):
    allowed = allowed_networks()
    return [r for r in records if any(ipaddress.ip_address(r.ip) in n for n in allowed)]


def save_rows(jid, rows, subnet_bits):
    """CSV/레코드 행(OUTPUT_COLUMNS 사전)을 results 표에 저장한다."""
    with connect() as db:
        for row in rows:
            db.execute('INSERT INTO results(job_id,network,ip,port,protocol,state,service,detected,findings,http_title,tls_version,raw) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)', (jid, network_for(row['ip'], subnet_bits), row['ip'], int(row['port']), row['protocol'], row['state'], row['service'], row['detected'], row['findings'], row['http_title'], row['tls_version'], json.dumps(row, ensure_ascii=False)))


def store_discovery(job, jlog, cfg, xmls):
    """Nmap XML에서 IP·포트와 시간 초과 IP를 읽어 저장한다."""
    jid = job['id']
    set_phase('saving')
    records = audit.load_targets(xmls, False)
    if cfg['open_only']:
        records = [r for r in records if r.state == 'open']
    records = in_allowed(records)
    empty = {name: '' for name in audit.OUTPUT_COLUMNS}
    save_rows(jid, [{**empty, **asdict(r), 'elapsed_ms': 0} for r in records], cfg['subnet_bits'])
    jlog.info('식별 결과 저장: IP %d개, 포트 %d건', len({r.ip for r in records}), len(records))
    allowed = allowed_networks()
    slow = sorted((ip for ip in timed_out_hosts(xmls) if any(ipaddress.ip_address(ip) in n for n in allowed)), key=ipaddress.ip_address)
    if slow:
        with connect() as db:
            db.executemany('INSERT OR IGNORE INTO host_timeouts(job_id,ip,network) VALUES (?,?,?)', [(jid, ip, network_for(ip, cfg['subnet_bits'])) for ip in slow])
        jlog.warning('IP당 제한 시간을 넘어 결과 없이 건너뛴 IP %d개(시간 초과): %s', len(slow), ', '.join(slow[:50]) + (' …' if len(slow) > 50 else ''))


def mark_partial(jid, jlog, done, remaining):
    """일부 대역만 끝난 스캔: 끝난 대역(IP 현황에서 '스캔함'으로 볼 범위)과 남은 대역을 기록한다."""
    done = [t for group in done for t in group]
    remaining = [t for group in remaining for t in group]
    with connect() as db:
        db.execute('UPDATE jobs SET partial=? WHERE id=?', (json.dumps({'done': done, 'remaining': remaining}), jid))
    jlog.warning('끝난 대역 %d개의 결과를 저장했습니다. 남은 대역 %d개는 작업 화면의 "남은 대역 이어서 스캔"으로 실행하세요.', len(done), len(remaining))


def xml_finished(path):
    """Nmap이 끝까지 실행되어 <finished ... exit="success">를 남긴 XML인지."""
    try:
        with open(path, 'rb') as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 4096))
            tail = f.read()
    except OSError:
        return False
    return b'<finished' in tail and b'exit="success"' in tail


def salvage_crashed(row):
    """워커가 강제 종료된 스캔: 끝까지 실행된 대역의 XML만 골라 저장한다."""
    if row['kind'] != 'scan' or is_combined(row):
        return
    base = job_dir(row['id'])
    groups = split_targets(row['target'])
    done = [i for i in range(1, len(groups) + 1) if xml_finished(base / 'nmap' / f'scan-{i}.xml')]
    if not done:
        return
    jlog = logging.getLogger(f'salvage-{row["id"]}')
    handler = JobLogHandler(log_path(row['id']))
    jlog.addHandler(handler)
    try:
        store_discovery(row, jlog, json.loads(row['config']), [str(base / 'nmap' / f'scan-{i}.xml') for i in done])
        mark_partial(row['id'], jlog, [groups[i - 1] for i in done], [g for i, g in enumerate(groups, 1) if i not in done])
    except Exception:
        log.exception('salvage of job %s failed', row['id'])
    finally:
        jlog.removeHandler(handler)
        handler.close()


def discover(job, jlog, cfg, base):
    """1단계: Nmap(또는 업로드한 XML)으로 살아 있는 IP와 열린 포트·서비스만 식별해 저장한다."""
    jid = job['id']
    errors = []
    if job['kind'] == 'scan':
        try:
            xmls, errors, chunks = run_scan(job, jlog, cfg, base)
        except (JobStopped, RuntimeError) as exc:
            # 취소·서버 종료·전체 시간 제한으로 멈춰도 이미 끝난 대역의 결과는 저장한다.
            chunks = getattr(exc, 'chunks', None) or []
            done = [c for c in chunks if c.ok and c.xml.exists()]
            if done:
                store_discovery(job, jlog, cfg, [str(c.xml) for c in done])
                mark_partial(jid, jlog, [c.targets for c in done], [c.targets for c in chunks if c not in done])
            raise
    else:
        xmls = [job['xml_path']]
    store_discovery(job, jlog, cfg, xmls)
    if errors:
        mark_partial(jid, jlog, [c.targets for c in chunks if c.ok], [c.targets for c in chunks if not c.ok])
    follow = cfg.get('auto_audit')
    if follow is not None:
        # 스캔이 끝나면 선택해 둔 모듈로 점검 작업을 바로 이어서 등록한다.
        audit_cfg = {**cfg, 'checks': follow.get('checks')}
        audit_cfg.pop('auto_audit', None); audit_cfg.pop('mode', None)
        with connect() as db:
            cur = db.execute('INSERT INTO jobs(kind,target,status,config,source_job,rerun_of) VALUES (?,?,?,?,?,?)', ('audit', job['target'], 'queued', json.dumps(audit_cfg), jid, follow.get('compare_with')))
        jlog.info('이어서 모듈 점검 작업 #%d을(를) 등록했습니다.', cur.lastrowid)
    if errors:
        # 성공한 대역의 결과는 위에서 저장했다. 실패한 대역은 작업 오류로 남겨 재점검하게 한다.
        raise RuntimeError(f'Nmap 실패 대역 {len(errors)}개: {", ".join(errors)[:300]}')


# 호스트 탐색에 쓰는 TCP 포트. 비특권(-sT) 실행에서는 이 포트들에 connect()를 시도해
# 열림(SYN-ACK)이든 닫힘(RST)이든 응답이 오면 살아 있는 IP로 본다. 모두 무응답(방화벽 차단)인 IP는 건너뛴다.
DISCOVERY_PORTS = '21,22,23,25,53,80,81,88,110,111,135,139,143,389,443,445,515,631,1433,1521,2049,3306,3389,5060,5432,5900,5985,8000,8008,8080,8443,8888,9100'
# IP 한 대당 제한 시간(분). 넘긴 IP는 Nmap이 결과 없이 건너뛰고, 결과에는 '시간 초과'로 남긴다.
NMAP_DEFAULTS = dict(nmap_parallel=4, nmap_timing=4, nmap_max_retries=2, nmap_host_discovery=True,
                     nmap_host_timeout_top=10, nmap_host_timeout_full=20)


def nmap_options(cfg):
    """작업 설정(등록 시점 사본)의 Nmap 옵션. 이전 작업처럼 값이 없으면 기본값을 쓴다."""
    return {k: cfg.get(k, v) for k, v in NMAP_DEFAULTS.items()}


def host_timeout_minutes(cfg):
    opt = nmap_options(cfg)
    return max(1, int(opt['nmap_host_timeout_full' if cfg.get('port_scope') == 'all' else 'nmap_host_timeout_top']))


def nmap_command(cfg, ports, xml, targets):
    opt = nmap_options(cfg)
    discovery = ['-PS' + DISCOVERY_PORTS] if opt['nmap_host_discovery'] else ['-Pn']
    return ['nmap', '-sT', '-sV', '-n', *discovery, f'-T{int(opt["nmap_timing"])}', '--max-retries', str(int(opt['nmap_max_retries'])),
            '--host-timeout', f'{host_timeout_minutes(cfg)}m', '-v', '--stats-every', '60s', *ports, '-oX', str(xml), *targets]


def timed_out_hosts(xmls):
    """Nmap XML에서 --host-timeout에 걸린 IP(<host timedout="true">)를 찾는다."""
    found = set()
    for path in xmls:
        try:
            for _, elem in audit.iterparse(str(path), events=('end',)):
                if elem.tag == 'host':
                    if elem.get('timedout') == 'true':
                        for addr in elem.findall('address'):
                            if addr.get('addrtype') in ('ipv4', 'ipv6'):
                                found.add(addr.get('addr'))
                    elem.clear()
        except (audit.ParseError, OSError):
            pass  # 잘린 XML은 그때까지 읽은 것만 쓴다
    return found


def run_scan(job, jlog, cfg, base):
    """대역을 덩어리로 나눠 Nmap을 병렬 실행한다. (XML 경로 목록, 실패한 대역 목록)을 돌려준다."""
    set_phase('nmap')
    scope = cfg.get('port_scope')
    if scope == 'all':
        ports, timeout = ['-p-'], FULL_NMAP_TIMEOUT
    elif scope == 'top5000' or not cfg.get('ports'):
        ports, timeout = ['--top-ports', '5000'], NMAP_TIMEOUT
    else:  # 포트 범위를 직접 지정하던 이전 작업의 재점검
        ports, timeout = ['-p', cfg['ports']], NMAP_TIMEOUT
    outdir = base / 'nmap'
    outdir.mkdir(exist_ok=True)
    groups = split_targets(job['target'])
    chunks = [NmapChunk(i, targets, nmap_command(cfg, ports, outdir / f'scan-{i}.xml', targets), outdir / f'scan-{i}.xml')
              for i, targets in enumerate(groups, 1)]
    parallel = max(1, min(int(nmap_options(cfg)['nmap_parallel']), len(chunks)))
    try:
        failed = run_nmap_parallel(chunks, base, jlog, parallel, timeout)
    except (JobStopped, RuntimeError) as exc:
        exc.chunks = chunks  # 중단 전까지 끝난 대역은 discover()가 저장한다
        raise
    xmls = [str(c.xml) for c in chunks if c not in failed and c.xml.exists()]
    errors = [' '.join(c.targets) for c in failed]
    if not xmls:
        raise RuntimeError('모든 대역의 Nmap 실행이 실패했습니다; 실시간 로그를 확인하세요')
    return xmls, errors, chunks


def source_records(job, cfg):
    """점검 작업의 대상: 원본 스캔 작업이 저장한 IP·포트(선택한 IP만)."""
    with connect() as db:
        src = db.execute('SELECT id,status FROM jobs WHERE id=?', (job['source_job'],)).fetchone()
        if not src:
            raise RuntimeError(f'원본 스캔 작업 #{job["source_job"]}이(가) 없습니다(삭제됨)')
        rows = db.execute('SELECT raw FROM results WHERE job_id=? ORDER BY id', (src['id'],)).fetchall()
    names = {f.name for f in fields(audit.PortRecord)}
    ips = set(cfg.get('ips') or ())
    records = []
    for row in rows:
        raw = json.loads(row['raw'])
        if ips and raw.get('ip') not in ips:
            continue
        values = {k: raw.get(k, '') for k in names}
        try:
            values['port'] = int(values['port'])
        except (TypeError, ValueError):
            continue
        records.append(audit.PortRecord(**values))
    return sorted(records, key=audit.sort_key)


def selected_checks(cfg, jlog):
    """선택한 모듈만 불러온다. checks가 없으면(이전 작업) 사용 중인 모듈 전체."""
    chosen = cfg.get('checks')
    if chosen is None:
        checks = load_checks(audit.BUILTIN_CHECKS_DIR, CHECKS_DIR, disabled_checks())
    else:
        every = {mf.key for mf in discover_modules(audit.BUILTIN_CHECKS_DIR, CHECKS_DIR)}
        missing = sorted(set(chosen) - every)
        if missing:
            jlog.warning('없어진 모듈은 건너뜁니다: %s', ', '.join(missing))
        checks = load_checks(audit.BUILTIN_CHECKS_DIR, CHECKS_DIR, every - set(chosen))
        checks.disabled = []
    names = ', '.join(c.id for c in checks.checks) or '없음'
    jlog.info('점검 모듈 %d개: %s', len(checks.checks), names)
    for key, error in checks.errors:
        jlog.warning('점검 모듈 %s 을(를) 불러오지 못해 건너뜁니다: %s', key, error)
    return checks


def stored_identities(job, jlog):
    """이 스캔(source_job)에 대한 이전 점검들이 저장한 서비스 식별 정보를 (ip,port,proto)별로 모은다.
    나중 점검이 앞선 것을 덮어쓰도록 작업 순서대로 읽는다. 식별이 안 된 행은 건너뛴다."""
    src = job['source_job']
    if not src:
        return {}
    out = {}
    try:
        with connect() as db:
            rows = db.execute(
                "SELECT r.ip, r.port, r.protocol, r.raw FROM results r "
                "JOIN jobs j ON j.id = r.job_id "
                "WHERE j.kind='audit' AND j.source_job=? AND j.id<? "
                "ORDER BY j.id ASC", (src, job['id'])).fetchall()
    except Exception as e:  # noqa: BLE001
        jlog.warning('식별 정보 조회 실패(새로 식별로 진행): %s', e)
        return {}
    for row in rows:
        try:
            raw = json.loads(row['raw'])
        except (ValueError, TypeError):
            continue
        if (raw.get('detected') or '') in ('', 'not-run', 'skipped', 'error', 'unreachable', 'silent'):
            continue
        out[(row['ip'], int(row['port']), row['protocol'])] = raw
    return out


def run_checks_stage(job, jlog, cfg, base, records):
    """2단계: 식별된 포트에 서비스 확인 후 선택한 점검 모듈을 실행한다."""
    jid = job['id']
    csv_path = base / 'results.csv'
    set_phase('analysis')
    records = in_allowed(records)
    jlog.info('점검 대상: IP %d개, 포트 %d건', len({r.ip for r in records}), len(records))
    probe = audit.ProbeConfig(connect_timeout=cfg['connect_timeout'], read_timeout=cfg['read_timeout'], banner_wait=cfg['banner_wait'], probe_wait=cfg['probe_wait'], credential_check=os.environ.get('CREDENTIAL_CHECK', '1') != '0')
    # 점검 모듈은 작업마다 새로 불러온다(웹에서 고친 모듈이 다음 작업부터 적용).
    checks = selected_checks(cfg, jlog)
    ip_parallel = int(cfg.get('audit_ip_parallel') or 1)
    identities = stored_identities(job, jlog) if cfg.get('reuse_identify') else None
    if identities:
        jlog.info('저장된 식별 정보 재사용: 포트 %d건', len(identities))
    code = audit.run(records, probe, cfg['workers'], str(csv_path), True, cfg['silent_limit'], cfg['subnet_skip'], cfg['subnet_bits'], dense_limit=cfg['dense_limit'], checks=checks, ip_parallel=ip_parallel, identities=identities)
    set_phase('saving', State.progress)
    with csv_path.open(encoding='utf-8-sig', newline='') as f:
        rows = list(csv.DictReader(f))
    save_rows(jid, rows, cfg['subnet_bits'])
    probed = sum(row['detected'] != 'not-run' for row in rows)
    with connect() as db:
        db.execute('UPDATE jobs SET csv_path=? WHERE id=?', (str(csv_path), jid))
    if code == 130:
        jlog.warning('중단 전까지 점검한 %d건과 미점검 %d건을 결과에 저장했습니다.', probed, len(rows) - probed)
        raise JobStopped(State.stop_reason or 'shutdown')
    jlog.info('결과 %d건 저장 완료', len(rows))


def process(job, jlog):
    cfg = json.loads(job['config'])
    base = job_dir(job['id'])
    if job['kind'] == 'audit':
        jlog.info('모듈 점검 시작: 스캔 #%s 결과 (%s)', job['source_job'], job['target'])
        run_checks_stage(job, jlog, cfg, base, source_records(job, cfg))
    elif is_combined(job):
        # 단계 분리 이전에 만든 작업: 스캔과 점검을 한 번에 실행한다.
        jlog.info('점검 시작: %s (%s)', job['target'], 'Nmap 스캔' if job['kind'] == 'scan' else 'XML 분석')
        xmls = [job['xml_path']]
        if job['kind'] == 'scan':
            xmls, errors, _ = run_scan(job, jlog, cfg, base)
            if errors:
                raise RuntimeError(f'Nmap 실패 대역 {len(errors)}개: {", ".join(errors)[:300]}')
        records = audit.load_targets(xmls, False)
        if cfg['open_only']:
            records = [r for r in records if r.state == 'open']
        run_checks_stage(job, jlog, cfg, base, records)
    else:
        jlog.info('스캔 시작: %s (%s)', job['target'], 'Nmap 스캔' if job['kind'] == 'scan' else 'XML 가져오기')
        discover(job, jlog, cfg, base)


STOP_MESSAGES = {
    'cancel': ('cancelled', '사용자가 점검을 취소했습니다.'),
    'shutdown': ('aborted', '서버(워커)가 종료되어 점검이 중단되었습니다. 재점검으로 다시 실행하세요.'),
}


def finish(jid, status, error=None):
    with connect() as db:
        db.execute("UPDATE jobs SET status=?,finished_at=CURRENT_TIMESTAMP,error=?,phase=NULL WHERE id=? AND status='running'", (status, error, jid))


def heartbeat_loop():
    """3초마다 살아 있음을 기록하고, 진행률을 저장하고, 취소 요청을 확인한다."""
    while True:
        try:
            job_id = State.job_id
            with connect() as db:
                db.execute('INSERT INTO worker_status(id,heartbeat,job_id,pid) VALUES (1,?,?,?) ON CONFLICT(id) DO UPDATE SET heartbeat=excluded.heartbeat,job_id=excluded.job_id,pid=excluded.pid', (time.time(), job_id, os.getpid()))
                if job_id is not None:
                    db.execute('UPDATE jobs SET phase=?,progress=? WHERE id=?', (State.phase, State.progress, job_id))
                    row = db.execute('SELECT cancel_requested FROM jobs WHERE id=?', (job_id,)).fetchone()
                    if row and row['cancel_requested'] and State.stop_reason is None:
                        os.kill(os.getpid(), signal.SIGUSR1)
        except Exception:
            log.exception('heartbeat failed')
        time.sleep(3)


def run_one(row):
    jid = row['id']
    base = job_dir(jid)
    base.mkdir(exist_ok=True)
    handler = JobLogHandler(log_path(jid))
    jlog = logging.getLogger('nmap_audit')  # nmap_audit 모듈 로그와 같은 로거를 쓴다
    jlog.addHandler(handler)
    with State.lock:
        State.job_id, State.stop_reason, State.interrupted = jid, None, False
        State.phase = State.progress = None
    try:
        try:
            process(row, jlog)
            finish(jid, 'completed')
            jlog.info('스캔 완료' if row['kind'] != 'audit' and not is_combined(row) else '점검 완료')
        except KeyboardInterrupt:
            raise JobStopped(State.stop_reason or 'shutdown')
    except JobStopped as stop:
        status, message = STOP_MESSAGES[stop.reason]
        jlog.warning(message)
        finish(jid, status, message)
    except Exception as exc:
        log.exception('Job %s failed', jid)
        jlog.error('오류로 점검이 종료되었습니다: %s: %s', type(exc).__name__, exc)
        finish(jid, 'failed', f'{type(exc).__name__}: {exc}'[:500])
    finally:
        with State.lock:
            State.job_id = None
        jlog.removeHandler(handler)
        handler.close()


def main():
    init()
    with connect() as db:
        # 강제 종료(kill, 정전, OOM 등)로 정리되지 못한 작업은 자동 재실행하지 않고 '중단됨'으로 남긴다.
        for row in db.execute("SELECT * FROM jobs WHERE status='running'").fetchall():
            salvage_crashed(row)
            path = log_path(row['id'])
            if path.parent.exists():
                with path.open('a', encoding='utf-8') as f:
                    f.write(f'{datetime.now(KST):%H:%M:%S} ERROR 워커가 비정상 종료되어 점검이 중단되었습니다.\n')
        db.execute("UPDATE jobs SET status='aborted',finished_at=CURRENT_TIMESTAMP,phase=NULL,error=COALESCE(error,'워커가 비정상 종료되어 점검이 중단되었습니다. 재점검으로 다시 실행하세요.') WHERE status='running'")
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGUSR1):
        signal.signal(signum, on_signal)
    threading.Thread(target=heartbeat_loop, daemon=True, name='heartbeat').start()
    log.info('worker started (pid %s)', os.getpid())
    try:
        while not State.shutting_down:
            with connect() as db:
                row = db.execute("SELECT * FROM jobs WHERE status='queued' ORDER BY id LIMIT 1").fetchone()
                if row:
                    db.execute("UPDATE jobs SET status='running',started_at=CURRENT_TIMESTAMP,phase='starting' WHERE id=?", (row['id'],))
            if row:
                run_one(row)
            else:
                time.sleep(2)
    except KeyboardInterrupt:
        pass
    log.info('worker stopped')


if __name__ == '__main__': main()
