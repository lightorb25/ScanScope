import json
import os
import sqlite3
import time
from pathlib import Path

DATA_DIR = Path(os.environ.get('DATA_DIR', '/data'))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB = DATA_DIR / 'scanner.db'
DEFAULTS = dict(nmap_args='-sT -sV', workers=10, audit_ip_parallel=4, connect_timeout=3, read_timeout=5, banner_wait=2, probe_wait=2, silent_limit=10, subnet_skip=0, subnet_bits=24, dense_limit=253, open_only=True,
                nmap_parallel=4, nmap_timing=4, nmap_max_retries=2, nmap_host_discovery=True,
                nmap_host_timeout_top=10, nmap_host_timeout_full=20)

def connect():
    db = sqlite3.connect(DB, timeout=30)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA journal_mode=WAL')
    db.execute('PRAGMA busy_timeout=30000')
    return db

def init():
    with connect() as db:
        db.executescript('''CREATE TABLE IF NOT EXISTS jobs (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, target TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, started_at TEXT, finished_at TEXT, error TEXT, config TEXT NOT NULL, xml_path TEXT, csv_path TEXT); CREATE TABLE IF NOT EXISTS results (id INTEGER PRIMARY KEY AUTOINCREMENT, job_id INTEGER NOT NULL, network TEXT NOT NULL, ip TEXT NOT NULL, port INTEGER NOT NULL, protocol TEXT, state TEXT, service TEXT, detected TEXT, findings TEXT, http_title TEXT, tls_version TEXT, raw TEXT NOT NULL, FOREIGN KEY(job_id) REFERENCES jobs(id)); CREATE INDEX IF NOT EXISTS ix_results_job_network ON results(job_id,network); CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL); CREATE TABLE IF NOT EXISTS host_timeouts (job_id INTEGER NOT NULL, ip TEXT NOT NULL, network TEXT NOT NULL, PRIMARY KEY(job_id, ip));''')
        db.execute('INSERT OR IGNORE INTO settings VALUES (?,?)', ('scan', json.dumps(DEFAULTS)))
        db.execute('CREATE TABLE IF NOT EXISTS worker_status (id INTEGER PRIMARY KEY CHECK (id = 1), heartbeat REAL NOT NULL, job_id INTEGER, pid INTEGER)')
        columns = {row[1] for row in db.execute('PRAGMA table_info(jobs)')}
        for column, decl in (('cancel_requested', 'INTEGER NOT NULL DEFAULT 0'), ('rerun_of', 'INTEGER'), ('phase', 'TEXT'), ('progress', 'TEXT'), ('source_job', 'INTEGER'), ('partial', 'TEXT')):
            if column not in columns:
                db.execute(f'ALTER TABLE jobs ADD COLUMN {column} {decl}')

# 워커가 이 시간(초) 이상 heartbeat를 남기지 않으면 멈춘 것으로 보고 진행 중 작업을 '중단됨'으로 처리한다.
HEARTBEAT_STALE = 45

def job_dir(jid):
    return DATA_DIR / f'job-{jid}'

def log_path(jid):
    return job_dir(jid) / 'job.log'

def worker_heartbeat_age(db):
    row = db.execute('SELECT heartbeat FROM worker_status WHERE id=1').fetchone()
    return None if row is None else time.time() - row['heartbeat']

def settings():
    with connect() as db:
        row = db.execute('SELECT value FROM settings WHERE key=?', ('scan',)).fetchone()
    return json.loads(row['value']) if row else DEFAULTS.copy()

# 점검 모듈: 사용자 모듈/기본 모듈 수정본은 데이터 볼륨에 둔다(웹 편집 내용이 재배포 후에도 유지).
CHECKS_DIR = DATA_DIR / 'checks'
CHECKS_DIR.mkdir(parents=True, exist_ok=True)

def disabled_checks():
    with connect() as db:
        row = db.execute('SELECT value FROM settings WHERE key=?', ('checks_disabled',)).fetchone()
    return set(json.loads(row['value'])) if row else set()

def set_check_enabled(key, enabled):
    with connect() as db:
        row = db.execute('SELECT value FROM settings WHERE key=?', ('checks_disabled',)).fetchone()
        current = set(json.loads(row['value'])) if row else set()
        (current.discard if enabled else current.add)(key)
        db.execute('INSERT INTO settings(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', ('checks_disabled', json.dumps(sorted(current))))

# 작업 단계: 스캔(scan/upload)은 Nmap으로 IP·포트만 식별하고, 점검(audit)은 그 결과에 선택한 모듈을 실행한다.
# 단계 분리 이전에 만든 scan/upload 작업(config에 mode 없음)은 식별과 점검을 함께 한 작업이다.
DISCOVERY_KINDS = ('scan', 'upload')

def is_discovery(job):
    return job['kind'] in DISCOVERY_KINDS

def is_combined(job):
    """단계 분리 이전 작업(스캔과 점검을 한 번에 실행)인지."""
    if job['kind'] not in DISCOVERY_KINDS: return False
    try: return json.loads(job['config']).get('mode') != 'discovery'
    except (ValueError, TypeError): return True
