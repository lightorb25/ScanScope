import csv
import io
import ipaddress
import json
import os
import re
from pathlib import Path
from fastapi import FastAPI, Form, Request, UploadFile, File, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from db import DATA_DIR, DEFAULTS, DISCOVERY_KINDS, HEARTBEAT_STALE, connect, init, is_combined, is_discovery, job_dir, log_path, settings, worker_heartbeat_age
from datetime import datetime, timedelta, timezone
from html import escape
from authlib.jose import JsonWebToken, JoseError
import httpx
import hmac
import base64
import hashlib
import secrets
from urllib.parse import parse_qs, urlencode
from checks_web import all_modules, register_check_routes, severity_badge

app = FastAPI(docs_url=None, redoc_url=None)
app.add_middleware(SessionMiddleware, secret_key=os.environ['SESSION_SECRET'], session_cookie='scanscope_session', same_site='lax', https_only=os.environ.get('COOKIE_SECURE','0') == '1', max_age=28800)
init()
KEYCLOAK_ISSUER = os.environ.get('KEYCLOAK_ISSUER_URL', '').rstrip('/')
KEYCLOAK_CLIENT_ID = os.environ.get('KEYCLOAK_CLIENT_ID', '')
KEYCLOAK_CLIENT_SECRET = os.environ.get('KEYCLOAK_CLIENT_SECRET', '')
KEYCLOAK_REDIRECT_URI = os.environ.get('KEYCLOAK_REDIRECT_URI', '')
KEYCLOAK_LOGOUT_REDIRECT_URI = os.environ.get('KEYCLOAK_LOGOUT_REDIRECT_URI', '')
KEYCLOAK_REQUIRED_ROLE = os.environ.get('KEYCLOAK_REQUIRED_ROLE', '')
if any((KEYCLOAK_ISSUER, KEYCLOAK_CLIENT_ID, KEYCLOAK_REDIRECT_URI)):
    if not all((KEYCLOAK_ISSUER, KEYCLOAK_CLIENT_ID, KEYCLOAK_REDIRECT_URI)):
        raise RuntimeError('Keycloak SSO requires ISSUER_URL, CLIENT_ID and REDIRECT_URI')

def keycloak_enabled():
    return bool(KEYCLOAK_ISSUER)

async def keycloak_metadata(client):
    discovery = await client.get(f'{KEYCLOAK_ISSUER}/.well-known/openid-configuration')
    discovery.raise_for_status()
    metadata = discovery.json()
    if metadata.get('issuer') != KEYCLOAK_ISSUER:
        raise ValueError('Keycloak issuer mismatch')
    for key in ('authorization_endpoint', 'token_endpoint', 'jwks_uri'):
        if not metadata.get(key): raise ValueError('Incomplete Keycloak discovery document')
    return metadata

async def exchange_keycloak_code(code, verifier, nonce):
    async with httpx.AsyncClient(timeout=8) as client:
        metadata = await keycloak_metadata(client)
        data = {
            'grant_type': 'authorization_code', 'client_id': KEYCLOAK_CLIENT_ID,
            'redirect_uri': KEYCLOAK_REDIRECT_URI, 'code': code,
            'code_verifier': verifier,
        }
        if KEYCLOAK_CLIENT_SECRET: data['client_secret'] = KEYCLOAK_CLIENT_SECRET
        response = await client.post(metadata['token_endpoint'], data=data)
        response.raise_for_status()
        tokens = response.json()
        id_token = tokens['id_token']
        jwks_response = await client.get(metadata['jwks_uri'])
        jwks_response.raise_for_status()
        jwks = jwks_response.json()
        claims = JsonWebToken(['RS256']).decode(
            id_token, jwks, claims_options={
                'iss': {'essential': True, 'value': KEYCLOAK_ISSUER},
                'aud': {'essential': True, 'value': KEYCLOAK_CLIENT_ID},
                'exp': {'essential': True},
            },
        )
        claims.validate()
        if claims.get('nonce') != nonce: raise ValueError('Keycloak nonce mismatch')
        # Keycloak 기본 설정에서 역할(realm_access / resource_access)은 액세스 토큰에만 들어가고
        # ID 토큰에는 빠진다. 같은 응답의 액세스 토큰도 서명을 검증해 역할을 합친다.
        claims = dict(claims)
        claims['_token_roles'] = sorted(keycloak_roles(claims) | access_token_roles(tokens.get('access_token'), jwks, claims))
        return claims

def access_token_roles(token, jwks, id_claims):
    if not token or token.count('.') != 2:
        return set()
    try:
        access = JsonWebToken(['RS256']).decode(token, jwks, claims_options={
            'iss': {'essential': True, 'value': KEYCLOAK_ISSUER},
            'exp': {'essential': True},
        })
        access.validate()
    except (JoseError, ValueError):
        return set()
    if access.get('sub') != id_claims.get('sub') or access.get('azp', KEYCLOAK_CLIENT_ID) != KEYCLOAK_CLIENT_ID:
        return set()
    return keycloak_roles(access)

def keycloak_roles(claims):
    """렐름 역할과 이 클라이언트의 클라이언트 역할을 모두 돌려준다."""
    roles = set(claims.get('_token_roles', []))
    roles.update((claims.get('realm_access') or {}).get('roles', []))
    roles.update(((claims.get('resource_access') or {}).get(KEYCLOAK_CLIENT_ID) or {}).get('roles', []))
    roles.update(r for r in (claims.get('roles') or []) if isinstance(r, str))  # 사용자 정의 'roles' 매퍼
    return roles

def auth(request):
    if request.session.get('auth') != True or (keycloak_enabled() and request.session.get('method') != 'keycloak'):
        raise HTTPException(401, '로그인이 필요합니다')

def allowed():
    return [ipaddress.ip_network(x.strip()) for x in os.environ.get('ALLOWED_NETWORKS','127.0.0.1/32').split(',') if x.strip()]

# 한 작업에서 점검할 전체 주소 수 상한. 오타(예: /8 = 1677만 개)로 인한 대규모 스캔을 막는다. 기본 65536 (/16 한 개)
MAX_TARGET_ADDRESSES = int(os.environ.get('MAX_TARGET_ADDRESSES', '65536'))

def validate_target(value):
    """줄바꿈, 쉼표, 공백으로 구분한 여러 IP/CIDR을 검증하고 겹치는 대역을 합쳐 공백으로 이은 문자열을 돌려준다."""
    items = [x for x in re.split(r'[\s,]+', value or '') if x]
    if not items:
        raise HTTPException(400, 'IP 또는 CIDR 대역을 입력하세요')
    if len(items) > 256:
        raise HTTPException(400, '한 작업에는 최대 256개 대역까지 입력할 수 있습니다')
    nets = []
    for item in items:
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise HTTPException(400, f'IP 또는 CIDR 형식이 아닙니다: {item[:60]}')
        if not any(net.version == a.version and net.subnet_of(a) for a in allowed()):
            raise HTTPException(400, f'허용된 점검 대역 밖입니다: {net}')
        nets.append(net)
    merged = [n for version in (4, 6) for n in ipaddress.collapse_addresses(x for x in nets if x.version == version)]
    total = sum(n.num_addresses for n in merged)
    if total > MAX_TARGET_ADDRESSES:
        raise HTTPException(400, f'한 작업의 최대 크기는 {MAX_TARGET_ADDRESSES:,}개 주소입니다 (입력: {total:,}개)')
    return ' '.join(str(n) for n in merged)

def target_summary(target):
    parts = target.split()
    return escape(parts[0]) + (f' <span class="muted">외 {len(parts) - 1}개</span>' if len(parts) > 1 else '')

KST = timezone(timedelta(hours=9))
ACTIVE = ('queued', 'running')
STATUS_LABEL = {'queued':'대기','running':'진행 중','completed':'완료','failed':'실패','cancelled':'취소됨','aborted':'중단됨'}
PHASE_LABEL = {'starting':'준비 중','nmap':'Nmap 스캔','analysis':'모듈 점검','saving':'결과 저장'}
LOG_CHUNK = 256 * 1024
PORT_SCOPES = {'top5000': '주요 포트 5000개', 'all': '전체 포트'}

def port_scope_label(job):
    if job['kind'] != 'scan': return ''
    try: cfg = json.loads(job['config'])
    except ValueError: return ''
    if cfg.get('port_scope') in PORT_SCOPES: return PORT_SCOPES[cfg['port_scope']]
    return f'포트 {cfg["ports"]}' if cfg.get('ports') else ''

def status_badge(status):
    return f'<span class="badge {escape(status)}" data-job-status>{STATUS_LABEL.get(status, escape(status))}</span>'

def parse_utc(value):
    if not value: return None
    try: return datetime.strptime(value, '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc)
    except ValueError: return None

def fmt_time(value):
    parsed = parse_utc(value)
    return parsed.astimezone(KST).strftime('%Y-%m-%d %H:%M:%S') if parsed else '—'

def fmt_duration(start, end=None):
    start = parse_utc(start)
    if not start: return '—'
    seconds = int(((parse_utc(end) if end else datetime.now(timezone.utc)) - start).total_seconds())
    seconds = max(seconds, 0)
    if seconds < 60: return f'{seconds}초'
    if seconds < 3600: return f'{seconds // 60}분 {seconds % 60}초'
    return f'{seconds // 3600}시간 {seconds % 3600 // 60}분'

def kind_label(job):
    if job['kind'] == 'audit':
        base = f'모듈 점검 · 스캔 <a href="/jobs/{job["source_job"]}">#{job["source_job"]}</a>'
    else:
        base = f'Nmap 스캔 ({port_scope_label(job)})' if job['kind'] == 'scan' and port_scope_label(job) else 'Nmap 스캔' if job['kind'] == 'scan' else 'XML 가져오기'
        if is_combined(job): base += ' + 점검'
    word = '재점검' if job['kind'] == 'audit' or is_combined(job) else '재스캔'
    return base + (f' · {word} <a href="/jobs/{job["rerun_of"]}">#{job["rerun_of"]}</a>' if job['rerun_of'] else '')

def job_config(job):
    try: return json.loads(job['config'])
    except (ValueError, TypeError): return {}

# ── 점검 모듈 선택 ─────────────────────────────────────────────────────
def module_choices():
    """선택할 수 있는 모듈 목록. 오류가 있는 모듈은 고를 수 없다."""
    return [r for r in all_modules()]

def module_picker(selected=None, compact=False):
    """모듈 체크박스. selected가 None이면 '점검 모듈' 화면에서 켜 둔 모듈을 기본으로 고른다."""
    rows = module_choices()
    items = []
    for r in rows:
        key, meta = r['mf'].key, r['meta']
        broken = bool(r['errors'])
        checked = (key in selected) if selected is not None else r['enabled']
        name = escape(str(meta.get('name') or key))
        desc = '' if compact else f'<small>{escape(str(meta.get("description") or ""))}</small>'
        flag = ' <em class="modoff">오류</em>' if broken else ('' if r['enabled'] else ' <em class="modoff">기본 해제</em>')
        items.append(f'<label class="modpick{" broken" if broken else ""}"><input type="checkbox" name="check" value="{escape(key)}"{" checked" if checked and not broken else ""}{" disabled" if broken else ""}>'
                     f'<span><strong>{name}{flag}</strong><span class="mono muted">{escape(key)}</span>{desc}</span>{severity_badge(meta.get("severity"))}</label>')
    tools = '<div class="modpick-tools"><button type="button" class="chip-clear" data-pick="all">전체 선택</button><button type="button" class="chip-clear" data-pick="default">기본값</button><button type="button" class="chip-clear" data-pick="none">전체 해제</button><span data-pick-count></span></div>'
    defaults = ','.join(escape(r['mf'].key) for r in rows if r['enabled'] and not r['errors'])
    return f'<div class="modpicker" data-defaults="{defaults}">{tools}<div class="modpick-list">{"".join(items) or "<p class=muted>점검 모듈이 없습니다.</p>"}</div></div>'

def parse_checks(form):
    valid = {r['mf'].key for r in module_choices() if not r['errors']}
    chosen = [str(x) for x in form.getlist('check')]
    picked = [k for k in dict.fromkeys(chosen) if k in valid]
    if not picked: raise HTTPException(400, '점검 모듈을 하나 이상 선택하세요')
    return picked

def checks_label(cfg):
    chosen = cfg.get('checks')
    if chosen is None: return '사용 중인 모듈 전체'
    return f'{len(chosen)}개 모듈'

def partial_info(job):
    """중단·실패한 스캔에서 끝난 대역만 저장한 경우 {'done': [...], 'remaining': [...]}."""
    try: return json.loads(job['partial']) if job['partial'] else None
    except (ValueError, TypeError, IndexError, KeyError): return None

def scan_usable(job):
    """모듈 점검·IP 현황에 쓸 수 있는 스캔: 완료했거나, 중단됐어도 끝난 대역 결과를 저장한 스캔."""
    return job['status'] == 'completed' or (job['status'] not in ACTIVE and partial_info(job) is not None)

USABLE_SQL = "(status='completed' OR (partial IS NOT NULL AND status NOT IN ('queued','running')))"

def discovery_jobs(db, completed_only=False):
    where = USABLE_SQL + " AND " if completed_only else ''
    return db.execute(f"SELECT j.*, (SELECT count(*) FROM results r WHERE r.job_id=j.id) AS count, (SELECT count(DISTINCT ip) FROM results r WHERE r.job_id=j.id) AS hosts FROM jobs j WHERE {where}kind IN ('scan','upload') ORDER BY id DESC LIMIT 100").fetchall()

def progress_label(job):
    if job['status'] not in ACTIVE: return '—'
    if job['status'] == 'queued': return '대기열'
    phase = PHASE_LABEL.get(job['phase'] or '', '진행 중')
    if job['progress'] and job['phase'] == 'nmap': return f'{phase} (대역 {job["progress"]} 완료)'
    return f'{phase} {job["progress"]}' if job['progress'] and job['phase'] in ('analysis', 'saving') else phase

def reap_stale_jobs(db):
    """워커 heartbeat가 끊겼는데 running으로 남은 작업을 '중단됨'으로 정리한다. 워커 상태(초)를 돌려준다."""
    age = worker_heartbeat_age(db)
    if age is not None and age > HEARTBEAT_STALE:
        stale = db.execute("SELECT id FROM jobs WHERE status='running'").fetchall()
        for row in stale:
            path = log_path(row['id'])
            if path.parent.exists():
                with path.open('a', encoding='utf-8') as f:
                    f.write(f'{datetime.now(KST):%H:%M:%S} ERROR 워커 응답이 {int(age)}초 동안 없어 점검을 중단된 것으로 처리했습니다.\n')
        db.execute("UPDATE jobs SET status='aborted',finished_at=CURRENT_TIMESTAMP,phase=NULL,error=? WHERE status='running'", (f'워커 응답이 {int(age)}초 동안 없어 점검이 중단된 것으로 처리했습니다. 재점검으로 다시 실행하세요.',))
    return age

def worker_banner(age, has_active):
    if age is None:
        return '<div class="alert error"><strong>워커 미실행</strong> 점검 워커가 아직 한 번도 실행되지 않았습니다. <code>docker compose ps</code>로 worker 서비스를 확인하세요.</div>' if has_active else ''
    if age > HEARTBEAT_STALE:
        return f'<div class="alert error"><strong>워커 응답 없음</strong> 마지막 응답이 {int(age)}초 전입니다. 대기 중인 점검은 워커가 다시 실행되면 시작됩니다.</div>'
    return ''

def read_log(jid, offset):
    path = log_path(jid)
    if not path.exists(): return '', 0, False
    size = path.stat().st_size
    truncated = False
    if offset > size: offset = 0
    if offset == 0 and size > LOG_CHUNK:
        offset, truncated = size - LOG_CHUNK, True
    with path.open('rb') as f:
        f.seek(offset)
        data = f.read(LOG_CHUNK)
    # 잘린 UTF-8 문자는 다음 요청에서 이어 받는다.
    cut = len(data)
    while cut and (data[cut-1] & 0xC0) == 0x80: cut -= 1
    if cut and data[cut-1] >= 0xC0: cut -= 1
    if cut == 0: cut = len(data)
    return data[:cut].decode('utf-8', 'replace'), offset + cut, truncated

STATIC_FILES = ('style.css', 'job.js', 'targets.js', 'status.js', 'checks.js', 'modules.js')
ASSET_VERSION = hashlib.sha256(b''.join((Path('static') / name).read_bytes() for name in STATIC_FILES)).hexdigest()[:10]

def layout(title, body, request, section=None):
    logged = request.session.get('auth') == True and (not keycloak_enabled() or request.session.get('method') == 'keycloak')
    path = section or request.url.path
    def nav_link(href, label):
        current = path == href if href == '/' else path.startswith(href)
        return f'<a href="{href}" data-label="{label}"{" class=active aria-current=page" if current else ""}>{label}</a>'
    links = nav_link('/', '대시보드') + nav_link('/scans', '자산 스캔') + nav_link('/audits', '모듈 점검') + nav_link('/status', 'IP 현황') + nav_link('/checks', '점검 모듈') + nav_link('/settings', '설정')
    if logged and request.session.get('username'):
        links += f'<span class="navuser">{escape(str(request.session["username"]))}</span>'
    nav = '<nav><a class="brand" href="/"><img src="/static/scan-icon.svg" width="30" height="30" alt=""> <span>SCAN<span class="accent">SCOPE</span></span></a>' + ('<div class="navlinks">' + links + '<form action="/logout" method="post"><button class="textbtn" type="submit">로그아웃</button></form></div>' if logged else '') + '</nav>'
    return HTMLResponse('<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+escape(title)+' · ScanScope</title><link rel="icon" type="image/svg+xml" href="/static/scan-icon.svg"><link rel="stylesheet" href="/static/style.css?v='+ASSET_VERSION+'"></head><body>'+nav+'<main>'+body+'</main><footer>ScanScope · Network audit console</footer></body></html>')

@app.get('/static/{filename}')
def static_file(filename: str):
    from fastapi.responses import FileResponse
    if filename not in STATIC_FILES + ('scan-icon.svg',): raise HTTPException(404)
    # 배포 후 브라우저가 예전 CSS/JS를 쓰지 않도록 매번 재검증하게 한다(파일 주소에도 버전이 붙는다).
    return FileResponse(Path('static') / filename, headers={'Cache-Control': 'no-cache'})

@app.get('/login')
def login_page(request: Request):
    if keycloak_enabled(): return RedirectResponse('/auth/keycloak',303)
    return layout('로그인','<section class="login card"><div class="hero-icon"><img src="/static/scan-icon.svg" width="65" height="65" alt=""></div><h1>ScanScope</h1><p>네트워크 서비스 점검 콘솔</p><form method="post" action="/login"><label>ID<input name="username" autocomplete="username" required autofocus></label><label>비밀번호<input type="password" name="password" autocomplete="current-password" required></label><button class="primary">로그인 →</button></form></section>',request)

@app.post('/login')
def login(request: Request, username: str = Form(...), password: str = Form(...)):
    if keycloak_enabled(): raise HTTPException(404)
    expected = os.environ.get('ADMIN_PASSWORD','')
    expected_user = os.environ.get('ADMIN_USERNAME','admin')
    if not expected or not hmac.compare_digest(username, expected_user) or not hmac.compare_digest(password,expected):
        return layout('로그인','<section class="login card"><h1>로그인 실패</h1><p>ID 또는 비밀번호를 확인하세요.</p><a href="/login">다시 시도</a></section>',request)
    request.session.clear()
    request.session['auth'] = True
    request.session['username'] = expected_user
    request.session['method'] = 'local'
    return RedirectResponse('/',303)

@app.get('/auth/keycloak')
async def keycloak_start(request: Request):
    if not keycloak_enabled(): raise HTTPException(404)
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    async with httpx.AsyncClient(timeout=8) as client:
        metadata = await keycloak_metadata(client)
    request.session.clear()
    request.session.update(oidc_state=state, oidc_nonce=nonce, oidc_verifier=verifier)
    query = urlencode({
        'response_type':'code', 'client_id':KEYCLOAK_CLIENT_ID,
        'redirect_uri':KEYCLOAK_REDIRECT_URI, 'scope':'openid',
        'state':state, 'nonce':nonce, 'code_challenge':challenge,
        'code_challenge_method':'S256',
    })
    return RedirectResponse(metadata['authorization_endpoint']+'?'+query)

@app.get('/auth/callback')
async def keycloak_callback(request: Request, code: str = '', state: str = ''):
    expected = request.session.pop('oidc_state', None)
    nonce = request.session.pop('oidc_nonce', None)
    verifier = request.session.pop('oidc_verifier', None)
    if not code or not state or not expected or not nonce or not verifier or not hmac.compare_digest(state, expected):
        raise HTTPException(400, 'SSO 요청 검증 실패')
    try:
        claims = await exchange_keycloak_code(code, verifier, nonce)
    except (httpx.HTTPError, KeyError, ValueError, JoseError):
        raise HTTPException(401, 'Keycloak 인증 실패')
    if KEYCLOAK_REQUIRED_ROLE and KEYCLOAK_REQUIRED_ROLE not in keycloak_roles(claims):
        raise HTTPException(403, '접근 권한이 없습니다')
    request.session.clear()
    request.session['auth'] = True
    request.session['username'] = str(claims.get('preferred_username') or claims['sub'])
    request.session['method'] = 'keycloak'
    request.session['roles'] = sorted(keycloak_roles(claims))
    return RedirectResponse('/',303)

@app.post('/logout')
async def logout(request: Request):
    request.session.clear()
    if keycloak_enabled():
        try:
            async with httpx.AsyncClient(timeout=8) as client:
                metadata=await keycloak_metadata(client)
            endpoint=metadata.get('end_session_endpoint')
            if endpoint:
                query_data={'client_id':KEYCLOAK_CLIENT_ID}
                if KEYCLOAK_LOGOUT_REDIRECT_URI:
                    query_data['post_logout_redirect_uri']=KEYCLOAK_LOGOUT_REDIRECT_URI
                query=urlencode(query_data)
                return RedirectResponse(endpoint+'?'+query,303)
        except (httpx.HTTPError, ValueError, KeyError):
            pass
    return RedirectResponse('/signed-out',303)

@app.get('/signed-out')
def signed_out(request: Request):
    return layout('로그아웃','<section class="login card"><h1>로그아웃했습니다</h1><p>다시 이용하려면 로그인하세요.</p><a href="/login">로그인</a></section>',request)

def bar_chart(rows, empty_text):
    if not rows:
        return f'<p class="chart-empty">{escape(empty_text)}</p>'
    maximum = max(row['total'] for row in rows)
    return ''.join(
        f'<div class="bar-row"><div class="bar-label"><span>{escape(str(row["label"]))}</span><strong>{row["total"]}</strong></div>'
        f'<div class="bar-track"><span style="width:{round(row["total"] / maximum * 100)}%"></span></div></div>'
        for row in rows
    )

@app.get('/')
def home(request: Request):
    if not request.session.get('auth') or (keycloak_enabled() and request.session.get('method') != 'keycloak'): return RedirectResponse('/login',303)
    with connect() as db:
        scans = db.execute("SELECT count(*) FROM jobs WHERE kind IN ('scan','upload')").fetchone()[0]
        audits = db.execute("SELECT count(*) FROM jobs WHERE kind='audit'").fetchone()[0]
        running = db.execute("SELECT count(*) FROM jobs WHERE status IN ('queued','running')").fetchone()[0]
    current = latest_ip_status().values()
    hosts = sum(1 for it in current if it['ports'])
    ports = sum(len(it['ports']) for it in current)
    findings = sum(len(it['findings']) for it in current)
    unchecked = sum(1 for it in current if it['state'] == 'unchecked')
    def top(counter):
        return [{'label': k, 'total': v} for k, v in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[:8]]
    svc, nets = {}, {}
    for it in current:
        for r in it['ports']:
            label = r['detected'] if r['detected'] and r['detected'] not in ('skipped', 'not-run') else (r['service'] or '미식별')
            svc[label] = svc.get(label, 0) + 1
            nets[it['network']] = nets.get(it['network'], 0) + 1
    services, networks = top(svc), top(nets)
    body = f'''<div class="eyebrow">NETWORK INTELLIGENCE / OVERVIEW</div>
    <div class="titlebar"><div><h1>점검 대시보드</h1><p>누적 점검 결과를 한눈에 확인합니다.</p></div><div class="scanmark"><img src="/static/scan-icon.svg" width="65" height="65" alt=""></div></div>
    <div class="stats dashboard-stats"><div class="card stat"><span>스캔 / 점검 작업</span><strong>{scans} / {audits}</strong></div><div class="card stat"><span>열린 포트</span><strong>{ports}</strong></div><a class="card stat" href="/status"><span>발견한 IP</span><strong>{hosts}</strong>{f'<small class="muted">미점검 {unchecked}개</small>' if unchecked else ''}</a><a class="card stat" href="/status?state=finding"><span>점검 소견</span><strong>{findings}</strong></a></div>
    <div class="section-intro"><h2>결과 분석</h2><span>진행 중인 작업 {running}건 · IP별 최신 결과 기준</span></div>
    <div class="chart-grid"><section class="card chart-card"><div class="sectionhead"><h2>서비스 분포</h2><span>상위 8개</span></div><div class="chart-body">{bar_chart(services, '분석된 서비스가 없습니다. 새 스캔을 시작해 주세요.')}</div></section>
    <section class="card chart-card"><div class="sectionhead"><h2>대역별 포트 분포</h2><span>상위 8개</span></div><div class="chart-body">{bar_chart(networks, '분석된 대역이 없습니다. 새 스캔을 시작해 주세요.')}</div></section></div>'''
    return layout('대시보드', body, request)

def job_row_actions(j):
    return f'<a href="/jobs/{j["id"]}">보기</a>' + ('' if j['status'] in ACTIVE else f' · <a class=del href=/jobs/{j["id"]}/delete>삭제</a>')

@app.get('/scans')
def scans_page(request: Request):
    auth(request)
    with connect() as db:
        age = reap_stale_jobs(db)
        jobs = discovery_jobs(db)
        audits = {}
        for a in db.execute("SELECT id,source_job,status FROM jobs WHERE kind='audit' ORDER BY id").fetchall():
            audits[a['source_job']] = a  # 스캔마다 가장 최근 점검
    has_active = any(j['status'] in ACTIVE for j in jobs)
    def audit_cell(j):
        if is_combined(j): return '<span class="muted">함께 실행</span>'
        a = audits.get(j['id'])
        if a: return f'<a href="/jobs/{a["id"]}">#{a["id"]}</a> {status_badge(a["status"]).replace(" data-job-status", "")}'
        if scan_usable(j): return f'<a href="/audits/new?source={j["id"]}">점검 실행 →</a>'
        return '—'
    def result_cell(j):
        if j['status'] in ACTIVE: return progress_label(j)
        part = partial_info(j)
        extra = f'<br><span class="muted small">부분 결과 · 대역 {len(part["done"])}/{len(part["done"]) + len(part["remaining"])}</span>' if part else ''
        return f'IP {j["hosts"]} · 포트 {j["count"]}{extra}'
    rows = ''.join(f'<tr><td><a href="/jobs/{j["id"]}">#{j["id"]}</a></td><td class="mono" title="{escape(j["target"])}">{target_summary(j["target"]) if j["kind"] == "scan" else escape(j["target"])}</td><td>{kind_label(j)}</td><td>{status_badge(j["status"])}</td><td>{result_cell(j)}</td><td>{audit_cell(j)}</td><td>{fmt_time(j["created_at"])}</td><td>{fmt_duration(j["started_at"], j["finished_at"]) if j["started_at"] else "—"}</td><td class="rowact">{job_row_actions(j)}</td></tr>' for j in jobs)
    refresh = '<meta http-equiv="refresh" content="10">' if has_active else ''
    body = f'''{refresh}<div class="eyebrow">STEP 1 / ASSET SCAN</div><div class="titlebar"><div><h1>자산 스캔</h1><p>Nmap으로 살아 있는 IP와 열린 포트, 서비스를 식별합니다. 점검은 식별 결과를 바탕으로 <a href="/audits">모듈 점검</a>에서 따로 실행합니다. 최근 100건, 시각은 KST입니다.</p></div><a class="primary" href="/scans/new">새 스캔 →</a></div>{worker_banner(age, has_active)}
    <section class="card tablecard jobs-table"><div class="sectionhead"><h2>스캔 목록</h2><a href="/export">전체 CSV 내보내기 ↓</a></div><div class="scroll"><table><thead><tr><th>번호</th><th>대상</th><th>종류</th><th>상태</th><th>식별 결과</th><th>최근 점검</th><th>생성 시각</th><th>소요 시간</th><th></th></tr></thead><tbody>{rows or '<tr><td colspan="9" class="empty">아직 스캔이 없습니다. 새 스캔을 시작하세요.</td></tr>'}</tbody></table></div></section>'''
    return layout('자산 스캔', body, request)

@app.get('/scans/new')
def new_scan_page(request: Request):
    auth(request)
    allowed_v4 = escape(','.join(str(n) for n in allowed() if n.version == 4))
    body = f'''<div class="eyebrow">STEP 1 / NEW SCAN</div><h1>새 스캔</h1><p>스캔은 IP·포트·서비스 식별만 합니다. 점검 모듈은 스캔이 끝난 뒤 실행되며, 아래에서 바로 이어서 실행할 모듈을 고를 수 있습니다.</p>
    <div class="grid scan-grid"><section class="card"><h2>Nmap 스캔</h2><p>허용된 대역 안에서 Nmap 스캔을 시작합니다.</p><form action="/scan" method="post"><div class="field"><label for="scan-target">IP 주소 또는 CIDR 대역</label><textarea id="scan-target" class="target-input" name="target" rows="5" data-max="{MAX_TARGET_ADDRESSES}" data-allowed="{allowed_v4}" placeholder="192.168.1.0/24&#10;192.168.2.0/24&#10;10.0.0.5" required></textarea><p class="hint">여러 대역은 줄바꿈이나 쉼표로 구분합니다. 겹치는 대역은 합쳐지며 한 작업은 최대 {MAX_TARGET_ADDRESSES:,}개 주소입니다.</p></div><fieldset class="port-scope"><legend>스캔 포트</legend><label class="radio"><input type="radio" name="port_scope" value="top5000" checked><span><strong>주요 서비스 포트 5000개</strong><small>Nmap 빈도 상위 5000개 포트 (--top-ports 5000) · 권장</small></span></label><label class="radio"><input type="radio" name="port_scope" value="all"><span><strong>전체 포트 65535개</strong><small>1-65535 전체 (-p-) · 대역이 크면 수 시간 걸릴 수 있음</small></span></label></fieldset>
    <fieldset class="port-scope auto-audit"><legend>스캔 후 점검</legend><label class="check"><input type="checkbox" name="auto_audit" value="1" checked data-toggle-picker> 스캔이 끝나면 아래 모듈로 바로 점검</label>{module_picker()}<p class="hint">체크를 끄면 식별만 하고, 나중에 스캔 결과 화면이나 모듈 점검 메뉴에서 모듈을 골라 실행할 수 있습니다.</p></fieldset>
    <button class="primary">◎ 스캔 시작</button></form></section>
    <section class="card"><h2>XML 가져오기</h2><p>기존 Nmap XML을 업로드해 스캔 결과(IP·포트)로 등록합니다.</p><form action="/upload" method="post" enctype="multipart/form-data"><label>Nmap XML 파일<input type="file" name="file" accept=".xml,application/xml" required></label><label class="check"><input type="checkbox" name="auto_audit" value="1" checked> 가져온 뒤 기본 모듈로 바로 점검</label><button class="secondary">XML 가져오기</button></form></section></div>'''
    body += f'<script src="/static/targets.js?v={ASSET_VERSION}" defer></script><script src="/static/modules.js?v={ASSET_VERSION}" defer></script>'
    return layout('새 스캔', body, request, section='/scans')

@app.get('/jobs')
def jobs_page():
    # 예전 '점검 작업' 메뉴 주소
    return RedirectResponse('/scans', 303)

def discovery_config(port_scope, auto_checks=None, auto=False, compare_with=None):
    cfg = settings(); cfg.pop('ports', None)
    cfg.update(port_scope=port_scope, mode='discovery')
    if auto: cfg['auto_audit'] = {'checks': auto_checks, 'compare_with': compare_with}
    return cfg

@app.post('/scan')
async def scan(request: Request):
    auth(request)
    form = await request.form()
    target = validate_target(str(form.get('target', '')))
    port_scope = str(form.get('port_scope', 'top5000'))
    if port_scope not in PORT_SCOPES: raise HTTPException(400,'스캔 포트 범위 오류')
    auto = form.get('auto_audit') == '1'
    cfg = discovery_config(port_scope, parse_checks(form) if auto else None, auto)
    with connect() as db:
        cur=db.execute('INSERT INTO jobs(kind,target,status,config) VALUES (?,?,?,?)',('scan',target,'queued',json.dumps(cfg)))
        jid=cur.lastrowid
    return RedirectResponse(f'/jobs/{jid}',303)

@app.post('/upload')
async def upload(request: Request, file: UploadFile = File(...), auto_audit: str = Form('')):
    auth(request)
    if not file.filename.lower().endswith('.xml'): raise HTTPException(400,'XML 파일만 업로드할 수 있습니다')
    data=await file.read(20_000_001)
    if len(data)>20_000_000: raise HTTPException(413,'파일은 20 MB 이하로 제한됩니다')
    from defusedxml import ElementTree
    try:
        root=ElementTree.fromstring(data)
        if root.tag != 'nmaprun': raise ValueError()
    except Exception: raise HTTPException(400,'유효한 Nmap XML이 아닙니다')
    from nmap_audit import parse_nmap_xml
    import tempfile
    with tempfile.NamedTemporaryFile(dir=DATA_DIR, suffix='.xml') as temp:
        temp.write(data); temp.flush()
        records=parse_nmap_xml(Path(temp.name))
    if not records: raise HTTPException(400,'분석 가능한 호스트/포트가 없습니다')
    if any(not any(ipaddress.ip_address(r.ip) in n for n in allowed()) for r in records): raise HTTPException(400,'허용 대역 밖의 호스트가 포함되어 있습니다')
    cfg = discovery_config(None, None, auto_audit == '1'); cfg.pop('port_scope')
    with connect() as db:
        cur=db.execute('INSERT INTO jobs(kind,target,status,config) VALUES (?,?,?,?)',('upload',file.filename,'queued',json.dumps(cfg)))
        jid=cur.lastrowid
        folder=DATA_DIR/f'job-{jid}';folder.mkdir(exist_ok=True)
        path=folder/'upload.xml';path.write_bytes(data)
        db.execute('UPDATE jobs SET xml_path=? WHERE id=?',(str(path),jid))
    return RedirectResponse(f'/jobs/{jid}',303)

# ════════════════════════════════════════════════════════════════════
#  모듈 점검: 완료된 스캔의 IP·포트에 선택한 점검 모듈을 실행한다.
# ════════════════════════════════════════════════════════════════════
@app.get('/audits')
def audits_page(request: Request):
    auth(request)
    with connect() as db:
        age = reap_stale_jobs(db)
        jobs = db.execute("SELECT j.*, (SELECT count(DISTINCT ip) FROM results r WHERE r.job_id=j.id) AS hosts, (SELECT count(*) FROM results r WHERE r.job_id=j.id AND r.findings!='' AND r.detected NOT IN ('skipped','not-run')) AS flagged FROM jobs j WHERE kind='audit' ORDER BY id DESC LIMIT 100").fetchall()
    has_active = any(j['status'] in ACTIVE for j in jobs)
    def scope(j):
        cfg = job_config(j)
        ips = cfg.get('ips')
        return f'{len(ips)}개 IP' if ips else '전체 IP'
    rows = ''.join(f'<tr><td><a href="/jobs/{j["id"]}">#{j["id"]}</a></td><td><a href="/jobs/{j["source_job"]}">스캔 #{j["source_job"]}</a><div class="mono muted small" title="{escape(j["target"])}">{target_summary(j["target"])}</div></td><td>{checks_label(job_config(j))} · {scope(j)}{f" · 재점검 <a href=/jobs/{j['rerun_of']}>#{j['rerun_of']}</a>" if j["rerun_of"] else ""}</td><td>{status_badge(j["status"])}</td><td>{progress_label(j) if j["status"] in ACTIVE else f"IP {j['hosts']} · 소견 {j['flagged']}건"}</td><td>{fmt_time(j["created_at"])}</td><td>{fmt_duration(j["started_at"], j["finished_at"]) if j["started_at"] else "—"}</td><td class="rowact">{job_row_actions(j)}</td></tr>' for j in jobs)
    refresh = '<meta http-equiv="refresh" content="10">' if has_active else ''
    body = f'''{refresh}<div class="eyebrow">STEP 2 / MODULE AUDIT</div><div class="titlebar"><div><h1>모듈 점검</h1><p>완료된 스캔의 IP·포트에 선택한 점검 모듈을 실행합니다. Nmap을 다시 돌리지 않으므로 모듈을 바꿔 여러 번 실행할 수 있습니다.</p></div><a class="primary" href="/audits/new">새 점검 →</a></div>{worker_banner(age, has_active)}
    <section class="card tablecard jobs-table"><div class="sectionhead"><h2>점검 목록</h2></div><div class="scroll"><table><thead><tr><th>번호</th><th>스캔 결과</th><th>모듈 · 대상</th><th>상태</th><th>진행 / 결과</th><th>생성 시각</th><th>소요 시간</th><th></th></tr></thead><tbody>{rows or '<tr><td colspan="8" class="empty">아직 점검이 없습니다. 스캔이 끝나면 새 점검을 실행하세요.</td></tr>'}</tbody></table></div></section>'''
    return layout('모듈 점검', body, request)

def audit_form(sources, source_id=None, ips='', selected=None):
    if not sources:
        return '<div class="alert warn"><strong>스캔 결과 없음</strong> 완료된 스캔이 있어야 점검할 수 있습니다. <a href="/scans/new">새 스캔</a>을 먼저 실행하세요.</div>'
    opts = ''.join(f'<option value="{j["id"]}"{" selected" if j["id"] == source_id else ""}>#{j["id"]} · {escape(" · ".join(j["target"].split()[:3]))}{" 외" if len(j["target"].split()) > 3 else ""} · IP {j["hosts"]} / 포트 {j["count"]} · {fmt_time(j["finished_at"])}</option>' for j in sources)
    return f'''<form action="/audits" method="post"><div class="field"><label for="audit-source">점검할 스캔 결과</label><select id="audit-source" name="source" required>{opts}</select></div>
    <div class="field"><label for="audit-ips">대상 IP (선택)</label><textarea id="audit-ips" name="ips" rows="3" placeholder="비워 두면 스캔에서 찾은 IP 전체를 점검합니다&#10;10.0.0.5, 10.0.0.9">{escape(ips)}</textarea><p class="hint">일부 IP만 점검하려면 줄바꿈이나 쉼표로 구분해 입력하세요.</p></div>
    <fieldset class="port-scope"><legend>점검 모듈</legend>{module_picker(selected)}<p class="hint">모듈은 대상 포트·서비스가 맞을 때만 실행됩니다. 기본 선택은 <a href="/checks">점검 모듈</a> 화면의 켜기/끄기를 따릅니다.</p></fieldset>
    <fieldset class="port-scope"><legend>속도 옵션</legend><label class="check"><input type="checkbox" name="reuse_identify" value="1"> 저장된 식별 정보 재사용 (빠름)</label><p class="hint">이전 점검이 저장한 서비스 식별(종류·제목·TLS)을 그대로 쓰고 재프로빙을 건너뜁니다(웹 포트는 첫 페이지만 새로 받습니다). 기본계정·요청형 등 능동 모듈은 그대로 접속합니다. 최신성이 떨어질 수 있어 기본은 꺼짐이며, 식별을 새로 하려면 체크를 끄세요. (이전 점검이 없던 포트는 자동으로 새로 식별합니다.)</p></fieldset>
    <button class="primary">▶ 점검 시작</button></form><script src="/static/modules.js?v={ASSET_VERSION}" defer></script>'''

@app.get('/audits/new')
def new_audit_page(request: Request, source: int = 0):
    auth(request)
    with connect() as db:
        sources = discovery_jobs(db, completed_only=True)
    body = f'<div class="eyebrow">STEP 2 / NEW AUDIT</div><h1>새 점검</h1><p>스캔으로 식별한 포트에 서비스 확인 후 선택한 모듈을 실행합니다.</p><section class="card">{audit_form(sources, source or None)}</section>'
    return layout('새 점검', body, request, section='/audits')

def parse_ip_list(value):
    items = [x for x in re.split(r'[\s,]+', value or '') if x]
    out = []
    for item in dict.fromkeys(items):
        try: out.append(str(ipaddress.ip_address(item)))
        except ValueError: raise HTTPException(400, f'IP 형식이 아닙니다: {item[:60]}')
    return out

def create_audit(db, source, checks, ips=None, rerun_of=None, reuse_identify=False):
    cfg = settings(); cfg.pop('ports', None)
    cfg['checks'] = checks
    if ips: cfg['ips'] = ips
    if reuse_identify: cfg['reuse_identify'] = True
    cur = db.execute('INSERT INTO jobs(kind,target,status,config,source_job,rerun_of) VALUES (?,?,?,?,?,?)', ('audit', source['target'], 'queued', json.dumps(cfg), source['id'], rerun_of))
    return cur.lastrowid

def merged_checks(selections):
    """여러 점검의 모듈 선택을 합친다. None(사용 중인 모듈 전체)이 섞이면 지금 켜진 모듈로 바꿔 합친다."""
    if all(sel is None for sel in selections): return None
    enabled = [r['mf'].key for r in all_modules() if r['enabled'] and not r['errors']] if None in selections else []
    return sorted(set(enabled).union(*(sel for sel in selections if sel is not None)))

@app.post('/audits')
async def start_audit(request: Request):
    auth(request)
    form = await request.form()
    try: source_id = int(str(form.get('source', '')))
    except ValueError: raise HTTPException(400, '스캔 결과를 선택하세요')
    checks = parse_checks(form)
    ips = parse_ip_list(str(form.get('ips', '')))
    reuse_identify = form.get('reuse_identify') == '1'
    with connect() as db:
        source = db.execute('SELECT * FROM jobs WHERE id=?', (source_id,)).fetchone()
        if not source or not is_discovery(source): raise HTTPException(404, '스캔 결과가 없습니다')
        if not scan_usable(source): raise HTTPException(409, '완료된 스캔(또는 끝난 대역을 저장한 중단 스캔)만 점검할 수 있습니다')
        if ips:
            known = {r['ip'] for r in db.execute('SELECT DISTINCT ip FROM results WHERE job_id=?', (source_id,))}
            missing = [ip for ip in ips if ip not in known]
            if missing: raise HTTPException(400, f'스캔 #{source_id}에서 찾지 못한 IP입니다: {", ".join(missing[:5])}')
        jid = create_audit(db, source, checks, ips, reuse_identify=reuse_identify)
    return RedirectResponse(f'/jobs/{jid}', 303)

@app.post('/jobs/{jid}/cancel')
def cancel_job(jid:int, request: Request):
    auth(request)
    with connect() as db:
        job = db.execute('SELECT status FROM jobs WHERE id=?', (jid,)).fetchone()
        if not job: raise HTTPException(404)
        if job['status'] == 'queued':
            db.execute("UPDATE jobs SET status='cancelled',finished_at=CURRENT_TIMESTAMP,error='시작 전에 취소했습니다.' WHERE id=? AND status='queued'", (jid,))
        elif job['status'] == 'running':
            db.execute('UPDATE jobs SET cancel_requested=1 WHERE id=?', (jid,))
    return RedirectResponse(f'/jobs/{jid}', 303)

@app.get('/jobs/{jid}/delete')
def delete_job_confirm(jid:int, request: Request):
    auth(request)
    with connect() as db:
        job = db.execute('SELECT j.*, (SELECT count(*) FROM results r WHERE r.job_id=j.id) AS count FROM jobs j WHERE j.id=?', (jid,)).fetchone()
    if not job: raise HTTPException(404)
    if job['status'] in ACTIVE:
        body = f'<div class="eyebrow">AUDIT / JOB #{jid}</div><h1>삭제할 수 없습니다</h1><div class="alert warn"><strong>진행 중</strong> 진행 중인 점검은 삭제할 수 없습니다. 먼저 점검을 취소한 뒤 삭제하세요.</div><p><a class="secondary" href="/jobs/{jid}">← 작업으로</a></p>'
        return layout('삭제 불가', body, request)
    target = target_summary(job['target']) if job['kind'] == 'scan' else escape(job['target'])
    body = f'''<div class="eyebrow">AUDIT / JOB #{jid}</div><h1>점검 기록 삭제</h1>
    <section class="card"><p>아래 점검 작업과 그 결과 <strong>{job["count"]}건</strong>을 영구히 삭제합니다. 되돌릴 수 없습니다.</p>
    <div class="job-meta"><div><span>작업</span><strong>#{jid}</strong></div><div><span>대상</span><strong class="mono">{target}</strong></div><div><span>상태</span>{status_badge(job["status"])}</div><div><span>생성 시각</span><strong>{fmt_time(job["created_at"])}</strong></div></div>
    <div class="confirm-actions"><form method="post" action="/jobs/{jid}/delete"><button class="danger">삭제합니다</button></form><a class="secondary" href="/jobs/{jid}">취소</a></div></section>'''
    return layout(f'점검 #{jid} 삭제', body, request)

@app.post('/jobs/{jid}/delete')
def delete_job(jid:int, request: Request):
    auth(request)
    with connect() as db:
        job = db.execute('SELECT status,kind FROM jobs WHERE id=?', (jid,)).fetchone()
        if not job: raise HTTPException(404)
        if job['status'] in ACTIVE: raise HTTPException(409, '진행 중인 점검은 삭제할 수 없습니다. 먼저 취소하세요')
        db.execute('DELETE FROM results WHERE job_id=?', (jid,))
        db.execute('DELETE FROM host_timeouts WHERE job_id=?', (jid,))
        db.execute('DELETE FROM jobs WHERE id=?', (jid,))
    # 작업 폴더(스캔 XML, CSV, 로그) 정리
    import shutil
    folder = job_dir(jid)
    try:
        if folder.exists(): shutil.rmtree(folder)
    except OSError:
        pass
    return RedirectResponse('/audits' if job['kind'] == 'audit' else '/scans', 303)

@app.post('/jobs/{jid}/resume')
def resume_scan(jid:int, request: Request):
    """중단된 스캔의 남은 대역만 새 스캔으로 실행한다."""
    auth(request)
    with connect() as db:
        job = db.execute('SELECT * FROM jobs WHERE id=?', (jid,)).fetchone()
        if not job or job['kind'] != 'scan': raise HTTPException(404)
        if job['status'] in ACTIVE: raise HTTPException(409, '진행 중인 작업입니다')
        part = partial_info(job)
        if not part or not part['remaining']: raise HTTPException(400, '남은 대역이 없습니다')
        target = validate_target(' '.join(part['remaining']))
        cfg = discovery_config(job_config(job).get('port_scope') or 'top5000')
        cur = db.execute('INSERT INTO jobs(kind,target,status,config) VALUES (?,?,?,?)', ('scan', target, 'queued', json.dumps(cfg)))
    return RedirectResponse(f'/jobs/{cur.lastrowid}', 303)

@app.post('/jobs/{jid}/rerun')
async def rerun_job(jid:int, request: Request):
    auth(request)
    form = await request.form()
    reuse_identify = form.get('reuse_identify') == '1'
    with connect() as db:
        job = db.execute('SELECT * FROM jobs WHERE id=?', (jid,)).fetchone()
        if not job: raise HTTPException(404)
        if job['status'] in ACTIVE: raise HTTPException(409, '진행 중인 작업은 다시 실행할 수 없습니다')
        cfg = job_config(job)
        if job['kind'] == 'audit':
            # 같은 스캔 결과에 같은 모듈로 다시 점검한다(모듈 수정 후 확인 등). 결과는 이전 점검과 비교한다.
            source = db.execute('SELECT * FROM jobs WHERE id=?', (job['source_job'],)).fetchone()
            if not source: raise HTTPException(400, '원본 스캔이 삭제되어 다시 점검할 수 없습니다')
            new_id = create_audit(db, source, cfg.get('checks'), cfg.get('ips'), rerun_of=jid,
                                  reuse_identify=reuse_identify)
            return RedirectResponse(f'/jobs/{new_id}', 303)
        if job['kind'] == 'upload' and not (job['xml_path'] and Path(job['xml_path']).exists()):
            raise HTTPException(400, '원본 XML 파일이 없어 다시 실행할 수 없습니다')
        if job['kind'] == 'scan': validate_target(job['target'])
        # 조치 확인: 같은 대상을 다시 스캔하고, 그 스캔에 실행했던 모든 모듈로 이어서 점검해 소견을 비교한다.
        if is_combined(job):
            checks, compare = None, jid
        else:
            done = db.execute("SELECT id,config FROM jobs WHERE kind='audit' AND source_job=? AND status='completed' ORDER BY id DESC", (jid,)).fetchall()
            follow = cfg.get('auto_audit')
            checks = merged_checks([job_config(a).get('checks') for a in done]) if done else (follow or {}).get('checks')
            compare = done[0]['id'] if done else None
            auto = bool(done or follow)
        new_cfg = discovery_config(cfg.get('port_scope'), checks, is_combined(job) or auto, compare)
        if cfg.get('ports') and not cfg.get('port_scope'): new_cfg['ports'] = cfg['ports']
        if job['kind'] == 'upload': new_cfg.pop('port_scope', None)
        cur = db.execute('INSERT INTO jobs(kind,target,status,config,xml_path,rerun_of) VALUES (?,?,?,?,?,?)', (job['kind'], job['target'], 'queued', json.dumps(new_cfg), job['xml_path'], jid))
    return RedirectResponse(f'/jobs/{cur.lastrowid}', 303)

@app.get('/jobs/{jid}/log')
def job_log(jid:int, request: Request, offset:int=0):
    auth(request)
    with connect() as db:
        age = reap_stale_jobs(db)
        job = db.execute('SELECT * FROM jobs WHERE id=?', (jid,)).fetchone()
    if not job: raise HTTPException(404)
    text, new_offset, truncated = read_log(jid, max(offset, 0))
    return JSONResponse({
        'text': text, 'offset': new_offset, 'truncated': truncated,
        'status': job['status'], 'status_label': STATUS_LABEL.get(job['status'], job['status']),
        'active': job['status'] in ACTIVE, 'progress': progress_label(job),
        'cancel_requested': bool(job['cancel_requested']),
        'worker_ok': age is not None and age <= HEARTBEAT_STALE,
    }, headers={'Cache-Control': 'no-store'})

def finding_keys(rows):
    return {(r['ip'], r['port'], r['protocol']): r for r in rows if r['findings'] and r['detected'] not in ('skipped', 'not-run')}

@app.get('/jobs/{jid}')
def job_detail(jid:int, request: Request, network:str=''):
    auth(request)
    with connect() as db:
        age = reap_stale_jobs(db)
        job=db.execute('SELECT * FROM jobs WHERE id=?',(jid,)).fetchone()
        if not job: raise HTTPException(404)
        groups=db.execute('SELECT network,count(*) AS total FROM results WHERE job_id=? GROUP BY network ORDER BY network',(jid,)).fetchall()
        rows=db.execute('SELECT * FROM results WHERE job_id=? AND (?="" OR network=?) ORDER BY ip,port LIMIT 1000',(jid,network,network)).fetchall()
        hosts = db.execute('SELECT count(DISTINCT ip) FROM results WHERE job_id=?', (jid,)).fetchone()[0]
        compare = None
        if job['rerun_of'] and job['status'] not in ACTIVE and (job['kind'] == 'audit' or is_combined(job)):
            prev = db.execute('SELECT kind,source_job FROM jobs WHERE id=?', (job['rerun_of'],)).fetchone()
            if prev and prev['kind'] == 'audit' and prev['source_job'] != job['source_job']:
                # 재스캔 후 점검: 이전 스캔에 실행했던 모든 점검을 합친 소견과 비교한다.
                before = finding_keys(audited_findings(db, prev['source_job'], job['rerun_of']))
            else:
                before = finding_keys(db.execute('SELECT ip,port,protocol,detected,findings FROM results WHERE job_id=?', (job['rerun_of'],)).fetchall())
            after = finding_keys(db.execute('SELECT ip,port,protocol,detected,findings FROM results WHERE job_id=?', (jid,)).fetchall())
            compare = (before, after)
        discovery = is_discovery(job) and not is_combined(job)
        audits = db.execute("SELECT j.*, (SELECT count(*) FROM results r WHERE r.job_id=j.id AND r.findings!='' AND r.detected NOT IN ('skipped','not-run')) AS flagged FROM jobs j WHERE kind='audit' AND source_job=? ORDER BY id DESC", (jid,)).fetchall() if discovery else []
        source = db.execute('SELECT * FROM jobs WHERE id=?', (job['source_job'],)).fetchone() if job['kind'] == 'audit' else None
        slow = [r['ip'] for r in db.execute('SELECT ip FROM host_timeouts WHERE job_id=?', (jid,)).fetchall()]
    cfg = job_config(job)
    active = job['status'] in ACTIVE
    noun = '스캔' if discovery else '점검'
    links=''.join(f'<a class="chip{" active" if g["network"]==network else ""}" href="/jobs/{jid}?network={escape(g["network"])}">{escape(g["network"])} · {g["total"]}</a>' for g in groups)
    def change_cell(r):
        if not compare: return ''
        key = (r['ip'], r['port'], r['protocol'])
        if key in compare[1] and key not in compare[0]: return '<td><span class="change worse">새 소견</span></td>'
        if key in compare[1]: return '<td><span class="change same">남은 소견</span></td>'
        return '<td>—</td>'
    def product(r):
        raw = json.loads(r['raw'])
        return ' '.join(x for x in (raw.get('product'), raw.get('version'), raw.get('extrainfo') and f"({raw['extrainfo']})") if x) or '—'
    if discovery:
        items=''.join(f'<tr><td class="mono">{escape(r["ip"])}</td><td class="mono">{r["port"]}/{escape(r["protocol"] or "")}</td><td>{escape(r["state"] or "—")}</td><td><strong>{escape(r["service"] or "—")}</strong></td><td class="wrap">{escape(product(r))}</td></tr>' for r in rows)
        head = '<th>IP</th><th>포트</th><th>상태</th><th>Nmap 서비스</th><th>제품 / 버전</th>'
    else:
        items=''.join(f'<tr><td class="mono">{escape(r["ip"])}</td><td class="mono">{r["port"]}/{escape(r["protocol"] or "")}</td><td>{escape(r["service"] or "—")}</td><td><strong>{escape(r["detected"] or "—")}</strong></td><td class="wrap">{escape(r["findings"] or "—")}</td>{change_cell(r)}<td class="wrap">{escape(r["http_title"] or "—")}</td></tr>' for r in rows)
        head = f'<th>IP</th><th>포트</th><th>Nmap 서비스</th><th>추정 서비스</th><th>점검 소견</th>{"<th>변화</th>" if compare else ""}<th>웹 제목</th>'
    if active:
        label = '취소 요청됨' if job['cancel_requested'] else f'■ {noun} 취소'
        confirm_msg = escape(f'{noun}을 취소하시겠습니까? 진행 중인 {noun}이 중단되고, 이미 끝난 대역까지만 결과가 남습니다.')
        actions = f'<form method="post" action="/jobs/{jid}/cancel" data-confirm="{confirm_msg}"><button class="danger" {"disabled" if job["cancel_requested"] else ""}>{label}</button></form>'
    else:
        if discovery:
            rerun = '<button class="secondary" title="같은 대상을 다시 스캔하고, 이 스캔에 실행했던 모든 모듈로 이어서 점검해 조치 여부를 확인합니다">↻ 재스캔</button>'
            run = f'<a class="primary" href="/audits/new?source={jid}">▶ 모듈 점검</a>' if scan_usable(job) else ''
        else:
            rerun = '<button class="primary" title="같은 스캔 결과에 같은 모듈로 다시 점검합니다">↻ 재점검</button>'
            run = ''
        reuse_opt = ('<label class="check inline" title="저장된 식별 정보를 재사용해 재프로빙 없이 선택 모듈을 평가합니다(웹 포트는 첫 페이지만 새로 받고, 기본계정·요청형 등 능동 모듈은 접속). 조치 확인에는 끄세요."><input type="checkbox" name="reuse_identify" value="1"> 저장된 식별 재사용</label>' if job['kind'] == 'audit' else '')
        actions = f'<div class="titleactions">{run}<form method="post" action="/jobs/{jid}/rerun" class="rerunform">{reuse_opt}{rerun}</form><a class="ghostdanger" href="/jobs/{jid}/delete">기록 삭제</a></div>'
    alert = ''
    if job['error'] and not active:
        alert = f'<div class="alert {"warn" if job["status"]=="cancelled" else "error"}"><strong>{STATUS_LABEL.get(job["status"], job["status"])}</strong> {escape(job["error"])}</div>'
    if slow:
        slow.sort(key=ip_sort_key)
        limit = cfg.get('nmap_host_timeout_full' if cfg.get('port_scope') == 'all' else 'nmap_host_timeout_top')
        shown = ', '.join(escape(ip) for ip in slow[:30]) + (f' 외 {len(slow) - 30}개' if len(slow) > 30 else '')
        alert += f'<div class="alert warn"><strong>시간 초과 {len(slow)}개</strong> IP당 제한 시간{f"({int(limit)}분)" if limit else ""}을 넘어 결과 없이 건너뛴 IP입니다: <span class="mono">{shown}</span>. 설정에서 제한 시간을 늘린 뒤 IP 현황에서 다시 스캔할 수 있습니다.</div>'
    part = partial_info(job) if discovery and not active else None
    if part:
        total = len(part['done']) + len(part['remaining'])
        rest = part['remaining']
        resume = f'<form method="post" action="/jobs/{jid}/resume"><button class="secondary">남은 대역 이어서 스캔 →</button></form>' if rest and job['kind'] == 'scan' else ''
        shown = ' · '.join(escape(t) for t in rest[:20]) + (f' 외 {len(rest) - 20}개' if len(rest) > 20 else '')
        left = f' 남은 대역 {len(rest)}개: <span class="mono">{shown}</span>' if rest else ''
        alert += f'<div class="alert warn partial"><div><strong>부분 결과</strong> 대역 {total}개 중 {len(part["done"])}개가 끝나 그 결과를 저장했습니다. 끝난 대역은 모듈 점검과 IP 현황에 쓸 수 있습니다.{left}</div>{resume}</div>'
    if discovery and scan_usable(job) and not audits:
        alert += f'<div class="alert warn"><strong>미점검</strong> 이 스캔 결과는 아직 점검하지 않았습니다. <a href="/audits/new?source={jid}">모듈을 골라 점검 실행 →</a></div>'
    done_text = f"IP {hosts} · 포트 {sum(g['total'] for g in groups)}" if discovery else f"결과 {sum(g['total'] for g in groups)}건"
    extra = ''
    if job['kind'] == 'audit':
        src = f'<a href="/jobs/{source["id"]}">#{source["id"]}</a>' if source else f'#{job["source_job"]} (삭제됨)'
        extra = f'<div><span>스캔 결과</span><strong>{src}</strong></div><div><span>대상 IP</span><strong>{len(cfg["ips"]) if cfg.get("ips") else "전체"}</strong></div>'
    meta = f'''<div class="job-meta">
      <div><span>상태</span>{status_badge(job["status"])}</div>
      <div><span>종류</span><strong>{kind_label(job)}</strong></div>
      <div><span>진행</span><strong data-job-progress>{progress_label(job) if active else done_text}</strong></div>{extra}
      <div><span>생성 시각</span><strong>{fmt_time(job["created_at"])}</strong></div>
      <div><span>종료 시각</span><strong>{fmt_time(job["finished_at"])}</strong></div>
      <div><span>소요 시간</span><strong>{fmt_duration(job["started_at"], job["finished_at"]) if job["started_at"] else "—"}</strong></div></div>'''
    modules_card = ''
    if job['kind'] == 'audit':
        chosen = cfg.get('checks')
        names = {r['mf'].key: (r['meta'].get('name') or r['mf'].key, r['meta'].get('severity')) for r in all_modules()}
        if chosen is None:
            chips = '<span class="muted">이 작업은 실행 당시 사용 중이던 모듈 전체로 점검했습니다.</span>'
        else:
            chips = ''.join(f'<span class="modchip" title="{escape(k)}">{escape(str(names.get(k, (k,))[0]))}</span>' for k in chosen)
        modules_card = f'<section class="card"><div class="modcard-head"><h2>점검 모듈</h2><span class="muted">{checks_label(cfg)}</span></div><div class="modchips">{chips}</div></section>'
    elif discovery:
        follow = cfg.get('auto_audit')
        trs = ''.join(f'<tr><td><a href="/jobs/{a["id"]}">#{a["id"]}</a></td><td>{checks_label(job_config(a))}{" · " + str(len(job_config(a)["ips"])) + "개 IP" if job_config(a).get("ips") else ""}</td><td>{status_badge(a["status"]).replace(" data-job-status", "")}</td><td>{progress_label(a) if a["status"] in ACTIVE else str(a["flagged"]) + "건"}</td><td>{fmt_time(a["created_at"])}</td></tr>' for a in audits)
        waiting = '<p class="muted">스캔이 끝나면 선택한 모듈로 점검이 자동으로 이어집니다.</p>' if follow is not None and active else ''
        table = f'<div class="scroll"><table><thead><tr><th>점검</th><th>모듈 · 대상</th><th>상태</th><th>소견 포트</th><th>생성 시각</th></tr></thead><tbody>{trs}</tbody></table></div>' if trs else ''
        runlink = f'<a href="/audits/new?source={jid}">새 점검 →</a>' if scan_usable(job) else ''
        modules_card = f'<section class="card tablecard"><div class="sectionhead"><h2>이 스캔의 모듈 점검</h2>{runlink}</div>{waiting}{table or ("" if waiting else "<p class=empty>아직 점검이 없습니다.</p>")}</section>'
    compare_card = ''
    if compare:
        before, after = compare
        resolved = [before[k] for k in sorted(before.keys() - after.keys(), key=lambda k: (ipaddress.ip_address(k[0]), k[1]))]
        remain = len(before.keys() & after.keys()); new = len(after.keys() - before.keys())
        resolved_rows = ''.join(f'<tr><td class="mono">{escape(r["ip"])}</td><td class="mono">{r["port"]}/{escape(r["protocol"] or "")}</td><td><strong>{escape(r["detected"] or "—")}</strong></td><td class="wrap">{escape(r["findings"])}</td></tr>' for r in resolved[:300])
        resolved_table = f'<div class="scroll"><table><thead><tr><th>IP</th><th>포트</th><th>이전 추정 서비스</th><th>이전 소견</th></tr></thead><tbody>{resolved_rows}</tbody></table></div>' if resolved else ''
        compare_card = f'''<section class="card tablecard"><div class="sectionhead"><h2>조치 확인</h2><span class="muted">점검 <a href="/jobs/{job["rerun_of"]}">#{job["rerun_of"]}</a> 소견과 비교</span></div>
        <div class="compare-strip"><div><span>해소된 소견</span><strong class="good-text">{len(resolved)}</strong></div><div><span>남은 소견</span><strong class="bad-text">{remain}</strong></div><div><span>새 소견</span><strong class="warn-text">{new}</strong></div></div>{resolved_table}</section>'''
    log_text, log_offset, truncated = read_log(jid, 0)
    log_card = f'''<section class="card tablecard"><div class="sectionhead"><h2>실시간 로그</h2><span class="live{" on" if active else ""}">{"● LIVE · 2초마다 갱신" if active else f"{noun} 로그"}</span></div>
    <pre class="log-view" id="job-log" data-job-id="{jid}" data-offset="{log_offset}" data-active="{1 if active else 0}">{"… 앞부분 생략 …" + chr(10) if truncated else ""}{escape(log_text) or "아직 로그가 없습니다."}</pre></section>'''
    results_card = f'<section class="card tablecard"><div class="sectionhead"><h2>{"식별한 IP · 포트" if discovery else "대역별 결과"}</h2><span class="sectionlinks"><a href="/jobs/{jid}">전체 보기</a><a href="/jobs/{jid}/export">이 작업 CSV ↓</a></span></div><div class="chips">{links or ("결과를 기다리는 중입니다." if active else "결과가 없습니다.")}</div>{f"<div class=scroll><table><thead><tr>{head}</tr></thead><tbody>{items}</tbody></table></div>" if items else ""}</section>'
    script = f'<script src="/static/job.js?v={ASSET_VERSION}" defer></script>' if active else ''
    targets = escape(job["target"]).replace(" ", " · ")
    eyebrow = 'STEP 1 / SCAN' if discovery else 'STEP 2 / AUDIT' if job['kind'] == 'audit' else 'AUDIT / JOB'
    body=f'<div class="eyebrow">{eyebrow} #{jid}</div><div class="jobhead"><div class="jobhead-row"><h1>{noun} #{jid}</h1>{actions}</div><p class="mono target-list">{targets}</p></div>{worker_banner(age, active)}{alert}<div class="job-cards"><section class="card meta-card">{meta}</section>{compare_card}{modules_card}{log_card}{results_card}</div>{script}'
    return layout(f'{noun} #{jid}',body,request, section='/audits' if job['kind'] == 'audit' else '/scans')

@app.get('/settings')
def settings_page(request: Request):
    auth(request); cfg=settings()
    labels=dict(workers='IP당 동시 연결',audit_ip_parallel='동시 점검 IP 수',connect_timeout='연결 제한 시간 (초)',read_timeout='HTTP 응답 제한 시간 (초)',banner_wait='배너 대기 (초)',probe_wait='프로브 대기 (초)',silent_limit='IP별 무응답 생략 기준',subnet_skip='대역 생략 기준 (0=끔)',subnet_bits='대역 프리픽스 길이',dense_limit='밀집 대역 제외 기준 (0=끔)')
    ncfg={**DEFAULTS, **cfg}
    fields=''.join(f'<label>{label}<input name="{key}" value="{escape(str(ncfg[key]))}" required></label>' for key,label in labels.items())
    timing=''.join(f'<option value="{t}"{" selected" if int(ncfg["nmap_timing"])==t else ""}>{label}</option>' for t,label in ((3,'T3 보통 (Nmap 기본값)'),(4,'T4 빠름 (권장, 내부망)'),(5,'T5 매우 빠름 (누락 가능)')))
    nmap_fields=f'<label>동시 실행 Nmap 수 (대역 병렬)<input name="nmap_parallel" value="{int(ncfg["nmap_parallel"])}" required></label><label>Nmap 타이밍<select name="nmap_timing">{timing}</select></label><label>포트 재시도 횟수 (--max-retries)<input name="nmap_max_retries" value="{int(ncfg["nmap_max_retries"])}" required></label><label>IP당 제한 시간 · 주요 포트 5000개 (분)<input name="nmap_host_timeout_top" value="{int(ncfg["nmap_host_timeout_top"])}" required></label><label>IP당 제한 시간 · 전체 포트 (분)<input name="nmap_host_timeout_full" value="{int(ncfg["nmap_host_timeout_full"])}" required></label>'
    nmap_card=f'<h2>Nmap 스캔</h2><p class="hint">대역은 /24 단위로 나눠 여러 Nmap을 동시에 실행합니다. 호스트 탐색을 켜면 주요 TCP 포트 33개에 응답(열림·닫힘)이 없는 IP는 포트 스캔을 건너뜁니다. 모든 포트를 막은 장비까지 찾아야 하면 끄세요(-Pn, 느림). IP 한 대가 제한 시간(--host-timeout)을 넘기면 Nmap은 그 IP를 결과 없이 건너뛰고, 결과에는 “시간 초과”로 표시됩니다. 서비스 탐지까지 하면 정상 장비도 1-3분쯤 걸리므로 너무 짧게 잡지 마세요.</p><div class="formgrid">{nmap_fields}</div><label class="check"><input type="checkbox" name="nmap_host_discovery" {"checked" if ncfg["nmap_host_discovery"] else ""}> 호스트 탐색 후 응답한 IP만 포트 스캔</label>'
    body=f'<div class="eyebrow">CONFIGURATION</div><h1>점검 설정</h1><p>변경 사항은 이후 생성되는 작업부터 적용됩니다.</p><section class="card"><form method="post" action="/settings">{nmap_card}<h2 style="margin-top:28px">모듈 점검</h2><div class="formgrid">{fields}</div><label class="check"><input type="checkbox" name="open_only" {"checked" if cfg["open_only"] else ""}> 열린 포트만 서비스 분석</label><button class="primary">설정 저장</button></form></section><section class="card"><h2>허용 대역</h2><p>{escape(os.environ.get("ALLOWED_NETWORKS",""))}</p><small>허용 대역은 서버의 ALLOWED_NETWORKS 환경 변수에서 관리합니다.</small></section>{account_card(request)}'
    return layout('설정',body,request)

def account_card(request):
    method = request.session.get('method')
    user = escape(str(request.session.get('username', '')))
    if method != 'keycloak':
        return f'<section class="card"><h2>내 계정</h2><p>{user} (로컬 관리자 로그인)</p></section>'
    roles = request.session.get('roles', [])
    chips = ' '.join(f'<code>{escape(r)}</code>' for r in roles) or '없음'
    return (f'<section class="card"><h2>내 계정</h2><p>Keycloak 사용자 <b>{user}</b></p>'
            f'<p>로그인할 때 받은 역할: {chips}</p>'
            '<small>Keycloak에서 역할을 바꿨다면 로그아웃 후 다시 로그인해야 반영됩니다.</small></section>')

@app.post('/settings')
async def save_settings(request: Request):
    auth(request); form=await request.form(); cfg={}
    try:
        cfg['nmap_args']='-sT -sV'
        for key in ('workers','audit_ip_parallel','silent_limit','subnet_skip','subnet_bits','dense_limit'):
            cfg[key]=int(form[key])
        for key in ('connect_timeout','read_timeout','banner_wait','probe_wait'):
            cfg[key]=float(form[key])
        if not 1<=cfg['workers']<=50 or not 1<=cfg['audit_ip_parallel']<=50 or not 1<=cfg['subnet_bits']<=32 or any(cfg[k]<0 for k in ('silent_limit','subnet_skip','dense_limit')) or any(not .1<=cfg[k]<=30 for k in ('connect_timeout','read_timeout','banner_wait','probe_wait')): raise ValueError('설정 범위')
        cfg['open_only']='open_only' in form
        for key in ('nmap_parallel','nmap_timing','nmap_max_retries','nmap_host_timeout_top','nmap_host_timeout_full'):
            cfg[key]=int(form[key])
        if not all(1<=cfg[k]<=1440 for k in ('nmap_host_timeout_top','nmap_host_timeout_full')): raise ValueError('IP당 제한 시간은 1-1440분')
        if not 1<=cfg['nmap_parallel']<=16 or cfg['nmap_timing'] not in (3,4,5) or not 0<=cfg['nmap_max_retries']<=10: raise ValueError('Nmap 설정 범위 (동시 실행 1-16, 재시도 0-10)')
        cfg['nmap_host_discovery']='nmap_host_discovery' in form
    except (ValueError,KeyError) as e: raise HTTPException(400,f'설정 값이 잘못되었습니다: {e}')
    with connect() as db: db.execute('UPDATE settings SET value=? WHERE key=?',(json.dumps(cfg),'scan'))
    return RedirectResponse('/settings',303)

def export_rows(jid=None):
    with connect() as db:
        if jid is not None and not db.execute('SELECT 1 FROM jobs WHERE id=?',(jid,)).fetchone(): raise HTTPException(404)
        rows=db.execute('SELECT job_id,network,raw FROM results '+('WHERE job_id=? ' if jid is not None else '')+'ORDER BY job_id,ip,port', (jid,) if jid is not None else ()).fetchall()
    output=io.StringIO(); writer=csv.writer(output)
    from nmap_audit import OUTPUT_COLUMNS, excel_safe
    writer.writerow(['job_id','network']+OUTPUT_COLUMNS)
    for r in rows:
        raw=json.loads(r['raw']);writer.writerow([r['job_id'],r['network']]+[excel_safe(raw.get(k,'')) for k in OUTPUT_COLUMNS])
    return '\ufeff'+output.getvalue()

@app.get('/export')
def export_all(request: Request):
    auth(request)
    return StreamingResponse(iter([export_rows()]),media_type='text/csv; charset=utf-8',headers={'Content-Disposition':'attachment; filename="all-results.csv"'})

@app.get('/jobs/{jid}/export')
def export_job(jid:int,request:Request):
    auth(request)
    return StreamingResponse(iter([export_rows(jid)]),media_type='text/csv; charset=utf-8',headers={'Content-Disposition':f'attachment; filename="job-{jid}.csv"'})


# ════════════════════════════════════════════════════════════════════
#  IP 현황: IP마다 그 IP를 마지막으로 점검한 완료 작업의 결과를 보여 준다.
# ════════════════════════════════════════════════════════════════════
IP_STATE = {'finding': '소견 있음', 'open': '양호', 'unchecked': '미점검', 'timeout': '시간 초과', 'closed': '열린 포트 없음'}
STATUS_PAGE_SIZE = 200

def ip_sort_key(ip):
    try: return (0, ipaddress.ip_address(ip))
    except ValueError: return (1, ip)

def has_finding(row):
    return bool(row['findings']) and row['detected'] not in ('skipped', 'not-run')

FINDING_STATUSES = ('불량', '확인 필요', '정보')

def _parse_check_trace(row):
    """결과 행의 raw 안에 저장된 모듈별 소견을 꺼낸다. 없으면 None(과거 작업·비대상)."""
    raw = row['raw'] if 'raw' in row.keys() else None
    if not raw:
        return None
    try:
        ct = json.loads(raw).get('check_trace')
        return json.loads(ct) if ct else None
    except (ValueError, TypeError, AttributeError):
        return None

# 실제로 점검하지 못한 행. 이 행이 최신이어도 이전 점검의 소견을 가리지 않게 한다.
NOT_CHECKED = ('skipped', 'not-run', 'error')

def covers(newer, older):
    """새 점검들(newer: 모듈 키 집합 목록, None = 전체)이 과거 점검의 모듈(older)을 모두 다시 돌렸는지."""
    if None in newer: return True
    return older is not None and set(older) <= set().union(*newer)

def merge_audit_ports(ip, sources, by_job):
    """같은 스캔의 여러 점검(sources, 최신 우선)을 IP·포트·모듈 단위로 병합한다.
    포트의 식별 정보·식별 단계 소견은 실제로 점검한 가장 최신 행에서, 모듈 소견은 그 모듈을 마지막으로
    돌린 점검에서 가져온다(= 다른 모듈은 누적, 같은 모듈은 최신으로 갱신). 모듈 하나가 소견을 여러 건
    내면 모두 유지하고, 모듈이 오류로 끝난 점검은 판정으로 보지 않아 이전 결과를 남긴다."""
    merged = {}
    for src in sources:   # 최신 점검부터
        checks = job_config(src).get('checks')
        for r in by_job.get(src['id'], {}).get(ip, ()):
            key = (r['port'], r['protocol'] or '')
            m = merged.setdefault(key, {'first': r, 'base': None, 'modules': {}, 'legacy': [], 'ran': []})
            if r['detected'] in NOT_CHECKED:
                continue
            if m['first']['detected'] in NOT_CHECKED:
                m['first'] = r
            ct = _parse_check_trace(r)
            if ct is not None:
                if m['base'] is None:
                    m['base'] = ct.get('base') or []
                found = {}   # 이 점검의 모듈별 결과(한 모듈이 여러 건일 수 있다)
                for e in ct.get('modules') or ():
                    if e.get('id') and e.get('status') != '오류':
                        found.setdefault(e['id'], []).append(e)
                for cid, entries in found.items():
                    m['modules'].setdefault(cid, entries)
            elif r['findings'] and not covers(m['ran'], checks):
                # 모듈별 기록이 없는 과거 점검: 이후에 같은 모듈을 모두 다시 돌리지 않았으면 소견을 남긴다.
                m['legacy'].append(r['findings'])
            if r['detected'] != 'unreachable':
                m['ran'].append(checks)
    out = []
    for (port, proto), m in merged.items():
        first = m['first']
        if first['detected'] in NOT_CHECKED:   # 한 번도 점검하지 못한 포트: 생략 사유를 그대로
            msgs = [first['findings'] or '']
        else:
            msgs = list(m['base'] or ())
            msgs += [e['message'] for entries in m['modules'].values() for e in entries
                     if e.get('message') and e.get('status') in FINDING_STATUSES]
            for text in m['legacy']:
                msgs += text.split('; ')
        out.append(dict(ip=ip, network=first['network'], port=port, protocol=proto,
                        state=first['state'], service=first['service'], detected=first['detected'],
                        findings='; '.join(dict.fromkeys(filter(None, msgs))), http_title=first['http_title']))
    return sorted(out, key=lambda r: (r['port'], r['protocol'] or ''))

def audited_findings(db, scan_id, upto):
    """스캔 하나에 대해 upto 번까지 실행한 점검들을 모듈 단위로 합친 결과 행(재스캔 전후 비교용)."""
    sources = db.execute("SELECT id,config FROM jobs WHERE kind='audit' AND source_job=? AND status='completed' AND id<=? ORDER BY id DESC", (scan_id, upto)).fetchall()
    by_job, ips = {}, set()
    for src in sources:
        for r in db.execute('SELECT * FROM results WHERE job_id=?', (src['id'],)):
            by_job.setdefault(src['id'], {}).setdefault(r['ip'], []).append(r)
            ips.add(r['ip'])
    return [row for ip in ips for row in merge_audit_ports(ip, sources, by_job)]

def latest_ip_status():
    """IP별 최신 상태. 포트 목록은 그 IP를 마지막으로 스캔한 작업에서, 소견은 그 스캔을 점검한
    가장 최근 모듈 점검에서 가져온다. 스캔 작업은 대상 대역 안의 IP를 모두 '스캔함'으로 본다.
    그래서 마지막 스캔에서 열린 포트가 없어진 IP는 '열린 포트 없음', 아직 점검하지 않은 스캔은 '미점검'이다."""
    with connect() as db:
        # 중단됐어도 끝난 대역을 저장한 스캔(partial)은 그 대역만 '스캔함'으로 본다.
        jobs = db.execute(f"SELECT id,kind,target,config,source_job,finished_at,partial FROM jobs WHERE {USABLE_SQL} ORDER BY id DESC").fetchall()
        rows = db.execute(f"SELECT r.job_id,r.network,r.ip,r.port,r.protocol,r.state,r.service,r.detected,r.findings,r.http_title,r.raw FROM results r JOIN jobs j ON j.id=r.job_id WHERE {USABLE_SQL}").fetchall()
        timeouts = db.execute(f"SELECT t.job_id,t.ip,t.network FROM host_timeouts t JOIN jobs j ON j.id=t.job_id WHERE {USABLE_SQL}").fetchall()
    timed_out = {}  # 스캔 작업별 시간 초과 IP -> 대역
    for t in timeouts:
        timed_out.setdefault(t['job_id'], {})[t['ip']] = t['network']
    by_job = {}
    for r in rows:
        by_job.setdefault(r['job_id'], {}).setdefault(r['ip'], []).append(r)
    seen_ips = {r['ip'] for r in rows} | {t['ip'] for t in timeouts}
    scans = [j for j in jobs if j['kind'] in DISCOVERY_KINDS]
    audits_by_source = {}
    for j in jobs:  # 최신 점검부터
        if j['kind'] == 'audit': audits_by_source.setdefault(j['source_job'], []).append(j)
    job_nets = {}
    for j in scans:
        if j['kind'] == 'scan':
            nets = []
            part_info = partial_info(j)
            for part in (part_info['done'] if part_info else j['target'].split()):
                try: nets.append(ipaddress.ip_network(part, strict=False))
                except ValueError: pass
            job_nets[j['id']] = nets
    status = {}
    for ip in seen_ips:
        address = ipaddress.ip_address(ip)
        for j in scans:  # 최신 스캔부터
            found = by_job.get(j['id'], {}).get(ip)
            slow = ip in timed_out.get(j['id'], ())
            covered = found is not None or slow or any(address.version == n.version and address in n for n in job_nets.get(j['id'], ()))
            if not covered: continue
            audits = [a for a in audits_by_source.get(j['id'], ()) if ip in by_job.get(a['id'], {})]  # 최신 우선
            combined = j if is_combined(j) else None
            sources = audits + ([combined] if combined else [])
            if sources:   # 점검됨: 여러 점검을 모듈 단위로 병합
                ports = merge_audit_ports(ip, sources, by_job)
                findings = [r for r in ports if has_finding(r)]
                last = audits[0] if audits else combined
            else:         # 미점검: 스캔이 찾은 포트만 표시
                ports = sorted(found or [], key=lambda r: (r['port'], r['protocol'] or ''))
                findings = []
                last = j
            network = ports[0]['network'] if ports else timed_out[j['id']][ip] if slow else next((r['network'] for rs in by_job.values() for r in rs.get(ip, [])), '')
            state = 'timeout' if slow and not ports else 'closed' if not ports else 'unchecked' if not sources else 'finding' if findings else 'open'
            status[ip] = dict(ip=ip, network=network, ports=ports, findings=findings, state=state, job_id=last['id'], finished_at=last['finished_at'], scan_id=j['id'])
            break
    return status

def filter_status(items, network='', state='', service='', q=''):
    q = q.strip().lower()
    out = []
    for it in items:
        if network and it['network'] != network: continue
        if state and it['state'] != state: continue
        if service and not any((r['detected'] or '') == service for r in it['ports']): continue
        if q:
            text = ' '.join([it['ip']] + [f"{r['port']} {r['service'] or ''} {r['detected'] or ''} {r['findings'] or ''} {r['http_title'] or ''}" for r in it['ports']]).lower()
            if q not in text: continue
        out.append(it)
    return out

def port_chips(it):
    chips = []
    for r in it['ports'][:12]:
        cls = 'pchip warn' if has_finding(r) else 'pchip'
        title = escape(r['findings'] or r['http_title'] or r['service'] or '')
        chips.append(f'<span class="{cls}" title="{title}">{r["port"]}<small>{escape(r["detected"] or r["service"] or "?")}</small></span>')
    if len(it['ports']) > 12: chips.append(f'<span class="pchip more">+{len(it["ports"]) - 12}</span>')
    return ''.join(chips) or '<span class="muted">—</span>'

STATUS_FILTER_KEYS = ('state', 'network', 'service', 'q', 'sort')
STATUS_FILTER_COOKIE = 'scanscope_status_filter'
# 상태 정렬 순서: 조치가 필요한 것부터
STATE_ORDER = {k: i for i, k in enumerate(('finding', 'unchecked', 'timeout', 'open', 'closed'))}
STATUS_SORTS = {
    'ip': lambda it: ip_sort_key(it['ip']),
    'state': lambda it: (STATE_ORDER.get(it['state'], 9), ip_sort_key(it['ip'])),
    'ports': lambda it: (len(it['ports']), ip_sort_key(it['ip'])),
    'findings': lambda it: (len(it['findings']), ip_sort_key(it['ip'])),
    'time': lambda it: (it['finished_at'] or '', ip_sort_key(it['ip'])),
}

def sort_status(items, sort):
    """sort = 'ip' | '-ip' | 'state' | ... ('-'는 내림차순). 모르는 값은 IP 오름차순."""
    key = sort.lstrip('-')
    if key not in STATUS_SORTS: return sorted(items, key=STATUS_SORTS['ip']), 'ip'
    return sorted(items, key=STATUS_SORTS[key], reverse=sort.startswith('-')), sort

def status_query(**params):
    # state는 'all'이어도 남긴다. 빈 /status는 저장된 필터를 되살리므로 '전체 IP' 카드가 동작하려면 명시해야 한다.
    params = {k: v for k, v in params.items() if v and (k != 'sort' or v != 'ip')}
    return urlencode(params)

@app.get('/status')
def status_page(request: Request, network: str = '', state: str = '', service: str = '', q: str = '', sort: str = 'ip', page: int = 1):
    auth(request)
    params = request.query_params
    # 필터 없이 들어오면(메뉴, 작업 화면에서 돌아올 때, 재점검·삭제 후) 마지막으로 쓴 필터·검색·정렬을 되살린다.
    if not params.get('reset') and not any(k in params for k in STATUS_FILTER_KEYS):
        saved = parse_qs(request.cookies.get(STATUS_FILTER_COOKIE, ''))
        restored = {k: saved[k][0] for k in STATUS_FILTER_KEYS if saved.get(k)}
        if restored:
            extra = {k: v for k, v in params.items() if k not in STATUS_FILTER_KEYS}
            return RedirectResponse('/status?' + urlencode({**restored, **extra}), 303)
    if state not in IP_STATE: state = ''
    q = q.strip()[:100]
    allitems = list(latest_ip_status().values())
    counts = {k: sum(1 for it in allitems if it['state'] == k) for k in IP_STATE}
    networks = sorted({it['network'] for it in allitems if it['network']}, key=lambda n: ip_sort_key(n.split('/')[0]))
    services = sorted({r['detected'] for it in allitems for r in it['ports'] if r['detected'] and r['detected'] not in ('skipped', 'not-run')})
    if network not in networks: network = ''
    if service not in services: service = ''
    items, sort = sort_status(filter_status(allitems, network, state, service, q), sort)
    pages = max(1, (len(items) + STATUS_PAGE_SIZE - 1) // STATUS_PAGE_SIZE)
    page = min(max(page, 1), pages)
    shown = items[(page - 1) * STATUS_PAGE_SIZE: page * STATUS_PAGE_SIZE]
    filtered = bool(network or state or service or q)
    def link(**changes):
        cur = dict(state=state or 'all', network=network, service=service, q=q, sort=sort)
        cur.update(changes)
        return escape('/status?' + status_query(**cur))
    def opt(value, label, current):
        return f'<option value="{escape(value)}"{" selected" if value == current else ""} title="{escape(label)}">{escape(label)}</option>'
    filters = f'''<form class="filters" method="get" action="/status">
      <select name="state">{opt("", "전체 상태", state)}{"".join(opt(k, v, state) for k, v in IP_STATE.items())}</select>
      <select name="network">{opt("", "전체 대역", network)}{"".join(opt(n, n, network) for n in networks)}</select>
      <select name="service">{opt("", "전체 서비스", service)}{"".join(opt(s, s, service) for s in services)}</select>
      <input name="q" value="{escape(q)}" placeholder="IP, 포트, 소견, 웹 제목 검색"><input type="hidden" name="sort" value="{escape(sort)}">
      <button class="secondary">필터</button>{'<a class="reset" href="/status?reset=1">초기화</a>' if filtered or sort != 'ip' else ''}</form>'''
    tiles = [('all', '전체 IP', len(allitems), '')] + [(k, IP_STATE[k], counts[k], k) for k in ('finding', 'open', 'unchecked', 'timeout', 'closed')]
    stats = '<div class="stats status-stats">' + ''.join(
        f'<a class="card stat {cls}{" selected" if (state or "all") == key else ""}" href="{link(state=key)}"><span>{label}</span><strong>{n}</strong></a>'
        for key, label, n, cls in tiles) + '</div>'
    def th(key, label, cls=''):
        active = sort.lstrip('-') == key
        desc = sort.startswith('-')
        nxt = ('' if desc else '-') + key if active else key
        arrow = ('▼' if desc else '▲') if active else '↕'
        return f'<th class="{cls}"{" aria-sort=" + ("descending" if desc else "ascending") if active else ""}><a class="sortlink{" on" if active else ""}" href="{link(sort=nxt)}">{label}<span>{arrow}</span></a></th>'
    def findings_cell(it):
        if not it['findings']: return '<span class="muted">—</span>'
        lines = ''.join(f'<div class="fline" title="{escape(str(r["port"]) + " " + (r["findings"] or ""))}"><span class=mono>{r["port"]}</span> {escape(r["findings"])}</div>' for r in it['findings'][:3])
        more = len(it['findings']) - 3
        return lines + (f'<div class="muted small" title="{escape(chr(10).join(str(r["port"]) + " " + (r["findings"] or "") for r in it["findings"][3:]))}">외 {more}건</div>' if more > 0 else '')
    rows = ''.join(f'''<tr><td class="c"><input type="checkbox" name="ip" value="{escape(it["ip"])}" form="rescan-form" aria-label="{escape(it["ip"])} 선택"></td>
      <td class="c mono"><strong>{escape(it["ip"])}</strong></td><td class="c"><span class="ipstate {it["state"]}">{IP_STATE[it["state"]]}</span></td>
      <td class="c">{len(it["ports"])}</td><td class="ports">{port_chips(it)}</td>
      <td class="findings">{findings_cell(it)}</td>
      <td class="c nowrap"><a href="/jobs/{it["job_id"]}">#{it["job_id"]}</a><br><span class="muted">{fmt_time(it["finished_at"])}</span></td></tr>''' for it in shown)
    pager = ''
    if pages > 1:
        prev = f'<a href="{link(page=page - 1)}">← 이전</a>' if page > 1 else ''
        nxt = f'<a href="{link(page=page + 1)}">다음 →</a>' if page < pages else ''
        pager = f'<div class="pager">{prev}<span>{page} / {pages}</span>{nxt}</div>'
    rescan = f'''<form id="rescan-form" class="rescan-bar" method="post" action="/status/rescan"><span>선택한 IP 다시 점검</span>
      <button class="secondary" formaction="/status/audit" title="Nmap 없이 마지막 스캔 결과에 기본 모듈로 다시 점검합니다">▶ 모듈 점검만</button>
      <select name="port_scope"><option value="top5000">주요 포트 5000개</option><option value="all">전체 포트</option></select>
      <button class="primary" title="Nmap으로 다시 스캔한 뒤 기본 모듈로 이어서 점검합니다">↻ 재스캔 + 점검</button>
      <button class="danger" formaction="/status/delete" formnovalidate>선택 IP 기록 삭제</button></form>'''
    export_qs = status_query(state=state, network=network, service=service, q=q, sort=sort)
    body = f'''<div class="eyebrow">AUDIT / IP STATUS</div><div class="titlebar"><div><h1>IP 현황</h1><p>IP마다 가장 최근 스캔의 포트와 그 스캔을 점검한 최근 결과를 보여 줍니다. 아직 점검하지 않은 스캔의 IP는 '미점검', IP당 Nmap 제한 시간을 넘긴 IP는 '시간 초과', 열린 포트가 사라진 IP는 '열린 포트 없음'입니다.</p></div><a class="secondary" href="/status/export{escape("?" + export_qs) if export_qs else ""}">현황 CSV ↓</a></div>
    {stats}
    <section class="card tablecard"><div class="sectionhead"><h2>IP 목록</h2><span class="muted">{len(items)} / {len(allitems)}개 IP</span></div>{filters}
    {rescan if shown else ""}<div class="scroll"><table class="status-table"><colgroup><col class="w-check"><col class="w-ip"><col class="w-state"><col class="w-count"><col><col><col class="w-time"></colgroup>
    <thead><tr><th class="c"><input type="checkbox" id="check-all" aria-label="전체 선택"></th>{th("ip", "IP", "c")}{th("state", "상태", "c")}{th("ports", "포트", "c")}<th>열린 포트 / 추정 서비스</th>{th("findings", "점검 소견")}{th("time", "마지막 점검", "c")}</tr></thead>
    <tbody>{rows or f'<tr><td colspan="7" class="empty">{"조건에 맞는 IP가 없습니다." if allitems else "완료된 점검이 있어야 표시됩니다."}</td></tr>'}</tbody></table></div>{pager}</section>
    <script src="/static/status.js?v={ASSET_VERSION}" defer></script>'''
    response = layout('IP 현황', body, request)
    saved_qs = status_query(state=state, network=network, service=service, q=q, sort=sort)
    if saved_qs:
        response.set_cookie(STATUS_FILTER_COOKIE, saved_qs, path='/status', httponly=True, samesite='lax', secure=os.getenv('COOKIE_SECURE', '0') == '1', max_age=28800)
    else:
        response.delete_cookie(STATUS_FILTER_COOKIE, path='/status')
    return response

@app.post('/status/rescan')
async def status_rescan(request: Request):
    auth(request)
    form = await request.form()
    ips = [str(x) for x in form.getlist('ip')]
    scope = str(form.get('port_scope', 'top5000'))
    if not ips: raise HTTPException(400, '재점검할 IP를 선택하세요')
    if scope not in PORT_SCOPES: raise HTTPException(400, '스캔 포트 범위 오류')
    target = validate_target(' '.join(ips))
    cfg = discovery_config(scope, None, True)
    with connect() as db:
        cur = db.execute('INSERT INTO jobs(kind,target,status,config) VALUES (?,?,?,?)', ('scan', target, 'queued', json.dumps(cfg)))
    return RedirectResponse(f'/jobs/{cur.lastrowid}', 303)

@app.post('/status/audit')
async def status_audit(request: Request):
    """선택한 IP를 Nmap 없이, 각 IP의 마지막 스캔 결과에 기본 모듈로 다시 점검한다(스캔마다 점검 작업 1개)."""
    auth(request)
    form = await request.form()
    ips = parse_ip_list(' '.join(str(x) for x in form.getlist('ip')))
    if not ips: raise HTTPException(400, '점검할 IP를 선택하세요')
    current = latest_ip_status()
    by_scan = {}
    for ip in ips:
        it = current.get(ip)
        if it and it['ports']: by_scan.setdefault(it['scan_id'], []).append(ip)
    if not by_scan: raise HTTPException(400, '선택한 IP에 점검할 열린 포트가 없습니다')
    defaults = [r['mf'].key for r in all_modules() if r['enabled'] and not r['errors']]
    created = []
    with connect() as db:
        for scan_id, chosen in sorted(by_scan.items()):
            source = db.execute('SELECT * FROM jobs WHERE id=?', (scan_id,)).fetchone()
            created.append(create_audit(db, source, defaults, chosen))
    return RedirectResponse(f'/jobs/{created[0]}' if len(created) == 1 else '/audits', 303)

@app.post('/status/delete')
async def status_delete(request: Request):
    auth(request)
    form = await request.form()
    ips = [str(x) for x in form.getlist('ip')]
    # 중복 제거 + 유효한 IP만
    valid = []
    for ip in dict.fromkeys(ips):
        try:
            ipaddress.ip_address(ip); valid.append(ip)
        except ValueError:
            pass
    if not valid:
        raise HTTPException(400, '삭제할 IP를 선택하세요')
    placeholders = ','.join('?' * len(valid))
    if str(form.get('confirm', '')) == '1':
        with connect() as db:
            db.execute(f'DELETE FROM results WHERE ip IN ({placeholders})', valid)
            db.execute(f'DELETE FROM host_timeouts WHERE ip IN ({placeholders})', valid)
        return RedirectResponse('/status', 303)
    # 확인 화면
    with connect() as db:
        total = db.execute(f'SELECT count(*) FROM results WHERE ip IN ({placeholders})', valid).fetchone()[0]
        jobs = db.execute(f'SELECT count(DISTINCT job_id) FROM results WHERE ip IN ({placeholders})', valid).fetchone()[0]
    hidden = ''.join(f'<input type="hidden" name="ip" value="{escape(ip)}">' for ip in valid)
    chips = ''.join(f'<span class="pchip">{escape(ip)}</span>' for ip in valid[:50])
    more = f'<span class="pchip more">+{len(valid) - 50}</span>' if len(valid) > 50 else ''
    body = f'''<div class="eyebrow">AUDIT / IP STATUS</div><h1>선택 IP 기록 삭제</h1>
    <section class="card"><p>선택한 <strong>{len(valid)}개 IP</strong>의 점검 결과 <strong>{total}건</strong>을 모든 작업(작업 {jobs}개)에서 영구히 삭제합니다. 되돌릴 수 없습니다. 작업 자체는 남으며, 다시 점검하면 해당 IP가 현황에 다시 나타납니다.</p>
    <div class="ports" style="margin:16px 0">{chips}{more}</div>
    <div class="confirm-actions"><form method="post" action="/status/delete">{hidden}<input type="hidden" name="confirm" value="1"><button class="danger">삭제합니다</button></form><a class="secondary" href="/status">취소</a></div></section>'''
    return layout('선택 IP 기록 삭제', body, request)

@app.get('/status/export')
def status_export(request: Request, network: str = '', state: str = '', service: str = '', q: str = '', sort: str = 'ip'):
    auth(request)
    from nmap_audit import excel_safe
    items, _ = sort_status(filter_status(latest_ip_status().values(), network, state if state in IP_STATE else '', service, q), sort)
    output = io.StringIO(); writer = csv.writer(output)
    writer.writerow(['ip', 'ip_status', 'network', 'last_job', 'last_scanned_kst', 'port', 'protocol', 'nmap_service', 'detected', 'findings', 'http_title'])
    for it in items:
        base = [it['ip'], IP_STATE[it['state']], it['network'], it['job_id'], fmt_time(it['finished_at'])]
        for r in it['ports'] or [None]:
            extra = ['', '', '', '', '', ''] if r is None else [r['port'], r['protocol'], r['service'], r['detected'], r['findings'], r['http_title']]
            writer.writerow([excel_safe(v if v is not None else '') for v in base + extra])
    return StreamingResponse(iter(['﻿' + output.getvalue()]), media_type='text/csv; charset=utf-8', headers={'Content-Disposition': 'attachment; filename="ip-status.csv"'})

# 점검 모듈 관리 화면(목록·편집기·테스트·가이드)은 checks_web.py
register_check_routes(app, auth=auth, layout=layout, allowed=allowed, asset_version=lambda: ASSET_VERSION)
