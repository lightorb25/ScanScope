"""점검 모듈 관리 화면: 목록, 켜기/끄기, 웹 편집기(CodeMirror, 로컬 번들), 테스트 실행, 작성 가이드."""
import asyncio
import ipaddress
import json
import os
import re
import sys
from html import escape
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse

from db import CHECKS_DIR, disabled_checks, set_check_enabled, settings
from scanscope import checks as engine

APP_DIR = Path(__file__).resolve().parent
BUILTIN_DIR = APP_DIR / 'checks'
GUIDE = APP_DIR / 'docs' / 'checks.md'
CM_VERSION = '5.65.21'
CM_FILES = ('codemirror.js', 'codemirror.css', 'LICENSE')
# 모듈 편집은 서버에서 코드를 실행하는 것과 같다. 로컬 관리자 또는 이 Keycloak 역할만 허용한다.
CHECK_ADMIN_ROLE = os.environ.get('CHECK_ADMIN_ROLE', 'scanscope-admin')
CHECK_EDITOR = os.environ.get('CHECK_EDITOR', '1') != '0'
MAX_SOURCE = 200_000
TEST_TIMEOUT = 150
ORIGIN_LABEL = {'builtin': '기본', 'override': '기본 · 수정됨', 'user': '사용자'}
KIND_LABEL = {'yaml': 'YAML', 'python': 'Python'}
EXT = {'yaml': '.yaml', 'python': '.py'}

YAML_TEMPLATE = '''# 새 YAML 점검 모듈 — 작성 방법은 '작성 가이드'를 참고하세요.
id: tomcat-manager-exposed
name: Tomcat 관리자 페이지 노출
description: /manager/html 이 외부에 열려 있는지 확인
severity: high
order: 500
match:
  web: true                 # 웹 응답이 있는 포트에서만
request:                    # 같은 IP:포트로 요청 1건 더
  method: GET
  path: /manager/html
rules:                      # 위에서부터 처음 맞는 규칙 하나만 적용
  - when:
      status: [200, 401]
      title+body+auth: {regex: "Tomcat Web Application Manager|manager-gui|Tomcat Manager Application"}
    result: 불량
    message: "Tomcat 관리자 페이지 노출({url} → HTTP {status})"
  - when:
      status: [403, 404]
    result: 양호
    message: ""             # 빈 메시지 = 소견 남기지 않음
default:
  result: 확인 필요
  message: "Tomcat 관리자 페이지 확인 필요(HTTP {status})"
on_error: none              # 요청 실패 시 소견 없음
'''

PYTHON_TEMPLATE = '''# 새 Python 점검 모듈 — 작성 방법은 '작성 가이드'를 참고하세요.
from scanscope.checks import Check, Result


class RedisInfoExposed(Check):
    id = "redis-info-exposed"
    name = "Redis INFO 노출"
    description = "인증 없이 INFO 명령으로 서버 정보를 조회할 수 있는지"
    severity = "medium"
    order = 500
    detected = ["redis"]        # 실제 식별 서비스가 redis 인 포트에서만

    def run(self, target):
        data, err = self.send(target.ip, target.port, b"INFO server\\r\\n")
        if not data:
            return Result.unknown(f"Redis INFO 응답 없음({err or 'no response'})")
        if b"redis_version" in data:
            return Result.vulnerable("인증 없이 Redis INFO 조회 가능")
        return Result.safe("")    # 빈 메시지 = 소견 남기지 않음
'''


# ── 권한 ────────────────────────────────────────────────────────────
def is_check_admin(request: Request) -> bool:
    if not CHECK_EDITOR:
        return False
    if request.session.get('method') == 'local':
        return True
    return CHECK_ADMIN_ROLE in request.session.get('roles', [])


def same_origin(request: Request):
    origin = request.headers.get('origin')
    if origin and urlsplit(origin).netloc != request.headers.get('host'):
        raise HTTPException(403, '다른 사이트에서 온 요청입니다')


# ── 모듈 정보 ────────────────────────────────────────────────────────
def module_meta(kind: str, text: str):
    """코드를 실행하지 않고 메타데이터와 오류를 읽는다."""
    if kind == 'yaml':
        spec, errors = engine.parse_yaml(text)
        if spec is None:
            try:
                raw = engine.yaml.safe_load(text)
                spec = raw if isinstance(raw, dict) else {}
            except Exception:
                spec = {}
        meta = {k: spec.get(k) for k in ('id', 'name', 'description', 'severity', 'order')}
        match = spec.get('match') if isinstance(spec.get('match'), dict) else {}
        meta.update({k: match.get(k) for k in ('ports', 'exclude_ports', 'services', 'detected', 'web', 'tls')})
        meta['request'] = (spec.get('request') or {}).get('path') if isinstance(spec.get('request'), dict) else None
        return meta, errors
    return engine.python_meta(text)


def target_summary(meta: dict) -> str:
    parts = []
    if meta.get('takeover'):
        parts.append('포트 전담')
    if meta.get('ports'):
        parts.append('포트 ' + ', '.join(str(p) for p in engine._as_list(meta['ports'])))
    if meta.get('exclude_ports'):
        parts.append('제외 ' + ', '.join(str(p) for p in engine._as_list(meta['exclude_ports'])))
    if meta.get('detected'):
        parts.append('서비스 ' + ', '.join(str(p) for p in engine._as_list(meta['detected'])))
    if meta.get('services'):
        parts.append('Nmap ' + ', '.join(str(p) for p in engine._as_list(meta['services'])))
    if meta.get('web') is True:
        parts.append('웹 응답')
    if meta.get('tls') is True:
        parts.append('TLS')
    elif meta.get('tls') is False:
        parts.append('평문')
    if meta.get('request'):
        parts.append('요청 ' + str(meta['request']))
    return ' · '.join(parts) or '모든 TCP 포트'


def all_modules():
    disabled = disabled_checks()
    rows = []
    for mf in engine.discover(BUILTIN_DIR, CHECKS_DIR):
        try:
            text = mf.read()
        except OSError as e:
            text, meta, errors = '', {}, [str(e)]
        else:
            meta, errors = module_meta(mf.kind, text)
        rows.append(dict(mf=mf, text=text, meta=meta, errors=errors, enabled=mf.key not in disabled))
    rows.sort(key=lambda r: (r['meta'].get('order') if isinstance(r['meta'].get('order'), int) else 500, r['mf'].key))
    return rows


def find_module(key: str):
    for mf in engine.discover(BUILTIN_DIR, CHECKS_DIR):
        if mf.key == key:
            return mf
    return None


def severity_badge(sev) -> str:
    sev = sev if sev in engine.SEVERITIES else 'info'
    return f'<span class="sev sev-{sev}">{engine.SEVERITY_LABELS[sev]}</span>'


def write_atomic(path: Path, text: str):
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_text(text, encoding='utf-8')
    os.replace(tmp, path)


# ── 아주 작은 마크다운 렌더러(가이드 문서용) ──────────────────────────
def _inline(text: str) -> str:
    out = []
    for i, part in enumerate(re.split(r'`([^`]*)`', text)):
        if i % 2:
            out.append(f'<code>{escape(part)}</code>')
        else:
            part = escape(part)
            part = re.sub(r'\*\*(.+?)\*\*', r'<strong>\1</strong>', part)
            part = re.sub(r'\[([^\]]+)\]\(([^)\s]+)\)', r'<a href="\2">\1</a>', part)
            out.append(part)
    return ''.join(out)


def render_markdown(md: str) -> str:
    lines, html, i = md.splitlines(), [], 0
    while i < len(lines):
        line = lines[i]
        if line.startswith('```'):
            block = []
            i += 1
            while i < len(lines) and not lines[i].startswith('```'):
                block.append(lines[i])
                i += 1
            html.append(f'<pre class="code">{escape(chr(10).join(block))}</pre>')
            i += 1
            continue
        m = re.match(r'(#{1,4})\s+(.*)', line)
        if m:
            level = min(len(m.group(1)) + 1, 4)
            html.append(f'<h{level}>{_inline(m.group(2))}</h{level}>')
            i += 1
            continue
        if line.startswith('|'):
            rows = []
            while i < len(lines) and lines[i].startswith('|'):
                cells = [c.strip().replace('\\|', '|') for c in re.split(r'(?<!\\)\|', lines[i].strip())[1:-1]]
                if not all(re.fullmatch(r':?-{3,}:?', c) for c in cells):
                    rows.append(cells)
                i += 1
            head, body = rows[0], rows[1:]
            html.append('<div class="scroll"><table><thead><tr>' + ''.join(f'<th>{_inline(c)}</th>' for c in head) + '</tr></thead><tbody>'
                        + ''.join('<tr>' + ''.join(f'<td>{_inline(c)}</td>' for c in r) + '</tr>' for r in body) + '</tbody></table></div>')
            continue
        if re.match(r'(- |\d+\. )', line):
            tag = 'ol' if line[0].isdigit() else 'ul'
            items = []
            while i < len(lines) and re.match(r'(- |\d+\. )', lines[i]):
                items.append(re.sub(r'^(- |\d+\. )', '', lines[i]))
                i += 1
            html.append(f'<{tag}>' + ''.join(f'<li>{_inline(x)}</li>' for x in items) + f'</{tag}>')
            continue
        if not line.strip():
            i += 1
            continue
        para = []
        while i < len(lines) and lines[i].strip() and not re.match(r'(```|#|\||- |\d+\. )', lines[i]):
            para.append(lines[i])
            i += 1
        html.append(f'<p>{_inline(" ".join(para))}</p>')
    return ''.join(html)


# ── 라우트 ───────────────────────────────────────────────────────────
def register_check_routes(app, auth, layout, allowed, asset_version):

    def script_tags():
        v = asset_version()
        return (f'<link rel="stylesheet" href="/static/vendor/codemirror/codemirror.css?v={CM_VERSION}">'
                f'<script src="/static/vendor/codemirror/codemirror.js?v={CM_VERSION}" defer></script>'
                f'<script src="/static/checks.js?v={v}" defer></script>')

    def require_admin(request):
        auth(request)
        if not is_check_admin(request):
            raise HTTPException(403, f'점검 모듈 편집 권한이 없습니다 (Keycloak 역할 {CHECK_ADMIN_ROLE} 필요)')
        same_origin(request)

    @app.get('/static/vendor/codemirror/{filename}')
    def codemirror_file(filename: str):
        if filename not in CM_FILES:
            raise HTTPException(404)
        media = 'text/plain; charset=utf-8' if filename == 'LICENSE' else None
        return FileResponse(APP_DIR / 'static' / 'vendor' / 'codemirror' / filename, media_type=media,
                            headers={'Cache-Control': 'public, max-age=86400'})

    @app.get('/checks')
    def checks_page(request: Request):
        auth(request)
        admin = is_check_admin(request)
        rows = all_modules()
        trs = []
        for r in rows:
            mf, meta = r['mf'], r['meta']
            key = escape(mf.key)
            toggle = (f'<form method="post" action="/checks/{key}/toggle"><button class="switch {"on" if r["enabled"] else ""}" '
                      f'title="{"끄기" if r["enabled"] else "켜기"}" aria-label="{"사용 중" if r["enabled"] else "꺼짐"}"><span></span></button></form>'
                      if admin else f'<span class="switch {"on" if r["enabled"] else ""} static"><span></span></span>')
            desc = f'<div class="small">{escape(str(meta["description"]))}</div>' if meta.get('description') else ''
            err = f'<div class="error small">⚠ {escape(r["errors"][0])}</div>' if r['errors'] else ''
            trs.append(
                f'<tr class="{"" if r["enabled"] else "off"}"><td>{toggle}</td>'
                f'<td><a class="modname" href="/checks/{key}">{escape(str(meta.get("name") or mf.key))}</a>'
                f'<div class="mono muted small">{key}</div>'
                f'{desc}{err}</td>'
                f'<td><span class="kind kind-{mf.kind}">{KIND_LABEL[mf.kind]}</span></td>'
                f'<td>{severity_badge(meta.get("severity"))}</td>'
                f'<td class="small">{escape(target_summary(meta))}</td>'
                f'<td class="small">{ORIGIN_LABEL[mf.origin]}</td>'
                f'<td class="mono small">{escape(str(meta.get("order", 500)))}</td></tr>')
        enabled = sum(r['enabled'] for r in rows)
        actions = ('<div class="modactions"><a class="primary btnlink" href="/checks/new?kind=yaml">+ 새 YAML 모듈</a>'
                   '<a class="secondary btnlink" href="/checks/new?kind=python">+ 새 Python 모듈</a>'
                   '<a class="btnlink ghost" href="/checks/guide">작성 가이드</a></div>') if admin else \
                  '<div class="modactions"><a class="btnlink ghost" href="/checks/guide">작성 가이드</a></div>'
        my_roles = ', '.join(request.session.get('roles', [])) or '없음'
        note = '' if admin else (f'<p class="notice">읽기 전용입니다. 모듈을 만들거나 고치려면 Keycloak 역할 <code>{escape(CHECK_ADMIN_ROLE)}</code>(렐름 역할 또는 클라이언트 역할)이 필요합니다. '
                                 f'현재 로그인에 들어 있는 역할: <code>{escape(my_roles)}</code>. 역할을 준 뒤에는 로그아웃 후 다시 로그인하세요.</p>'
                                 if CHECK_EDITOR else '<p class="notice">이 서버는 모듈 편집이 꺼져 있습니다(<code>CHECK_EDITOR=0</code>).</p>')
        body = (f'<div class="eyebrow">CHECK MODULES</div><div class="titlebar"><div><h1>점검 모듈</h1>'
                f'<p>모듈 점검을 실행할 때 고른 모듈만 포트마다 순서대로 실행해 소견을 남깁니다. 켜 둔 모듈({enabled}개 / 전체 {len(rows)}개)은 점검 화면에서 기본으로 선택됩니다. '
                f'변경은 다음에 시작하는 점검부터 적용됩니다.</p></div>{actions}</div>{note}'
                f'<section class="card tablecard"><div class="scroll"><table class="modtable"><thead><tr><th>기본 선택</th><th>모듈</th><th>형식</th><th>심각도</th><th>대상</th><th>출처</th><th>순서</th></tr></thead>'
                f'<tbody>{"".join(trs)}</tbody></table></div></section>')
        return layout('점검 모듈', body, request)

    @app.get('/checks/guide')
    def checks_guide(request: Request):
        auth(request)
        text = GUIDE.read_text(encoding='utf-8') if GUIDE.exists() else '# 가이드 문서가 없습니다'
        text = re.sub(r'^# .*\n', '', text, count=1)
        body = (f'<div class="eyebrow">CHECK MODULES / GUIDE</div><div class="titlebar"><h1>점검 모듈 작성 가이드</h1>'
                f'<a class="btnlink ghost" href="/checks">← 모듈 목록</a></div><section class="card guide">{render_markdown(text)}</section>')
        return layout('작성 가이드', body, request)

    def editor_page(request, *, key, kind, text, origin, is_new, enabled=True, errors=()):
        admin = is_check_admin(request)
        meta, _ = module_meta(kind, text)
        title = '새 모듈' if is_new else str(meta.get('name') or key)
        info = [f'<span class="kind kind-{kind}">{KIND_LABEL[kind]}</span>']
        if not is_new:
            info.append(f'<span class="mono">{escape(key)}</span>')
            info.append(f'<span>{ORIGIN_LABEL[origin]}</span>')
            info.append(f'<span>{"사용 중" if enabled else "꺼짐"}</span>')
        danger = ''
        if admin and not is_new and origin in ('user', 'override'):
            label = '모듈 삭제' if origin == 'user' else '기본값으로 되돌리기'
            danger = f'<a class="btnlink danger" href="/checks/{escape(key)}/remove">{label}</a>'
        hint = ('기본 모듈을 고쳐 저장하면 수정본이 따로 저장되고, 언제든 기본값으로 되돌릴 수 있습니다.'
                if origin == 'builtin' and not is_new else '')
        readonly = '' if admin else ' data-readonly="1"'
        toolbar = ('<div class="edtoolbar"><button class="primary" id="save-btn" type="button">저장</button>'
                   '<button class="secondary" id="validate-btn" type="button">검사</button>'
                   '<span id="ed-status" class="muted small">Ctrl+S 저장 · Ctrl+/ 주석</span></div>') if admin else \
                  '<div class="edtoolbar"><span class="muted small">읽기 전용</span></div>'
        test = ''
        if admin:
            test = ('<section class="card testcard"><h2>테스트 실행</h2><p class="small">편집 중인 내용(저장 전이어도 됨)만으로 한 포트를 실제 점검합니다. 허용 대역 안의 IP만 가능합니다.</p>'
                    '<div class="testform"><label>IP<input id="t-ip" placeholder="IP 주소" autocomplete="off"></label>'
                    '<label>포트<input id="t-port" placeholder="8080" inputmode="numeric" autocomplete="off"></label>'
                    '<label>Nmap 서비스(선택)<input id="t-service" placeholder="http" autocomplete="off"></label>'
                    '<button class="primary" id="test-btn" type="button">테스트 실행</button></div>'
                    '<div id="test-out" class="testout" hidden></div></section>')
        err_html = ''.join(f'<li>{escape(e)}</li>' for e in errors)
        body = (f'<div class="eyebrow">CHECK MODULES / {"NEW" if is_new else "EDIT"}</div>'
                f'<div class="titlebar"><div><h1>{escape(title)}</h1><div class="modinfo">{"".join(info)}</div></div>'
                f'<div class="modactions">{danger}<a class="btnlink ghost" href="/checks/guide" target="_blank">작성 가이드 ↗</a><a class="btnlink ghost" href="/checks">← 목록</a></div></div>'
                f'{f"<p class=notice>{hint}</p>" if hint else ""}'
                f'<section class="card editorcard">{toolbar}<ul id="ed-errors" class="ederrors"{"" if errors else " hidden"}>{err_html}</ul>'
                f'<textarea id="source" spellcheck="false" data-kind="{kind}" data-key="{escape(key)}" data-new="{1 if is_new else 0}"{readonly}>{escape(text)}</textarea></section>'
                f'{test}{script_tags()}')
        return layout(title, body, request)

    @app.get('/checks/new')
    def checks_new(request: Request, kind: str = 'yaml'):
        auth(request)
        if not is_check_admin(request):
            raise HTTPException(403, '점검 모듈 편집 권한이 없습니다')
        if kind not in EXT:
            raise HTTPException(404)
        return editor_page(request, key='', kind=kind, origin='user', is_new=True,
                           text=YAML_TEMPLATE if kind == 'yaml' else PYTHON_TEMPLATE)

    @app.get('/checks/{key}')
    def checks_edit(key: str, request: Request):
        auth(request)
        mf = find_module(key)
        if mf is None:
            raise HTTPException(404, '모듈이 없습니다')
        text = mf.read()
        _, errors = module_meta(mf.kind, text)
        return editor_page(request, key=mf.key, kind=mf.kind, text=text, origin=mf.origin, is_new=False,
                           enabled=mf.key not in disabled_checks(), errors=errors)

    async def read_payload(request):
        try:
            data = await request.json()
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise HTTPException(400, 'JSON 요청이 아닙니다')
        kind, source = data.get('kind'), data.get('source')
        if kind not in EXT or not isinstance(source, str):
            raise HTTPException(400, '잘못된 요청입니다')
        if len(source.encode('utf-8')) > MAX_SOURCE:
            raise HTTPException(400, '모듈이 너무 큽니다 (최대 200 KB)')
        return data, kind, source

    @app.post('/checks/validate')
    async def checks_validate(request: Request):
        auth(request)
        same_origin(request)
        _, kind, source = await read_payload(request)
        meta, errors = module_meta(kind, source)
        return JSONResponse({'ok': not errors, 'errors': errors, 'id': meta.get('id')})

    @app.post('/checks/save')
    async def checks_save(request: Request):
        require_admin(request)
        data, kind, source = await read_payload(request)
        meta, errors = module_meta(kind, source)
        if errors:
            return JSONResponse({'ok': False, 'errors': errors})
        key, original = meta['id'], str(data.get('original_key') or '')
        existing = {mf.key: mf for mf in engine.discover(BUILTIN_DIR, CHECKS_DIR)}
        if original:
            mf = existing.get(original)
            if mf is None:
                return JSONResponse({'ok': False, 'errors': ['원래 모듈을 찾을 수 없습니다. 목록에서 다시 여세요.']})
            if key != original:
                return JSONResponse({'ok': False, 'errors': [f'id 는 바꿀 수 없습니다(원래 {original}). 다른 id 로 만들려면 새 모듈로 만드세요.']})
            if mf.kind != kind:
                return JSONResponse({'ok': False, 'errors': ['모듈 형식(YAML/Python)은 바꿀 수 없습니다.']})
        elif key in existing:
            return JSONResponse({'ok': False, 'errors': [f'같은 id 의 모듈 {key} 이(가) 이미 있습니다. id 를 바꾸세요.']})
        for other in CHECKS_DIR.glob(f'{key}.*'):   # 같은 키의 다른 확장자 파일 정리
            if other.suffix.lower() in engine.MODULE_EXTS and other.suffix != EXT[kind]:
                other.unlink()
        write_atomic(CHECKS_DIR / f'{key}{EXT[kind]}', source.replace('\r\n', '\n'))
        return JSONResponse({'ok': True, 'key': key, 'url': f'/checks/{key}'})

    @app.post('/checks/test')
    async def checks_test(request: Request):
        require_admin(request)
        data, kind, source = await read_payload(request)
        meta, errors = module_meta(kind, source)
        if errors:
            return JSONResponse({'ok': False, 'error': '모듈에 오류가 있어 실행하지 않았습니다.', 'errors': errors})
        try:
            ip = ipaddress.ip_address(str(data.get('ip', '')).strip())
            port = int(data.get('port'))
        except (ValueError, TypeError):
            return JSONResponse({'ok': False, 'error': 'IP 와 포트(1-65535)를 확인하세요.'})
        if not 1 <= port <= 65535:
            return JSONResponse({'ok': False, 'error': '포트는 1-65535 사이여야 합니다.'})
        if not any(ip in net for net in allowed()):
            return JSONResponse({'ok': False, 'error': f'{ip} 은(는) 허용 대역(ALLOWED_NETWORKS) 밖입니다.'})
        service = re.sub(r'[^A-Za-z0-9_./-]', '', str(data.get('service', '')))[:40]
        cfg = settings()
        probe_cfg = {k: cfg[k] for k in ('connect_timeout', 'read_timeout', 'banner_wait', 'probe_wait') if k in cfg}
        probe_cfg['credential_check'] = os.environ.get('CREDENTIAL_CHECK', '1') != '0'
        req = json.dumps({'kind': kind, 'key': meta['id'], 'source': source, 'ip': str(ip), 'port': port,
                          'service': service, 'cfg': probe_cfg})
        proc = await asyncio.create_subprocess_exec(
            sys.executable, '-m', 'scanscope.check_test', cwd=str(APP_DIR),
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        try:
            out, err = await asyncio.wait_for(proc.communicate(req.encode()), TEST_TIMEOUT)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            return JSONResponse({'ok': False, 'error': f'{TEST_TIMEOUT}초 안에 끝나지 않아 중단했습니다.'})
        try:
            return JSONResponse(json.loads(out.decode('utf-8').strip().splitlines()[-1]))
        except (ValueError, IndexError):
            return JSONResponse({'ok': False, 'error': '테스트 실행 실패', 'stderr': err.decode('utf-8', 'replace')[-3000:]})

    @app.post('/checks/{key}/toggle')
    def checks_toggle(key: str, request: Request):
        require_admin(request)
        if find_module(key) is None:
            raise HTTPException(404)
        set_check_enabled(key, key in disabled_checks())
        return RedirectResponse('/checks', 303)

    @app.get('/checks/{key}/remove')
    def checks_remove_confirm(key: str, request: Request):
        require_admin(request)
        mf = find_module(key)
        if mf is None or mf.origin == 'builtin':
            raise HTTPException(404)
        if mf.origin == 'user':
            title, text, btn = '모듈 삭제', f'사용자 모듈 <span class="mono">{escape(key)}</span> 파일을 삭제합니다. 되돌릴 수 없습니다.', '삭제'
        else:
            title, text, btn = '기본값으로 되돌리기', f'<span class="mono">{escape(key)}</span> 의 수정본을 지우고 기본 모듈로 되돌립니다. 수정한 내용은 사라집니다.', '되돌리기'
        body = (f'<div class="eyebrow">CHECK MODULES</div><section class="card"><h1>{title}</h1><p>{text}</p><form method="post" action="/checks/{escape(key)}/remove">'
                f'<div class="confirm-actions"><button class="danger">{btn}</button><a class="secondary btnlink" href="/checks/{escape(key)}">취소</a></div></form></section>')
        return layout(title, body, request)

    @app.post('/checks/{key}/remove')
    def checks_remove(key: str, request: Request):
        require_admin(request)
        mf = find_module(key)
        if mf is None or mf.origin == 'builtin':
            raise HTTPException(404)
        mf.path.unlink()
        if mf.origin == 'user':
            set_check_enabled(key, True)   # 끈 목록에 남지 않게
            return RedirectResponse('/checks', 303)
        return RedirectResponse(f'/checks/{key}', 303)
