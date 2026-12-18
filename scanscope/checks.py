# -*- coding: utf-8 -*-
"""
점검 모듈 엔진

nmap_audit 가 포트마다 서비스(배너·TLS·HTTP)를 식별한 뒤, 이 엔진이 점검 모듈을 차례로
돌려 소견(findings)을 만든다. 모듈은 두 가지 형식이 있다.

  * YAML  : 조건만으로 판정하는 단순 점검 (웹 제목·본문, 배너, TLS 정보, 추가 HTTP 요청 1건)
  * Python: 직접 접속·프로토콜 처리가 필요한 점검 (Check 를 상속한 클래스 1개)

모듈 위치
  * 기본 모듈  : 저장소의 checks/ (이미지에 포함, 읽기 전용)
  * 사용자 모듈: $DATA_DIR/checks/ (웹 편집기로 만들거나 고친 파일, 볼륨에 보존)
    기본 모듈과 같은 이름의 파일이 있으면 사용자 파일이 기본 모듈을 대신한다.

작성 방법은 docs/checks.md (웹의 '점검 모듈 > 작성 가이드') 를 참고한다.
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import logging
import re
import string
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

try:
    import yaml  # PyYAML
except ImportError:  # pragma: no cover - requirements.txt 에 포함
    yaml = None

log = logging.getLogger("nmap_audit.checks")

KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_LABELS = {"info": "정보", "low": "낮음", "medium": "보통", "high": "높음", "critical": "긴급"}
STATUSES = ("불량", "양호", "확인 필요", "정보")
_STATUS_ALIASES = {
    "불량": "불량", "취약": "불량", "vulnerable": "불량", "vuln": "불량",
    "양호": "양호", "safe": "양호",
    "확인 필요": "확인 필요", "확인필요": "확인 필요", "unknown": "확인 필요",
    "정보": "정보", "info": "정보",
}
MODULE_EXTS = {".yaml": "yaml", ".yml": "yaml", ".py": "python"}


def normalize_status(value: Any) -> Optional[str]:
    return _STATUS_ALIASES.get(str(value).strip().lower() if value is not None else "")


# ════════════════════════════════════════════════════════════════════
#  결과 / 대상
# ════════════════════════════════════════════════════════════════════
@dataclass
class Result:
    """점검 결과 1건. message 가 소견(findings) 칸에 그대로 들어간다(빈 문자열이면 남기지 않음)."""
    status: str
    message: str = ""

    @classmethod
    def vulnerable(cls, message: str) -> "Result":
        return cls("불량", message)

    @classmethod
    def safe(cls, message: str) -> "Result":
        return cls("양호", message)

    @classmethod
    def unknown(cls, message: str) -> "Result":
        return cls("확인 필요", message)

    @classmethod
    def info(cls, message: str) -> "Result":
        return cls("정보", message)


@dataclass
class Target:
    """점검 모듈이 보는 포트 1건의 정보."""
    ip: str
    port: int
    protocol: str = "tcp"
    hostname: str = ""
    service: str = ""        # nmap 서비스명
    product: str = ""        # nmap 제품명
    version: str = ""        # nmap 버전
    detected: str = ""       # 실제 식별 서비스 (http, https, ssh, tls/smtp ...)
    responded: str = ""      # 반응한 점검 방식
    banner: str = ""         # 정리된 배너 텍스트
    banner_raw: bytes = b""
    web: Optional[dict] = None   # 웹 응답(메인 페이지): status, status_chain, title, server, final_url,
                                 # location, auth, body, headers, scheme
    tls: Optional[dict] = None   # tls_version, tls_cipher, cert_subject, cert_san, cert_issuer,
                                 # cert_not_after, cert_days_left

    @property
    def base(self) -> str:
        """tls/smtp → smtp 처럼 TLS 접두어를 뗀 서비스명."""
        return self.detected.split("/")[-1] if self.detected.startswith("tls/") else self.detected

    @property
    def scheme(self) -> str:
        if self.web and self.web.get("scheme"):
            return self.web["scheme"]
        return "https" if self.tls else "http"

    def url(self, path: str = "/") -> str:
        host = f"[{self.ip}]" if ":" in self.ip else self.ip
        return f"{self.scheme}://{host}:{self.port}{path if path.startswith('/') else '/' + path}"

    def fields(self) -> dict:
        """YAML 조건·메시지에서 쓰는 값."""
        tls = self.tls or {}
        web = self.web or {}
        days = tls.get("cert_days_left")
        try:
            days = int(days) if days not in (None, "") else None
        except ValueError:
            days = None
        subject, issuer = tls.get("cert_subject", ""), tls.get("cert_issuer", "")
        body = web.get("body", "")
        return {
            "ip": self.ip, "port": self.port, "protocol": self.protocol, "hostname": self.hostname,
            "service": self.service, "product": self.product, "version": self.version,
            "detected": self.detected, "base": self.base, "banner": self.banner,
            "web": bool(self.web), "scheme": self.scheme,
            "status": web.get("status"), "status_chain": web.get("status_chain", ""),
            "title": web.get("title", ""), "server": web.get("server", ""),
            "url": web.get("final_url") or (self.url("/") if self.web else ""),
            "final_url": web.get("final_url", ""), "location": web.get("location", ""),
            "auth": web.get("auth", ""), "body": body, "body_head": body[:2000],
            "headers": web.get("headers", ""),
            "tls": bool(self.tls), "tls_version": tls.get("tls_version", ""),
            "tls_cipher": tls.get("tls_cipher", ""), "cert_subject": subject,
            "cert_issuer": issuer, "cert_san": tls.get("cert_san", ""),
            "cert_not_after": tls.get("cert_not_after", ""), "cert_days_left": days,
            "self_signed": bool(subject) and subject == issuer,
        }


# ════════════════════════════════════════════════════════════════════
#  Check 기본 클래스
# ════════════════════════════════════════════════════════════════════
def _port_set(items: Iterable) -> list[tuple[int, int]]:
    out = []
    for item in items or ():
        if isinstance(item, int):
            out.append((item, item))
        else:
            a, _, b = str(item).partition("-")
            out.append((int(a), int(b or a)))
    return out


def _in_ports(port: int, ranges: list[tuple[int, int]]) -> bool:
    return any(a <= port <= b for a, b in ranges)


class Check:
    """
    Python 점검 모듈의 기본 클래스. 아래 속성으로 대상을 고르고 run() 에서 판정한다.

      id, name, severity(info/low/medium/high/critical), order(작을수록 먼저, 소견 순서)
      ports         : 이 포트에서만 (예: [8009], ["8000-8100"]) — 비우면 전체
      exclude_ports : 이 포트는 제외
      services      : nmap 서비스명에 이 글자가 들어갈 때만 (예: ["http"])
      detected      : 실제 식별 서비스가 이것일 때만 (예: ["ssh", "telnet"]) — tls/ 접두어 제외
      web           : True 면 웹 응답이 있을 때만, False 면 없을 때만
      tls           : True 면 TLS 포트일 때만, False 면 평문일 때만
      takeover      : True 면 일반 식별(배너/TLS/HTTP) 대신 이 모듈이 그 포트를 전담
                      (ports 를 반드시 지정. target.detected / target.responded 를 직접 정한다)

    run(target) 은 Result, Result 목록, 또는 None(소견 없음)을 돌려준다.
    한 인스턴스를 여러 스레드가 함께 쓰므로 self 에 대상별 값을 저장하지 않는다.
    """
    id: str = ""
    name: str = ""
    description: str = ""
    severity: str = "info"
    order: int = 500
    ports: list = []
    exclude_ports: list = []
    services: list = []
    detected: list = []
    web: Optional[bool] = None
    tls: Optional[bool] = None
    takeover: bool = False

    tools: Any = None   # 엔진이 넣어 주는 Prober (접속·HTTP 도우미)

    def bind(self, tools) -> "Check":
        self.tools = tools
        self._ports = _port_set(self.ports)
        self._exclude = _port_set(self.exclude_ports)
        return self

    # ── 대상 선택 ────────────────────────────────────────────────
    def applies(self, t: Target) -> bool:
        if t.protocol != "tcp":
            return False
        if self._ports and not _in_ports(t.port, self._ports):
            return False
        if self._exclude and _in_ports(t.port, self._exclude):
            return False
        if self.takeover:
            return True
        svc = (t.service or "").lower()
        if self.services and not any(s.lower() in svc for s in self.services):
            return False
        if self.detected and t.base not in self.detected and t.detected not in self.detected:
            return False
        if self.web is not None and bool(t.web) != self.web:
            return False
        if self.tls is not None and bool(t.tls) != self.tls:
            return False
        return True

    def run(self, target: Target):  # pragma: no cover - 하위 클래스가 구현
        raise NotImplementedError

    # ── 도우미 ──────────────────────────────────────────────────
    @property
    def cfg(self):
        """ProbeConfig: connect_timeout, read_timeout, probe_wait, max_bytes, credential_check ..."""
        return self.tools.cfg

    def connect(self, ip: str, port: int):
        """TCP 접속(socket). with 문으로 닫는다. 실패하면 OSError."""
        return self.tools._connect(ip, port)

    def recv(self, sock, wait: Optional[float] = None, limit: Optional[int] = None) -> bytes:
        """응답을 wait 초 동안 받는다(기본 probe_wait)."""
        import nmap_audit
        return nmap_audit.recv_some(sock, limit or self.cfg.max_bytes, wait or self.cfg.probe_wait)

    def send(self, ip: str, port: int, payload: bytes, tls: bool = False, sni: str = "") -> tuple[bytes, str]:
        """새로 접속해 payload 를 보내고 응답을 받는다. (응답 바이트, 오류 문자열)"""
        return self.tools._send(ip, port, payload, sni=sni if tls else None)

    def http(self, target: Target, path: str = "/", method: str = "GET",
             headers: Optional[dict] = None, data: Optional[bytes] = None,
             scheme: Optional[str] = None) -> tuple[Optional[dict], str]:
        """같은 IP:포트로 HTTP 요청 1건(리다이렉트 따라가지 않음).
        반환 (응답, 오류). 응답 키: status(int), title, server, location, auth, body, headers, url"""
        url = target.url(path) if not scheme else target.url(path).replace(target.scheme + "://", scheme + "://", 1)
        return self.tools._http_once(url, method=method, headers=headers, data=data)

    def error_text(self, e: BaseException) -> str:
        """예외를 'timeout', 'refused' 같은 짧은 문구로."""
        import nmap_audit
        return nmap_audit.short_err(e)

    @property
    def log(self) -> logging.Logger:
        """여기에 남긴 로그는 작업의 실시간 로그에 나온다."""
        return log


# ════════════════════════════════════════════════════════════════════
#  YAML 점검
# ════════════════════════════════════════════════════════════════════
MATCH_KEYS = {"ports", "exclude_ports", "services", "detected", "web", "tls"}
TOP_KEYS = {"id", "name", "description", "severity", "order", "match", "request",
            "rules", "default", "verdict", "message", "evidence", "on_error"}
REQUEST_KEYS = {"method", "path", "headers", "body", "scheme"}
OPS = {"regex", "not_regex", "contains", "not_contains", "eq", "ne", "in",
       "lt", "lte", "gt", "gte", "empty"}
FIELD_NAMES = set(Target(ip="0.0.0.0", port=0).fields()) | {"name", "id", "error"}


class _Missing(dict):
    def __missing__(self, key):
        return "{" + key + "}"


def render(template: str, values: dict) -> str:
    try:
        return string.Formatter().vformat(template, (), _Missing(
            {k: ("" if v is None else v) for k, v in values.items()}))
    except (ValueError, IndexError, AttributeError):
        return template


def _value(fields: dict, key: str):
    names = key.split("+")
    if len(names) == 1:
        return fields.get(key)
    return " ".join("" if fields.get(n) is None else str(fields.get(n)) for n in names)


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _eq(value, expect) -> bool:
    if isinstance(expect, bool):
        return bool(value) == expect
    if value is None:
        return expect is None
    a, b = _num(value), _num(expect)
    if a is not None and b is not None and not isinstance(value, bool):
        return a == b
    return str(value).casefold() == str(expect).casefold()


def _as_list(x) -> list:
    return x if isinstance(x, list) else [x]


def _op(value, op: str, arg) -> bool:
    text = "" if value is None else str(value)
    if op == "regex":
        return any(re.search(p, text, re.I) for p in _as_list(arg))
    if op == "not_regex":
        return not any(re.search(p, text, re.I) for p in _as_list(arg))
    if op == "contains":
        return any(str(p).casefold() in text.casefold() for p in _as_list(arg))
    if op == "not_contains":
        return not any(str(p).casefold() in text.casefold() for p in _as_list(arg))
    if op in ("eq", "in"):
        return any(_eq(value, e) for e in _as_list(arg))
    if op == "ne":
        return not any(_eq(value, e) for e in _as_list(arg))
    if op == "empty":
        return (value in (None, "", [], False)) == bool(arg)
    a, b = _num(value), _num(arg)
    if a is None or b is None:
        return False
    return {"lt": a < b, "lte": a <= b, "gt": a > b, "gte": a >= b}[op]


def evaluate(cond: dict, fields: dict) -> bool:
    """when 조건: 모든 항목이 맞아야 참. any/all/not 으로 묶을 수 있다."""
    for key, expect in (cond or {}).items():
        if key == "any":
            ok = any(evaluate(c, fields) for c in expect)
        elif key == "all":
            ok = all(evaluate(c, fields) for c in expect)
        elif key == "not":
            ok = not evaluate(expect, fields)
        else:
            value = _value(fields, key)
            if isinstance(expect, dict):
                ok = all(_op(value, op, arg) for op, arg in expect.items())
            elif isinstance(expect, list):
                ok = any(_eq(value, e) for e in expect)
            else:
                ok = _eq(value, expect)
        if not ok:
            return False
    return True


def _check_cond(cond, where: str, errors: list) -> None:
    if not isinstance(cond, dict):
        errors.append(f"{where}: 조건은 '키: 값' 형태여야 합니다")
        return
    for key, expect in cond.items():
        if key in ("any", "all"):
            if not isinstance(expect, list) or not expect:
                errors.append(f"{where}.{key}: 조건 목록이 필요합니다")
                continue
            for i, c in enumerate(expect):
                _check_cond(c, f"{where}.{key}[{i}]", errors)
            continue
        if key == "not":
            _check_cond(expect, f"{where}.not", errors)
            continue
        unknown = [n for n in str(key).split("+") if n not in FIELD_NAMES]
        if unknown:
            errors.append(f"{where}: 알 수 없는 값 '{', '.join(unknown)}' "
                          f"(쓸 수 있는 값: {', '.join(sorted(FIELD_NAMES - {'name', 'id', 'error'}))})")
        if isinstance(expect, dict):
            for op, arg in expect.items():
                if op not in OPS:
                    errors.append(f"{where}.{key}: 알 수 없는 비교 '{op}' (쓸 수 있는 비교: {', '.join(sorted(OPS))})")
                elif op in ("regex", "not_regex"):
                    for p in _as_list(arg):
                        try:
                            re.compile(str(p))
                        except re.error as e:
                            errors.append(f"{where}.{key}.{op}: 정규식 오류 {e}")


def _result_spec(spec, where: str, errors: list, need_message: bool = False) -> None:
    if spec in (None, "none"):
        return
    if not isinstance(spec, dict):
        errors.append(f"{where}: result/message 를 가진 항목이어야 합니다")
        return
    if normalize_status(spec.get("result")) is None:
        errors.append(f"{where}.result: 불량 / 양호 / 확인 필요 / 정보 중 하나여야 합니다")
    if "message" in spec and not isinstance(spec["message"], str):
        errors.append(f"{where}.message: 문자열이어야 합니다")


def validate_spec(spec: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(spec, dict):
        return ["YAML 최상위는 '키: 값' 형태여야 합니다"]
    for key in spec:
        if key not in TOP_KEYS:
            errors.append(f"알 수 없는 항목 '{key}' (쓸 수 있는 항목: {', '.join(sorted(TOP_KEYS))})")
    if not isinstance(spec.get("id"), str) or not KEY_RE.match(spec.get("id", "")):
        errors.append("id: 영문 소문자·숫자·-·_ 로 된 이름이 필요합니다 (예: tomcat-manager)")
    if not isinstance(spec.get("name"), str) or not spec.get("name", "").strip():
        errors.append("name: 화면에 보일 점검 이름이 필요합니다")
    if spec.get("severity", "info") not in SEVERITIES:
        errors.append(f"severity: {', '.join(SEVERITIES)} 중 하나여야 합니다")
    if "order" in spec and not isinstance(spec["order"], int):
        errors.append("order: 정수여야 합니다")
    match = spec.get("match", {}) or {}
    if not isinstance(match, dict):
        errors.append("match: '키: 값' 형태여야 합니다")
        match = {}
    for key, val in match.items():
        if key not in MATCH_KEYS:
            errors.append(f"match: 알 수 없는 항목 '{key}' (쓸 수 있는 항목: {', '.join(sorted(MATCH_KEYS))})")
        elif key in ("ports", "exclude_ports"):
            try:
                _port_set(_as_list(val))
            except ValueError:
                errors.append(f"match.{key}: 포트 번호나 '8000-8100' 같은 범위여야 합니다")
        elif key in ("web", "tls") and not isinstance(val, bool):
            errors.append(f"match.{key}: true 또는 false 여야 합니다")
    req = spec.get("request")
    if req is not None:
        if not isinstance(req, dict):
            errors.append("request: '키: 값' 형태여야 합니다")
        else:
            for key in req:
                if key not in REQUEST_KEYS:
                    errors.append(f"request: 알 수 없는 항목 '{key}' (쓸 수 있는 항목: {', '.join(sorted(REQUEST_KEYS))})")
            if str(req.get("method", "GET")).upper() not in ("GET", "HEAD", "POST", "OPTIONS", "PUT"):
                errors.append("request.method: GET / HEAD / POST / OPTIONS / PUT 중 하나여야 합니다")
            if not str(req.get("path", "/")).startswith("/"):
                errors.append("request.path: '/' 로 시작해야 합니다")
            if req.get("scheme", "auto") not in ("auto", "http", "https"):
                errors.append("request.scheme: auto / http / https 중 하나여야 합니다")
            if "headers" in req and not isinstance(req["headers"], dict):
                errors.append("request.headers: '이름: 값' 형태여야 합니다")
    rules, verdict = spec.get("rules"), spec.get("verdict")
    if rules is None and verdict is None:
        errors.append("rules(또는 verdict): 판정 규칙이 하나 이상 필요합니다")
    if rules is not None:
        if not isinstance(rules, list) or not rules:
            errors.append("rules: 규칙 목록이어야 합니다")
        else:
            for i, rule in enumerate(rules):
                if not isinstance(rule, dict):
                    errors.append(f"rules[{i}]: when / result / message 를 가진 항목이어야 합니다")
                    continue
                for key in rule:
                    if key not in ("when", "result", "message"):
                        errors.append(f"rules[{i}]: 알 수 없는 항목 '{key}'")
                _check_cond(rule.get("when", {}), f"rules[{i}].when", errors)
                _result_spec(rule, f"rules[{i}]", errors)
    if verdict is not None:
        if not isinstance(verdict, dict) or not verdict:
            errors.append("verdict: '불량: 조건' 형태여야 합니다")
        else:
            for status, cond in verdict.items():
                if normalize_status(status) is None:
                    errors.append(f"verdict: '{status}' 대신 불량 / 양호 / 확인 필요 / 정보 를 쓰세요")
                _check_cond(cond or {}, f"verdict.{status}", errors)
    for key in ("default", "on_error"):
        _result_spec(spec.get(key), key, errors)
    return errors


def parse_yaml(text: str) -> tuple[Optional[dict], list[str]]:
    if yaml is None:
        return None, ["PyYAML 이 설치되어 있지 않습니다"]
    try:
        spec = yaml.safe_load(text)
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        where = f"{mark.line + 1}행: " if mark else ""
        return None, [f"YAML 문법 오류 {where}{getattr(e, 'problem', None) or e}"]
    errors = validate_spec(spec)
    return (spec if not errors else None), errors


class YamlCheck(Check):
    """YAML 명세로 만든 점검."""

    def __init__(self, spec: dict):
        self.spec = spec
        self.id = spec["id"]
        self.name = spec["name"]
        self.description = spec.get("description", "")
        self.severity = spec.get("severity", "info")
        self.order = spec.get("order", 500)
        m = spec.get("match") or {}
        self.ports = _as_list(m.get("ports", []))
        self.exclude_ports = _as_list(m.get("exclude_ports", []))
        self.services = [str(s) for s in _as_list(m.get("services", []))]
        self.detected = [str(s) for s in _as_list(m.get("detected", []))]
        self.web = m.get("web")
        self.tls = m.get("tls")
        rules = list(spec.get("rules") or [])
        if spec.get("verdict"):
            evidence = spec.get("message", spec.get("evidence", ""))
            for status, cond in spec["verdict"].items():
                st = normalize_status(status)
                msg = spec.get("message") if "message" in spec else \
                    f"{{name}}({st})" + (f": {evidence}" if evidence else "")
                rules.append({"when": cond or {}, "result": st, "message": msg})
        self.rules = rules

    def _make(self, rule: dict, values: dict) -> Optional[Result]:
        if rule in (None, "none"):
            return None
        status = normalize_status(rule.get("result"))
        message = render(rule["message"], values) if "message" in rule else self.name
        return Result(status, message)

    def run(self, target: Target):
        values = target.fields()
        values.update(name=self.name, id=self.id)
        req = self.spec.get("request")
        if req:
            scheme = req.get("scheme", "auto")
            body = req.get("body")
            resp, err = self.http(target, req.get("path", "/"), str(req.get("method", "GET")).upper(),
                                  headers=req.get("headers"),
                                  data=body.encode() if isinstance(body, str) else None,
                                  scheme=None if scheme == "auto" else scheme)
            if resp is None:
                values["error"] = err
                on_error = self.spec.get("on_error",
                                         {"result": "확인 필요", "message": "{name}: 요청 실패({error})"})
                return self._make(on_error, values)
            values.update(status=resp["status"], status_chain=str(resp["status"]), title=resp["title"],
                          server=resp["server"], url=resp["url"], final_url=resp["url"],
                          location=resp["location"], auth=resp["auth"], body=resp["body"],
                          body_head=resp["body"][:2000], headers=resp["headers"], web=True)
        for rule in self.rules:
            if evaluate(rule.get("when") or {}, values):
                return self._make(rule, values)
        default = self.spec.get("default")
        if default is None and self.spec.get("verdict"):
            default = {"result": "확인 필요", "message": "{name}(확인 필요): HTTP {status}"}
        return self._make(default, values)


# ════════════════════════════════════════════════════════════════════
#  Python 점검: 실행 없이 메타데이터 읽기(AST), 문법 검사, 불러오기
# ════════════════════════════════════════════════════════════════════
META_ATTRS = ("id", "name", "description", "severity", "order", "ports", "exclude_ports",
              "services", "detected", "web", "tls", "takeover")


def _check_classes(tree: ast.Module) -> list[ast.ClassDef]:
    out = []
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            for b in node.bases:
                name = b.id if isinstance(b, ast.Name) else b.attr if isinstance(b, ast.Attribute) else ""
                if name == "Check":
                    out.append(node)
    return out


def python_meta(text: str, filename: str = "<module>") -> tuple[dict, list[str]]:
    """코드를 실행하지 않고 문법 검사 + 클래스 속성(id, name ...)을 읽는다."""
    try:
        tree = ast.parse(text, filename)
        compile(tree, filename, "exec")
    except SyntaxError as e:
        return {}, [f"문법 오류 {e.lineno or '?'}행: {e.msg}"]
    classes = _check_classes(tree)
    if len(classes) != 1:
        return {}, ["Check 를 상속한 클래스가 정확히 하나 있어야 합니다 "
                    "(예: class MyCheck(Check):)" if not classes else
                    f"Check 클래스가 {len(classes)}개입니다. 파일 하나에 하나만 두세요"]
    meta: dict = {"class": classes[0].name}
    for node in classes[0].body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            key = node.targets[0].id
            if key in META_ATTRS:
                try:
                    meta[key] = ast.literal_eval(node.value)
                except ValueError:
                    pass
    errors = []
    if not isinstance(meta.get("id"), str) or not KEY_RE.match(meta.get("id", "")):
        errors.append("id: 클래스에 id = \"영문-소문자\" 를 지정하세요")
    if not meta.get("name"):
        errors.append("name: 클래스에 name = \"점검 이름\" 을 지정하세요")
    if meta.get("severity", "info") not in SEVERITIES:
        errors.append(f"severity: {', '.join(SEVERITIES)} 중 하나여야 합니다")
    if meta.get("takeover") and not meta.get("ports"):
        errors.append("takeover = True 인 모듈은 ports 를 지정해야 합니다")
    if not any(isinstance(n, ast.FunctionDef) and n.name == "run" for n in classes[0].body):
        errors.append("run(self, target) 메서드가 필요합니다")
    return meta, errors


def load_python_check(path: Path, text: Optional[str] = None) -> Check:
    text = path.read_text(encoding="utf-8") if text is None else text
    meta, errors = python_meta(text, str(path))
    if errors:
        raise ValueError("; ".join(errors))
    digest = hashlib.sha1(f"{path}:{text}".encode()).hexdigest()[:10]
    name = f"scanscope_check_{re.sub(r'[^a-zA-Z0-9_]', '_', path.stem)}_{digest}"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    cls = getattr(module, meta["class"])
    if not (isinstance(cls, type) and issubclass(cls, Check)):
        raise ValueError(f"{meta['class']} 가 scanscope.checks.Check 를 상속하지 않습니다")
    return cls()


# ════════════════════════════════════════════════════════════════════
#  모듈 목록 / 불러오기
# ════════════════════════════════════════════════════════════════════
@dataclass
class ModuleFile:
    key: str            # 파일 이름(확장자 제외) = 모듈 키
    kind: str           # yaml | python
    path: Path
    origin: str         # builtin | override | user
    builtin_path: Optional[Path] = None

    def read(self) -> str:
        return self.path.read_text(encoding="utf-8")


def _scan_dir(d: Optional[Path]) -> dict[str, Path]:
    found: dict[str, Path] = {}
    if not d or not d.is_dir():
        return found
    for p in sorted(d.iterdir()):
        kind = MODULE_EXTS.get(p.suffix.lower())
        if kind and p.is_file() and KEY_RE.match(p.stem) and p.stem not in found:
            found[p.stem] = p
    return found


def discover(builtin_dir: Optional[Path], user_dir: Optional[Path]) -> list[ModuleFile]:
    builtin, user = _scan_dir(builtin_dir), _scan_dir(user_dir)
    out = []
    for key in sorted(set(builtin) | set(user)):
        if key in user:
            p = user[key]
            out.append(ModuleFile(key, MODULE_EXTS[p.suffix.lower()], p,
                                  "override" if key in builtin else "user", builtin.get(key)))
        else:
            p = builtin[key]
            out.append(ModuleFile(key, MODULE_EXTS[p.suffix.lower()], p, "builtin", p))
    return out


def load_file(mf: ModuleFile, text: Optional[str] = None) -> Check:
    text = mf.read() if text is None else text
    if mf.kind == "yaml":
        spec, errors = parse_yaml(text)
        if errors:
            raise ValueError("; ".join(errors))
        return YamlCheck(spec)
    return load_python_check(mf.path, text)


@dataclass
class CheckSet:
    checks: list = field(default_factory=list)
    errors: list = field(default_factory=list)    # (키, 오류)
    disabled: list = field(default_factory=list)  # 끈 모듈 키

    def bind(self, tools) -> "CheckSet":
        for c in self.checks:
            c.bind(tools)
        return self

    @property
    def takeover(self) -> list:
        return [c for c in self.checks if c.takeover]

    @property
    def post(self) -> list:
        return [c for c in self.checks if not c.takeover]


def load_checks(builtin_dir: Optional[Path], user_dir: Optional[Path] = None,
                disabled: Iterable[str] = ()) -> CheckSet:
    disabled = set(disabled)
    cs = CheckSet()
    for mf in discover(builtin_dir, user_dir):
        if mf.key in disabled:
            cs.disabled.append(mf.key)
            continue
        try:
            cs.checks.append(load_file(mf))
        except Exception as e:  # 한 모듈 오류가 전체 점검을 막지 않도록
            cs.errors.append((mf.key, f"{type(e).__name__}: {e}"[:300]))
    cs.checks.sort(key=lambda c: (c.order, c.id))
    return cs


def run_checks(checks: list, target: Target, findings: list, errors: list,
               trace: Optional[list] = None) -> None:
    """적용되는 점검을 순서대로 실행해 소견을 findings 에, 오류를 errors 에 붙인다."""
    for c in checks:
        try:
            if not c.applies(target):
                continue
            out = c.run(target)
        except Exception as e:
            msg = f"[{c.id}] 모듈 오류: {type(e).__name__}: {e}"[:200]
            log.warning("%s:%d %s", target.ip, target.port, msg)
            errors.append(msg)
            if trace is not None:
                trace.append({"id": c.id, "status": "오류", "message": msg})
            continue
        results = [r for r in (out if isinstance(out, (list, tuple)) else [out]) if r is not None]
        for r in results:
            if r.message:
                findings.append(r.message)
            if trace is not None:
                trace.append({"id": c.id, "status": r.status, "message": r.message})
        if trace is not None and not results:
            trace.append({"id": c.id, "status": "소견 없음", "message": ""})
