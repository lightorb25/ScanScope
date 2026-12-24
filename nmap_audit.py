#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
nmap_audit.py - nmap XML 스캔 결과의 모든 포트를 실제로 접속해 다각도로 점검

사용법
------
  python nmap_audit.py D:\\scan\\data -o result.csv
  python nmap_audit.py scan1.xml scan2.xml D:\\scan\\more -r -o result.csv

  - XML 경로는 파일/디렉터리 여러 개 가능 (-r: 하위 폴더 포함)
  - 결과 CSV 는 UTF-8(BOM 포함)으로 자동 저장 → 엑셀/메모장/파이썬 어디서든 한글 정상

점검 방식 (포트 번호·nmap 서비스명에 의존하지 않고 모든 포트에 동일 적용)
----------------------------------------------------------------------
  1. 접속 + 대기   : 서버가 먼저 말하는 서비스(SSH/FTP/SMTP/MySQL/Telnet...) 배너
  2. TLS 핸드셰이크 : TLS 여부, 버전/암호, 인증서(Subject/SAN/발급자/만료)
       └ TLS 이면  : HTTPS 요청 → 아니면 TLS 위 배너/프로브 (SMTPS, IMAPS 등)
  3. 평문 HTTP     : 82번, 9999번 등 어떤 포트든 웹이면 잡아냄
       └ 같은 호스트 내 리다이렉트는 최대 3번 따라가 최종 페이지 제목까지 수집
  4. 능동 프로브   : 위에서 식별이 안 되면 여러 종류의 요청을 차례로 보내 반응 확인
  5. 점검 모듈     : checks/ 의 YAML/Python 모듈(웹·TLS·평문 서비스·GhostCat·기본 계정 등)을
                     순서대로 실행해 소견 작성 (scanscope/checks.py, docs/checks.md)
  → detected(실제 서비스), findings(점검 소견) 컬럼으로 정리
     예) 82번 포트 웹 → detected=http, findings=비표준 포트 웹(82); nmap 식별과 다름(nmap=xfer)

  서버가 먼저 배너를 보내는 포트는 TLS/HTTP 일 수 없으므로(둘 다 클라이언트가 먼저 말함)
  2·3단계를 생략합니다.

의존성
------
  필수: requests        선택: cryptography(인증서 상세), defusedxml(안전한 XML 파싱)
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field, fields
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator, Optional
from urllib.parse import urljoin, urlsplit

from scanscope import checks as check_engine

BUILTIN_CHECKS_DIR = Path(__file__).resolve().parent / "checks"

try:
    from defusedxml.ElementTree import ParseError, iterparse  # type: ignore
except ImportError:
    from xml.etree.ElementTree import ParseError, iterparse

try:
    from cryptography import x509  # type: ignore
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

try:
    import requests
    import urllib3
    from requests.adapters import HTTPAdapter
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:
    sys.exit("requests 가 필요합니다: pip install requests")

log = logging.getLogger("nmap_audit")

CSV_ENCODING = "utf-8-sig"   # UTF-8 + BOM: 엑셀이 UTF-8 로 인식, 다른 도구도 문제없음
PROBE_STATES = {"open", "open|filtered", "filtered", "unfiltered"}

# 식별이 안 될 때 차례로 보내는 범용 요청 (이름, 데이터)
ACTIVE_PROBES: list[tuple[str, bytes]] = [
    ("crlf", b"\r\n\r\n"),
    ("redis", b"*1\r\n$4\r\nPING\r\n"),   # HTTP 형태 요청보다 먼저 (Redis 는 GET 수신 시 접속 차단)
    ("http10", b"GET / HTTP/1.0\r\n\r\n"),
    ("help", b"HELP\r\n"),
    ("rtsp", b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n"),
]
REDIS_PING = b"*1\r\n$4\r\nPING\r\n"


def _tns_connect() -> bytes:
    """Oracle TNS 리스너에 보내는 CONNECT 패킷. 응답(Accept/Refuse/Resend)으로 식별."""
    cd = (b"(CONNECT_DATA=(COMMAND=version))")
    # 연결 헤더(길이 0x3a=58) + CONNECT_DATA
    body = struct.pack(
        ">HHHHHHHHHHI",
        0x0139,        # 버전
        0x012c,        # 호환 최소 버전
        0x0000,        # 서비스 옵션
        0x0800,        # SDU
        0x7fff,        # TDU
        0x7f08,        # 프로토콜 특성
        0x0000,        # line turnaround
        0x0001,        # value of 1 (바이트 순서 확인)
        len(cd),       # CONNECT_DATA 길이
        0x003a,        # CONNECT_DATA 오프셋(=58)
        0x00000000,    # 최대 수신 가능 데이터
    )
    body += b"\x00" * (58 - 8 - len(body)) + cd
    total = len(body) + 8
    header = struct.pack(">HHBBH", total, 0x0000, 0x01, 0x00, 0x0000)  # 길이,체크섬,타입1(CONNECT)
    return header + body


# DB/바이너리 프로토콜 전용 프로브: 해당 포트·서비스일 때 우선 시도.
# (name, payload, 우선 포트들, 우선 서비스명들, 응답 판정 함수, 식별 라벨)
DB_PROBES: list[tuple] = [
    ("postgres", b"\x00\x00\x00\x08\x04\xd2\x16\x2f",          # SSLRequest
     {5432, 5433}, ("postgres", "postgresql"),
     lambda d: d[:1] in (b"S", b"N") or b"FATAL" in d or b"SCRAM" in d, "postgresql"),
    ("oracle", _tns_connect(),
     {1521, 1522, 1526, 1525}, ("oracle", "tns", "oracle-tns", "ncube-lm"),
     lambda d: (bool(re.search(rb"\(DESCRIPTION=|\(ERROR|ORA-\d|VSNNUM|\(ADDRESS=", d))
               or (len(d) >= 5 and d[4:5] in (b"\x02", b"\x04", b"\x0b"))), "oracle-tns"),
    ("mssql",                                                  # TDS pre-login
     bytes.fromhex("12010000340000000000001500060100200001"
                   "0200210001030024000104002500000400000000"), {1433, 1434},
     ("ms-sql", "mssql", "sqlserver", "tds"),
     lambda d: d[:1] == b"\x04", "mssql"),
]

# 응답 바이트 → 서비스 추정 (위에서부터 먼저 맞는 것)
SIGNATURES: list[tuple[str, re.Pattern]] = [(n, re.compile(p, re.I | re.S)) for n, p in [
    ("ssh", rb"^SSH-\d"),
    ("http", rb"^HTTP/\d"),
    ("rtsp", rb"^RTSP/\d"),
    ("sip", rb"^SIP/2\.0"),
    ("vnc", rb"^RFB \d{3}\.\d{3}"),
    ("telnet", rb"^\xff[\xfb-\xfe]"),
    ("ftp", rb"^220[ -][^\r\n]*(ftp|filezilla|vsftpd|proftpd|serv-u)"),
    ("smtp", rb"^220[ -][^\r\n]*(smtp|mail|postfix|exim|sendmail|exchange)"),
    ("ftp/smtp", rb"^220[ -]"),
    ("pop3", rb"^\+OK"),
    ("imap", rb"^\* (OK|PREAUTH)"),
    ("redis", rb"^(\+PONG|-NOAUTH|-DENIED|-ERR (unknown command|wrong number|operation not permitted))"),
    ("mysql", rb"^.{4}\x0a\d+\.\d+\.\d+"),
    ("mysql", rb"mysql_native_password|caching_sha2_password|Host '.*' is not allowed|mariadb"),
    ("mssql", rb"^\x04\x01"),
    ("oracle-tns", rb"\(DESCRIPTION=|\(ERROR_STACK|ORA-\d{4}|VSNNUM="),
    ("postgres", rb"FATAL.*(database|role|password)|unsupported frontend protocol"),
    ("mongodb", rb"trying to access MongoDB over HTTP|ismaster|topologyVersion"),
    ("amqp", rb"^AMQP"),
    ("memcached", rb"^(ERROR\r\n|VERSION \d)"),
    ("elasticsearch", rb"You Know, for Search"),
]]

# nmap 서비스명과 실제 식별 결과가 같은 것으로 볼 별칭
NMAP_ALIASES = {
    "http": {"http", "http-alt", "http-proxy", "http-mgmt", "https", "https-alt", "ssl"},
    "https": {"https", "https-alt", "ssl", "http", "http-alt", "http-proxy"},
    "smtp": {"smtp", "smtps", "submission"},
    "imap": {"imap", "imaps"},
    "pop3": {"pop3", "pop3s"},
    "mongodb": {"mongodb", "mongod"},
    "vnc": {"vnc", "vnc-http"},
    "mysql": {"mysql", "mysqlx", "mariadb"},
    "oracle-tns": {"oracle", "oracle-tns", "tns", "ncube-lm", "rdb-dbs-disp"},
    "postgresql": {"postgresql", "postgres"},
    "mssql": {"ms-sql-s", "ms-sql", "mssql", "sqlserver", "ms-sql-m"},
    "ftp/smtp": {"ftp", "smtp", "submission"},
}

# 결과 CSV 에서 함께 뺄 수 있는 '대역/IP 단위 제외' 행의 findings 접두어
EXCLUSION_PREFIXES = (
    "동일 대역(",           # 무응답 누적으로 대역 통째 드롭
    "동일 IP 무응답",       # 무응답 누적으로 IP 생략
    "밀집 대역(",           # nmap 탐지 IP 과다로 대역 제외
    "사전 지정 제외 대역(",  # 수동 목록 제외
)


def is_group_excluded(res) -> bool:
    """IP/대역 단위로 통째 제외되어, 결과에서 빼도 되는 행인지."""
    return res.detected == "skipped" and res.findings.startswith(EXCLUSION_PREFIXES)


# ════════════════════════════════════════════════════════════════════
#  데이터 모델
# ════════════════════════════════════════════════════════════════════
@dataclass
class PortRecord:
    source_file: str = ""
    ip: str = ""
    hostname: str = ""
    port: int = 0
    protocol: str = "tcp"
    state: str = ""
    reason: str = ""
    service: str = ""
    tunnel: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""

    @property
    def key(self) -> tuple:
        return (self.ip, self.port, self.protocol)


@dataclass
class ProbeResult:
    detected: str = ""        # 실제 식별된 서비스
    findings: str = ""        # 점검 소견 (; 구분)
    responded: str = ""       # 반응한 점검 방식 (banner,tls,https,http,probe:xxx)
    http_status: str = ""     # 리다이렉트 시 302→200 형태
    http_server: str = ""
    http_title: str = ""
    http_final_url: str = ""
    http_response: str = ""
    tls_version: str = ""
    tls_cipher: str = ""
    cert_subject: str = ""
    cert_san: str = ""
    cert_issuer: str = ""
    cert_not_after: str = ""
    cert_days_left: str = ""
    banner: str = ""
    error: str = ""
    elapsed_ms: int = 0
    check_trace: str = ""     # 모듈별 소견 {"base":[...],"modules":[{id,status,message}]} JSON
                              # IP 현황에서 IP·포트·모듈 단위로 최신 결과를 병합하는 데 쓴다


OUTPUT_COLUMNS = [f.name for f in fields(PortRecord)] + [f.name for f in fields(ProbeResult)]


def _trace_json(base_findings: list, trace: Optional[list]) -> str:
    """식별 단계 소견(base)과 모듈별 결과(modules)를 JSON 으로. IP 현황 병합에 쓴다.
    modules 는 적용된 각 모듈의 {id, status, message}(소견 없음·양호 포함)."""
    modules = []
    for e in trace or ():
        cid = e.get("id")
        if not cid:
            continue
        modules.append({"id": cid, "status": e.get("status", ""), "message": e.get("message", "")})
    if not base_findings and not modules:
        return ""
    return json.dumps({"base": list(base_findings), "modules": modules}, ensure_ascii=False)


# ════════════════════════════════════════════════════════════════════
#  1. nmap XML 파싱
# ════════════════════════════════════════════════════════════════════
def iter_xml_files(paths: Iterable[str], recursive: bool) -> Iterator[Path]:
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            yield from sorted(x for x in p.glob("**/*.xml" if recursive else "*.xml") if x.is_file())
        elif p.is_file():
            yield p
        else:
            log.warning("경로 없음, 건너뜀: %s", p)


def _host_ip(host) -> str:
    addrs = {a.get("addrtype"): a.get("addr", "") for a in host.findall("address")}
    return addrs.get("ipv4") or addrs.get("ipv6") or ""


def _host_name(host) -> str:
    names = host.findall("hostnames/hostname")
    for n in names:
        if n.get("type") == "user":
            return n.get("name", "")
    return names[0].get("name", "") if names else ""


def parse_nmap_xml(path: Path) -> list[PortRecord]:
    """host 단위 스트리밍 파싱. 스캔 중단으로 잘린 XML 도 그때까지의 결과는 사용."""
    records: list[PortRecord] = []
    try:
        for _, elem in iterparse(str(path), events=("end",)):
            if elem.tag != "host":
                continue
            status = elem.find("status")
            ip = _host_ip(elem)
            if ip and not (status is not None and status.get("state") == "down"):
                hostname = _host_name(elem)
                for port in elem.findall("ports/port"):
                    st, svc = port.find("state"), port.find("service")
                    sv = svc.attrib if svc is not None else {}
                    try:
                        portid = int(port.get("portid", ""))
                    except ValueError:
                        continue
                    records.append(PortRecord(
                        source_file=path.name, ip=ip, hostname=hostname, port=portid,
                        protocol=port.get("protocol", "tcp"),
                        state=st.get("state", "") if st is not None else "",
                        reason=st.get("reason", "") if st is not None else "",
                        service=sv.get("name", ""), tunnel=sv.get("tunnel", ""),
                        product=sv.get("product", ""), version=sv.get("version", ""),
                        extrainfo=sv.get("extrainfo", "")))
            elem.clear()
    except ParseError as e:
        log.warning("%s: XML 이 잘려 있음 - 여기까지 %d건 사용 (%s)", path.name, len(records), e)
    except OSError as e:
        log.error("%s: 읽기 실패 (%s)", path, e)
    return records


def sort_key(r: PortRecord) -> tuple:
    try:
        ip = ipaddress.ip_address(r.ip)
        return (ip.version, int(ip), r.port, r.protocol)
    except ValueError:
        return (9, 0, r.port, r.protocol)


def load_targets(paths: list[str], recursive: bool) -> list[PortRecord]:
    files = list(iter_xml_files(paths, recursive))
    if not files:
        sys.exit("XML 파일을 찾지 못했습니다.")

    def score(r: PortRecord) -> tuple:
        return (r.state == "open", bool(r.product), bool(r.service), bool(r.hostname))

    best: dict[tuple, PortRecord] = {}
    total = 0
    for f in files:
        recs = parse_nmap_xml(f)
        total += len(recs)
        log.info("%s: %d개 포트", f.name, len(recs))
        for r in recs:  # 여러 XML 에 같은 ip:port 가 있으면 정보가 많은 쪽 유지
            if r.key not in best or score(r) > score(best[r.key]):
                best[r.key] = r
    log.info("XML %d개, 포트 %d건 (중복 제거 후 %d건)", len(files), total, len(best))
    return sorted(best.values(), key=sort_key)


# ════════════════════════════════════════════════════════════════════
#  2. 문자열 유틸
# ════════════════════════════════════════════════════════════════════
_CTRL = (set(range(0x00, 0x20)) - {0x09, 0x0A, 0x0D}) | {0x7F}


def decode_bytes(data: bytes, hint: str = "") -> str:
    """바이너리는 \\xNN 이스케이프, 텍스트는 charset → utf-8 → cp949 → latin-1."""
    if not data:
        return ""
    if sum(b in _CTRL for b in data) / len(data) > 0.10:
        return "".join(chr(b) if 0x20 <= b < 0x7F else f"\\x{b:02x}" for b in data)
    for enc in filter(None, (hint, "utf-8", "cp949")):
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("latin-1")


def clean(text: str, limit: int) -> str:
    text = re.sub(r"[\r\n\t]+", " ", text)
    text = "".join(ch if ch.isprintable() else f"\\x{ord(ch):02x}" for ch in text)
    text = re.sub(r" {2,}", " ", text).strip()
    return text[:limit] + ("…" if len(text) > limit else "")


def excel_safe(value) -> str:
    """상대 서버가 보낸 값이 엑셀 수식(=,+,-,@)으로 실행되지 않도록."""
    s = "" if value is None else str(value)
    return "'" + s if s[:1] in ("=", "+", "-", "@") else s


def fmt_host(ip: str) -> str:
    return f"[{ip}]" if ":" in ip else ip


def short_err(e: BaseException) -> str:
    if isinstance(e, ConnectionRefusedError):
        return "refused"
    if isinstance(e, (socket.timeout, TimeoutError, requests.Timeout)):
        return "timeout"
    msg = str(e)
    m = re.search(r"\(Caused by (\w+)\((.*)\)\)", msg)
    if m:
        for key in ("timed out", "Connection refused", "BadStatusLine",
                    "RemoteDisconnected", "SSL", "reset"):
            if key in m.group(2):
                return f"{m.group(1)}: {key}"
        return m.group(1)
    for key in ("BadStatusLine", "RemoteDisconnected", "Connection reset", "Connection aborted"):
        if key in msg:
            return key
    return f"{type(e).__name__}: {msg[:100]}"


def identify(data: bytes) -> str:
    for name, pat in SIGNATURES:
        if pat.search(data):
            return name
    return ""


# ════════════════════════════════════════════════════════════════════
#  3. TLS
# ════════════════════════════════════════════════════════════════════
def make_legacy_ssl_context() -> ssl.SSLContext:
    """구형 장비(TLS1.0, 약한 암호, 구형 재협상)까지 붙는 식별 전용 컨텍스트. 검증 안 함."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    for ciphers in ("ALL:@SECLEVEL=0", "DEFAULT:@SECLEVEL=1", "ALL"):
        try:
            ctx.set_ciphers(ciphers)
            break
        except ssl.SSLError:
            continue
    try:
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    except (ValueError, AttributeError):
        pass
    ctx.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
    return ctx


def parse_cert(der: bytes) -> dict:
    out = dict.fromkeys(("cert_subject", "cert_san", "cert_issuer",
                         "cert_not_after", "cert_days_left"), "")
    not_after: Optional[datetime] = None
    try:
        if HAS_CRYPTO:
            c = x509.load_der_x509_certificate(der)
            out["cert_subject"] = c.subject.rfc4514_string()
            out["cert_issuer"] = c.issuer.rfc4514_string()
            try:
                san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                out["cert_san"] = ", ".join(
                    [str(v) for v in san.get_values_for_type(x509.DNSName)]
                    + [str(v) for v in san.get_values_for_type(x509.IPAddress)])
            except x509.ExtensionNotFound:
                pass
            not_after = getattr(c, "not_valid_after_utc", None) \
                or c.not_valid_after.replace(tzinfo=timezone.utc)
        else:
            fd, tmp = tempfile.mkstemp(suffix=".pem")
            try:
                with os.fdopen(fd, "w") as f:
                    f.write(ssl.DER_cert_to_PEM_cert(der))
                d = ssl._ssl._test_decode_cert(tmp)  # type: ignore[attr-defined]
            finally:
                os.unlink(tmp)
            rdn = lambda seq: ", ".join(f"{k}={v}" for r in seq for k, v in r)
            out["cert_subject"] = rdn(d.get("subject", ()))
            out["cert_issuer"] = rdn(d.get("issuer", ()))
            out["cert_san"] = ", ".join(v for _, v in d.get("subjectAltName", ()))
            if d.get("notAfter"):
                not_after = datetime.fromtimestamp(
                    ssl.cert_time_to_seconds(d["notAfter"]), tz=timezone.utc)
    except Exception as e:
        out["cert_subject"] = f"(인증서 파싱 실패: {type(e).__name__})"
    if not_after is not None:
        out["cert_not_after"] = not_after.strftime("%Y-%m-%d")
        out["cert_days_left"] = str((not_after - datetime.now(timezone.utc)).days)
    return out


class LegacyTLSAdapter(HTTPAdapter):
    def __init__(self, ssl_context: ssl.SSLContext, **kwargs):
        self._ssl_context = ssl_context
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs):
        kwargs["ssl_context"] = self._ssl_context
        return super().init_poolmanager(*args, **kwargs)

    def proxy_manager_for(self, *args, **kwargs):
        kwargs["ssl_context"] = self._ssl_context
        return super().proxy_manager_for(*args, **kwargs)


# ════════════════════════════════════════════════════════════════════
#  4. 점검기
# ════════════════════════════════════════════════════════════════════
@dataclass
class ProbeConfig:
    connect_timeout: float = 3.0
    read_timeout: float = 5.0
    banner_wait: float = 2.0
    probe_wait: float = 2.0
    max_bytes: int = 8192
    text_len: int = 512
    max_redirects: int = 3
    user_agent: str = "Mozilla/5.0 (compatible; internal-asset-audit)"
    credential_check: bool = True   # SSH/Telnet 기본 계정 점검 수행 여부
    cred_timeout: float = 6.0       # 한 번 시도의 제한 시간(초)
    cred_delay: float = 0.4         # 시도 사이 간격(초)


@dataclass
class _Ctx:
    """한 포트를 점검하는 동안 모은 원자료."""
    rec: PortRecord
    responded: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    banner_raw: bytes = b""
    banner_from: str = ""
    tls: Optional[dict] = None
    https: Optional[dict] = None
    http: Optional[dict] = None
    detected_hint: str = ""   # DB 전용 프로브가 확정한 서비스 라벨


def recv_some(sock: socket.socket, limit: int, first_wait: float, extra_wait: float = 0.3) -> bytes:
    """첫 응답은 first_wait 동안, 이어지는 줄(멀티라인 배너)은 extra_wait 동안 더 받음."""
    sock.settimeout(first_wait)
    try:
        chunk = sock.recv(limit)
    except (socket.timeout, TimeoutError):
        return b""
    if not chunk:
        return b""
    buf = bytearray(chunk)
    sock.settimeout(extra_wait)
    while len(buf) < limit:
        try:
            chunk = sock.recv(limit - len(buf))
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
    return bytes(buf)


class Prober:
    def __init__(self, cfg: ProbeConfig, silent_limit: int = 20,
                 subnet_limit: int = 10, subnet_bits: int = 24,
                 skip_networks: Optional[list] = None,
                 dense_subnets: Optional[set] = None,
                 exclude_ips: Optional[dict] = None,
                 checks: Optional[check_engine.CheckSet] = None):
        self.cfg = cfg
        # 점검 모듈(checks/*.yaml, *.py). 지정하지 않으면 기본 모듈 전체
        self.checks = (checks if checks is not None
                       else check_engine.load_checks(BUILTIN_CHECKS_DIR)).bind(self)
        self.ssl_ctx = make_legacy_ssl_context()
        self._local = threading.local()
        # IP별 무응답 누적 → 기준 이상이면 해당 IP 나머지 포트 생략
        self.silent_limit = silent_limit
        self._silent: dict[str, int] = {}
        self._given_up: set[str] = set()
        # 대역(/subnet_bits)별 '생략된 IP' 누적 → 기준 이상이면 대역 전체 생략
        self.subnet_limit = subnet_limit
        self.subnet_bits = subnet_bits
        self._subnet_count: dict[str, int] = {}
        self._subnet_dropped: set[str] = set()
        # 사전 지정 제외 대역/IP (main 에서 직접 입력). 처음부터 건너뜀
        self.skip_networks = skip_networks or []
        # 밀집 대역: nmap 에서 한 대역에 IP 가 과도하게 탐지된 경우 (위장 의심)
        self.dense_subnets = dense_subnets or set()
        # 특정 포트(기본 9100 프린터)가 열려 점검에서 뺄 IP → {ip: 열린포트}
        self.exclude_ips = exclude_ips or {}
        self._lock = threading.Lock()

    def skip_match(self, ip: str) -> str:
        """IP 가 사전 지정 제외 대역에 들면 그 대역 문자열, 아니면 빈 문자열."""
        if not self.skip_networks:
            return ""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return ""
        for net in self.skip_networks:
            if addr.version == net.version and addr in net:
                return str(net)
        return ""

    def subnet_of(self, ip: str) -> str:
        """IP 가 속한 대역 문자열(예: 1.1.1.0/24). 파싱 불가하면 빈 문자열."""
        try:
            return str(ipaddress.ip_network(f"{ip}/{self.subnet_bits}", strict=False))
        except ValueError:
            return ""

    def _record_silent(self, ip: str, detected: str) -> None:
        if self.silent_limit <= 0 or detected not in ("silent", "unreachable"):
            return
        with self._lock:
            n = self._silent[ip] = self._silent.get(ip, 0) + 1
            if n < self.silent_limit or ip in self._given_up:
                return
            self._given_up.add(ip)
            log.warning("%s: 무응답 %d건 도달 → 이 IP 의 남은 포트 생략 "
                        "(방화벽/IDS 위장 응답 의심)", ip, n)
            # 이 IP 가 생략됨 → 대역 카운터 증가, 기준 넘으면 대역 전체 생략
            if self.subnet_limit <= 0:
                return
            sub = self.subnet_of(ip)
            if not sub:
                return
            c = self._subnet_count[sub] = self._subnet_count.get(sub, 0) + 1
            if c >= self.subnet_limit and sub not in self._subnet_dropped:
                self._subnet_dropped.add(sub)
                log.warning("%s: 생략된 IP %d개 도달 → 이 대역의 남은 IP 전체 생략",
                            sub, c)

    def is_dropped_subnet(self, ip: str) -> bool:
        if not self._subnet_dropped:
            return False
        return self.subnet_of(ip) in self._subnet_dropped

    @property
    def given_up(self) -> set[str]:
        return self._given_up

    @property
    def dropped_subnets(self) -> set[str]:
        return self._subnet_dropped

    # ── 저수준 ───────────────────────────────────────────────────────
    def _session(self) -> requests.Session:
        s = getattr(self._local, "session", None)
        if s is None:
            s = requests.Session()
            s.trust_env = False  # 환경변수 프록시로 내부 트래픽이 새지 않게
            s.mount("https://", LegacyTLSAdapter(self.ssl_ctx, max_retries=0))
            s.mount("http://", HTTPAdapter(max_retries=0))
            s.headers.update({"User-Agent": self.cfg.user_agent, "Accept": "*/*"})
            self._local.session = s
        return s

    def _connect(self, ip: str, port: int) -> socket.socket:
        return socket.create_connection((ip, port), timeout=self.cfg.connect_timeout)

    def _wrap(self, raw: socket.socket, sni: str) -> ssl.SSLSocket:
        return self.ssl_ctx.wrap_socket(raw, server_hostname=sni or None)

    def _listen(self, ip, port) -> tuple[bool, bytes, str]:
        try:
            sock = self._connect(ip, port)
        except OSError as e:
            return False, b"", short_err(e)
        with sock:
            try:
                return True, recv_some(sock, self.cfg.max_bytes, self.cfg.banner_wait), ""
            except OSError as e:
                return True, b"", short_err(e)

    def _send(self, ip, port, payload: bytes, sni: Optional[str] = None,
              listen_only: bool = False) -> tuple[bytes, str]:
        """평문(sni=None) 또는 TLS 위에서 요청 전송 후 응답 수신."""
        raw = None
        try:
            raw = self._connect(ip, port)
            sock = self._wrap(raw, sni) if sni is not None else raw
            with sock:
                if listen_only:
                    return recv_some(sock, self.cfg.max_bytes, self.cfg.banner_wait), ""
                sock.sendall(payload)
                return recv_some(sock, self.cfg.max_bytes, self.cfg.probe_wait), ""
        except (ssl.SSLError, OSError) as e:
            if raw:
                raw.close()
            return b"", short_err(e)

    def _tls(self, ip, port, sni: str) -> tuple[Optional[dict], str]:
        try:
            raw = self._connect(ip, port)
        except OSError as e:
            return None, f"tls: {short_err(e)}"
        try:
            with self._wrap(raw, sni) as s:
                cipher = s.cipher()
                info = {"tls_version": s.version() or "", "tls_cipher": cipher[0] if cipher else ""}
                der = s.getpeercert(binary_form=True)
                if der:
                    info.update(parse_cert(der))
                return info, ""
        except (ssl.SSLError, OSError) as e:
            raw.close()
            return None, f"tls: {short_err(e)}"

    # ── HTTP ─────────────────────────────────────────────────────────
    def _http_once(self, url: str, method: str = "GET", headers: Optional[dict] = None,
                   data: Optional[bytes] = None) -> tuple[Optional[dict], str]:
        try:
            resp = self._session().request(
                method, url, headers=headers, data=data, verify=False, stream=True,
                allow_redirects=False, timeout=(self.cfg.connect_timeout, self.cfg.read_timeout))
        except requests.RequestException as e:
            return None, short_err(e)
        body = bytearray()
        deadline = time.monotonic() + self.cfg.read_timeout * 2
        try:
            for chunk in resp.iter_content(4096):
                body += chunk
                if len(body) >= self.cfg.max_bytes or time.monotonic() > deadline:
                    break
        except (requests.RequestException, OSError):
            pass
        finally:
            resp.close()
        body = bytes(body[: self.cfg.max_bytes])

        charset = ""
        m = re.search(r"charset=([\w.-]+)", resp.headers.get("Content-Type", ""), re.I) \
            or re.search(rb"<meta[^>]+charset=[\"']?([\w.-]+)", body, re.I)
        if m:
            charset = m.group(1) if isinstance(m.group(1), str) else m.group(1).decode("ascii", "ignore")
        title = ""
        m = re.search(rb"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        if m:
            title = clean(decode_bytes(m.group(1), charset), 200)

        h = resp.headers
        ver = {10: "HTTP/1.0", 11: "HTTP/1.1", 20: "HTTP/2"}.get(getattr(resp.raw, "version", 11), "HTTP/1.1")
        parts = [f"{ver} {resp.status_code} {resp.reason or ''}".strip()]
        for name in ("Server", "X-Powered-By", "WWW-Authenticate", "Location",
                     "X-AspNet-Version", "X-Generator"):
            if name in h:
                parts.append(f"{name}: {h[name]}")
        if "Set-Cookie" in h:  # 쿠키는 이름만 (세션 값 미기록)
            names = re.findall(r"(?:^|,\s*)([^=;,\s]+)=", h["Set-Cookie"])
            parts.append("Set-Cookie: " + ",".join(dict.fromkeys(names)))
        body_text = decode_bytes(body, charset)
        return {
            "url": url, "status": resp.status_code, "server": h.get("Server", ""),
            "title": title, "location": h.get("Location", ""),
            "auth": h.get("WWW-Authenticate", ""), "body": body_text,
            "headers": "\n".join(f"{k}: {v}" for k, v in h.items()),
            "summary": " | ".join(parts) + (" || " + body_text if body_text else ""),
            "wants_tls": resp.status_code == 400 and re.search(r"https|ssl|tls", body_text, re.I) is not None,
        }, ""

    def _http(self, scheme: str, ip: str, port: int) -> tuple[Optional[dict], str]:
        """같은 호스트:포트 안의 리다이렉트는 따라가서 최종 페이지까지 수집."""
        url = f"{scheme}://{fmt_host(ip)}:{port}/"
        chain: list[dict] = []
        for _ in range(self.cfg.max_redirects + 1):
            res, err = self._http_once(url)
            if res is None:
                if not chain:
                    return None, f"{scheme}: {err}"
                break
            chain.append(res)
            if not (300 <= res["status"] < 400 and res["location"]):
                break
            nxt = urljoin(url, res["location"])
            p = urlsplit(nxt)
            default = 443 if p.scheme == "https" else 80
            if p.scheme != scheme or (p.hostname or "").lower() != ip.lower() \
                    or (p.port or default) != port or nxt == url:
                break
            url = nxt
        first, last = chain[0], chain[-1]
        return {
            "status": "→".join(str(c["status"]) for c in chain),
            "server": first["server"] or last["server"],
            "title": last["title"] or first["title"],
            "final_url": last["url"] if len(chain) > 1 else "",
            "location": first["location"],
            "auth": first["auth"] or last["auth"],
            "body": last["body"],
            "headers": last["headers"],
            "last_status": last["status"],
            "summary": last["summary"],
            "wants_tls": first["wants_tls"],
        }, ""

    # ── 점검 흐름 ────────────────────────────────────────────────────
    def static_skip_result(self, rec: PortRecord) -> Optional[ProbeResult]:
        """
        접속 전에 이미 제외가 확정되는 경우의 결과. 진행률 분모에서 빠진다.
        (UDP/비-open 상태, 수동 제외 목록, 밀집 대역) → 그 외에는 None.
        무응답 누적으로 '점검 중' 생기는 동적 생략은 여기 포함하지 않는다.
        """
        if rec.ip in self.exclude_ips:   # 9100 등 지정 포트가 열린 IP: 전 포트 제외(결과는 남김)
            return ProbeResult(detected="skipped",
                               findings=f"포트 {self.exclude_ips[rec.ip]} 열림(프린터 추정)으로 "
                                        f"IP 점검 제외")
        if rec.protocol != "tcp":
            return ProbeResult(detected="skipped",
                               findings=f"{rec.protocol.upper()} 는 접속 점검 대상 아님")
        if rec.state not in PROBE_STATES:
            return ProbeResult(detected="skipped", findings=f"nmap 상태 {rec.state}")
        pre = self.skip_match(rec.ip)
        if pre:
            return ProbeResult(detected="skipped", findings=f"사전 지정 제외 대역({pre})")
        if self.dense_subnets and self.subnet_of(rec.ip) in self.dense_subnets:
            return ProbeResult(detected="skipped",
                               findings=f"밀집 대역({self.subnet_of(rec.ip)}, "
                                        f"nmap 탐지 IP 과다)으로 제외")
        return None

    def probe(self, rec: PortRecord) -> ProbeResult:
        static = self.static_skip_result(rec)
        if static is not None:
            return static
        # 점검 중 누적으로 결정되는 동적 생략
        if self.is_dropped_subnet(rec.ip):
            return ProbeResult(
                detected="skipped",
                findings=f"동일 대역({self.subnet_of(rec.ip)}) 생략 IP "
                         f"{self.subnet_limit}개 이상으로 점검 생략")
        if rec.ip in self._given_up:
            return ProbeResult(
                detected="skipped",
                findings=f"동일 IP 무응답 {self.silent_limit}건 이상으로 점검 생략")
        t0 = time.monotonic()
        try:
            r = self._probe(rec)
        except Exception as e:  # 한 포트 오류가 전체를 멈추지 않도록
            log.debug("예외 %s:%s", rec.ip, rec.port, exc_info=True)
            r = ProbeResult(detected="error", error=f"{type(e).__name__}: {e}"[:200])
        r.elapsed_ms = int((time.monotonic() - t0) * 1000)
        self._record_silent(rec.ip, r.detected)
        return r

    def _probe_order(self, rec: PortRecord) -> list[tuple]:
        """
        이 포트에 보낼 능동 프로브 순서. 포트 번호나 nmap 서비스명이 DB 로 보이면
        그 DB 전용 프로브를 맨 앞에 두고, 이어서 범용 프로브를 시도한다.
        반환: (name, payload, matcher 또는 None, label) 목록.
        """
        svc = rec.service.lower()
        hinted, others = [], []
        for name, payload, ports, services, matcher, label in DB_PROBES:
            item = (name, payload, matcher, label)
            if rec.port in ports or any(s in svc for s in services):
                hinted.append(item)
            else:
                others.append(item)
        generic = [(n, p, None, "") for n, p in ACTIVE_PROBES]
        # 힌트 있는 DB 프로브만 앞에 두고 범용 프로브로 이어감.
        # (힌트 없는 포트의 DB 는 범용 프로브 응답의 ORA-/FATAL 등 시그니처로 식별)
        return hinted + generic

    def _probe(self, rec: PortRecord) -> ProbeResult:

        # 포트를 전담하는 점검 모듈(예: AJP 8009 GhostCat)이 있으면 일반 식별 대신 실행
        taken = self._takeover(rec)
        if taken is not None:
            return taken

        c = _Ctx(rec)
        ip, port, sni = rec.ip, rec.port, rec.hostname

        # 1) 접속 + 선배너
        reachable, data, err = self._listen(ip, port)
        if not reachable:
            return ProbeResult(detected="unreachable", error=err)
        if data:
            c.banner_raw, c.banner_from = data, "banner"
            c.responded.append("banner")
        else:
            # 2) TLS → HTTPS / TLS 위 서비스
            c.tls, e = self._tls(ip, port, sni)
            if c.tls:
                c.responded.append("tls")
                c.https, e2 = self._http("https", ip, port)
                if c.https:
                    c.responded.append("https")
                else:
                    c.errors.append(e2)
                    d, _ = self._send(ip, port, b"", sni=sni, listen_only=True)
                    name = "banner"
                    if not d:
                        for name, payload in ACTIVE_PROBES:
                            d, _ = self._send(ip, port, payload, sni=sni)
                            if d:
                                break
                    if d:
                        c.banner_raw, c.banner_from = d, f"tls-{name}"
                        c.responded.append(f"tls-{name}")
            else:
                c.errors.append(e)

            # 3) 평문 HTTP (TLS 포트여도 시도: 평문/암호 동시 운영, 설정 오류 확인)
            c.http, e = self._http("http", ip, port)
            if c.http:
                c.responded.append("http")
            else:
                c.errors.append(e)

            # 4) 여기까지 아무것도 못 찾았으면 능동 프로브
            #    포트/서비스가 DB 로 보이면 그 DB 전용 프로브를 먼저 보냄.
            #    식별되는 응답이 나올 때까지 계속 시도하고, 끝내 식별이 안 되면
            #    첫 응답을 미식별 배너로 남긴다(앞선 응답에 갇히지 않도록).
            if not (c.tls or c.http):
                e = ""
                fallback: Optional[tuple[bytes, str]] = None
                for name, payload, matcher, label in self._probe_order(rec):
                    d, e = self._send(ip, port, payload)
                    if not d:
                        continue
                    if matcher is not None and matcher(d):       # DB 전용 프로브 확정
                        c.banner_raw, c.banner_from = d, f"probe:{name}"
                        c.detected_hint = label
                        c.responded.append(f"probe:{name}")
                        break
                    svc = identify(d)
                    if svc:                                      # 범용 프로브로 식별됨
                        if svc == "redis" and payload != REDIS_PING:
                            d2, _ = self._send(ip, port, REDIS_PING)  # 인증 필요 여부 확인
                            if d2:
                                d, name = d2, "redis"
                        c.banner_raw, c.banner_from = d, f"probe:{name}"
                        c.responded.append(f"probe:{name}")
                        break
                    if fallback is None:                         # 미식별 응답은 보관하고 계속
                        fallback = (d, name)
                else:
                    if fallback:
                        c.banner_raw, c.banner_from = fallback
                        c.responded.append(f"probe:{fallback[1]}")
                    else:
                        c.errors.append(f"probe: {e or 'no response'}")

        return self._summarize(c)

    # ── 결과 정리 + 소견 ─────────────────────────────────────────────
    def _summarize(self, c: _Ctx) -> ProbeResult:
        rec, r, f = c.rec, ProbeResult(), []
        L = self.cfg.text_len
        r.responded = ",".join(c.responded)
        if c.tls:
            for k, v in c.tls.items():
                setattr(r, k, v)
        if c.banner_raw:
            r.banner = clean(decode_bytes(c.banner_raw), L)

        plain_real = c.http is not None and not c.http["wants_tls"]
        web = c.https or (c.http if plain_real else None)
        if web:
            r.http_status, r.http_title = web["status"], web["title"]
            r.http_server = clean(web["server"], 200)
            r.http_final_url = web["final_url"]
            r.http_response = clean(web["summary"], L)

        # 실제 서비스 판정
        sig = c.detected_hint or (identify(c.banner_raw) if c.banner_raw else "")
        if c.https:
            r.detected = "https"
        elif plain_real:
            r.detected = "http"
        elif c.tls:
            r.detected = f"tls/{sig}" if sig else "tls"
        elif c.banner_raw:
            r.detected = sig or "unknown"
        else:
            r.detected = "silent"
            f.append("응답 없음(수동 확인 필요)")
        if c.https and plain_real:
            f.append("HTTP·HTTPS 동시 응답")

        # nmap 식별과 비교
        base = r.detected.split("/")[-1] if r.detected.startswith("tls/") else r.detected
        nmap_svc = rec.service.lower().replace("ssl/", "")
        if base not in ("silent", "unknown", "tls", ""):
            if not nmap_svc or nmap_svc == "unknown":
                f.append(f"nmap 미식별 서비스 → {r.detected}")
            elif nmap_svc not in NMAP_ALIASES.get(base, {base}) and base not in nmap_svc:
                f.append(f"nmap 식별과 다름(nmap={rec.service}, 실제={r.detected})")

        # 점검 모듈(웹·TLS·평문 서비스·기본 계정 등): checks/ 와 사용자 모듈을 order 순서로
        base_findings = list(f)   # 모듈 실행 전의 식별 단계 소견(모듈 소견과 분리 저장)
        errors = list(c.errors)
        target = self._target(rec, r, c, web)
        trace: list = []
        check_engine.run_checks(self.checks.post, target, f, errors, trace)
        editor = self._trace()
        if editor is not None:    # 웹 편집기 테스트용 trace 도 채운다
            editor.extend(trace)
        module_errors = errors[len(c.errors):]

        if not web and not c.banner_raw and c.errors:
            r.error = "; ".join(dict.fromkeys(filter(None, c.errors)))
        if module_errors:
            r.error = "; ".join(filter(None, [r.error] + module_errors))
        r.findings = "; ".join(f)
        r.check_trace = _trace_json(base_findings, trace)
        return r

    # ── 점검 모듈 연결 ───────────────────────────────────────────────
    def _trace(self) -> Optional[list]:
        """모듈 테스트(웹 편집기) 때만 모듈별 실행 결과를 모은다."""
        return getattr(self._local, "trace", None)

    def _target(self, rec: PortRecord, r: ProbeResult, c: Optional[_Ctx] = None,
                web: Optional[dict] = None, plain_real: bool = False) -> check_engine.Target:
        t = check_engine.Target(
            ip=rec.ip, port=rec.port, protocol=rec.protocol, hostname=rec.hostname,
            service=rec.service, product=rec.product, version=rec.version,
            detected=r.detected, responded=r.responded, banner=r.banner)
        if c is not None:
            t.banner_raw = c.banner_raw
            t.tls = dict(c.tls) if c.tls else None
        if web:
            t.web = self._web_fields(web, "https" if web is c.https else "http")
        return t

    @staticmethod
    def _web_fields(web: dict, scheme: str) -> dict:
        """_http() 응답을 점검 모듈이 보는 web 값으로."""
        return {
            "scheme": scheme, "status": web["last_status"], "status_chain": web["status"],
            "title": web["title"], "server": web["server"], "final_url": web["final_url"],
            "location": web["location"], "auth": web["auth"], "body": web["body"],
            "headers": web["headers"],
        }

    def _takeover(self, rec: PortRecord) -> Optional[ProbeResult]:
        """포트를 전담하는 모듈(takeover=True) 중 처음 맞는 것을 실행. 없으면 None."""
        for chk in self.checks.takeover:
            t = check_engine.Target(ip=rec.ip, port=rec.port, protocol=rec.protocol,
                                    hostname=rec.hostname, service=rec.service,
                                    product=rec.product, version=rec.version,
                                    detected=chk.id, responded=chk.id)
            if not chk.applies(t):
                continue
            findings: list[str] = []
            errors: list[str] = []
            trace: list = []
            check_engine.run_checks([chk], t, findings, errors, trace)
            editor = self._trace()
            if editor is not None:
                editor.extend(trace)
            if errors:   # 모듈 오류면 일반 식별로 넘어간다
                log.warning("%s:%d 전담 모듈 %s 오류 - 일반 식별로 진행", rec.ip, rec.port, chk.id)
                return None
            return ProbeResult(detected=t.detected, responded=t.responded,
                               findings="; ".join(findings),
                               check_trace=_trace_json([], trace))
        return None

    # ── 저장된 식별 정보 재사용(빠른 재점검) ─────────────────────────
    def evaluate_stored(self, rec: PortRecord, ident: dict) -> ProbeResult:
        """재프로빙 없이, 이전 점검이 저장한 식별 정보(ident)로 Target 을 만들어 점검 모듈만
        돌린다. 능동 모듈(기본계정·request 등)은 self.http/self.connect 로 라이브 접속한다.
        전담(takeover) 모듈은 재사용 모드에서도 라이브로 실행한다."""
        taken = self._takeover(rec)
        if taken is not None:
            return taken
        r = ProbeResult()
        for k in ("detected", "responded", "http_status", "http_server", "http_title",
                  "http_final_url", "http_response", "tls_version", "tls_cipher",
                  "cert_subject", "cert_san", "cert_issuer", "cert_not_after",
                  "cert_days_left", "banner"):
            setattr(r, k, ident.get(k, "") or "")
        t = check_engine.Target(
            ip=rec.ip, port=rec.port, protocol=rec.protocol, hostname=rec.hostname,
            service=ident.get("service") or rec.service, product=ident.get("product", ""),
            version=ident.get("version", ""), detected=r.detected, responded=r.responded,
            banner=r.banner, banner_raw=r.banner.encode())
        if r.tls_version or r.cert_subject:
            t.tls = {"tls_version": r.tls_version, "tls_cipher": r.tls_cipher,
                     "cert_subject": r.cert_subject, "cert_san": r.cert_san,
                     "cert_issuer": r.cert_issuer, "cert_not_after": r.cert_not_after,
                     "cert_days_left": r.cert_days_left}
        base = r.detected.split("/")[-1] if r.detected.startswith("tls/") else r.detected
        if base in ("http", "https") or r.http_status:
            # 본문·헤더는 저장하지 않으므로 첫 페이지만 새로 받는다. 없이 평가하면 본문을 보는 모듈이
            # '소견 없음'이 되어 이전 소견을 지운다. 받지 못하면 처음부터 다시 식별한다.
            scheme = "https" if base == "https" else "http"
            web, _ = self._http(scheme, rec.ip, rec.port)
            if web is None or (scheme == "http" and web["wants_tls"]):
                return self.probe(rec)
            r.http_status, r.http_title = web["status"], web["title"]
            r.http_server = clean(web["server"], 200)
            r.http_final_url = web["final_url"]
            r.http_response = clean(web["summary"], self.cfg.text_len)
            t.web = self._web_fields(web, scheme)
        base_findings: list = []
        try:
            ct = json.loads(ident.get("check_trace") or "")
            base_findings = ct.get("base") or []
        except (ValueError, TypeError, AttributeError):
            base_findings = []
        f = list(base_findings)
        errors: list = []
        trace: list = []
        check_engine.run_checks(self.checks.post, t, f, errors, trace)
        editor = self._trace()
        if editor is not None:
            editor.extend(trace)
        r.findings = "; ".join(f)
        r.check_trace = _trace_json(base_findings, trace)
        if errors:
            r.error = "; ".join(dict.fromkeys(filter(None, errors)))
        return r


# ════════════════════════════════════════════════════════════════════
#  5. 실행
# ════════════════════════════════════════════════════════════════════
def group_by_ip(records: list[PortRecord]) -> list[tuple[str, list[PortRecord]]]:
    """
    IP 단위로 묶고, IP 는 주소 순·포트는 낮은 번호 순으로 정렬.
    점검은 이 순서로 한 IP 씩 끝내고 다음 IP 로 넘어간다.
    """
    by_ip: dict[str, list[PortRecord]] = {}
    for r in records:
        by_ip.setdefault(r.ip, []).append(r)
    ordered = sorted(by_ip.items(),
                     key=lambda kv: sort_key(PortRecord(ip=kv[0])))
    return [(ip, sorted(ports, key=lambda r: r.port)) for ip, ports in ordered]


def find_dense_subnets(records: list[PortRecord], bits: int, limit: int) -> set:
    """한 대역에서 nmap 이 탐지한 서로 다른 IP 수가 limit 이상이면 그 대역 반환."""
    if limit <= 0:
        return set()
    ips_by_sub: dict[str, set] = {}
    for r in records:
        try:
            sub = str(ipaddress.ip_network(f"{r.ip}/{bits}", strict=False))
        except ValueError:
            continue
        ips_by_sub.setdefault(sub, set()).add(r.ip)
    return {sub for sub, ips in ips_by_sub.items() if len(ips) >= limit}


def find_exclude_ips(records: list[PortRecord], ports: set) -> dict:
    """지정 포트(기본 9100)가 open 인 IP → 그 IP 에서 열려 있던 포트. 전 포트 점검 제외용."""
    if not ports:
        return {}
    found: dict[str, int] = {}
    for r in records:
        if r.protocol == "tcp" and r.state == "open" and r.port in ports and r.ip not in found:
            found[r.ip] = r.port
    return found


def run(records: list[PortRecord], cfg: ProbeConfig, workers: int, output: str,
        safe: bool, silent_limit: int, subnet_limit: int, subnet_bits: int,
        skip_networks: Optional[list] = None, dense_limit: int = 253,
        omit_excluded: bool = False, exclude_if_open: Optional[set] = None,
        checks: Optional[check_engine.CheckSet] = None, ip_parallel: int = 1,
        identities: Optional[dict] = None) -> int:
    dense = find_dense_subnets(records, subnet_bits, dense_limit)
    exclude_ips = find_exclude_ips(records, exclude_if_open or set())
    prober = Prober(cfg, silent_limit, subnet_limit, subnet_bits, skip_networks, dense,
                    exclude_ips, checks)
    total = len(records)
    results: dict[tuple, ProbeResult] = {}

    # 접속 전에 제외가 확정된 포트는 스레드풀을 거치지 않고 바로 처리 →
    # 진행률 분모(planned)에서 빠져 '얼마나 남았는지'가 정확해진다.
    to_probe: list[PortRecord] = []
    for rec in records:
        static = prober.static_skip_result(rec)
        if static is not None:
            results[rec.key] = static
        else:
            to_probe.append(rec)
    planned = len(to_probe)
    groups = group_by_ip(to_probe)

    if skip_networks:
        log.info("사전 제외 대역 %d개: %s", len(skip_networks),
                 ", ".join(str(n) for n in skip_networks))
    if dense:
        log.warning("밀집 대역 %d개 제외 (/%d 에 탐지 IP %d개 이상): %s",
                    len(dense), subnet_bits, dense_limit, ", ".join(sorted(dense)))
    if exclude_ips:
        log.warning("지정 포트(%s) 열림으로 점검 제외한 IP %d개 (결과는 남김): %s",
                    ",".join(str(p) for p in sorted(exclude_if_open)), len(exclude_ips),
                    ", ".join(sorted(exclude_ips, key=lambda x: sort_key(PortRecord(ip=x)))))
    log.info("점검 시작: 점검 대상 IP %d개 / 포트 %d건 (전체 %d건 중 제외 %d건), "
             "IP당 동시 %d개, IP별 무응답 생략 기준 %s, /%d 대역 생략 기준 %s",
             len(groups), planned, total, total - planned, workers,
             silent_limit if silent_limit > 0 else "사용 안 함",
             subnet_bits, subnet_limit if subnet_limit > 0 else "사용 안 함")
    identities = identities or {}
    if identities:
        log.info("저장된 식별 정보 재사용: %d개 포트는 재프로빙 없이 평가(능동 모듈은 접속)", len(identities))
    ip_parallel = max(1, ip_parallel)

    t0 = time.monotonic()
    interrupted = False
    done = 0
    done_lock = threading.Lock()

    def probe_one(rec: PortRecord) -> ProbeResult:
        ident = identities.get(rec.key)
        if ident is not None:
            return prober.evaluate_stored(rec, ident)
        return prober.probe(rec)

    def probe_ip(ip, ports) -> dict:
        """한 IP 의 포트들을 workers 개까지 동시에 점검하고 결과를 돌려준다."""
        nonlocal done
        out: dict = {}
        pool = ThreadPoolExecutor(max_workers=workers)
        futures = {pool.submit(probe_one, rec): rec for rec in ports}
        try:
            for fut in as_completed(futures):
                rec, res = futures[fut], fut.result()
                out[rec.key] = res
                with done_lock:
                    done += 1
                    d = done
                if res.detected != "skipped":
                    log.info("[%*d/%d] %s:%d/%s %-12s %s", len(str(planned)), d, planned,
                             rec.ip, rec.port, rec.protocol, res.detected,
                             (res.findings or res.http_title or res.banner or res.error)[:90])
        finally:
            pool.shutdown(wait=True)
        return out

    if ip_parallel <= 1:
        # IP 하나씩 끝내고 다음 IP 로. 한 IP 안에서만 동시에 workers 개 접속.
        for ip, ports in groups:
            try:
                results.update(probe_ip(ip, ports))
            except KeyboardInterrupt:
                interrupted = True
                log.warning("중단 요청 - 점검 %d/%d건 완료 후 저장합니다.", done, planned)
                break
    else:
        # 여러 IP 를 동시에(ip_parallel개) 점검. 총 동시 접속은 ip_parallel×workers 까지.
        outer = ThreadPoolExecutor(max_workers=ip_parallel)
        futs = {outer.submit(probe_ip, ip, ports): ip for ip, ports in groups}
        try:
            for fut in as_completed(futs):
                results.update(fut.result())
        except KeyboardInterrupt:
            interrupted = True
            log.warning("중단 요청 - 점검 %d/%d건 완료 후 저장합니다.", done, planned)
            outer.shutdown(wait=False, cancel_futures=True)
        else:
            outer.shutdown(wait=True)

    stats: dict[str, int] = {}
    for res in results.values():
        stats[res.detected] = stats.get(res.detected, 0) + 1
    flagged = sum(1 for r in results.values() if r.findings and r.detected != "skipped")
    probed = sum(1 for rec in to_probe
                 if results.get(rec.key) and results[rec.key].detected != "skipped")
    dynamic_skipped = done - probed  # 점검 중 무응답/대역 드롭으로 생략된 수
    log.info("점검 완료 %.1f초 | 실제 점검 %d건, 동적 생략 %d건, 사전 제외 %d건",
             time.monotonic() - t0, probed, dynamic_skipped, total - planned)
    log.info("식별 결과 | %s | 소견 있는 포트 %d건",
             ", ".join(f"{k}={v}" for k, v in sorted(stats.items())), flagged)
    if prober.given_up:
        log.warning("무응답 과다로 생략된 IP %d개: %s", len(prober.given_up),
                    ", ".join(sorted(prober.given_up, key=lambda x: sort_key(PortRecord(ip=x)))))
    if prober.dropped_subnets:
        log.warning("생략 IP 과다로 통째로 건너뛴 대역 %d개: %s", len(prober.dropped_subnets),
                    ", ".join(sorted(prober.dropped_subnets)))

    Path(output).parent.mkdir(parents=True, exist_ok=True)
    written = omitted = 0
    with open(output, "w", encoding=CSV_ENCODING, newline="") as fh:
        w = csv.writer(fh)
        w.writerow(OUTPUT_COLUMNS)
        for rec in records:
            res = results.get(rec.key)
            if res is None:
                res = ProbeResult(detected="not-run", error="중단으로 미점검")
            if omit_excluded and is_group_excluded(res):
                omitted += 1
                continue
            row = list(asdict(rec).values()) + list(asdict(res).values())
            w.writerow([excel_safe(v) for v in row] if safe else row)
            written += 1
    tail = f", 제외 대역/IP 행 {omitted}건 생략" if omitted else ""
    log.info("저장 완료: %s (%d건%s)", output, written, tail)
    return 130 if interrupted else 0


def parse_networks(items: list[str]) -> list:
    """'1.1.1.0/24' 나 단일 IP '1.1.1.5' 문자열을 네트워크 객체로. 잘못된 값은 종료."""
    nets = []
    for s in items:
        s = s.strip()
        if not s or s.startswith("#"):
            continue
        try:
            nets.append(ipaddress.ip_network(s, strict=False))
        except ValueError as e:
            sys.exit(f"제외 대역 형식 오류: {s!r} ({e})")
    return nets


def main(argv: Optional[list[str]] = None) -> int:
    # ── 점검에서 제외할 대역/IP (여기에 직접 입력) ──────────────────────
    # /24 대역이나 단일 IP 를 문자열로 추가하면 처음부터 접속 없이 건너뜁니다.
    # 결과 CSV 에는 detected=skipped, findings=사전 지정 제외 대역(...) 으로 남습니다.
    SKIP_NETWORKS = [
  
    ]

    p = argparse.ArgumentParser(
        description="nmap XML 의 모든 포트를 실제 접속해 다각도로 점검하고 CSV 로 저장",
        epilog=r"예) python nmap_audit.py D:\scan\data -o result.csv")
    p.add_argument("paths", nargs="+", help="nmap XML 파일 또는 디렉터리 (여러 개 가능)")
    p.add_argument("-o", "--output", required=True, help="결과 CSV 경로")
    p.add_argument("-r", "--recursive", action="store_true", help="하위 디렉터리까지 XML 검색")
    p.add_argument("-w", "--workers", type=int, default=20,
                   help="한 IP 안에서 동시에 접속할 포트 수 (기본 5). "
                        "IP 는 한 번에 하나씩 순서대로 점검")
    p.add_argument("--silent-limit", type=int, default=10,
                   help="같은 IP 에서 무응답(응답 없음/접속 불가)이 이 수에 도달하면 "
                        "남은 포트 생략 (기본 20, 0 = 사용 안 함)")
    p.add_argument("--subnet-skip", type=int, default=0,
                   help="같은 대역에서 위 기준으로 생략된 IP 가 이 수에 도달하면 "
                        "그 대역의 남은 IP 전체 생략 (기본 10, 0 = 사용 안 함)")
    p.add_argument("--subnet-bits", type=int, default=24,
                   help="대역 판단 프리픽스 길이 (기본 24 → /24)")
    p.add_argument("--dense-limit", type=int, default=253,
                   help="한 대역에서 nmap 이 탐지한 IP 가 이 수 이상이면 (위장 의심) "
                        "그 대역 전체를 처음부터 제외 (기본 253, 0 = 사용 안 함). "
                        "기본값은 /24 기준")
    p.add_argument("--omit-excluded", action="store_true",
                   help="무응답 대역 드롭·IP 생략·밀집 대역·수동 제외로 통째 제외된 포트는 "
                        "결과 CSV 에서도 빼서 파일 크기를 줄임 "
                        "(실제 점검한 포트와 silent 포트는 남김)")
    p.add_argument("--exclude-if-open", default="",
                   help="이 포트(들)가 open 인 IP 는 전 포트 점검 제외 (기본 9100 프린터). "
                        "결과 CSV 에는 사유와 함께 남김. 쉼표로 여러 개, 빈 값이면 끔")
    p.add_argument("--open-only", action="store_true",
                   help="nmap 이 open 으로 본 포트만 점검 (기본: filtered 등도 접속 시도)")
    p.add_argument("--connect-timeout", type=float, default=3.0, help="접속 타임아웃 초 (기본 3)")
    p.add_argument("--read-timeout", type=float, default=5.0, help="HTTP 응답 타임아웃 초 (기본 5)")
    p.add_argument("--banner-wait", type=float, default=2.0, help="서버 선배너 대기 초 (기본 2)")
    p.add_argument("--probe-wait", type=float, default=2.0, help="프로브별 응답 대기 초 (기본 2)")
    p.add_argument("--text-len", type=int, default=512, help="배너/응답 컬럼 최대 길이 (기본 512)")
    p.add_argument("--no-excel-safe", action="store_true", help="수식 주입 방지(' 접두) 끄기")
    p.add_argument("-v", "--verbose", action="store_true", help="디버그 로그")
    args = p.parse_args(argv)

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname).1s %(message)s",
                        datefmt="%H:%M:%S", stream=sys.stderr)
    if args.workers < 1:
        p.error("--workers 는 1 이상이어야 합니다.")
    if args.open_only:
        PROBE_STATES.intersection_update({"open"})

    records = load_targets(args.paths, args.recursive)
    cfg = ProbeConfig(connect_timeout=args.connect_timeout, read_timeout=args.read_timeout,
                      banner_wait=args.banner_wait, probe_wait=args.probe_wait,
                      text_len=args.text_len)
    if not 0 < args.subnet_bits <= 32:
        p.error("--subnet-bits 는 1~32 사이여야 합니다.")
    try:
        exclude_if_open = {int(x) for x in args.exclude_if_open.split(",") if x.strip()}
    except ValueError:
        p.error("--exclude-if-open 는 쉼표로 구분된 포트 번호여야 합니다 (예: 9100,515)")
    skip_networks = parse_networks(SKIP_NETWORKS)
    return run(records, cfg, args.workers, args.output, not args.no_excel_safe,
               args.silent_limit, args.subnet_skip, args.subnet_bits, skip_networks,
               args.dense_limit, args.omit_excluded, exclude_if_open)


if __name__ == "__main__":
    sys.exit(main())

  
