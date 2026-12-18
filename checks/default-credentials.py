# -*- coding: utf-8 -*-
"""
SSH / Telnet 기본 계정 점검 — 인가된 내부 점검 전용

흔한 기본 계정 소수를 순서대로 시도하고, 한 호스트에서 처음 성공하면 즉시 멈추고
연결을 끊는다. 어떤 명령도 실행하지 않는다.
  * CREDENTIAL_CHECK=0 이면 건너뜀 (ProbeConfig.credential_check)
  * DEFAULT_CREDENTIALS=user:pass,user:pass ... 로 목록 변경
"""
import logging
import os
import re
import time

from scanscope.checks import Check, Result

DEFAULT_CREDENTIALS = [
    ("admin", "admin"), ("admin", "password"), ("admin", "admin123"),
    ("admin", "1234"), ("root", "root"), ("root", "toor"),
    ("root", "password"), ("root", "admin"), ("user", "user"), ("guest", "guest"),
]

TELNET_FAIL = re.compile(rb"incorrect|failed|invalid|denied|bad|again|re-?enter", re.I)
TELNET_LOGIN = re.compile(rb"login:|username:|user ?name:", re.I)
TELNET_PASSWORD = re.compile(rb"password:|passcode:", re.I)
TELNET_SHELL = re.compile(rb"[\$#>]\s*$|last login|welcome|# $|\$ $", re.I)


def load_credentials() -> list:
    """DEFAULT_CREDENTIALS 환경변수(user:pass,user:pass ...)가 있으면 그걸, 없으면 기본 목록."""
    raw = os.environ.get("DEFAULT_CREDENTIALS", "").strip()
    if not raw:
        return DEFAULT_CREDENTIALS
    pairs = []
    for item in raw.split(","):
        item = item.strip()
        if not item or ":" not in item:
            continue
        user, _, pw = item.partition(":")
        pairs.append((user, pw))
    return pairs or DEFAULT_CREDENTIALS


def telnet_negotiate(sock, data: bytes) -> bytes:
    """IAC 옵션 협상은 모두 거절(WON'T/DON'T)하고, 협상 바이트를 제거한 텍스트만 돌려준다."""
    IAC, DONT, DO, WONT, WILL = 255, 254, 253, 252, 251
    out, reply, i = bytearray(), bytearray(), 0
    while i < len(data):
        b = data[i]
        if b == IAC and i + 2 < len(data):
            cmd, opt = data[i + 1], data[i + 2]
            if cmd == DO:
                reply += bytes([IAC, WONT, opt])
            elif cmd == WILL:
                reply += bytes([IAC, DONT, opt])
            i += 3
        elif b == IAC and i + 1 < len(data):
            i += 2
        else:
            out.append(b)
            i += 1
    if reply:
        try:
            sock.sendall(bytes(reply))
        except OSError:
            pass
    return bytes(out)


class DefaultCredentials(Check):
    id = "default-credentials"
    name = "SSH/Telnet 기본 계정"
    description = "흔한 기본 계정 10쌍으로 로그인 시도(성공 시 즉시 종료, 명령 실행 없음)"
    severity = "critical"
    order = 900
    detected = ["ssh", "telnet"]

    def run(self, target):
        if not self.cfg.credential_check:
            return None
        creds = load_credentials()
        if not creds:
            return None
        if target.base == "ssh":
            return self.ssh(target.ip, target.port, creds)
        if target.base == "telnet":
            return self.telnet(target.ip, target.port, creds)
        return None

    # ── SSH ───────────────────────────────────────────────────────
    def ssh(self, ip, port, creds):
        try:
            import paramiko
        except ImportError:
            return Result.unknown("paramiko 미설치로 SSH 계정 점검을 건너뜀")
        logging.getLogger("paramiko").setLevel(logging.CRITICAL)
        timeout = self.cfg.cred_timeout
        attempted = 0
        for user, pw in creds:
            attempted += 1
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            try:
                client.connect(ip, port=port, username=user, password=pw,
                               timeout=timeout, auth_timeout=timeout, banner_timeout=timeout,
                               allow_agent=False, look_for_keys=False)
            except paramiko.AuthenticationException:
                continue
            except (paramiko.SSHException, OSError) as e:
                return Result.unknown(f"SSH 계정 점검 중단: {self.error_text(e)} ({attempted}쌍 시도)")
            else:
                client.close()   # 성공: 아무 명령도 실행하지 않고 즉시 종료
                return Result.vulnerable(f"SSH 기본 계정 로그인 성공: {user}/{pw}")
            finally:
                try:
                    client.close()
                except Exception:
                    pass
                time.sleep(self.cfg.cred_delay)
        return Result.safe(f"SSH 기본 계정 {attempted}쌍 모두 로그인 거부")

    # ── Telnet ────────────────────────────────────────────────────
    def telnet(self, ip, port, creds):
        attempted = 0
        for user, pw in creds:
            attempted += 1
            result = self.telnet_try(ip, port, user, pw)
            if result == "vuln":
                return Result.vulnerable(f"Telnet 기본 계정 로그인 성공: {user}/{pw}")
            if result == "error":
                return Result.unknown(f"Telnet 계정 점검 중단(응답 불명확, {attempted}쌍 시도)")
            time.sleep(self.cfg.cred_delay)
        return Result.safe(f"Telnet 기본 계정 {attempted}쌍 모두 로그인 거부")

    def telnet_try(self, ip, port, user, pw) -> str:
        """한 쌍 시도. 'vuln' | 'fail' | 'error'. 로그인 성공이 분명할 때만 vuln."""
        deadline = time.monotonic() + self.cfg.cred_timeout
        try:
            sock = self.connect(ip, port)
        except OSError:
            return "error"

        def read_until(patterns):
            buf = bytearray()
            while time.monotonic() < deadline:
                sock.settimeout(max(0.3, deadline - time.monotonic()))
                try:
                    chunk = sock.recv(2048)
                except TimeoutError:   # socket.timeout
                    break
                except OSError:
                    return bytes(buf), None
                if not chunk:
                    break
                buf += telnet_negotiate(sock, chunk)
                for key, pat in patterns:
                    if pat.search(buf):
                        return bytes(buf), key
            return bytes(buf), None

        try:
            with sock:
                data, hit = read_until([("login", TELNET_LOGIN), ("pass", TELNET_PASSWORD)])
                if hit != "login":
                    return "error"
                sock.sendall(user.encode() + b"\r\n")
                data, hit = read_until([("pass", TELNET_PASSWORD), ("login", TELNET_LOGIN)])
                if hit != "pass":
                    return "error"
                sock.sendall(pw.encode() + b"\r\n")
                time.sleep(0.5)
                data, _ = read_until([("fail", TELNET_FAIL), ("login", TELNET_LOGIN), ("shell", TELNET_SHELL)])
                if TELNET_FAIL.search(data) or TELNET_LOGIN.search(data):
                    return "fail"   # 다시 로그인/실패 메시지 → 거부
                if TELNET_SHELL.search(data):
                    return "vuln"   # 셸 프롬프트로 보이면 성공
                return "fail"       # 애매하면 보수적으로 실패 처리
        except OSError:
            return "error"
