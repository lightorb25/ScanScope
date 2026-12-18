# -*- coding: utf-8 -*-
"""
웹 관리 UI 기본 계정 점검 — 인가된 내부 점검 전용

web-admin-page 가 이미 식별한 제품(제목·서버 헤더)을 보고, 해당 제품일 때만
흔한 기본 계정 소수를 순서대로 시도한다. 한 대상에서 처음 성공하면 즉시 멈춘다.
어떤 상태 변경(설정·배포·명령)도 하지 않고, 로그인 가부만 확인한다.

  * CREDENTIAL_CHECK=0 이면 건너뜀 (SSH/Telnet 모듈과 동일한 플래그)
  * WEB_DEFAULT_CREDENTIALS 로 제품별 쌍을 바꿀 수 있다
      예) grafana=admin:admin;tomcat=tomcat:tomcat,admin:admin;nexus=admin:admin123

대상이 많을 수 있으므로 제품당 시도 쌍을 1~3개로 제한한다(계정 잠금 위험 최소화).
"""
import base64
import json
import os
import time

from scanscope.checks import Check, Result

# 제품별 기본 계정(소수만). 잠금 정책이 있는 제품은 쌍을 더 줄인다.
DEFAULTS = {
    "grafana": [("admin", "admin")],
    "tomcat": [("tomcat", "tomcat"), ("admin", "admin"), ("tomcat", "s3cret")],
    "nexus": [("admin", "admin123")],
}


def load_overrides() -> dict:
    """WEB_DEFAULT_CREDENTIALS=grafana=u:p,u:p;tomcat=u:p 형식을 파싱."""
    raw = os.environ.get("WEB_DEFAULT_CREDENTIALS", "").strip()
    if not raw:
        return {}
    out: dict = {}
    for group in raw.split(";"):
        group = group.strip()
        if not group or "=" not in group:
            continue
        key, _, pairs = group.partition("=")
        key = key.strip().lower()
        creds = []
        for item in pairs.split(","):
            item = item.strip()
            if ":" in item:
                user, _, pw = item.partition(":")
                creds.append((user, pw))
        if creds:
            out[key] = creds
    return out


class WebDefaultCredentials(Check):
    id = "web-default-credentials"
    name = "웹 관리 UI 기본 계정"
    description = "Grafana/Tomcat Manager/Nexus 등 식별된 제품에 기본 계정 로그인 시도(성공 시 즉시 종료)"
    severity = "critical"
    order = 910
    detected = ["http", "https"]
    web = True

    def creds_for(self, product: str) -> list:
        return load_overrides().get(product, DEFAULTS.get(product, []))

    def run(self, target):
        if not self.cfg.credential_check:
            return None
        web = target.web or {}
        title = (web.get("title") or "")
        server = (web.get("server") or "")
        t = title.lower()

        if "grafana" in t:
            return self.grafana(target)
        if title.startswith("Apache Tomcat") or "coyote" in server.lower() or "/manager" in (web.get("location") or "").lower():
            return self.tomcat(target)
        if "nexus" in t:
            return self.nexus(target)
        return None

    # ── Grafana : POST /login (JSON) ──────────────────────────────
    def grafana(self, target):
        creds = self.creds_for("grafana")
        if not creds:
            return None
        attempted = 0
        for user, pw in creds:
            attempted += 1
            body = json.dumps({"user": user, "password": pw}).encode()
            resp, err = self.http(target, "/login", "POST",
                                  headers={"Content-Type": "application/json"}, data=body)
            if resp is None:
                return Result.unknown(f"Grafana 계정 점검 중단: {err} ({attempted}회 시도)")
            b = (resp.get("body") or "").lower()
            if resp["status"] == 200 and ("logged in" in b or "redirecturl" in b):
                return Result.vulnerable(f"Grafana 기본 계정 로그인 성공: {user}/{pw}")
            time.sleep(self.cfg.cred_delay)
        return Result.safe(f"Grafana 기본 계정 {attempted}쌍 모두 거부")

    # ── Tomcat/JBoss Manager : GET /manager/html (Basic) ──────────
    def tomcat(self, target):
        creds = self.creds_for("tomcat")
        if not creds:
            return None
        probe, err = self.http(target, "/manager/html", "GET")
        if probe is None:
            return Result.unknown(f"Tomcat Manager 점검 중단: {err}")
        if probe["status"] == 404:
            return None  # Manager 앱 없음 → 소견 없음
        if probe["status"] != 401:
            # 인증을 요구하지 않거나 다른 응답 — 보수적으로 수동 확인
            return Result.unknown(f"Tomcat Manager 응답 HTTP {probe['status']} (수동 확인)")
        attempted = 0
        for user, pw in creds:
            attempted += 1
            token = base64.b64encode(f"{user}:{pw}".encode()).decode()
            resp, err = self.http(target, "/manager/html", "GET",
                                  headers={"Authorization": f"Basic {token}"})
            if resp is None:
                return Result.unknown(f"Tomcat Manager 점검 중단: {err} ({attempted}회 시도)")
            if resp["status"] == 200:
                return Result.vulnerable(f"Tomcat Manager 기본 계정 로그인 성공: {user}/{pw}")
            time.sleep(self.cfg.cred_delay)
        return Result.safe(f"Tomcat Manager 기본 계정 {attempted}쌍 모두 거부")

    # ── Nexus : 관리 API 에 Basic 인증 ────────────────────────────
    def nexus(self, target):
        creds = self.creds_for("nexus")
        if not creds:
            return None
        attempted = 0
        for user, pw in creds:
            attempted += 1
            token = base64.b64encode(f"{user}:{pw}".encode()).decode()
            resp, err = self.http(target, "/service/rest/v1/security/users", "GET",
                                  headers={"Authorization": f"Basic {token}"})
            if resp is None:
                return Result.unknown(f"Nexus 계정 점검 중단: {err} ({attempted}회 시도)")
            if resp["status"] == 200:
                return Result.vulnerable(f"Nexus 기본 계정 로그인 성공: {user}/{pw}")
            if resp["status"] == 404:
                return None  # 관리 API 경로 아님 → 소견 없음
            time.sleep(self.cfg.cred_delay)
        return Result.safe(f"Nexus 기본 계정 {attempted}쌍 모두 거부")
