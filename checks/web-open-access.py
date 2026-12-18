# -*- coding: utf-8 -*-
"""
무인증 접근 점검 (Zeppelin / Jupyter) — 인가된 내부 점검 전용

제목으로 Zeppelin·Jupyter 를 식별한 뒤에만, 로그인 없이 쓰는 API 를 한 번 호출해
익명 접근이 가능한지 확인한다. 읽기 요청만 하고 어떤 노트북도 실행하지 않는다.
두 제품 모두 익명 접근이 열려 있으면 임의 코드 실행으로 이어질 수 있어 위험하다.
"""
from scanscope.checks import Check, Result


class WebOpenAccess(Check):
    id = "web-open-access"
    name = "Zeppelin/Jupyter 무인증"
    description = "Zeppelin·Jupyter 가 로그인 없이 접근 가능한지 읽기 API 1건으로 확인(노트북 실행 안 함)"
    severity = "high"
    order = 345
    detected = ["http", "https"]
    web = True

    def run(self, target):
        title = ((target.web or {}).get("title") or "")
        t = title.lower()
        if "zeppelin" in t:
            return self.zeppelin(target)
        if "jupyter" in t:
            return self.jupyter(target)
        return None

    def zeppelin(self, target):
        resp, err = self.http(target, "/api/notebook", "GET")
        if resp is None:
            return Result.unknown(f"Zeppelin 무인증 점검 중단: {err}")
        body = (resp.get("body") or "")
        if resp["status"] == 200 and '"status"' in body and '"OK"' in body:
            return Result.vulnerable("Zeppelin 익명 접근 허용 (로그인 없이 노트북 목록 조회 — 코드 실행 위험)")
        if resp["status"] in (401, 403) or (300 <= resp["status"] < 400):
            return Result.safe("Zeppelin 로그인 요구 (익명 접근 거부)")
        return Result.unknown(f"Zeppelin 응답 HTTP {resp['status']} (수동 확인)")

    def jupyter(self, target):
        resp, err = self.http(target, "/api/contents", "GET")
        if resp is None:
            return Result.unknown(f"Jupyter 무인증 점검 중단: {err}")
        body = (resp.get("body") or "")
        if resp["status"] == 200 and '"content"' in body:
            return Result.vulnerable("Jupyter 토큰/비밀번호 없이 접근 가능 (코드 실행 위험)")
        if resp["status"] in (401, 403) or (300 <= resp["status"] < 400):
            return Result.safe("Jupyter 인증 요구 (무인증 접근 거부)")
        return Result.unknown(f"Jupyter 응답 HTTP {resp['status']} (수동 확인)")
