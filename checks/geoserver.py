# -*- coding: utf-8 -*-
"""
GeoServer 점검 — 인가된 내부 점검 전용

웹 포트마다 먼저 GeoServer 실체를 '확실하게' 식별한 뒤에만 점검한다.
오탐 방지가 핵심: 우리가 요청한 경로(/geoserver/web/)를 서버가 리다이렉트 Location 이나
에러 본문에 그대로 돌려주면 'geoserver' 글자가 응답에 들어가므로, 단순히 'geoserver'
문자열이 있다고 GeoServer 로 보지 않는다.

식별은 둘 중 하나가 성립할 때만 확정한다.
  (A) REST about/version(.json/.xml) 이 200 으로 '구조가 맞는 GeoServer about 문서'를 돌려줌
      (resource name=GeoServer + Version). 가장 권위 있는 확인이자 버전의 유일한 출처.
  (B) /geoserver/web/ 가 (리다이렉트 추적 후) 200 이고 본문/타이틀에 실제 GeoServer Wicket UI
      마커가 있음 — 타이틀 "GeoServer", 로그인 폼 action "j_spring_security_check",
      "org.geoserver"/"GeoServerBasePage", "Powered by GeoServer". 우리가 요청한 소문자 경로
      에코(/geoserver/web/)만으로는 참이 되지 않도록 고유 토큰을 요구한다.
확정되지 않으면 아무 소견도 내지 않는다(None).

기본 계정 점검과 CVE(버전) 판정은 서로 독립적이다. 로그인 성공 여부와 무관하게 각각 소견을 낸다.
확정된 경우에만:
  1) 기본 관리자 계정(admin/geoserver) — 실제 폼 로그인(/geoserver/j_spring_security_check, Spring
     Security)으로만 판정한다. 성공=/geoserver/web/ 로 302, 실패=?error 붙은 URL 로 302.
     CSRF 필터를 통과하도록 같은 출처 Referer 를 붙인다. CREDENTIAL_CHECK=0 이면 건너뜀.
  2) 버전/CVE — 인증과 독립적으로 about/version 에서 '신뢰성 있게' 읽은 버전으로만
     CVE-2024-36401(OGC Filter 평가 RCE, critical) 취약 여부를 판정한다(패치: 2.25.2 / 2.24.4 /
     2.23.6 이상). 버전을 못 읽으면 '취약'으로 단정하지 않고 '확인 필요'로만 남긴다. 익명으로 버전을
     못 읽었고 기본 계정 로그인이 됐다면 그 세션으로 버전을 한 번 더 시도한다(정확도 향상용).
     실제 익스플로잇은 하지 않는다.

기본 계정은 WEB_DEFAULT_CREDENTIALS=geoserver=u:p,... 로 바꿀 수 있다.
"""
import os
import re
from urllib.parse import urlencode, urljoin, urlsplit

from scanscope.checks import Check, Result

DEFAULT_GEOSERVER_CREDS = [("admin", "geoserver")]

# CVE-2024-36401 패치 버전: 2.23.6 / 2.24.4 / 2.25.2 이상
PATCHED_36401 = {23: (23, 6), 24: (24, 4), 25: (25, 2)}

CVE_NOTE = ("CVE-2024-36401(OGC Filter 평가 RCE), CVE-2024-36404(GeoTools RCE), "
            "CVE-2023-25157(WFS SQLi)")

ABOUT_PATHS = ("/geoserver/rest/about/version.json", "/geoserver/rest/about/version.xml")


def load_creds() -> list:
    raw = os.environ.get("WEB_DEFAULT_CREDENTIALS", "")
    for group in raw.split(";"):
        key, _, pairs = group.strip().partition("=")
        if key.strip().lower() != "geoserver":
            continue
        creds = []
        for item in pairs.split(","):
            if ":" in item:
                u, _, p = item.strip().partition(":")
                creds.append((u.strip(), p.strip()))
        if creds:
            return creds
    return DEFAULT_GEOSERVER_CREDS


def parse_about(text: str):
    """about/version 응답이 '구조가 맞는 GeoServer about 문서'인지 확인하고 버전을 추출한다.
    반환 (is_geoserver_about, version|None). GeoServer 고유 구조가 없으면 (False, None).
    여기서 True 가 나와야 GeoServer 로 확정하고, 버전은 이 문서에서만 신뢰한다."""
    if not text:
        return False, None
    # resource name 이 GeoServer 인 about 문서라야 한다 (JSON: "@name":"GeoServer",
    # XML: <resource name="GeoServer">). 단순히 어딘가 'geoserver' 문자열만 있는 건 불인정.
    is_about = bool(
        re.search(r'["\']@?name["\']\s*:\s*["\']GeoServer["\']', text, re.I)
        or re.search(r'<resource\b[^>]*\bname\s*=\s*["\']GeoServer["\']', text, re.I))
    if not is_about:
        return False, None
    m = (re.search(r'["\']Version["\']\s*:\s*["\']?(\d+\.\d+(?:\.\d+)?)', text, re.I)
         or re.search(r'<Version>\s*(\d+\.\d+(?:\.\d+)?)', text, re.I))
    version = None
    if m:
        try:
            version = tuple(int(p) for p in m.group(1).split("."))
        except ValueError:
            version = None
    return True, version


def vulnerable_36401(ver) -> bool:
    """CVE-2024-36401 취약 버전인지. 2.x 만 판정(그 외는 보수적으로 취약 아님 처리)."""
    if not ver or len(ver) < 2 or ver[0] != 2:
        return False
    minor = ver[1]
    patch = ver[2] if len(ver) > 2 else 0
    if minor < 23:
        return True
    want = PATCHED_36401.get(minor)
    if want is None:          # 2.26 이상 등 → 패치 이후로 간주
        return False
    return patch < want[1]


class GeoServer(Check):
    id = "geoserver"
    name = "GeoServer 점검"
    description = "웹 포트에서 GeoServer 실체를 엄격히 식별한 뒤 기본계정(admin/geoserver)·버전/CVE(CVE-2024-36401 등)를 점검"
    severity = "critical"
    order = 905
    detected = ["http", "https"]
    web = True

    def run(self, target):
        # (B) /geoserver/web/ 의 실제 Wicket UI 식별. GeoServer 는 보통 /geoserver/web/ 를 200 으로
        # 바로 주지만, 세션 부여·경로 정규화로 302 → /geoserver/web/ 리다이렉트를 거치기도 하므로
        # 같은 호스트:포트 안에서 리다이렉트를 추적해 최종 200 페이지를 확인한다.
        resp = self.fetch_follow(target, "/geoserver/web/")
        strong_web = False
        if resp is not None and resp.get("status") == 200:
            strong_web = self.web_markers(resp.get("title") or "", resp.get("body") or "",
                                          resp.get("server") or "")

        # 버전(CVE 용)은 로그인과 독립적으로, 인증 없이 about/version 에서 먼저 시도한다.
        version, about_confirmed = self.read_version(target)

        # 기본 계정은 실제 폼 로그인(/geoserver/j_spring_security_check)으로만 판정한다.
        # 이 결과는 CVE 판정과 서로 의존하지 않는다.
        cred = None
        login_confirms = False
        if self.cfg.credential_check:
            cred, login_confirms, authed = self.check_login(target)
            # 익명으로 버전을 못 읽었고 기본 계정 로그인이 됐다면, 그 세션으로 버전을 한 번 더 시도
            # (버전 정확도 향상용 — CVE 소견 자체는 로그인 성공 여부와 무관하게 아래에서 항상 낸다).
            if version is None and authed:
                version, _ = self.read_version(target)

        # 셋 중 하나로 확실히 GeoServer 로 확인될 때만 소견을 낸다.
        if not (strong_web or about_confirmed or login_confirms):
            return None

        # 기본 계정 소견과 CVE 소견은 서로 독립적으로, 각각 낸다.
        results = []
        if cred is not None:
            results.append(cred)
        results.append(self.cve_result(version))
        return results

    def fetch_follow(self, target, path, max_hops: int = 4):
        """path 를 요청하고, 같은 호스트:포트 안의 리다이렉트(301/302/303/307/308)만 추적해
        최종 응답을 돌려준다. 다른 호스트/포트로의 리다이렉트나 순환은 추적하지 않는다."""
        seen = set()
        resp = None
        for _ in range(max_hops + 1):
            resp, _ = self.http(target, path, "GET")
            if resp is None:
                return None
            if resp.get("status") not in (301, 302, 303, 307, 308):
                return resp
            loc = resp.get("location") or ""
            if not loc:
                return resp
            nxt = urljoin(target.url(path), loc)
            p = urlsplit(nxt)
            host = (p.hostname or "").lower()
            port = p.port or (443 if p.scheme == "https" else 80)
            if (host and host != str(target.ip).lower()) or port != target.port:
                return resp
            newpath = p.path + (("?" + p.query) if p.query else "")
            if not newpath or newpath in seen:
                return resp
            seen.add(newpath)
            path = newpath
        return resp

    @staticmethod
    def web_markers(title: str, body: str, server: str) -> bool:
        """/geoserver/web/ 본문이 실제 GeoServer Wicket UI 인지. 요청 경로의 에코
        ('/geoserver/web/', 소문자)만으로는 참이 되지 않도록 GeoServer 고유·대문자 토큰을 요구한다.
        마커 근거:
          - Wicket pageTitle 기본값 "GeoServer" (<title>GeoServer</title>)
          - 비인증 /geoserver/web/ 로그인 폼 action "j_spring_security_check" (Spring Security)
          - Wicket 리소스/클래스 경로 "org.geoserver...", "GeoServerBasePage"
          - 푸터 "Powered by GeoServer"
        위 토큰들은 우리가 요청한 소문자 경로 에코로는 생기지 않는다."""
        b = body or ""
        bl = b.lower()
        if "GeoServer" in (title or ""):
            return True
        if "j_spring_security_check" in b:
            return True
        if "org.geoserver" in b or "GeoServerBasePage" in b:
            return True
        if "Powered by GeoServer" in b:
            return True
        if "GeoServer" in b and "wicket" in bl:
            return True
        if "geoserver" in (server or "").lower():
            return True
        return False

    def read_version(self, target):
        """REST about/version 에서 '구조가 맞는 GeoServer about 문서(200)'를 읽어 버전을 얻는다.
        인증 헤더를 붙이지 않으므로(= 익명, 또는 호출 전에 폼 로그인으로 세션이 인증된 경우 그 세션)
        기본 계정 판정과 독립적이다. 반환 (version|None, about_confirmed: bool).
        about_confirmed 는 구조가 맞는 about 문서를 받았을 때만 True(= GeoServer 확인 근거)."""
        for path in ABOUT_PATHS:
            r, _ = self.http(target, path, "GET")
            if r is None or r.get("status") != 200:
                continue
            ok, ver = parse_about(r.get("body") or "")
            if ok:
                return ver, True
        return None, False

    def check_login(self, target):
        """기본 계정(admin/geoserver)을 실제 폼 로그인(/geoserver/j_spring_security_check)으로 점검한다.
        Spring Security 폼 로그인: 성공 시 /geoserver/web/ 로 302, 실패 시 ?error 가 붙은 URL 로 302.
        반환 (cred: Result|None, login_confirms: bool, authed: bool).
          - login_confirms: 로그인 엔드포인트가 GeoServer(Spring Security)처럼 /geoserver/web 으로
            리다이렉트했는지(성공·실패 공통) → GeoServer 확인 근거.
          - authed: 기본 계정으로 로그인에 성공해 세션이 인증됐는지(버전 재조회에 활용).
        비-GeoServer 는 이 경로가 404 라서 cred=None, login_confirms=False 로 돌아간다."""
        creds = load_creds()
        tried = 0
        confirms = False
        # GeoServer CSRF 필터(Referer 검사)를 통과하도록 같은 출처 Referer 를 붙인다.
        base_headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Referer": target.url("/geoserver/web/"),
        }
        for user, pw in creds:
            tried += 1
            data = urlencode({"username": user, "password": pw}).encode()
            r, _ = self.http(target, "/geoserver/j_spring_security_check", "POST",
                             headers=base_headers, data=data)
            if r is None:
                continue
            st = r.get("status")
            locl = (r.get("location") or "").lower()
            if st in (301, 302, 303, 307, 308) and "/geoserver/web" in locl:
                confirms = True
                if "error" not in locl:   # 성공: ?error 없이 /geoserver/web/ 로 이동
                    return (Result.vulnerable(f"GeoServer 기본 계정 로그인 성공: {user}/{pw}"),
                            True, True)
        if confirms:   # 로그인 폼은 GeoServer 로 동작했으나 기본 계정은 모두 거부됨
            return Result.safe(f"GeoServer 기본 계정 {tried}쌍 거부"), True, False
        return None, False, False

    def cve_result(self, version):
        if version is None:
            return Result.unknown(
                f"GeoServer 노출 — 버전 확인 필요. 알려진 critical 취약점 영향 가능({CVE_NOTE}). "
                f"패치 버전 이상인지 확인(2.25.2 / 2.24.4 / 2.23.6↑)")
        vtxt = ".".join(map(str, version))
        if vulnerable_36401(version):
            return Result.vulnerable(
                f"GeoServer {vtxt} — CVE-2024-36401(OGC Filter 평가 RCE, critical) 취약 버전. "
                f"2.25.2 / 2.24.4 / 2.23.6 이상으로 패치 필요")
        return Result.info(
            f"GeoServer {vtxt} — CVE-2024-36401 패치 버전. 다른 취약점"
            "(CVE-2024-36404 GeoTools RCE, CVE-2023-25157 WFS SQLi 등)은 별도 확인 권장")
