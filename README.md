<div align="center">

<img src="static/scan-icon.svg" width="72" height="72" alt="ScanScope">

# ScanScope

**내부망 자산을 찾고, 점검 모듈로 취약 설정을 확인하는 웹 점검 콘솔**

[![release](https://img.shields.io/badge/release-v0.1-7c3aed)](#변경-이력)
[![python](https://img.shields.io/badge/Python-3.12-3776ab?logo=python&logoColor=white)](requirements.txt)
[![fastapi](https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi&logoColor=white)](requirements.txt)
[![nmap](https://img.shields.io/badge/Nmap-7.9x-0e83cd)](https://nmap.org)
[![docker](https://img.shields.io/badge/Docker-Compose-2496ed?logo=docker&logoColor=white)](compose.yaml)
[![sso](https://img.shields.io/badge/SSO-Keycloak-4d4d4d?logo=keycloak&logoColor=white)](#keycloak-sso)
[![air-gapped](https://img.shields.io/badge/air--gapped-ready-2ea44f)](#에어갭-배포)

[빠른 시작](#빠른-시작) · [동작 원리](#동작-원리) · [스크린샷](#스크린샷) · [설치](#설치) · [설정](#설정) · [사용 가이드](#사용-가이드) · [점검 모듈](#점검-모듈) · [보안](#보안-및-운영-주의)

</div>

---

ScanScope는 **허용된 내부 대역**을 Nmap으로 스캔해 살아 있는 IP와 열린 포트를 찾고(1단계 **자산 스캔**), 그 결과에 원하는 **점검 모듈**을 골라 실행해 소견을 남기는(2단계 **모듈 점검**) 관리자용 웹 앱입니다. 같은 스캔 결과에 모듈만 바꿔 여러 번 점검할 수 있고, 재점검하면 이전 결과와 비교해 **조치가 끝난 항목**을 바로 보여 줍니다.

- 대역 여러 개를 한 번에 등록하고, /24 단위로 나눠 Nmap을 병렬 실행
- 웹 디렉터리 리스팅, 평문 로그인, 구버전 TLS, Telnet/FTP, Redis 무인증, GhostCat 등 기본 모듈 15개
- 웹 편집기에서 YAML·Python 점검 모듈을 직접 만들고 테스트
- IP별 최신 현황, 조치 확인, CSV 내보내기
- Keycloak SSO 또는 로컬 관리자 로그인, 외부 CDN 없이 동작(에어갭 환경 지원)

> [!IMPORTANT]
> ScanScope는 **점검 권한이 있는 네트워크**에서만 사용하세요. 스캔 대상은 `.env`의 `ALLOWED_NETWORKS` 안으로 제한됩니다.

## 빠른 시작

Linux Docker 호스트에서 실행합니다(호스트 네트워크 사용).

```sh
git clone https://github.com/lightorb25/ScanScope.git
cd ScanScope
cp .env.example .env
```

`.env`에서 최소한 아래 세 값을 채웁니다. Keycloak 없이 먼저 써 보려면 `KEYCLOAK_*` 값을 모두 비워 두세요.

```dotenv
ADMIN_PASSWORD=고유한-긴-비밀번호
SESSION_SECRET=<openssl rand -hex 32 결과>
ALLOWED_NETWORKS=198.51.100.0/24,203.0.113.0/24   # 예시 값. 점검 권한이 있는 대역으로 바꾸세요
```

```sh
docker compose up -d --build
```

브라우저에서 `http://your-server:9801`에 접속해 `admin` / `ADMIN_PASSWORD`로 로그인합니다. **자산 스캔 → 새 스캔**에서 대역을 넣고 **스캔 시작**을 누르면 됩니다.

## 동작 원리

```mermaid
flowchart LR
    U([관리자 브라우저]) -->|대역 등록 / 모듈 선택| W[웹 scanner<br/>FastAPI :9801]
    W -->|작업 대기열| DB[(SQLite<br/>/data)]
    DB --> K[워커 worker]
    K -->|1단계 자산 스캔<br/>/24씩 병렬 Nmap| N[Nmap -sT -sV]
    N -->|IP·포트·서비스| DB
    K -->|2단계 모듈 점검<br/>서비스 확인 후 모듈 실행| M[점검 모듈<br/>YAML · Python]
    M -->|소견| DB
    DB --> W
    W -->|IP 현황 · 조치 확인 · CSV| U
```

1. **웹(`scanner`)과 워커(`worker`)** 가 같은 이미지와 데이터 볼륨을 공유하며 별도 컨테이너로 실행됩니다. 웹은 작업을 SQLite에 등록만 하고, 실제 스캔과 점검은 워커가 처리합니다. 두 컨테이너 모두 호스트 네트워크를 쓰므로 점검 트래픽은 Docker NAT 없이 서버 IP로 나갑니다.
2. **자산 스캔**: 대상 대역을 /24 단위로 나눠 Nmap을 동시에 여러 개(기본 4개) 실행합니다. 먼저 주요 TCP 포트 33개로 호스트 탐색(`-PS`)을 해서 응답이 없는 IP는 건너뛰고, 살아 있는 IP에 `-sT -sV -n -T4 --max-retries 2`로 상위 5000개(또는 전체) 포트를 스캔합니다. 결과는 IP·포트·Nmap 서비스로 저장됩니다.
3. **모듈 점검**: 저장된 스캔 결과의 각 포트에 직접 접속해 실제 서비스(HTTP, TLS, FTP, Telnet 등)를 확인한 뒤, 선택한 점검 모듈만 실행해 소견을 남깁니다. Nmap을 다시 돌리지 않으므로 빠르고, 모듈을 바꿔 같은 스캔에 여러 번 적용할 수 있습니다.
4. **조치 확인**: 재스캔이나 재점검을 하면 이전 점검과 비교해 `해소된 소견`, `남은 소견`, `새 소견`을 표시합니다.
5. 진행 중인 작업은 화면에서 로그를 2초마다 받아 보여 주고, 워커 응답(heartbeat)이 끊기면 작업을 `중단됨`으로 표시합니다.

## 스크린샷

> 아래 화면은 테스트용 루프백 주소(127.0.0.x)에 띄운 예제 서비스로 찍은 것입니다.

| 대시보드 | 새 스캔 |
| --- | --- |
| <img src="docs/images/dashboard.png" alt="대시보드"> | <img src="docs/images/new-scan.png" alt="새 스캔"> |
| **스캔 결과와 실시간 로그** | **점검 결과와 조치 확인** |
| <img src="docs/images/scan-detail.png" alt="스캔 상세"> | <img src="docs/images/audit-detail.png" alt="조치 확인"> |
| **IP 현황** | **점검 모듈 편집기** |
| <img src="docs/images/status.png" alt="IP 현황"> | <img src="docs/images/check-editor.png" alt="점검 모듈 편집기"> |

## 설치

### 요구 사항

- Linux Docker 호스트, Docker Engine과 Compose v2 (`network_mode: host` 사용)
- 호스트의 `PORT`(기본 9801)가 비어 있을 것
- 스캔할 대역으로 라우팅되는 네트워크

### Docker Compose로 실행

```sh
cp .env.example .env        # 값 수정 (아래 '설정' 참고)
docker compose up -d --build
docker compose ps           # scanner, worker 두 서비스가 Up 인지 확인
```

`.env`를 바꾼 뒤에는 이미지를 다시 만들 필요 없이 컨테이너만 다시 만듭니다.

```sh
docker compose up -d --no-build --force-recreate
```

데이터(SQLite, Nmap XML, CSV, 사용자 모듈)는 `scanner_data` 볼륨의 `/data`에 보존됩니다. 컨테이너는 비특권 사용자로 실행되고 모든 capability를 버리므로 Nmap은 TCP connect 스캔(`-sT`)을 사용합니다.

### 에어갭 배포

웹 화면의 CSS, 아이콘, 스크립트, 모듈 편집기(CodeMirror 5)는 앱이 직접 제공하며 외부 CDN이나 웹폰트를 쓰지 않습니다. 인터넷이 되는 빌드 머신에서 이미지를 만들어 옮기세요.

```sh
# 빌드 머신
docker compose build
docker save scanscope:latest | gzip > scanscope-image.tar.gz

# 에어갭 서버 (저장소 파일과 이미지 압축 파일을 복사한 뒤)
docker load < scanscope-image.tar.gz
cp .env.example .env        # 값 수정
docker compose up -d --no-build
```

에어갭 서버에서는 `--build`를 쓰지 마세요. Debian/Python 패키지를 내려받아야 합니다.

## 설정

### 환경 변수 (`.env`)

| 변수 | 기본값 | 설명 |
| --- | --- | --- |
| `ALLOWED_NETWORKS` | (필수) | 스캔을 허용할 CIDR 목록, 쉼표 구분. 이 밖의 IP는 스캔·업로드 모두 거부 |
| `SESSION_SECRET` | (필수) | 세션 서명 키. `openssl rand -hex 32` |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | `admin` / 없음 | Keycloak을 쓰지 않을 때의 로컬 로그인 |
| `PORT` | `9801` | 웹이 대기할 호스트 포트 |
| `MAX_TARGET_ADDRESSES` | `65536` | 한 작업의 최대 주소 수. `/8` 같은 오타 방지 |
| `NMAP_TIMEOUT_HOURS` / `NMAP_FULL_TIMEOUT_HOURS` | `0` | 상위 5000개 / 전체 포트 스캔 시간 제한(시간). 0 = 무제한 |
| `CREDENTIAL_CHECK` | `1` | SSH/Telnet 기본 계정 모듈 사용 여부 |
| `DEFAULT_CREDENTIALS` | 내장 10쌍 | 기본 계정 목록 변경, 예: `admin:admin,root:root` |
| `CHECK_EDITOR` | `1` | `0`이면 점검 모듈 화면이 읽기 전용 |
| `CHECK_ADMIN_ROLE` | `scanscope-admin` | 모듈 편집 권한을 줄 Keycloak 역할 |
| `KEYCLOAK_*` | 없음 | [Keycloak SSO](#keycloak-sso) 참고 |
| `COOKIE_SECURE` | `0` | HTTPS로 제공할 때 `1` |

### 화면의 설정 메뉴

**설정** 메뉴에서 실행 중에도 바꿀 수 있는 값입니다. 작업은 등록 시점 설정의 사본을 사용합니다.

| 항목 | 기본값 | 설명 |
| --- | --- | --- |
| 동시 실행 Nmap 수 | 4 | /24 대역을 몇 개씩 병렬로 스캔할지 |
| Nmap 타이밍 | T4 | T3(느리고 조용함) / T4 / T5(빠름) |
| 포트 재시도 횟수 | 2 | `--max-retries` |
| 호스트 탐색 | 켬 | 끄면 `-Pn`으로 모든 IP를 스캔(모든 포트를 막은 장비까지 찾지만 느림) |
| 동시 연결, 시간 제한, 서비스 분석 생략 기준 | | 모듈 점검 단계의 접속 동작 |

### Keycloak 없이 사용하기

`.env`에서 Keycloak 값을 모두 비우면 `/login`에 ID·비밀번호 화면이 나타납니다.

```dotenv
ADMIN_USERNAME=admin
ADMIN_PASSWORD=고유한-긴-비밀번호
KEYCLOAK_ISSUER_URL=
KEYCLOAK_CLIENT_ID=
KEYCLOAK_REDIRECT_URI=
```

- `KEYCLOAK_ISSUER_URL`, `KEYCLOAK_CLIENT_ID`, `KEYCLOAK_REDIRECT_URI`는 **모두 비우거나 모두 채워야** 합니다. 일부만 채우면 앱이 시작되지 않습니다.
- `ADMIN_PASSWORD`가 비어 있으면 아무도 로그인할 수 없습니다. 비밀번호는 `.env` 값과 바로 비교하므로 바꾼 뒤 컨테이너를 다시 만들면 즉시 적용됩니다.
- 로컬 관리자는 점검 모듈 편집 권한도 가집니다.

### Keycloak SSO

ScanScope와 [PrinterAuditer](https://github.com/lightorb25/PrinterAuditer)는 같은 `security` Realm의 브라우저 세션을 공유합니다. 한 앱에서 로그인하면 다른 앱은 비밀번호 없이 들어갑니다. 아래 `your-server`는 서버의 IP나 호스트 이름으로 바꾸세요.

Keycloak `security` Realm에 OpenID Connect 클라이언트를 만듭니다.

| 항목 | 값 |
| --- | --- |
| Client ID | `scanscope` |
| Standard flow | On |
| Direct access grants | Off |
| Valid redirect URIs | `http://your-server:9801/auth/callback` |
| Valid post logout redirect URIs | `http://your-server:9801/signed-out` |
| Root URL | `http://your-server:9801` |

```dotenv
KEYCLOAK_ISSUER_URL=http://your-server:8080/realms/security
KEYCLOAK_CLIENT_ID=scanscope
KEYCLOAK_CLIENT_SECRET=            # Client authentication On이면 Credentials 탭의 값
KEYCLOAK_REDIRECT_URI=http://your-server:9801/auth/callback
KEYCLOAK_LOGOUT_REDIRECT_URI=http://your-server:9801/signed-out   # 선택
KEYCLOAK_REQUIRED_ROLE=            # 비우면 Realm의 인증된 사용자 모두 허용
```

- Authorization Code + PKCE(S256), state, nonce 검증을 사용합니다.
- 세션 쿠키 이름은 `scanscope_session`이라 같은 서버의 PrinterAuditer(9800) 쿠키와 충돌하지 않습니다.
- 로그아웃은 Keycloak 중앙 세션 종료를 요청합니다. `KEYCLOAK_LOGOUT_REDIRECT_URI`를 비우면 Keycloak 로그아웃 확인 화면에 머물 수 있습니다.

## 사용 가이드

### 1. 자산 스캔

**자산 스캔 → 새 스캔**에서 시작합니다.

1. **대역 입력**: IP나 CIDR을 입력하고 Enter. 여러 줄을 붙여 넣어도 되고, 겹치는 대역은 합쳐집니다. 한 작업은 최대 256개 대역, `MAX_TARGET_ADDRESSES`개 주소입니다.
2. **스캔 포트**: `주요 서비스 포트 5000개`(권장) 또는 `전체 포트 65535개`.
3. **스캔 후 점검**: 체크해 두면 스캔이 끝나자마자 고른 모듈로 점검이 이어집니다. 끄면 IP·포트만 저장합니다.
4. 이미 가진 Nmap XML이 있으면 오른쪽 **XML 가져오기**로 등록할 수 있습니다(최대 20 MB, 허용 대역 IP만).

스캔 상세 화면에서는 진행 중인 Nmap 출력이 실시간으로 표시되고, 끝나면 대역별 IP·포트·서비스 목록과 CSV 다운로드가 나타납니다. 한 대역의 Nmap이 실패하면 나머지 결과는 저장하고 작업은 실패한 대역을 적어 `실패`로 끝납니다.

### 2. 모듈 점검

**모듈 점검 → 새 점검**에서 완료된 스캔을 고르고, 실행할 모듈과 대상 IP(비우면 전체)를 선택합니다. 스캔 상세 화면의 **모듈 점검** 버튼으로 바로 시작할 수도 있습니다. 기본 선택은 **점검 모듈** 화면의 켜기/끄기를 따릅니다.

결과 화면은 포트마다 추정 서비스와 소견, 웹 제목을 보여 주며 CSV로 내려받을 수 있습니다. 웹 화면은 작업당 최대 1000행, CSV는 전체입니다.

### 3. 조치 확인 (재스캔 · 재점검)

| 버튼 | 위치 | 동작 |
| --- | --- | --- |
| **재스캔** | 스캔 상세 | 같은 대상을 다시 스캔하고, 마지막 점검과 같은 모듈로 이어서 점검 |
| **재점검** | 점검 상세 | 같은 스캔 결과에 같은 모듈로 다시 점검 |

두 경우 모두 결과 상단에 **해소된 소견 / 남은 소견 / 새 소견**이 표시되어 조치 여부를 확인할 수 있습니다.

### 4. IP 현황

**IP 현황**은 작업이 아니라 IP 기준으로, 각 IP를 마지막으로 스캔한 결과와 그 스캔의 최근 점검 결과를 보여 줍니다.

- 상태: `소견 있음` · `양호` · `미점검`(아직 점검하지 않은 스캔) · `열린 포트 없음`(최근 스캔에서 포트가 사라짐)
- 상태, 대역, 서비스, 검색어로 거르고 현황을 CSV로 내려받을 수 있습니다.
- 체크한 IP만 **모듈 점검만**(Nmap 없이) 또는 **재스캔 + 점검**으로 다시 확인할 수 있습니다.
- 체크한 IP의 점검 기록을 모든 작업에서 한 번에 지울 수 있습니다(확인 단계 있음).

### 5. 작업 관리

- 진행 중인 작업은 **점검 취소**로 멈춥니다. 그때까지의 결과는 저장됩니다.
- `docker compose stop/restart`로 워커가 종료되면 Nmap을 멈추고 결과를 저장한 뒤 `중단됨`으로 기록합니다. 워커가 강제 종료되거나 45초 이상 응답이 없으면 웹이 `중단됨`으로 바꿉니다. 중단된 작업은 자동으로 다시 실행되지 않으므로 필요하면 재스캔하세요.
- 완료·실패·중단된 작업은 **기록 삭제**로 결과와 파일을 함께 지울 수 있습니다.
- 작업 로그는 `/data/job-<번호>/job.log`에 남고, 화면의 시각은 한국 표준시(KST)입니다.

## 점검 모듈

서비스 확인 뒤 실행되는 점검 항목은 모두 모듈입니다. 기본 모듈은 [`checks/`](checks/)에 있습니다.

| 모듈 | 내용 | 종류 |
| --- | --- | --- |
| `ajp-ghostcat` | AJP 8009 노출 시 GhostCat(CVE-2020-1938) 탐지. `WEB-INF/web.xml` 한 건만 요청하는 탐지 전용 | Python |
| `default-credentials` | SSH/Telnet 흔한 기본 계정 10쌍 시도, 첫 성공에서 즉시 종료하고 명령 실행 없음 | Python |
| `web-nonstandard-port` | 80/443이 아닌 포트의 웹 | YAML |
| `web-dir-listing` | 디렉터리 목록 노출 | YAML |
| `web-default-page` | Apache/nginx/IIS/Tomcat 기본 설치 페이지 | YAML |
| `web-admin-page` | 관리/로그인 페이지 노출 | YAML |
| `web-http-auth` | HTTP Basic/Digest 인증 요구 | YAML |
| `web-plain-login-form` | HTTP(평문) 로그인 폼 | YAML |
| `tls-old-version` / `tls-cert-expiry` / `tls-self-signed` | 구버전 TLS, 인증서 만료·임박, 자체서명 | YAML |
| `plain-telnet` / `plain-ftp` | 평문 원격접속·파일전송 | YAML |
| `redis-no-auth` | Redis 인증 없음 | YAML |
| `vnc-exposed` | VNC 원격접속 노출 | YAML |

- **점검 모듈** 메뉴에서 켜기/끄기, 새로 만들기, 편집, 저장 전 테스트를 할 수 있습니다. 작성 방법은 [docs/checks.md](docs/checks.md)(화면의 **작성 가이드**)에 있습니다.
- 단순한 조건 판정은 **YAML**, 프로토콜을 직접 다루는 점검은 **Python**(`Check` 클래스)으로 씁니다.
- 웹에서 만들거나 고친 모듈은 `/data/checks/`에 저장되어 재배포 후에도 남습니다. 기본 모듈을 고치면 수정본이 대신 쓰이고 **기본값으로 되돌리기**로 원래대로 돌릴 수 있습니다.
- 모듈 편집과 테스트는 서버에서 코드를 실행하는 것과 같으므로 로컬 관리자 또는 `CHECK_ADMIN_ROLE` 역할 사용자만 할 수 있습니다. 역할은 다시 로그인해야 반영됩니다.
- 불러오지 못한 모듈은 건너뛰고 작업 로그에 경고를 남깁니다. 실행 중 오류는 해당 포트에 `[모듈 id] 모듈 오류`로 남고 점검은 계속됩니다.

## 보안 및 운영 주의

- 점검 권한이 있는 대역만 `ALLOWED_NETWORKS`에 넣으세요. 기본 계정 모듈과 GhostCat 모듈은 실제 로그인·요청을 보내므로 사전 승인된 범위에서만 켜세요.
- 현재 HTTP로 제공하면 로그인 정보와 세션 쿠키가 암호화되지 않습니다. 운영에서는 HTTPS 역방향 프록시를 두고 `COOKIE_SECURE=1`을 설정하세요.
- 모듈 편집 권한(`CHECK_ADMIN_ROLE`)은 꼭 필요한 사람에게만 주거나 `CHECK_EDITOR=0`으로 잠그세요.
- `.env`는 Git에 올리지 마세요.

## 변경 이력

- **v0.1** — 첫 릴리스. 자산 스캔/모듈 점검 2단계 구조, 병렬 Nmap, 점검 모듈 편집기, IP 현황, 조치 확인, Keycloak SSO.
