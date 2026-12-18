# 점검 모듈 작성 가이드

ScanScope는 Nmap이 찾은 포트마다 먼저 **실제 서비스를 식별**하고(배너, TLS, HTTP), 그다음 **점검 모듈**을 차례로 실행해 소견을 남깁니다. 기존 점검 항목(웹 관리자 페이지, 디렉터리 리스팅, TLS, Telnet/FTP, Redis, GhostCat, 기본 계정 등)도 모두 모듈로 되어 있으니, 비슷한 모듈을 열어 보고 복사해서 시작하면 가장 빠릅니다.

- **YAML 모듈**: 조건만으로 판정하는 점검. 메인 페이지 응답, 배너, TLS 정보를 보거나 HTTP 요청을 한 번 더 보내 판정합니다. 대부분은 이걸로 충분합니다.
- **Python 모듈**: 직접 접속해서 프로토콜을 주고받아야 하는 점검(예: AJP GhostCat, SSH 로그인 시도).

## 웹에서 관리하기

**점검 모듈** 메뉴에서 모듈 목록을 보고, 켜고 끄고, 새로 만들고, 고치고, 테스트할 수 있습니다.

- **새 YAML 모듈 / 새 Python 모듈**: 예제가 채워진 편집기가 열립니다. `id`가 파일 이름이 됩니다.
- **저장**: 문법과 항목을 검사한 뒤 저장합니다. 오류가 있으면 몇 번째 줄인지 알려 주고 저장하지 않습니다. `Ctrl+S`로도 저장됩니다.
- **테스트 실행**: 편집 중인 내용(저장 전이어도 됨)만으로 IP:포트 한 건을 실제로 점검해 결과를 보여 줍니다. 허용 대역(`ALLOWED_NETWORKS`) 안의 IP만 됩니다.
- **기본 모듈 수정**: 기본 모듈을 고쳐 저장하면 수정본이 데이터 볼륨에 따로 저장되어 기본 모듈 대신 쓰입니다. **기본값으로 되돌리기**로 언제든 원래대로 돌릴 수 있습니다.
- 저장은 **다음에 시작하는 점검 작업부터** 적용됩니다. 켜기·끄기는 점검을 시작할 때 모듈의 기본 선택 여부이며, 점검 화면에서 모듈을 직접 고를 수 있습니다.

모듈 편집(특히 Python)은 서버에서 코드를 실행하는 것과 같으므로 관리자만 할 수 있습니다. 로컬 로그인 관리자이거나, Keycloak 사용자라면 `CHECK_ADMIN_ROLE`(기본 `scanscope-admin`) 역할이 있어야 합니다. 다른 사용자는 목록과 코드를 읽기만 할 수 있습니다.

저장 위치: 기본 모듈은 이미지의 `checks/`, 웹에서 만들거나 고친 모듈은 데이터 볼륨의 `/data/checks/`입니다.

## 실행 순서와 소견

1. 포트를 **전담하는 Python 모듈**(`takeover = True`, 예: 8009 GhostCat)이 있으면 일반 식별 대신 그 모듈만 실행합니다.
2. 아니면 서비스를 식별한 뒤, 대상 조건(`match`)이 맞는 모듈을 `order`가 작은 것부터 실행합니다.
3. 각 모듈 결과의 메시지가 소견 칸에 `; `로 이어 붙습니다. 메시지가 빈 결과는 소견을 남기지 않습니다.

결과 상태는 `불량`, `양호`, `확인 필요`, `정보` 네 가지입니다.

## YAML 모듈

```yaml
id: tomcat-manager-exposed        # 영문 소문자·숫자·-·_ (파일 이름이 됨)
name: Tomcat 관리자 페이지 노출
description: /manager/html 이 열려 있는지 확인
severity: high                    # info / low / medium / high / critical
order: 500                        # 작을수록 먼저 실행(소견 순서)
match:                            # 이 조건이 모두 맞는 포트에서만 실행
  web: true                       # 웹 응답이 있는 포트
  ports: [8080, 8443, "8000-8100"]
request:                          # (선택) 같은 IP:포트로 HTTP 요청 1건 더
  method: GET
  path: /manager/html
rules:                            # 위에서부터 처음 맞는 규칙 하나만 적용
  - when:
      status: [200, 401]
      body: {contains: ["Tomcat Web Application Manager", "manager-gui"]}
    result: 불량
    message: "Tomcat 관리자 페이지 노출({url} → HTTP {status})"
  - when:
      status: [403, 404]
    result: 양호
    message: ""                   # 빈 메시지 = 소견 남기지 않음
default:                          # (선택) 어느 규칙에도 안 맞을 때
  result: 확인 필요
  message: "Tomcat 관리자 페이지 확인 필요(HTTP {status})"
```

### match: 어느 포트에서 실행할지

| 항목 | 뜻 | 예 |
| --- | --- | --- |
| `ports` | 이 포트에서만 (범위 가능) | `[8080, "8000-8100"]` |
| `exclude_ports` | 이 포트는 제외 | `[80, 443]` |
| `services` | Nmap 서비스명에 이 글자가 들어가면 | `[http, ajp]` |
| `detected` | 실제 식별 서비스가 이것이면 (`tls/` 접두어 무시) | `[ssh, telnet]` |
| `web` | 웹 응답이 있을 때만(`true`) / 없을 때만(`false`) | `true` |
| `tls` | TLS 포트일 때만 / 평문일 때만 | `false` |

`match`를 비우면 모든 TCP 포트에서 실행됩니다.

### when: 판정 조건

`when`의 항목은 **모두** 맞아야 합니다. 값 이름을 `+`로 이으면 공백으로 붙인 문자열을 검사합니다(예: `title+body_head`).

| 쓰는 법 | 뜻 |
| --- | --- |
| `status: 200` / `status: [200, 401]` | 같으면(목록이면 하나라도) |
| `body: {contains: "로그인"}` | 글자 포함(대소문자 무시, 목록이면 하나라도) |
| `body: {not_contains: [...]}` | 포함하지 않으면 |
| `title: {regex: "admin\|관리자"}` | 정규식(대소문자 무시) |
| `title: {not_regex: ...}` | 정규식이 안 맞으면 |
| `cert_days_left: {lt: 30}` | 숫자 비교 `lt` `lte` `gt` `gte` |
| `auth: {empty: false}` | 값이 비어 있지 않으면 |
| `self_signed: true` | 참/거짓 |
| `any: [ {조건}, {조건} ]` | 하나라도 맞으면 |
| `all: [ ... ]`, `not: {조건}` | 모두 / 부정 |

### 쓸 수 있는 값

| 값 | 내용 |
| --- | --- |
| `ip` `port` `hostname` | 대상 |
| `service` `product` `version` | Nmap 식별 결과 |
| `detected` `base` | 실제 식별 서비스(`tls/smtp`), 접두어 뗀 값(`smtp`) |
| `banner` | 서버 배너(정리된 텍스트) |
| `web` `scheme` | 웹 응답 여부, `http`/`https` |
| `status` `status_chain` | HTTP 상태 코드(숫자), 리다이렉트 경로(`302→200`) |
| `title` `server` `headers` | 페이지 제목, Server 헤더, 응답 헤더 전체 |
| `body` `body_head` | 본문(최대 8KB), 앞 2000자 |
| `url` `final_url` `location` | 요청 주소, 리다이렉트 후 최종 주소, Location 헤더 |
| `auth` | WWW-Authenticate 헤더 |
| `tls` `tls_version` `tls_cipher` | TLS 여부, 버전(`TLSv1.2`), 암호 |
| `cert_subject` `cert_issuer` `cert_san` `cert_not_after` | 인증서 |
| `cert_days_left` `self_signed` | 만료까지 남은 일수, 자체서명 여부 |

`request`를 쓰면 `status` `title` `body` `headers` `url` 등은 **그 요청의 응답**으로 바뀝니다(리다이렉트는 따라가지 않음). 요청이 실패하면 `on_error`를 적용하고, 없으면 `확인 필요`로 "요청 실패" 소견을 남깁니다. 소견을 남기지 않으려면 `on_error: none`.

### message

`{port}`, `{status}`, `{url}`, `{title}`, `{tls_version}`, `{cert_days_left}`, `{name}` 처럼 위 값을 넣을 수 있습니다. `message`를 생략하면 `name`이 소견이 됩니다.

### 짧은 형식(verdict)

규칙마다 메시지가 같으면 이렇게도 씁니다. 어느 쪽에도 안 맞으면 자동으로 `확인 필요`가 됩니다.

```yaml
verdict:
  불량: {status: [200, 401], body: {contains: manager-gui}}
  양호: {status: [403, 404]}
evidence: "{url} → HTTP {status}"     # 소견: "이름(불량): 주소 → HTTP 200"
```

## Python 모듈

`Check`를 상속한 클래스를 **파일에 하나** 만들고 `run(self, target)`을 구현합니다.

```python
from scanscope.checks import Check, Result

class RedisInfo(Check):
    id = "redis-info-exposed"
    name = "Redis INFO 노출"
    severity = "medium"
    order = 500
    detected = ["redis"]          # match 와 같은 역할: ports, exclude_ports,
                                  # services, detected, web, tls

    def run(self, target):
        data, err = self.send(target.ip, target.port, b"INFO server\r\n")
        if not data:
            return Result.unknown(f"Redis INFO 응답 없음({err})")
        if b"redis_version" in data:
            return Result.vulnerable("인증 없이 Redis INFO 조회 가능")
        return Result.safe("")    # 빈 메시지 = 소견 없음
```

`run`은 `Result` 하나, `Result` 목록, 또는 `None`(소견 없음)을 돌려줍니다. `Result.vulnerable / safe / unknown / info(메시지)`.

### target (대상 정보)

`target.ip`, `port`, `service`(Nmap), `product`, `version`, `detected`, `base`, `banner`, `banner_raw`(bytes), `tls`(dict 또는 None), `web`(dict 또는 None: `status`, `title`, `body`, `headers`, `server`, `final_url`, `location`, `auth`, `scheme`), `target.url("/path")`.

### 도우미

| 도우미 | 설명 |
| --- | --- |
| `self.connect(ip, port)` | TCP 소켓(`with`로 닫기). 실패 시 `OSError` |
| `self.recv(sock, wait=None)` | 응답 받기(기본 `probe_wait`초) |
| `self.send(ip, port, payload, tls=False)` | 새로 접속해 보내고 받기 → `(bytes, 오류)` |
| `self.http(target, "/path", method="GET", headers=None)` | HTTP 요청 1건 → `(응답 dict 또는 None, 오류)`. 응답: `status` `title` `body` `headers` `server` `location` `auth` `url` |
| `self.error_text(e)` | 예외를 `timeout`, `refused` 같은 짧은 문구로 |
| `self.cfg` | 점검 설정(`connect_timeout`, `read_timeout`, `probe_wait`, `max_bytes`, `credential_check` 등) |
| `self.log.info(...)` | 작업 실시간 로그에 남기기 |

### 포트 전담(takeover)

`takeover = True`와 `ports`를 지정하면 그 포트는 배너/TLS/HTTP 식별을 건너뛰고 이 모듈만 실행합니다. 이때 `target.detected`, `target.responded`를 직접 정합니다(예: `ajp-ghostcat` 모듈). 모듈에서 예외가 나면 일반 식별로 넘어갑니다.

### 주의할 점

- 같은 모듈 인스턴스를 여러 스레드가 동시에 씁니다. `self`에 대상별 값을 저장하지 마세요.
- 모든 접속에 시간 제한을 두세요(도우미는 설정의 제한 시간을 씁니다). 오래 걸리는 모듈은 전체 점검을 느리게 합니다.
- 예외는 잡지 않아도 점검이 멈추지 않습니다. 해당 포트의 오류 칸에 `[모듈 id] 모듈 오류`로 남고 로그에 경고가 찍힙니다.
- 점검 권한이 있는 대상에 대해 **탐지 목적의 최소 요청**만 보내세요. 파일 변경, 명령 실행 같은 동작은 넣지 마세요.
- 불러오기에 실패한 모듈(문법 오류, import 실패 등)은 건너뛰고 작업 로그에 경고가 남습니다.
