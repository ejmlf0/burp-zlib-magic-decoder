# Zlib Magic Decoder (Burp Suite)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Burp Suite Community 2026.12.4](https://img.shields.io/badge/Burp_Suite-2026.12.4_tested-orange.svg)
![Montoya API](https://img.shields.io/badge/API-Montoya-blue.svg)

[English](README.md) | 한국어

> **허가받은 대상에만 사용하세요.** 본인이 소유했거나 명시적으로 점검 허가를 받은 시스템에만 써야 합니다. 허가 없이 트래픽을 가로채거나 변조하면 법에 어긋날 수 있으며, 사용에 따른 책임은 사용자에게 있습니다.

HTTP 바디 안에 **zlib / gzip / deflate 압축 데이터**를 실어 보내는 애플리케이션을 Burp에서 평문으로 보고, 수정하고, 다시 압축해서 보낼 수 있게 해 주는 Burp Suite 익스텐션입니다.

특정 솔루션에 맞춘 하드코딩은 없습니다. 바디 앞부분에서 압축 시그니처를 찾고, 실제로 끝까지 풀리는지 검증한 뒤에 처리합니다. 압축 스트림 앞에 비압축 헤더(prefix)가 붙는 프로토콜, JSON이나 폼 값 안에 Base64 등으로 들어간 압축 데이터, 압축 데이터가 여러 개인 바디에도 쓸 수 있습니다.

![Zlib Decoded 탭에서 압축된 요청과 응답을 평문으로 본 화면](docs/images/02_zlib_decoded_tab.png)

[설치](#설치) · [사용법](#사용법) · [직접 해보기](#직접-해보기) · [트러블슈팅](#트러블슈팅) · [변경 기록](CHANGELOG.md)

---

## 화면

아래 화면은 모두 [예제 서버](examples/zlib_test_server.py)와 주고받은 테스트 데이터입니다.

**압축된 원본 요청.** 이 상태로는 내용을 읽거나 고칠 수 없습니다. 같은 요청을 `Zlib Decoded` 탭으로 본 것이 맨 위 화면입니다.

![압축된 원본 요청](docs/images/01_raw_compressed.png)

**Proxy 자동 디코딩.** HTTP history의 Edited request에 평문과 재압축용 `X-Zlib-Decoder` 헤더가 남습니다.

![HTTP history에서 자동으로 풀린 요청](docs/images/03_history_edited.png)

**Repeater에서 수정 후 전송.** `amount`를 777로 바꿔 보내면 자동으로 재압축되고, 서버는 777을 받습니다.

![Repeater에서 값을 수정해 전송한 화면](docs/images/04_repeater_edited.png)

위 화면은 1.x(Python)에서 찍은 것이라 마커의 `v=2` 같은 세부 표기는 조금 다릅니다.

**JSON 안의 Base64 압축 데이터.** 압축 데이터가 여러 개면 목록에서 골라 보고 고칩니다.

![Zlib Decoded 탭에서 압축 데이터를 고르는 목록](docs/images/07_wrapped_streams.png)

---

## 특징

| 항목 | 내용 |
|---|---|
| zlib 탐지 | `CM=8`, `(CMF*256+FLG) % 31 == 0` 헤더 규칙 검사. `78 01` / `78 5E` / `78 9C` / `78 DA` 등 모든 레벨·윈도우 크기 지원 |
| 오탐 방지 | 시그니처만 보지 않고 끝까지 inflate. zlib은 Adler-32, gzip은 CRC32 검증 |
| gzip | `1F 8B 08` + FEXTRA / FNAME / FCOMMENT / FHCRC 헤더 파싱. 재압축할 때 원본 헤더 유지 |
| raw deflate | `Content-Encoding: deflate` 본문 전체가 한 스트림일 때. 텍스트로 감싼 데이터는 풀린 내용이 텍스트일 때만 |
| 텍스트로 감싼 압축 | JSON, XML, 폼 값 안의 Base64(일반/URL-safe/줄바꿈), 16진수(`1f8b`, `1f:8b`), 퍼센트 인코딩, 바이트 배열(`[31,-117,...]`). 폼 값처럼 퍼센트 인코딩한 것(`%5B31%2C-117...`, `1f%3A8b`)도 찾음. 원본과 같은 방식으로 다시 감쌈 |
| 여러 개의 압축 데이터 | 바디 하나에서 최대 64개까지 탭의 목록에서 골라 편집 |
| 끝이 잘린 데이터 | 체크섬이 없거나 중간에 끊긴 zlib / gzip은 풀린 앞부분만 탭에서 읽기 전용으로 표시. zlib은 풀린 내용이 텍스트일 때만 |
| prefix/suffix 보존 | 압축 스트림 앞뒤의 비압축 데이터를 그대로 보관했다가 재압축 시 다시 붙임 |
| 재압축 레벨 | 원본 zlib 헤더의 FLEVEL과 윈도우 크기에 맞춰 재압축 (`78 9C`, `48 89` 같은 헤더 바이트 유지) |
| 원본 유지 | 평문을 수정하지 않은 요청은 재압축하지 않고 원본 압축 바이트를 그대로 전송 |
| 길이 필드 갱신 | 평문을 수정하면 prefix 안의 길이 필드를 새 길이로 자동 갱신 |
| 파일 보호 | PNG / PDF 파일 안의 압축 스트림은 풀지 않음 (업로드·응답 파일 손상 방지) |
| 메시지 에디터 탭 | `Zlib Decoded` 탭에서 평문 보기/편집. 요청 탭에서 수정하면 자동 재압축 |
| Proxy 자동 디코딩 | Proxy 요청을 평문으로 바꿔 히스토리/인터셉트에 남김. 서버로는 재압축해서 전송 |
| 툴 응답 디코딩 | Repeater / Intruder / Scanner 응답을 평문으로 치환 (Proxy 응답은 클라이언트 보호를 위해 미변경) |
| 헤더 정합성 | `Content-Length` 자동 재계산. 디코딩 시 `Content-Encoding: gzip/deflate`를 제거해 마커에 기록하고, 재압축 시 복원 |
| 마커 크기 고정 | prefix/suffix가 작으면 헤더에 인라인, 크면(기본 1KB 초과) 내부 LRU 캐시 ID만 기록 |
| 마커 무결성 | 마커 필드에 CRC32 체크섬. 체크섬이 없거나 값이 깨지면 재압축하지 않고 경고만 남김 (익스텐션은 계속 동작) |
| 바이너리 평문 | NUL 또는 제어문자 비율 5% 이상이면 바이너리로 판정 → 탭을 읽기 전용으로 전환하고 경고 배너 표시 |
| 마커 유실·손상 경고 | 디코딩했던 엔드포인트로 마커 없는 평문이나 압축이 풀리지 않는 바이너리 바디가 나가면 Output/Errors 탭에 경고 |
| 안전장치 | 스코프 한정, 탐색 범위 제한, 스트림별 압축 해제 크기와 바디별 탐색 총량 제한(zip bomb 방지), 캐시 크기 제한, 리스너 예외 시 원본 유지 |

---

## 설치

Jython이나 별도 라이브러리는 필요 없습니다. Montoya API를 지원하는 Burp Suite(Community 포함)만 있으면 됩니다. 2026.12.4에서 확인했습니다.

### 1. JAR 준비

[Releases](https://github.com/ejmlf0/burp-zlib-magic-decoder/releases)에서 `burp-zlib-magic-decoder-2.1.1.jar`를 받거나 직접 빌드합니다. 빌드에는 JDK 17 이상이 필요합니다.

```
./gradlew jar          # Windows: gradlew.bat jar
```

결과는 `build/libs/burp-zlib-magic-decoder-2.1.1.jar`입니다.

### 2. 익스텐션 로드

1. 1.x(Python)를 쓰고 있었다면 **Extensions → Installed**에서 먼저 제거합니다. 둘을 함께 켜면 같은 요청을 두 번 처리합니다.
2. **Add** → **Extension type**: `Java` → JAR 선택 → **Next**
3. Output 탭에 아래 로그가 나오면 정상입니다.

```
[Zlib Magic Decoder] 2.1.1 로드됨. 설정: Settings > Extensions > Zlib Magic Decoder
```

화면과 로그는 시스템 언어가 한국어면 한국어로, 그 밖에는 영어로 나옵니다.

### 3. 타깃을 Scope에 추가

기본 설정이 `Scope 대상만 자동 처리`이므로 **Target → Scope**에 대상 호스트를 넣어야 자동 디코딩이 동작합니다. 메시지 에디터 탭은 스코프와 상관없이 항상 동작합니다.

---

## 사용법

### A. 메시지 에디터 탭 (가장 안전)

압축 바디가 탐지된 메시지에는 Request/Response 뷰어에 **`Zlib Decoded`** 탭이 생깁니다.

- 평문 확인, 검색, 복사 가능
- 본문이 아주 크면 탭을 먼저 보이고 백그라운드에서 찾습니다. 다 찾으면 평문이 나오고, 없으면 `압축 데이터가 없습니다`로 바뀝니다.
- 탭 위쪽에 포맷, 위치, 압축 전후 크기가 표시됩니다. 압축 데이터가 여러 개면 목록에서 고릅니다. 여러 개를 고친 뒤 한 번에 전송해도 됩니다.
- 평문이 **바이너리**(NUL 포함 또는 제어문자 비율 5% 이상)로 판정되면 탭이 **읽기 전용**으로 바뀌고 경고 배너가 뜹니다. 텍스트 에디터로 저장하면서 바이트가 깨지는 것을 막기 위해서입니다.
- 압축을 푼 내용이 **4MB**를 넘어도 탭이 읽기 전용으로 바뀝니다. 다시 압축하는 동안 Burp 화면이 멈추지 않게 하기 위해서입니다.
- 텍스트를 건드렸더라도 바이트가 원본과 같으면(문자셋 왕복만 일어난 경우) 원본 요청을 그대로 둡니다.
- Repeater / Intercept처럼 편집 가능한 곳에서 탭 내용을 수정하면, 원래 탭으로 돌아오거나 전송할 때 **자동으로 재압축 + prefix/suffix 복원**됩니다.

### B. Proxy 요청 자동 디코딩

```
클라이언트 ──(압축)──▶ [Proxy 핸들러: 평문화 + 마커 헤더] ──▶ 히스토리/인터셉트(평문)
                                                              │
서버 ◀──(재압축)── [HTTP 핸들러: 마커 확인 → 재압축 → 마커 제거] ◀┘
```

- 압축 데이터 **하나가 본문의 전부일 때만** 자동으로 바꿉니다. prefix/suffix가 붙은 바디와 본문 전체가 Base64인 바디도 포함됩니다. JSON의 일부 값만 압축됐거나, 압축 데이터가 여러 개거나, multipart로 압축 파일을 올리는 요청은 나머지 내용이 가려지므로 그대로 두고, 탭에서 보고 고칩니다. 이런 요청도 첫 번째 데이터의 평문으로 바꾸려면 `일부만 압축된 본문도 자동 디코딩`을 켜세요.
- Proxy History와 Intercept에서 **평문 + `X-Zlib-Decoder` 헤더**가 보입니다.
- 이 요청을 **Repeater / Intruder로 보내면 평문 상태에서 바로 파라미터를 수정·퍼징**할 수 있습니다. 실제 전송 직전에 자동으로 재압축됩니다.
- 평문을 수정하지 않았으면 재압축하지 않고 **원본 압축 바이트를 그대로** 보냅니다. 원본은 내부 캐시(합계 64MB)에 두므로, Burp를 재시작했거나 캐시에서 밀려난 요청은 재압축해서 보냅니다.
- `X-Zlib-Decoder` 헤더에는 재압축에 필요한 정보가 들어 있습니다. **지우면 재압축이 안 되니 지우지 마세요.** 서버로는 전송되지 않습니다.

```
X-Zlib-Decoder: v=3; fmt=zlib; lvl=6; ce=gzip; orig=<id>; pre=<b64>; suf=<b64>; crc=1a2b3c4d   # 인라인
X-Zlib-Decoder: v=3; fmt=zlib; lvl=6; orig=<id>; id=9f0c2e7d4b1a6c83; crc=5e6f7a8b             # 캐시 ID
```

| 필드 | 의미 |
|---|---|
| `fmt` / `lvl` | 원본 압축 포맷과 재압축 레벨 |
| `clen` / `plen` | 원본 압축 길이와 평문 길이. prefix의 길이 필드를 찾는 데 사용. prefix가 있을 때만 기록 |
| `win` | zlib 윈도우 크기(CINFO). 32KB보다 작을 때만 기록 |
| `orig` | 원본 압축 스트림의 내부 캐시 키. 평문이 그대로면 이 원본을 전송 |
| `enc` | Base64 등 텍스트로 감싼 방식. 감쌌을 때만 |
| `gh` | 원본 gzip 헤더(Base64). gzip일 때만 |
| `ce` | 디코딩하면서 제거한 `Content-Encoding` 값. 재압축할 때 다시 붙임 |
| `pre` / `suf` | 압축 스트림 앞뒤의 비압축 바이트(Base64). 합계가 `마커 인라인 한도` 이하일 때만 |
| `opre` / `osuf` | 텍스트로 감싼 데이터 앞뒤의 본문(Base64) |
| `id` | prefix/suffix가 클 때 내부 캐시 키. **Burp를 재시작하거나 캐시(기본 1,000건, 합계 128MB)에서 밀려나면 복원할 수 없습니다.** 이 경우 경고를 남기고 평문 그대로 전송하니, 저장해 둔 Repeater 탭은 Proxy에서 새로 받아 오세요 |
| `crc` | 위 필드들의 CRC32. Intruder 등으로 헤더 값이 바뀌거나 이 필드가 없으면 재압축하지 않고 경고 |

- 마커를 지운 채 디코딩했던 엔드포인트로 평문을 보내면 Output/Errors 탭에 경고가 한 번 찍힙니다. 요청 자체는 막지 않습니다.

### C. 툴 응답 자동 디코딩

- Repeater / Intruder / Scanner의 응답 바디를 평문으로 바꿉니다. 자동으로 바꾸는 조건은 요청과 같습니다. Intruder grep이나 Scanner 탐지가 평문 기준으로 동작합니다.
- **Proxy 응답은 변경하지 않습니다.** 브라우저나 전용 런타임이 평문 응답을 받으면 깨지기 때문입니다. Proxy 응답은 `Zlib Decoded` 탭으로 보세요.

---

## 직접 해보기

**처음 쓴다면** [따라 하기](docs/WALKTHROUGH.ko.md)를 보세요. 설치부터 연습 서버에서 취약점 3개를 찾아 증명하고 조치를 확인하는 과정까지 담았습니다.

동작만 빨리 확인하려면 아래 테스트 서버를 쓰면 됩니다.

테스트할 대상이 없어도 [`examples/zlib_test_server.py`](examples/zlib_test_server.py)로 동작을 확인할 수 있습니다. Python 3만 있으면 되고, 서버는 `127.0.0.1`에만 열립니다.

1. 익스텐션을 로드하고 **Target → Scope**에 `http://127.0.0.1:9000`을 추가합니다. Proxy의 Intercept는 끕니다.
2. 예제 서버를 실행합니다. Burp 프록시 포트가 8080이 아니면 `--proxy 포트번호`를 붙입니다.

```
python examples/zlib_test_server.py
```

3. 압축 요청 2건이 Burp를 거쳐 전송되고, 서버에 도착한 바디를 판정합니다. 둘 다 `[통과]`면 정상입니다.

```
[통과] /zlib  원본과 같은 바이트로 도착 (수정하지 않은 요청이면 정상)
[통과] /gzip  원본과 같은 바이트로 도착 (수정하지 않은 요청이면 정상)
```

   이 단계만으로는 익스텐션이 처리했는지 알 수 없으니, HTTP history의 Edited request에 `X-Zlib-Decoder` 헤더가 있는지 확인합니다.

4. HTTP history의 Edited request를 Repeater로 보내 `amount`를 바꾸고 전송하면 `수정한 평문이 재압축되어 도착`이 나옵니다.

---

## 설정

**Settings → Extensions → Zlib Magic Decoder**에서 바꿉니다. 바로 적용되고, Burp를 다시 켜도 유지됩니다.

![설정 화면](docs/images/06_settings.png)

| 설정 | 기본값 | 설명 |
|---|---|---|
| Proxy 요청 자동 디코딩 | 켬 | Proxy 요청 평문화 + 송신 시 재압축 |
| 툴 응답 자동 디코딩 | 켬 | Proxy 외 툴의 응답 평문화 |
| Scope 대상만 자동 처리 | 켬 | 자동 처리를 Target Scope 대상으로 한정 |
| 바이너리 평문도 자동 디코딩 | 켬 | 끄면 바이너리 평문은 탭에서만 확인 |
| 일부만 압축된 본문도 자동 디코딩 | 끔 | 켜면 첫 번째 압축 데이터의 평문만 남고 나머지 본문은 화면에서 가려짐. 요청은 전송할 때 복원 |
| 텍스트로 감싼 압축 찾기 | 켬 | Base64, 16진수, 퍼센트 인코딩, 바이트 배열 안의 압축 데이터 |
| raw deflate 찾기 | 켬 | zlib/gzip 헤더가 없는 deflate |
| gzip 찾기 | 켬 | gzip 스트림도 탐지 |
| 길이 필드 자동 갱신 | 켬 | 평문을 수정하면 prefix 안의 길이 필드를 자동 갱신 |
| 마커 유실 경고 | 켬 | 마커 없이 평문이 나갈 때 경고 |
| 자세한 로그 | 끔 | 디코딩/재압축 로그를 Output 탭에 출력 |
| 탐색 범위 (바이트) | 2048 | 압축 데이터의 시작을 찾는 범위. prefix가 이보다 길면 늘릴 것 |
| 마커 인라인 한도 (바이트) | 1024 | 앞뒤 데이터가 이보다 크면 헤더 대신 캐시에 보관. 최대 16384 |
| 압축 해제 한도 (MB) | 64 | 압축 해제 결과 최대 크기. 최대 1024 |
| 앞뒤 데이터 캐시 (MB) | 128 | 캐시의 최대 합계 크기 (LRU, 1,000건). 요청 하나가 이보다 크면 자동 디코딩하지 않고 경고 |
| 원본 압축 캐시 (MB) | 64 | 수정하지 않은 요청을 원본 그대로 보내기 위한 캐시 (LRU, 1,000건) |

가짜 후보를 풀어 보는 데 쓰는 총량은 바디마다 64MB로 고정되어 있습니다. 넘으면 탐색을 멈추고 경고합니다.

---

## 길이 필드 자동 갱신

일부 솔루션은 prefix 안에 **압축 데이터 길이**나 **원본 길이** 필드를 넣습니다. 평문을 수정하면 길이가 달라지므로, 이 필드를 그대로 두면 서버가 요청을 거부하거나 파싱 오류를 냅니다.

`길이 필드 자동 갱신`이 켜져 있으면(기본값) 원본 요청의 길이와 값이 일치하는 필드를 찾아 새 길이로 바꿉니다. 수정하지 않은 요청은 건드리지 않습니다.

| 항목 | 찾는 범위 |
|---|---|
| 4바이트 정수 (big/little-endian) | prefix 전체 |
| 2바이트 정수 (big/little-endian) | 압축 스트림 바로 앞. 대조할 요청이 있으면 prefix 전체 |
| 3바이트 정수 (big/little-endian) | 대조할 요청이 있을 때만 prefix 전체 |
| 길이의 종류 | 압축 길이, suffix 포함 길이, 필드 뒤 전체 길이, 필드부터 끝까지의 길이, 바디 전체 길이, 평문 길이. 압축/평문 길이는 필드 자신의 크기를 더한 값도 포함 |

**다른 요청과 대조:** Proxy를 거친 원본 요청을 host/path마다 최근 8건까지 기억해 두고, prefix 크기가 같고 압축/평문 길이가 다른 요청에서도 같은 위치가 길이와 맞는지 확인합니다. 맞지 않으면 우연히 같은 값으로 보고 바꾸지 않습니다. 같은 기능을 길이가 다른 요청으로 **두 번 이상 Proxy에 통과시키면** 가장 정확합니다. 기록은 Burp를 재시작하면 사라집니다.

Base64 등으로 감싼 데이터 안의 길이 필드도 갱신합니다. 압축 데이터가 여러 개면 각 데이터 바로 앞 구간과 맨 앞의 전체 길이를 갱신합니다. 갱신하면 Output 탭에 로그가 남습니다.

```
[Zlib Magic Decoder] 길이 필드 갱신: 301 -> 56 (offset 2, 4바이트 big-endian, 압축 길이)
```

대조할 요청이 아직 없을 때는 길이와 우연히 같은 값이 들어 있는 다른 필드도 바뀔 수 있습니다. 대조한 필드에는 로그 끝에 `다른 요청과 대조함`이 붙습니다. 로그의 offset이 길이 필드가 아니라면 설정에서 `길이 필드 자동 갱신`을 끄세요. 어느 길이인지 정할 수 없는 필드는 바꾸지 않고 로그만 남깁니다.

### 직접 처리하기: `PrefixAdjuster`

체크섬이나 문자열로 된 길이처럼 자동으로 찾지 못하는 필드는 [`PrefixAdjuster.adjust()`](src/main/java/zlibmagic/core/PrefixAdjuster.java)를 고쳐 다시 빌드합니다. 자동 갱신이 끝난 prefix가 들어오고, 반환한 값이 그대로 전송됩니다.

```java
static byte[] adjust(byte[] prefix, byte[] compressed, byte[] plain) {
    // 예: prefix 첫 4바이트가 압축 데이터의 CRC32(big-endian)인 경우
    java.util.zip.CRC32 c = new java.util.zip.CRC32();
    c.update(compressed);
    byte[] p = prefix.clone();
    Bytes.writeUint(p, 0, 4, true, c.getValue());
    return p;
}
```

---

## 트러블슈팅

- [Burp Repeater 주의 사항: 한글 깨짐·압축 손상 (Burp 자체 문제)](#burp-repeater-주의-사항-한글-깨짐압축-손상)
- [설치·로드](#설치로드)
- [디코딩·재압축](#디코딩재압축)
- [경고 메시지](#경고-메시지)

### Burp Repeater 주의 사항: 한글 깨짐·압축 손상

Repeater에서 **같은 탭으로 두 번 이상 전송할 때** 생기는 문제입니다. Burp Community 2026.12.4(Windows)에서 확인했고, 익스텐션을 하나도 로드하지 않은 Burp에서도 재현되므로 이 익스텐션에서는 고칠 수 없습니다.

| | A. 압축 손상 | B. 평문 한글 깨짐 |
|---|---|---|
| 증상 | 요청 쪽 `Zlib Decoded` 탭이 사라지고, 두 번째 전송부터 서버가 압축을 풀지 못함 | 두 번째 전송부터 편집창과 서버에 도착한 본문의 한글이 깨짐 |
| 조건 | 문자 집합을 **UTF-8로 고정**하고, 압축된 원본 요청을 전송 | Burp를 켠 뒤 **처음 연 Repeater 탭**이 `User-Agent`·`Cookie` 같은 브라우저 헤더나 `X-Zlib-Decoder` 헤더가 있는 요청. 이후 탭에서 발생 |
| 해결·우회 | 문자 집합을 자동 인식으로 변경. 또는 `Zlib Decoded` 탭을 연 채로 전송 | Burp를 다시 켜고, `Host` 등 기본 헤더만 있는 짧은 요청으로 첫 Repeater 탭을 만들어 둠 |

**권장 설정:** 아래 두 가지를 함께 적용했을 때, 한글을 수정해 재압축한 요청이 3번 모두 정상으로 도착했습니다.

1. **Settings → User interface → Message editor → Character sets**에서 **Recognize automatically based on message headers**를 선택합니다.
2. Burp를 켠 직후 `Host` 등 기본 헤더만 있는 짧은 요청으로 첫 Repeater 탭을 만듭니다.

문자 집합 설정별 결과입니다.

| Character sets | A. 압축 요청 | B. 한글 평문 (위 조건에서) |
|---|---|---|
| UTF-8 고정 | 손상됨 | 깨짐 |
| Recognize automatically based on message headers | 정상 | 깨짐 |
| Display as raw bytes | 시험하지 않음 | 정상. 단, 화면에서 한글을 읽을 수 없음 |

**B인지 구분하는 방법:** 글자마다 유니코드 값의 하위 1바이트만 남습니다. 예를 들어 `한글 확인`은 `5C 00 20 55 78`이 됩니다. 편집창의 Hex 보기에서 확인할 수 있습니다.

**B 재현 순서**

1. Burp를 새로 켭니다.
2. 브라우저 헤더가 있는 요청으로 첫 Repeater 탭을 엽니다. 전송하지 않아도 됩니다.
3. 한글이 든 평문 요청을 둘째 탭으로 열고 두 번 전송합니다. 두 번째 전송부터 깨집니다.

긴 헤더 줄이 원인으로 보이지만 추정이며, Burp 내부의 정확한 원인은 확인하지 못했습니다. Pretty 대신 Raw 보기로 바꿔도 해결되지 않습니다.

### 설치·로드

| 증상 | 확인할 것 |
|---|---|
| 로드 실패 | Extension type을 `Java`로 선택했는지, Burp가 Montoya API를 지원하는 버전인지 |

### 디코딩·재압축

| 증상 | 확인할 것 |
|---|---|
| `Zlib Decoded` 탭이 안 보임 | prefix가 `탐색 범위`보다 긴지, 프리셋 사전(FDICT)인지, `Content-Encoding: deflate` 헤더가 없는 raw deflate인지, PNG/PDF 파일 안의 스트림인지 |
| 자동 디코딩이 안 됨 | Target Scope 등록 여부. 본문 일부만 압축됐거나, 압축 데이터가 여러 개거나, multipart 본문이면 자동으로 바꾸지 않고 Output 탭에 한 번 알림 |
| 텍스트로 감싼 데이터를 고친 뒤 서버 오류 | 원본만으로 표기 방식을 알 수 없으면(`+/-_=`가 하나도 없는 Base64) 일반 Base64에 `=` 패딩으로 다시 감쌈. URL-safe나 패딩 없는 형식만 받는 서버면 Raw 탭에서 직접 고칠 것 |
| 재전송 시 서버 오류 | Output 탭의 `길이 필드 갱신` 로그 확인. 자동으로 찾지 못하는 필드는 `PrefixAdjuster` 구현. `X-Zlib-Decoder` 헤더를 지우지 않았는지 |
| 같은 요청이 두 번 처리됨 | 1.x(Python) 버전이나 비슷한 기능의 다른 익스텐션(Pentagrid zlib-body 등)이 동시에 켜져 있는지 |
| 탭이 편집되지 않음 | 평문이 바이너리로 판정됐거나 압축 데이터의 끝이 잘린 경우. 배너 문구 확인. 바이너리를 꼭 수정해야 하면 Hex 편집 후 직접 재압축 |
| 두 번째 전송부터 실패하거나 한글이 깨짐 | [한글 깨짐·압축 손상](#burp-repeater-주의-사항-한글-깨짐압축-손상) 참고 |
| 한글이 □로 보임 | 글꼴에 한글이 없는 경우. **Settings → User interface → Message editor**에서 글꼴을 `DialogInput` 등 한글이 있는 것으로 변경 |
| 첫 전송 전부터 화면의 한글이 깨져 보임 | **Settings → User interface → Message editor → Character sets** 설정 확인 |

### 경고 메시지

Extensions의 Output/Errors 탭에 나옵니다. 경고가 나와도 익스텐션은 계속 동작합니다.

| 경고 | 확인할 것 |
|---|---|
| `마커가 올바르지 않아 ... cache miss` 경고 | Burp 재시작 또는 캐시 만료. Proxy에서 요청을 새로 받아 Repeater로 보내기. 자주 겪으면 `마커 인라인 한도`를 늘릴 것 |
| `마커가 올바르지 않아 ... checksum mismatch` / `checksum missing` 경고 | 마커 헤더 값이 수정됨. Intruder 페이로드 위치에 마커가 포함되지 않았는지 확인 |
| `압축 스트림 탐색 중단` 경고 | 가짜 후보가 많은 바디. 이 바디는 자동으로 풀지 않고 원본 그대로 보냄 |
| `압축을 푼 크기가 한도(64MB)를 넘어` 경고 | 자동으로 풀지 않고 원본 그대로 보냄. 내용을 봐야 하면 설정의 `압축 해제 한도`를 늘릴 것 |
| `캐시 한도보다 커서` 경고 | 압축 스트림 앞뒤 데이터가 너무 커서 자동 디코딩을 건너뜀. 필요하면 값을 늘릴 것 |
| `헤더 없이 평문 바디가 전송됨` 경고 | 디코딩했던 엔드포인트로 마커 없는 평문이 나감. `X-Zlib-Decoder` 헤더를 지웠는지 확인. 의도한 전송이면 무시해도 됨 |
| `압축을 풀 수 없는 바이너리 바디가 ...` | 압축 스트림이 손상된 채 전송됐을 가능성이 높음. [한글 깨짐·압축 손상](#burp-repeater-주의-사항-한글-깨짐압축-손상)의 A 확인 |

---

## 동작 확인 기록

### 2.1.1 (2026-12-24)

- 환경: Linux, Burp Suite Community 2026.12.4, 로컬 테스트 서버, 영어 환경
- Proxy: 13가지 형식이 원본 바이트 그대로 도착
- 화면: Repeater 탭에서 압축 데이터 2개를 함께 고쳐 전송. 압축을 푼 크기가 6.9MB인 데이터는 읽기 전용으로 표시

### 2.1.0 (2026-12-23)

- 환경: Linux, Burp Suite Community 2026.12.4, 로컬 테스트 서버, 영어와 한국어 환경
- Proxy: 13가지 형식이 원본 바이트 그대로 도착 (두 언어 모두)
- 화면(영어): 탭에서 압축 데이터 2개를 각각 고쳐 전송, 평문 요청을 Repeater에서 고쳐 전송. 길이 필드도 갱신됨
- 설정(영어): 16개 항목을 모두 바꾸고 Burp를 다시 켜도 유지

### 2.0.2 (2026-12-23)

- 환경: macOS, Burp Suite Community 2026.12.4, 로컬 테스트 서버
- Proxy: 10가지 형식과 37MB JSON 두 건이 원본 바이트 그대로 도착
- 화면: 37MB JSON 끝의 Base64 압축 데이터를 탭에서 고쳐 보내면 그 값만 다시 압축됨. 본문을 여는 데 걸리는 몇 초는 익스텐션을 꺼도 같음

### 2.0.1 (2026-12-22)

- 환경: Linux, Burp Suite Community 2026.12.4, 로컬 테스트 서버
- Proxy: gzip 파일을 올리는 multipart, 끝이 잘린 zlib / gzip, 풀면 70MB인 gzip은 바꾸지 않고 원본 바이트 그대로 도착. 동시에 보낸 요청 1,500건(절반은 수정)도 모두 정상
- 화면: Repeater에서 끝이 잘린 zlib의 풀린 앞부분이 읽기 전용으로 표시

### 2.0.0 (2026-12-22)

- 환경: Linux, Burp Suite Community 2026.12.4, 로컬 테스트 서버
- Proxy: zlib(prefix/suffix), gzip, raw deflate, 전체가 Base64인 바디, PNG 업로드를 수정하지 않고 보내면 원본 바이트 그대로 도착. 수정한 요청은 재압축되고 길이 필드도 맞음. HTTP/2 포함
- 응답: Proxy 외 툴의 응답이 평문으로 바뀌고, PNG와 일부만 압축된 JSON은 그대로 유지
- 화면: JSON 안의 Base64 압축 데이터 2개를 목록에서 골라 각각 고친 뒤 Repeater로 전송. 한글과 길이 필드 정상
- 설정: 끈 항목이 바로 적용되고, Burp를 다시 켜도 유지

아래는 1.x(Python) 버전의 기록입니다.

### 1.x: 실제 Burp Suite (2026-12-22)

- 환경: Windows, Burp Suite Community 2026.12.4, Jython 2.7.4
- 대상: 같은 PC에 띄운 로컬 테스트 서버. 도착한 바디가 압축되어 있는지, prefix/suffix와 헤더가 유지되는지 서버에서 판정했습니다.

| 항목 | 결과 |
|---|---|
| 익스텐션 로드 | 정상, Errors 비어 있음 |
| Proxy 요청 디코딩 (zlib + prefix/suffix, gzip + `Content-Encoding`) | HTTP history의 Edited request에 평문과 마커 헤더 표시 |
| Proxy 요청 재압축 | 서버에 압축된 바디로 도착, 평문 동일, 마커 헤더는 전달되지 않음 |
| Repeater에서 값 수정 후 전송 (zlib, gzip) | 수정한 평문이 재압축되어 도착, 응답은 평문으로 표시 |
| `Zlib Decoded` 탭 | Proxy history의 압축된 원본 요청(zlib, gzip)과 응답(zlib)에서 평문 표시 |

### 이후 수정한 내용 (2026-12-22, 같은 환경에서 확인)

- `Zlib Decoded` 탭에서 내용을 고쳤다가 원래대로 되돌리면 다시 압축되던 문제: 수정 전 버전에서 재현했고, 수정 후에는 원본 요청이 바이트 그대로 전송됩니다.
- 어두운 테마에서 탭 위쪽 배너 글자가 잘 보이지 않던 문제: 글자색을 고정해 읽을 수 있습니다.
- 손상된 압축 바디를 평문으로 안내하던 경고: Burp가 손상시킨 압축 요청을 반복 전송했을 때 바이너리 바디 경고가 한 번만 나옵니다.
- 수정 후에도 zlib·gzip 디코딩, 재압축 전송, 탭에서 값 수정이 정상 동작했습니다.

---

## 테스트

Burp 없이 디코딩, 재압축, 마커, 길이 필드, 텍스트로 감싼 데이터, 여러 스트림을 확인합니다. GitHub에서는 PR과 main push마다 자동으로 실행됩니다.

```
./gradlew test
```

## Python 버전

1.x(Jython)의 마지막 코드는 [`legacy/`](legacy)에 있습니다. 더 이상 기능을 추가하지 않습니다. 1.x가 만든 `v=2` 마커가 붙은 Repeater 요청은 2.x에서도 보낼 수 있습니다. 단, `id=`가 있는 마커는 앞뒤 데이터가 이전 익스텐션의 메모리에만 있으므로 Proxy에서 새로 받아야 합니다.

---

## 한계

- **raw deflate**는 시그니처와 체크섬이 없어서, `Content-Encoding: deflate` 본문이나 텍스트로 감싼 데이터 전체가 한 스트림일 때만 찾습니다.
- 여러 단계로 감싼 데이터(예: 압축 안의 Base64 압축)는 바깥쪽 한 단계만 풉니다.
- brotli와 zstd는 지원하지 않습니다.
- 프리셋 사전(FDICT)을 쓰는 zlib 스트림은 지원하지 않습니다.
- PNG / PDF 파일 안의 압축 스트림은 의도적으로 풀지 않습니다.
- 평문을 수정했을 때 재압축 결과가 원본과 바이트 단위로 같다는 보장은 없습니다. 압축 레벨은 맞추지만 구현체마다 출력이 다를 수 있습니다. 표준 inflate를 쓰는 서버라면 문제없습니다.

---

## 참고 및 출처

- 구조(Proxy에서 이르게 디코딩, 전송 직전에 늦게 인코딩)는 Pentagrid의 글 [Teaching Burp a new HTTP Transport Encoding](https://www.pentagrid.ch/en/blog/teaching_burp_a_new_http_transport_encoding/)에서 소개한 패턴을 참고했습니다. 코드는 새로 작성했습니다.

### 출처 확인 기록 (2026-12-21)

- 비교 대상: [pentagridsec/PentagridBurpTransportEncoding](https://github.com/pentagridsec/PentagridBurpTransportEncoding) 최신 커밋 `14eab67` (2022-04-13)의 `zlib-body/`, `minimal/`, `template/` 아래 Python 파일 9개 전체
- 원본 라이선스: 저장소에 LICENSE 파일이 없고, 소스와 README에도 라이선스나 저작권 문구가 없습니다.
- 비교 방법: 주석과 공백을 제외하고 줄 단위로 일치 여부와 유사도를 비교
- 결과: 원본과 같은 줄은 Burp Extender API가 강제하는 인터페이스 메서드 시그니처와 등록 호출뿐입니다. 예를 들면 `def getTabCaption(self):`, `def processProxyMessage(self, messageIsRequest, message):`, `callbacks.registerHttpListener(self)` 같은 줄이고, 어떤 Burp 익스텐션이든 같은 형태로 쓰게 됩니다. 원본의 디코딩/인코딩 로직, 헬퍼 클래스, 변수명은 남아 있지 않습니다.

## License

MIT License. [LICENSE](LICENSE) 참고.
