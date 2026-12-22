# Zlib Magic Decoder (Burp Suite / Jython)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Burp Suite Community 2026.12.4](https://img.shields.io/badge/Burp_Suite-2026.12.4_tested-orange.svg)
![Jython 2.7](https://img.shields.io/badge/Jython-2.7-blue.svg)

HTTP 바디 안에 **zlib / gzip 압축 스트림**을 실어 보내는 애플리케이션을 Burp에서 평문으로 보고, 수정하고, 다시 압축해서 보낼 수 있게 해 주는 Burp Suite 익스텐션입니다.

특정 솔루션에 맞춘 하드코딩은 없습니다. 바디 앞부분에서 압축 시그니처를 찾고, 실제로 끝까지 풀리는지 검증한 뒤에 처리합니다. 압축 스트림 앞에 비압축 헤더(prefix)가 붙는 프로토콜에도 그대로 쓸 수 있습니다.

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

---

## 특징

| 항목 | 내용 |
|---|---|
| zlib 탐지 | `CM=8`, `(CMF*256+FLG) % 31 == 0` 헤더 규칙 검사. `78 01` / `78 5E` / `78 9C` / `78 DA` 등 모든 레벨·윈도우 크기 지원 |
| 오탐 방지 | 시그니처만 보지 않고 끝까지 inflate. zlib은 Adler-32, gzip은 CRC32 검증 |
| gzip | `1F 8B 08` + FEXTRA / FNAME / FCOMMENT / FHCRC 헤더 파싱 |
| prefix/suffix 보존 | 압축 스트림 앞뒤의 비압축 데이터를 그대로 보관했다가 재압축 시 다시 붙임 |
| 재압축 레벨 | 원본 zlib 헤더의 FLEVEL과 윈도우 크기에 맞춰 재압축 (`78 9C`, `48 89` 같은 헤더 바이트 유지) |
| 원본 유지 | 평문을 수정하지 않은 요청은 재압축하지 않고 원본 압축 바이트를 그대로 전송 |
| 길이 필드 갱신 | 평문을 수정하면 prefix 안의 길이 필드를 새 길이로 자동 갱신 |
| 파일 보호 | PNG / PDF 파일 안의 압축 스트림은 풀지 않음 (업로드·응답 파일 손상 방지) |
| 메시지 에디터 탭 | `Zlib Decoded` 탭에서 평문 보기/편집. 요청 탭에서 수정하면 자동 재압축 |
| Proxy 자동 디코딩 | Proxy 요청을 평문으로 바꿔 히스토리/인터셉트에 남김. 서버로는 재압축해서 전송 |
| 툴 응답 디코딩 | Repeater / Intruder / Scanner 응답을 평문으로 치환 (Proxy 응답은 클라이언트 보호를 위해 미변경) |
| 헤더 정합성 | `Content-Length`는 `buildHttpMessage`로 자동 재계산. 디코딩 시 `Content-Encoding: gzip/deflate`를 제거해 마커에 기록하고, 재압축 시 복원 |
| 마커 크기 고정 | prefix/suffix가 작으면 헤더에 인라인, 크면(기본 1KB 초과) 내부 LRU 캐시 ID만 기록 |
| 마커 무결성 | 마커 필드에 CRC32 체크섬. 체크섬이 없거나 값이 깨지면 재압축하지 않고 경고만 남김 (익스텐션은 계속 동작) |
| 바이너리 평문 | NUL 또는 제어문자 비율 5% 이상이면 바이너리로 판정 → 탭을 읽기 전용으로 전환하고 경고 배너 표시 |
| 마커 유실·손상 경고 | 디코딩했던 엔드포인트로 마커 없는 평문이나 압축이 풀리지 않는 바이너리 바디가 나가면 Output/Errors 탭에 경고 |
| 안전장치 | 스코프 한정, 탐색 범위 제한, 스트림별 압축 해제 크기와 바디별 탐색 총량 제한(zip bomb 방지), 캐시 크기 제한, 리스너 예외 시 원본 유지 |

---

## 요구사항

추가로 `pip install` 할 라이브러리는 **없습니다.** 필요한 것은 아래 세 가지뿐입니다.

| 구성요소 | 제공 주체 | 비고 |
|---|---|---|
| `burp` 모듈 (`IBurpExtender` 등) | Burp Suite가 런타임에 주입 | Legacy Extender API. Burp Pro/Community 최신 버전에서도 Python 익스텐션은 이 API로 동작 |
| `java.util.zip`, `java.io`, `jarray` 등 | JDK / Jython 표준 | 별도 설치 불필요 |
| **Jython standalone JAR** | 직접 다운로드 | 2.7.3 이상 권장 (예: `jython-standalone-2.7.4.jar`) |

> 파이썬 `zlib` 모듈은 쓰지 않습니다. Jython의 `zlib` 구현 차이를 피하고, 남은 바이트 수(trailing data)를 정확히 알기 위해 `java.util.zip.Inflater` / `Deflater`를 직접 사용합니다.

---

## 설치

### 1. Jython standalone JAR 다운로드

- https://www.jython.org/download 에서 **Jython Standalone** JAR을 받습니다.
  (Maven Central `org.python:jython-standalone`에서도 받을 수 있습니다.)
- **installer JAR이 아니라 standalone JAR**이어야 합니다.
- 경로에 한글이나 공백이 없는 위치에 두는 것이 좋습니다. 예: `C:\jython\jython-standalone-2.7.4.jar`

### 2. Burp에 Jython 경로 설정

1. Burp 상단 메뉴 **Extensions → Extensions settings** (버전에 따라 **Settings → Extensions**)
2. **Python environment** 항목
3. **Location of Jython standalone JAR file** 에서 위 JAR 선택
4. (선택) **Folder for loading modules** 는 비워 둬도 됩니다

> 구버전 Burp(2020 이전)는 **Extender → Options → Python Environment**에 있습니다.

### 3. 익스텐션 로드

1. 이 저장소를 clone 하거나 `zlib_magic_decoder.py` 하나만 내려받습니다.
2. **Extensions → Installed → Add**
3. **Extension type**: `Python`
4. **Extension file**: `zlib_magic_decoder.py` 선택
5. **Next** → Output 탭에 아래 로그가 나오면 정상입니다.

```
[Zlib Magic Decoder] loaded. auto-proxy-req=True, tool-resp=True, scope-only=True, scan=2048, inline<=1024
```

![Extensions의 Output 탭에 로드 로그가 나온 화면](docs/images/05_extension_loaded.png)

> 설정 상수를 바꾼 뒤에는 Installed 목록에서 체크박스를 껐다 켜면(또는 Ctrl+클릭) 다시 로드됩니다.

### 4. 타깃을 Scope에 추가

기본값이 `IN_SCOPE_ONLY = True`이므로 **Target → Scope**에 대상 호스트를 넣어야 자동 디코딩이 동작합니다. 메시지 에디터 탭은 스코프와 상관없이 항상 동작합니다.

---

## 사용법

### A. 메시지 에디터 탭 (가장 안전)

압축 바디가 탐지된 메시지에는 Request/Response 뷰어에 **`Zlib Decoded`** 탭이 생깁니다.

- 평문 확인, 검색, 복사 가능
- 탭 위쪽 배너에 포맷, 스트림 위치, 압축 전후 크기가 표시됩니다.
- 평문이 **바이너리**(NUL 포함 또는 제어문자 비율 5% 이상)로 판정되면 탭이 **읽기 전용**으로 바뀌고 경고 배너가 뜹니다. 텍스트 에디터로 저장하면서 바이트가 깨지는 것을 막기 위해서입니다.
- 텍스트를 건드렸더라도 바이트가 원본과 같으면(문자셋 왕복만 일어난 경우) 원본 요청을 그대로 둡니다.
- Repeater / Intercept처럼 편집 가능한 곳에서 탭 내용을 수정하면, 원래 탭으로 돌아오거나 전송할 때 **자동으로 재압축 + prefix/suffix 복원**됩니다.

### B. Proxy 요청 자동 디코딩 (`AUTO_DECODE_PROXY_REQUESTS = True`)

```
클라이언트 ──(압축)──▶ [ProxyListener: 평문화 + 마커 헤더] ──▶ 히스토리/인터셉트(평문)
                                                              │
서버 ◀──(재압축)── [HttpListener: 마커 확인 → 재압축 → 마커 제거] ◀┘
```

- Proxy History와 Intercept에서 **평문 + `X-Zlib-Decoder` 헤더**가 보입니다.
- 이 요청을 **Repeater / Intruder로 보내면 평문 상태에서 바로 파라미터를 수정·퍼징**할 수 있습니다. 실제 전송 직전에 자동으로 재압축됩니다.
- 평문을 수정하지 않았으면 재압축하지 않고 **원본 압축 바이트를 그대로** 보냅니다. 원본은 내부 캐시(합계 64MB)에 두므로, Burp를 재시작했거나 캐시에서 밀려난 요청은 재압축해서 보냅니다.
- `X-Zlib-Decoder` 헤더에는 재압축에 필요한 정보가 들어 있습니다. **지우면 재압축이 안 되니 지우지 마세요.** 서버로는 전송되지 않습니다.

```
X-Zlib-Decoder: v=2; fmt=zlib; lvl=6; ce=gzip; orig=<id>; pre=<b64>; suf=<b64>; crc=1a2b3c4d   # 인라인
X-Zlib-Decoder: v=2; fmt=zlib; lvl=6; orig=<id>; id=9f0c2e7d4b1a6c83; crc=5e6f7a8b             # 캐시 ID
```

| 필드 | 의미 |
|---|---|
| `fmt` / `lvl` | 원본 압축 포맷과 재압축 레벨 |
| `clen` / `plen` | 원본 압축 길이와 평문 길이. prefix의 길이 필드를 찾는 데 사용. prefix가 있을 때만 기록 |
| `win` | zlib 윈도우 크기(CINFO). 32KB보다 작을 때만 기록 |
| `orig` | 원본 압축 스트림의 내부 캐시 키. 평문이 그대로면 이 원본을 전송 |
| `ce` | 디코딩하면서 제거한 `Content-Encoding` 값. 재압축할 때 다시 붙임 |
| `pre` / `suf` | 압축 스트림 앞뒤의 비압축 바이트(Base64). 합계가 `INLINE_LIMIT` 이하일 때만 |
| `id` | prefix/suffix가 클 때 내부 캐시 키. **Burp를 재시작하거나 캐시(기본 1,000건, 합계 128MB)에서 밀려나면 복원할 수 없습니다.** 이 경우 경고를 남기고 평문 그대로 전송하니, 저장해 둔 Repeater 탭은 Proxy에서 새로 받아 오세요 |
| `crc` | 위 필드들의 CRC32. Intruder 등으로 헤더 값이 바뀌거나 이 필드가 없으면 재압축하지 않고 경고 |

- 마커를 지운 채 디코딩했던 엔드포인트로 평문을 보내면 Output/Errors 탭에 경고가 한 번 찍힙니다. 요청 자체는 막지 않습니다.

### C. 툴 응답 자동 디코딩 (`DECODE_RESPONSES_IN_TOOLS = True`)

- Repeater / Intruder / Scanner의 응답 바디를 평문으로 바꿉니다. Intruder grep이나 Scanner 탐지가 평문 기준으로 동작합니다.
- **Proxy 응답은 변경하지 않습니다.** 브라우저나 전용 런타임이 평문 응답을 받으면 깨지기 때문입니다. Proxy 응답은 `Zlib Decoded` 탭으로 보세요.

---

## 직접 해보기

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

## 설정 (파일 상단 상수)

| 상수 | 기본값 | 설명 |
|---|---|---|
| `AUTO_DECODE_PROXY_REQUESTS` | `True` | Proxy 요청 평문화 + 송신 시 재압축 |
| `DECODE_RESPONSES_IN_TOOLS` | `True` | Proxy 외 툴의 응답 평문화 |
| `IN_SCOPE_ONLY` | `True` | 자동 처리를 Target Scope 대상으로 한정 |
| `SCAN_LIMIT` | `2048` | 바디 앞에서 시그니처를 찾는 최대 범위(바이트). prefix가 이보다 길면 늘릴 것 |
| `MIN_STREAM_LEN` | `8` | 이보다 짧은 스트림은 무시 |
| `MAX_DECODED` | `64MB` | 압축 해제 결과 최대 크기 |
| `MAX_WASTED` | `64MB` | 가짜 후보를 풀어 보는 데 쓰는 바디별 최대 총량. 넘으면 탐색을 멈추고 경고 |
| `ALLOW_GZIP` | `True` | gzip 스트림도 탐지 |
| `VERBOSE` | `False` | 디코딩/재압축 로그를 Output 탭에 출력 |
| `MARKER` | `X-Zlib-Decoder` | 마커 헤더 이름 |
| `INLINE_LIMIT` | `1024` | prefix+suffix Base64 합계가 이 이하면 헤더 인라인, 초과하면 캐시 ID |
| `CACHE_MAX` | `1000` | prefix/suffix 캐시 최대 건수 (LRU) |
| `PREFIX_CACHE_BYTES` | `128MB` | prefix/suffix 캐시의 최대 합계 크기 (LRU). 요청 하나가 이보다 크면 자동 디코딩하지 않고 경고 |
| `ORIG_CACHE_BYTES` | `64MB` | 원본 압축 스트림 캐시의 최대 합계 크기 (LRU) |
| `AUTO_DECODE_BINARY` | `True` | 평문이 바이너리여도 Proxy 자동 디코딩할지. `False`면 탭에서만 확인 |
| `AUTO_LENGTH_FIELDS` | `True` | 평문을 수정하면 prefix 안의 길이 필드를 자동 갱신 |
| `BINARY_RATIO` | `0.05` | 바이너리 판정 기준 (제어문자 비율) |
| `WARN_MISSING_MARKER` | `True` | 마커 없이 평문이 나갈 때 경고 |

---

## 길이 필드 자동 갱신

일부 솔루션은 prefix 안에 **압축 데이터 길이**나 **원본 길이** 필드를 넣습니다. 평문을 수정하면 길이가 달라지므로, 이 필드를 그대로 두면 서버가 요청을 거부하거나 파싱 오류를 냅니다.

`AUTO_LENGTH_FIELDS = True`(기본값)이면 원본 요청의 길이와 값이 일치하는 필드를 찾아 새 길이로 바꿉니다. 수정하지 않은 요청은 건드리지 않습니다.

| 항목 | 찾는 범위 |
|---|---|
| 4바이트 정수 (big/little-endian) | prefix 전체 |
| 2바이트 정수 (big/little-endian) | 압축 스트림 바로 앞. 대조할 요청이 있으면 prefix 전체 |
| 3바이트 정수 (big/little-endian) | 대조할 요청이 있을 때만 prefix 전체 |
| 길이의 종류 | 압축 길이, suffix 포함 길이, 필드 뒤 전체 길이, 필드부터 끝까지의 길이, 바디 전체 길이, 평문 길이. 압축/평문 길이는 필드 자신의 크기를 더한 값도 포함 |

**다른 요청과 대조:** Proxy를 거친 원본 요청을 host/path마다 최근 8건까지 기억해 두고, prefix 크기가 같고 압축/평문 길이가 다른 요청에서도 같은 위치가 길이와 맞는지 확인합니다. 맞지 않으면 우연히 같은 값으로 보고 바꾸지 않습니다. 같은 기능을 길이가 다른 요청으로 **두 번 이상 Proxy에 통과시키면** 가장 정확합니다. 기록은 Burp를 재시작하면 사라집니다.

Proxy 요청과 Repeater / Intruder 전송에서 갱신하면 Output 탭에 로그가 남습니다. `Zlib Decoded` 탭에서 직접 수정한 경우에는 필드는 갱신되지만 로그는 남지 않습니다.

```
[Zlib Magic Decoder] 길이 필드 갱신: 301 -> 56 (offset 2, 4바이트 big-endian, 압축 길이)
```

대조할 요청이 아직 없을 때는 길이와 우연히 같은 값이 들어 있는 다른 필드도 바뀔 수 있습니다. 대조한 필드에는 로그 끝에 `다른 요청과 대조함`이 붙습니다. 로그의 offset이 길이 필드가 아니라면 `AUTO_LENGTH_FIELDS = False`로 끄세요. 어느 길이인지 정할 수 없는 필드는 바꾸지 않고 로그만 남깁니다.

### 직접 처리하기: `adjust_prefix()`

체크섬이나 문자열로 된 길이처럼 자동으로 찾지 못하는 필드는 `adjust_prefix()`에서 갱신합니다. 자동 갱신이 끝난 prefix가 들어오고, 반환한 값이 그대로 전송됩니다.

```python
def adjust_prefix(prefix, compressed, plain, fmt, is_request):
    # 예: prefix 첫 4바이트가 압축 데이터의 CRC32(big-endian)인 경우
    from java.nio import ByteBuffer
    c = CRC32()
    c.update(compressed)
    p = Arrays.copyOf(prefix, len(prefix))
    ByteBuffer.wrap(p).put(0, ByteBuffer.allocate(8).putLong(c.getValue()).array(), 4, 4)
    return p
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
| Add 시 `ImportError: No module named burp` | Extension type을 Python으로 선택했는지, Jython 경로가 설정됐는지 |
| Jython 관련 에러 / 로드 실패 | installer JAR이 아닌 **standalone** JAR인지, 경로에 한글·공백이 없는지 |

### 디코딩·재압축

| 증상 | 확인할 것 |
|---|---|
| `Zlib Decoded` 탭이 안 보임 | prefix가 `SCAN_LIMIT`보다 긴지, 프리셋 사전(FDICT) / raw deflate인지, PNG/PDF 파일 안의 스트림인지 |
| 자동 디코딩이 안 됨 | Target Scope 등록 여부, `IN_SCOPE_ONLY` 값 |
| 재전송 시 서버 오류 | Output 탭의 `길이 필드 갱신` 로그 확인. 자동으로 찾지 못하는 필드는 `adjust_prefix()` 구현. `X-Zlib-Decoder` 헤더를 지우지 않았는지 |
| 같은 요청이 두 번 처리됨 | 비슷한 기능의 다른 익스텐션(Pentagrid zlib-body 등)이 동시에 켜져 있는지 |
| 탭이 편집되지 않음 | 평문이 바이너리로 판정된 경우. 배너 문구 확인. 꼭 수정해야 하면 Hex 편집 후 직접 재압축 |
| 두 번째 전송부터 실패하거나 한글이 깨짐 | [한글 깨짐·압축 손상](#burp-repeater-주의-사항-한글-깨짐압축-손상) 참고 |
| 한글이 □로 보임 | 글꼴에 한글이 없는 경우. **Settings → User interface → Message editor**에서 글꼴을 `DialogInput` 등 한글이 있는 것으로 변경 |
| 첫 전송 전부터 화면의 한글이 깨져 보임 | **Settings → User interface → Message editor → Character sets** 설정 확인 |

### 경고 메시지

Extensions의 Output/Errors 탭에 나옵니다. 경고가 나와도 익스텐션은 계속 동작합니다.

| 경고 | 확인할 것 |
|---|---|
| `marker invalid ... cache miss` 경고 | Burp 재시작 또는 캐시 만료. Proxy에서 요청을 새로 받아 Repeater로 보내기. 자주 겪으면 `INLINE_LIMIT`을 늘릴 것 |
| `marker invalid ... checksum mismatch` / `checksum missing` 경고 | 마커 헤더 값이 수정됨. Intruder 페이로드 위치에 마커가 포함되지 않았는지 확인 |
| `압축 스트림 탐색 중단` 경고 | 가짜 후보가 많은 바디. 정상 바디라면 `MAX_WASTED`를 늘릴 것 |
| `PREFIX_CACHE_BYTES 보다 커서` 경고 | 압축 스트림 앞뒤 데이터가 너무 커서 자동 디코딩을 건너뜀. 필요하면 값을 늘릴 것 |
| `헤더 없이 평문 바디가 전송됨` 경고 | 디코딩했던 엔드포인트로 마커 없는 평문이 나감. `X-Zlib-Decoder` 헤더를 지웠는지 확인. 의도한 전송이면 무시해도 됨 |
| `압축을 풀 수 없는 바이너리 바디가 ...` | 압축 스트림이 손상된 채 전송됐을 가능성이 높음. [한글 깨짐·압축 손상](#burp-repeater-주의-사항-한글-깨짐압축-손상)의 A 확인 |

---

## 동작 확인 기록

### 실제 Burp Suite (2026-12-22)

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

`tests/test_decoder.py`는 Burp 없이 Jython만으로 디코딩, 재압축, 마커, 길이 필드 갱신, 탭 편집 로직을 확인합니다. GitHub에서는 PR과 main push마다 자동으로 실행됩니다.

```
java -jar jython-standalone-2.7.4.jar tests/test_decoder.py
```

---

## 한계

- **raw deflate**(zlib/gzip 헤더 없는 deflate)는 시그니처가 없어서 자동 탐지 대상이 아닙니다.
- 바디 안의 **첫 번째 압축 스트림만** 처리합니다.
- 프리셋 사전(FDICT)을 쓰는 zlib 스트림은 지원하지 않습니다.
- PNG / PDF 파일 안의 압축 스트림은 의도적으로 풀지 않습니다.
- 평문을 수정했을 때 재압축 결과가 원본과 바이트 단위로 같다는 보장은 없습니다. 압축 레벨은 맞추지만 구현체마다 출력이 다를 수 있습니다. 표준 inflate를 쓰는 서버라면 문제없습니다.

---

## 참고 및 출처

- 구조(ProxyListener에서 이르게 디코딩, HttpListener에서 늦게 인코딩)는 Pentagrid의 글 [Teaching Burp a new HTTP Transport Encoding](https://www.pentagrid.ch/en/blog/teaching_burp_a_new_http_transport_encoding/)에서 소개한 패턴을 참고했습니다. 코드는 새로 작성했습니다.

### 출처 확인 기록 (2026-12-21)

- 비교 대상: [pentagridsec/PentagridBurpTransportEncoding](https://github.com/pentagridsec/PentagridBurpTransportEncoding) 최신 커밋 `14eab67` (2022-04-13)의 `zlib-body/`, `minimal/`, `template/` 아래 Python 파일 9개 전체
- 원본 라이선스: 저장소에 LICENSE 파일이 없고, 소스와 README에도 라이선스나 저작권 문구가 없습니다.
- 비교 방법: 주석과 공백을 제외하고 줄 단위로 일치 여부와 유사도를 비교
- 결과: 원본과 같은 줄은 Burp Extender API가 강제하는 인터페이스 메서드 시그니처와 등록 호출뿐입니다. 예를 들면 `def getTabCaption(self):`, `def processProxyMessage(self, messageIsRequest, message):`, `callbacks.registerHttpListener(self)` 같은 줄이고, 어떤 Burp 익스텐션이든 같은 형태로 쓰게 됩니다. 원본의 디코딩/인코딩 로직, 헬퍼 클래스, 변수명은 남아 있지 않습니다.

## License

MIT License. [LICENSE](LICENSE) 참고.

공인된 보안 점검과 테스트 목적으로만 사용하세요.
