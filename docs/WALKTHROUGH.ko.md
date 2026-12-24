# 따라 하기: 압축으로 가려진 API 진단하기

[English](WALKTHROUGH.md) | 한국어

익스텐션 설치부터 취약점 3개를 찾아 증명하고, 조치된 서버에서 다시 확인하기까지의 과정입니다. 대상은 이 저장소에 든 연습용 쇼핑 서버입니다. 내 컴퓨터에서만 돌고, 사용자와 주문은 모두 가짜입니다. Burp Suite Community로 끝까지 할 수 있습니다.

이 서버는 데이터를 세 가지 방식으로 압축합니다. 셋 다 Burp에서는 글자로 보이지 않습니다.

| 요청 | 바디 | 찾게 될 것 |
|---|---|---|
| `/api/order` | 길이 필드가 있는 `SHOP` 헤더 뒤에 zlib | 앱이 보낸 가격을 서버가 그대로 믿음 |
| `/api/receipt` | `Content-Encoding` 헤더 없이 보내는 gzip | 다른 사용자의 영수증이 조회됨 |
| `/api/profile` | JSON 필드 하나에 zlib을 Base64로 넣음 | 사용자가 자기 회원 등급을 바꿀 수 있음 |

Burp Suite와 Python 3이 필요합니다. 화면은 Burp Suite Community 2026.12.4와 익스텐션 2.1.1에서 캡처했습니다. 화면은 영어지만, 시스템 언어가 한국어면 익스텐션의 문구와 로그는 한국어로 나옵니다.

> 연습 서버는 일부러 취약하게 만들었고 `127.0.0.1`에만 열립니다. 실제 시스템은 허가받은 대상만 점검하세요.

## 1. 준비

1. [Releases](https://github.com/ejmlf0/burp-zlib-magic-decoder/releases)에서 `burp-zlib-magic-decoder-2.1.2.jar`를 받습니다.
2. Burp에서 **Extensions → Installed → Add**를 누르고, 종류를 `Java`로 두고 JAR을 고릅니다. **Output** 탭에 `2.1.2 로드됨`이 나옵니다.
3. **Target → Scope**(또는 **Settings → Project → Scope**)에 `http://127.0.0.1:9100`을 추가합니다. 자동 디코딩은 기본적으로 Scope 안의 요청만 처리합니다.
4. **Proxy → Intercept**를 끕니다.
5. 저장소를 받아 서버를 실행합니다.

   ```
   git clone https://github.com/ejmlf0/burp-zlib-magic-decoder.git
   cd burp-zlib-magic-decoder
   python examples/walkthrough_shop.py
   ```

   `python` 명령이 없으면 `python3`을 쓰세요. Burp가 다른 포트를 쓰면 `--proxy 8081`처럼 붙입니다.

스크립트는 양쪽 역할을 모두 합니다. 서버를 띄운 뒤, 쇼핑 앱인 것처럼 요청 4건을 Burp를 거쳐 보냅니다. 서버가 이해한 내용은 이렇게 출력됩니다.

```
[200] /api/order    in: {"item": "keyboard", "qty": 1, "unitPrice": 89000}
                     out: {"result": "ORDERED", "item": "keyboard", "qty": 1, "charged": 89000}
```

끄지 말고 그대로 두세요. 직접 보낸 요청이 어떻게 도착했는지 여기서 비교합니다.

## 2. 앱이 실제로 보내는 내용 보기

**Proxy → HTTP history**에서 첫 번째 `/api/order`를 고릅니다. 앱이 보낸 원본입니다. `SHOP`까지만 읽히고 그 뒤는 알아볼 수 없습니다.

![원본 요청은 읽을 수 없음](images/walkthrough_before.png)

**Original request** 옆 화살표를 눌러 **Edited request**로 바꾸고, 응답은 **Zlib Decoded** 탭을 엽니다.

![같은 요청과 응답을 평문으로 본 화면](images/walkthrough_after.png)

- 요청이 JSON으로 보입니다. Proxy를 지날 때 익스텐션이 압축을 풀었습니다.
- `X-Zlib-Decoder` 헤더에는 `SHOP` 헤더를 비롯해 원래 바디를 되돌리는 데 필요한 정보가 있습니다. 지우지 마세요. 서버로는 전송되지 않습니다.
- 응답은 앱이 압축된 상태를 기대하므로 Proxy에서 바꾸지 않습니다. 탭에서만 풀어 보여 줍니다.

필드를 보면서 서버가 앱에게서 받을 필요가 없는 값이 있는지 찾아봅니다. 여기서는 `unitPrice`가 눈에 띕니다.

## 3. 가격 바꾸기

1. **Edited request**가 보이는 상태에서 요청을 우클릭하고 **Send to Repeater**를 고릅니다.
2. Repeater에서 `89000`을 `100`으로 바꾸고 **Send**를 누릅니다.

![키보드를 100원에 주문한 화면](images/walkthrough_repeater.png)

`"charged": 100`은 서버가 요청에 든 가격을 그대로 썼다는 뜻입니다.

**Send**를 누를 때 두 가지가 처리됐습니다. JSON이 다시 압축됐고, `SHOP` 헤더의 길이 필드도 새 길이로 바뀌었습니다. 길이가 맞지 않으면 이 서버는 요청을 거부합니다. 기록은 **Extensions → Zlib Magic Decoder → Output**에 남습니다.

```
[Zlib Magic Decoder] 길이 필드 갱신: 58 -> 55 (offset 6, 4바이트 big-endian, 압축 길이, 다른 요청과 대조함)
```

스크립트가 길이가 다른 주문을 두 번 보내는 이유가 끝의 "다른 요청과 대조함"입니다. 두 요청을 비교해 우연히 같은 값이 아니라 길이 필드가 맞는지 확인합니다. 실제 대상에서도 길이가 다른 요청을 두 건 이상 Proxy로 지나가게 한 뒤에 고치세요.

## 4. 다른 사용자의 영수증 보기

앱은 로그인한 사용자 `minsu`의 영수증 `1002`를 요청했습니다. 번호가 순서대로 붙는 것 같으니 앞뒤 번호를 넣어 봅니다.

1. **HTTP history**에서 `/api/receipt`를 고르고, **Edited request**로 바꾼 뒤 **Send to Intruder**를 누릅니다.
2. 바디의 `1002`를 더블클릭하고 **Add §**를 누릅니다.
3. **Payloads** 창에 `1001`, `1002`, `1003`, `1004`를 넣습니다.
4. **Start attack**을 누릅니다. Community 버전은 속도가 제한된다는 안내가 나옵니다. **OK**를 누릅니다.

![영수증 1003은 다른 사용자의 것](images/walkthrough_intruder.png)

네 건 모두 `200`이고, `1003`에는 `haneul`의 주문과 주소가 나옵니다. 값은 평문에 들어간 뒤 압축되어 나갔고 응답도 풀려서 돌아왔습니다. 그래서 Intruder 설정의 **Grep - Match**와 **Grep - Extract**도 평문에 적용됩니다.

## 5. 앱이 보내지 않는 필드 넣기

`/api/profile`은 자동으로 풀리지 않았습니다. JSON 필드 하나만 압축돼 있어서, 익스텐션이 요청을 그대로 두고 탭으로만 보여 줍니다.

1. 요청을 Repeater로 보내고 **Zlib Decoded** 탭을 엽니다. `nickname`만 있습니다.
2. 그런데 응답에는 `user`, `nickname`, `tier`가 있습니다. 요청에 `tier`를 넣어 봅니다.

   ```json
   {
     "nickname": "minsu", "tier": "VIP"
   }
   ```

3. **Send**를 누르고 응답의 **Zlib Decoded** 탭을 엽니다.

![등급이 VIP로 바뀐 화면](images/walkthrough_tab.png)

앱이 보낸 적 없는 필드를 서버가 받아들였습니다. `payload` 값은 다시 압축되고 Base64로 바뀌어 들어갔고, JSON의 나머지는 그대로입니다.

## 6. 조치된 서버에서 다시 확인하기

Ctrl+C로 서버를 끄고 조치된 버전을 실행합니다.

```
python examples/walkthrough_shop.py --fixed
```

이미 열어 둔 탭에서 같은 요청을 다시 보냅니다. 서버 출력은 이렇게 달라집니다.

| 확인 | 취약 | 조치 후 |
|---|---|---|
| `unitPrice`를 100으로 주문 | `charged: 100` | `charged: 89000` |
| 영수증 1001, 1003, 1004 | `200`, 다른 사용자의 정보 | `400`, `no such receipt` |
| `tier: VIP`를 넣은 프로필 | `tier: VIP` | `tier: BASIC` |
| 내 영수증 1002 | `200` | `200` |

마지막 줄도 꼭 확인하세요. 정상 사용까지 막는 조치는 끝난 것이 아닙니다.

## 7. 보고서로 정리하기

| 취약점 | 원인 | 조치 |
|---|---|---|
| 가격 변조 | 앱이 보낸 값으로 금액을 계산 | 가격을 서버에서 조회 |
| 다른 사용자의 영수증 조회 | 영수증 주인을 확인하지 않음 | 주인과 로그인한 사용자를 비교. 없는 번호를 연달아 조회하면 번호 대입 징후로 기록 |
| 회원 등급 변경 | 받은 필드를 모두 저장 | 고칠 수 있는 필드만 목록으로 정해 받음 |

조치는 [`examples/walkthrough_shop.py`](../examples/walkthrough_shop.py)에서 `fix:`가 붙은 세 곳입니다.

보고서에는 압축이 보호 수단이 아니라는 점도 적으세요. 내용을 읽기 어렵게 했을 뿐, 누가 보냈는지나 값이 바뀌었는지는 확인하지 않았습니다.

## 실제 대상에서 막힐 때

- **`Zlib Decoded` 탭이 없음:** 압축 데이터가 탐색 범위보다 뒤에서 시작하거나, Brotli처럼 지원하지 않는 형식일 수 있습니다. 암호화된 데이터라면 이 익스텐션으로는 볼 수 없습니다.
- **고친 요청을 서버가 거부함:** Output 탭에 `길이 필드 갱신`이 있는지 보세요. 헤더에 체크섬도 있으면 `체크섬 갱신`도 있어야 합니다. 찾지 못하는 체크섬은 [체크섬](../README.ko.md#체크섬)을 참고하세요.
- **요청이 평문으로 전송됨:** `X-Zlib-Decoder` 헤더가 지워졌거나 바뀌었을 가능성이 큽니다. Proxy history에서 다시 보내세요.

그 밖의 문제와 한계는 [README](../README.ko.md)에 있습니다.
