# -*- coding: utf-8 -*-
"""
Zlib Magic Decoder 로컬 테스트 서버 (Python 3, 추가 설치 없음)

  python zlib_test_server.py                 Burp 프록시 127.0.0.1:8080 사용
  python zlib_test_server.py --proxy 8081    Burp 프록시 포트가 다를 때
  python zlib_test_server.py --port 9001     테스트 서버 포트를 바꿀 때

실행 전에 Burp 에 익스텐션을 로드하고 Target Scope 에 http://127.0.0.1:9000 을 추가한다.
서버는 127.0.0.1 에만 열린다. 실행하면 압축 요청 2건(/zlib, /gzip)을 Burp 를 거쳐 보내고,
서버에 도착한 바디가 디코딩 후 재압축된 것인지 판정한다.
그 뒤에는 계속 떠 있으면서 Repeater 로 보낸 요청을 판정한다. 종료는 Ctrl+C.
"""
import argparse, gzip, http.client, http.server, json, sys, threading, zlib

MARKER = "X-Zlib-Decoder"
PREFIX = b"HDR\x00\x01\x02\x03\x04"      # 압축 스트림 앞의 비압축 헤더
SUFFIX = b"TAIL"                          # 압축 스트림 뒤의 잔여 데이터
PLAIN = json.dumps({"user": "demo", "amount": 100, "currency": "KRW", "memo": "한글 확인",
                    "items": [{"id": n, "name": "item-%d" % n} for n in (1, 2, 3)]},
                   ensure_ascii=False, indent=2).encode("utf-8")


def odd_compress(data, wbits):
    # 반복 구간을 찾지 않고(Z_HUFFMAN_ONLY) 압축해 두면, Burp 에서 다시 압축된 결과와
    # 바이트가 달라진다. 그래서 "그냥 통과"와 "디코딩 후 재압축"을 서버에서 구분할 수 있다.
    c = zlib.compressobj(6, zlib.DEFLATED, wbits, 8, zlib.Z_HUFFMAN_ONLY)
    return c.compress(data) + c.flush()


SENT = {"/zlib": PREFIX + odd_compress(PLAIN, 15) + SUFFIX,
        "/gzip": odd_compress(PLAIN, 31)}


def judge(path, headers, body):
    """(통과 여부, 설명, 평문)"""
    if headers.get(MARKER) is not None:
        return False, "%s 헤더가 서버까지 전달됨" % MARKER, None
    try:
        if path == "/gzip":
            d = zlib.decompressobj(31)
            plain = d.decompress(body)
            if not d.eof:
                raise ValueError("gzip 스트림이 중간에 끊김")
            if headers.get("Content-Encoding", "").lower() != "gzip":
                return False, "Content-Encoding: gzip 이 복원되지 않음", plain
        else:
            if not body.startswith(PREFIX):
                raise ValueError("앞쪽 비압축 헤더(prefix)가 없음")
            d = zlib.decompressobj()
            plain = d.decompress(body[len(PREFIX):])
            if not d.eof:
                raise ValueError("zlib 스트림이 중간에 끊김")
            if d.unused_data != SUFFIX:
                return False, "뒤쪽 데이터(suffix)가 달라짐", plain
    except Exception as e:
        return False, "압축된 바디가 아님 (%s)" % e, None
    if body == SENT[path]:
        return False, "보낸 바이트 그대로 도착함 (익스텐션이 처리하지 않았거나, 고치지 않은 원본을 보냄)", plain
    if plain == PLAIN:
        return True, "디코딩 후 재압축되어 도착, 평문 동일", plain
    return True, "수정한 평문이 재압축되어 도착", plain


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path not in SENT:
            self.send_error(404)
            return
        ok, why, plain = judge(self.path, self.headers, body)
        print("[%s] %s  %s" % ("통과" if ok else "실패", self.path, why))
        if plain is not None:
            print("       평문: %s" % " ".join(plain.decode("utf-8", "replace").split())[:70])
        sys.stdout.flush()
        try:
            received = json.loads(plain.decode("utf-8")) if plain else None
        except ValueError:
            received = plain.decode("utf-8", "replace")
        out = json.dumps({"server_ok": ok, "reason": why, "received": received},
                         ensure_ascii=False, indent=2).encode("utf-8")
        is_gz = self.path == "/gzip"
        z = gzip.compress(out) if is_gz else PREFIX + zlib.compress(out)
        self.send_response(200 if ok else 400)
        self.send_header("Content-Type", "application/octet-stream")
        if is_gz:
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(z)))
        self.end_headers()
        self.wfile.write(z)


def send_via_burp(path, port, proxy):
    h = {"Host": "127.0.0.1:%d" % port, "Content-Type": "application/octet-stream"}
    if path == "/gzip":
        h["Content-Encoding"] = "gzip"
    c = http.client.HTTPConnection("127.0.0.1", proxy, timeout=20)
    try:
        c.request("POST", "http://127.0.0.1:%d%s" % (port, path), SENT[path], h)
        c.getresponse().read()
    except ConnectionRefusedError:
        print("[실패] Burp 프록시 127.0.0.1:%d 에 연결할 수 없음 (Burp 실행, 리스너 포트 확인)" % proxy)
    except OSError as e:
        print("[실패] %s 응답 없음: %s (Proxy > Intercept 가 켜져 있으면 끄기)" % (path, e))
    finally:
        c.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", type=int, default=8080)
    ap.add_argument("--port", type=int, default=9000)
    a = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", a.port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print("테스트 서버: http://127.0.0.1:%d   Burp 프록시: 127.0.0.1:%d" % (a.port, a.proxy))
    print("--- 1단계: Burp 를 거쳐 자동 전송 ---")
    for p in ("/zlib", "/gzip"):
        send_via_burp(p, a.port, a.proxy)
    print("--- 2단계: Repeater 에서 amount 값을 바꿔 전송 (종료: Ctrl+C) ---", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()
