# -*- coding: utf-8 -*-
"""
Practice shop for docs/WALKTHROUGH.md (Python 3, no packages needed)

  python walkthrough_shop.py                 start the vulnerable shop and send 4 requests through Burp
  python walkthrough_shop.py --fixed         same shop with the server-side checks added
  python walkthrough_shop.py --proxy 8081    if Burp does not listen on 8080
  python walkthrough_shop.py --port 9101     if port 9100 is in use

The shop, its users and its orders are made up. The server is intentionally vulnerable and
listens on 127.0.0.1 only. Stop it with Ctrl+C.

Wire formats (none of them uses anything Burp can decode by itself):
  /api/order    "SHOP" + version(2) + length of the zlib data(4, big-endian) + zlib(JSON)
  /api/receipt  gzip(JSON), sent as application/octet-stream
  /api/profile  {"device": "...", "payload": "<Base64 of zlib(JSON)>"}
"""
import argparse
import base64
import gzip
import http.client
import http.server
import json
import struct
import sys
import threading
import time
import zlib

MAGIC = b"SHOP\x00\x02"
ME = "minsu"                                   # the user the client is logged in as
PRICES = {"keyboard": 89000, "monitor": 320000}
RECEIPTS = {1000 + n: {"receiptId": 1000 + n, "owner": owner, "item": item, "total": total, "address": addr}
            for n, (owner, item, total, addr) in enumerate([
                ("jiwoo", "monitor", 320000, "101 Sample-ro"),
                ("minsu", "keyboard", 89000, "202 Example-gil"),
                ("haneul", "monitor", 640000, "303 Test-daero"),
                ("sora", "keyboard", 178000, "404 Dummy-ro")], 1)}


class Rejected(Exception):
    pass


def dumps(obj):
    return json.dumps(obj, ensure_ascii=False, indent=2).encode("utf-8")


def pack_order(obj):
    z = zlib.compress(dumps(obj))
    return MAGIC + struct.pack(">I", len(z)) + z


def unpack_order(body):
    if not body.startswith(MAGIC):
        raise Rejected("bad header")
    size, z = struct.unpack(">I", body[6:10])[0], body[10:]
    if size != len(z):
        raise Rejected("length field says %d but %d bytes of data arrived" % (size, len(z)))
    return json.loads(zlib.decompress(z))


def pack_profile(obj):
    return dumps({"device": "demo-phone", "payload": base64.b64encode(zlib.compress(dumps(obj))).decode()})


def unpack_profile(body):
    return json.loads(zlib.decompress(base64.b64decode(json.loads(body)["payload"], validate=True)))


FORMATS = {"/api/order": (pack_order, unpack_order),
           "/api/receipt": (lambda o: gzip.compress(dumps(o), mtime=0), lambda b: json.loads(gzip.decompress(b))),
           "/api/profile": (pack_profile, unpack_profile)}


class Shop:
    def __init__(self, fixed):
        self.fixed = fixed
        self.profile = {"user": ME, "nickname": "minsu", "tier": "BASIC"}

    def order(self, req):
        item, qty, price = req["item"], int(req["qty"]), int(req["unitPrice"])
        if self.fixed:
            if qty < 1:
                raise Rejected("qty must be 1 or more")
            price = PRICES[item]                       # fix: use the server's own price
        return {"result": "ORDERED", "item": item, "qty": qty, "charged": qty * price}

    def receipt(self, req):
        r = RECEIPTS.get(int(req["receiptId"]))
        if r is None or (self.fixed and r["owner"] != ME):  # fix: only the owner may read it
            raise Rejected("no such receipt")
        return r

    def update_profile(self, req):
        allowed = {"nickname"} if self.fixed else set(self.profile)  # fix: list of editable fields
        self.profile.update({k: v for k, v in req.items() if k in allowed})
        return self.profile


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    shop = None

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path not in FORMATS:
            self.send_error(404)
            return
        pack, unpack = FORMATS[self.path]
        action = {"/api/order": self.shop.order, "/api/receipt": self.shop.receipt,
                  "/api/profile": self.shop.update_profile}[self.path]
        req = None
        try:
            req = unpack(body)
            status, out = 200, action(req)
        except Rejected as e:
            status, out = 400, {"result": "REJECTED", "reason": str(e)}
        except Exception as e:
            status, out = 400, {"result": "REJECTED", "reason": "cannot read the body (%s)" % type(e).__name__}
        print("[%d] %-12s  in: %s\n%20s out: %s" % (status, self.path, json.dumps(req, ensure_ascii=False), "",
                                                json.dumps(out, ensure_ascii=False)), flush=True)
        data = pack(out)
        self.send_response(status)
        self.send_header("Content-Type", "application/json" if self.path == "/api/profile"
                         else "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


# Two orders of different length let the extension tell the length field from a coincidence.
CLIENT = [("/api/order", {"item": "keyboard", "qty": 1, "unitPrice": 89000}),
          ("/api/order", {"item": "monitor", "qty": 2, "unitPrice": 320000,
                          "memo": "Please leave it at the front desk"}),
          ("/api/receipt", {"receiptId": 1002}),
          ("/api/profile", {"nickname": "minsu"})]


def send_via_burp(path, obj, port, proxy):
    conn = http.client.HTTPConnection("127.0.0.1", proxy, timeout=20)
    try:
        conn.request("POST", "http://127.0.0.1:%d%s" % (port, path), FORMATS[path][0](obj),
                     {"Host": "127.0.0.1:%d" % port,
                      "Content-Type": "application/json" if path == "/api/profile" else "application/octet-stream"})
        conn.getresponse().read()
    except ConnectionRefusedError:
        print("Cannot connect to Burp on 127.0.0.1:%d. Is Burp running, and is this its listener port?" % proxy)
        return False
    except OSError as e:
        print("No answer for %s: %s. If Proxy > Intercept is on, turn it off." % (path, e))
        return False
    finally:
        conn.close()
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", type=int, default=8080)
    ap.add_argument("--port", type=int, default=9100)
    ap.add_argument("--fixed", action="store_true")
    a = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    Handler.shop = Shop(a.fixed)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", a.port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print("Shop (%s): http://127.0.0.1:%d   Burp proxy: 127.0.0.1:%d"
          % ("fixed" if a.fixed else "vulnerable", a.port, a.proxy))
    for path, obj in CLIENT:
        if not send_via_burp(path, obj, a.port, a.proxy):
            break
    print("--- Now use Repeater and Intruder. Stop with Ctrl+C ---", flush=True)
    try:
        while True:             # an untimed Event().wait() ignores Ctrl+C on Windows before Python 3.14
            time.sleep(1)
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()
