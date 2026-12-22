# -*- coding: utf-8 -*-
"""
Zlib Magic Decoder 자동 테스트 (Burp 불필요, Jython 2.7)

  java -jar jython-standalone-2.7.4.jar tests/test_decoder.py
"""
import os
import re
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "stubs"), os.path.dirname(HERE)]
sys.dont_write_bytecode = True

import jarray
from java.lang import String
from java.net import URL
from java.util import Base64
from java.util.zip import CRC32, Deflater, GZIPInputStream, Inflater
from java.io import ByteArrayInputStream, ByteArrayOutputStream
from javax.swing import JPanel

import zlib_magic_decoder as z

TOOL_PROXY, TOOL_REPEATER = 4, 64
TEXT = '{"user":"demo","amount":100,"memo":"hello hello hello"}' * 20
MARKER = "X-Zlib-Decoder"


# ---------- 바이트 도우미: 테스트에서는 문자 하나 = 바이트 하나인 str 을 쓴다 ----------
def jb(s):
    return String(s, "ISO-8859-1").getBytes("ISO-8859-1")


def ps(b):
    return "".join([chr(x & 0xFF) for x in b])


def other_zlib(data):
    """익스텐션의 재압축 결과와 바이트가 다른 zlib 스트림 (Huffman 전용)"""
    d = Deflater(6)
    d.setStrategy(Deflater.HUFFMAN_ONLY)
    d.setInput(jb(data))
    d.finish()
    bos, buf = ByteArrayOutputStream(), jarray.zeros(65536, "b")
    while not d.finished():
        bos.write(buf, 0, d.deflate(buf))
    d.end()
    return ps(bos.toByteArray())


def small_window(data, cinfo):
    return ps(z.compress(jb(data), "zlib", 6, cinfo))


def unzlib(s):
    """(평문, 남은 데이터)"""
    inf = Inflater()
    inf.setInput(jb(s))
    bos, buf = ByteArrayOutputStream(), jarray.zeros(65536, "b")
    while not inf.finished():
        n = inf.inflate(buf)
        if n == 0 and inf.needsInput():
            raise AssertionError("truncated zlib stream")
        bos.write(buf, 0, n)
    rest = inf.getRemaining()
    return ps(bos.toByteArray()), s[len(s) - rest:]


def ungzip(s):
    g = GZIPInputStream(ByteArrayInputStream(jb(s)))
    bos, buf = ByteArrayOutputStream(), jarray.zeros(65536, "b")
    while True:
        n = g.read(buf)
        if n < 0:
            return ps(bos.toByteArray())
        bos.write(buf, 0, n)


def png(idat):
    def chunk(kind, data):
        c = CRC32()
        c.update(jb(kind + data))
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", c.getValue())
    return ("\x89PNG\r\n\x1a\n" + chunk("IHDR", struct.pack(">IIBBBBB", 8, 8, 8, 2, 0, 0, 0)) +
            chunk("IDAT", idat) + chunk("IEND", ""))


# ---------- Burp API 대역 ----------
class Info(object):
    def __init__(self, msg):
        text = ps(msg)
        end = text.index("\r\n\r\n")
        self._headers, self._off = text[:end].split("\r\n"), end + 4

    def getHeaders(self):
        return list(self._headers)

    def getBodyOffset(self):
        return self._off

    def getUrl(self):
        return URL("http", "test.local", 80, self._headers[0].split(" ")[1])


class Helpers(object):
    def analyzeRequest(self, m):
        return Info(m.getRequest() if hasattr(m, "getRequest") else m)

    def analyzeResponse(self, m):
        return Info(m)

    def base64Encode(self, b):
        return str(Base64.getEncoder().encodeToString(b))

    def base64Decode(self, s):
        return Base64.getDecoder().decode(s)

    def buildHttpMessage(self, headers, body):
        body = ps(body)
        hs = [str(h) for h in headers if not h.lower().startswith("content-length:")]
        hs.append("Content-Length: %d" % len(body))
        return jb("\r\n".join(hs) + "\r\n\r\n" + body)


class Editor(object):
    def __init__(self):
        self.text, self.modified, self.editable = None, False, None

    def getComponent(self):
        return JPanel()

    def setEditable(self, v):
        self.editable = v

    def setText(self, t):
        self.text, self.modified = t, False

    def getText(self):
        return self.text

    def isTextModified(self):
        return self.modified

    def edit(self, s):
        self.text, self.modified = jb(s), True


class Callbacks(object):
    TOOL_PROXY = TOOL_PROXY

    def __init__(self):
        self.out, self.err, self.scope = [], [], True

    def getHelpers(self):
        return Helpers()

    def setExtensionName(self, n):
        pass

    def registerHttpListener(self, x):
        pass

    def registerProxyListener(self, x):
        pass

    def registerMessageEditorTabFactory(self, x):
        pass

    def isInScope(self, url):
        return self.scope

    def getToolName(self, flag):
        return "tool%d" % flag

    def printOutput(self, s):
        self.out.append(s)

    def printError(self, s):
        self.err.append(s)

    def createTextEditor(self):
        return Editor()


class Message(object):
    """IHttpRequestResponse 겸 IInterceptedProxyMessage"""

    def __init__(self, request, response=None):
        self.request, self.response = request, response

    def getMessageInfo(self):
        return self

    def getRequest(self):
        return self.request

    def setRequest(self, r):
        self.request = r

    def getResponse(self):
        return self.response

    def setResponse(self, r):
        self.response = r


def request(body, *headers):
    lines = ["POST /api HTTP/1.1", "Host: test.local"] + list(headers)
    return jb("\r\n".join(lines + ["Content-Length: %d" % len(body)]) + "\r\n\r\n" + body)


def split(msg):
    head, body = ps(msg).split("\r\n\r\n", 1)
    return head, body


class Base(unittest.TestCase):
    def setUp(self):
        self.cb = Callbacks()
        self.ext = z.BurpExtender()
        self.ext.registerExtenderCallbacks(self.cb)

    def decode(self, body, *headers):
        m = Message(request(body, *headers))
        self.ext.processProxyMessage(True, m)
        return m

    def send(self, m):
        self.ext.processHttpMessage(TOOL_REPEATER, True, m)
        head, body = split(m.request)
        self.assertFalse(MARKER in head, "marker leaked to the server")
        self.assertTrue(("Content-Length: %d" % len(body)) in head)
        return head, body

    def roundtrip(self, body, edit=None, *headers):
        m = self.decode(body, *headers)
        head, plain = split(m.request)
        self.assertTrue(MARKER in head, "not decoded")
        if edit is not None:
            m.request = jb(head + "\r\n\r\n" + edit)
        return self.send(m)


class DecodeTest(Base):
    def test_plaintext_and_marker(self):
        head, plain = split(self.decode("HDR" + other_zlib(TEXT) + "TAIL").request)
        self.assertEqual(plain, TEXT)
        self.assertTrue(MARKER in head)

    def test_false_zlib_header_before_stream(self):
        # Jython 의 except Exception 은 Java 예외를 잡지 못해 여기서 멈추던 결함
        for fake in ("x^", "hC", "8O", "(S", "HK", "XG", "\x78\x9c"):
            head, plain = split(self.decode("AA" + fake + "BBBB" + other_zlib(TEXT)).request)
            self.assertEqual(plain, TEXT, repr(fake))

    def test_plain_body_untouched(self):
        body = "x^2 + hello (S 8O"
        self.assertEqual(split(self.decode(body).request)[1], body)

    def test_truncated_or_corrupted_stream_untouched(self):
        c = other_zlib(TEXT)
        for body in (c[:-1], c[:-4] + "\0\0\0\0", c[:20]):
            self.assertEqual(split(self.decode(body).request)[1], body)

    def test_out_of_scope_untouched(self):
        self.cb.scope = False
        body = other_zlib(TEXT)
        self.assertEqual(split(self.decode(body).request)[1], body)

    def test_streams_inside_files_untouched(self):
        for body in ("--B\r\n\r\n" + png(other_zlib(TEXT)) + "\r\n--B--",
                     "%PDF-1.4\nstream\n" + other_zlib(TEXT) + "\nendstream"):
            m = self.decode(body)
            self.assertEqual(split(m.request)[1], body)
            self.assertFalse(self.ext.createNewInstance(None, True).isEnabled(request(body), True))

    def test_many_false_candidates_stop_early(self):
        # 후보마다 63MB 씩 풀리다가 마지막에 실패하는 바디
        d = Deflater(9, True)
        d.setInput(jarray.zeros(63 * 1024 * 1024, "b"))
        d.finish()
        buf = jarray.zeros(200000, "b")
        bomb = ps(buf[:d.deflate(buf)])
        d.end()
        heads = ""
        for i in range(280):
            n = (279 - i) * 7
            heads += "\x78\x01\x00" + struct.pack("<HH", n, n ^ 0xFFFF)
        calls, saved = [], z._inflate
        z._inflate = lambda *a: calls.append(1) or saved(*a)
        try:
            body = heads + bomb
            self.assertEqual(split(self.decode(body).request)[1], body)
        finally:
            z._inflate = saved
        self.assertTrue(len(calls) <= 2, len(calls))
        self.assertTrue(u"탐색 중단" in self.cb.err[0])

    def test_tool_response(self):
        head = "HTTP/1.1 200 OK\r\nX: 1"
        m = Message(request(""), jb(head + "\r\n\r\n" + "HDR" + other_zlib(TEXT)))
        self.ext.processHttpMessage(TOOL_REPEATER, False, m)
        self.assertEqual(split(m.response)[1], TEXT)
        body = png(other_zlib(TEXT))
        m = Message(request(""), jb(head + "\r\n\r\n" + body))
        self.ext.processHttpMessage(TOOL_REPEATER, False, m)
        self.assertEqual(split(m.response), (head, body))

    def test_proxy_response_untouched(self):
        resp = jb("HTTP/1.1 200 OK\r\nX: 1\r\n\r\n" + other_zlib(TEXT))
        m = Message(request(""), resp)
        self.ext.processHttpMessage(TOOL_PROXY, False, m)
        self.assertEqual(ps(m.response), ps(resp))


class ReencodeTest(Base):
    def test_unmodified_request_keeps_original_bytes(self):
        for body in ("HDR" + other_zlib(TEXT) + "TAIL",
                     struct.pack(">I", 5) + other_zlib(TEXT),
                     small_window(TEXT, 4)):
            self.assertEqual(self.roundtrip(body)[1], body)

    def test_unmodified_after_cache_loss_still_valid(self):
        m = self.decode("HDR" + other_zlib(TEXT) + "TAIL")
        self.ext._origs = z.LRUCache(10)
        body = self.send(m)[1]
        self.assertEqual(body[:3], "HDR")
        self.assertEqual(unzlib(body[3:]), (TEXT, "TAIL"))

    def test_edited_zlib(self):
        body = self.roundtrip("HDR" + other_zlib(TEXT) + "TAIL", TEXT + "EDIT")[1]
        self.assertEqual(body[:3], "HDR")
        self.assertEqual(unzlib(body[3:]), (TEXT + "EDIT", "TAIL"))

    def test_edited_gzip_restores_content_encoding(self):
        gz = ps(z.compress(jb(TEXT), "gzip", 6))
        m = self.decode(gz, "Content-Encoding: gzip")
        self.assertFalse("Content-Encoding" in split(m.request)[0])
        head, body = self.roundtrip(gz, "EDIT" + TEXT, "Content-Encoding: gzip")
        self.assertTrue("Content-Encoding: gzip" in head)
        self.assertEqual(ungzip(body), "EDIT" + TEXT)

    def test_window_size_kept(self):
        data = "".join([chr(33 + (i * i) % 90) for i in range(5000)]) * 4
        for win in range(8):
            for level, flevel in ((1, 0), (5, 1), (6, 2), (9, 3)):
                c = ps(z.compress(jb(data), "zlib", level, win))
                self.assertEqual(ord(c[0]), (win << 4) | 8)
                self.assertEqual(ord(c[1]) >> 6, flevel)
                self.assertEqual((ord(c[0]) * 256 + ord(c[1])) % 31, 0)
                self.assertEqual(unzlib(c), (data, ""))
        body = self.roundtrip(small_window(TEXT, 4), TEXT + "EDIT")[1]
        self.assertEqual(body[0], "\x48")

    def test_big_prefix_uses_cache_id(self):
        pre = "P" * 1500
        m = self.decode(pre + other_zlib(TEXT))
        self.assertTrue("; id=" in split(m.request)[0])
        self.assertEqual(self.send(m)[1], pre + other_zlib(TEXT))


class MarkerTest(Base):
    def test_duplicate_markers_removed(self):
        m = self.decode("HDR" + other_zlib(TEXT))
        m.request = jb(ps(m.request).replace("\r\n\r\n", "\r\n" + MARKER + ": x\r\n\r\n", 1))
        self.assertEqual(self.send(m)[1], "HDR" + other_zlib(TEXT))

    def test_prefix_cache_is_bounded(self):
        saved, z.PREFIX_CACHE_BYTES = z.PREFIX_CACHE_BYTES, 10000
        try:
            self.setUp()
            for i in range(20):
                self.decode(other_zlib(TEXT) + chr(65 + i) * 3000)
            self.assertEqual(self.ext._cache._bytes, 9000)
            body = other_zlib(TEXT) + "S" * 10001       # 보관할 수 없으면 디코딩하지 않는다
            self.assertEqual(split(self.decode(body).request)[1], body)
            self.assertTrue("PREFIX_CACHE_BYTES" in self.cb.err[0])
        finally:
            z.PREFIX_CACHE_BYTES = saved

    def tampered(self, change):
        m = self.decode("HDR" + other_zlib(TEXT))
        m.request = jb(change(ps(m.request)))
        body = self.send(m)[1]
        self.assertEqual(body, TEXT)        # 재압축하지 않고 평문 그대로
        self.assertEqual(len(self.cb.err), 1)
        return self.cb.err[0]

    def test_changed_value(self):
        self.assertTrue("mismatch" in self.tampered(lambda r: r.replace("fmt=zlib", "fmt=gzip")))

    def test_missing_crc(self):
        self.assertTrue("missing" in self.tampered(lambda r: re.sub(r"; crc=\w+", "", r)))

    def test_junk(self):
        self.assertTrue("missing" in self.tampered(
            lambda r: re.sub(MARKER + r":[^\r]*", MARKER + ": junk", r)))

    def test_cache_miss(self):
        m = self.decode("P" * 1500 + other_zlib(TEXT))
        self.ext._cache = z.LRUCache(10)
        self.assertEqual(self.send(m)[1], TEXT)
        self.assertTrue("cache miss" in self.cb.err[0])

    def test_missing_marker_warns_once(self):
        self.decode(other_zlib(TEXT))
        for _ in range(2):
            self.ext.processHttpMessage(TOOL_REPEATER, True, Message(request("plain")))
        self.assertEqual(len(self.cb.err), 1)


class LengthFieldTest(Base):
    EDIT = TEXT + "EDITED-0123456789"

    def check(self, make_prefix, read, suffix="", updated=True):
        """make_prefix(압축 길이, 평문 길이), read(prefix, 새 압축 길이, 새 평문 길이) -> bool"""
        c = other_zlib(TEXT)
        pre = make_prefix(len(c), len(TEXT))
        body = self.roundtrip(pre + c + suffix, self.EDIT)[1]
        plain, rest = unzlib(body[len(pre):])
        self.assertEqual((plain, rest), (self.EDIT, suffix))
        newc = len(body) - len(pre) - len(suffix)
        self.assertNotEqual(newc, len(c))
        self.assertTrue(read(body[:len(pre)], newc, len(self.EDIT)), repr(body[:len(pre)]))
        self.assertEqual(bool([s for s in self.cb.out if u"길이 필드 갱신:" in s]), updated)

    def test_four_byte_compressed_length(self):
        for f in (">I", "<I"):
            self.setUp()
            self.check(lambda c, p: "MAGC" + struct.pack(f, c),
                       lambda pre, c, p: pre == "MAGC" + struct.pack(f, c))

    def test_two_byte_length_next_to_stream(self):
        for f in (">H", "<H"):
            self.setUp()
            self.check(lambda c, p: "\x01\x02\x03" + struct.pack(f, c),
                       lambda pre, c, p: pre == "\x01\x02\x03" + struct.pack(f, c))

    def test_two_byte_match_elsewhere_untouched(self):
        old = []
        self.check(lambda c, p: old.append(struct.pack(">H", c) + "ABCDEF") or old[0],
                   lambda pre, c, p: pre == old[0], updated=False)

    def test_plain_and_compressed_length(self):
        self.check(lambda c, p: struct.pack(">II", p, c),
                   lambda pre, c, p: pre == struct.pack(">II", p, c))

    def test_length_including_suffix(self):
        self.check(lambda c, p: struct.pack(">I", c + 4),
                   lambda pre, c, p: pre == struct.pack(">I", c + 4), suffix="TAIL")

    def test_length_of_everything_after_field(self):
        self.check(lambda c, p: struct.pack(">I", c + 10) + "\x01\x02\x03\x04\x05\x06",
                   lambda pre, c, p: pre[:4] == struct.pack(">I", c + 10), suffix="TAIL")

    def test_total_body_length(self):
        self.check(lambda c, p: "MAGC" + struct.pack("<I", c + 12) + "\xff" * 4,
                   lambda pre, c, p: pre == "MAGC" + struct.pack("<I", c + 12) + "\xff" * 4)

    def test_big_endian_field_followed_by_zeros(self):
        # 00 00 01 xx 00 00 00 처럼 두 가지로 읽히면 4바이트 정렬된 쪽을 고른다
        c = z.find_length_fields(jb("\0\0\0\x64\0\0\0\0"), 100, 5000, 0)
        self.assertEqual(c, ([(0, 4, True, "c", False)], [], []))

    def test_length_including_field_itself(self):
        # 필드가 바디 맨 앞이 아닐 때: 필드부터 끝까지, 압축 길이 + 필드 크기, 평문 길이 + 필드 크기
        self.check(lambda c, p: "MAGC" + struct.pack(">I", c + 8),
                   lambda pre, c, p: pre == "MAGC" + struct.pack(">I", c + 8), suffix="TAIL")
        self.setUp()
        self.check(lambda c, p: "MAGC" + struct.pack("<I", c + 4) + "\xfe",
                   lambda pre, c, p: pre == "MAGC" + struct.pack("<I", c + 4) + "\xfe", suffix="TAIL")
        self.setUp()
        self.check(lambda c, p: "MAGC" + struct.pack(">I", p + 4),
                   lambda pre, c, p: pre == "MAGC" + struct.pack(">I", p + 4))

    def learn(self, make_prefix, *texts):
        """길이가 다른 원본 요청을 Proxy 로 먼저 통과시킨다"""
        for t in texts:
            c = other_zlib(t)
            self.decode(make_prefix(len(c), len(t)) + c)

    def test_small_fields_need_another_request(self):
        for mk in (lambda c, p: "\x01" + struct.pack(">H", c) + "\x05",
                   lambda c, p: "\x09" + struct.pack(">I", c)[1:] + "\x05\x06",
                   lambda c, p: "\x09" + struct.pack("<I", c)[:3] + "\x05\x06"):
            self.setUp()
            old = []
            self.check(lambda c, p: old.append(mk(c, p)) or old[0],
                       lambda pre, c, p: pre == old[0], updated=False)
            self.setUp()
            self.learn(mk, TEXT[:300])
            self.check(mk, lambda pre, c, p: pre == mk(c, p))

    def test_coincidence_rejected_by_other_requests(self):
        clen = len(other_zlib(TEXT))
        mk = lambda c, p: struct.pack(">II", clen, 7)       # 우연히 길이와 같은 고정값
        self.learn(mk, TEXT[:300])
        self.check(mk, lambda pre, c, p: pre == mk(c, p), updated=False)
        self.assertTrue([s for s in self.cb.out if u"다른 요청에서는 맞지 않음" in s])

    def test_same_length_requests_are_not_evidence(self):
        c = len(other_zlib(TEXT))
        x = z.LengthSample(jb(struct.pack(">I", c) + "A"), c, len(TEXT), 0)
        f = z.find_length_fields(jb(struct.pack(">I", c) + "B"), c, len(TEXT), 0, [x])
        self.assertEqual(f, ([(0, 4, True, "c", False)], [], []))

    def test_one_odd_request_does_not_block(self):
        mk = lambda c, p: "\x01\x02" + struct.pack(">I", c) + "\x03\x04"
        self.learn(mk, TEXT[:200], TEXT[:300])
        self.learn(lambda c, p: "ABCDEFGH", TEXT[:400])
        self.check(mk, lambda pre, c, p: pre == mk(c, p))

    def test_other_endpoint_not_used(self):
        self.learn(lambda c, p: "\x01\x02\x03\x04", TEXT[:300])
        m = Message(jb(ps(request("")).replace("/api", "/other")))
        self.assertEqual(self.ext.samples_for(split(m.request)[0].split("\r\n")), ())
        self.assertEqual(len(self.ext.samples_for(split(request(""))[0].split("\r\n"))), 1)

    def test_tiny_value_ignored_without_evidence(self):
        self.assertEqual(z.find_length_fields(jb("\0\0\0\1"), 100, 1, 0), ([], [], []))

    def test_unclear_field_untouched(self):
        # 압축 길이와 평문 길이가 같으면 어느 쪽인지 알 수 없다
        pre, logs = jb(struct.pack(">I", 100)), []
        out = z.update_length_fields(pre, 100, 100, 0, 120, 130, logs.append)
        self.assertEqual(ps(out), ps(pre))
        self.assertEqual(len(logs), 1)

    def test_two_byte_overflow_untouched(self):
        pre, logs = jb("\x00\x64"), []
        out = z.update_length_fields(pre, 100, 5000, 0, 70000, 90000, logs.append)
        self.assertEqual(ps(out), "\x00\x64")
        self.assertEqual(len(logs), 1)

    def test_values_above_0x7f(self):
        out = z.update_length_fields(jb("\0\0\0\x64"), 100, 5000, 0, 0xFEDC, 90000)
        self.assertEqual(ps(out), "\0\0\xfe\xdc")

    def test_works_after_cache_loss(self):
        c = other_zlib(TEXT)
        m = self.decode(struct.pack(">I", len(c)) + c)
        self.ext._origs = z.LRUCache(10)
        body = self.send(m)[1]
        self.assertEqual(struct.unpack(">I", body[:4])[0], len(body) - 4)

    def test_can_be_disabled(self):
        old = []
        z.AUTO_LENGTH_FIELDS = False
        try:
            self.check(lambda c, p: old.append(struct.pack(">I", c)) or old[0],
                       lambda pre, c, p: pre == old[0], updated=False)
        finally:
            z.AUTO_LENGTH_FIELDS = True

    def test_adjust_prefix_runs_last(self):
        saved, seen = z.adjust_prefix, []

        def adjust(prefix, compressed, plain, fmt, is_request):
            seen.append(struct.unpack(">I", ps(prefix))[0] == len(compressed))
            return jb("MINE")
        z.adjust_prefix = adjust
        try:
            self.check(lambda c, p: struct.pack(">I", c), lambda pre, c, p: pre == "MINE")
        finally:
            z.adjust_prefix = saved
        self.assertEqual(seen, [True])


class TabTest(Base):
    def open(self, body):
        tab = self.ext.createNewInstance(None, True)
        msg = request(body)
        self.assertTrue(tab.isEnabled(msg, True))
        tab.setMessage(msg, True)
        return tab, msg

    def test_edit_and_revert(self):
        c = other_zlib(TEXT)
        tab, msg = self.open(struct.pack(">I", len(c)) + c)
        self.assertEqual(ps(tab._txt.text), TEXT)
        tab._txt.edit(TEXT + "EDIT")
        body = split(tab.getMessage())[1]
        self.assertEqual(struct.unpack(">I", body[:4])[0], len(body) - 4)
        self.assertEqual(unzlib(body[4:]), (TEXT + "EDIT", ""))
        tab._txt.edit(TEXT)
        self.assertEqual(ps(tab.getMessage()), ps(msg))

    def test_binary_is_read_only(self):
        self.assertFalse(self.open(other_zlib("\0\1\2" * 100))[0]._txt.editable)
        self.assertTrue(self.open(other_zlib(TEXT))[0]._txt.editable)


class CacheTest(unittest.TestCase):
    def test_limits(self):
        c = z.LRUCache(3)
        for i in range(5):
            c.put(i, i)
        self.assertEqual([i for i in range(5) if i in c], [2, 3, 4])
        c = z.LRUCache(100, 100, len)
        for i in range(10):
            c.put(i, "x" * 30)
        self.assertEqual([i for i in range(10) if i in c], [7, 8, 9])
        c.put("huge", "x" * 101)
        self.assertEqual([i for i in range(10) if i in c], [7, 8, 9])
        self.assertFalse("huge" in c)


if __name__ == "__main__":
    unittest.main()
