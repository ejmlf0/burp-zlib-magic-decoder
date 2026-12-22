# -*- coding: utf-8 -*-
"""
Zlib Magic Decoder (Burp Suite / Jython 2.7)

솔루션 전용 하드코딩 없이, HTTP 바디 앞부분(SCAN_LIMIT 바이트)에서
압축 스트림 시그니처를 찾아 자동으로 풀어주는 범용 디코더.

  - zlib  : CMF/FLG 헤더 규칙 검사 ((CMF*256+FLG) % 31 == 0, CM=8)
            -> 78 01 / 78 5E / 78 9C / 78 DA 및 기타 윈도우 크기 전부
            -> Inflater 가 Adler-32 까지 검증하므로 오탐 거의 없음
  - gzip  : 1F 8B 08 + 헤더 플래그 파싱 + CRC32 검증

압축 스트림 앞의 비압축 영역(prefix)과 뒤의 잔여 데이터(suffix)는
그대로 보존했다가 재압축 시 다시 붙인다.

기능
  1) 메시지 에디터 탭 "Zlib Decoded" : 요청/응답 평문 보기·편집
     (요청 탭에서 수정하면 자동 재압축 + prefix/suffix 복원)
     (바이너리 평문은 읽기 전용 + 경고 배너)
  2) Proxy 요청 자동 디코딩 -> 서버로 나갈 때 마커 헤더를 보고 재압축
  3) Repeater/Intruder/Scanner 응답 자동 디코딩

마커 헤더 (v2)
  X-Zlib-Decoder: v=2; fmt=zlib; lvl=6; ce=gzip; pre=<b64>; suf=<b64>; crc=xxxxxxxx
  X-Zlib-Decoder: v=2; fmt=zlib; lvl=6; win=4; orig=<16hex>; id=<16hex>; crc=xxxxxxxx
    - prefix/suffix 가 INLINE_LIMIT 이하이면 헤더에 인라인(Burp 재시작·저장 탭에도 안전)
    - 초과하면 내부 LRU 캐시 ID 만 기록 (헤더 크기 고정)
    - ce : 디코딩하면서 제거한 Content-Encoding 값 (재압축 시 복원)
    - clen/plen: 원본 압축/평문 길이. prefix 안의 길이 필드를 찾는 데 사용 (prefix 가 있을 때만)
    - win: zlib 윈도우 크기(CINFO). 32KB(7) 보다 작을 때만 기록
    - orig: 원본 압축 스트림의 캐시 ID. 평문이 그대로면 재압축하지 않고 원본을 전송
    - crc: 위 필드들의 CRC32. 없거나 깨지면 재압축하지 않고 경고만 남김
"""

from burp import IBurpExtender, IHttpListener, IProxyListener
from burp import IMessageEditorTabFactory, IMessageEditorTab

from java.io import ByteArrayOutputStream
from java.util import Arrays, UUID
from java.util.zip import Inflater, Deflater, GZIPOutputStream, CRC32
from java.lang import Exception as JException
from java.lang import String as JString
from java.security import MessageDigest
from javax.swing import JPanel, JLabel, BorderFactory
from java.awt import BorderLayout, Color
from collections import OrderedDict
import threading
import jarray

# ============================================================
# 설정
# ============================================================
EXT_NAME = "Zlib Magic Decoder"

AUTO_DECODE_PROXY_REQUESTS = True   # Proxy 요청을 평문으로 바꿔 히스토리에 남김 (서버로는 재압축해서 전송)
DECODE_RESPONSES_IN_TOOLS = True    # Repeater/Intruder/Scanner 등의 응답을 평문으로 치환
IN_SCOPE_ONLY = True                # Target Scope 에 있는 대상만 자동 처리 (탭은 항상 동작)
AUTO_DECODE_BINARY = True           # 평문이 바이너리여도 Proxy 자동 디코딩할지 (False 면 탭에서만 봄)

SCAN_LIMIT = 2048                   # 바디 앞에서 시그니처를 찾을 최대 범위(바이트)
MIN_STREAM_LEN = 8                  # 이보다 짧은 스트림은 무시 (오탐 방지)
MAX_DECODED = 64 * 1024 * 1024      # 압축 해제 최대 크기 (zip bomb 방지)
MAX_WASTED = 64 * 1024 * 1024       # 가짜 후보를 풀어 보는 데 쓰는 최대 총량. 넘으면 탐색 중단
ALLOW_GZIP = True
VERBOSE = False

MARKER = "X-Zlib-Decoder"           # 디코딩된 메시지에 붙는 마커 헤더 (서버로는 안 나감)
INLINE_LIMIT = 1024                 # prefix+suffix Base64 합계가 이 이하면 헤더에 인라인, 초과하면 캐시 ID
CACHE_MAX = 1000                    # 캐시 최대 건수 (LRU)
PREFIX_CACHE_BYTES = 128 * 1024 * 1024  # prefix/suffix 캐시의 최대 합계 크기 (LRU)
ORIG_CACHE_BYTES = 64 * 1024 * 1024 # 원본 압축 스트림 캐시의 최대 합계 크기 (LRU)

AUTO_LENGTH_FIELDS = True           # 평문을 수정하면 prefix 안의 길이 필드를 새 길이로 자동 갱신

SAMPLES_PER_KEY = 8                 # 길이 필드를 대조하려고 host/path 마다 기억하는 원본 요청 수
SAMPLE_KEYS_MAX = 500

BINARY_RATIO = 0.05                 # 제어문자 비율이 이 이상이면 바이너리로 판정
BINARY_SAMPLE = 4096                # 판정에 쓰는 앞부분 바이트 수

WARN_MISSING_MARKER = True          # 디코딩했던 엔드포인트로 마커 없는 평문이 나가면 경고
KNOWN_ENDPOINTS_MAX = 2000

# ============================================================
# 솔루션별 확장 포인트
# ============================================================
def adjust_prefix(prefix, compressed, plain, fmt, is_request):
    """
    AUTO_LENGTH_FIELDS 가 찾지 못하는 필드(체크섬, 특수한 길이 형식 등)를 직접 갱신하는 곳.
    자동 갱신이 끝난 prefix 가 들어오고, 여기서 반환한 값이 최종으로 전송된다.

    예) prefix 마지막 4바이트가 big-endian 압축 길이인 경우:
        from java.nio import ByteBuffer
        p = Arrays.copyOf(prefix, len(prefix))
        ByteBuffer.wrap(p).putInt(len(p) - 4, len(compressed))
        return p
    """
    return prefix

# ============================================================
# 바이트 유틸 (Java byte[] 기준)
# ============================================================
EMPTY = jarray.zeros(0, 'b')

# Jython 의 except Exception 은 Java 예외(DataFormatException 등)를 잡지 못한다.
ERRORS = (Exception, JException)


def concat(*parts):
    bos = ByteArrayOutputStream()
    for p in parts:
        if p is not None and len(p) > 0:
            bos.write(p, 0, len(p))
    return bos.toByteArray()


def u8(data, i):
    return data[i] & 0xFF


def same_bytes(a, b):
    """Jython 에서 java.util.Arrays.equals(byte[], byte[]) 는 Object 오버로드로 불려
    내용이 같아도 False 가 되므로, 배열 내용을 비교하는 == 를 쓴다."""
    return a is not None and b is not None and len(a) == len(b) and a == b


def crc_hex(s):
    c = CRC32()
    c.update(JString(s).getBytes("UTF-8"))
    return "%08x" % c.getValue()


def sha256(data):
    return MessageDigest.getInstance("SHA-256").digest(data)


def is_binary(data):
    """NUL 이 있거나, 출력 불가 제어문자(탭/개행 제외) 비율이 BINARY_RATIO 이상이면 바이너리.
    0x80 이상 바이트는 UTF-8 / EUC-KR / CP949 한글일 수 있으므로 텍스트로 취급."""
    if data is None:
        return False
    n = min(len(data), BINARY_SAMPLE)
    if n == 0:
        return False
    ctrl = 0
    for i in range(n):
        b = data[i] & 0xFF
        if b == 0:
            return True
        if (b < 0x20 and b not in (0x09, 0x0A, 0x0D)) or b == 0x7F:
            ctrl += 1
    return float(ctrl) / n >= BINARY_RATIO


class Decoded(object):
    __slots__ = ("prefix", "plain", "suffix", "fmt", "level", "offset", "clen", "binary",
                 "win", "stream")

    def __init__(self, prefix, plain, suffix, fmt, level, offset, clen, win, stream):
        self.prefix = prefix
        self.plain = plain
        self.suffix = suffix
        self.fmt = fmt          # "zlib" | "gzip"
        self.level = level      # 재압축 레벨 (zlib FLEVEL 기반)
        self.offset = offset    # 바디 내 스트림 시작 위치
        self.clen = clen        # 원본 압축 스트림 길이
        self.binary = is_binary(plain)
        self.win = win          # zlib CINFO (7 = 32KB). gzip 은 7
        self.stream = stream    # 원본 압축 스트림


# zlib FLG 상위 2비트(FLEVEL) -> Deflater 레벨 (헤더 바이트가 원본과 같게 나오도록)
FLEVEL_TO_LEVEL = {0: 1, 1: 5, 2: 6, 3: 9}


class Budget(object):
    """바디 하나를 탐색하면서 inflate 에 쓴 총량(입력 + 출력). 성공한 스트림은 탐색이 끝나므로 상관없다."""

    def __init__(self, limit):
        self.left = limit


def _inflate(data, off, nowrap, budget):
    """off 부터 inflate. (plain, consumed) 또는 None"""
    inf = Inflater(nowrap)
    try:
        avail = len(data) - off
        inf.setInput(data, off, avail)
        bos = ByteArrayOutputStream()
        buf = jarray.zeros(65536, 'b')
        total = 0
        while not inf.finished():
            n = inf.inflate(buf)
            if n == 0:
                if inf.needsInput() or inf.needsDictionary():
                    return None     # 잘린 스트림 / 사전 필요 -> 실패
            else:
                bos.write(buf, 0, n)
                total += n
                if total > MAX_DECODED:
                    return None
        consumed = avail - inf.getRemaining()
        return bos.toByteArray(), consumed
    except ERRORS:
        return None
    finally:
        budget.left -= inf.getBytesRead() + inf.getBytesWritten()
        inf.end()


def _try_zlib(data, i, budget):
    if i + 2 > len(data):
        return None
    cmf = u8(data, i)
    flg = u8(data, i + 1)
    if (cmf & 0x0F) != 8 or (cmf >> 4) > 7:
        return None
    if ((cmf << 8) | flg) % 31 != 0:
        return None
    if flg & 0x20:          # FDICT (프리셋 사전) 은 지원 안 함
        return None
    r = _inflate(data, i, False, budget)   # zlib 모드: Adler-32 검증 포함
    if r is None:
        return None
    plain, consumed = r
    if consumed < MIN_STREAM_LEN:
        return None
    return plain, consumed, "zlib", FLEVEL_TO_LEVEL[flg >> 6]


def _try_gzip(data, i, budget):
    n = len(data)
    if i + 18 > n or u8(data, i) != 0x1F or u8(data, i + 1) != 0x8B or u8(data, i + 2) != 0x08:
        return None
    flg = u8(data, i + 3)
    if flg & 0xE0:
        return None
    pos = i + 10
    try:
        if flg & 0x04:      # FEXTRA
            xlen = u8(data, pos) | (u8(data, pos + 1) << 8)
            pos += 2 + xlen
        if flg & 0x08:      # FNAME
            while u8(data, pos) != 0:
                pos += 1
            pos += 1
        if flg & 0x10:      # FCOMMENT
            while u8(data, pos) != 0:
                pos += 1
            pos += 1
        if flg & 0x02:      # FHCRC
            pos += 2
    except ERRORS:
        return None
    if pos >= n:
        return None
    r = _inflate(data, pos, True, budget)
    if r is None:
        return None
    plain, consumed = r
    end = pos + consumed
    if end + 8 > n:
        return None
    crc = (u8(data, end) | (u8(data, end + 1) << 8) |
           (u8(data, end + 2) << 16) | (u8(data, end + 3) << 24))
    c = CRC32()
    c.update(plain)
    if c.getValue() != crc:
        return None
    return plain, (end + 8) - i, "gzip", 6


# 파일 내부의 압축 스트림은 풀지 않는다. 풀면 파일이 깨지고, 다시 압축하면
# 파일 안의 길이/CRC 필드와 맞지 않게 된다.
FILE_SIGNATURES = (u"\x89PNG\r\n\x1a\n", u"%PDF-")


def in_file(prefix):
    s = JString(prefix, "ISO-8859-1")
    for sig in FILE_SIGNATURES:
        if s.contains(sig):
            return True
    return False


def decode_body(body, warn=None):
    """바디에서 첫 번째 유효 압축 스트림을 찾아 Decoded 반환, 없으면 None.
    스트림이 PNG/PDF 파일 안에 있으면 None"""
    if body is None or len(body) < MIN_STREAM_LEN:
        return None
    end = min(len(body), SCAN_LIMIT)
    budget = Budget(MAX_WASTED)
    for i in range(end):
        if budget.left <= 0:
            if warn:
                warn(u"압축 스트림 탐색 중단: 가짜 후보를 푸는 데 쓴 총량이 MAX_WASTED 를 넘음 (offset %d)" % i)
            return None
        b = body[i] & 0xFF
        r = None
        if (b & 0x0F) == 8:
            r = _try_zlib(body, i, budget)
        elif b == 0x1F and ALLOW_GZIP:
            r = _try_gzip(body, i, budget)
        if r is not None:
            plain, clen, fmt, level = r
            prefix = Arrays.copyOfRange(body, 0, i)
            if in_file(prefix):
                return None
            suffix = Arrays.copyOfRange(body, i + clen, len(body))
            win = b >> 4 if fmt == "zlib" else 7
            return Decoded(prefix, plain, suffix, fmt, level, i, clen, win,
                           Arrays.copyOfRange(body, i, i + clen))
    return None


def _deflate(plain, level, win):
    """zlib 압축. java.util.zip.Deflater 는 32KB 윈도우만 지원하므로, 원본 윈도우가 더 작으면
    윈도우 크기마다 FULL_FLUSH 로 사전을 비워 참조 거리를 제한하고 헤더의 CINFO 를 맞춘다."""
    d = Deflater(level, False)
    try:
        bos = ByteArrayOutputStream()
        buf = jarray.zeros(65536, 'b')
        n, pos = len(plain), 0
        if win < 7:
            step = 1 << (win + 8)
            while n - pos > step:
                d.setInput(plain, pos, step)
                pos += step
                while True:
                    k = d.deflate(buf, 0, len(buf), Deflater.FULL_FLUSH)
                    bos.write(buf, 0, k)
                    if k < len(buf):
                        break
        d.setInput(plain, pos, n - pos)
        d.finish()
        while not d.finished():
            k = d.deflate(buf)
            bos.write(buf, 0, k)
        out = bos.toByteArray()
    finally:
        d.end()
    if win < 7:
        cmf = (win << 4) | 8
        flg = u8(out, 1) & 0xC0
        flg += (31 - ((cmf << 8) | flg) % 31) % 31
        out[0] = cmf
        out[1] = flg - 256 if flg > 127 else flg
    return out


def compress(plain, fmt, level, win=7):
    if plain is None:
        plain = EMPTY
    if fmt == "gzip":
        bos = ByteArrayOutputStream()
        g = GZIPOutputStream(bos)
        g.write(plain, 0, len(plain))
        g.close()
        return bos.toByteArray()
    return _deflate(plain, level, win)


class LengthSample(object):
    """길이 필드 대조용 원본 요청 기록"""
    __slots__ = ("prefix", "clen", "plen", "slen")

    def __init__(self, prefix, clen, plen, slen):
        self.prefix, self.clen, self.plen, self.slen = prefix, clen, plen, slen

    def same(self, o):
        return ((self.clen, self.plen, self.slen) == (o.clen, o.plen, o.slen) and
                same_bytes(self.prefix, o.prefix))

    def formulas(self, pos, size, big):
        """pos 의 정수가 어떤 길이와 일치하는지. (압축 길이 계열, 평문 길이 계열) 집합.
        압축 길이 계열은 재압축하면 모두 같은 만큼 변한다."""
        v = read_uint(self.prefix, pos, size, big)
        rest = len(self.prefix) - pos + self.clen + self.slen
        c = set()
        for name, n in (("clen", self.clen), ("clen+size", self.clen + size),
                        ("clen+suffix", self.clen + self.slen),
                        ("after", rest - size), ("from", rest), ("total", rest + pos)):
            if v == n:
                c.add(name)
        p = set()
        for name, n in (("plen", self.plen), ("plen+size", self.plen + size)):
            if v == n:
                p.add(name)
        return c, p


MIN_UNCONFIRMED = 16    # 대조할 요청이 없을 때, 이보다 작은 값은 우연일 수 있어 무시


def find_length_fields(prefix, clen, plen, slen, samples=()):
    """prefix 에서 길이 필드로 보이는 곳을 찾는다. (fields, unclear, rejected) 반환.

    fields 는 (pos, size, big_endian, kind, confirmed) 목록이고 kind 는 "c"(압축 길이) 또는 "p"(평문 길이).

    samples 에 길이가 다른 원본 요청이 있으면 같은 위치를 대조해, 절반 이상에서 같은 공식으로
    맞을 때만 인정한다(confirmed). 맞지 않으면 우연으로 보고 rejected 에 넣는다.
    대조할 요청이 없으면 4바이트 필드는 prefix 전체에서, 2바이트 필드는 압축 스트림 바로 앞에서만
    인정한다. 어느 쪽인지 정할 수 없는 위치는 unclear 에 넣고 건드리지 않는다."""
    n = len(prefix)
    me = LengthSample(prefix, clen, plen, slen)
    samples = [x for x in samples if len(x.prefix) == n]
    others = ([x for x in samples if x.clen != clen], [x for x in samples if x.plen != plen])
    cands, rejected = [], []
    for size in (4, 3, 2):
        for pos in range(n - size + 1):
            for big in (True, False):
                hit = me.formulas(pos, size, big)
                if not (hit[0] or hit[1]):
                    continue
                strong = size == 4 or (size == 2 and pos == n - 2)
                state = {}      # kind -> confirmed
                for fam, kind in ((0, "c"), (1, "p")):
                    if not hit[fam]:
                        continue
                    if others[fam]:
                        ok = len([x for x in others[fam]
                                  if hit[fam] & x.formulas(pos, size, big)[fam]])
                        if ok * 2 >= len(others[fam]):
                            state[kind] = True
                        elif strong:
                            rejected.append((pos, size, big, kind, False))
                    elif strong and read_uint(prefix, pos, size, big) >= MIN_UNCONFIRMED:
                        state[kind] = False
                if not state:
                    continue
                conf = True in state.values()
                kinds = [k for k in state if state[k] == conf]
                cands.append((pos, size, big, kinds[0] if len(kinds) == 1 else "?", conf))

    def overlap(f, g):
        return f[0] < g[0] + g[1] and g[0] < f[0] + f[1]

    # 대조로 확인된 것, 큰 필드 순으로 정하고 겹치는 나머지는 버린다
    fields, unclear = [], []
    for conf in (True, False):
        for size in (4, 3, 2):
            found = [f for f in cands if f[1] == size and f[4] == conf and
                     not [g for g in fields + unclear if overlap(f, g)]]
            while found:
                group = [found.pop(0)]
                while found and overlap(group[-1], found[0]):
                    group.append(found.pop(0))
                if len(group) > 1:
                    best = ([f for f in group if f[0] + f[1] == n] or
                            [f for f in group if f[0] % 4 == 0])
                    if len(best) == 1:
                        group = best
                if len(group) == 1 and group[0][3] != "?":
                    fields.append(group[0])
                else:
                    unclear.append(group[0])
    rejected = [f for f in rejected if not [g for g in fields + unclear if overlap(f, g)]]
    return sorted(fields), sorted(unclear), sorted(rejected)


def read_uint(data, pos, size, big):
    v = 0
    for k in range(size):
        v = (v << 8) | u8(data, pos + k if big else pos + size - 1 - k)
    return v


def describe_field(f):
    return u"offset %d, %d바이트 %s, %s%s" % (
        f[0], f[1], "big-endian" if f[2] else "little-endian",
        {"c": u"압축 길이", "p": u"평문 길이"}.get(f[3], u"압축/평문 길이 구분 불가"),
        u", 다른 요청과 대조함" if f[4] else "")


def update_length_fields(prefix, old_clen, old_plen, slen, new_clen, new_plen, log=None, samples=()):
    """길이 필드를 새 길이로 바꾼 prefix 를 반환. log 가 있으면 바꾼 내용을 알린다."""
    if new_clen == old_clen and new_plen == old_plen:
        return prefix
    fields, unclear, rejected = find_length_fields(prefix, old_clen, old_plen, slen, samples)
    out = Arrays.copyOf(prefix, len(prefix))
    for f in fields:
        pos, size, big, kind = f[:4]
        old = read_uint(prefix, pos, size, big)
        new = old + (new_clen - old_clen if kind == "c" else new_plen - old_plen)
        if new == old:
            continue
        if new >= 1 << (8 * size):
            if log:
                log(u"길이 필드 갱신 안 함, 새 길이 %d 이 필드 크기를 넘음 (%s)" % (new, describe_field(f)))
            continue
        for k in range(size):
            b = (new >> (8 * (size - 1 - k if big else k))) & 0xFF
            out[pos + k] = b - 256 if b > 127 else b
        if log:
            log(u"길이 필드 갱신: %d -> %d (%s)" % (old, new, describe_field(f)))
    for f in unclear:
        if log:
            log(u"길이 필드 갱신 안 함, 필드를 확정할 수 없음 (%s). 필요하면 adjust_prefix() 로 처리하세요."
                % describe_field(f))
    for f in rejected:
        if log:
            log(u"길이 필드 갱신 안 함, 길이와 값이 같지만 다른 요청에서는 맞지 않음 (%s)" % describe_field(f))
    return out


def rebuild_body(prefix, plain, suffix, fmt, level, is_request, win=7, old_lens=None, log=None,
                 samples=()):
    """old_lens: 원본의 (압축 길이, 평문 길이). 있으면 prefix 의 길이 필드를 자동 갱신
    samples: 길이 필드를 대조할 같은 host/path 의 원본 요청"""
    comp = compress(plain, fmt, level, win)
    if AUTO_LENGTH_FIELDS and old_lens is not None and len(prefix) > 0:
        prefix = update_length_fields(prefix, old_lens[0], old_lens[1], len(suffix),
                                      len(comp), len(plain), log, samples)
    prefix = adjust_prefix(prefix, comp, plain, fmt, is_request)
    return concat(prefix, comp, suffix)


# ============================================================
# 헤더 유틸
# ============================================================
def header_index(headers, name):
    p = name.lower() + ":"
    for idx, h in enumerate(headers):
        if h.lower().startswith(p):
            return idx
    return -1


def header_value(headers, name):
    idx = header_index(headers, name)
    if idx < 0:
        return None
    return headers[idx].split(":", 1)[1].strip()


def pop_content_encoding(headers):
    """gzip/deflate 계열 Content-Encoding 이 있으면 제거하고 값을 반환"""
    idx = header_index(headers, "Content-Encoding")
    if idx < 0:
        return ""
    val = headers[idx].split(":", 1)[1].strip()
    if val.lower() in ("gzip", "x-gzip", "deflate"):
        del headers[idx]
        return val
    return ""


class LRUCache(object):
    def __init__(self, maxlen, maxbytes=None, sizeof=None):
        self._d = OrderedDict()
        self._max = maxlen
        self._maxbytes = maxbytes
        self._sizeof = sizeof or (lambda v: 0)
        self._bytes = 0
        self._lock = threading.Lock()

    def put(self, key, val):
        """저장했으면 True"""
        if self._maxbytes is not None and self._sizeof(val) > self._maxbytes:
            return False    # 하나가 한도를 넘으면 저장하지 않음 (다른 항목까지 밀어내지 않도록)
        with self._lock:
            if key in self._d:
                self._bytes -= self._sizeof(self._d.pop(key))
            self._d[key] = val
            self._bytes += self._sizeof(val)
            while len(self._d) > self._max or (self._maxbytes is not None and
                                               self._bytes > self._maxbytes):
                self._bytes -= self._sizeof(self._d.popitem(last=False)[1])
        return True

    def get(self, key):
        with self._lock:
            if key not in self._d:
                return None
            val = self._d.pop(key)
            self._d[key] = val      # 최근 사용으로 갱신
            return val

    def __contains__(self, key):
        with self._lock:
            return key in self._d


class MarkerError(Exception):
    pass


# ============================================================
# Burp 익스텐션
# ============================================================
class BurpExtender(IBurpExtender, IHttpListener, IProxyListener, IMessageEditorTabFactory):

    def registerExtenderCallbacks(self, callbacks):
        self._cb = callbacks
        self._h = callbacks.getHelpers()
        self._cache = LRUCache(CACHE_MAX, PREFIX_CACHE_BYTES,
                               lambda v: len(v[0]) + len(v[1]))     # id -> (prefix, suffix)
        self._samples = LRUCache(SAMPLE_KEYS_MAX)   # "host/path" -> (LengthSample, ...)
        self._origs = LRUCache(CACHE_MAX, ORIG_CACHE_BYTES, lambda v: len(v[0]))  # id -> (stream, sha256(plain))
        self._endpoints = LRUCache(KNOWN_ENDPOINTS_MAX)   # "host/path" -> True
        self._warned = LRUCache(KNOWN_ENDPOINTS_MAX)
        callbacks.setExtensionName(EXT_NAME)
        callbacks.registerHttpListener(self)
        callbacks.registerProxyListener(self)
        callbacks.registerMessageEditorTabFactory(self)
        self.log("loaded. auto-proxy-req=%s, tool-resp=%s, scope-only=%s, scan=%d, inline<=%d"
                 % (AUTO_DECODE_PROXY_REQUESTS, DECODE_RESPONSES_IN_TOOLS, IN_SCOPE_ONLY,
                    SCAN_LIMIT, INLINE_LIMIT))

    # ---------- 공통 ----------
    def log(self, s):
        self._cb.printOutput("[%s] %s" % (EXT_NAME, s))

    def warn(self, s):
        self._cb.printError("[%s] WARN %s" % (EXT_NAME, s))
        self.log("WARN " + s)

    def dbg(self, s):
        if VERBOSE:
            self.log(s)

    def analyze(self, msg, is_request):
        info = self._h.analyzeRequest(msg) if is_request else self._h.analyzeResponse(msg)
        return list(info.getHeaders()), info.getBodyOffset()

    def find_marker(self, headers):
        return header_index(headers, MARKER)

    # ---------- 마커 생성/파싱 ----------
    def new_id(self):
        return UUID.randomUUID().toString().replace("-", "")[:16]

    def make_marker(self, d, ce, keep_original):
        """마커 헤더. prefix/suffix 가 너무 커서 보관할 수 없으면 None"""
        b64 = lambda x: self._h.base64Encode(x) if len(x) > 0 else ""
        pre, suf = b64(d.prefix), b64(d.suffix)
        fields = [("v", "2"), ("fmt", d.fmt), ("lvl", str(d.level))]
        if d.win < 7:
            fields.append(("win", str(d.win)))
        if ce:
            fields.append(("ce", ce))
        if keep_original:
            oid = self.new_id()
            self._origs.put(oid, (d.stream, sha256(d.plain)))
            fields.append(("orig", oid))
        if len(d.prefix) > 0:
            fields += [("clen", str(d.clen)), ("plen", str(len(d.plain)))]
        if len(pre) + len(suf) <= INLINE_LIMIT:
            fields += [("pre", pre), ("suf", suf)]
        else:
            cid = self.new_id()
            if not self._cache.put(cid, (d.prefix, d.suffix)):
                return None
            fields.append(("id", cid))
        body = "; ".join("%s=%s" % kv for kv in fields)
        return "%s: %s; crc=%s" % (MARKER, body, crc_hex(body))

    def parse_marker(self, header):
        """(fmt, lvl, win, prefix, suffix, ce, orig, old_lens) 반환. 문제 있으면 MarkerError"""
        val = header.split(":", 1)[1].strip()
        if "; crc=" not in val:
            raise MarkerError(u"checksum missing (헤더 값이 변조/손상됨)")
        body, crc = val.rsplit("; crc=", 1)
        if crc_hex(body) != crc.strip():
            raise MarkerError(u"checksum mismatch (헤더 값이 변조/손상됨)")
        kv = {}
        for part in body.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                kv[k.strip()] = v.strip()
        fmt = kv.get("fmt", "zlib")
        if fmt not in ("zlib", "gzip"):
            raise MarkerError("unknown fmt=%s" % fmt)
        try:
            lvl = int(kv.get("lvl", "6"))
            win = int(kv.get("win", "7"))
            lens = (int(kv["clen"]), int(kv["plen"])) if "clen" in kv and "plen" in kv else None
        except ValueError:
            raise MarkerError("bad lvl/win/clen/plen")
        if "id" in kv:
            v = self._cache.get(kv["id"])
            if v is None:
                raise MarkerError(u"cache miss id=%s (Burp 재시작 또는 캐시 만료)" % kv["id"])
            pre, suf = v
        else:
            b64d = lambda x: self._h.base64Decode(x) if x else EMPTY
            pre, suf = b64d(kv.get("pre", "")), b64d(kv.get("suf", ""))
        return fmt, lvl, win, pre, suf, kv.get("ce", ""), self._origs.get(kv.get("orig")), lens

    # ---------- 엔드포인트 기억 (마커 유실 경고용) ----------
    def endpoint_key(self, mi):
        try:
            u = self._h.analyzeRequest(mi).getUrl()
            return "%s://%s:%d%s" % (u.getProtocol(), u.getHost(), u.getPort(), u.getPath())
        except ERRORS:
            return None

    # ---------- 길이 필드 대조용 원본 요청 ----------
    def sample_key(self, headers):
        parts = headers[0].split(" ")
        return "%s%s" % (header_value(headers, "Host") or "",
                         parts[1].split("?", 1)[0] if len(parts) > 1 else "")

    def add_sample(self, headers, d):
        if not AUTO_LENGTH_FIELDS or len(d.prefix) == 0:
            return
        new = LengthSample(d.prefix, d.clen, len(d.plain), len(d.suffix))
        key = self.sample_key(headers)
        old = self._samples.get(key) or ()
        if not [x for x in old if x.same(new)]:
            self._samples.put(key, (old + (new,))[-SAMPLES_PER_KEY:])

    def samples_for(self, headers):
        return self._samples.get(self.sample_key(headers)) or ()

    def in_scope(self, mi):
        if not IN_SCOPE_ONLY:
            return True
        try:
            return self._cb.isInScope(self._h.analyzeRequest(mi).getUrl())
        except ERRORS:
            return False

    # ---------- Proxy: 요청을 평문으로 ----------
    def processProxyMessage(self, messageIsRequest, message):
        if not (messageIsRequest and AUTO_DECODE_PROXY_REQUESTS):
            return
        try:
            mi = message.getMessageInfo()
            if not self.in_scope(mi):
                return
            req = mi.getRequest()
            headers, off = self.analyze(req, True)
            if self.find_marker(headers) >= 0:
                return
            d = decode_body(Arrays.copyOfRange(req, off, len(req)), self.warn)
            if d is None:
                return
            if d.binary and not AUTO_DECODE_BINARY:
                self.dbg("binary plaintext, proxy auto-decode skipped")
                return
            ce = pop_content_encoding(headers)
            marker = self.make_marker(d, ce, True)
            if marker is None:
                self.warn(u"prefix/suffix 가 PREFIX_CACHE_BYTES 보다 커서 자동 디코딩 안 함 (원본 유지)")
                return
            self.add_sample(headers, d)
            headers.append(marker)
            mi.setRequest(self._h.buildHttpMessage(headers, d.plain))   # Content-Length 자동 재계산
            key = self.endpoint_key(mi)
            if key:
                self._endpoints.put(key, True)
            self.dbg("proxy req decoded (%s, off=%d, %d -> %d bytes, ce=%s, binary=%s)"
                     % (d.fmt, d.offset, d.clen, len(d.plain), ce or "-", d.binary))
        except ERRORS as e:
            self.warn(u"proxy decode error (원본 유지): %s" % e)

    # ---------- 모든 툴: 나갈 때 재압축 / 응답 디코딩 ----------
    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        try:
            if messageIsRequest:
                self._reencode_request(toolFlag, messageInfo)
            elif DECODE_RESPONSES_IN_TOOLS and toolFlag != self._cb.TOOL_PROXY:
                self._decode_response(messageInfo)
        except ERRORS as e:
            self.warn(u"http listener error (원본 유지): %s" % e)

    def _reencode_request(self, toolFlag, mi):
        req = mi.getRequest()
        headers, off = self.analyze(req, True)
        idx = self.find_marker(headers)
        if idx < 0:
            self._check_missing_marker(toolFlag, mi, req, off)
            return
        marker = headers[idx]
        # 어떤 경우든 마커는 서버로 보내지 않음 (여러 개 있어도 모두 제거)
        headers = [h for h in headers if not h.lower().startswith(MARKER.lower() + ":")]
        plain = Arrays.copyOfRange(req, off, len(req))
        try:
            fmt, lvl, win, pre, suf, ce, orig, lens = self.parse_marker(marker)
            if orig is not None and same_bytes(sha256(plain), orig[1]):
                body = concat(pre, orig[0], suf)    # 수정하지 않았으면 원본 바이트 그대로
            else:
                body = rebuild_body(pre, plain, suf, fmt, lvl, True, win, lens, self.log,
                                    self.samples_for(headers))
        except ERRORS as e:
            self.warn(u"marker invalid -> 재압축 안 함, 평문 그대로 전송: %s (%s)"
                      % (e, self.endpoint_key(mi)))
            mi.setRequest(self._h.buildHttpMessage(headers, plain))
            return
        if ce and header_index(headers, "Content-Encoding") < 0:
            headers.append("Content-Encoding: %s" % ce)
        mi.setRequest(self._h.buildHttpMessage(headers, body))
        self.dbg("request re-encoded (%s, %d -> %d bytes, ce=%s)" % (fmt, len(plain), len(body), ce or "-"))

    def _check_missing_marker(self, toolFlag, mi, req, off):
        """디코딩했던 엔드포인트로 마커 없이 압축도 풀리지 않는 요청이 나가면 경고 (요청은 그대로 전송).
        바이너리 바디면 마커 유실보다 압축 스트림 손상일 가능성이 높으므로 문구를 구분한다."""
        if not WARN_MISSING_MARKER or toolFlag == self._cb.TOOL_PROXY:
            return
        key = self.endpoint_key(mi)
        if not key or key not in self._endpoints:
            return
        body = Arrays.copyOfRange(req, off, len(req))
        if len(body) == 0 or decode_body(body) is not None:
            return      # 바디 없음 / 이미 압축된 바디 -> 정상
        binary = is_binary(body)
        wkey = "%s|%d|%s" % (key, toolFlag, binary)
        if wkey in self._warned:
            return
        self._warned.put(wkey, True)
        if binary:
            self.warn(u"압축을 풀 수 없는 바이너리 바디가 %s 헤더 없이 전송됨: %s (tool=%s). "
                      u"압축 스트림이 손상됐을 수 있습니다. Repeater에서 반복 전송했다면 Burp의 "
                      u"Character sets 설정이 UTF-8 고정인지 확인하세요 (README의 Burp Repeater 주의 사항)."
                      % (MARKER, key, self._cb.getToolName(toolFlag)))
            return
        self.warn(u"%s 헤더 없이 평문 바디가 전송됨: %s (tool=%s). "
                  u"마커를 지웠다면 서버는 압축되지 않은 바디를 받습니다."
                  % (MARKER, key, self._cb.getToolName(toolFlag)))

    def _decode_response(self, mi):
        resp = mi.getResponse()
        if resp is None or not self.in_scope(mi):
            return
        headers, off = self.analyze(resp, False)
        if self.find_marker(headers) >= 0:
            return
        d = decode_body(Arrays.copyOfRange(resp, off, len(resp)), self.warn)
        if d is None:
            return
        ce = pop_content_encoding(headers)
        marker = self.make_marker(d, ce, False)
        if marker is None:
            self.warn(u"prefix/suffix 가 PREFIX_CACHE_BYTES 보다 커서 응답 디코딩 안 함 (원본 유지)")
            return
        headers.append(marker)
        mi.setResponse(self._h.buildHttpMessage(headers, d.plain))
        self.dbg("response decoded (%s, off=%d, ce=%s)" % (d.fmt, d.offset, ce or "-"))

    # ---------- 에디터 탭 ----------
    def createNewInstance(self, controller, editable):
        return ZlibTab(self, controller, editable)


class ZlibTab(IMessageEditorTab):

    def __init__(self, ext, controller, editable):
        self._ext = ext
        self._editable = editable
        self._txt = ext._cb.createTextEditor()
        self._txt.setEditable(editable)
        self._banner = JLabel("")
        self._banner.setOpaque(True)
        self._banner.setBackground(Color(255, 236, 179))
        self._banner.setForeground(Color(62, 39, 35))    # 어두운 테마의 밝은 기본 글자색 대신 고정
        self._banner.setBorder(BorderFactory.createEmptyBorder(4, 8, 4, 8))
        self._banner.setVisible(False)
        self._panel = JPanel(BorderLayout())
        self._panel.add(self._banner, BorderLayout.NORTH)
        self._panel.add(self._txt.getComponent(), BorderLayout.CENTER)
        self._msg = None
        self._isReq = True
        self._dec = None
        self._cacheKey = None
        self._cacheVal = None

    def _decode(self, content, isRequest):
        if self._cacheKey is content:
            return self._cacheVal
        headers, off = self._ext.analyze(content, isRequest)
        val = None
        if self._ext.find_marker(headers) < 0:     # 이미 평문화된 메시지는 제외
            val = decode_body(Arrays.copyOfRange(content, off, len(content)))
        self._cacheKey, self._cacheVal = content, val
        return val

    def getTabCaption(self):
        return "Zlib Decoded"

    def getUiComponent(self):
        return self._panel

    def isEnabled(self, content, isRequest):
        if content is None:
            return False
        try:
            return self._decode(content, isRequest) is not None
        except ERRORS:
            return False

    def setMessage(self, content, isRequest):
        self._msg, self._isReq = content, isRequest
        self._banner.setVisible(False)
        if content is None:
            self._dec = None
            self._txt.setText(None)
            self._txt.setEditable(False)
            return
        d = self._dec = self._decode(content, isRequest)
        self._txt.setText(d.plain if d else EMPTY)
        info = ""
        if d:
            info = "%s | offset %d | %d -> %d bytes" % (d.fmt, d.offset, d.clen, len(d.plain))
        if d and d.binary:
            self._txt.setEditable(False)
            self._banner.setText(u"바이너리 평문 감지 (%s) — 텍스트 편집 시 바이트가 깨질 수 있어 읽기 전용입니다." % info)
            self._banner.setVisible(True)
        else:
            self._txt.setEditable(self._editable)
            if d:
                self._banner.setText(info)
                self._banner.setVisible(True)

    def getMessage(self):
        if self._msg is None or self._dec is None or not self._txt.isTextModified():
            return self._msg
        d = self._dec
        newplain = self._txt.getText()
        if same_bytes(newplain, d.plain):    # 문자셋 왕복으로 바뀐 게 없으면 원본 그대로
            return self._msg
        headers, off = self._ext.analyze(self._msg, self._isReq)
        body = rebuild_body(d.prefix, newplain, d.suffix, d.fmt, d.level, self._isReq, d.win,
                            (d.clen, len(d.plain)), None,
                            self._ext.samples_for(headers) if self._isReq else ())
        return self._ext._h.buildHttpMessage(headers, body)

    def isModified(self):
        return self._txt.isTextModified()

    def getSelectedData(self):
        return self._txt.getSelectedText()
