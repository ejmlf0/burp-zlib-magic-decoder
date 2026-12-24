package zlibmagic.core;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.TreeMap;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.zip.Adler32;
import java.util.zip.CRC32;
import java.util.zip.Checksum;
import java.util.zip.DataFormatException;
import java.util.zip.Deflater;
import java.util.zip.GZIPInputStream;
import java.util.zip.Inflater;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EngineTest {
    static final String TEXT = text(40);
    static final String EDIT = TEXT + "EDITED-0123456789 한글";
    static final String KEY = "https://t:443/api";
    static final String FORM = "application/x-www-form-urlencoded";

    Config cfg;
    List<String> log;
    List<String> warn;
    Engine engine;

    @BeforeEach
    void reset() {
        cfg = Config.DEFAULT;
        log = new ArrayList<>();
        warn = new ArrayList<>();
        engine = new Engine(() -> cfg, log::add, warn::add);
    }

    // ---------- 도우미 ----------
    static String text(int n) {
        StringBuilder sb = new StringBuilder("{\"이름\":\"홍길동\"");
        for (int i = 0; i < n; i++) {
            sb.append(",\"k").append(i).append("\":").append(i * 7919 % 1000);
        }
        return sb + "}";
    }

    static byte[] b(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    static byte[] raw(int... v) {
        byte[] out = new byte[v.length];
        for (int i = 0; i < v.length; i++) {
            out[i] = (byte) v[i];
        }
        return out;
    }

    static byte[] u32(long v) {
        byte[] out = new byte[4];
        Bytes.writeUint(out, 0, 4, true, v);
        return out;
    }

    /** 재압축 결과와 바이트가 달라지도록 다른 전략으로 압축 */
    static byte[] deflate(String s, boolean nowrap) {
        Deflater d = new Deflater(6, nowrap);
        d.setStrategy(Deflater.HUFFMAN_ONLY);
        d.setInput(b(s));
        d.finish();
        byte[] buf = new byte[1 << 20];
        int n = 0;
        while (!d.finished()) {
            n += d.deflate(buf, n, buf.length - n);
        }
        d.end();
        return Arrays.copyOf(buf, n);
    }

    static byte[] zlib(String s) {
        return deflate(s, false);
    }

    static byte[] gzip(String s) {
        // FNAME 이 있는 헤더
        byte[] head = Bytes.concat(raw(0x1F, 0x8B, 8, 8, 1, 2, 3, 4, 0, 3), b("a.json"), raw(0));
        return Codec.compress(b(s), new Stream.Params(Format.GZIP, 9, 7, head));
    }

    static String inflate(byte[] d, boolean nowrap) {
        Inflater inf = new Inflater(nowrap);
        try {
            inf.setInput(d);
            byte[] buf = new byte[1 << 20];
            int n = inf.inflate(buf);
            assertTrue(inf.finished());
            assertEquals(d.length, inf.getBytesRead());
            return new String(buf, 0, n, StandardCharsets.UTF_8);
        } catch (DataFormatException e) {
            throw new AssertionError(e);
        } finally {
            inf.end();
        }
    }

    static byte[] sub(byte[] d, int from, int to) {
        return Arrays.copyOfRange(d, from, to);
    }

    static String b64(byte[] d) {
        return Base64.getEncoder().encodeToString(d);
    }

    Engine.Decoded decode(byte[] body) {
        return engine.decode(body, null, null, KEY, true);
    }

    byte[] send(Engine.Decoded d, String plain) {
        assertNotNull(d, "디코딩되지 않음");
        Engine.Encoded e = engine.encode(b(plain), d.marker(), KEY);
        assertNull(e.error());
        return e.body();
    }

    byte[] tab(byte[] body, String type, int index, String plain) {
        TreeMap<Integer, byte[]> edits = new TreeMap<>();
        edits.put(index, b(plain));
        return engine.applyEdits(body, engine.find(body, null, type), KEY, edits);
    }

    List<String> plains(byte[] body, String type) {
        return engine.find(body, null, type).stream().map(s -> new String(s.plain(), StandardCharsets.UTF_8)).toList();
    }

    // ---------- 디코딩 ----------
    @Test
    void decodesWithPrefixAndSuffix() {
        assertArrayEquals(b(TEXT), decode(Bytes.concat(b("HDR"), zlib(TEXT), b("TAIL"))).plain());
    }

    @Test
    void falseZlibHeaderBeforeStream() {
        for (String fake : List.of("x^", "hC", "8O", "(S", "HK", "XG")) {
            assertArrayEquals(b(TEXT), decode(Bytes.concat(b("AA" + fake + "BBBB"), zlib(TEXT))).plain(), fake);
        }
    }

    @Test
    void leavesOtherBodiesAlone() {
        byte[] c = zlib(TEXT);
        for (byte[] body : List.of(new byte[0], b("x^2 + hello (S 8O"),
                Bytes.concat(sub(c, 0, c.length - 4), new byte[4]))) {
            assertNull(decode(body));
            assertTrue(engine.find(body, null, null).isEmpty());
        }
    }

    @Test
    void leavesStreamsInsideFilesAlone() {
        byte[] png = raw(0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n');
        for (byte[] head : List.of(Bytes.concat(b("--B\r\n\r\n"), png), b("%PDF-1.4\nstream\n"))) {
            byte[] body = Bytes.concat(head, zlib(TEXT), b("\r\n--B--"));
            assertNull(decode(body));
            assertTrue(engine.find(body, null, null).isEmpty());
            byte[] json = b("{\"file\":\"" + b64(body) + "\"}");
            assertTrue(engine.find(json, null, null).isEmpty());
        }
    }

    @Test
    @Timeout(20)
    void manyFalseCandidatesStopEarly() {
        Deflater d = new Deflater(9, true);
        d.setInput(new byte[63 * 1024 * 1024]);
        d.finish();
        byte[] buf = new byte[200000];
        byte[] bomb = Arrays.copyOf(buf, d.deflate(buf));
        d.end();
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        for (int i = 0; i < 280; i++) {
            int n = (279 - i) * 7;
            body.writeBytes(raw(0x78, 1, 0, n, n >> 8, ~n, ~n >> 8));
        }
        body.writeBytes(bomb);
        assertNull(decode(body.toByteArray()));
        assertTrue(warn.get(0).contains("Search stopped"));
    }

    @Test
    void emptyPlaintext() {
        Engine.Decoded d = decode(Bytes.concat(b("HDR"), zlib("")));
        assertEquals(0, d.plain().length);
        assertEquals("x", inflate(sub(send(d, "x"), 3, send(d, "x").length), false));
    }

    // ---------- 재압축 ----------
    @Test
    void unmodifiedKeepsOriginalBytes() {
        byte[] small = Codec.compress(b(TEXT), new Stream.Params(Format.ZLIB, 6, 4, null));
        for (byte[] body : List.of(Bytes.concat(b("HDR"), zlib(TEXT), b("TAIL")), small, gzip(TEXT),
                Bytes.concat(u32(5), zlib(TEXT)), b(b64(zlib(TEXT))))) {
            assertArrayEquals(body, send(decode(body), TEXT));
        }
    }

    @Test
    void unmodifiedAfterCacheLossIsStillValid() {
        Engine.Decoded d = decode(Bytes.concat(b("HDR"), zlib(TEXT)));
        engine.clear();
        byte[] body = send(d, TEXT);
        assertEquals(TEXT, inflate(sub(body, 3, body.length), false));
    }

    @Test
    void editedZlib() {
        byte[] body = send(decode(Bytes.concat(b("HDR"), zlib(TEXT), b("TAIL"))), EDIT);
        assertArrayEquals(b("HDR"), sub(body, 0, 3));
        assertArrayEquals(b("TAIL"), sub(body, body.length - 4, body.length));
        assertEquals(EDIT, inflate(sub(body, 3, body.length - 4), false));
    }

    @Test
    void editedGzipKeepsHeaderAndEncoding() throws IOException {
        byte[] gz = gzip(TEXT);
        Engine.Decoded d = engine.decode(gz, "gzip", null, KEY, true);
        assertTrue(d.dropEncoding());
        Engine.Encoded e = engine.encode(b(EDIT), d.marker(), KEY);
        assertEquals("gzip", e.encoding());
        assertArrayEquals(sub(gz, 0, 17), sub(e.body(), 0, 17));
        assertArrayEquals(b(EDIT), new GZIPInputStream(new ByteArrayInputStream(e.body())).readAllBytes());
    }

    @Test
    void gzipMembersAreOneContent() {
        assertArrayEquals(b(TEXT + "2"), decode(Bytes.concat(gzip(TEXT), gzip("2"))).plain());
    }

    @Test
    void windowSizeAndLevelKept() {
        String data = "0123456789abcdefghij".repeat(5000) + TEXT;
        int[] levels = {1, 5, 6, 9};
        for (int win = 0; win < 8; win++) {
            for (int i = 0; i < 4; i++) {
                byte[] c = Codec.compress(b(data), new Stream.Params(Format.ZLIB, levels[i], win, null));
                assertEquals((win << 4) | 8, Bytes.u8(c, 0));
                assertEquals(i, Bytes.u8(c, 1) >> 6);
                assertEquals(data, inflate(c, false));
                Stream s = Codec.scan(c, cfg, new Codec.Budget(1 << 20), null).get(0);
                assertEquals(levels[i], s.params().level());
                assertEquals(win, s.params().win());
            }
        }
    }

    // ---------- 마커 ----------
    @Test
    void bigPrefixUsesCache() {
        byte[] body = Bytes.concat(b("P".repeat(1500)), zlib(TEXT));
        Engine.Decoded d = decode(body);
        assertTrue(d.marker().contains("; id="));
        assertArrayEquals(body, send(d, TEXT));
        engine.clear();
        Engine.Encoded e = engine.encode(b(TEXT), d.marker(), KEY);
        assertTrue(e.error().contains("cache miss"));
        assertArrayEquals(b(TEXT), e.body());
    }

    @Test
    void prefixTooBigForCacheIsNotDecoded() {
        cfg = cfg.withPrefixCacheBytes(10000);
        assertNull(decode(Bytes.concat(zlib(TEXT), new byte[10001])));
        assertEquals(1, warn.size());
    }

    @Test
    void tamperedMarkersAreRejected() {
        String m = decode(Bytes.concat(b("HDR"), zlib(TEXT))).marker();
        for (String bad : List.of(m.replace("fmt=zlib", "fmt=gzip"), m.replaceAll("; crc=\\w+", ""), "junk", "",
                new Marker().put("fmt", "zlib").put("lvl", "77").format(),
                new Marker().put("fmt", "zlib").put("enc", "zz").format(),
                new Marker().put("fmt", "zlib").put("enc", "b9").format(),
                new Marker().put("fmt", "zlib").put("pre", "***").format())) {
            Engine.Encoded e = engine.encode(b(TEXT), bad, KEY);
            assertNotNull(e.error(), bad);
            assertArrayEquals(b(TEXT), e.body());
        }
    }

    @Test
    void acceptsPythonVersionMarker() {
        String m = new Marker().put("v", "2").put("fmt", "zlib").put("lvl", "6").put("orig", "0123456789abcdef")
                .put("clen", "100").put("plen", "300").put("pre", Bytes.concat(b("MAGC"), u32(100)))
                .put("suf", b("T")).format();
        byte[] body = engine.encode(b(EDIT), m, KEY).body();
        assertArrayEquals(Bytes.concat(b("MAGC"), u32(body.length - 9)), sub(body, 0, 8));
        assertEquals(EDIT, inflate(sub(body, 8, body.length - 1), false));
    }

    @Test
    void missingMarkerWarnsOnce() {
        decode(zlib(TEXT));
        for (int i = 0; i < 2; i++) {
            engine.checkMissingMarker(b("plain"), null, null, KEY, "Repeater");
        }
        engine.checkMissingMarker(zlib(TEXT), null, null, KEY, "Intruder");
        engine.checkMissingMarker(b("plain"), null, null, KEY + "/other", "Repeater");
        assertEquals(1, warn.size());
    }

    // ---------- raw deflate ----------
    @Test
    void rawDeflateNeedsHeader() {
        byte[] body = deflate(TEXT, true);
        assertNull(decode(body));
        Engine.Decoded d = engine.decode(body, "deflate", null, KEY, true);
        assertArrayEquals(b(TEXT), d.plain());
        assertArrayEquals(body, send(d, TEXT));
        assertEquals("deflate", engine.encode(b(EDIT), d.marker(), KEY).encoding());
        assertEquals(EDIT, inflate(send(d, EDIT), true));
        assertNull(engine.decode(Bytes.concat(body, raw(0)), "deflate", null, KEY, true));
    }

    // ---------- 여러 스트림 ----------
    @Test
    void severalStreams() {
        byte[] body = Bytes.concat(b("A"), zlib("first " + TEXT), b("-gap-"), gzip("second " + TEXT), zlib("third"));
        assertEquals(List.of("first " + TEXT, "second " + TEXT, "third"), plains(body, null));
        assertNull(decode(body));       // 하나만 보여 주면 나머지가 가려지므로 자동으로 바꾸지 않는다
        assertEquals(1, log.size());
        for (int i = 0; i < 3; i++) {
            List<String> want = new ArrayList<>(plains(body, null));
            want.set(i, EDIT);
            assertEquals(want, plains(tab(body, null, i, EDIT), null));
        }
        TreeMap<Integer, byte[]> all = new TreeMap<>();
        for (int i = 0; i < 3; i++) {
            all.put(i, b("new" + i + EDIT));
        }
        assertEquals(List.of("new0" + EDIT, "new1" + EDIT, "new2" + EDIT),
                plains(engine.applyEdits(body, engine.find(body, null, null), KEY, all), null));
    }

    @Test
    void partialAutoDecodeRestoresTheRest() {
        cfg = cfg.withAutoDecodePartial(true);
        for (byte[] body : List.of(Bytes.concat(zlib(TEXT), b("gap"), zlib("two")),
                b("{\"a\":1,\"d\":\"" + b64(zlib(TEXT)) + "\",\"z\":\"끝\"}"))) {
            Engine.Decoded d = decode(body);
            assertArrayEquals(b(TEXT), d.plain());
            assertArrayEquals(body, send(d, TEXT));
            List<String> want = new ArrayList<>(plains(body, null));
            want.set(0, EDIT);
            assertEquals(want, plains(send(d, EDIT), null));
        }
    }

    @Test
    void lengthFieldsOfSeveralStreams() {
        Function<String[], byte[]> make = t -> {
            byte[] x = zlib(t[0]);
            byte[] y = zlib(t[1]);
            byte[] rest = Bytes.concat(u32(x.length), x, u32(y.length), y);
            return Bytes.concat(b("MAGC"), u32(rest.length), rest);
        };
        byte[] body = make.apply(new String[]{TEXT, "second " + TEXT});
        for (int i = 0; i < 2; i++) {
            byte[] out = tab(body, null, i, EDIT);
            assertEquals(EDIT, plains(out, null).get(i));
            assertEquals(out.length - 8, Bytes.readUint(out, 4, 4, true));
            int first = (int) Bytes.readUint(out, 8, 4, true);
            assertEquals(out.length - 16 - first, Bytes.readUint(out, 12 + first, 4, true));
        }
    }

    // ---------- 텍스트로 감싼 압축 ----------
    @Test
    void wrappedBodiesRoundTrip() {
        byte[] data = Bytes.concat(b("MAGC"), u32(zlib(TEXT).length), zlib(TEXT));
        String std = b64(data);
        String url = Base64.getUrlEncoder().withoutPadding().encodeToString(data);
        String mime = Base64.getMimeEncoder().encodeToString(data);
        StringBuilder hex = new StringBuilder();
        StringBuilder pct = new StringBuilder();
        for (byte v : data) {
            hex.append(String.format("%02X", v));
            pct.append(String.format("%%%02x", v));
        }
        String esc = std.replace("+", "%2B").replace("/", "%2F").replace("=", "%3D");
        List<String[]> cases = List.of(
                new String[]{"", std, "", null}, new String[]{"{\"d\":\"", std, "\"}", null},
                new String[]{"{\"d\":\"", std.replace("/", "\\/"), "\"}", null},
                new String[]{"{\"d\":\"", url, "\",\"n\":1}", null},
                new String[]{"<d>", mime, "</d>", null}, new String[]{"<d>\n", mime + "\r\n", "</d>", null},
                new String[]{"{\"d\":\"", mime.replace("\r\n", "\\n") + "\\n", "\"}", null},
                new String[]{"a=1&d=", esc, "&z=2", FORM}, new String[]{"d=", pct.toString(), "&z=2", FORM},
                new String[]{"{\"d\":\"", hex.toString(), "\"}", null},
                new String[]{"{\"d\":\"", hex.toString().toLowerCase(), "\"}", null});
        for (String[] c : cases) {
            String name = c[0] + c[1].substring(0, 20);
            byte[] body = b(c[0] + c[1] + c[2]);
            assertEquals(List.of(TEXT), plains(body, c[3]), name);
            assertArrayEquals(body, tab(body, c[3], 0, TEXT), name);
            String out = new String(tab(body, c[3], 0, EDIT), StandardCharsets.UTF_8);
            assertTrue(out.startsWith(c[0]) && out.endsWith(c[2]), name);
            assertEquals(List.of(EDIT), plains(b(out), c[3]), name);
            Segment s = engine.find(b(out), null, c[3]).get(0);
            assertEquals(s.stream().len(), Bytes.readUint(s.inner(), 4, 4, true), name);
            assertEquals(engine.find(body, null, c[3]).get(0).codec(), s.codec(), name);
            assertEquals(s.codec(), TextCodec.of(s.codec().id()), name);
        }
    }

    /** 감싼 데이터 바로 앞뒤에 이스케이프나 경계가 붙어 있어도 데이터만 바꾼다. */
    @Test
    void wrappedDataNextToEscapesAndBoundaries() {
        for (int n = 0; n < 40; n++) {
            String text = "{\"n\":\"" + "x1y2z3".repeat(n / 6 + 1) + "a".repeat(n) + n * 7919 + "\"}";
            byte[] c = zlib(text);
            String hex = java.util.HexFormat.of().formatHex(c);
            for (String[] t : List.of(
                    new String[]{"d=%7B%22k%22%3A%22", "%22%7D", FORM}, new String[]{"d=x%0A", "", FORM},
                    new String[]{"{\"b\":\"\\u0022", "\\u0022\"}", null}, new String[]{"{\"b\":\"x\\n", "\"}", null},
                    new String[]{"{\"b\":\"{\\\"c\\\":\\\"x\\\\n", "\\\"}\"}", null},
                    new String[]{"--B\r\n\r\n", "\r\n--B--\r\n", null}, new String[]{"", "\r\nnext line", null},
                    new String[]{"0x", "", null}, new String[]{"'\\x", "'", null})) {
                boolean hexOnly = t[0].endsWith("x") && !t[0].contains("=");
                for (String data : hexOnly ? List.of(hex) : List.of(b64(c), hex)) {
                    byte[] body = b(t[0] + data + t[1]);
                    assertEquals(List.of(text), plains(body, t[2]), t[0]);
                    String out = new String(tab(body, t[2], 0, EDIT), StandardCharsets.UTF_8);
                    assertTrue(out.startsWith(t[0]) && out.endsWith(t[1]), out);
                    assertEquals(List.of(EDIT), plains(b(out), t[2]), t[0]);
                }
            }
        }
    }

    /** 폼 값 안의 JSON 에 한글이 있으면 값 전체가 바이너리를 퍼센트 인코딩한 것처럼 보인다. */
    @Test
    void formJsonWithKoreanBeforeWrappedData() {
        for (byte[] c : List.of(zlib(TEXT), gzip(TEXT), deflate(TEXT, true))) {
            for (String data : List.of(b64(c), java.util.HexFormat.of().formatHex(c))) {
                String json = "{\"이름\":\"홍길동\",\"d\":\"" + data + "\",\"메모\":\"끝\"}";
                byte[] body = b("a=1&p=" + java.net.URLEncoder.encode(json, StandardCharsets.UTF_8) + "&z=2");
                assertEquals(List.of(TEXT), plains(body, FORM));
                String out = java.net.URLDecoder.decode(new String(tab(body, FORM, 0, EDIT), StandardCharsets.UTF_8),
                        StandardCharsets.UTF_8);
                assertTrue(out.startsWith("a=1&p={\"이름\":\"홍길동\",\"d\":\"")
                        && out.endsWith("\",\"메모\":\"끝\"}&z=2"), out);
            }
        }
    }

    /** 퍼센트 인코딩을 여러 번 겹친 값은 고친 뒤에도 같은 횟수로 겹친다. */
    @Test
    void repeatedlyUrlEncodedValues() {
        Function<String, String> enc = v -> java.net.URLEncoder.encode(v, StandardCharsets.UTF_8);
        Function<byte[], String> latin = v -> new String(v, StandardCharsets.ISO_8859_1);
        for (byte[] c : List.of(zlib(TEXT), gzip(TEXT), deflate(TEXT, true))) {
            List<Function<byte[], String>> forms = List.of(
                    EngineTest::b64,
                    v -> Base64.getMimeEncoder().encodeToString(v),
                    v -> "{\"a b\":1,\"d\":\"" + b64(v) + "\"}",
                    v -> "{\"이름\":\"홍길동\",\"d\":\"" + b64(v) + "\"}",
                    v -> java.net.URLEncoder.encode(latin.apply(v), StandardCharsets.ISO_8859_1));
            for (int f = 0; f < forms.size(); f++) {
                for (int times = 2; times <= 3; times++) {
                    int n = f == 4 ? times - 1 : times;     // 마지막 형식은 이미 한 번 인코딩한 값
                    Function<byte[], String> wrap = forms.get(f);
                    Function<byte[], byte[]> make = v -> {
                        String s = wrap.apply(v);
                        for (int i = 0; i < n; i++) {
                            s = enc.apply(s);
                        }
                        return b("a=1&d=" + s + "&z=2");
                    };
                    byte[] body = make.apply(c);
                    String name = "형식 " + f + ", " + times + "번";
                    assertEquals(List.of(TEXT), plains(body, FORM), name);
                    Segment s = engine.find(body, null, FORM).get(0);
                    assertEquals(s.codec(), TextCodec.of(s.codec().id()), name);
                    byte[] comp = Codec.compress(b(EDIT), s.stream().params());
                    // ~ 와 * 는 인코더마다 표기가 달라서 푼 값으로 비교한다
                    String want = latin.apply(make.apply(comp));
                    String got = latin.apply(tab(body, FORM, 0, EDIT));
                    for (int i = 0; i < times; i++) {
                        want = java.net.URLDecoder.decode(want, StandardCharsets.ISO_8859_1);
                        got = java.net.URLDecoder.decode(got, StandardCharsets.ISO_8859_1);
                    }
                    assertEquals(want, got, name);
                }
            }
        }
    }

    @Test
    void byteArraysAndSeparatedHex() {
        List<Function<byte[], String>> forms = List.of(
                v -> "{\"n\":[1,2,3],\"d\":" + Arrays.toString(v) + ",\"이름\":\"홍\"}",
                v -> "{\"d\":" + Arrays.toString(v).replace(" ", "") + "}",
                v -> {
                    List<Integer> u = new ArrayList<>();
                    for (byte x : v) {
                        u.add(x & 0xFF);
                    }
                    return "{\"type\":\"Buffer\",\"data\":" + u.toString().replace(" ", "") + "}";
                },
                v -> "{\"d\":\"" + java.util.HexFormat.ofDelimiter(":").formatHex(v) + "\"}",
                v -> "<d>" + java.util.HexFormat.ofDelimiter(" ").withUpperCase().formatHex(v) + "</d>",
                v -> "d=" + java.util.HexFormat.ofDelimiter("-").formatHex(v));
        for (byte[] c : List.of(zlib(TEXT), gzip(TEXT), deflate(TEXT, true))) {
            for (Function<byte[], String> form : forms) {
                byte[] body = b(form.apply(c));
                String name = form.apply(Arrays.copyOf(c, 8));
                assertEquals(List.of(TEXT), plains(body, null), name);
                Segment s = engine.find(body, null, null).get(0);
                assertEquals(s.codec(), TextCodec.of(s.codec().id()), name);
                byte[] want = b(form.apply(Codec.compress(b(EDIT), s.stream().params())));
                assertArrayEquals(want, tab(body, null, 0, EDIT), name);
            }
        }
        // 바이트 배열이 아닌 숫자 목록
        for (String v : List.of("[1,2,3,4,5,6,7,8,300]", "[-1,200,1,1,1,1,1,1,1]", "[1,2,3,4,5,6,7,8,", "[1, 2,3,4,5,6,7,8,9]")) {
            assertEquals(List.of(), plains(b(v), null), v);
        }
    }

    /** 폼 값으로 보낸 JSON 처럼, 배열의 기호나 16진수의 구분자를 퍼센트 인코딩한 것 */
    @Test
    void urlEncodedByteArraysAndSeparatedHex() {
        Function<String, String> enc = v -> java.net.URLEncoder.encode(v, StandardCharsets.UTF_8);
        Function<String, String> lower = v -> v.replace("%2C", "%2c").replace("%3A", "%3a").replace("%5B", "%5b");
        java.util.HexFormat colon = java.util.HexFormat.ofDelimiter(":");
        List<Function<byte[], String>> forms = List.of(
                v -> "d=" + enc.apply(Arrays.toString(v).replace(" ", "")) + "&z=1",
                v -> "d=" + enc.apply(Arrays.toString(v)) + "&z=1",
                v -> "d=" + enc.apply(Arrays.toString(v)).replace("+", "%20") + "&z=1",
                v -> "p=" + enc.apply("{\"이름\":\"홍\",\"d\":" + Arrays.toString(v).replace(" ", "") + "}"),
                v -> "d=" + lower.apply(enc.apply(Arrays.toString(v).replace(" ", ""))),
                v -> "d=" + enc.apply(enc.apply(Arrays.toString(v).replace(" ", ""))),
                v -> "d=" + enc.apply(colon.formatHex(v)) + "&z=1",
                v -> "d=" + enc.apply(enc.apply(colon.withUpperCase().formatHex(v))),
                v -> "d=" + java.util.HexFormat.ofDelimiter("%20").formatHex(v),
                v -> "{\"d\":[ " + Arrays.toString(v).replace("[", "").replace("]", "") + " ]}");
        for (byte[] c : List.of(zlib(TEXT), gzip(TEXT), deflate(TEXT, true))) {
            for (Function<byte[], String> form : forms) {
                byte[] body = b(form.apply(c));
                String name = form.apply(Arrays.copyOf(c, 8));
                assertEquals(List.of(TEXT), plains(body, FORM), name);
                Segment s = engine.find(body, null, FORM).get(0);
                assertEquals(s.codec(), TextCodec.of(s.codec().id()), name);
                byte[] want = b(form.apply(Codec.compress(b(EDIT), s.stream().params())));
                assertArrayEquals(want, tab(body, FORM, 0, EDIT), name);
            }
        }
    }

    /** 앞에 붙은 데이터 때문에 Base64 가 우연히 0x 로 시작해도 16진수로 보지 않는다. */
    @Test
    void base64MayStartWith0x() {
        for (int k = 0; k < 16; k++) {
            byte[] z = zlib(text(20 + k));
            byte[] body = b(b64(Bytes.concat(raw(0xD3, 0x10 + k), u32(z.length), z)));
            assertEquals("0x", new String(body, 0, 2, StandardCharsets.UTF_8));
            assertEquals(List.of(text(20 + k)), plains(body, null));
            byte[] out = Base64.getDecoder().decode(tab(body, null, 0, EDIT));
            assertEquals(out.length - 6, Bytes.readUint(out, 2, 4, true));
        }
        byte[] hex = b("0x" + java.util.HexFormat.of().formatHex(zlib(TEXT)));
        assertEquals(List.of(TEXT), plains(hex, null));
        assertTrue(new String(tab(hex, null, 0, EDIT), StandardCharsets.UTF_8).startsWith("0x78"));
    }

    /** 앞 4KB 가 텍스트여도 뒤에 바이너리가 있으면 텍스트로 고치지 못하게 한다. */
    @Test
    void binaryAfterLongTextIsBinary() {
        byte[] plain = Bytes.concat(b(text(600)), raw(0, 1, 2, 0xFF));
        byte[] body = Codec.compress(plain, new Stream.Params(Format.ZLIB, 6, 7, null));
        assertTrue(engine.find(body, null, null).get(0).binary());
        assertFalse(engine.find(zlib(text(600)), null, null).get(0).binary());
    }

    /** 받아들이지 않은 raw deflate 도 탐색 한도를 쓴다. 아니면 크게 부푸는 값이 많은 본문에서 오래 걸린다. */
    @Test
    @Timeout(20)
    void rejectedRawDeflateUsesBudget() {
        byte[] bomb = Codec.compress(new byte[40 << 20], new Stream.Params(Format.DEFLATE, 9, 7, null));
        for (byte[] v : List.of(bomb, Bytes.concat(bomb, raw(1)))) {
            Codec.Budget budget = new Codec.Budget(Config.DEFAULT.maxWasted());
            Codec.rawDeflate(v, Config.DEFAULT.maxDecoded(), budget);
            byte[] body = b(("{\"d\":\"" + b64(v) + "\"}\n").repeat(200));
            assertEquals(List.of(), plains(body, null));
        }
    }

    /** 넥사크로 SSV 는 제어문자(RS, US, ETX)로 값을 나누지만 텍스트다. */
    @Test
    void nexacroSsvIsText() {
        String ssv = "SSV:utf-8\u001eDataset:ds\u001e_RowType_\u001fA:STRING(10)\u001fB:INT\u001e"
                + "N\u001f값\u001f1\u001eN\u001f\u0003\u001f2\u001e\u001e";
        assertFalse(Bytes.isBinary(b(ssv)));
        assertTrue(Bytes.isBinary(b(ssv.substring(4))));      // SSV 표시가 없으면 예전처럼 바이너리
        for (byte[] c : List.of(zlib(ssv), gzip(ssv), deflate(ssv, true))) {
            byte[] body = b("SSV:utf-8\u001ed=" + b64(c) + "\u001eDataset:d\u001e_RowType_\u001fA\u001eN\u001f\u0003\u001e\u001e");
            assertEquals(List.of(ssv), plains(body, null));
            assertFalse(engine.find(body, null, null).get(0).binary());
            assertEquals(List.of(ssv + "N"), plains(tab(body, null, 0, ssv + "N"), null));
        }
    }

    /** 첫 바이트가 %22 처럼 Base64 에도 바이너리에도 없는 글자여도 데이터의 시작이다. */
    @Test
    void percentEncodedDataMayStartWithSymbol() {
        byte[] body = Bytes.concat(b("d="), new TextCodec(TextCodec.Kind.PERCENT, false, false, 1, false, false, 0,
                0, false).encode(Bytes.concat(b("\"#"), u32(zlib(TEXT).length), zlib(TEXT))));
        Segment s = engine.find(body, null, FORM).get(0);
        assertEquals(TEXT, new String(s.plain(), StandardCharsets.UTF_8));
        assertArrayEquals(Bytes.concat(b("\"#"), u32(zlib(TEXT).length)), s.prefix());
    }

    /** 값의 첫 바이트가 = (%3D) 여도, 키 뒤의 = 와 묶어 Base64 의 == 로 보지 않는다. */
    @Test
    void percentEncodedDataMayStartWithEquals() {
        byte[] raw = {0};
        String plain = null;
        java.util.Random random = new java.util.Random(1);
        for (int n = 0; raw[0] != '='; n++) {
            assertTrue(n < 200, "= 로 시작하는 raw deflate 를 만들지 못함");
            plain = random.ints(150, 0, 9).boxed().toList().toString().replace(" ", "");
            raw = Codec.compress(b(plain), new Stream.Params(Format.DEFLATE, 6, 7, null));
        }
        byte[] prefixed = Bytes.concat(b("="), u32(zlib(TEXT).length), zlib(TEXT));
        for (int depth = 1; depth <= 3; depth++) {
            for (boolean lower : List.of(true, false)) {
                TextCodec codec = new TextCodec(TextCodec.Kind.PERCENT, false, false, depth, lower, false, 0, 0, false);
                for (int len = 1; len <= 16; len++) {
                    String key = "a=1&" + "compressedDataValue".substring(0, len) + "=";
                    byte[] body = Bytes.concat(b(key), codec.encode(raw), b("&z=2"));
                    assertEquals(List.of(plain), plains(body, FORM), key);
                    assertArrayEquals(body, tab(body, FORM, 0, plain), key);
                    String out = new String(tab(body, FORM, 0, EDIT), StandardCharsets.UTF_8);
                    assertTrue(out.startsWith(key) && out.endsWith("&z=2"), out);
                    assertEquals(List.of(EDIT), plains(b(out), FORM), key);
                    Segment s = engine.find(Bytes.concat(b(key), codec.encode(prefixed)), null, FORM).get(0);
                    assertArrayEquals(sub(prefixed, 0, 5), s.prefix(), key);
                }
            }
        }
    }

    @Test
    void wholeBodyMayBeQuotedOrEndWithNewline() {
        for (String[] t : List.of(new String[]{"\"", "\""}, new String[]{"", "\r\n"})) {
            byte[] body = b(t[0] + b64(zlib(TEXT)) + t[1]);
            assertArrayEquals(body, send(decode(body), TEXT));
            assertEquals(List.of(EDIT), plains(send(decode(body), EDIT), null));
        }
    }

    /** 한 번에 고친 결과는 뒤에서부터 하나씩 고치며 매번 다시 찾은 결과와 같아야 한다. */
    @Test
    void editingAllAtOnceEqualsEditingOneByOne() {
        byte[] streams = Bytes.concat(zlib("first " + TEXT), gzip("second " + TEXT), zlib("third " + TEXT));
        byte[] framed = Bytes.concat(ByteBuffer.allocate(4).putInt(streams.length).array(), streams);
        for (byte[] body : List.of(framed, Bytes.concat(b("A"), streams, b("-end")),
                b("{\"a\":\"" + b64(framed) + "\",\"b\":\"" + b64(zlib("last " + TEXT)) + "\",\"z\":1}"))) {
            List<Segment> found = engine.find(body, null, null);
            TreeMap<Integer, byte[]> all = new TreeMap<>();
            byte[] want = body;
            for (int i = found.size() - 1; i >= 0; i--) {
                String edit = "new" + i + EDIT.repeat(i + 1);
                all.put(i, b(edit));
                want = tab(want, null, i, edit);
            }
            assertTrue(found.size() >= 3);
            assertArrayEquals(want, engine.applyEdits(body, found, KEY, all));
        }
    }

    @Test
    void severalWrappedValues() {
        String body = "{\"a\":\"" + b64(zlib(TEXT)) + "\",\"token\":\"QWxhZGRpbjpvcGVuIHNlc2FtZQ==\",\"b\":\""
                + b64(gzip("second " + TEXT)) + "\",\"c\":\"" + b64(deflate("third " + TEXT, true)) + "\"}";
        assertEquals(List.of(TEXT, "second " + TEXT, "third " + TEXT), plains(b(body), null));
        TreeMap<Integer, byte[]> edits = new TreeMap<>();
        edits.put(0, b(EDIT));
        edits.put(2, b("x" + EDIT));
        byte[] out = engine.applyEdits(b(body), engine.find(b(body), null, null), KEY, edits);
        assertEquals(List.of(EDIT, "second " + TEXT, "x" + EDIT), plains(out, null));
        assertTrue(new String(out, StandardCharsets.UTF_8).contains("\"token\":\"QWxhZGRpbjpvcGVuIHNlc2FtZQ==\""));
    }

    @Test
    void wholeBodyBase64IsDecodedAutomatically() {
        Engine.Decoded d = engine.decode(b(b64(zlib(TEXT))), "gzip", null, KEY, true);
        assertFalse(d.dropEncoding());
        assertEquals(EDIT, inflate(Base64.getDecoder().decode(send(d, EDIT)), false));
    }

    @Test
    void wrappedSearchCanBeDisabled() {
        cfg = cfg.withFormats(false, true, true);
        assertTrue(plains(b(b64(zlib(TEXT))), null).isEmpty());
        cfg = cfg.withFormats(true, false, false);
        assertTrue(plains(b(b64(deflate(TEXT, true)) + " " + b64(gzip(TEXT))), null).isEmpty());
    }

    @Test
    @Timeout(20)
    void largeTextIsScannedInLinearTime() {
        assertTrue(plains(b("a.b~".repeat(500_000)), null).isEmpty());
        assertTrue(plains(b("%41%".repeat(500_000)), null).isEmpty());
        assertTrue(plains(b("\\/".repeat(1_000_000)), null).isEmpty());
        assertTrue(plains(b(("A".repeat(76) + "\n").repeat(30_000)), null).isEmpty());
        assertTrue(plains(b(("eJ" + "A".repeat(20) + ",").repeat(100_000)), null).isEmpty());
    }

    // ---------- 길이 필드 ----------
    byte[] roundtrip(BiFunction<Integer, Integer, byte[]> prefix, String suffix) {
        byte[] c = zlib(TEXT);
        byte[] pre = prefix.apply(c.length, b(TEXT).length);
        byte[] body = send(decode(Bytes.concat(pre, c, b(suffix))), EDIT);
        int newC = body.length - pre.length - suffix.length();
        assertEquals(EDIT, inflate(sub(body, pre.length, pre.length + newC), false));
        assertArrayEquals(prefix.apply(newC, b(EDIT).length), sub(body, 0, pre.length));
        return body;
    }

    @Test
    void lengthFieldFormulas() {
        roundtrip((c, p) -> Bytes.concat(b("MAGC"), u32(c)), "");
        roundtrip((c, p) -> raw(1, 2, 3, c, c >> 8), "");
        roundtrip((c, p) -> Bytes.concat(u32(p), u32(c)), "");
        roundtrip((c, p) -> u32(c + 4), "TAIL");
        roundtrip((c, p) -> Bytes.concat(u32(c + 10), raw(1, 2, 3, 4, 5, 6)), "TAIL");
        roundtrip((c, p) -> Bytes.concat(b("MAGC"), raw(c + 12, (c + 12) >> 8, 0, 0, -1, -1, -1, -1)), "");
        roundtrip((c, p) -> Bytes.concat(b("MAGC"), u32(p + 4)), "");
    }

    @Test
    void lengthFieldCanBeDisabledOrLost() {
        byte[] c = zlib(TEXT);
        byte[] body = Bytes.concat(u32(c.length), c);
        Engine.Decoded d = decode(body);
        engine.clear();
        assertEquals(send(d, EDIT).length - 4, Bytes.readUint(send(d, EDIT), 0, 4, true));
        cfg = cfg.withAutoLengthFields(false);
        assertEquals(c.length, Bytes.readUint(send(d, EDIT), 0, 4, true));
        assertEquals(c.length, Bytes.readUint(tab(body, null, 0, EDIT), 0, 4, true));
    }

    static byte[] sum(Checksum c, byte[] data, boolean big) {
        c.update(data, 0, data.length);
        byte[] out = new byte[4];
        Bytes.writeUint(out, 0, 4, big, c.getValue());
        return out;
    }

    /** 앞에 붙은 체크섬은 Repeater 로 보낼 때도, 탭에서 고칠 때도, 텍스트로 감싼 데이터에서도 새 값이 되어야 한다. */
    @Test
    void checksumFieldsAreUpdated() {
        List<Function<byte[][], byte[]>> heads = List.of(
                d -> sum(new CRC32(), d[0], true), d -> sum(new CRC32(), d[0], false),
                d -> sum(new CRC32(), d[1], true), d -> sum(new Adler32(), d[1], false),
                d -> sum(new Adler32(), d[0], true),
                d -> Bytes.concat(b("MAGC"), u32(d[0].length), sum(new CRC32(), d[0], true),
                        sum(new Adler32(), d[1], true), raw(1, 2, 3)));
        for (int i = 0; i < heads.size(); i++) {
            byte[] c = zlib(TEXT);
            byte[] head = heads.get(i).apply(new byte[][]{c, b(TEXT)});
            byte[] body = Bytes.concat(head, c);
            for (boolean wrapped : new boolean[]{false, true}) {
                byte[] in = wrapped ? b(b64(body)) : body;
                assertArrayEquals(in, send(decode(in), TEXT), "" + i);
                for (byte[] sent : List.of(send(decode(in), EDIT), tab(in, null, 0, EDIT))) {
                    byte[] out = wrapped ? Base64.getDecoder().decode(sent) : sent;
                    byte[] now = sub(out, head.length, out.length);
                    assertEquals(EDIT, inflate(now, false));
                    assertArrayEquals(heads.get(i).apply(new byte[][]{now, b(EDIT)}), sub(out, 0, head.length), "" + i);
                }
            }
        }
    }

    @Test
    void checksumsOfSeveralStreams() {
        Function<String[], byte[]> make = t -> {
            byte[] x = zlib(t[0]);
            byte[] y = zlib(t[1]);
            return Bytes.concat(sum(new CRC32(), x, true), x, sum(new CRC32(), y, true), y);
        };
        byte[] body = make.apply(new String[]{TEXT, "second " + TEXT});
        for (int i = 0; i < 2; i++) {
            byte[] out = tab(body, null, i, EDIT);
            for (Segment s : engine.find(out, null, null)) {
                byte[] pre = s.prefix();
                assertArrayEquals(sum(new CRC32(), s.rawStream(), true), sub(pre, pre.length - 4, pre.length));
            }
        }
    }

    @Test
    void checksumsAreLeftAloneWhenOffOrTrivial() {
        byte[] c = zlib(TEXT);
        byte[] crc = sum(new CRC32(), c, true);
        byte[] body = Bytes.concat(crc, c);
        cfg = cfg.withAutoLengthFields(false);
        assertArrayEquals(crc, sub(send(decode(body), EDIT), 0, 4));
        assertArrayEquals(crc, sub(tab(body, null, 0, EDIT), 0, 4));
        // 빈 평문의 CRC-32 는 0, 짧은 평문의 Adler-32 는 0x00010001 같은 흔한 값이다
        assertTrue(Checksums.find(new byte[8], c, new byte[0]).isEmpty());
        assertTrue(Checksums.find(raw(0, 1, 0, 1), c, new byte[1]).isEmpty());
    }

    @Test
    void damagedChecksumListIsRejected() throws Marker.Invalid {
        List<Checksums.Field> f = List.of(new Checksums.Field(0, true, false, true), new Checksums.Field(4, false, true, false));
        assertEquals(f, Checksums.parse(Checksums.format(f), 8));
        assertTrue(Checksums.parse(null, 8).isEmpty());
        for (String bad : List.of("", "czb", "czb5", "xzb0", "czb-1", "czb99999999999")) {
            assertThrows(Marker.Invalid.class, () -> Checksums.parse(bad, 8), bad);
        }
    }

    static LengthFields.Sample sample(byte[] prefix, int c, int p) {
        return new LengthFields.Sample(prefix, c, p, 0);
    }

    static LengthFields.Field field(int pos, int size, boolean confirmed) {
        return new LengthFields.Field(pos, size, true, LengthFields.Kind.COMPRESSED, confirmed);
    }

    @Test
    void smallFieldsNeedAnotherRequest() {
        byte[] two = raw(1, 1, 44, 5);
        byte[] three = raw(9, 0, 1, 44, 5, 6);
        assertTrue(LengthFields.find(sample(two, 300, 900), List.of()).fields().isEmpty());
        assertEquals(List.of(field(1, 2, true)), LengthFields.find(sample(two, 300, 900),
                List.of(sample(raw(1, 2, 88, 5), 600, 2000))).fields());
        assertTrue(LengthFields.find(sample(three, 300, 900), List.of()).fields().isEmpty());
        assertEquals(List.of(field(1, 3, true)), LengthFields.find(sample(three, 300, 900),
                List.of(sample(raw(9, 0, 2, 88, 5, 6), 600, 2000))).fields());
    }

    @Test
    void otherRequestsRejectCoincidence() {
        LengthFields.Sample me = sample(u32(300), 300, 900);
        LengthFields.Result r = LengthFields.find(me, List.of(sample(u32(300), 600, 2000)));
        assertTrue(r.fields().isEmpty());
        assertEquals(1, r.rejected().size());
        // 길이가 같은 요청은 증거가 아니다
        assertEquals(List.of(field(0, 4, false)), LengthFields.find(me, List.of(sample(u32(7), 300, 900))).fields());
        // 하나쯤 다른 요청이 섞여도 절반 이상이 맞으면 인정한다
        assertEquals(List.of(field(0, 4, true)), LengthFields.find(me,
                List.of(sample(u32(600), 600, 2000), sample(b("ABCD"), 700, 2100))).fields());
    }

    @Test
    void ambiguousAndTinyValues() {
        assertEquals(List.of(field(0, 4, false)),
                LengthFields.find(sample(raw(0, 0, 0, 100, 0, 0, 0, 0), 100, 5000), List.of()).fields());
        assertTrue(LengthFields.find(sample(u32(1), 100, 1), List.of()).fields().isEmpty());
        // 압축 길이와 평문 길이가 같으면 어느 쪽인지 알 수 없다
        assertArrayEquals(u32(100), LengthFields.update(sample(u32(100), 100, 100), 120, 130, List.of(), log::add));
        // 필드 크기를 넘는 길이
        assertArrayEquals(raw(0, 100), LengthFields.update(sample(raw(0, 100), 100, 5000), 70000, 90000, List.of(),
                log::add));
        assertEquals(2, log.size());
    }

    // ---------- multipart / 잘린 데이터 / 한도 ----------
    @Test
    void multipartUploadStaysVisible() {
        byte[] body = Bytes.concat(b("--B\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\nTOKEN\r\n"
                + "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.gz\"\r\n\r\n"), gzip(TEXT),
                b("\r\n--B\r\nContent-Disposition: form-data; name=\"role\"\r\n\r\nuser\r\n--B--\r\n"));
        String type = "Multipart/Form-Data; boundary=B";
        assertNull(engine.decode(body, null, type, KEY, true));
        assertNull(engine.decode(body, null, type, KEY, false));
        assertEquals(1, engine.find(body, null, type).size());
        String out = new String(tab(body, type, 0, EDIT), StandardCharsets.ISO_8859_1);
        assertTrue(out.contains("TOKEN") && out.endsWith("user\r\n--B--\r\n"));
        assertEquals(EDIT, new String(engine.find(tab(body, type, 0, EDIT), null, type).get(0).plain(),
                StandardCharsets.UTF_8));
        cfg = cfg.withAutoDecodePartial(true);
        assertNotNull(engine.decode(body, null, type, KEY, true));
    }

    @Test
    void cutStreamsAreReadOnly() {
        byte[] z = zlib(TEXT);
        byte[] g = gzip(TEXT);
        byte[][] bodies = {sub(z, 0, z.length - 4), sub(z, 0, z.length / 2), sub(g, 0, g.length - 8),
                sub(g, 0, g.length / 2), Bytes.concat(raw(1, 2, 3), sub(z, 0, z.length - 9)),
                b("{\"d\":\"" + b64(sub(z, 0, z.length / 3 * 2)) + "\"}")};
        for (byte[] body : bodies) {
            List<Segment> found = engine.find(body, null, null);
            assertEquals(1, found.size());
            assertTrue(found.get(0).cut());
            assertArrayEquals(sub(b(TEXT), 0, found.get(0).plain().length), found.get(0).plain());
            assertNull(decode(body));
            boolean refused = false;
            try {
                tab(body, null, 0, EDIT);
            } catch (IllegalStateException e) {
                refused = true;
            }
            assertTrue(refused);
        }
    }

    @Test
    void completeStreamWinsOverCut() {
        byte[] z = zlib(TEXT);
        String json = "{\"a\":\"" + b64(sub(z, 0, z.length - 6)) + "\",\"b\":\"" + b64(z) + "\"}";
        List<Segment> found = engine.find(b(json), null, null);
        assertEquals(1, found.size());
        assertFalse(found.get(0).cut());
    }

    @Test
    void tooBigIsReportedAsSuch() {
        byte[] body = Codec.compress(new byte[70 << 20], new Stream.Params(Format.ZLIB, 6, 7, null));
        assertNull(decode(body));
        assertEquals(1, warn.size());
        assertTrue(warn.get(0).contains("64MB") && !warn.get(0).contains("false candidates"), warn.get(0));
    }

    // ---------- 캐시 ----------
    @Test
    void cacheIsBoundedByBytes() {
        LruCache<byte[]> c = new LruCache<>(3, v -> v.length);
        for (int i = 0; i < 5; i++) {
            c.put("" + i, new byte[10], 25);
        }
        assertEquals(20, c.bytes());
        assertNull(c.get("2"));
        assertFalse(c.put("big", new byte[26], 25));
        assertNotNull(c.get("4"));
    }
}
