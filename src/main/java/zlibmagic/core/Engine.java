package zlibmagic.core;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.function.Supplier;

import static zlibmagic.core.Text.t;

/** Burp 와 무관한 디코딩/재압축 로직. 여러 스레드에서 함께 쓴다. */
public final class Engine {
    public static final String MARKER = "X-Zlib-Decoder";

    private static final int CACHE_ENTRIES = 1000;
    private static final int SAMPLE_KEYS = 500;
    private static final int SAMPLES_PER_KEY = 8;
    private static final int SAMPLE_PREFIX_MAX = 4096;
    private static final int GZ_HEADER_MAX = 256;
    private static final int NOTICE_KEYS = 2000;
    private static final Set<String> ENCODINGS = Set.of("gzip", "x-gzip", "deflate");

    private record Outer(byte[] prefix, byte[] suffix, byte[] outerPrefix, byte[] outerSuffix) {
        long size() {
            return (long) prefix.length + suffix.length + outerPrefix.length + outerSuffix.length;
        }
    }

    /** data 는 원본 압축 스트림. 텍스트로 감쌌으면 감싼 구간 전체 */
    private record Original(byte[] data, byte[] plainHash) {
    }

    /**
     * @param plain        평문 바디
     * @param marker       마커 헤더 값
     * @param dropEncoding Content-Encoding 헤더를 지워야 하는지
     */
    public record Decoded(byte[] plain, String marker, boolean dropEncoding, String describe) {
    }

    /**
     * @param body     서버로 보낼 바디
     * @param encoding 다시 붙일 Content-Encoding 값. 없으면 null
     * @param error    재압축하지 못한 이유. 성공하면 null (실패하면 body 는 받은 평문 그대로)
     */
    public record Encoded(byte[] body, String encoding, String error) {
    }

    private final Supplier<Config> config;
    private final Consumer<String> log;
    private final Consumer<String> warn;
    private final LruCache<Outer> outers = new LruCache<>(CACHE_ENTRIES, Outer::size);
    private final LruCache<Original> originals = new LruCache<>(CACHE_ENTRIES, o -> o.data.length);
    private final LruCache<List<LengthFields.Sample>> samples = new LruCache<>(SAMPLE_KEYS);
    private final LruCache<Boolean> endpoints = new LruCache<>(NOTICE_KEYS);
    private final LruCache<Boolean> noticed = new LruCache<>(NOTICE_KEYS);

    public Engine(Supplier<Config> config, Consumer<String> log, Consumer<String> warn) {
        this.config = config;
        this.log = log;
        this.warn = warn;
    }

    public Config config() {
        return config.get();
    }

    public void clear() {
        outers.clear();
        originals.clear();
        samples.clear();
        endpoints.clear();
        noticed.clear();
    }

    // ---------- 자동 디코딩 ----------
    /**
     * 바디를 평문으로 바꾼다. 바꾸지 않아야 하면 null.
     *
     * @param endpoint 같은 기능의 요청을 묶는 키 (host/path)
     */
    public Decoded decode(byte[] body, String encoding, String contentType, String endpoint, boolean request) {
        Config cfg = config.get();
        List<Segment> found = Finder.find(body, encoding, contentType, cfg, warn);
        if (found.isEmpty() || found.get(0).cut()) {
            return null;
        }
        if (request) {
            for (Segment s : found) {
                addSample(endpoint, s);
            }
        }
        Segment s = found.get(0);
        if (!s.coversBody(body, contentType) && !cfg.autoDecodePartial()) {
            if (noticed.get("partial|" + request + "|" + endpoint) == null) {
                noticed.put("partial|" + request + "|" + endpoint, true);
                log.accept(t((s.count() > 1 ? s.count() + " compressed items in the body"
                        : "Only part of the body is compressed")
                        + ", so it was not decoded automatically. View and edit it in the Zlib Decoded tab: ",
                        "압축 데이터가 " + (s.count() > 1 ? s.count() + "개" : "본문 일부")
                        + "라서 자동으로 바꾸지 않음. Zlib Decoded 탭에서 보고 고칠 수 있습니다: ") + endpoint);
            }
            return null;
        }
        if (request && !cfg.autoDecodeBinary() && s.binary()) {
            return null;
        }
        boolean drop = s.codec() == null && encoding != null
                && ENCODINGS.contains(encoding.trim().toLowerCase(Locale.ROOT));
        String marker = marker(body, s, drop ? encoding.trim() : null, request, cfg);
        if (marker == null) {
            warn.accept(t("Not decoded automatically (original kept), surrounding data exceeds the cache limit: ",
                    "앞뒤 데이터가 캐시 한도보다 커서 자동 디코딩 안 함 (원본 유지): ") + endpoint);
            return null;
        }
        if (request) {
            endpoints.put(endpoint, true);
        }
        return new Decoded(s.plain(), marker, drop, s.describe());
    }

    private static String newId() {
        return UUID.randomUUID().toString().replace("-", "").substring(0, 16);
    }

    private String marker(byte[] body, Segment s, String encoding, boolean keepOriginal, Config cfg) {
        Stream.Params p = s.stream().params();
        Marker m = new Marker().put("v", "3").put("fmt", p.format().id()).put("lvl", "" + p.level());
        if (p.win() < 7) {
            m.put("win", "" + p.win());
        }
        if (p.gzHeader() != null && p.gzHeader().length <= GZ_HEADER_MAX) {
            m.put("gh", p.gzHeader());
        }
        if (s.codec() != null) {
            m.put("enc", s.codec().id());
        }
        if (encoding != null) {
            m.put("ce", encoding);
        }
        if (keepOriginal) {
            String id = newId();
            byte[] raw = s.codec() == null ? s.rawStream() : Arrays.copyOfRange(body, s.start(), s.end());
            originals.put(id, new Original(raw, sha256(s.plain())), cfg.origCacheBytes());
            m.put("orig", id);
        }
        Outer o = new Outer(s.prefix(), s.suffix(), Arrays.copyOf(body, s.start()),
                Arrays.copyOfRange(body, s.end(), body.length));
        if (o.prefix.length > 0) {
            m.put("clen", "" + s.stream().len()).put("plen", "" + s.plain().length);
            List<Checksums.Field> sums = keepOriginal ? Checksums.find(o.prefix, s.rawStream(), s.plain()) : List.of();
            if (!sums.isEmpty()) {
                m.put("ck", Checksums.format(sums));
            }
        }
        if (o.size() * 4 / 3 <= cfg.inlineLimit()) {
            m.put("pre", o.prefix).put("suf", o.suffix);
            if (o.outerPrefix.length + o.outerSuffix.length > 0) {
                m.put("opre", o.outerPrefix).put("osuf", o.outerSuffix);
            }
        } else {
            String id = newId();
            if (!outers.put(id, o, cfg.prefixCacheBytes())) {
                return null;
            }
            m.put("id", id);
        }
        return m.format();
    }

    // ---------- 재압축 ----------
    public Encoded encode(byte[] plain, String markerValue, String endpoint) {
        try {
            Marker m = Marker.parse(markerValue);
            Format format = Format.of(m.get("fmt"));
            int level = m.getInt("lvl", 6);
            int win = m.getInt("win", 7);
            if (format == null || level < 1 || level > 9 || win < 0 || win > 7) {
                throw new Marker.Invalid("bad fmt/lvl/win");
            }
            Outer o;
            if (m.get("id") != null) {
                o = outers.get(m.get("id"));
                if (o == null) {
                    throw new Marker.Invalid("cache miss id=" + m.get("id")
                            + t(" (Burp restarted or cache entry expired)", " (Burp 재시작 또는 캐시 만료)"));
                }
            } else {
                o = new Outer(m.getBytes("pre"), m.getBytes("suf"), m.getBytes("opre"), m.getBytes("osuf"));
            }
            TextCodec codec = m.get("enc") == null ? null : TextCodec.of(m.get("enc"));
            Original orig = originals.get(m.get("orig"));
            boolean unchanged = orig != null && Arrays.equals(orig.plainHash, sha256(plain));
            byte[] gzHeader = m.get("gh") == null ? null : m.getBytes("gh");
            int clen = m.getInt("clen", -1);
            byte[] data;
            if (unchanged) {
                data = codec == null ? Bytes.concat(o.prefix, orig.data, o.suffix) : orig.data;
            } else {
                byte[] comp = Codec.compress(plain, new Stream.Params(format, level, win, gzHeader));
                byte[] pre = o.prefix;
                if (config.get().autoLengthFields() && clen >= 0) {
                    pre = LengthFields.update(new LengthFields.Sample(pre, clen, m.getInt("plen", -1), o.suffix.length),
                            comp.length, plain.length, samplesFor(endpoint, 0), log);
                    pre = Checksums.update(pre, Checksums.parse(m.get("ck"), pre.length), comp, plain, log);
                }
                data = Bytes.concat(pre, comp, o.suffix);
            }
            byte[] body = Bytes.concat(o.outerPrefix, codec == null || unchanged ? data : codec.encode(data),
                    o.outerSuffix);
            return new Encoded(body, m.get("ce"), null);
        } catch (Marker.Invalid | RuntimeException e) {
            return new Encoded(plain, null, e.getMessage() == null ? e.toString() : e.getMessage());
        }
    }

    // ---------- 탭 편집 ----------
    /** 바디에서 찾은 압축 데이터 전부 */
    public List<Segment> find(byte[] body, String encoding, String contentType) {
        return Finder.find(body, encoding, contentType, config.get(), null);
    }

    /** find 와 같지만 스레드를 인터럽트하면 중간에 멈춘다. 그때의 결과는 버려야 한다. */
    public List<Segment> search(byte[] body, String encoding, String contentType, Config cfg) {
        return Finder.find(body, encoding, contentType, cfg, null, () -> Thread.currentThread().isInterrupted());
    }

    /**
     * 탭에서 고친 평문들을 바디에 반영한다. 뒤쪽부터 고쳐서 앞쪽 데이터의 위치가 바뀌지 않게 한다.
     * 바디를 다시 탐색하지 않으므로, 고친 데이터를 압축하는 시간만 걸린다.
     *
     * @param found    같은 바디에서 이미 찾은 압축 데이터
     * @param edits    압축 데이터 순서 -> 새 평문
     * @param endpoint 길이 필드를 대조할 키. 응답이면 null
     */
    public byte[] applyEdits(byte[] body, List<Segment> found, String endpoint, NavigableMap<Integer, byte[]> edits) {
        byte[] out = body;
        Segment last = null;        // 바로 앞에서 고친 데이터
        byte[] inner = null;        // last 를 고친 뒤의 inner
        int tail = 0;               // 바디에서 last 뒤에 남는 길이
        for (Map.Entry<Integer, byte[]> e : edits.descendingMap().entrySet()) {
            int index = e.getKey();
            Segment s = found.get(index);
            if (s.cut()) {
                throw new IllegalStateException(t("truncated compressed data cannot be edited",
                        "끝이 잘린 압축 데이터는 고칠 수 없음"));
            }
            if (Arrays.equals(s.plain(), e.getValue())) {
                continue;
            }
            if (last != null && s.sameWrapper(last)) {
                s = s.within(inner, out.length - tail);
            } else {
                last = s;
                tail = out.length - s.end();
            }
            inner = s.rebuildInner(e.getValue(), config.get(),
                    endpoint == null ? List.of() : samplesFor(endpoint, index), log);
            out = s.wrap(out, inner);
        }
        return out;
    }

    // ---------- 길이 필드 대조 ----------
    private void addSample(String endpoint, Segment s) {
        LengthFields.Sample n = s.sample();
        if (n.prefix().length == 0 || n.prefix().length > SAMPLE_PREFIX_MAX) {
            return;
        }
        String key = endpoint + "#" + s.index();
        synchronized (samples) {
            List<LengthFields.Sample> list = new ArrayList<>(samplesFor(endpoint, s.index()));
            if (list.stream().noneMatch(n::same)) {
                list.add(n);
                int from = Math.max(0, list.size() - SAMPLES_PER_KEY);
                samples.put(key, List.copyOf(list.subList(from, list.size())));
            }
        }
    }

    private List<LengthFields.Sample> samplesFor(String endpoint, int index) {
        List<LengthFields.Sample> l = samples.get(endpoint + "#" + index);
        return l == null ? List.of() : l;
    }

    // ---------- 마커 없이 나가는 요청 ----------
    /** checkMissingMarker 로 확인할 곳인지. 평문으로 바꾼 적이 없는 곳이면 바디를 읽을 필요가 없다. */
    public boolean decodedBefore(String endpoint) {
        return config.get().warnMissingMarker() && endpoints.get(endpoint) != null;
    }

    /** 디코딩했던 곳으로 마커도 없고 압축도 풀리지 않는 바디가 나가면 한 번 경고한다. 요청은 막지 않는다. */
    public void checkMissingMarker(byte[] body, String encoding, String contentType, String endpoint, String tool) {
        Config cfg = config.get();
        if (body.length == 0 || !decodedBefore(endpoint)) {
            return;
        }
        boolean binary = Bytes.isBinary(body);
        String key = "missing|" + endpoint + "|" + tool + "|" + binary;
        if (noticed.get(key) != null
                || Finder.find(body, encoding, contentType, cfg, null).stream().anyMatch(s -> !s.cut())) {
            return;
        }
        noticed.put(key, true);
        String where = endpoint + " (" + tool + ")";
        if (binary) {
            warn.accept(t("Binary body that cannot be decompressed was sent without the " + MARKER + " header: " + where
                    + ". The compressed stream may be damaged. If you resent it from Repeater, check whether Burp's"
                    + " Character sets setting is fixed to UTF-8 (see Burp Repeater caveats in the README).",
                    "압축을 풀 수 없는 바이너리 바디가 " + MARKER + " 헤더 없이 전송됨: " + where
                    + ". 압축 스트림이 손상됐을 수 있습니다. Repeater에서 반복 전송했다면 Burp의 Character sets 설정이"
                    + " UTF-8 고정인지 확인하세요 (README의 Burp Repeater 주의 사항)."));
        } else {
            warn.accept(t("Plaintext body was sent without the " + MARKER + " header: " + where
                    + ". If you removed the marker, the server receives an uncompressed body.",
                    MARKER + " 헤더 없이 평문 바디가 전송됨: " + where
                    + ". 마커를 지웠다면 서버는 압축되지 않은 바디를 받습니다."));
        }
    }

    private static byte[] sha256(byte[] b) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(b);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
