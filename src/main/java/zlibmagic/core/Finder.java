package zlibmagic.core;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;

/** 바디에서 압축 데이터를 모두 찾는다. */
public final class Finder {
    private static final int MIN_BODY = 8;
    private static final int MAX_SEGMENTS = 64;

    private Finder() {
    }

    /**
     * @param encoding    Content-Encoding 헤더 값. 없으면 null
     * @param contentType Content-Type 헤더 값. 없으면 null
     */
    public static List<Segment> find(byte[] body, String encoding, String contentType, Config cfg,
                                     Consumer<String> warn) {
        List<Segment> out = new ArrayList<>();
        if (body.length < MIN_BODY) {
            return out;
        }
        Codec.Budget budget = new Codec.Budget(cfg.maxWasted());
        add(out, 0, body.length, null, body, Codec.scan(body, cfg, budget, warn));
        if (out.isEmpty() && cfg.rawDeflate() && encoding != null && encoding.trim().equalsIgnoreCase("deflate")) {
            Stream s = Codec.rawDeflate(body, cfg.maxDecoded(), budget);
            if (s != null) {
                add(out, 0, body.length, null, body, List.of(s));
            }
        }
        if (out.isEmpty() && cfg.textWrapped() && !Bytes.isBinary(body)) {
            findWrapped(out, body, contentType, cfg, budget, warn);
        }
        int n = out.size();
        List<Segment> numbered = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            Segment s = out.get(i);
            numbered.add(new Segment(i, n, s.start(), s.end(), s.codec(), s.inner(), s.before(), s.head(), s.stream()));
        }
        return numbered;
    }

    private static void findWrapped(List<Segment> out, byte[] body, String contentType, Config cfg,
                                    Codec.Budget budget, Consumer<String> warn) {
        boolean form = contentType != null
                && contentType.toLowerCase(Locale.ROOT).startsWith("application/x-www-form-urlencoded");
        long left = cfg.maxDecoded();
        TextCodec.Scanner scanner = new TextCodec.Scanner(body, form);
        TextCodec.Token t;
        while (out.size() < MAX_SEGMENTS && budget.left > 0 && left > 0 && (t = scanner.next()) != null) {
            TextCodec.Token first = scanner.firstLine(t);
            List<Stream> streams = first == null ? List.of() : streams(first.bytes(), left, cfg, budget, warn);
            if (streams.isEmpty()) {
                streams = streams(t.bytes(), left, cfg, budget, warn);
            } else {
                t = first;
                scanner.resumeAfter(first);
            }
            add(out, t.start(), t.end(), t.codec(), t.bytes(), streams);
            for (Stream s : streams) {
                left -= s.plain().length;
            }
        }
    }

    private static List<Stream> streams(byte[] data, long maxOut, Config cfg, Codec.Budget budget,
                                        Consumer<String> warn) {
        List<Stream> found = Codec.scan(data, cfg, budget, warn);
        if (found.isEmpty() && cfg.rawDeflate()) {
            Stream s = Codec.rawDeflate(data, maxOut, budget);
            if (s != null && isText(s.plain())) {
                return List.of(s);
            }
        }
        return found;
    }

    private static void add(List<Segment> out, int start, int end, TextCodec codec, byte[] inner,
                            List<Stream> streams) {
        int before = 0;
        for (Stream s : streams) {
            out.add(new Segment(0, 0, start, end, codec, inner, before, streams.get(0).off(), s));
            before = s.end();
        }
    }

    /** 체크섬이 없는 raw deflate 를 텍스트 안에서 찾을 때의 오탐 방지: 평문이 올바른 UTF-8 텍스트여야 한다. */
    private static boolean isText(byte[] b) {
        if (b.length < MIN_BODY || Bytes.isBinary(b)) {
            return false;
        }
        for (byte c : b) {
            if (c >= 0 && c < 0x20 && c != '\t' && c != '\r' && c != '\n') {
                return false;
            }
        }
        try {
            StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(b));
            return true;
        } catch (CharacterCodingException e) {
            return false;
        }
    }
}
