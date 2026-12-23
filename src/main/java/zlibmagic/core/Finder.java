package zlibmagic.core;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/** 바디에서 압축 데이터를 모두 찾는다. */
public final class Finder {
    private static final int MIN_BODY = 8;
    private static final int MAX_SEGMENTS = 64;

    private Finder() {
    }

    /**
     * 끝까지 풀린 데이터가 하나도 없을 때만, 끝이 잘린 데이터를 하나 돌려준다.
     *
     * @param encoding    Content-Encoding 헤더 값. 없으면 null
     * @param contentType Content-Type 헤더 값. 없으면 null
     */
    public static List<Segment> find(byte[] body, String encoding, String contentType, Config cfg,
                                     Consumer<String> warn) {
        return find(body, encoding, contentType, cfg, warn, () -> false);
    }

    /** @param stop 참이 되면 텍스트 안을 찾는 것을 멈춘다. 그때의 결과는 버려야 한다 */
    static List<Segment> find(byte[] body, String encoding, String contentType, Config cfg, Consumer<String> warn,
                              BooleanSupplier stop) {
        if (body.length < MIN_BODY) {
            return new ArrayList<>();
        }
        try (Codec.Budget budget = new Codec.Budget(cfg.maxWasted())) {
            return find(body, encoding, contentType, cfg, budget, warn, stop);
        }
    }

    private static List<Segment> find(byte[] body, String encoding, String contentType, Config cfg,
                                      Codec.Budget budget, Consumer<String> warn, BooleanSupplier stop) {
        List<Segment> out = new ArrayList<>();
        add(out, 0, body.length, null, body, Codec.scan(body, cfg, budget, warn));
        List<Segment> cut = new ArrayList<>();
        addCut(cut, 0, body.length, null, body, budget);
        if (out.isEmpty() && cfg.rawDeflate() && encoding != null && encoding.trim().equalsIgnoreCase("deflate")) {
            Stream s = Codec.rawDeflate(body, cfg.maxDecoded(), budget);
            if (s != null) {
                add(out, 0, body.length, null, body, List.of(s));
            }
        }
        if (out.isEmpty() && cfg.textWrapped() && !Bytes.isBinary(body)) {
            findWrapped(out, cut, body, contentType, cfg, budget, warn, stop);
        }
        if (out.isEmpty()) {
            out = cut;
        }
        int n = out.size();
        List<Segment> numbered = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            Segment s = out.get(i);
            numbered.add(new Segment(i, n, s.start(), s.end(), s.codec(), s.inner(), s.before(), s.head(), s.stream()));
        }
        return numbered;
    }

    private static void findWrapped(List<Segment> out, List<Segment> cut, byte[] body, String contentType, Config cfg,
                                    Codec.Budget budget, Consumer<String> warn, BooleanSupplier stop) {
        boolean form = contentType != null
                && contentType.toLowerCase(Locale.ROOT).startsWith("application/x-www-form-urlencoded");
        long left = cfg.maxDecoded();
        TextCodec.Scanner scanner = new TextCodec.Scanner(body, form);
        TextCodec.Token t;
        while (out.size() < MAX_SEGMENTS && budget.left > 0 && left > 0 && !stop.getAsBoolean()
                && (t = scanner.next()) != null) {
            budget.cut = null;
            TextCodec.Token first = scanner.firstLine(t);
            List<Stream> streams = first == null ? List.of() : streams(first.bytes(), left, cfg, budget, warn);
            if (streams.isEmpty()) {
                streams = streams(t.bytes(), left, cfg, budget, warn);
            } else {
                t = first;
                scanner.resumeAfter(first);
            }
            if (streams.isEmpty()) {
                scanner.lookInside(t);
            }
            add(out, t.start(), t.end(), t.codec(), t.bytes(), streams);
            addCut(cut, t.start(), t.end(), t.codec(), t.bytes(), budget);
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
            if (s != null && s.plain().length >= MIN_BODY && Bytes.isText(s.plain(), false)) {
                return List.of(s);
            }
            if (s != null) {
                budget.left -= s.len() + (long) s.plain().length;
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

    private static void addCut(List<Segment> cut, int start, int end, TextCodec codec, byte[] inner,
                               Codec.Budget budget) {
        Stream s = budget.cut;
        if (cut.isEmpty() && s != null && !Codec.inFile(inner, 0, s)) {
            add(cut, start, end, codec, inner, List.of(s));
        }
    }
}
