package zlibmagic.core;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Consumer;
import java.util.zip.CRC32;
import java.util.zip.DataFormatException;
import java.util.zip.Deflater;
import java.util.zip.Inflater;

import static zlibmagic.core.Text.t;

/** 압축 스트림 탐색, 해제, 재압축 */
final class Codec {
    private static final int MIN_STREAM = 8;
    private static final int MIN_CUT = 16;
    private static final int MAX_STREAMS = 64;
    private static final int[] FLEVEL_TO_LEVEL = {1, 5, 6, 9};
    private static final byte[] DEFAULT_GZ_HEADER = {0x1F, (byte) 0x8B, 8, 0, 0, 0, 0, 0, 0, (byte) 0xFF};

    /** 파일 안의 스트림은 풀지 않는다. 다시 압축하면 파일 안의 길이/CRC 필드와 맞지 않게 된다. */
    private static final byte[][] FILE_SIGNATURES = {
            {(byte) 0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'},
            "%PDF-".getBytes(StandardCharsets.ISO_8859_1)};

    private Codec() {
    }

    /** 바디 하나를 탐색하면서 실패한 후보에 쓴 총량(입력 + 출력)의 한도와, 실패한 후보에서 알게 된 것 */
    static final class Budget implements AutoCloseable {
        private final byte[] buf = new byte[16384];
        private final Inflater[] inflaters = new Inflater[2];
        long left;
        boolean tooBig;     // 압축 해제 한도를 넘은 후보가 있었는지
        Stream cut;         // 끝이 잘린 첫 후보

        Budget(long limit) {
            left = limit;
        }

        /** 후보마다 새로 만들면 느려서 다시 쓴다. */
        private Inflater inflater(boolean nowrap) {
            int k = nowrap ? 1 : 0;
            if (inflaters[k] == null) {
                inflaters[k] = new Inflater(nowrap);
            } else {
                inflaters[k].reset();
            }
            return inflaters[k];
        }

        @Override
        public void close() {
            for (Inflater inf : inflaters) {
                if (inf != null) {
                    inf.end();
                }
            }
        }
    }

    private record Inflated(byte[] plain, int consumed, boolean cut) {
    }

    /** 데이터가 끝날 때까지 오류가 없었으면 cut 으로 돌려준다. 그 밖의 실패는 null */
    private static Inflated inflate(byte[] data, int off, boolean nowrap, long maxOut, Budget budget) {
        Inflater inf = budget.inflater(nowrap);
        try {
            inf.setInput(data, off, data.length - off);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = budget.buf;
            while (!inf.finished()) {
                int n = inf.inflate(buf);
                out.write(buf, 0, n);
                if (n == 0 && !inf.finished() && (inf.needsInput() || inf.needsDictionary())) {
                    budget.left -= cost(inf);
                    return inf.needsDictionary() ? null
                            : new Inflated(out.toByteArray(), (int) inf.getBytesRead(), true);
                }
                if (out.size() > maxOut) {
                    budget.tooBig = true;
                    budget.left -= cost(inf);
                    return null;
                }
            }
            return new Inflated(out.toByteArray(), (int) inf.getBytesRead(), false);
        } catch (DataFormatException e) {
            budget.left -= cost(inf);
            return null;
        }
    }

    private static long cost(Inflater inf) {
        return inf.getBytesRead() + inf.getBytesWritten();
    }

    private static Stream tryZlib(byte[] d, int i, long maxOut, Budget budget) {
        if (i + MIN_STREAM > d.length) {
            return null;
        }
        int cmf = Bytes.u8(d, i);
        int flg = Bytes.u8(d, i + 1);
        if ((cmf & 0x0F) != 8 || (cmf >> 4) > 7 || ((cmf << 8) | flg) % 31 != 0 || (flg & 0x20) != 0) {
            return null;
        }
        Inflated r = inflate(d, i, false, maxOut, budget);      // Adler-32 검증 포함
        if (r == null) {
            return null;
        }
        Stream s = new Stream(new Stream.Params(Format.ZLIB, FLEVEL_TO_LEVEL[flg >> 6], cmf >> 4, null),
                i, r.consumed, r.plain, r.cut);
        if (!r.cut) {
            return s;
        }
        // 2바이트 헤더만으로는 우연일 수 있으므로 텍스트일 때만 인정한다
        if (budget.cut == null && r.plain.length >= MIN_CUT && Bytes.isText(r.plain, true)) {
            budget.cut = s;
        }
        return null;
    }

    /** gzip 헤더 끝 위치. 올바르지 않으면 -1 */
    private static int gzipHeaderEnd(byte[] d, int i) {
        int n = d.length;
        if (i + 18 > n || Bytes.u8(d, i) != 0x1F || Bytes.u8(d, i + 1) != 0x8B || d[i + 2] != 8) {
            return -1;
        }
        int flg = Bytes.u8(d, i + 3);
        if ((flg & 0xE0) != 0) {
            return -1;
        }
        int pos = i + 10;
        if ((flg & 0x04) != 0) {
            pos += 2 + (int) Bytes.readUint(d, pos, 2, false);
        }
        for (int bit : new int[]{0x08, 0x10}) {     // FNAME, FCOMMENT
            if ((flg & bit) != 0) {
                while (pos < n && d[pos] != 0) {
                    pos++;
                }
                pos++;
            }
        }
        if ((flg & 0x02) != 0) {
            pos += 2;
        }
        return pos < n ? pos : -1;
    }

    /** 바로 이어지는 gzip 멤버는 표준대로 하나의 내용으로 합친다. */
    private static Stream tryGzip(byte[] d, int i, long maxOut, Budget budget) {
        ByteArrayOutputStream plain = new ByteArrayOutputStream();
        int pos = i;
        byte[] header = null;
        while (true) {
            int start = gzipHeaderEnd(d, pos);
            if (start < 0) {
                break;
            }
            Inflated r = inflate(d, start, true, maxOut - plain.size(), budget);
            if (r == null || start + r.consumed + 8 > d.length) {
                if (r != null && header == null && budget.cut == null && r.plain.length > 0) {
                    header = Arrays.copyOfRange(d, i, start);
                    budget.cut = new Stream(new Stream.Params(Format.GZIP, gzipLevel(header), 7, header), i,
                            d.length - i, r.plain, true);
                    return null;
                }
                break;
            }
            CRC32 crc = new CRC32();
            crc.update(r.plain);
            if (crc.getValue() != Bytes.readUint(d, start + r.consumed, 4, false)) {
                budget.left -= r.consumed + (long) r.plain.length;
                break;
            }
            if (header == null) {
                header = Arrays.copyOfRange(d, i, start);
            }
            plain.writeBytes(r.plain);
            pos = start + r.consumed + 8;
        }
        if (header == null) {
            return null;
        }
        return new Stream(new Stream.Params(Format.GZIP, gzipLevel(header), 7, header), i, pos - i, plain.toByteArray(),
                false);
    }

    private static int gzipLevel(byte[] header) {
        return switch (header[8]) {     // XFL
            case 2 -> 9;
            case 4 -> 1;
            default -> 6;
        };
    }

    /** 첫 블록 헤더가 올바른지. 아닌 데이터를 풀어 보지 않고 걸러낸다. */
    private static boolean deflateStarts(byte[] d) {
        return switch ((d[0] >> 1) & 3) {
            case 0 -> Bytes.readUint(d, 1, 2, false) == (Bytes.readUint(d, 3, 2, false) ^ 0xFFFF);
            case 1 -> true;
            case 2 -> (Bytes.u8(d, 0) >> 3) <= 29 && (d[1] & 0x1F) <= 29;      // HLIT, HDIST
            default -> false;
        };
    }

    /** 헤더도 체크섬도 없으므로 데이터 전체가 정확히 한 스트림일 때만 인정한다. */
    static Stream rawDeflate(byte[] d, long maxOut, Budget budget) {
        if (d.length < MIN_STREAM || !deflateStarts(d)) {
            return null;
        }
        Inflated r = inflate(d, 0, true, maxOut, budget);
        if (r == null || r.cut) {
            return null;
        }
        if (r.consumed != d.length || r.plain.length == 0) {
            budget.left -= r.consumed + (long) r.plain.length;
            return null;
        }
        return new Stream(new Stream.Params(Format.DEFLATE, 6, 7, null), 0, d.length, r.plain, false);
    }

    /**
     * 데이터 안의 zlib/gzip 스트림을 앞에서부터 모두 찾는다.
     * 첫 스트림은 앞 scanLimit 바이트, 다음 스트림은 앞 스트림 끝에서 scanLimit 바이트 안에서 찾는다.
     */
    static List<Stream> scan(byte[] d, Config cfg, Budget budget, Consumer<String> warn) {
        List<Stream> found = new ArrayList<>();
        int from = 0;
        long out = cfg.maxDecoded();
        while (found.size() < MAX_STREAMS) {
            Stream s = null;
            int end = (int) Math.min(d.length, (long) from + cfg.scanLimit());
            for (int i = from; i < end && s == null; i++) {
                if (budget.left <= 0) {
                    if (found.isEmpty() && warn != null) {
                        warn.accept(budget.tooBig ? tooBig(cfg)
                                : t("Search stopped: too much data was spent on false candidates (offset " + i + ")",
                                "압축 스트림 탐색 중단: 가짜 후보를 푸는 데 쓴 총량이 한도를 넘음 (offset " + i + ")"));
                    }
                    return found;
                }
                int b = Bytes.u8(d, i);
                if ((b & 0x0F) == 8) {
                    s = tryZlib(d, i, out, budget);
                } else if (b == 0x1F && cfg.gzip()) {
                    s = tryGzip(d, i, out, budget);
                }
            }
            if (s == null) {
                if (found.isEmpty() && budget.tooBig && warn != null) {
                    warn.accept(tooBig(cfg));
                }
                return found;
            }
            if (inFile(d, from, s)) {
                return found;
            }
            found.add(s);
            out -= s.plain().length;
            from = s.end();
        }
        return found;
    }

    /** 스트림 앞에 PNG / PDF 파일이 시작되는지 */
    static boolean inFile(byte[] d, int from, Stream s) {
        for (byte[] sig : FILE_SIGNATURES) {
            if (Bytes.contains(d, from, s.off(), sig)) {
                return true;
            }
        }
        return false;
    }

    private static String tooBig(Config cfg) {
        return t("Not decompressed: the result exceeds the limit (" + cfg.maxDecoded() / Config.MB
                + "MB). Raise the decompression limit in the settings if needed",
                "압축을 푼 크기가 한도(" + cfg.maxDecoded() / Config.MB
                + "MB)를 넘어 풀지 않음. 필요하면 설정의 압축 해제 한도를 늘리세요");
    }

    static byte[] compress(byte[] plain, Stream.Params p) {
        switch (p.format()) {
            case ZLIB:
                byte[] z = deflate(plain, p.level(), p.win(), false);
                if (p.win() < 7) {
                    int cmf = (p.win() << 4) | 8;
                    int flg = Bytes.u8(z, 1) & 0xC0;
                    flg += (31 - ((cmf << 8) | flg) % 31) % 31;
                    z[0] = (byte) cmf;
                    z[1] = (byte) flg;
                }
                return z;
            case GZIP:
                byte[] tail = new byte[8];
                CRC32 crc = new CRC32();
                crc.update(plain);
                Bytes.writeUint(tail, 0, 4, false, crc.getValue());
                Bytes.writeUint(tail, 4, 4, false, plain.length);
                return Bytes.concat(p.gzHeader() == null ? DEFAULT_GZ_HEADER : p.gzHeader(),
                        deflate(plain, p.level(), 7, true), tail);
            default:
                return deflate(plain, p.level(), 7, true);
        }
    }

    /**
     * Deflater 는 32KB 윈도우만 지원한다. 원본 윈도우가 더 작으면 윈도우 크기마다 FULL_FLUSH 로
     * 사전을 비워 참조 거리를 제한한다.
     */
    private static byte[] deflate(byte[] plain, int level, int win, boolean nowrap) {
        Deflater d = new Deflater(level, nowrap);
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int pos = 0;
            if (win < 7) {
                int step = 1 << (win + 8);
                while (plain.length - pos > step) {
                    d.setInput(plain, pos, step);
                    pos += step;
                    int k;
                    do {
                        k = d.deflate(buf, 0, buf.length, Deflater.FULL_FLUSH);
                        out.write(buf, 0, k);
                    } while (k == buf.length);
                }
            }
            d.setInput(plain, pos, plain.length - pos);
            d.finish();
            while (!d.finished()) {
                out.write(buf, 0, d.deflate(buf));
            }
            return out.toByteArray();
        } finally {
            d.end();
        }
    }
}
