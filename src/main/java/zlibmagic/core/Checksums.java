package zlibmagic.core;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import java.util.zip.Adler32;
import java.util.zip.CRC32;
import java.util.zip.Checksum;

import static zlibmagic.core.Text.t;

/**
 * prefix 안에서 압축 데이터나 평문의 CRC-32, Adler-32 와 값이 같은 4바이트 필드를 찾아, 다시 압축한 뒤의 값으로 바꾼다.
 * 32비트가 모두 같아야 하므로 길이 필드와 달리 다른 요청과 대조하지 않는다. 다만 짧은 데이터의 Adler-32 와
 * 빈 데이터의 CRC-32 는 0, 0x00010001 처럼 흔한 값이라 찾지 않는다.
 */
final class Checksums {
    private static final int SIZE = 4;
    private static final int ADLER_MIN = 8;
    /** 프레임 헤더는 스트림 바로 앞에 있으므로 그 앞쪽은 보지 않는다 */
    private static final int RANGE = 4096;

    private Checksums() {
    }

    /**
     * @param pos   prefix 안의 위치
     * @param crc   CRC-32 면 참, Adler-32 면 거짓
     * @param plain 평문의 체크섬이면 참, 압축 데이터의 체크섬이면 거짓
     */
    record Field(int pos, boolean crc, boolean plain, boolean big) {
        private String code() {
            return (crc ? "c" : "a") + (plain ? "p" : "z") + (big ? "b" : "l") + pos;
        }

        private String describe() {
            return "offset " + pos + ", " + (crc ? "CRC-32" : "Adler-32") + (big ? " big-endian, " : " little-endian, ")
                    + (plain ? t("of the plaintext", "평문") : t("of the compressed data", "압축 데이터"));
        }
    }

    static List<Field> find(byte[] prefix, byte[] compressed, byte[] plain) {
        List<Field> found = new ArrayList<>();
        if (prefix.length < SIZE) {
            return found;
        }
        for (boolean ofPlain : new boolean[]{false, true}) {
            for (boolean crc : new boolean[]{true, false}) {
                byte[] data = ofPlain ? plain : compressed;
                if (data.length < (crc ? 1 : ADLER_MIN)) {
                    continue;
                }
                long want = value(crc, data);
                for (int pos = Math.max(0, prefix.length - RANGE); pos + SIZE <= prefix.length; pos++) {
                    for (boolean big : new boolean[]{true, false}) {
                        if (Bytes.readUint(prefix, pos, SIZE, big) == want) {
                            found.add(new Field(pos, crc, ofPlain, big));
                            break;      // 뒤집어도 같은 값이면 한 번만
                        }
                    }
                }
            }
        }
        return found;
    }

    static byte[] update(byte[] prefix, List<Field> fields, byte[] compressed, byte[] plain, Consumer<String> log) {
        if (fields.isEmpty()) {
            return prefix;
        }
        byte[] out = prefix.clone();
        for (Field f : fields) {
            long after = value(f.crc, f.plain ? plain : compressed);
            Bytes.writeUint(out, f.pos, SIZE, f.big, after);
            log.accept(t("Checksum updated: ", "체크섬 갱신: ") + String.format("%08x", after) + " (" + f.describe() + ")");
        }
        return out;
    }

    private static long value(boolean crc, byte[] data) {
        Checksum c = crc ? new CRC32() : new Adler32();
        c.update(data, 0, data.length);
        return c.getValue();
    }

    // ---------- 마커에 적는 형식 ----------
    static String format(List<Field> fields) {
        return String.join(",", fields.stream().map(Field::code).toList());
    }

    /** @param length 필드가 들어 있어야 하는 prefix 의 길이 */
    static List<Field> parse(String s, int length) throws Marker.Invalid {
        List<Field> fields = new ArrayList<>();
        if (s == null) {
            return fields;
        }
        for (String f : s.split(",")) {
            if (!f.matches("[ca][zp][bl][0-9]{1,9}") || Integer.parseInt(f.substring(3)) > length - SIZE) {
                throw new Marker.Invalid("bad ck");
            }
            fields.add(new Field(Integer.parseInt(f.substring(3)), f.charAt(0) == 'c', f.charAt(1) == 'p',
                    f.charAt(2) == 'b'));
        }
        return fields;
    }
}
