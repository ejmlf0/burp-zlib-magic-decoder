package zlibmagic.core;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.StandardCharsets;

/** 바이트 배열 도우미 */
public final class Bytes {
    private static final int BINARY_SAMPLE = 4096;
    private static final double BINARY_RATIO = 0.05;

    private Bytes() {
    }

    public static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] p : parts) {
            out.writeBytes(p);
        }
        return out.toByteArray();
    }

    static int u8(byte[] b, int i) {
        return b[i] & 0xFF;
    }

    static long readUint(byte[] b, int pos, int size, boolean big) {
        long v = 0;
        for (int k = 0; k < size; k++) {
            v = (v << 8) | u8(b, big ? pos + k : pos + size - 1 - k);
        }
        return v;
    }

    static void writeUint(byte[] b, int pos, int size, boolean big, long v) {
        for (int k = 0; k < size; k++) {
            b[pos + k] = (byte) (v >> (8 * (big ? size - 1 - k : k)));
        }
    }

    /** b[from, to) 안에 needle 이 있는지 */
    static boolean contains(byte[] b, int from, int to, byte[] needle) {
        outer:
        for (int i = from; i + needle.length <= to; i++) {
            for (int k = 0; k < needle.length; k++) {
                if (b[i + k] != needle[k]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    /**
     * NUL 이 있거나 제어문자(탭/개행 제외) 비율이 높으면 바이너리.
     * 0x80 이상은 UTF-8 / EUC-KR / CP949 한글일 수 있으므로 텍스트로 본다.
     */
    public static boolean isBinary(byte[] b) {
        int n = Math.min(b.length, BINARY_SAMPLE);
        int ctrl = 0;
        for (int i = 0; i < n; i++) {
            int c = u8(b, i);
            if (c == 0) {
                return true;
            }
            if ((c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0x7F) {
                ctrl++;
            }
        }
        return n > 0 && (double) ctrl / n >= BINARY_RATIO;
    }

    /**
     * 제어문자가 없는 올바른 UTF-8 인지. 압축 데이터인지 확실하지 않을 때의 오탐 방지용이라 isBinary 보다 엄격하다.
     *
     * @param cut 끝이 글자 중간에서 잘렸을 수 있는지
     */
    static boolean isText(byte[] b, boolean cut) {
        for (byte c : b) {
            if (c >= 0 && c < 0x20 && c != '\t' && c != '\r' && c != '\n') {
                return false;
            }
        }
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder();
        return !decoder.decode(ByteBuffer.wrap(b), CharBuffer.allocate(b.length), !cut).isError();
    }
}
