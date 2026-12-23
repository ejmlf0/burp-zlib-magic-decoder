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

    /** 넥사크로 SSV 인지. "SSV:utf-8" 이나 "SSV" 뒤에 레코드 구분자(RS)가 온다. */
    private static boolean isSsv(byte[] b) {
        return b.length > 3 && b[0] == 'S' && b[1] == 'S' && b[2] == 'V' && (b[3] == ':' || b[3] == 0x1E);
    }

    /** 텍스트에 나오지 않는 제어문자인지. SSV 의 구분자(RS, US)와 빈 값(ETX)은 텍스트로 본다. */
    private static boolean isControl(int c, boolean ssv) {
        return c >= 0 && c < 0x20 && c != '\t' && c != '\n' && c != '\r'
                && !(ssv && (c == 0x1E || c == 0x1F || c == 0x03));
    }

    /**
     * NUL 이 있거나 제어문자(탭/개행/SSV 구분자 제외) 비율이 높으면 바이너리.
     * 0x80 이상은 UTF-8 / EUC-KR / CP949 한글일 수 있으므로 텍스트로 본다.
     */
    public static boolean isBinary(byte[] b) {
        return isBinary(b, Math.min(b.length, BINARY_SAMPLE));
    }

    /** 앞부분만 텍스트이고 뒤에 바이너리가 이어지는 경우까지 본다. 텍스트로 고치면 깨지는지 판단할 때 쓴다. */
    static boolean isBinaryAnywhere(byte[] b) {
        return isBinary(b) || isBinary(b, b.length);
    }

    private static boolean isBinary(byte[] b, int n) {
        int ctrl = 0;
        boolean ssv = isSsv(b);
        for (int i = 0; i < n; i++) {
            int c = u8(b, i);
            if (c == 0) {
                return true;
            }
            if (isControl(c, ssv) || c == 0x7F) {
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
        boolean ssv = isSsv(b);
        for (byte c : b) {
            if (isControl(c, ssv)) {
                return false;
            }
        }
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder();
        return !decoder.decode(ByteBuffer.wrap(b), CharBuffer.allocate(b.length), !cut).isError();
    }
}
