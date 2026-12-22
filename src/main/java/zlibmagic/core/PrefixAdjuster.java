package zlibmagic.core;

/**
 * 솔루션별 확장 지점. 자동 갱신이 찾지 못하는 필드(체크섬, 문자열로 된 길이 등)를 직접 고치는 곳이다.
 * 길이 필드 자동 갱신이 끝난 prefix 가 들어오고, 반환한 값이 그대로 전송된다.
 *
 * <pre>
 * // 예: prefix 첫 4바이트가 압축 데이터의 CRC32(big-endian)인 경우
 * java.util.zip.CRC32 c = new java.util.zip.CRC32();
 * c.update(compressed);
 * byte[] p = prefix.clone();
 * java.nio.ByteBuffer.wrap(p).putInt(0, (int) c.getValue());
 * return p;
 * </pre>
 */
final class PrefixAdjuster {
    private PrefixAdjuster() {
    }

    static byte[] adjust(byte[] prefix, byte[] compressed, byte[] plain) {
        return prefix;
    }
}
