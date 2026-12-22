package zlibmagic.core;

/**
 * 바이트 배열 안에서 찾은 압축 스트림 하나.
 *
 * @param params 다시 압축할 때 필요한 값
 * @param off    스트림 시작 위치
 * @param len    압축된 길이
 * @param plain  압축을 푼 내용
 * @param cut    끝이 잘려 앞부분만 풀렸는지. 다시 압축해도 원본을 되살릴 수 없으므로 보기만 한다
 */
record Stream(Params params, int off, int len, byte[] plain, boolean cut) {

    /**
     * @param level    Deflater 레벨
     * @param win      zlib CINFO (7 = 32KB). zlib 이 아니면 7
     * @param gzHeader 원본 gzip 헤더. gzip 이 아니면 null
     */
    record Params(Format format, int level, int win, byte[] gzHeader) {
    }

    int end() {
        return off + len;
    }
}
