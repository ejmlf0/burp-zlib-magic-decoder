package zlibmagic.core;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;

/**
 * 바디에서 찾은 압축 데이터 하나.
 *
 * @param index  바디 안의 순서 (0부터)
 * @param count  바디 안의 전체 개수
 * @param start  감싼 데이터의 시작 위치. 감싸지 않았으면 0
 * @param end    감싼 데이터의 끝 위치. 감싸지 않았으면 바디 길이
 * @param codec  텍스트로 감싼 방식. 감싸지 않았으면 null
 * @param inner  감싼 것을 벗긴 데이터. 감싸지 않았으면 바디 전체
 * @param before inner 안에서 앞 스트림이 끝나는 위치. 첫 스트림이면 0
 * @param head   inner 안에서 첫 스트림이 시작하는 위치
 */
public record Segment(int index, int count, int start, int end, TextCodec codec, byte[] inner, int before, int head,
                      Stream stream) {

    public byte[] plain() {
        return stream.plain();
    }

    public boolean binary() {
        return Bytes.isBinaryAnywhere(stream.plain());
    }

    /** 끝이 잘려 앞부분만 풀렸는지. 고칠 수 없다. */
    public boolean cut() {
        return stream.cut();
    }

    /**
     * 압축 데이터 하나로 바디 전체를 설명할 수 있는지. 아니면 자동 디코딩할 때 가려지는 내용이 있다.
     * multipart 는 다른 폼 값이 함께 있으므로 항상 아니다.
     */
    boolean coversBody(byte[] body, String contentType) {
        boolean multipart = contentType != null
                && contentType.trim().toLowerCase(Locale.ROOT).startsWith("multipart/");
        return !multipart && count == 1 && (codec == null || (blank(body, 0, start) && blank(body, end, body.length)));
    }

    /** 공백과 따옴표만 있는지 */
    private static boolean blank(byte[] b, int from, int to) {
        for (int i = from; i < to; i++) {
            if (" \t\r\n\"'".indexOf(b[i]) < 0) {
                return false;
            }
        }
        return true;
    }

    public String describe() {
        String where = codec == null ? "offset " + stream.off()
                : codec.describe() + " offset " + start + (stream.off() > 0 ? "+" + stream.off() : "");
        return stream.params().format().id() + " | " + where + " | " + stream.len() + " -> " + stream.plain().length
                + " bytes";
    }

    byte[] prefix() {
        return Arrays.copyOfRange(inner, 0, stream.off());
    }

    byte[] suffix() {
        return Arrays.copyOfRange(inner, stream.end(), inner.length);
    }

    byte[] rawStream() {
        return Arrays.copyOfRange(inner, stream.off(), stream.end());
    }

    /** 이 스트림 바로 앞 구간의 길이 필드 대조용 기록 */
    LengthFields.Sample sample() {
        return new LengthFields.Sample(Arrays.copyOfRange(inner, before, stream.off()), stream.len(),
                stream.plain().length, inner.length - stream.end());
    }

    /** 같은 데이터를 감싼 것인지. 한 묶음 안에 스트림이 여러 개일 때 참이다. */
    boolean sameWrapper(Segment other) {
        return start == other.start && end == other.end && codec == other.codec;
    }

    /** 뒤쪽 스트림을 고친 뒤의 데이터로 바꾼 것. 이 스트림의 위치는 그대로다. */
    Segment within(byte[] newInner, int newEnd) {
        return new Segment(index, count, start, newEnd, codec, newInner, before, head, stream);
    }

    /** 평문을 바꿔 다시 압축한 바디 */
    byte[] rebuild(byte[] body, byte[] plain, Config cfg, List<LengthFields.Sample> samples, Consumer<String> log) {
        return wrap(body, rebuildInner(plain, cfg, samples, log));
    }

    /** 바디에서 이 데이터가 있던 자리를 data 로 바꾼다. */
    byte[] wrap(byte[] body, byte[] data) {
        return Bytes.concat(Arrays.copyOf(body, start), codec == null ? data : codec.encode(data),
                Arrays.copyOfRange(body, end, body.length));
    }

    /** 평문을 바꿔 다시 압축한 inner */
    byte[] rebuildInner(byte[] plain, Config cfg, List<LengthFields.Sample> samples, Consumer<String> log) {
        byte[] comp = Codec.compress(plain, stream.params());
        byte[] pre = prefix();
        if (cfg.autoLengthFields()) {
            if (before > 0) {
                // 앞쪽에 다른 스트림이 있으면, 맨 앞 구간에는 전체 길이 필드만 있을 수 있다
                int covered = stream.end() - head;
                byte[] top = LengthFields.update(new LengthFields.Sample(Arrays.copyOf(inner, head), covered, -1,
                        inner.length - stream.end()), covered - stream.len() + comp.length, -1, List.of(), log);
                System.arraycopy(top, 0, pre, 0, top.length);
            }
            LengthFields.Sample old = sample();
            byte[] near = LengthFields.update(old, comp.length, plain.length, samples, log);
            near = Checksums.update(near, Checksums.find(old.prefix(), rawStream(), stream.plain()), comp, plain, log);
            System.arraycopy(near, 0, pre, before, near.length);
        }
        return Bytes.concat(pre, comp, suffix());
    }
}
