package zlibmagic.core;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

/**
 * 압축 데이터를 텍스트로 감싼 방식. 원본의 표기 방식을 기억했다가 같은 방식으로 다시 감싼다.
 *
 * @param urlSafe  Base64 에서 -_ 를 쓰는지
 * @param padding  Base64 끝에 = 를 붙이는지
 * @param escape   퍼센트 인코딩을 겹친 횟수. 1 이면 %XX, 2 면 %25XX. Base64 에서는 + / = 와 줄바꿈에만, HEX 와 ARRAY 에서는
 *                 구분자에만 쓰고, 쓰지 않으면 0
 * @param lower    HEX 와 %XX 에 소문자를 쓰는지
 * @param plus     퍼센트 인코딩에서 공백을 + 로 쓰는지
 * @param lineLen  Base64 한 줄 길이. 줄바꿈이 없으면 0
 * @param newline  줄바꿈 표기. 0 없음, 1 CRLF, 2 LF, 3 이스케이프된 \r\n, 4 이스케이프된 \n
 * @param trailing 마지막 줄 뒤에도 줄바꿈이 있는지
 * @param sep      HEX 의 바이트 사이 구분자(: - 공백). 없으면 0. ARRAY 는 쉼표 뒤에 공백이 있으면 공백, 없으면 0
 * @param signed   ARRAY 에서 0x80 이상을 음수로 쓰는지 (자바 byte)
 */
record TextCodec(Kind kind, boolean urlSafe, boolean padding, int escape, boolean lower, boolean plus,
                 int lineLen, int newline, boolean trailing, char sep, boolean signed) {

    /** ARRAY 는 [31, -117, 8] 처럼 숫자로 늘어놓은 바이트 배열에서 대괄호를 뺀 안쪽 */
    enum Kind {BASE64, HEX, PERCENT, ARRAY}

    private static final String[] NEWLINES = {"", "\r\n", "\n", "\\r\\n", "\\n"};
    private static final int MIN_TOKEN = 12;
    private static final int MIN_LINE = 60;
    private static final int MAX_ESCAPE = 3;
    private static final int MIN_ITEMS = 8;
    /** 퍼센트 인코딩에서 그대로 두는 글자 가운데 Base64 에 없는 것 */
    private static final String PERCENT_TEXT = ".~!*'()";
    private static final boolean[] B64 = new boolean[0x80];
    private static final String KINDS = "bhpa";
    private static final String SEPS = ":- ";
    private static final String SEP_FLAGS = "cmw";

    static {
        for (int c = 0; c < B64.length; c++) {
            B64[c] = isAlnum(c) || "+/-_".indexOf(c) >= 0;
        }
    }

    TextCodec(Kind kind, boolean urlSafe, boolean padding, int escape, boolean lower, boolean plus,
              int lineLen, int newline, boolean trailing) {
        this(kind, urlSafe, padding, escape, lower, plus, lineLen, newline, trailing, (char) 0, false);
    }

    private static TextCodec hex(boolean lower, int escape, char sep) {
        return new TextCodec(Kind.HEX, false, false, escape, lower, false, 0, 0, false, sep, false);
    }

    private static TextCodec array(int escape, boolean lower, boolean plus, char sep, boolean signed) {
        return new TextCodec(Kind.ARRAY, false, false, escape, lower, plus, 0, 0, false, sep, signed);
    }

    /** 바디 안에서 감싼 데이터로 보이는 구간. bytes 는 감싼 것을 벗긴 내용. 감싼 데이터가 아니면 codec 이 null */
    record Token(int start, int end, TextCodec codec, byte[] bytes) {
    }

    String describe() {
        return switch (kind) {
            case HEX -> "url+".repeat(escape) + "hex";
            case ARRAY -> "url+".repeat(escape) + "bytes";
            case PERCENT -> "url" + "+url".repeat(escape - 1);
            case BASE64 -> "url+".repeat(escape) + (urlSafe ? "base64url" : "base64");
        };
    }

    // ---------- 마커에 넣는 표기 ----------
    String id() {
        return KINDS.charAt(kind.ordinal()) + (urlSafe ? "u" : "") + (padding ? "d" : "")
                + "e".repeat(kind == Kind.PERCENT ? escape - 1 : escape) + (lower ? "l" : "")
                + (plus ? "s" : "") + (trailing ? "t" : "") + (signed ? "g" : "")
                + (sep == 0 ? "" : SEP_FLAGS.charAt(SEPS.indexOf(sep)))
                + (newline > 0 ? newline + "." + lineLen : "");
    }

    static TextCodec of(String id) {
        int kind = id.isEmpty() ? -1 : KINDS.indexOf(id.charAt(0));
        if (kind < 0) {
            throw new IllegalArgumentException("unknown enc=" + id);
        }
        int digits = 1;
        while (digits < id.length() && !Character.isDigit(id.charAt(digits))) {
            digits++;
        }
        String flags = id.substring(1, digits);
        int newline = 0;
        int lineLen = 0;
        if (digits < id.length()) {
            newline = id.charAt(digits) - '0';
            lineLen = Integer.parseInt(id.substring(digits + 2));
            if (newline < 1 || newline >= NEWLINES.length || lineLen < 1) {
                throw new IllegalArgumentException("bad enc=" + id);
            }
        }
        int escape = (int) flags.chars().filter(c -> c == 'e').count() + (kind == Kind.PERCENT.ordinal() ? 1 : 0);
        if (escape > MAX_ESCAPE) {
            throw new IllegalArgumentException("bad enc=" + id);
        }
        char sep = 0;
        for (int i = 0; i < SEPS.length(); i++) {
            if (flags.indexOf(SEP_FLAGS.charAt(i)) >= 0) {
                sep = SEPS.charAt(i);
            }
        }
        return new TextCodec(Kind.values()[kind], flags.contains("u"), flags.contains("d"), escape,
                flags.contains("l"), flags.contains("s"), lineLen, newline, flags.contains("t"), sep, flags.contains("g"));
    }

    // ---------- 감싸기 ----------
    byte[] encode(byte[] data) {
        StringBuilder sb = new StringBuilder();
        switch (kind) {
            case HEX -> {
                String between = sep == 0 ? "" : separator(sep);
                for (byte b : data) {
                    if (sb.length() > 0) {
                        sb.append(between);
                    }
                    hex(sb, b & 0xFF);
                }
            }
            case ARRAY -> {
                String between = separator(',') + (sep == 0 ? "" : plus ? "+" : separator(sep));
                for (byte b : data) {
                    if (sb.length() > 0) {
                        sb.append(between);
                    }
                    sb.append(signed ? b : b & 0xFF);
                }
            }
            case PERCENT -> {
                for (byte b : data) {
                    char c = (char) (b & 0xFF);
                    if (c < 0x80 && (Character.isLetterOrDigit(c) || "-_.~".indexOf(c) >= 0)) {
                        sb.append(c);
                    } else if (c == ' ' && plus) {
                        // 한 번 더 인코딩하면 + 도 %2B 가 된다
                        sb.append(escape == 1 ? "+" : "%" + "25".repeat(escape - 2) + (lower ? "2b" : "2B"));
                    } else {
                        percent(sb, c);
                    }
                }
            }
            case BASE64 -> {
                Base64.Encoder enc = urlSafe ? Base64.getUrlEncoder() : Base64.getEncoder();
                String s = (padding ? enc : enc.withoutPadding()).encodeToString(data);
                StringBuilder lines = new StringBuilder();
                if (lineLen == 0) {
                    lines.append(s);
                } else {
                    for (int i = 0; i < s.length(); i += lineLen) {
                        if (i > 0) {
                            lines.append(NEWLINES[newline]);
                        }
                        lines.append(s, i, Math.min(s.length(), i + lineLen));
                    }
                    if (trailing) {
                        lines.append(NEWLINES[newline]);
                    }
                }
                if (escape == 0) {
                    sb = lines;
                } else {
                    for (int i = 0; i < lines.length(); i++) {
                        char c = lines.charAt(i);
                        if ("+/=\r\n".indexOf(c) >= 0) {
                            percent(sb, c);
                        } else {
                            sb.append(c);
                        }
                    }
                }
            }
        }
        return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
    }

    /** 바이트 사이의 글자. HEX 의 lower 는 바이트의 대소문자이므로 구분자는 보통 쓰는 대문자(%3A)로 한다. */
    private String separator(char c) {
        if (escape == 0) {
            return "" + c;
        }
        String s = "%" + "25".repeat(escape - 1) + String.format("%02X", (int) c);
        return lower && kind == Kind.ARRAY ? s.toLowerCase(Locale.ROOT) : s;
    }

    private void percent(StringBuilder sb, char c) {
        hex(sb.append('%').append("25".repeat(escape - 1)), c);
    }

    private void hex(StringBuilder sb, int b) {
        String digits = lower ? "0123456789abcdef" : "0123456789ABCDEF";
        sb.append(digits.charAt(b >> 4)).append(digits.charAt(b & 0xF));
    }

    // ---------- 찾기 ----------
    /** 바디에서 Base64 / HEX / 퍼센트 인코딩으로 감싼 것처럼 보이는 구간을 앞에서부터 하나씩 찾는다. */
    static final class Scanner {
        private final byte[] body;
        private final boolean form;
        private int pos;
        private int noPercent;      // 여기까지는 압축 데이터를 퍼센트 인코딩한 구간이 아님

        /** @param form 폼 바디인지. 폼에서는 + / = 를 이스케이프해서 다시 감싼다 */
        Scanner(byte[] body, boolean form) {
            this.body = body;
            this.form = form;
        }

        /** 다음 구간. 없으면 null */
        Token next() {
            while (pos < body.length) {
                int run = plainRun(body, pos);
                if (run > pos && run - pos < MIN_TOKEN && !continuesToken(run) && !separatedHexStarts(body, pos)) {
                    pos = run;      // 일반 텍스트의 낱말. 대부분이 여기서 끝난다
                    continue;
                }
                Token list = arrayToken(body, pos);
                if (list == null) {
                    list = separatedHexToken(body, pos);
                }
                if (list != null) {
                    pos = list.end;
                    return list;
                }
                int skip = skip();
                if (skip > 0) {
                    pos += skip;
                    continue;
                }
                Token t = pos < noPercent ? null : percentToken(body, pos);
                if (t != null && t.codec == null) {
                    noPercent = t.end;
                    if (t.end > pos) {
                        continue;       // 여기서 시작하는 구간인지 다시 본다
                    }
                    t = null;
                }
                if (t == null) {
                    t = base64Token(body, pos, form, true);
                }
                pos = Math.max(t.end, pos + 1);
                if (t.codec != null) {
                    return t;
                }
            }
            return null;
        }

        /**
         * 여러 줄을 이어 붙인 구간이면 첫 줄만 따로 본 구간. 아니면 null.
         * 한 줄로 끝나는 데이터 뒤에 다른 내용이 이어진 것일 수 있어서, 첫 줄만으로 풀리면 그쪽이 맞다.
         */
        Token firstLine(Token t) {
            if (t.codec.newline == 0) {
                return null;
            }
            Token first = base64Token(body, t.start, form, false);
            return first.codec == null ? null : first;
        }

        /** 구간 하나를 쓴 뒤 이어서 찾을 위치를 그 끝으로 되돌린다. */
        void resumeAfter(Token t) {
            pos = t.end;
        }

        /** 퍼센트 인코딩으로 풀리지 않은 구간이면, 그 안의 Base64 / HEX 를 찾도록 처음으로 되돌린다. */
        void lookInside(Token t) {
            if (t.codec.kind == Kind.PERCENT) {
                pos = t.start;
                noPercent = t.end;
            }
        }

        /**
         * 짧은 낱말 뒤의 글자 때문에 감싼 데이터가 더 길어질 수 있는지. 퍼센트 인코딩한 구간은 다른 기호로도
         * 이어지므로, 그 구간이 아닌 것을 아는 곳에서만 낱말로 끝난 것으로 본다.
         */
        private boolean continuesToken(int i) {
            if (i == body.length) {
                return false;
            }
            int c = Bytes.u8(body, i);
            if (c == '\\') {
                int v = escape(body, i)[0];
                return isB64(v) || v == '=';
            }
            return c == '%' || c == '=' || (i >= noPercent && PERCENT_TEXT.indexOf(c) >= 0);
        }

        /** 감싼 데이터의 일부가 아닌 글자나 이스케이프의 길이. 데이터가 시작할 수 있는 위치면 0 */
        private int skip() {
            int c = Bytes.u8(body, pos);
            if (c == '%') {
                int depth = percentDepth(body, pos);
                int v = percent(body, pos, depth);
                return v < 0 ? 1 : isB64(v) || pos >= noPercent ? 0 : 1 + 2 * depth;
            }
            if (c != '\\') {
                return isB64(c) ? 0 : 1;
            }
            int[] e = escape(body, pos);
            return e[0] >= 0 && isB64(e[0]) ? 0 : e[1];
        }
    }

    private static boolean isBinary(int c) {
        return c >= 0x80 || (c < 0x20 && c != '\r' && c != '\n' && c != '\t');
    }

    /** pos 의 백슬래시 이스케이프를 {나타내는 글자, 길이} 로. 글자가 / 나 유니코드 이스케이프가 아니면 -1 */
    private static int[] escape(byte[] b, int pos) {
        int i = pos;
        while (i < b.length && b[i] == '\\') {     // JSON 안의 JSON 이면 백슬래시가 여러 개
            i++;
        }
        if (i == b.length) {
            return new int[]{-1, i - pos};
        }
        if (b[i] == '/') {
            return new int[]{'/', i + 1 - pos};
        }
        int v = b[i] == 'u' ? hex(b, i + 1, 4) : -1;
        return new int[]{v, v < 0 ? i + 1 - pos : i + 5 - pos};
    }

    private static boolean isB64(int c) {
        return c >= 0 && c < 0x80 && B64[c];
    }

    private static boolean isAlnum(int c) {
        return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    }

    /** pos 부터 이어지는 Base64 글자의 끝 */
    private static int plainRun(byte[] b, int pos) {
        while (pos < b.length && b[pos] >= 0 && B64[b[pos]]) {
            pos++;
        }
        return pos;
    }

    private static int hex(byte[] b, int pos, int digits) {
        if (pos + digits > b.length) {
            return -1;
        }
        int v = 0;
        for (int k = 0; k < digits; k++) {
            int d = Character.digit((char) Bytes.u8(b, pos + k), 16);
            if (d < 0) {
                return -1;
            }
            v = v * 16 + d;
        }
        return v;
    }

    /** pos 의 % 가 몇 번 겹쳐 인코딩된 것인지. %XX 는 1, %25XX 는 2 */
    private static int percentDepth(byte[] b, int pos) {
        int depth = 1;
        while (depth < MAX_ESCAPE && percent(b, pos, depth) == '%' && percent(b, pos, depth + 1) >= 0) {
            depth++;
        }
        return depth;
    }

    /** pos 에서 depth 번 겹쳐 인코딩된 바이트. 길이는 1 + 2 * depth. 그런 표기가 아니면 -1 */
    private static int percent(byte[] b, int pos, int depth) {
        for (int k = 1; k < depth; k++) {
            if (hex(b, pos + 2 * k - 1, 2) != '%') {
                return -1;
            }
        }
        return hex(b, pos + 2 * depth - 1, 2);
    }

    private static boolean hasLowerHex(byte[] b, int pos, int digits) {
        for (int k = 0; k < digits; k++) {
            if (b[pos + k] >= 'a' && b[pos + k] <= 'f') {
                return true;
            }
        }
        return false;
    }

    /** 바이너리를 그대로 퍼센트 인코딩한 구간. 바이너리 바이트가 없으면 codec 이 null */
    private static Token percentToken(byte[] b, int start) {
        int text = start;
        while (text < b.length && b[text] != '/' && (isB64(b[text]) || PERCENT_TEXT.indexOf(b[text]) >= 0)) {
            text++;
        }
        if (text == b.length || b[text] != '%') {
            return new Token(start, text, null, null);      // % 가 없으면 바이너리도 없다
        }
        Token once = percentToken(b, start, 1);
        for (int depth = 2; depth <= MAX_ESCAPE && once.codec == null; depth++) {
            // 겹쳐 인코딩했으면 값 전체가 같은 방식이어야 한다
            Token t = percentToken(b, start, depth);
            if (t.codec != null && t.end == once.end) {
                return t;
            }
        }
        return once;
    }

    private static Token percentToken(byte[] b, int start, int depth) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        boolean binary = false;
        boolean lower = false;
        boolean plus = false;
        int i = start;
        while (i < b.length) {
            int c = Bytes.u8(b, i);
            if (c == '%') {
                int v = percent(b, i, depth);
                if (v >= 0) {
                    binary |= isBinary(v);
                    lower |= hasLowerHex(b, i + 2 * depth - 1, 2);
                    out.write(v);
                    i += 1 + 2 * depth;
                } else if (depth > 1 && percent(b, i, depth - 1) == '+') {
                    plus = true;
                    lower |= hasLowerHex(b, i + 2 * depth - 3, 2);
                    out.write(' ');
                    i += 2 * depth - 1;
                } else {
                    break;
                }
            } else if (c == '+' && depth == 1) {
                plus = true;
                out.write(' ');
                i++;
            } else if (isAlnum(c) || "-_.~!*'()".indexOf(c) >= 0) {
                out.write(c);
                i++;
            } else {
                break;
            }
        }
        if (!binary || out.size() < 8) {
            return new Token(start, i, null, null);
        }
        return new Token(start, i, new TextCodec(Kind.PERCENT, false, false, depth, lower, plus, 0, 0, false),
                out.toByteArray());
    }

    /** pos 의 글자. depth 가 0 이면 그대로, 아니면 그만큼 겹쳐 퍼센트 인코딩한 것. 그런 표기가 아니면 -1 */
    private static int charAt(byte[] b, int pos, int depth) {
        if (pos >= b.length) {
            return -1;
        }
        return depth == 0 ? Bytes.u8(b, pos) : b[pos] == '%' ? percent(b, pos, depth) : -1;
    }

    /** depth 번 겹쳐 인코딩한 글자의 길이 */
    private static int width(int depth) {
        return depth == 0 ? 1 : 1 + 2 * depth;
    }

    /** pos 의 공백 길이. 없으면 0. 폼에서는 공백을 + 로도 쓴다. */
    private static int spaceAt(byte[] b, int pos, int depth) {
        return charAt(b, pos, depth) == ' ' ? width(depth) : depth == 1 && pos < b.length && b[pos] == '+' ? 1 : 0;
    }

    /** pos 의 [ 에서 시작하는, 숫자로 늘어놓은 바이트 배열. 퍼센트 인코딩했으면 %5B31%2C-117 처럼 된다. 아니면 null */
    private static Token arrayToken(byte[] b, int pos) {
        int depth = b[pos] == '%' ? percentDepth(b, pos) : 0;
        if (charAt(b, pos, depth) != '[') {
            return null;
        }
        int width = width(depth);
        int start = pos + width;
        for (int s; (s = spaceAt(b, start, depth)) > 0; ) {
            start += s;
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        boolean negative = false;
        boolean large = false;      // 128 이상
        boolean lower = false;
        int space = 0;
        boolean plus = false;
        int i = start;
        while (true) {
            boolean minus = i < b.length && b[i] == '-';
            int first = minus ? ++i : i;
            int v = 0;
            while (i < b.length && i - first < 3 && b[i] >= '0' && b[i] <= '9') {
                v = v * 10 + b[i++] - '0';
            }
            if (i == first || v > (minus ? 128 : 255)) {
                return null;
            }
            negative |= minus;
            large |= !minus && v > 127;
            out.write(minus ? -v : v);
            if (charAt(b, i, depth) != ',') {
                break;
            }
            lower |= depth > 0 && hasLowerHex(b, i + width - 2, 2);
            i += width;
            int sp = spaceAt(b, i, depth);
            if (out.size() > 1 && sp != space) {
                return null;
            }
            space = sp;
            plus = sp > 0 && b[i] == '+';
            i += sp;
        }
        int close = i;
        for (int s; (s = spaceAt(b, close, depth)) > 0; ) {
            close += s;
        }
        if (charAt(b, close, depth) != ']' || out.size() < MIN_ITEMS || (negative && large)) {
            return null;
        }
        return new Token(start, i, array(depth, lower, plus, space > 0 ? ' ' : 0, negative), out.toByteArray());
    }

    private static boolean separatedHexStarts(byte[] b, int pos) {
        return pos + 2 < b.length && (b[pos + 2] == '%' || SEPS.indexOf(b[pos + 2]) >= 0) && hex(b, pos, 2) >= 0;
    }

    /** 1f:8b:08 이나 1f%3A8b%3A08 처럼 바이트 사이에 구분자가 있는 HEX. 아니면 null */
    private static Token separatedHexToken(byte[] b, int start) {
        if (!separatedHexStarts(b, start)) {
            return null;
        }
        int depth = b[start + 2] == '%' ? percentDepth(b, start + 2) : 0;
        int sep = charAt(b, start + 2, depth);
        if (sep < 0 || SEPS.indexOf(sep) < 0) {
            return null;
        }
        int width = width(depth);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        boolean lower = false;
        int end = start;
        for (int i = start; ; i += 2 + width) {
            int v = hex(b, i, 2);
            if (v < 0 || (i + 2 < b.length && isAlnum(Bytes.u8(b, i + 2)))) {
                break;
            }
            out.write(v);
            lower |= hasLowerHex(b, i, 2);
            end = i + 2;
            if (charAt(b, end, depth) != sep) {
                break;
            }
        }
        return out.size() < MIN_ITEMS ? null : new Token(start, end, hex(lower, depth, (char) sep), out.toByteArray());
    }

    /** Base64 또는 HEX 구간. 해석할 수 없으면 codec 이 null 이고 end 까지 건너뛰면 된다. */
    private static Token base64Token(byte[] b, int start, boolean form, boolean join) {
        StringBuilder sb = new StringBuilder();
        int pads = 0;
        int padDepth = 0;           // 첫 = 를 퍼센트 인코딩한 횟수
        int escaped = 0;            // 퍼센트 인코딩을 겹친 횟수
        boolean lower = false;
        boolean plain = true;       // 이스케이프, 줄바꿈, = 이 없음
        int lineLen = 0;
        int newline = 0;
        int lineStart = 0;
        boolean trailing = false;
        int i = plainRun(b, start);     // 한 글자씩 보지 않고 한꺼번에 옮긴다
        sb.append(new String(b, start, i - start, StandardCharsets.ISO_8859_1));
        while (i < b.length) {
            int c = Bytes.u8(b, i);
            int size = 1;
            int depth = 0;
            if (c == '%') {
                depth = percentDepth(b, i);
                c = escaped == 0 || escaped == depth ? percent(b, i, depth) : -1;
                size = 1 + 2 * depth;
            } else if (c == '\\') {
                int[] e = escape(b, i);
                c = e[0];
                size = e[1];
            }
            // ab=%3d... 처럼 표기가 다른 = 가 이어지면 앞은 폼의 키 뒤에 붙은 = 이고 뒤는 값의 첫 바이트다
            if (c == '=' && sb.length() > 0 && pads < 2 && (sb.length() + pads) % 4 >= 2
                    && (pads == 0 || depth == padDepth)) {
                pads++;
                padDepth = depth;
            } else if (pads == 0 && isB64(c) && !trailing) {
                sb.append((char) c);
            } else {
                // 줄바꿈: 모든 줄 길이가 같고 충분히 길 때만 이어진 것으로 본다
                int[] nl = join ? newlineAt(b, i) : null;
                int len = sb.length() + pads - lineStart;
                if (nl == null || trailing || len == 0 || (newline != 0 && nl[0] != newline)
                        || (lineLen == 0 && (len < MIN_LINE || len % 4 != 0)) || (lineLen != 0 && len > lineLen)) {
                    break;
                }
                if (pads > 0 || (lineLen != 0 && len < lineLen) || !continues(b, i + nl[1])) {
                    if (newline == 0) {
                        break;      // 한 줄짜리 뒤의 줄바꿈은 바깥 내용
                    }
                    trailing = true;
                } else if (lineLen == 0) {
                    lineLen = len;
                }
                newline = nl[0];
                lineStart = sb.length() + pads;
                escaped = Math.max(escaped, nl[2]);
                plain = false;
                i += nl[1];
                continue;
            }
            if (depth > 0) {
                escaped = depth;
                lower |= hasLowerHex(b, i + size - 2, 2);
            }
            plain &= size == 1 && c != '=';
            i += size;
        }
        Token none = new Token(start, i, null, null);
        int n = sb.length();
        if (n < MIN_TOKEN) {
            return none;
        }
        String s = sb.toString();
        int digits = s.startsWith("0x") || s.startsWith("0X") ? 2 : 0;      // 16진수가 아니면 0x 도 Base64 글자다
        int len = n - digits;
        if (plain && len % 2 == 0 && len >= 16) {
            int from = start + digits;
            byte[] raw = new byte[len / 2];
            int k = 0;
            for (int v; k < raw.length && (v = hex(b, from + 2 * k, 2)) >= 0; k++) {
                raw[k] = (byte) v;
            }
            if (k == raw.length) {
                return new Token(from, i, hex(hasLowerHex(b, from, len), 0, (char) 0), raw);
            }
        }
        boolean std = s.indexOf('+') >= 0 || s.indexOf('/') >= 0;
        boolean url = s.indexOf('-') >= 0 || s.indexOf('_') >= 0;
        if ((std && url) || n % 4 == 1 || (pads > 0 && (n + pads) % 4 != 0)) {
            return none;
        }
        boolean noPad = pads == 0 && n % 4 != 0;
        byte[] raw;
        try {
            raw = (url ? Base64.getUrlDecoder() : Base64.getDecoder()).decode(s);
        } catch (IllegalArgumentException e) {
            return none;
        }
        // 폼에서는 + 가 공백으로 읽히므로, 원본에 특수문자가 없었어도 다시 감쌀 때는 이스케이프한다
        // 몇 번 겹칠지는 바로 뒤의 이스케이프를 따른다
        if (escaped == 0 && form) {
            escaped = i < b.length && b[i] == '%' ? percentDepth(b, i) : 1;
        }
        TextCodec codec = new TextCodec(Kind.BASE64, url || (noPad && !std), !noPad, escaped, lower, false,
                lineLen, newline, trailing);
        return new Token(start, i, codec, raw);
    }

    /** 다음 줄도 데이터일 수 있는지. -- 로 시작하면 multipart 경계로 본다. */
    private static boolean continues(byte[] b, int i) {
        if (i + 1 < b.length && b[i] == '-' && b[i + 1] == '-') {
            return false;
        }
        return i < b.length && (isB64(Bytes.u8(b, i)) || b[i] == '%' || b[i] == '\\');
    }

    /** {종류, 길이, 퍼센트 인코딩을 겹친 횟수} 또는 null */
    private static int[] newlineAt(byte[] b, int i) {
        if (b[i] == '%') {
            int depth = percentDepth(b, i);
            int size = 1 + 2 * depth;
            int c = percent(b, i, depth);
            if (c == '\r' && i + size < b.length && b[i + size] == '%' && percent(b, i + size, depth) == '\n') {
                return new int[]{1, 2 * size, depth};
            }
            return c == '\n' ? new int[]{2, size, depth} : null;
        }
        for (int kind = 1; kind < NEWLINES.length; kind++) {
            String s = NEWLINES[kind];
            boolean hit = i + s.length() <= b.length;
            for (int k = 0; hit && k < s.length(); k++) {
                hit = b[i + k] == s.charAt(k);
            }
            if (hit) {
                return new int[]{kind, s.length(), 0};
            }
        }
        return null;
    }
}
