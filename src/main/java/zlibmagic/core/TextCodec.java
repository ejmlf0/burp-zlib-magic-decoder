package zlibmagic.core;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * 압축 데이터를 텍스트로 감싼 방식. 원본의 표기 방식을 기억했다가 같은 방식으로 다시 감싼다.
 *
 * @param urlSafe  Base64 에서 -_ 를 쓰는지
 * @param padding  Base64 끝에 = 를 붙이는지
 * @param escape   Base64 의 + / = 와 줄바꿈을 %XX 로 쓰는지
 * @param lower    HEX 와 %XX 에 소문자를 쓰는지
 * @param plus     퍼센트 인코딩에서 공백을 + 로 쓰는지
 * @param lineLen  Base64 한 줄 길이. 줄바꿈이 없으면 0
 * @param newline  줄바꿈 표기. 0 없음, 1 CRLF, 2 LF, 3 이스케이프된 \r\n, 4 이스케이프된 \n
 * @param trailing 마지막 줄 뒤에도 줄바꿈이 있는지
 */
record TextCodec(Kind kind, boolean urlSafe, boolean padding, boolean escape, boolean lower, boolean plus,
                 int lineLen, int newline, boolean trailing) {

    enum Kind {BASE64, HEX, PERCENT}

    private static final String[] NEWLINES = {"", "\r\n", "\n", "\\r\\n", "\\n"};
    private static final int MIN_TOKEN = 12;
    private static final int MIN_LINE = 60;

    /** 바디 안에서 감싼 데이터로 보이는 구간. bytes 는 감싼 것을 벗긴 내용. 감싼 데이터가 아니면 codec 이 null */
    record Token(int start, int end, TextCodec codec, byte[] bytes) {
    }

    String describe() {
        return switch (kind) {
            case HEX -> "hex";
            case PERCENT -> "url";
            case BASE64 -> (escape ? "url+" : "") + (urlSafe ? "base64url" : "base64");
        };
    }

    // ---------- 마커에 넣는 표기 ----------
    String id() {
        return "bhp".charAt(kind.ordinal()) + (urlSafe ? "u" : "") + (padding ? "d" : "")
                + (escape ? "e" : "") + (lower ? "l" : "") + (plus ? "s" : "") + (trailing ? "t" : "")
                + (newline > 0 ? newline + "." + lineLen : "");
    }

    static TextCodec of(String id) {
        int kind = id.isEmpty() ? -1 : "bhp".indexOf(id.charAt(0));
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
        return new TextCodec(Kind.values()[kind], flags.contains("u"), flags.contains("d"), flags.contains("e"),
                flags.contains("l"), flags.contains("s"), lineLen, newline, flags.contains("t"));
    }

    // ---------- 감싸기 ----------
    byte[] encode(byte[] data) {
        StringBuilder sb = new StringBuilder();
        switch (kind) {
            case HEX -> {
                for (byte b : data) {
                    hex(sb, b & 0xFF);
                }
            }
            case PERCENT -> {
                for (byte b : data) {
                    char c = (char) (b & 0xFF);
                    if (c < 0x80 && (Character.isLetterOrDigit(c) || "-_.~".indexOf(c) >= 0)) {
                        sb.append(c);
                    } else if (c == ' ' && plus) {
                        sb.append('+');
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
                if (!escape) {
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

    private void percent(StringBuilder sb, char c) {
        hex(sb.append('%'), c);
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

        /** 감싼 데이터의 일부가 아닌 글자나 이스케이프의 길이. 데이터가 시작할 수 있는 위치면 0 */
        private int skip() {
            int c = Bytes.u8(body, pos);
            if (c == '%') {
                int v = hex(body, pos + 1, 2);
                return v < 0 ? 1 : isB64(v) || pos >= noPercent ? 0 : 3;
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
        return isAlnum(c) || c == '+' || c == '/' || c == '-' || c == '_';
    }

    private static boolean isAlnum(int c) {
        return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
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
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        boolean binary = false;
        boolean lower = false;
        boolean plus = false;
        int i = start;
        while (i < b.length) {
            int c = Bytes.u8(b, i);
            if (c == '%') {
                int v = hex(b, i + 1, 2);
                if (v < 0) {
                    break;
                }
                binary |= isBinary(v);
                lower |= hasLowerHex(b, i + 1, 2);
                out.write(v);
                i += 3;
            } else if (c == '+') {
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
        return new Token(start, i, new TextCodec(Kind.PERCENT, false, false, false, lower, plus, 0, 0, false),
                out.toByteArray());
    }

    /** Base64 또는 HEX 구간. 해석할 수 없으면 codec 이 null 이고 end 까지 건너뛰면 된다. */
    private static Token base64Token(byte[] b, int start, boolean form, boolean join) {
        StringBuilder sb = new StringBuilder();
        int pads = 0;
        boolean escaped = false;
        boolean lower = false;
        boolean plain = true;       // 이스케이프, 줄바꿈, = 이 없음
        int lineLen = 0;
        int newline = 0;
        int lineStart = 0;
        boolean trailing = false;
        int i = start;
        while (i < b.length) {
            int c = Bytes.u8(b, i);
            int size = 1;
            if (c == '%') {
                c = hex(b, i + 1, 2);
                size = 3;
            } else if (c == '\\') {
                int[] e = escape(b, i);
                c = e[0];
                size = e[1];
            }
            if (c == '=' && sb.length() > 0 && pads < 2 && (sb.length() + pads) % 4 >= 2) {
                pads++;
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
                escaped |= b[i] == '%';
                plain = false;
                i += nl[1];
                continue;
            }
            if (size == 3) {
                escaped = true;
                lower |= hasLowerHex(b, i + 1, 2);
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
        if (plain && (s.startsWith("0x") || s.startsWith("0X"))) {
            s = s.substring(2);
            start += 2;
            n -= 2;
        }
        if (plain && n % 2 == 0 && n >= 16 && s.chars().allMatch(c -> Character.digit(c, 16) >= 0)) {
            byte[] raw = new byte[n / 2];
            for (int k = 0; k < raw.length; k++) {
                raw[k] = (byte) Integer.parseInt(s, 2 * k, 2 * k + 2, 16);
            }
            boolean lc = s.chars().anyMatch(c -> c >= 'a' && c <= 'f');
            return new Token(start, i, new TextCodec(Kind.HEX, false, false, false, lc, false, 0, 0, false), raw);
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
        TextCodec codec = new TextCodec(Kind.BASE64, url || (noPad && !std), !noPad, escaped || form, lower, false,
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

    /** {종류, 길이} 또는 null */
    private static int[] newlineAt(byte[] b, int i) {
        String[] forms = {"\r\n", "\n", "\\r\\n", "\\n", "%0D%0A", "%0d%0a", "%0A", "%0a"};
        int[] kinds = {1, 2, 3, 4, 1, 1, 2, 2};
        for (int f = 0; f < forms.length; f++) {
            String s = forms[f];
            boolean hit = i + s.length() <= b.length;
            for (int k = 0; hit && k < s.length(); k++) {
                hit = b[i + k] == s.charAt(k);
            }
            if (hit) {
                return new int[]{kinds[f], s.length()};
            }
        }
        return null;
    }
}
