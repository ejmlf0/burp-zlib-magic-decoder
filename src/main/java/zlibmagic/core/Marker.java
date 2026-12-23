package zlibmagic.core;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.CRC32;

import static zlibmagic.core.Text.t;

/** 마커 헤더 값의 필드 목록. 맨 뒤에 앞 내용의 CRC32 를 붙인다. */
final class Marker {
    private final Map<String, String> fields = new LinkedHashMap<>();

    static final class Invalid extends Exception {
        private static final long serialVersionUID = 1L;

        Invalid(String message) {
            super(message);
        }
    }

    Marker put(String key, String value) {
        fields.put(key, value);
        return this;
    }

    Marker put(String key, byte[] value) {
        return put(key, Base64.getEncoder().encodeToString(value));
    }

    String get(String key) {
        return fields.get(key);
    }

    int getInt(String key, int def) throws Invalid {
        String v = fields.get(key);
        try {
            return v == null ? def : Integer.parseInt(v);
        } catch (NumberFormatException e) {
            throw new Invalid("bad " + key);
        }
    }

    byte[] getBytes(String key) throws Invalid {
        String v = fields.get(key);
        try {
            return v == null ? new byte[0] : Base64.getDecoder().decode(v);
        } catch (IllegalArgumentException e) {
            throw new Invalid("bad " + key);
        }
    }

    String format() {
        StringBuilder sb = new StringBuilder();
        fields.forEach((k, v) -> sb.append(sb.isEmpty() ? "" : "; ").append(k).append('=').append(v));
        return sb + "; crc=" + crc(sb.toString());
    }

    static Marker parse(String value) throws Invalid {
        int at = value.lastIndexOf("; crc=");
        if (at < 0) {
            throw new Invalid("checksum missing " + t("(header value modified or damaged)", "(헤더 값이 변조/손상됨)"));
        }
        String body = value.substring(0, at).trim();
        if (!crc(body).equals(value.substring(at + 6).trim())) {
            throw new Invalid("checksum mismatch " + t("(header value modified or damaged)", "(헤더 값이 변조/손상됨)"));
        }
        Marker m = new Marker();
        for (String part : body.split(";")) {
            int eq = part.indexOf('=');
            if (eq > 0) {
                m.fields.put(part.substring(0, eq).trim(), part.substring(eq + 1).trim());
            }
        }
        return m;
    }

    private static String crc(String s) {
        CRC32 c = new CRC32();
        c.update(s.getBytes(StandardCharsets.UTF_8));
        return String.format("%08x", c.getValue());
    }
}
