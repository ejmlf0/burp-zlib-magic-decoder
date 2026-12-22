package zlibmagic.core;

import java.util.Locale;

public enum Format {
    ZLIB, GZIP, DEFLATE;

    String id() {
        return name().toLowerCase(Locale.ROOT);
    }

    static Format of(String id) {
        for (Format f : values()) {
            if (f.id().equals(id)) {
                return f;
            }
        }
        return null;
    }
}
