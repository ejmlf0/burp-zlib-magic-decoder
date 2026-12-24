package zlibmagic.burp;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpMessage;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 압축이 있을 리 없는 메시지는 바디를 읽기 전에 걸러야 한다. */
class TrafficTest {
    @SuppressWarnings("unchecked")
    private static <T> T fake(Class<T> type, Map<String, Object> answers) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, (p, m, a) -> {
            if (answers.containsKey(m.getName())) {
                return answers.get(m.getName());
            }
            throw new AssertionError("부르면 안 되는 메서드: " + m.getName());
        });
    }

    private static HttpMessage message(String... headers) {
        List<HttpHeader> list = new ArrayList<>();
        for (int i = 0; i < headers.length; i += 2) {
            list.add(fake(HttpHeader.class, Map.of("name", headers[i], "value", headers[i + 1])));
        }
        return fake(HttpMessage.class, Map.of("headers", list));
    }

    @Test
    void mediaIsSkippedByHeadersOnly() {
        for (String type : List.of("image/png", " Image/JPEG; q=1", "audio/mpeg", "video/mp4", "font/woff2")) {
            assertTrue(Http.isMedia(message("content-type", type)), type);
        }
        for (String type : List.of("application/octet-stream", "application/json", "text/html", "image/svg+xml", "")) {
            assertFalse(Http.isMedia(message("Content-Type", type)), type);
        }
        assertFalse(Http.isMedia(message()));
        assertFalse(Http.isMedia(message("Content-Type", "image/png", "Content-Encoding", "deflate")));
    }
}
