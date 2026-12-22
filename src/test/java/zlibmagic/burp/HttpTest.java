package zlibmagic.burp;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.requests.HttpRequest;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HttpTest {
    /** 빈 메시지에 headers() 를 부르면 실제 Burp 처럼 예외를 던지는 요청 */
    private static HttpRequest request(int length) {
        ClassLoader cl = HttpTest.class.getClassLoader();
        ByteArray bytes = (ByteArray) Proxy.newProxyInstance(cl, new Class<?>[]{ByteArray.class}, (p, m, a) -> {
            if (m.getName().equals("length")) {
                return length;
            }
            throw new UnsupportedOperationException(m.getName());
        });
        return (HttpRequest) Proxy.newProxyInstance(cl, new Class<?>[]{HttpRequest.class}, (p, m, a) -> {
            if (m.getName().equals("toByteArray")) {
                return bytes;
            }
            throw new IllegalArgumentException("fromIndex(1) > toIndex(0)");
        });
    }

    /** 새 Repeater 탭처럼 내용이 없는 메시지는 헤더를 읽지 않고 걸러야 한다. */
    @Test
    void emptyMessageIsDetectedWithoutReadingHeaders() {
        assertTrue(Http.isEmpty(null));
        assertTrue(Http.isEmpty(request(0)));
        assertFalse(Http.isEmpty(request(1)));
    }
}
