package zlibmagic.burp;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpMessage;
import burp.api.montoya.http.message.requests.HttpRequest;

/** Burp 메시지에서 값을 꺼내는 도우미 */
final class Http {
    static final String ENCODING = "Content-Encoding";
    static final String TYPE = "Content-Type";

    private Http() {
    }

    /** 아직 내용이 없는 메시지인지. 새 Repeater 탭이 그렇고, 이때 headers() 를 부르면 Burp 가 예외를 던진다 */
    static boolean isEmpty(HttpMessage m) {
        return m == null || m.toByteArray().length() == 0;
    }

    /** 첫 번째로 나온 헤더 값. 없으면 null */
    static String header(HttpMessage m, String name) {
        for (HttpHeader h : m.headers()) {
            if (h.name().equalsIgnoreCase(name)) {
                return h.value();
            }
        }
        return null;
    }

    /** 같은 기능의 요청을 묶는 키 */
    static String endpoint(HttpRequest r) {
        HttpService s = r.httpService();
        String path = r.pathWithoutQuery();
        return s == null ? path : (s.secure() ? "https://" : "http://") + s.host() + ":" + s.port() + path;
    }
}
