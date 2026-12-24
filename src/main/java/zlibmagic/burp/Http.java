package zlibmagic.burp;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpMessage;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.Locale;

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

    /**
     * 자동으로 디코딩할 필요가 없는 메시지인지. 바디를 읽기 전에 헤더만 보고 거른다.
     * 이미지, 음성, 영상, 글꼴은 파일 안에 압축이 있어도 바꾸면 안 되므로 뺀다. 탭에서는 그대로 볼 수 있다.
     */
    static boolean isMedia(HttpMessage m) {
        String type = header(m, TYPE);
        if (type == null || header(m, ENCODING) != null) {
            return false;
        }
        type = type.trim().toLowerCase(Locale.ROOT);
        return (type.startsWith("image/") && !type.startsWith("image/svg")) || type.startsWith("audio/")
                || type.startsWith("video/") || type.startsWith("font/");
    }

    /** 같은 기능의 요청을 묶는 키 */
    static String endpoint(HttpRequest r) {
        HttpService s = r.httpService();
        String path = r.pathWithoutQuery();
        return s == null ? path : (s.secure() ? "https://" : "http://") + s.host() + ":" + s.port() + path;
    }
}
