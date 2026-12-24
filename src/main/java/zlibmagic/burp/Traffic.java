package zlibmagic.burp;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.ProxyRequestHandler;
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction;
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction;
import zlibmagic.core.Config;
import zlibmagic.core.Engine;

import static zlibmagic.core.Text.t;

/** Proxy 에 들어온 요청은 평문으로 바꾸고, 어느 툴에서든 나가는 요청은 마커를 보고 다시 압축한다. */
final class Traffic implements ProxyRequestHandler, HttpHandler {
    private final Engine engine;
    private final Logging out;

    Traffic(Engine engine, Logging out) {
        this.engine = engine;
        this.out = out;
    }

    private void debug(Config cfg, String s) {
        if (cfg.verbose()) {
            out.logToOutput("[" + Extension.NAME + "] " + s);
        }
    }

    // ---------- Proxy 요청을 평문으로 ----------
    @Override
    public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest r) {
        try {
            HttpRequest plain = decode(r);
            if (plain != null) {
                return ProxyRequestReceivedAction.continueWith(plain);
            }
        } catch (RuntimeException e) {
            out.logToError("[" + Extension.NAME + "] "
                    + t("Could not decode the request (original kept)", "요청 디코딩 실패 (원본 유지)"), e);
        }
        return ProxyRequestReceivedAction.continueWith(r);
    }

    private HttpRequest decode(InterceptedRequest r) {
        Config cfg = engine.config();
        if (!cfg.autoDecodeRequests() || (cfg.inScopeOnly() && !r.isInScope()) || Http.isMedia(r)
                || Http.header(r, Engine.MARKER) != null || r.body().length() == 0) {
            return null;
        }
        Engine.Decoded d = engine.decode(r.body().getBytes(), Http.header(r, Http.ENCODING),
                Http.header(r, Http.TYPE), Http.endpoint(r), true);
        if (d == null) {
            return null;
        }
        HttpRequest q = d.dropEncoding() ? r.withRemovedHeader(Http.ENCODING) : r;
        debug(cfg, t("Request decoded: ", "요청 디코딩: ") + d.describe());
        return q.withBody(ByteArray.byteArray(d.plain())).withAddedHeader(Engine.MARKER, d.marker());
    }

    /**
     * 여기서는 할 일이 없다. ProxyRequestHandler 는 두 단계를 한 번에 등록하는 인터페이스라, 위의 수신 단계만 따로
     * 등록할 수 없다. 재압축은 Repeater 와 Intruder 의 요청까지 거치는 handleHttpRequestToBeSent 에서 한다.
     */
    @Override
    public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest r) {
        return ProxyRequestToBeSentAction.continueWith(r);
    }

    // ---------- 나가는 요청을 다시 압축 ----------
    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) {
        String marker = Http.header(r, Engine.MARKER);
        if (marker == null) {
            try {
                // 평문으로 바꾼 적이 있는 곳으로 나갈 때만 바디를 읽는다
                if (!r.toolSource().isFromTool(ToolType.PROXY) && engine.decodedBefore(Http.endpoint(r))) {
                    engine.checkMissingMarker(r.body().getBytes(), Http.header(r, Http.ENCODING),
                            Http.header(r, Http.TYPE), Http.endpoint(r), r.toolSource().toolType().toolName());
                }
            } catch (RuntimeException e) {
                out.logToError("[" + Extension.NAME + "] " + t("Could not check the request", "요청 확인 실패"), e);
            }
            return RequestToBeSentAction.continueWith(r);
        }
        // 어떤 경우든 마커는 서버로 보내지 않는다 (여러 개 있어도 모두 제거)
        HttpRequest q = r;
        while (Http.header(q, Engine.MARKER) != null) {
            HttpRequest next = q;
            for (var h : q.headers()) {
                if (h.name().equalsIgnoreCase(Engine.MARKER)) {
                    next = next.withRemovedHeader(h.name());
                }
            }
            q = next;
        }
        String endpoint = Http.endpoint(r);
        Engine.Encoded e = engine.encode(r.body().getBytes(), marker, endpoint);
        if (e.error() != null) {
            String s = "[" + Extension.NAME + "] WARN "
                    + t("Invalid marker, so the body was sent as plaintext without recompression: ",
                    "마커가 올바르지 않아 다시 압축하지 않고 평문 그대로 전송: ") + e.error() + " (" + endpoint + ")";
            out.logToOutput(s);
            out.logToError(s);
            return RequestToBeSentAction.continueWith(q);
        }
        q = q.withBody(ByteArray.byteArray(e.body()));
        if (e.encoding() != null && Http.header(q, Http.ENCODING) == null) {
            q = q.withAddedHeader(Http.ENCODING, e.encoding());
        }
        debug(engine.config(), t("Request recompressed: ", "요청 재압축: ")
                + r.body().length() + " -> " + e.body().length + " bytes");
        return RequestToBeSentAction.continueWith(q);
    }

    // ---------- Proxy 외 툴의 응답을 평문으로 ----------
    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived r) {
        try {
            HttpResponse plain = decode(r);
            if (plain != null) {
                return ResponseReceivedAction.continueWith(plain);
            }
        } catch (RuntimeException e) {
            out.logToError("[" + Extension.NAME + "] "
                    + t("Could not decode the response (original kept)", "응답 디코딩 실패 (원본 유지)"), e);
        }
        return ResponseReceivedAction.continueWith(r);
    }

    private HttpResponse decode(HttpResponseReceived r) {
        Config cfg = engine.config();
        if (!cfg.decodeToolResponses() || r.toolSource().isFromTool(ToolType.PROXY)
                || (cfg.inScopeOnly() && !r.initiatingRequest().isInScope()) || Http.isMedia(r)
                || Http.header(r, Engine.MARKER) != null || r.body().length() == 0) {
            return null;
        }
        Engine.Decoded d = engine.decode(r.body().getBytes(), Http.header(r, Http.ENCODING),
                Http.header(r, Http.TYPE), Http.endpoint(r.initiatingRequest()), false);
        if (d == null) {
            return null;
        }
        HttpResponse q = d.dropEncoding() ? r.withRemovedHeader(Http.ENCODING) : r;
        debug(cfg, t("Response decoded: ", "응답 디코딩: ") + d.describe());
        return q.withBody(ByteArray.byteArray(d.plain())).withAddedHeader(Engine.MARKER, d.marker());
    }
}
