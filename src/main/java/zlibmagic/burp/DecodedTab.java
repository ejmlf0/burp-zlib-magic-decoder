package zlibmagic.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.HttpMessage;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.editor.RawEditor;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.EditorMode;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedEditor;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpResponseEditor;
import zlibmagic.core.Config;
import zlibmagic.core.Engine;
import zlibmagic.core.Segment;

import javax.swing.BorderFactory;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.util.Arrays;
import java.util.List;
import java.util.TreeMap;

/** "Zlib Decoded" 탭. 압축 데이터가 여러 개면 위쪽 목록에서 골라 본다. */
abstract class DecodedTab implements ExtensionProvidedEditor {
    private final MontoyaApi api;
    private final Engine engine;
    private final boolean editable;
    private final RawEditor text;
    private final JPanel panel = new JPanel(new BorderLayout());
    private final JLabel banner = new JLabel("");
    private final JComboBox<String> chooser = new JComboBox<>();

    private byte[] body = new byte[0];
    private String encoding;
    private String contentType;
    private String endpoint;
    private List<Segment> found = List.of();
    private int shown = -1;
    private boolean loading;
    private final TreeMap<Integer, byte[]> edits = new TreeMap<>();

    // isEnabledFor 와 setRequestResponse 가 같은 메시지로 이어서 불리므로 마지막 결과를 기억한다
    private byte[] lastBody;
    private String lastHeaders;
    private Config lastConfig;
    private List<Segment> lastFound;

    private DecodedTab(MontoyaApi api, Engine engine, EditorCreationContext context) {
        this.api = api;
        this.engine = engine;
        editable = context.editorMode() != EditorMode.READ_ONLY;
        text = api.userInterface().createRawEditor();
        text.setEditable(editable);
        // 어두운 테마의 밝은 기본 글자색 대신 고정
        Color back = new Color(255, 236, 179);
        banner.setOpaque(true);
        banner.setBackground(back);
        banner.setForeground(new Color(62, 39, 35));
        banner.setBorder(BorderFactory.createEmptyBorder(4, 8, 4, 8));
        chooser.addActionListener(e -> {
            if (!loading && chooser.getSelectedIndex() >= 0 && chooser.getSelectedIndex() != shown) {
                keepEdit();
                show(chooser.getSelectedIndex());
            }
        });
        JPanel top = new JPanel(new BorderLayout());
        top.add(chooser, BorderLayout.NORTH);
        top.add(banner, BorderLayout.CENTER);
        panel.add(top, BorderLayout.NORTH);
        panel.add(text.uiComponent(), BorderLayout.CENTER);
    }

    // ---------- 메시지 ----------
    private List<Segment> find(HttpMessage m) {
        if (Http.isEmpty(m) || Http.header(m, Engine.MARKER) != null) {   // 이미 평문으로 바꾼 메시지는 제외
            return List.of();
        }
        byte[] b = m.body().getBytes();
        String enc = Http.header(m, Http.ENCODING);
        String type = Http.header(m, Http.TYPE);
        String headers = enc + "\n" + type;
        Config cfg = engine.config();
        if (lastFound == null || !cfg.equals(lastConfig) || !headers.equals(lastHeaders) || !Arrays.equals(b, lastBody)) {
            lastFound = engine.find(b, enc, type);
            lastBody = b;
            lastHeaders = headers;
            lastConfig = cfg;
        }
        return lastFound;
    }

    boolean enabledFor(HttpMessage m) {
        try {
            return !find(m).isEmpty();
        } catch (RuntimeException e) {
            api.logging().logToError("[" + Extension.NAME + "] 탭 디코딩 실패", e);
            return false;
        }
    }

    void load(HttpMessage m, String endpointKey) {
        int keep = Math.max(shown, 0);
        edits.clear();
        found = enabledFor(m) ? lastFound : List.of();
        body = found.isEmpty() ? new byte[0] : lastBody;
        encoding = m == null ? null : Http.header(m, Http.ENCODING);
        contentType = m == null ? null : Http.header(m, Http.TYPE);
        endpoint = endpointKey;
        loading = true;
        chooser.removeAllItems();
        for (Segment s : found) {
            chooser.addItem((s.index() + 1) + "/" + s.count() + "  " + s.describe());
        }
        chooser.setVisible(found.size() > 1);
        loading = false;
        if (found.isEmpty()) {
            shown = -1;
            banner.setVisible(false);
            text.setContents(ByteArray.byteArray());
            text.setEditable(false);
            return;
        }
        show(keep < found.size() ? keep : 0);
    }

    private void show(int index) {
        shown = index;
        loading = true;
        chooser.setSelectedIndex(index);
        loading = false;
        Segment s = found.get(index);
        text.setContents(ByteArray.byteArray(edits.getOrDefault(index, s.plain())));
        text.setEditable(editable && !s.binary() && !s.cut());
        banner.setText(s.cut() ? "끝이 잘린 압축 데이터 (" + s.describe() + "). 풀린 앞부분만 보여 주며 읽기 전용입니다."
                : s.binary() ? "바이너리 평문 감지 (" + s.describe()
                + "). 텍스트로 고치면 바이트가 깨질 수 있어 읽기 전용입니다." : s.describe());
        banner.setVisible(s.binary() || s.count() == 1);    // 여러 개면 목록에 같은 내용이 보인다
    }

    /** 화면의 내용을 edits 에 옮긴다. 원래 평문과 같으면 고치지 않은 것으로 본다. */
    private void keepEdit() {
        if (shown < 0 || !text.isModified()) {
            return;
        }
        byte[] now = text.getContents().getBytes();
        if (Arrays.equals(now, found.get(shown).plain())) {
            edits.remove(shown);
        } else {
            edits.put(shown, now);
        }
    }

    /** 고친 내용을 반영한 바디. 고친 것이 없으면 null */
    byte[] editedBody() {
        keepEdit();
        if (edits.isEmpty()) {
            return null;
        }
        try {
            return engine.applyEdits(body, encoding, contentType, endpoint, edits);
        } catch (RuntimeException e) {
            api.logging().logToError("[" + Extension.NAME + "] 탭에서 고친 내용을 반영하지 못함 (원본 유지)", e);
            return null;
        }
    }

    // ---------- Burp 인터페이스 ----------
    @Override
    public String caption() {
        return "Zlib Decoded";
    }

    @Override
    public Component uiComponent() {
        return panel;
    }

    @Override
    public Selection selectedData() {
        return text.selection().orElse(null);
    }

    @Override
    public boolean isModified() {
        return text.isModified() || !edits.isEmpty();
    }

    static final class Request extends DecodedTab implements ExtensionProvidedHttpRequestEditor {
        private HttpRequest message;

        Request(MontoyaApi api, Engine engine, EditorCreationContext context) {
            super(api, engine, context);
        }

        @Override
        public boolean isEnabledFor(HttpRequestResponse rr) {
            return rr != null && enabledFor(rr.request());
        }

        @Override
        public void setRequestResponse(HttpRequestResponse rr) {
            message = rr == null ? null : rr.request();
            HttpRequest r = Http.isEmpty(message) ? null : message;
            load(r, r == null ? null : Http.endpoint(r));
        }

        @Override
        public HttpRequest getRequest() {
            byte[] b = editedBody();
            return b == null ? message : message.withBody(ByteArray.byteArray(b));
        }
    }

    static final class Response extends DecodedTab implements ExtensionProvidedHttpResponseEditor {
        private HttpResponse message;

        Response(MontoyaApi api, Engine engine, EditorCreationContext context) {
            super(api, engine, context);
        }

        @Override
        public boolean isEnabledFor(HttpRequestResponse rr) {
            return rr != null && enabledFor(rr.response());
        }

        @Override
        public void setRequestResponse(HttpRequestResponse rr) {
            message = rr == null ? null : rr.response();
            load(Http.isEmpty(message) ? null : message, null);
        }

        @Override
        public HttpResponse getResponse() {
            byte[] b = editedBody();
            return b == null ? message : message.withBody(ByteArray.byteArray(b));
        }
    }
}
