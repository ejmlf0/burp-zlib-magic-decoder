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
import zlibmagic.core.Engine;
import zlibmagic.core.Segment;

import javax.swing.BorderFactory;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.SwingUtilities;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.util.Arrays;
import java.util.List;
import java.util.TreeMap;
import java.util.concurrent.ExecutorService;

import static zlibmagic.core.Text.t;

/** "Zlib Decoded" 탭. 압축 데이터가 여러 개면 위쪽 목록에서 골라 본다. */
abstract class DecodedTab implements ExtensionProvidedEditor {
    /**
     * 메시지 하나에 화면 스레드가 기다리는 시간의 합. 화면이 멈춘 것으로 느끼지 않을 만큼만 기다린다.
     * 대부분의 메시지는 이 안에 끝나고, 넘으면 백그라운드에서 마저 찾아 나중에 채운다.
     */
    private static final int WAIT_MILLIS = 100;
    /** 고친 내용은 Burp 가 화면 스레드에서 바로 받아 가므로, 다시 압축해도 화면이 멈추지 않을 크기까지만 고칠 수 있다. */
    static final int EDIT_MAX = 4 << 20;

    private final MontoyaApi api;
    private final Engine engine;
    private final ExecutorService pool;
    private final boolean editable;
    private final RawEditor text;
    private final JPanel panel = new JPanel(new BorderLayout());
    private final JLabel banner = new JLabel("");
    private final JComboBox<String> chooser = new JComboBox<>();

    private Search source;      // 화면에 보이는 메시지. 압축 데이터가 없거나 아직 찾는 중이면 null
    private String endpoint;
    private List<Segment> found = List.of();
    private int shown = -1;
    private boolean loading;
    private final TreeMap<Integer, byte[]> edits = new TreeMap<>();

    // isEnabledFor 와 setRequestResponse 가 같은 메시지로 이어서 불리므로 마지막 작업을 기억한다
    private Search last;
    private volatile Search waiting;     // 끝나면 화면에 채울 작업

    private DecodedTab(MontoyaApi api, Engine engine, ExecutorService pool, EditorCreationContext context) {
        this.api = api;
        this.engine = engine;
        this.pool = pool;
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
    /** 메시지에서 압축 데이터를 찾기 시작한다. 찾을 필요가 없는 메시지면 null */
    private synchronized Search search(HttpMessage m) {
        try {
            if (Http.isEmpty(m) || Http.header(m, Engine.MARKER) != null) {   // 이미 평문으로 바꾼 메시지는 제외
                return null;
            }
            byte[] b = m.body().getBytes();
            String enc = Http.header(m, Http.ENCODING);
            String type = Http.header(m, Http.TYPE);
            if (last == null || !last.matches(engine, b, enc, type)) {
                if (last != null && last != waiting) {
                    last.cancel();
                }
                last = new Search(engine, pool, b, enc, type);
            }
            return last;
        } catch (RuntimeException e) {
            api.logging().logToError("[" + Extension.NAME + "] "
                    + t("Could not decode the message for the tab", "탭 디코딩 실패"), e);
            return null;
        }
    }

    /** 시간 안에 끝난 결과. 아직 찾는 중이면 null */
    private List<Segment> result(Search s) {
        try {
            return s == null ? List.of() : s.awaitSinceStart(WAIT_MILLIS);
        } catch (RuntimeException e) {
            api.logging().logToError("[" + Extension.NAME + "] "
                    + t("Could not decode the message for the tab", "탭 디코딩 실패"), e);
            return List.of();
        }
    }

    /** 오래 걸리면 일단 탭을 보이고, 결과는 다 찾은 뒤 탭 안에 표시한다. */
    boolean enabledFor(HttpMessage m) {
        List<Segment> r = result(search(m));
        return r == null || !r.isEmpty();
    }

    void load(HttpMessage m, String endpointKey) {
        int keep = Math.max(shown, 0);
        endpoint = endpointKey;
        Search s = search(m);
        List<Segment> r = result(s);
        if (waiting != null && waiting != s) {
            waiting.cancel();
        }
        waiting = r == null ? s : null;
        if (r != null) {
            fill(s, r, keep);
            return;
        }
        fill(null, List.of(), 0);
        note(t("Large body. Searching for compressed data...", "본문이 커서 압축 데이터를 찾는 중입니다."));
        s.whenDone(() -> SwingUtilities.invokeLater(() -> {
            if (waiting != s) {
                return;         // 그사이 다른 메시지를 열었다
            }
            waiting = null;
            List<Segment> done = result(s);
            fill(s, done, keep);
            if (done.isEmpty()) {
                note(t("No compressed data found.", "압축 데이터가 없습니다."));
            }
        }));
    }

    private void note(String s) {
        banner.setText(s);
        banner.setVisible(true);
    }

    private void fill(Search from, List<Segment> segments, int keep) {
        edits.clear();
        found = segments;
        source = found.isEmpty() ? null : from;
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
        boolean large = s.plain().length > EDIT_MAX;
        text.setEditable(editable && !s.binary() && !s.cut() && !large);
        String d = s.describe();
        banner.setText(s.cut() ? t("Truncated compressed data (" + d
                        + "). Showing the part that could be decompressed, read-only.",
                        "끝이 잘린 압축 데이터 (" + d + "). 풀린 앞부분만 보여 주며 읽기 전용입니다.")
                : s.binary() ? t("Binary content (" + d
                        + "). Read-only, because editing it as text could corrupt bytes.",
                        "바이너리 평문 감지 (" + d + "). 텍스트로 고치면 바이트가 깨질 수 있어 읽기 전용입니다.")
                : large ? t("Large content (" + d
                        + "). Read-only in this tab, because recompressing it would freeze the Burp window.",
                        "큰 평문 (" + d + "). 다시 압축하는 동안 Burp 화면이 멈출 수 있어 이 탭에서는 읽기 전용입니다.") : d);
        banner.setVisible(s.binary() || large || s.count() == 1);    // 여러 개면 목록에 같은 내용이 보인다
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
            return engine.applyEdits(source.body, found, endpoint, edits);
        } catch (RuntimeException e) {
            api.logging().logToError("[" + Extension.NAME + "] "
                    + t("Could not apply the edit made in the tab (original kept)", "탭에서 고친 내용을 반영하지 못함 (원본 유지)"), e);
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

        Request(MontoyaApi api, Engine engine, ExecutorService pool, EditorCreationContext context) {
            super(api, engine, pool, context);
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

        Response(MontoyaApi api, Engine engine, ExecutorService pool, EditorCreationContext context) {
            super(api, engine, pool, context);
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
