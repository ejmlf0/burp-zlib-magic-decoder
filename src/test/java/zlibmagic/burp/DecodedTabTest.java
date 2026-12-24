package zlibmagic.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;
import burp.api.montoya.ui.editor.RawEditor;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.EditorMode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import zlibmagic.core.Config;
import zlibmagic.core.Engine;

import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.awt.Container;
import java.io.ByteArrayOutputStream;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.zip.DeflaterOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 가짜 Montoya API 로 탭의 동작을 확인한다. */
class DecodedTabTest {
    private final ExecutorService pool = Executors.newSingleThreadExecutor();
    private final CountDownLatch gate = new CountDownLatch(1);
    private byte[] shown = new byte[0];
    private byte[] typed;           // 사용자가 고친 내용. 고치지 않았으면 null
    private boolean editable;
    private DecodedTab.Request tab;

    @SuppressWarnings("unchecked")
    private static <T> T fake(Class<T> type, InvocationHandler h) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, h);
    }

    private static ByteArray bytes(byte[] b) {
        return fake(ByteArray.class, (p, m, a) -> switch (m.getName()) {
            case "getBytes" -> b;
            case "length" -> b.length;
            default -> throw new UnsupportedOperationException(m.getName());
        });
    }

    private static HttpRequest request(byte[] body) {
        return fake(HttpRequest.class, (p, m, a) -> switch (m.getName()) {
            case "toByteArray", "body" -> bytes(body);
            case "headers" -> List.of();
            case "withBody" -> request(((ByteArray) a[0]).getBytes());
            case "httpService" -> null;
            case "url", "path", "pathWithoutQuery", "method" -> "/";
            case "hashCode" -> System.identityHashCode(p);
            case "equals" -> p == a[0];
            default -> throw new UnsupportedOperationException(m.getName());
        });
    }

    private static HttpRequestResponse message(HttpRequest r) {
        return fake(HttpRequestResponse.class, (p, m, a) -> r);
    }

    private static byte[] zlib(String s) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (DeflaterOutputStream d = new DeflaterOutputStream(out)) {
            d.write(s.getBytes(StandardCharsets.UTF_8));
        }
        return out.toByteArray();
    }

    private static JLabel label(Container c) {
        for (Component x : c.getComponents()) {
            JLabel found = x instanceof JLabel l && !(x.getParent() instanceof javax.swing.JComboBox) ? l
                    : x instanceof JPanel p ? label(p) : null;
            if (found != null) {
                return found;
            }
        }
        return null;
    }

    private String banner() {
        JLabel l = label((Container) tab.uiComponent());
        return l.isVisible() ? l.getText() : "";
    }

    /** 본문이 커서 오래 걸리는 상황처럼, finishSearch() 를 부를 때까지 탐색이 시작되지 않게 한다. */
    private void holdPool() {
        pool.submit(() -> {
            gate.await();
            return null;
        });
    }

    /** 앞선 작업을 끝내고 화면 갱신까지 기다린다. */
    private void finishSearch() throws Exception {
        gate.countDown();
        pool.submit(() -> { }).get();
        SwingUtilities.invokeAndWait(() -> { });
    }

    @BeforeEach
    void setUp() {
        ObjectFactoryLocator.FACTORY = fake(MontoyaObjectFactory.class,
                (p, m, a) -> bytes(a == null || !(a[0] instanceof byte[] b) ? new byte[0] : b));
        JPanel view = new JPanel();
        RawEditor editor = fake(RawEditor.class, (p, m, a) -> {
            switch (m.getName()) {
                case "setContents" -> {
                    shown = ((ByteArray) a[0]).getBytes();
                    typed = null;
                }
                case "setEditable" -> editable = (boolean) a[0];
                case "isModified" -> {
                    return typed != null;
                }
                case "getContents" -> {
                    return bytes(typed == null ? shown : typed);
                }
                case "uiComponent" -> {
                    return view;
                }
                default -> throw new UnsupportedOperationException(m.getName());
            }
            return null;
        });
        MontoyaApi api = fake(MontoyaApi.class, (p, m, a) -> fake(m.getReturnType(), (p2, m2, a2) -> {
            if (m2.getName().equals("createRawEditor")) {
                return editor;
            }
            throw new AssertionError(m2.getName() + " " + (a2 == null ? "" : a2[a2.length - 1]));
        }));
        EditorCreationContext context = fake(EditorCreationContext.class, (p, m, a) -> EditorMode.DEFAULT);
        tab = new DecodedTab.Request(api, new Engine(() -> Config.DEFAULT, s -> { }, s -> { }), pool, context);
    }

    @AfterEach
    void tearDown() {
        gate.countDown();
        pool.shutdownNow();
        ObjectFactoryLocator.FACTORY = null;
    }

    @Test
    void quickMessageIsShownAtOnce() throws Exception {
        HttpRequest r = request(zlib("amount=1000"));
        pool.submit(() -> { }).get();
        assertTrue(tab.isEnabledFor(message(r)));
        tab.setRequestResponse(message(r));
        assertEquals("amount=1000", new String(shown, StandardCharsets.UTF_8));
        assertTrue(editable);
        assertSame(r, tab.getRequest());
        assertFalse(tab.isEnabledFor(message(request("amount=1000&plain=1".getBytes()))));
    }

    @Test
    void slowSearchDoesNotBlockAndFillsInLater() throws Exception {
        holdPool();
        HttpRequest r = request(zlib("amount=1000"));
        long start = System.nanoTime();
        assertTrue(tab.isEnabledFor(message(r)));
        tab.setRequestResponse(message(r));
        assertTrue(System.nanoTime() - start < 5_000_000_000L);
        assertTrue(banner().contains("Searching"), banner());
        assertFalse(editable);
        assertSame(r, tab.getRequest());

        finishSearch();
        assertEquals("amount=1000", new String(shown, StandardCharsets.UTF_8));
        assertTrue(editable);
        typed = "amount=777".getBytes(StandardCharsets.UTF_8);
        tab.setRequestResponse(message(tab.getRequest()));
        assertEquals("amount=777", new String(shown, StandardCharsets.UTF_8));
    }

    @Test
    void slowSearchWithoutResultSaysSo() throws Exception {
        holdPool();
        HttpRequest r = request("amount=1000&plain=1".getBytes());
        assertTrue(tab.isEnabledFor(message(r)));
        tab.setRequestResponse(message(r));
        finishSearch();
        assertEquals("No compressed data found.", banner());
        assertSame(r, tab.getRequest());
    }

    /** 다른 메시지를 연 뒤에 끝난 이전 작업이 화면을 바꾸면 안 된다. */
    @Test
    void lateResultOfPreviousMessageIsIgnored() throws Exception {
        holdPool();
        tab.setRequestResponse(message(request(zlib("first message"))));
        tab.setRequestResponse(message(request(zlib("second message"))));
        finishSearch();
        assertEquals("second message", new String(shown, StandardCharsets.UTF_8));
    }

    /** 다른 메시지에 탭을 띄울지만 물어본 것이라면, 보고 있던 메시지의 결과는 그대로 나와야 한다. */
    @Test
    void askingAboutAnotherMessageKeepsCurrentSearch() throws Exception {
        holdPool();
        tab.setRequestResponse(message(request(zlib("current message"))));
        tab.isEnabledFor(message(request(zlib("other message"))));
        finishSearch();
        assertEquals("current message", new String(shown, StandardCharsets.UTF_8));
    }

    /** 다시 압축하는 동안 화면이 멈출 만큼 큰 평문은 보여 주기만 한다. */
    @Test
    void largeContentIsReadOnly() throws Exception {
        HttpRequest r = request(zlib("a".repeat(DecodedTab.EDIT_MAX + 1)));
        tab.setRequestResponse(message(r));
        finishSearch();
        assertEquals(DecodedTab.EDIT_MAX + 1, shown.length);
        assertFalse(editable);
        assertTrue(banner().startsWith("Large content"), banner());

        tab.setRequestResponse(message(request(zlib("a".repeat(DecodedTab.EDIT_MAX)))));
        finishSearch();
        assertTrue(editable);
    }
}
