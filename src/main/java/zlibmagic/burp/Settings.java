package zlibmagic.burp;

import burp.api.montoya.ui.settings.SettingsPanelBuilder;
import burp.api.montoya.ui.settings.SettingsPanelPersistence;
import burp.api.montoya.ui.settings.SettingsPanelSetting;
import burp.api.montoya.ui.settings.SettingsPanelWithData;
import zlibmagic.core.Config;

import java.util.function.Supplier;

/** Burp 설정 창에 넣는 패널. 값은 Burp 사용자 설정에 저장된다. */
final class Settings implements Supplier<Config> {
    private static final Config D = Config.DEFAULT;
    private static final long REFRESH_NANOS = 500_000_000L;

    // 이름은 저장 키로도 쓰인다. 너무 길면 Burp 가 저장하지 못하고 항상 false/0 을 돌려준다.
    private static final String PROXY = "Proxy 요청 자동 디코딩";
    private static final String RESPONSES = "툴 응답 자동 디코딩";
    private static final String SCOPE = "Scope 대상만 자동 처리";
    private static final String BINARY = "바이너리 평문도 자동 디코딩";
    private static final String PARTIAL = "일부만 압축된 본문도 자동 디코딩";
    private static final String TEXT = "텍스트로 감싼 압축 찾기";
    private static final String RAW = "raw deflate 찾기";
    private static final String GZIP = "gzip 찾기";
    private static final String LENGTH = "길이 필드 자동 갱신";
    private static final String WARN = "마커 유실 경고";
    private static final String VERBOSE = "자세한 로그";
    private static final String SCAN = "탐색 범위 (바이트)";
    private static final String INLINE = "마커 인라인 한도 (바이트)";
    private static final String MAX_DECODED = "압축 해제 한도 (MB)";
    private static final String PREFIX_CACHE = "앞뒤 데이터 캐시 (MB)";
    private static final String ORIG_CACHE = "원본 압축 캐시 (MB)";

    private final SettingsPanelWithData panel;
    private volatile Config current = D;
    private volatile long readAt;

    Settings() {
        panel = SettingsPanelBuilder.settingsPanel()
                .withPersistence(SettingsPanelPersistence.USER_SETTINGS)
                .withTitle(Extension.NAME)
                .withDescription("바꾼 값은 바로 적용됩니다.")
                .withKeywords("zlib", "gzip", "deflate", "압축")
                .withSettings(
                        bool("Proxy에 들어온 압축 요청을 평문으로 바꾸고, 서버로는 다시 압축해서 보냅니다.",
                                PROXY, D.autoDecodeRequests()),
                        bool("Repeater, Intruder, Scanner의 압축 응답을 평문으로 바꿉니다. Proxy 응답은 바꾸지 않습니다.",
                                RESPONSES, D.decodeToolResponses()),
                        bool("Zlib Decoded 탭은 Scope와 관계없이 동작합니다.", SCOPE, D.inScopeOnly()),
                        bool("끄면 바이너리 평문은 탭에서만 봅니다.", BINARY, D.autoDecodeBinary()),
                        bool("첫 번째 압축 데이터의 평문만 남고 나머지 본문은 화면에서 가려집니다. 요청은 전송할 때 복원됩니다.",
                                PARTIAL, D.autoDecodePartial()),
                        bool("JSON이나 폼 값 안에 Base64, 16진수, URL 인코딩으로 들어간 압축 데이터를 찾습니다.",
                                TEXT, D.textWrapped()),
                        bool("Content-Encoding: deflate 본문과 텍스트로 감싼 데이터에서 찾습니다.", RAW, D.rawDeflate()),
                        bool("gzip 형식도 찾습니다.", GZIP, D.gzip()),
                        bool("평문을 고치면 압축 데이터 앞의 길이 값도 새 길이로 바꿉니다.", LENGTH, D.autoLengthFields()),
                        bool("디코딩했던 곳으로 마커 없는 평문이 나가면 경고합니다.", WARN, D.warnMissingMarker()),
                        bool("디코딩과 재압축을 Output 탭에 기록합니다.", VERBOSE, D.verbose()),
                        number("압축 데이터가 시작하는 위치를 앞에서부터 이만큼 찾습니다.", SCAN, D.scanLimit()),
                        number("압축 데이터 앞뒤의 내용이 이보다 크면 마커 헤더 대신 메모리에 둡니다. 최대 16384.",
                                INLINE, D.inlineLimit()),
                        number("압축을 푼 크기가 이보다 크면 풀지 않습니다. 최대 1024.",
                                MAX_DECODED, (int) (D.maxDecoded() / Config.MB)),
                        number("최대 4096.", PREFIX_CACHE, (int) (D.prefixCacheBytes() / Config.MB)),
                        number("수정하지 않은 요청을 원본 그대로 보내는 데 씁니다. 최대 4096.",
                                ORIG_CACHE, (int) (D.origCacheBytes() / Config.MB)))
                .build();
    }

    private static SettingsPanelSetting bool(String description, String name, boolean value) {
        return SettingsPanelSetting.booleanSetting(description, name, value);
    }

    private static SettingsPanelSetting number(String description, String name, int value) {
        return SettingsPanelSetting.integerSetting(description, name, value);
    }

    SettingsPanelWithData panel() {
        return panel;
    }

    /** 요청마다 여러 번 부르므로 잠깐 기억해 둔다. */
    @Override
    public Config get() {
        long now = System.nanoTime();
        if (readAt == 0 || now - readAt > REFRESH_NANOS) {
            current = read();
            readAt = now;
        }
        return current;
    }

    private Config read() {
        return new Config(panel.getBoolean(PROXY), panel.getBoolean(RESPONSES), panel.getBoolean(SCOPE),
                panel.getBoolean(BINARY), panel.getBoolean(PARTIAL), panel.getBoolean(TEXT), panel.getBoolean(RAW),
                panel.getBoolean(GZIP), panel.getBoolean(LENGTH), panel.getBoolean(WARN), panel.getBoolean(VERBOSE),
                number(SCAN, 1, Integer.MAX_VALUE), number(INLINE, 0, 16384),
                number(MAX_DECODED, 1, 1024) * Config.MB, D.maxWasted(),
                number(PREFIX_CACHE, 0, 4096) * Config.MB, number(ORIG_CACHE, 0, 4096) * Config.MB);
    }

    /** 범위를 벗어난 값은 가장 가까운 허용값으로 쓴다. */
    private int number(String name, int min, int max) {
        return Math.max(min, Math.min(max, panel.getInteger(name)));
    }
}
