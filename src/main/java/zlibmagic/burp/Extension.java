package zlibmagic.burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.logging.Logging;
import zlibmagic.core.Engine;

public final class Extension implements BurpExtension {
    static final String NAME = "Zlib Magic Decoder";

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName(NAME);
        Logging out = api.logging();
        Settings settings = new Settings();
        Engine engine = new Engine(settings,
                s -> out.logToOutput("[" + NAME + "] " + s),
                s -> {
                    out.logToOutput("[" + NAME + "] WARN " + s);
                    out.logToError("[" + NAME + "] WARN " + s);
                });
        Traffic traffic = new Traffic(engine, out);
        api.userInterface().registerSettingsPanel(settings.panel());
        api.proxy().registerRequestHandler(traffic);
        api.http().registerHttpHandler(traffic);
        api.userInterface().registerHttpRequestEditorProvider(c -> new DecodedTab.Request(api, engine, c));
        api.userInterface().registerHttpResponseEditorProvider(c -> new DecodedTab.Response(api, engine, c));
        api.extension().registerUnloadingHandler(engine::clear);
        String version = Extension.class.getPackage().getImplementationVersion();
        out.logToOutput("[" + NAME + "] " + (version == null ? "" : version + " ") + "로드됨. 설정: Settings > Extensions > "
                + NAME);
    }
}
