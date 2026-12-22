package zlibmagic.core;

/** 설정값 묶음. 화면에서 바꾸면 새 인스턴스로 교체된다. */
public record Config(
        boolean autoDecodeRequests,
        boolean decodeToolResponses,
        boolean inScopeOnly,
        boolean autoDecodeBinary,
        boolean autoDecodePartial,
        boolean textWrapped,
        boolean rawDeflate,
        boolean gzip,
        boolean autoLengthFields,
        boolean warnMissingMarker,
        boolean verbose,
        int scanLimit,
        int inlineLimit,
        long maxDecoded,
        long maxWasted,
        long prefixCacheBytes,
        long origCacheBytes) {

    public static final long MB = 1024L * 1024L;

    public static final Config DEFAULT = new Config(true, true, true, true, false, true, true, true, true, true,
            false, 2048, 1024, 64 * MB, 64 * MB, 128 * MB, 64 * MB);

    public Config withAutoDecodePartial(boolean v) {
        return new Config(autoDecodeRequests, decodeToolResponses, inScopeOnly, autoDecodeBinary, v, textWrapped,
                rawDeflate, gzip, autoLengthFields, warnMissingMarker, verbose, scanLimit, inlineLimit, maxDecoded,
                maxWasted, prefixCacheBytes, origCacheBytes);
    }

    public Config withFormats(boolean text, boolean raw, boolean gz) {
        return new Config(autoDecodeRequests, decodeToolResponses, inScopeOnly, autoDecodeBinary, autoDecodePartial,
                text, raw, gz, autoLengthFields, warnMissingMarker, verbose, scanLimit, inlineLimit, maxDecoded,
                maxWasted, prefixCacheBytes, origCacheBytes);
    }

    public Config withAutoLengthFields(boolean v) {
        return new Config(autoDecodeRequests, decodeToolResponses, inScopeOnly, autoDecodeBinary, autoDecodePartial,
                textWrapped, rawDeflate, gzip, v, warnMissingMarker, verbose, scanLimit, inlineLimit, maxDecoded,
                maxWasted, prefixCacheBytes, origCacheBytes);
    }

    public Config withPrefixCacheBytes(long v) {
        return new Config(autoDecodeRequests, decodeToolResponses, inScopeOnly, autoDecodeBinary, autoDecodePartial,
                textWrapped, rawDeflate, gzip, autoLengthFields, warnMissingMarker, verbose, scanLimit, inlineLimit,
                maxDecoded, maxWasted, v, origCacheBytes);
    }
}
