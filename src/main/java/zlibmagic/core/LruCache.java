package zlibmagic.core;

import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.ToLongFunction;

/** 건수와 합계 크기를 모두 제한하는 LRU 캐시 */
public final class LruCache<V> {
    private final LinkedHashMap<String, V> map = new LinkedHashMap<>(16, 0.75f, true);
    private final int maxEntries;
    private final ToLongFunction<V> sizeOf;
    private long bytes;

    public LruCache(int maxEntries, ToLongFunction<V> sizeOf) {
        this.maxEntries = maxEntries;
        this.sizeOf = sizeOf;
    }

    public LruCache(int maxEntries) {
        this(maxEntries, v -> 0);
    }

    /** 저장했으면 true. 하나가 한도를 넘으면 다른 항목을 밀어내지 않고 저장하지 않는다. */
    public synchronized boolean put(String key, V value, long maxBytes) {
        long size = sizeOf.applyAsLong(value);
        if (size > maxBytes) {
            return false;
        }
        V old = map.put(key, value);
        bytes += size - (old == null ? 0 : sizeOf.applyAsLong(old));
        Iterator<Map.Entry<String, V>> it = map.entrySet().iterator();
        while (map.size() > maxEntries || bytes > maxBytes) {
            bytes -= sizeOf.applyAsLong(it.next().getValue());
            it.remove();
        }
        return true;
    }

    public boolean put(String key, V value) {
        return put(key, value, Long.MAX_VALUE);
    }

    public synchronized V get(String key) {
        return key == null ? null : map.get(key);
    }

    public synchronized void clear() {
        map.clear();
        bytes = 0;
    }

    synchronized long bytes() {
        return bytes;
    }
}
