package zlibmagic.burp;

import zlibmagic.core.Config;
import zlibmagic.core.Engine;
import zlibmagic.core.Segment;

import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** 메시지 하나에서 압축 데이터를 찾는 백그라운드 작업. 본문이 커도 화면이 멈추지 않게 한다. */
final class Search {
    final byte[] body;
    final String encoding;
    final String contentType;
    private final Config config;
    private final CompletableFuture<List<Segment>> result = new CompletableFuture<>();
    private final Future<?> task;
    private final long started = System.nanoTime();

    Search(Engine engine, ExecutorService pool, byte[] body, String encoding, String contentType) {
        this.body = body;
        this.encoding = encoding;
        this.contentType = contentType;
        config = engine.config();
        task = pool.submit(() -> {
            try {
                result.complete(engine.search(body, encoding, contentType, config));
            } catch (Throwable e) {     // 메모리 부족까지 포함해, 기다리는 쪽이 끝없이 기다리지 않게 한다
                result.completeExceptionally(e);
            }
        });
    }

    /** 같은 내용을 같은 설정으로 찾는 작업인지 */
    boolean matches(Engine engine, byte[] body, String encoding, String contentType) {
        return config.equals(engine.config()) && Objects.equals(encoding, this.encoding)
                && Objects.equals(contentType, this.contentType) && Arrays.equals(body, this.body);
    }

    /** 찾은 결과. 작업을 시작한 뒤 millis 가 지나도록 끝나지 않으면 null. 여러 번 불러도 합쳐서 millis 까지만 기다린다. */
    List<Segment> awaitSinceStart(long millis) {
        return await(Math.max(0, millis - TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)));
    }

    /** 찾은 결과. 시간 안에 끝나지 않으면 null */
    List<Segment> await(long millis) {
        try {
            return result.get(millis, TimeUnit.MILLISECONDS);
        } catch (TimeoutException | CancellationException e) {
            return null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        } catch (ExecutionException e) {
            throw new IllegalStateException(e.getCause());
        }
    }

    /** 끝나면 부른다. 취소한 작업은 부르지 않는다. */
    void whenDone(Runnable r) {
        result.whenComplete((found, error) -> {
            if (!result.isCancelled()) {
                r.run();
            }
        });
    }

    void cancel() {
        result.cancel(false);
        task.cancel(true);
    }
}
