package zlibmagic.core;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;

import static zlibmagic.core.Text.t;

/** prefix 안에서 압축/평문 길이와 값이 일치하는 정수 필드를 찾아 새 길이로 바꾼다. */
final class LengthFields {
    /** 대조할 요청이 없을 때, 이보다 작은 값은 우연일 수 있어 무시 */
    private static final int MIN_UNCONFIRMED = 16;
    private static final int[] SIZES = {4, 3, 2};

    private LengthFields() {
    }

    /** C 로 시작하는 것은 재압축하면 압축 길이만큼, P 로 시작하는 것은 평문 길이만큼 변한다. */
    private enum Formula {
        C_LEN, C_LEN_AND_SIZE, C_LEN_AND_SUFFIX, C_AFTER, C_FROM, C_TOTAL, P_LEN, P_LEN_AND_SIZE;

        static final Set<Formula> COMPRESSED = EnumSet.range(C_LEN, C_TOTAL);
        static final Set<Formula> PLAIN = EnumSet.range(P_LEN, P_LEN_AND_SIZE);
    }

    enum Kind {
        COMPRESSED(t("compressed length", "압축 길이")), PLAIN(t("plaintext length", "평문 길이")),
        UNCLEAR(t("compressed or plaintext length, unclear which", "압축/평문 길이 구분 불가"));

        final String label;

        Kind(String label) {
            this.label = label;
        }
    }

    /** 원본 요청의 prefix 와 길이. plain 이 음수면 평문 길이는 찾지 않는다. */
    record Sample(byte[] prefix, int compressed, int plain, int suffix) {
        boolean same(Sample o) {
            return compressed == o.compressed && plain == o.plain && suffix == o.suffix
                    && Arrays.equals(prefix, o.prefix);
        }

        private Set<Formula> formulas(int pos, int size, boolean big) {
            long v = Bytes.readUint(prefix, pos, size, big);
            long rest = (long) prefix.length - pos + compressed + suffix;
            EnumSet<Formula> f = EnumSet.noneOf(Formula.class);
            add(f, v == compressed, Formula.C_LEN);
            add(f, v == (long) compressed + size, Formula.C_LEN_AND_SIZE);
            add(f, v == (long) compressed + suffix, Formula.C_LEN_AND_SUFFIX);
            add(f, v == rest - size, Formula.C_AFTER);
            add(f, v == rest, Formula.C_FROM);
            add(f, v == rest + pos, Formula.C_TOTAL);
            if (plain >= 0) {
                add(f, v == plain, Formula.P_LEN);
                add(f, v == (long) plain + size, Formula.P_LEN_AND_SIZE);
            }
            return f;
        }

        private static void add(Set<Formula> set, boolean hit, Formula f) {
            if (hit) {
                set.add(f);
            }
        }
    }

    record Field(int pos, int size, boolean big, Kind kind, boolean confirmed) {
        boolean overlaps(Field o) {
            return pos < o.pos + o.size && o.pos < pos + size;
        }

        String describe() {
            return "offset " + pos + ", " + size + t("-byte ", "바이트 ") + (big ? "big-endian" : "little-endian") + ", "
                    + kind.label + (confirmed ? t(", confirmed with other requests", ", 다른 요청과 대조함") : "");
        }
    }

    record Result(List<Field> fields, List<Field> unclear, List<Field> rejected) {
    }

    /**
     * samples 에 길이가 다른 원본 요청이 있으면 같은 위치를 대조해, 절반 이상에서 같은 공식으로 맞을 때만
     * 인정한다. 대조할 요청이 없으면 4바이트 필드는 prefix 전체에서, 2바이트 필드는 스트림 바로 앞에서만
     * 인정한다. 어느 쪽인지 정할 수 없는 위치는 unclear 에 넣고 건드리지 않는다.
     */
    static Result find(Sample me, List<Sample> samples) {
        int n = me.prefix.length;
        List<Sample> usable = samples.stream().filter(s -> s.prefix.length == n).toList();
        List<Sample> otherC = usable.stream().filter(s -> s.compressed != me.compressed).toList();
        List<Sample> otherP = usable.stream().filter(s -> s.plain != me.plain).toList();
        List<Field> candidates = new ArrayList<>();
        List<Field> rejected = new ArrayList<>();
        for (int size : SIZES) {
            for (int pos = 0; pos + size <= n; pos++) {
                for (boolean big : new boolean[]{true, false}) {
                    Set<Formula> hit = me.formulas(pos, size, big);
                    if (hit.isEmpty()) {
                        continue;
                    }
                    boolean strong = size == 4 || (size == 2 && pos == n - 2);
                    boolean large = Bytes.readUint(me.prefix, pos, size, big) >= MIN_UNCONFIRMED;
                    Boolean c = judge(hit, Formula.COMPRESSED, otherC, pos, size, big, strong, large);
                    Boolean p = judge(hit, Formula.PLAIN, otherP, pos, size, big, strong, large);
                    if (c == null && p == null) {
                        if (strong && large) {
                            Kind k = hit.stream().anyMatch(Formula.COMPRESSED::contains) ? Kind.COMPRESSED : Kind.PLAIN;
                            rejected.add(new Field(pos, size, big, k, false));
                        }
                        continue;
                    }
                    boolean confirmed = Boolean.TRUE.equals(c) || Boolean.TRUE.equals(p);
                    boolean useC = c != null && c == confirmed;
                    boolean useP = p != null && p == confirmed;
                    Kind kind = useC && useP ? Kind.UNCLEAR : useC ? Kind.COMPRESSED : Kind.PLAIN;
                    candidates.add(new Field(pos, size, big, kind, confirmed));
                }
            }
        }
        return choose(candidates, rejected, n);
    }

    /** true 대조로 확인됨, false 대조할 요청 없이 인정, null 인정하지 않음 */
    private static Boolean judge(Set<Formula> hit, Set<Formula> family, List<Sample> others, int pos, int size,
                                 boolean big, boolean strong, boolean large) {
        Set<Formula> mine = EnumSet.copyOf(family);
        mine.retainAll(hit);
        if (mine.isEmpty()) {
            return null;
        }
        if (others.isEmpty()) {
            return strong && large ? Boolean.FALSE : null;
        }
        long ok = others.stream().filter(s -> s.formulas(pos, size, big).stream().anyMatch(mine::contains)).count();
        return ok * 2 >= others.size() ? Boolean.TRUE : null;
    }

    /** 대조로 확인된 것, 큰 필드 순으로 정하고 겹치는 나머지는 버린다. */
    private static Result choose(List<Field> candidates, List<Field> rejected, int n) {
        List<Field> fields = new ArrayList<>();
        List<Field> unclear = new ArrayList<>();
        List<Field> taken = new ArrayList<>();
        for (boolean confirmed : new boolean[]{true, false}) {
            for (int size : SIZES) {
                List<Field> found = new ArrayList<>(candidates.stream()
                        .filter(f -> f.size == size && f.confirmed == confirmed
                                && taken.stream().noneMatch(f::overlaps)).toList());
                while (!found.isEmpty()) {
                    List<Field> group = new ArrayList<>(List.of(found.remove(0)));
                    while (!found.isEmpty() && group.get(group.size() - 1).overlaps(found.get(0))) {
                        group.add(found.remove(0));
                    }
                    if (group.size() > 1) {
                        List<Field> best = group.stream().filter(f -> f.pos + f.size == n).toList();
                        if (best.isEmpty()) {
                            best = group.stream().filter(f -> f.pos % 4 == 0).toList();
                        }
                        if (best.size() == 1) {
                            group = best;
                        }
                    }
                    Field f = group.get(0);
                    (group.size() == 1 && f.kind != Kind.UNCLEAR ? fields : unclear).add(f);
                    taken.add(f);
                }
            }
        }
        List<Field> unused = new ArrayList<>();      // 겹치면 먼저 찾은 큰 필드 하나만
        for (Field f : rejected) {
            if (taken.stream().noneMatch(f::overlaps) && unused.stream().noneMatch(f::overlaps)) {
                unused.add(f);
            }
        }
        Comparator<Field> order = Comparator.comparingInt(Field::pos);
        fields.sort(order);
        unclear.sort(order);
        unused.sort(order);
        return new Result(fields, unclear, unused);
    }

    static byte[] update(Sample old, int newCompressed, int newPlain, List<Sample> samples, Consumer<String> log) {
        if (old.prefix.length == 0 || (newCompressed == old.compressed && newPlain == old.plain)) {
            return old.prefix;
        }
        Result r = find(old, samples);
        byte[] out = old.prefix.clone();
        for (Field f : r.fields) {
            long before = Bytes.readUint(old.prefix, f.pos, f.size, f.big);
            long after = before + (f.kind == Kind.COMPRESSED ? newCompressed - old.compressed : newPlain - old.plain);
            if (after == before) {
                continue;
            }
            if (after >= 1L << (8 * f.size)) {
                log.accept(t("Length field not updated, new length " + after + " does not fit (",
                        "길이 필드 갱신 안 함, 새 길이 " + after + " 이 필드 크기를 넘음 (") + f.describe() + ")");
                continue;
            }
            Bytes.writeUint(out, f.pos, f.size, f.big, after);
            log.accept(t("Length field updated: ", "길이 필드 갱신: ") + before + " -> " + after
                    + " (" + f.describe() + ")");
        }
        for (Field f : r.unclear) {
            log.accept(t("Length field not updated, ambiguous match (",
                    "길이 필드 갱신 안 함, 필드를 확정할 수 없음 (") + f.describe() + ")");
        }
        for (Field f : r.rejected) {
            log.accept(t("Length field not updated, the value matches here but not in other requests (",
                    "길이 필드 갱신 안 함, 길이와 값이 같지만 다른 요청에서는 맞지 않음 (") + f.describe() + ")");
        }
        return out;
    }
}
