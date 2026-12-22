#!/usr/bin/env bash
# 공개 전 전체 점검. 하나라도 실패하면 1로 끝난다.
#   tools/check.sh

cd "$(dirname "$0")/.." || exit 1
LOGS=$(mktemp -d) || exit 1
trap 'rm -rf "$LOGS"' EXIT
NAMES=()

# 통과 0, 건너뜀 77, 그 밖은 실패. 서로 영향을 주지 않는 단계라 동시에 돌린다.
step() {
    local n=${#NAMES[@]}
    NAMES+=("$1"); shift
    ( ( "$@" ) > "$LOGS/$n.log" 2>&1; echo $? > "$LOGS/$n.rc" ) &
}
skip() { echo "$1"; exit 77; }

authors() {
    [ "$(git rev-parse --is-shallow-repository)" = false ] || skip "얕은 클론이라 전체 이력을 볼 수 없음 (git fetch --unshallow)"
    local bad
    bad=$(git log --all --format='%h %an <%ae> / %cn <%ce>' |
        grep -vE '<[^>]*@users\.noreply\.github\.com> / .* <([^>]*@users\.noreply\.github\.com|noreply@github\.com)>$')
    [ -z "$bad" ] || { echo "noreply 가 아닌 이메일로 된 커밋:"; echo "$bad"; return 1; }
}
secrets() {
    command -v gitleaks >/dev/null || skip "gitleaks 없음 (맥: brew install gitleaks)"
    gitleaks git --no-banner --redact . && gitleaks dir --no-banner --redact .
}
# 고객사명처럼 공개하면 안 되는 말. 목록 자체가 비밀이므로 저장소 밖에 한 줄에 하나씩 적는다.
private_words() {
    local list=${CHECK_DENYLIST:-$HOME/.config/tool-check/denylist.txt} hit=0
    [ -f "$list" ] || skip "금지어 목록 없음 ($list)"
    grep -v '^[[:space:]]*$' "$list" > "$LOGS/words" || skip "금지어 목록이 비어 있음 ($list)"
    git ls-files -z --cached --others --exclude-standard | xargs -0 grep -IinF -f "$LOGS/words" -- && hit=1
    git log --all --format='%h %s %b' | grep -inF -f "$LOGS/words" && hit=1
    [ $hit = 0 ]
}
docs() {
    python3 - <<'PY'
import os, re, subprocess, sys
bad = []
files = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "*.md"],
                       capture_output=True, check=True).stdout.decode().split("\0")
for name in filter(os.path.exists, filter(None, files)):
    with open(name, encoding="utf-8") as f:
        text = re.sub(r"^```.*?^```", "", f.read(), flags=re.M | re.S)
    for line in text.splitlines():
        if re.match(r"#{1,6} .*#{2,6} ", line):
            bad.append("%s: 제목이 겹침: %s" % (name, line))
    for link in re.findall(r"\]\(([^)\s]+)\)", text):
        path = link.split("#")[0]
        if path and not re.match(r"[a-z]+:", path) and not os.path.exists(os.path.join(os.path.dirname(name), path)):
            bad.append("%s: 없는 파일로 가는 링크: %s" % (name, link))
print("\n".join(bad))
sys.exit(bool(bad))
PY
}
report() {
    wait
    local i rc fail=0 skipped=0
    for i in "${!NAMES[@]}"; do
        rc=$(cat "$LOGS/$i.rc" 2>/dev/null || echo 1)
        case $rc in
            0) echo "통과    ${NAMES[$i]}" ;;
            77) echo "건너뜀  ${NAMES[$i]}: $(tail -n 1 "$LOGS/$i.log")"; skipped=$((skipped + 1)) ;;
            *) echo "실패    ${NAMES[$i]}"; tail -n 40 "$LOGS/$i.log" | sed 's/^/        /'; fail=$((fail + 1)) ;;
        esac
    done
    echo "실패 $fail건, 건너뜀 $skipped건"
    [ $fail = 0 ]
}

java_tests() { ./gradlew --no-daemon --console=plain build; }
legacy_tests() {
    local jar=${JYTHON_JAR:-$HOME/.cache/tool-check/jython-2.7.4.jar}
    local sum=1fba1769effcc8b19f5e10436bc8274a158ce988559f257927c24c73bb137f3c
    if [ ! -f "$jar" ]; then
        mkdir -p "$(dirname "$jar")"
        curl -sSfL --retry 3 -o "$jar.part" \
            https://repo1.maven.org/maven2/org/python/jython-standalone/2.7.4/jython-standalone-2.7.4.jar &&
            mv "$jar.part" "$jar" || return 1
    fi
    python3 -c 'import hashlib, sys; sys.exit(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest() != sys.argv[2])' \
        "$jar" "$sum" || { echo "Jython 체크섬이 다름: $jar"; return 1; }
    java -Djava.awt.headless=true -jar "$jar" legacy/tests/test_decoder.py
}
example() { python3 -c 'import sys; compile(open(sys.argv[1], encoding="utf-8").read(), sys.argv[1], "exec")' examples/zlib_test_server.py; }
versions() {
    local v bad
    v=$(sed -n "s/^version = '\(.*\)'/\1/p" build.gradle)
    [ -n "$v" ] || { echo "build.gradle 에서 버전을 찾지 못함"; return 1; }
    grep -qF "## $v " CHANGELOG.md || { echo "CHANGELOG.md 에 $v 항목이 없음"; return 1; }
    bad=$(grep -noE 'burp-zlib-magic-decoder-[0-9][0-9.]*[0-9]\.jar' README.md | grep -vF -- "-$v.jar")
    [ -z "$bad" ] || { echo "README.md 의 JAR 버전이 $v 가 아님:"; echo "$bad"; return 1; }
}

step "Java 테스트와 JAR 빌드" java_tests
step "1.x(Jython) 테스트" legacy_tests
step "예제 서버 문법" example
step "버전 표기 일치" versions
step "문서 링크와 제목" docs
step "커밋 작성자 이메일" authors
step "비밀값(gitleaks)" secrets
step "공개 금지어" private_words
report
