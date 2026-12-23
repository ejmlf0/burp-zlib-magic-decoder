#!/usr/bin/env python3
"""저장소를 언제 공개해도 되는 상태인지 본다: 라이선스, 서드파티 고지, 공개하면 안 되는 자료.

  license_check.py                      지금 커밋(HEAD)과 그 이력을 점검. 막을 문제가 있으면 1로 끝난다.
    --rev <커밋> --url <원격 주소>      push 훅용: 올리려는 커밋을, 올릴 저장소 기준으로 점검
    --online                            기록된 라이선스가 지금 버전과 같은지, 배포 파일에 고지가 있는지까지 (맥 예약 점검용)
    --json                              결과를 JSON 으로
  license_check.py update               새 패키지의 라이선스를 조회해 정책 파일에 기록

정책 파일은 tools/license_policy.json. 이 스크립트는 여러 저장소에 같은 내용으로 들어 있다.
고칠 수 없거나 나중에 고칠 문제는 정책의 known 에 이유와 함께 적으면 알리기만 하고 막지 않는다.
"""
import argparse
import concurrent.futures
import fnmatch
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request

POLICY = "tools/license_policy.json"
ALLOWED = {"MIT", "MIT-0", "MIT-CMU", "ISC", "BSD", "BSD-2-CLAUSE", "BSD-3-CLAUSE", "0BSD", "APACHE-2.0", "ZLIB", "UNLICENSE", "CC0-1.0",
           "PSF-2.0", "PYTHON-2.0", "BLUEOAK-1.0.0", "BSL-1.0"}
# PyPI 의 옛 표기를 SPDX 이름으로
ALIASES = {"MIT LICENSE": "MIT", "THE MIT LICENSE": "MIT", "BSD LICENSE": "BSD", "BSD 3-CLAUSE": "BSD-3-CLAUSE", "APACHE SOFTWARE LICENSE": "APACHE-2.0",
           "APACHE 2.0": "APACHE-2.0", "APACHE LICENSE 2.0": "APACHE-2.0", "APACHE LICENSE, VERSION 2.0": "APACHE-2.0",
           "PYTHON SOFTWARE FOUNDATION LICENSE": "PSF-2.0", "ISC LICENSE (ISCL)": "ISC", "THE UNLICENSE (UNLICENSE)": "UNLICENSE"}
# 남의 것일 수 있어 출처를 적어야 하는 파일
FOREIGN = re.compile(r"\.(jar|aar|so|dll|dylib|a|exe|class|dex|apk|ipa|wasm|whl|ttf|otf|woff2?|zip|7z|tgz|gz|bundle|pdf|hwpx?|docx?|xlsx?|pptx?)$", re.I)
OWNER = re.compile(r"ejmlf", re.I)
COPYRIGHT = re.compile(r"copyright\s*(?:\(c\)|©)?\s*(?:\d{4}[-–, \d]*)\s*(\S.*)", re.I)
COPYLEFT = re.compile(r"GNU (?:Affero |Lesser |Library )?General Public License|SPDX-License-[I]dentifier:\s*\S*GPL", re.I)
TEXT_CODE = re.compile(r"\.(py|js|jsx|ts|tsx|java|kt|kts|gradle|swift|m|mm|h|c|cc|cpp|dart|sh|ps1|bat|command|xml|rb|css)$|(^|/)gradlew$", re.I)
# 공개하면 안 되는 자료: 금융보안원·KISA 점검기준. 경로와 내용 두 가지로 찾는다.
RESTRICTED_PATH = re.compile(r"(^|/)knowledge/(criteria/.*\.json|source/.+)$", re.I)
RESTRICTED_TEXT = re.compile(r'"source"\s*:\s*"[^"]*(전자금융기반시설|주요정보통신기반시설)')


def git(*args, **kw):
    return subprocess.run(["git", "-c", "core.quotepath=off", *args], capture_output=True, check=True, **kw).stdout


def fetch(url):
    """JSON. 없으면 None, 연결하지 못하면 OSError."""
    req = urllib.request.Request(url, headers={"User-Agent": "license-check", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def allowed(expr):
    """SPDX 식을 허용하는가. OR 는 하나만, AND 는 모두 허용이어야 한다."""
    def one(name):
        name = name.strip().upper()
        return ALIASES.get(name, name) in ALLOWED
    if not expr:
        return False
    if one(expr):
        return True
    tokens = re.findall(r"\(|\)|[^\s()]+", expr)
    pos = 0

    def either():
        nonlocal pos
        ok = both()
        while pos < len(tokens) and tokens[pos].upper() == "OR":
            pos += 1
            ok = both() or ok
        return ok

    def both():
        nonlocal pos
        ok = atom()
        while pos < len(tokens) and tokens[pos].upper() == "AND":
            pos += 1
            ok = atom() and ok
        return ok

    def atom():
        nonlocal pos
        if pos >= len(tokens):
            return False
        token = tokens[pos]
        pos += 1
        if token == "(":
            ok = either()
            pos += 1
            return ok
        return one(token)
    ok = either()
    return ok and pos >= len(tokens)


def lookup(eco, name, version):
    """배포처가 표시한 라이선스. 모르면 빈 문자열."""
    if eco == "pypi":
        data = (fetch(f"https://pypi.org/pypi/{name}/{version}/json") if version else None) or fetch(f"https://pypi.org/pypi/{name}/json")
        info = (data or {}).get("info", {})
        names = [c.split(" :: ")[-1] for c in info.get("classifiers") or [] if c.startswith("License :: ") and c != "License :: OSI Approved"]
        short = info.get("license") or ""
        found = info.get("license_expression") or " AND ".join(ALIASES.get(n.upper(), n) for n in names) or (short if len(short) < 60 else "")
        return ALIASES.get(found.upper(), found)
    if eco == "pub":
        tags = (fetch(f"https://pub.dev/api/packages/{name}/score") or {}).get("tags", [])
        return " AND ".join(t[8:].upper() for t in tags if t.startswith("license:") and t[8:] not in ("fsf-libre", "osi-approved", "unknown"))
    return ""


def lookup_all(wanted):
    """{(생태계, 이름, 버전): 라이선스 또는 예외}"""
    def one(item):
        try:
            return lookup(*item)
        except (OSError, ValueError) as e:
            return e
    wanted = sorted(wanted)
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        return dict(zip(wanted, pool.map(one, wanted)))


class Tree:
    """한 커밋의 파일과, 그 커밋에서 닿는 이력."""

    def __init__(self, rev):
        self.rev = rev
        self.files = {}
        for entry in filter(None, git("ls-tree", "-r", "-z", rev).decode().split("\0")):
            meta, path = entry.split("\t", 1)
            mode, kind, sha = meta.split()
            if kind == "blob" and mode != "120000":
                self.files[path] = sha
        names = {}
        for line in git("rev-list", "--objects", rev).decode("utf-8", "replace").splitlines():
            sha, _, path = line.partition(" ")
            if path:
                names.setdefault(sha, path)
        names.update({sha: path for path, sha in self.files.items()})
        out = git("cat-file", "--batch", input="\n".join(names).encode())
        self.blobs, self.history, pos = {}, [], 0
        for sha, path in names.items():
            end = out.index(b"\n", pos)
            kind, size = out[pos:end].split()[1:]
            if kind == b"blob":
                self.blobs[sha] = out[end + 1:end + 1 + int(size)]
                self.history.append((path, sha))
            pos = end + 2 + int(size)

    def text(self, path):
        data = self.blobs[self.files[path]] if path in self.files else b""
        return "" if b"\0" in data else data.decode("utf-8-sig", "replace")


def packages(tree):
    """[(생태계, 이름, 버전, 직접 쓰는가, 개발용인가, 적힌 라이선스, 적힌 파일)]"""
    found = []
    for path in tree.files:
        base, text = path.rsplit("/", 1)[-1], None
        if base == "package-lock.json":
            data = json.loads(tree.text(path)).get("packages", {})
            root = data.get("", {})
            for key, info in data.items():
                if not key or info.get("link"):
                    continue
                name = key.rsplit("node_modules/", 1)[-1]
                direct = key == "node_modules/" + name and (name in root.get("dependencies", {}) or name in root.get("devDependencies", {}))
                found.append(("npm", name, info.get("version", ""), direct, bool(info.get("dev")), info.get("license") or "", path))
        elif base == "pubspec.lock":
            for name, body in re.findall(r"^  (\w+):\n((?:    .*\n?)+)", tree.text(path), re.M):
                if "source: git" in body:
                    found.append(("git", name, "", "direct" in body, False, "", path))
                elif "source: hosted" in body:
                    kind = re.search(r'dependency: "?([^"\n]+)', body).group(1)
                    found.append(("pub", name, re.search(r'version: "([^"]+)', body).group(1), kind.startswith("direct"), kind == "direct dev", "", path))
        elif re.fullmatch(r"requirements.*\.txt", base):
            for name, version in re.findall(r"^([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*(?:==\s*([^\s;#]+))?", tree.text(path), re.M):
                found.append(("pypi", name, version, True, "dev" in base, "", path))
        elif base == "Podfile.lock":
            text = tree.text(path)
            local = set(re.findall(r"^  \"?([^\s:\"]+)\"?:\n    :(?:path|podspec):", text, re.M))
            pods = re.search(r"^PODS:\n(.*?)\n\n", text + "\n\n", re.S | re.M)
            for name, version in sorted(set(re.findall(r'^  - "?([^\s"/(]+)[^\s"(]* \(([^)]+)\)', pods.group(1) if pods else "", re.M))):
                if name not in local:
                    found.append(("pod", name, version, False, False, "", path))
        elif re.search(r"\.gradle(\.kts)?$", base):
            text = re.sub(r"^\s*(//|/?\*).*", "", tree.text(path), flags=re.M)
            listed = re.findall(r"^\s*(\w*(?:[iI]mplementation|[aA]pi|[oO]nly|classpath))\b[^'\"\n]*['\"]([\w.-]+:[\w.-]+)(?::([^'\"]+))?['\"]", text, re.M)
            # 변수에 담아 쓰는 좌표
            listed += [("", n, v) for n, v in re.findall(r"=\s*['\"]([\w.-]+:[\w.-]+):([^'\":]+)['\"]", text)]
            for conf, name, version in listed:
                found.append(("maven", name, version, True, "test" in conf.lower() or conf in ("classpath", "compileOnly"), "", path))
        elif re.search(r"\.(sh|command|ps1|bat)$|^Dockerfile", base):
            for line in re.findall(r"\bpip3? install\s+(.*)", tree.text(path)):
                line = re.split(r"[|;&#]", re.sub(r"(--(python|target|prefix|index-url)|-[rtic])[ =](\"[^\"]*\"|\S+)", " ", line))[0]
                for token in re.findall(r"\"[^\"]*\"|'[^']*'|\S+", line):
                    m = re.fullmatch(r"([A-Za-z][\w.-]*)(\[[^\]]*\])?(?:([<>=!~]=?)(.*))?", token.strip("\"'"))
                    if m:
                        found.append(("pypi", m[1], m[4] if m[3] == "==" else "", True, False, "", path))
    return found


def key_of(eco, name):
    return f"{eco}:{re.sub(r'[-_.]+', '-', name).lower() if eco == 'pypi' else name}"


def check(tree, policy, slug, online):
    """[(식별자, 설명)]. 식별자는 known 에 적을 때 쓴다."""
    problems, notes = [], []
    notice_file = policy.get("notice", "THIRD_PARTY_NOTICES.md")
    notice = tree.text(notice_file)
    plain = re.sub(r"[-_. ]+", "-", notice).lower()
    recorded, exceptions = policy.get("packages", {}), policy.get("exceptions", {})

    if not re.search(r"licen[sc]e", tree.text("LICENSE"), re.I):
        problems.append(("license-file", "LICENSE 파일이 없거나 비어 있음"))

    # 기록에 없는 것만 (online 이면 전부) 한꺼번에 조회한다
    wanted = {(eco, name, version) for eco, name, version, *_ in packages(tree)
              if eco in ("pypi", "pub") and key_of(eco, name) not in exceptions and (online or key_of(eco, name) not in recorded)}
    looked = lookup_all(wanted)
    seen = set()
    for eco, name, version, direct, dev, listed, where in packages(tree):
        key = key_of(eco, name)
        if (key, version, where) in seen:
            continue
        seen.add((key, version, where))
        if key not in exceptions:
            lic, source = listed or recorded.get(key, ""), "기록"
            now = looked.get((eco, name, version), "")
            if isinstance(now, Exception):
                notes.append(f"{name}: 라이선스를 조회하지 못함 ({now})")
            elif lic and now and not allowed(now):
                problems.append((f"changed:{key}", f"{name} {version}: 라이선스가 {lic} 에서 {now} (으)로 바뀜 ({where})"))
            elif not lic and now:
                lic, source = now, "조회"
            if not allowed(lic):
                problems.append((f"package:{key}", f"{name} {version}: {'허용 목록에 없는 라이선스 ' + lic if lic else '라이선스를 알 수 없음'} ({where})"))
            elif source == "조회":
                notes.append(f"새 패키지 {name}: {lic}. tools/license_check.py update 로 기록")
        # 직접 쓰는 패키지는 이름이나 그 목록 파일의 경로가 고지에 있어야 한다
        manifest = where.replace("package-lock.json", "package.json")
        if direct and not dev and where not in notice and manifest not in notice and \
                not re.search(r"(?<![a-z0-9])" + re.escape(re.sub(r"[-_.]+", "-", name.split(":")[-1]).lower()) + r"(?![a-z0-9])", plain):
            problems.append((f"notice:{key}", f"{name}: {notice_file} 에 고지가 없음 ({where})"))

    declared = policy.get("third_party_files", {})
    for path, sha in sorted(set(tree.history)):
        current = tree.files.get(path) == sha
        why = "출처를 적지 않은 바이너리·문서" if FOREIGN.search(path) else ""
        if current and not why and TEXT_CODE.search(path):
            head = "\n".join(tree.text(path).splitlines()[:40])
            other = [m for m in COPYRIGHT.findall(head) if not OWNER.search(m)]
            why = f"다른 저작권자 표시 '{other[0][:60]}'" if other else "GPL 계열 표시" if COPYLEFT.search(head) else ""
        if why and not any(fnmatch.fnmatch(path, g) for g in declared):
            problems.append((f"file:{path}", f"{path}: {why}" + ("" if current else " (지금은 없지만 이력에 있음)")))
    for pattern, info in declared.items():
        if not any(fnmatch.fnmatch(p, pattern) for p in tree.files):
            continue
        if not allowed(info["license"]):
            problems.append((f"file-license:{pattern}", f"{pattern}: 허용 목록에 없는 라이선스 {info['license']}"))
        if info["name"] not in notice:
            problems.append((f"file-notice:{pattern}", f"{pattern}: {notice_file} 에 '{info['name']}' 고지가 없음"))

    restricted = sorted({path for path, sha in tree.history if RESTRICTED_PATH.search(path) or
                         (path.lower().endswith((".json", ".csv", ".txt")) and RESTRICTED_TEXT.search(tree.blobs[sha].decode("utf-8", "replace")))})
    home = policy.get("restricted_only_in", "")
    if restricted and slug.lower() != home.lower():
        problems += [(f"restricted:{p}", f"{p}: 공개하면 안 되는 자료가 파일이나 이력에 있음 (올릴 저장소: {slug or '알 수 없음'})") for p in restricted]
    elif restricted:
        try:
            if (fetch(f"https://api.github.com/repos/{slug}") or {"private": True}).get("private") is False:
                problems.append(("public", f"{slug} 가 공개 상태인데 공개하면 안 되는 자료가 있음. 바로 비공개로 되돌릴 것"))
        except (OSError, ValueError) as e:
            notes.append(f"{slug} 가 비공개인지 확인하지 못함 ({e})")

    need = policy.get("release_needs")
    if online and need and slug:
        p = subprocess.run(["gh", "api", f"repos/{slug}/releases?per_page=100"], capture_output=True, text=True)
        if p.returncode:
            notes.append(f"Release 를 확인하지 못함: {p.stderr.strip()[:200]}")
        for rel in json.loads(p.stdout) if p.returncode == 0 else []:
            assets = [x["name"] for x in rel["assets"]]
            if any(fnmatch.fnmatch(x, need["for"]) for x in assets) and need["file"] not in assets:
                problems.append((f"release:{rel['tag_name']}", f"Release {rel['tag_name']}: 고지 파일 {need['file']} 이 없음"))
    return problems, notes


def update(tree, policy):
    have = {**policy.get("packages", {}), **policy.get("exceptions", {})}
    looked = lookup_all({(e, n, v) for e, n, v, *_ in packages(tree) if e in ("pypi", "pub") and key_of(e, n) not in have})
    found = {key_of(e, n): lic for (e, n, _), lic in looked.items()}
    for key, lic in found.items():
        print(f"{key}: {lic or '알 수 없음, 직접 확인 필요'}" + ("" if isinstance(lic, str) and allowed(lic) else "  <- 기록하지 않음"))
    policy["packages"] = dict(sorted({**policy.get("packages", {}), **{k: v for k, v in found.items() if isinstance(v, str) and allowed(v)}}.items()))
    with open(POLICY, "w", encoding="utf-8") as f:
        f.write(json.dumps(policy, ensure_ascii=False, indent=2) + "\n")


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("command", nargs="?", choices=["check", "update"], default="check")
    ap.add_argument("--rev", default="HEAD")
    ap.add_argument("--url", default="")
    ap.add_argument("--online", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    if git("rev-parse", "--is-shallow-repository").strip() == b"true":
        print("얕은 클론이라 이력을 볼 수 없음 (git fetch --unshallow)")
        return 77
    tree = Tree(a.rev)
    if a.command == "update":
        with open(POLICY, encoding="utf-8") as f:
            update(tree, json.load(f))
        return 0
    policy = json.loads(tree.text(POLICY) or "{}")
    url = a.url or subprocess.run(["git", "remote", "get-url", "origin"], capture_output=True, text=True).stdout
    m = re.search(r"([\w.-]+/[\w.-]+?)(\.git)?/?\s*$", url.replace(":", "/"))
    problems, notes = check(tree, policy, m[1] if m else "", a.online)
    problems, notes = list(dict(problems).items()), list(dict.fromkeys(notes))
    known = policy.get("known", {})
    block = [p for p in problems if p[0] not in known]
    told = [(i, f"{text} [알려진 문제: {known[i]}]") for i, text in problems if i in known]
    if a.json:
        print(json.dumps({"block": dict(block), "known": dict(told), "notes": notes}, ensure_ascii=False))
        return 1 if block else 0
    for i, text in block:
        print(f"막음  {text}\n      식별자 {i}")
    for _, text in told:
        print("알림  " + text)
    for text in notes:
        print("참고  " + text)
    print(f"라이선스 점검: 막음 {len(block)}건, 알림 {len(told)}건")
    return 1 if block else 0


if __name__ == "__main__":
    sys.exit(main())
