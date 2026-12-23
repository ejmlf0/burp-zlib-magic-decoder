#!/usr/bin/env python3
"""고객사명처럼 공개하면 안 되는 말을 찾거나 가린다. tools/check.sh 가 부른다.

  private_words.py scan   저장소 파일, 파일명, 커밋 메시지에서 찾아 위치만 출력한다.
  private_words.py mask   표준 입력에서 해당하는 말을 가려 출력한다.

목록 자체가 비밀이므로 저장소 밖에 한 줄에 하나씩 적는다. 찾은 말이나 그 말이 든 줄은 출력하지 않는다.
"""
import os
import re
import subprocess
import sys
import unicodedata

LIST = os.environ.get("CHECK_DENYLIST") or os.path.expanduser("~/.config/tool-check/denylist.txt")
SKIP = 77


def normal(text):
    return unicodedata.normalize("NFC", text)


def load():
    """목록에 있는 말을 찾는 정규식. 목록이 없거나 비어 있으면 None."""
    if not os.path.isfile(LIST):
        return None
    try:
        with open(LIST, encoding="utf-8-sig") as f:
            words = {normal(line.strip()) for line in f} - {""}
    except UnicodeDecodeError:
        sys.exit("금지어 목록이 UTF-8 이 아님")
    # 긴 말부터 맞춰야 짧은 말이 먼저 걸려 나머지가 남지 않는다.
    return re.compile("|".join(map(re.escape, sorted(words, key=len, reverse=True))), re.I) if words else None


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, check=True).stdout.decode("utf-8", "replace")


def scan(pattern):
    found = []
    for name in filter(None, git("ls-files", "-z", "--cached", "--others", "--exclude-standard").split("\0")):
        if pattern.search(normal(name)):
            found.append("파일명: " + name)
        if not os.path.isfile(name):
            continue
        with open(name, "rb") as f:
            data = f.read()
        if b"\0" in data:
            continue
        for number, line in enumerate(data.decode("utf-8", "replace").split("\n"), 1):
            if pattern.search(normal(line)):
                found.append("%s:%d" % (name, number))
    for entry in filter(None, git("log", "--all", "-z", "--format=%h %B").split("\0")):
        commit, message = entry.split(" ", 1)
        if pattern.search(normal(message)):
            found.append("커밋 메시지: " + commit)
    return found


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    pattern = load()
    if sys.argv[1:] == ["mask"]:
        text = normal(sys.stdin.buffer.read().decode("utf-8", "replace"))
        sys.stdout.write(pattern.sub("[가림]", text) if pattern else text)
        return 0
    if sys.argv[1:] != ["scan"]:
        sys.exit("사용법: private_words.py scan|mask")
    if pattern is None:
        print("금지어 목록이 없거나 비어 있음 (%s)" % LIST)
        return SKIP
    found = scan(pattern)
    print("\n".join(pattern.sub("[가림]", normal(line)) for line in found))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
