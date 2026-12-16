#!/usr/bin/env python3
"""공개 전 민감 문자열 검사 — 추적 중인 전체 파일을 본다."""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PATTERNS = {
    "커널 메모리 주소 흔적": r"FFFF[0-9A-Fa-f]{4}`?[0-9A-Fa-f]{8}",
    "위험 동작 인자":        r"IAcceptRisk\s*=\s*\$?[A-Za-z0-9]",
}

EXTRA = ROOT / ".prepublish_patterns"


def load_extra():
    """절차가 끝나지 않은 결함의 식별자는 소스에 박지 않고 추적하지 않는 파일에서 읽는다."""
    if not EXTRA.is_file():
        return {}
    out = {}
    for line in EXTRA.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out["로컬 패턴 %d" % (len(out) + 1)] = line
    return out


PATTERNS.update(load_extra())
SKIP_SUFFIX = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".bin", ".dmp", ".exe"}


def tracked():
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT,
                         capture_output=True, check=True).stdout
    return [p for p in out.decode("utf-8", "replace").split("\0") if p]


def main():
    files = tracked()
    hits = []
    me = Path(__file__).resolve().relative_to(ROOT).as_posix()
    for rel in files:
        p = ROOT / rel
        if rel == me or p.suffix.lower() in SKIP_SUFFIX or not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for why, pat in PATTERNS.items():
            for m in re.finditer(pat, text):
                line = text[:m.start()].count("\n") + 1
                hits.append((rel, line, why, m.group(0)[:40]))
    print(f"추적 파일 {len(files)}개 검사")
    if not hits:
        print("민감 문자열 없음 — 공개 가능")
        return 0
    print(f"\n!! 적중 {len(hits)}건:")
    for rel, line, why, s in hits[:40]:
        print(f"   {rel}:{line}  [{why}]  {s}")
    print("\n해당 파일을 저장소에서 빼고 .gitignore 에 추가하라.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
