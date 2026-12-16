#!/usr/bin/env python3
"""SAL1 주석 제거의 효과를 **같은 파일 집합**에서 A/B 측정."""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from ioctl_fw import astutil, interproc  # noqa: E402

SAL1 = re.compile(
    r"\|__\(\?:inout\|in\|out\|deref.*?\)\(\?:_\[A-Za-z0-9\]\+\)\*", re.S)


def count(files, use_sal1):
    """(ERROR 노드 수, 함수 수, 매개변수 이름이 타입처럼 보이는 함수 수)"""
    saved = astutil._SAL
    if not use_sal1:
        astutil._SAL = _PRE_PATCH
    try:
        errs = fns = badp = 0
        for raw in files:
            data = astutil.sanitize(raw)
            root = astutil.tree(raw)
            errs += sum(1 for n in astutil.walk(root) if n.type == "ERROR")
            idx = interproc.ProjectIndex({"x": data}, {})
            for fi in idx.func_by_key.values():
                fns += 1
                if any(re.fullmatch(r"P[A-Z0-9_]{2,}", p or "") for p in fi.params):
                    badp += 1
        return errs, fns, badp
    finally:
        astutil._SAL = saved


_orig_sal = astutil._SAL
_PRE_PATCH = re.compile(
    rb"(?<![A-Za-z0-9_])"
    rb"(_[A-Za-z][A-Za-z0-9_]*_|IN|OUT|OPTIONAL|WSPAPI|WINAPIV?|NTAPI|APIENTRY|CALLBACK|FAR"
    rb"|__inline|__forceinline|__cdecl|__stdcall|__fastcall)"
    rb"(?![A-Za-z0-9_])")


def _sanitize_no_sal1(raw):
    astutil._SAL = _PRE_PATCH
    try:
        return astutil.sanitize(raw)
    finally:
        astutil._SAL = _orig_sal


def main():
    specs = json.loads((HERE / "targets.json").read_text(encoding="utf-8"))
    print(f"{'대상':<16}{'ERROR(B→A)':>18}{'함수':>7}{'이름오추출(B→A)':>18}")
    print("-" * 62)
    tot = [0, 0, 0, 0]
    for sp in specs:
        files = []
        for rel in sp["driver"]:
            try:
                files.append((ROOT / rel).read_bytes())
            except OSError:
                pass
        if not files:
            continue
        eb, fb, pb = count(files, False)
        ea, fa, pa = count(files, True)
        print(f"{sp['name']:<16}{eb:>8} → {ea:<7}{fa:>7}{pb:>10} → {pa:<7}")
        tot[0] += eb; tot[1] += ea; tot[2] += pb; tot[3] += pa
    print("-" * 62)
    print(f"{'합계':<16}{tot[0]:>8} → {tot[1]:<7}{'':>7}{tot[2]:>10} → {tot[3]:<7}")


if __name__ == "__main__":
    main()
