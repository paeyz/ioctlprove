#!/usr/bin/env python3
"""분석 대상 드라이버 소스를 targets.lock.json 의 **커밋 핀** 그대로 가져온다."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = Path(__file__).resolve().parent / "targets.lock.json"


def git(*args, cwd=None):
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)


def head_of(path):
    r = git("rev-parse", "HEAD", cwd=path)
    return r.stdout.strip() if r.returncode == 0 else None


def fetch_one(name, spec, check_only):
    dest = ROOT / name
    want = spec["commit"]
    if (dest / ".git").is_dir():
        have = head_of(dest)
        if have == want:
            print(f"  = {name:<30} {want[:9]} 일치")
            return True
        if check_only:
            print(f"  ! {name:<30} {str(have)[:9]} != {want[:9]} (핀과 다름)")
            return False
        print(f"  ~ {name:<30} {str(have)[:9]} -> {want[:9]}")
        if git("fetch", "--depth", "1", "origin", want, cwd=dest).returncode != 0:
            git("fetch", "origin", cwd=dest)
        if git("checkout", "--detach", want, cwd=dest).returncode != 0:
            print(f"  - {name}: {want[:9]} 로 체크아웃 실패")
            return False
        return True
    if check_only:
        print(f"  ! {name:<30} 없음")
        return False
    print(f"  + {name:<30} 클론 {want[:9]}")
    if git("clone", "--filter=blob:none", spec["url"], str(dest)).returncode != 0:
        print(f"  - {name}: 클론 실패")
        return False
    if git("checkout", "--detach", want, cwd=dest).returncode != 0:
        print(f"  - {name}: {want[:9]} 로 체크아웃 실패")
        return False
    return True


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    check_only = "--check" in sys.argv
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    names = args or list(lock)
    unknown = [n for n in names if n not in lock]
    if unknown:
        print(f"targets.lock.json 에 없는 대상: {', '.join(unknown)}")
        return 2
    print(f"{'점검' if check_only else '가져오기'} — 대상 {len(names)}개")
    ok = sum(fetch_one(n, lock[n], check_only) for n in names)
    print(f"\n{ok}/{len(names)} {'일치' if check_only else '준비됨'}")
    return 0 if ok == len(names) else 1


if __name__ == "__main__":
    sys.exit(main())
