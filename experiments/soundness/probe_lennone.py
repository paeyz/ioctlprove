#!/usr/bin/env python3
"""입력 길이 미식별(len=None) case 를 **분석 실패 / 길이 불필요**로 가른다 (읽기 전용)."""
import json, re, sys
from collections import Counter
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ioctl_fw import safety, defuse  # noqa: E402
specs = json.loads((ROOT / sys.argv[1]).read_text())
OUT = open(sys.argv[2], "w")
def say(*a): print(*a, file=OUT); OUT.flush()
def rd(ps):
    o = {}
    for p in ps:
        fp = ROOT / p
        try: o[str(fp)] = fp.read_bytes()
        except OSError: pass
    return o
cnt = Counter()
for sp in specs:
    drv, usr, hdr = rd(sp["driver"]), rd(sp["user"]), rd(sp["header"])
    if not drv: continue
    usr = usr or dict(hdr) or dict(drv)
    du = defuse.analyze(usr, drv, hdr)
    res = {c.get("ioctl"): c for c in safety.analyze(usr, drv, hdr)["cases"]}
    seen = set()
    for c in du["cases"]:
        if not c.get("supported"):
            continue
        lin = (c.get("input_buffer") or {}).get("length") or {}
        if lin.get("vars") or lin.get("exprs") or lin.get("min_expr"):
            continue
        accs = list(c.get("accesses") or []) + list(c.get("copy_sites") or [])
        if not accs:
            continue
        key = (sp["name"], c["ioctl"])
        if key in seen: continue
        seen.add(key)
        reads = [a for a in accs if a.get("access") != "write"]
        vc = res.get(c["ioctl"]) or {}
        why = [u.get("reason") for u in vc.get("unknown") or [] if u.get("what") == "length-S"]
        if all(a.get("user_unreachable") for a in accs):
            cls = "길이 불필요: 사용자 도달 불가(RequestorMode 게이트)"
        elif not reads and (c.get("transfer") or {}).get("method") == 0 and (lin.get("out_vars") or lin.get("out_exprs")):
            cls = "길이 불필요: 출력 전용 쓰기(출력 길이로 판정)"
        elif (c.get("transfer") or {}).get("method") == 0 and (lin.get("out_vars") or lin.get("out_exprs")):
            cls = "부분: 쓰기는 출력 길이로 판정, 읽기는 길이 미식별"
        else:
            cls = "분석 실패: 입력 읽기에 대한 길이 정의 없음"
        cnt[cls] += 1
        say(f"{sp['name']:<14} {c['ioctl']:<34} 접근 {len(accs):>3} (읽기 {len(reads):>2})  {cls}")
        for w in why[:2]: say(f"{'':<16}└ {w}")
say("\n=== 분류 ===")
for k, v in cnt.most_common(): say(f"  {v:>3}  {k}")
