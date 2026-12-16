#!/usr/bin/env python3
"""불투명 '검증 API' 가드가 실제로 얼마나 있는지 측정 (읽기 전용)."""
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ioctl_fw import safety  # noqa: E402

SPECS = json.loads((ROOT / "experiments/driver_hunt/targets.json").read_text())
CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


def main():
    agg = Counter()
    hits = []
    for spec in SPECS:
        def rd(ps):
            o = {}
            for rel in ps:
                p = ROOT / rel
                if p.exists():
                    o[str(p)] = p.read_bytes()
            return o
        drv, usr, hdr = rd(spec["driver"]), rd(spec.get("user", [])), rd(spec.get("header", []))
        if not drv:
            continue
        try:
            r = safety.analyze(usr or hdr or drv, drv, hdr)
        except Exception as e:
            print(f"  !! {spec['name']}: {e}")
            continue
        for c in r.get("cases", []):
            if not c.get("supported"):
                continue
            buf = ((c.get("input_buffer") or {}).get("var")) or ""
            lin = (c.get("input_buffer") or {}).get("length") or {}
            lvars = set(lin.get("vars") or []) | set(lin.get("exprs") or [])
            for ob in c.get("S_obligations") or []:
                st = ob.get("direct", {}).get("status")
                agg[st] += 1
                for g in ob.get("K_used") or []:
                    names = CALL.findall(g)
                    names = [n for n in names if n not in ("sizeof", "if", "while", "return")]
                    if not names:
                        continue
                    has_buf = bool(buf) and re.search(r"\b%s\b" % re.escape(buf), g)
                    has_len = any(re.search(r"\b%s\b" % re.escape(v.split("->")[-1]), g)
                                  for v in lvars if v)
                    if has_buf and has_len:
                        agg["guard_call_buf_and_len"] += 1
                        hits.append((spec["name"], c.get("ioctl"), st, names[:2], g[:80]))
    print("의무 판정 분포:", {k: v for k, v in agg.items() if k in ("sat", "unsat", "unknown")})
    print("버퍼+길이를 함께 받는 호출이 붙은 가드:", agg["guard_call_buf_and_len"])
    for h in hits[:12]:
        print(f"   {h[0]:<14} {str(h[1])[:26]:<27} {h[2]:<8} {h[3]} :: {h[4]}")
    if not hits:
        print("   → 해당 패턴이 **현재 코퍼스의 의무 가드에 없다**. 규칙 추가는 측정 가능한")
        print("     이득이 없고 참 양성을 억제할 위험만 있으므로 넣지 않는다.")


if __name__ == "__main__":
    main()
