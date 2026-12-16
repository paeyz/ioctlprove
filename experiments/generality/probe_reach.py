#!/usr/bin/env python3
"""retrieve 를 가진 함수가 핸들러에서 **이름 기반으로 도달 가능한가** (읽기 전용)."""
import json
import re
import sys
from collections import Counter, deque
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ioctl_fw import astutil, cpp, driverside, interproc  # noqa: E402

SPECS = json.loads((ROOT / "experiments/driver_hunt/targets.json").read_text())
RETR = re.compile(r"WdfRequestRetrieveInputBuffer|WdfRequestRetrieveInputMemory"
                  r"|WdfRequestRetrieveUnsafeUserInputBuffer"
                  r"|AssociatedIrp\s*\.\s*SystemBuffer|Type3InputBuffer|->\s*UserBuffer")
MAX_DEPTH = 5


def main():
    rows = []
    for spec in SPECS:
        drv = {}
        for rel in spec["driver"]:
            p = ROOT / rel
            if p.exists():
                drv[str(p)] = p.read_bytes()
        if not drv:
            continue
        macros = cpp.collect_macros({k: v.decode("utf-8", "replace") for k, v in drv.items()})
        try:
            idx = interproc.ProjectIndex(drv, macros)
            chain = driverside.analyze_driver(drv, macros)
        except Exception as e:
            rows.append((spec["name"], "오류", str(e)[:28], 0, 0, 0, 0)); continue
        handler = (chain.get("driver") or chain).get("handler") if isinstance(chain, dict) else None
        if not handler:
            rows.append((spec["name"], "핸들러 없음", "", 0, 0, 0, 0)); continue
        has_retr = set()
        for nm, fi in idx.funcs.items():
            if RETR.search(astutil.source(fi.data, fi.node)):
                has_retr.add(nm)
        seen, frontier, depth_of = {handler}, deque([(handler, 0)]), {handler: 0}
        indirect_on_frontier = 0
        while frontier:
            nm, d = frontier.popleft()
            fi = idx.funcs.get(nm)
            if fi is None:
                continue
            for n in astutil.walk(fi.node):
                if n.type != "call_expression":
                    continue
                fnn = n.child_by_field_name("function")
                if fnn is None:
                    continue
                if fnn.type != "identifier":
                    indirect_on_frontier += 1
                    continue
                c = astutil.source(fi.data, fnn)
                if c in idx.funcs and c not in seen:
                    seen.add(c); depth_of[c] = d + 1; frontier.append((c, d + 1))
        reach_retr = sorted(has_retr & seen, key=lambda x: depth_of.get(x, 99))
        within = [f for f in reach_retr if depth_of.get(f, 99) <= MAX_DEPTH]
        beyond = [f for f in reach_retr if depth_of.get(f, 99) > MAX_DEPTH]
        rows.append((spec["name"], handler[:22], "",
                     len(has_retr), len(reach_retr), len(within), len(beyond)))
    print(f"{'target':<16}{'handler':<24}{'retr함수':>9}{'도달':>6}{'≤5':>5}{'>5':>5}")
    agg = Counter()
    for nm, h, err, nr, rr, w, b in rows:
        print(f"{nm[:15]:<16}{h:<24}{nr:>9}{rr:>6}{w:>5}{b:>5}" + (f"  {err}" if err else ""))
        agg["retr"] += nr; agg["reach"] += rr; agg["within"] += w; agg["beyond"] += b
    print(f"{'합계':<16}{'':<24}{agg['retr']:>9}{agg['reach']:>6}{agg['within']:>5}{agg['beyond']:>5}")
    print(f"\nretrieve 보유 함수 {agg['retr']}개 중 핸들러에서 이름으로 도달 {agg['reach']}개"
          f" ({100.0*agg['reach']/max(1,agg['retr']):.0f}%)")
    print(f"  그중 깊이 ≤5 (현행이 보는 범위): {agg['within']},  깊이 >5 (현행이 놓침): {agg['beyond']}")
    print(f"  도달 불가: {agg['retr'] - agg['reach']}  ← 그래프 단절(간접 호출/미색인/등록 경유)")


if __name__ == "__main__":
    main()
