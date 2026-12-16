#!/usr/bin/env python3
""""처리 함수를 찾지 못함" 85건이 **포인터 때문인가**를 검증 (읽기 전용)."""
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ioctl_fw import astutil, cpp, interproc  # noqa: E402

SPECS = json.loads((ROOT / "experiments/driver_hunt/targets.json").read_text())
RETR = re.compile(r"WdfRequestRetrieve\w*|AssociatedIrp\s*\.\s*SystemBuffer"
                  r"|Type3InputBuffer|->\s*UserBuffer")


def main():
    agg = Counter()
    per = {}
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
        except Exception:
            continue
        known = set(idx.funcs)
        d, direct, indirect, member, escape = Counter(), 0, 0, 0, 0
        for path, data in drv.items():
            root = astutil.tree(data, path=path)
            for n in astutil.walk(root):
                if n.type == "call_expression":
                    fn = n.child_by_field_name("function")
                    if fn is None:
                        continue
                    if fn.type == "identifier":
                        nm = astutil.source(data, fn)
                        if nm in known:
                            direct += 1
                        else:
                            d["호출 대상이 색인에 없음(외부/다른 파일)"] += 1
                    elif fn.type == "field_expression":
                        member += 1
                    elif fn.type in ("parenthesized_expression", "pointer_expression"):
                        indirect += 1        # (*fp)()
                if n.type == "assignment_expression":
                    l = n.child_by_field_name("left")
                    r = n.child_by_field_name("right")
                    if l is not None and r is not None and l.type == "field_expression":
                        if RETR.search(astutil.source(data, r)):
                            escape += 1
        per[spec["name"]] = dict(direct=direct, member=member, indirect=indirect,
                                 escape=escape, unresolved=d["호출 대상이 색인에 없음(외부/다른 파일)"])
        for k, v in per[spec["name"]].items():
            agg[k] += v

    print(f"{'target':<16}{'직접':>7}{'멤버(fp)':>10}{'(*fp)':>8}{'버퍼탈출':>10}{'미색인':>9}")
    for k, v in sorted(per.items(), key=lambda x: -x[1]["member"] - x[1]["indirect"]):
        print(f"{k[:15]:<16}{v['direct']:>7}{v['member']:>10}{v['indirect']:>8}"
              f"{v['escape']:>10}{v['unresolved']:>9}")
    print(f"{'합계':<16}{agg['direct']:>7}{agg['member']:>10}{agg['indirect']:>8}"
          f"{agg['escape']:>10}{agg['unresolved']:>9}")
    tot_ind = agg["member"] + agg["indirect"]
    print(f"\n간접 호출 {tot_ind} / 전체 호출 {agg['direct'] + tot_ind + agg['unresolved']}"
          f" = {100.0 * tot_ind / max(1, agg['direct'] + tot_ind + agg['unresolved']):.1f}%")
    print(f"버퍼가 구조체 필드로 탈출하는 지점: {agg['escape']}")
    out = Path(__file__).resolve().parent / "why_blocked.json"
    out.write_text(json.dumps(per, indent=1, ensure_ascii=False))
    print(f"→ {out}")


if __name__ == "__main__":
    main()
