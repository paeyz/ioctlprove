#!/usr/bin/env python3
"""'처리 함수를 찾지 못함' 90건의 원인 분해 (읽기 전용)."""
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ioctl_fw import astutil, interproc, cpp  # noqa: E402

RETRIEVE = re.compile(
    rb"WdfRequestRetrieveInputBuffer|WdfRequestRetrieveInputMemory"
    rb"|WdfRequestRetrieveUnsafeUserInputBuffer"
    rb"|AssociatedIrp\s*\.\s*SystemBuffer|UserBuffer")

SPECS = json.loads((ROOT / "experiments/driver_hunt/targets.json").read_text())


def main():
    print(f"{'target':<16}{'files':>6}{'retr_sites':>11}{'funcs_idx':>10}"
          f"{'fp_calls':>9}{'member_calls':>13}")
    agg = Counter()
    for spec in SPECS:
        drv = {}
        for rel in spec["driver"]:
            p = ROOT / rel
            if p.exists():
                drv[str(p)] = p.read_bytes()
        if not drv:
            continue
        retr = sum(len(RETRIEVE.findall(d)) for d in drv.values())
        try:
            macros = cpp.collect_macros({k: v.decode("utf-8", "replace") for k, v in drv.items()})
            idx = interproc.ProjectIndex(drv, macros)
            nfunc = len(idx.funcs)
        except Exception as e:
            nfunc = -1
        fp = member = 0
        for path, data in drv.items():
            root = astutil.tree(data, path=path)
            for n in astutil.walk(root):
                if n.type != "call_expression":
                    continue
                fn = n.child_by_field_name("function")
                if fn is None:
                    continue
                if fn.type == "field_expression":
                    member += 1
                elif fn.type in ("parenthesized_expression", "pointer_expression"):
                    fp += 1
        print(f"{spec['name'][:15]:<16}{len(drv):>6}{retr:>11}{nfunc:>10}{fp:>9}{member:>13}")
        agg["retr"] += retr; agg["member"] += member; agg["fp"] += fp
    print(f"\n합계: retrieve 사이트 {agg['retr']}, 멤버/포인터 경유 호출 {agg['member']}, 역참조 호출 {agg['fp']}")


if __name__ == "__main__":
    main()
