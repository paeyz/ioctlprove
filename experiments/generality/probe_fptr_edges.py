#!/usr/bin/env python3
"""**함수 포인터 등록**으로 호출그래프를 이으면 도달률이 얼마나 오르는가 (읽기 전용)."""
import json
import re
import sys
from collections import Counter, defaultdict, deque
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ioctl_fw import astutil, cpp, driverside, interproc  # noqa: E402

SPECS = json.loads((ROOT / "experiments/driver_hunt/targets.json").read_text())
RETR = re.compile(r"WdfRequestRetrieveInputBuffer|WdfRequestRetrieveInputMemory"
                  r"|WdfRequestRetrieveUnsafeUserInputBuffer"
                  r"|AssociatedIrp\s*\.\s*SystemBuffer|Type3InputBuffer|->\s*UserBuffer")


def fptr_registrations(drv, funcs):
    """필드 이름 -> 그 필드에 대입된 **알려진 함수** 집합."""
    reg = defaultdict(set)
    for path, data in drv.items():
        root = astutil.tree(data, path=path)
        for n in astutil.walk(root):
            lhs = rhs = None
            if n.type == "assignment_expression":
                lhs, rhs = n.child_by_field_name("left"), n.child_by_field_name("right")
            elif n.type == "initializer_pair":
                lhs, rhs = n.child_by_field_name("designator"), n.child_by_field_name("value")
            if lhs is None or rhs is None:
                continue
            r = astutil.source(data, rhs).strip().lstrip("&").strip()
            if r not in funcs:
                continue
            lt = astutil.source(data, lhs)
            m = re.findall(r"[A-Za-z_]\w*", lt)
            if not m:
                continue
            reg[m[-1]].add(r)        # 말단 필드 이름
    return reg


def main():
    tot = Counter()
    print(f"{'target':<16}{'retr함수':>9}{'직접도달':>9}{'+등록':>7}{'총도달':>8}{'등록필드':>9}")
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
        except Exception:
            continue
        handler = (chain.get("driver") or chain).get("handler") if isinstance(chain, dict) else None
        if not handler:
            continue
        funcs = set(idx.funcs)
        reg = fptr_registrations(drv, funcs)
        has_retr = {nm for nm, fi in idx.funcs.items()
                    if RETR.search(astutil.source(fi.data, fi.node))}

        def reach(use_reg):
            seen, q = {handler}, deque([handler])
            while q:
                nm = q.popleft()
                fi = idx.funcs.get(nm)
                if fi is None:
                    continue
                for n in astutil.walk(fi.node):
                    if n.type != "call_expression":
                        continue
                    fnn = n.child_by_field_name("function")
                    if fnn is None:
                        continue
                    nxt = set()
                    if fnn.type == "identifier":
                        c = astutil.source(fi.data, fnn)
                        if c in funcs:
                            nxt.add(c)
                    elif use_reg:
                        m = re.findall(r"[A-Za-z_]\w*", astutil.source(fi.data, fnn))
                        if m:
                            nxt |= reg.get(m[-1], set())
                    for c in nxt:
                        if c not in seen:
                            seen.add(c); q.append(c)
            return seen

        base = len(has_retr & reach(False))
        full = len(has_retr & reach(True))
        print(f"{spec['name'][:15]:<16}{len(has_retr):>9}{base:>9}{full - base:>7}{full:>8}{len(reg):>9}")
        tot["retr"] += len(has_retr); tot["base"] += base; tot["full"] += full
    print(f"{'합계':<16}{tot['retr']:>9}{tot['base']:>9}{tot['full']-tot['base']:>7}{tot['full']:>8}")
    print(f"\n도달률: {100.0*tot['base']/max(1,tot['retr']):.0f}% → "
          f"**{100.0*tot['full']/max(1,tot['retr']):.0f}%**")


if __name__ == "__main__":
    main()
