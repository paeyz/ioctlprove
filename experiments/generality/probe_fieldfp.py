#!/usr/bin/env python3
"""도달 못 한 retrieve 함수의 성격 + 필드 기반 전파의 모호도(오탐 상한) 측정. 읽기 전용."""
import json, re, sys
from collections import Counter, defaultdict, deque
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ioctl_fw import astutil, cpp, driverside, interproc  # noqa: E402

SPECS = json.loads((ROOT / "experiments/driver_hunt/targets.json").read_text())
RETR = re.compile(r"WdfRequestRetrieveInputBuffer|WdfRequestRetrieveInputMemory"
                  r"|WdfRequestRetrieveUnsafeUserInputBuffer"
                  r"|AssociatedIrp\s*\.\s*SystemBuffer|Type3InputBuffer|->\s*UserBuffer")
REQP = re.compile(r"\b(PIRP|IRP\s*\*|WDFREQUEST|WDFQUEUE|PDEVICE_OBJECT)\b")
ESCAPE = re.compile(r"([A-Za-z_]\w*)\s*->\s*([A-Za-z_]\w*)\s*=\s*[^;]*?"
                    r"(AssociatedIrp\s*\.\s*SystemBuffer|Type3InputBuffer|UserBuffer)")


def dispatch_roots(chain):
    d = (chain.get("driver") or chain) if isinstance(chain, dict) else {}
    r = set()
    for k in ("dispatch_functions", "dispatch", "handlers"):
        v = d.get(k)
        if isinstance(v, dict):
            r |= {x for x in v.values() if isinstance(x, str)}
        elif isinstance(v, (list, tuple)):
            r |= {x for x in v if isinstance(x, str)}
    if d.get("handler"):
        r.add(d["handler"])
    return r


def main():
    import sys as _s; _s.stdout = open("/tmp/w30/f.txt","w")
    tot = Counter()
    per = []
    fieldkeys = defaultdict(lambda: [0, 0])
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
        roots = {r for r in dispatch_roots(chain) if r in idx.funcs}
        has_retr = {nm for nm, fi in idx.funcs.items()
                    if RETR.search(astutil.source(fi.data, fi.node))}
        seen, fr = set(roots), deque(roots)
        while fr:
            nm = fr.popleft()
            fi = idx.funcs.get(nm)
            if fi is None:
                continue
            for n in astutil.walk(fi.node):
                if n.type == "call_expression":
                    f = n.child_by_field_name("function")
                    if f is not None and f.type == "identifier":
                        c = astutil.source(fi.data, f)
                        if c in idx.funcs and c not in seen:
                            seen.add(c); fr.append(c)
        unreach = sorted(has_retr - seen)
        selfcontained = 0
        for nm in unreach:
            fi = idx.funcs[nm]
            dcl = fi.node.child_by_field_name("declarator")
            ptxt = astutil.source(fi.data, dcl) if dcl is not None else ""
            if REQP.search(ptxt):
                selfcontained += 1
        for nm, fi in idx.funcs.items():
            txt = astutil.source(fi.data, fi.node)
            for m in ESCAPE.finditer(txt):
                fieldkeys[(spec["name"], m.group(2))][0] += 1
        prodfields = {k[1] for k in fieldkeys if k[0] == spec["name"]}
        if prodfields:
            rd = re.compile(r"->\s*(" + "|".join(re.escape(f) for f in prodfields) + r")\b")
            for nm, fi in idx.funcs.items():
                for m in rd.finditer(astutil.source(fi.data, fi.node)):
                    fieldkeys[(spec["name"], m.group(1))][1] += 1
        per.append((spec["name"], len(has_retr), len(seen & has_retr),
                    len(unreach), selfcontained))
        tot["retr"] += len(has_retr); tot["reach"] += len(seen & has_retr)
        tot["unreach"] += len(unreach); tot["self"] += selfcontained

    print(f"{'target':<16}{'retr':>6}{'도달':>6}{'미도달':>7}{'그중 요청핸들 파라미터':>24}")
    for nm, nr, rr, u, s in per:
        print(f"{nm[:15]:<16}{nr:>6}{rr:>6}{u:>7}{s:>24}")
    print(f"{'합계':<16}{tot['retr']:>6}{tot['reach']:>6}{tot['unreach']:>7}{tot['self']:>24}")
    if tot["unreach"]:
        print(f"\n미도달 중 독립 분석 가능(요청 핸들 수신): {tot['self']}/{tot['unreach']}"
              f" = {tot['self']*100//tot['unreach']}%")
    print("\n=== 필드 기반 전파를 한다면: (타입생략) 필드키별 생산/읽기 지점 ===")
    rows = sorted(fieldkeys.items(), key=lambda kv: -kv[1][1])
    for (drvn, fld), (p, r) in rows[:25]:
        print(f"  {drvn[:14]:<15}{fld:<28} 생산 {p:>3}  읽기 {r:>4}  -> 오탐후보 {max(0,r-p):>4}")
    if rows:
        P = sum(v[0] for v in fieldkeys.values()); R = sum(v[1] for v in fieldkeys.values())
        print(f"  합계: 생산 {P}, 읽기 {R}  -> 필드 기반 전파 시 오탐 후보 상한 {max(0,R-P)}")
main()
