#!/usr/bin/env python3
"""진입점 확장이 의무 0개인 **진짜 이유**를 단계별로 분해 (읽기 전용)."""
import json, re, sys
from collections import Counter, deque
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ioctl_fw import astutil, cpp, defuse, interproc, mapper, safety, structs  # noqa: E402
OUT = open("/tmp/w30/reasons.txt", "w")
def say(*a): print(*a, file=OUT); OUT.flush()
SPECS = json.loads((ROOT / "experiments/driver_hunt/targets.json").read_text())
RETR = re.compile(r"WdfRequestRetrieveInputBuffer|WdfRequestRetrieveInputMemory"
                  r"|WdfRequestRetrieveUnsafeUserInputBuffer"
                  r"|AssociatedIrp\s*\.\s*SystemBuffer|Type3InputBuffer|->\s*UserBuffer")
def rd(ps):
    o = {}
    for p in ps:
        fp = ROOT / p
        try: o[str(fp)] = fp.read_bytes()
        except OSError: pass
    return o
err = Counter(); shape = Counter(); examples = []
for spec in SPECS:
    drv, usr, hdr = rd(spec["driver"]), rd(spec["user"]), rd(spec["header"])
    if not drv: continue
    if not usr: usr = dict(hdr) or dict(drv)
    try:
        raw = {}
        for g in (hdr, drv, usr):
            for p, d in g.items(): raw[p] = d.decode("utf-8", "replace")
        expanded = cpp.expand_includes(raw); macros = cpp.collect_macros(expanded)
        types = structs.parse_types({p: t.encode("utf-8") for p, t in expanded.items()}, macros)
        consts = types._macros
        chain0 = mapper.analyze(usr, drv, hdr)["driver"]
        idx = interproc.ProjectIndex(drv, macros)
    except Exception as e:
        say(f"[{spec['name']}] 준비 실패 {e}"); continue
    has_retr = {nm for nm, fi in idx.funcs.items()
                if RETR.search(astutil.source(fi.data, fi.node))}
    roots = {r for r in (set(chain0.get("dispatch_functions") or []) |
                         {chain0.get("handler")}) if r and r in idx.funcs}
    seen, fr = set(roots), deque(roots)
    while fr:
        nm = fr.popleft(); fi = idx.funcs.get(nm)
        if fi is None: continue
        for n in astutil.walk(fi.node):
            if n.type == "call_expression":
                f = n.child_by_field_name("function")
                if f is not None and f.type == "identifier":
                    c = astutil.source(fi.data, f)
                    if c in idx.funcs and c not in seen: seen.add(c); fr.append(c)
    az = defuse.Analyzer(drv, usr, macros, types)
    for nm in sorted(has_retr - seen):
        try:
            k = az.analyze_kernel_case(dict(chain0, handler=nm, dispatch_functions=[nm]),
                                       {"name": "__ENTRY__"})
        except Exception as e:
            err[f"예외: {type(e).__name__}"] += 1; continue
        if not k.get("supported"):
            e = re.sub(r"\(.*?\)", "", str(k.get("error", "?"))).strip()
            err[e[:52]] += 1
            continue
        nf, na = len(k.get("fields") or []), len(k.get("accesses") or [])
        ni = len(k.get("index_uses") or []); nc = len(k.get("copy_sites") or [])
        shape[f"supported: fields={nf} accesses={na} index={ni} copy={nc}"] += 1
        try:
            k["user_side"] = az.analyze_user_struct(k["input_buffer"]["struct"])
            k["field_correspondence"] = defuse._correspond(k)
        except Exception:
            k.setdefault("user_side", []); k.setdefault("field_correspondence", [])
        k["user_path"] = "direct/unknown"
        try:
            vc = safety.verify_case(k, types, consts, drv, macros)
            nob = len(vc.get("S_obligations") or [])
            unsup = vc.get("unsupported") or vc.get("S_unsupported") or []
            shape[f"  -> 의무 {nob}, 변환불가 {len(unsup)}"] += 1
            if nob == 0 and len(examples) < 10:
                examples.append((spec["name"], nm, k["input_buffer"].get("struct"),
                                 nf, na, [str(u)[:70] for u in unsup][:3]))
        except Exception as e:
            shape[f"  -> verify 예외 {type(e).__name__}"] += 1
say("=== 미도달 retrieve 함수: supported 실패 사유 ===")
for e, n in err.most_common(): say(f"  {n:>4}  {e}")
say("\n=== supported 된 것들의 모양 ===")
for s, n in shape.most_common(): say(f"  {n:>4}  {s}")
say("\n=== 의무 0인 supported 사례 (드라이버, 함수, struct, fields, accesses, 변환불가) ===")
for d, nm, st, nf, na, u in examples:
    say(f"  {d[:12]:<13}{nm[:38]:<39}{str(st)[:22]:<23}f={nf} a={na}")
    for x in u: say(f"      변환불가: {x}")
