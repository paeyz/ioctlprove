#!/usr/bin/env python3
"""타입 복구 실패 / 레이아웃 계산 실패 / S 생성 실패를 **분리** 측정 (읽기 전용)."""
import json, re, sys
from collections import Counter, deque
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ioctl_fw import astutil, cpp, defuse, interproc, mapper, safety, structs  # noqa: E402
OUT = open("/tmp/w30/layers.txt", "w")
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

def diag_layout(T, name, _seen=None):
    """layout() 이 None 인 **원인 필드**를 지목한다."""
    _seen = _seen or set()
    if name in _seen: return ("순환 참조", name)
    fields = T.structs.get(name)
    if not fields: return ("구조체 미등록", name)
    for f in fields:
        inner = None if f.get("ptr") else T._struct_of(f["type"])
        if inner:
            sub = T.layout(inner, _seen | {name})
            if sub is None:
                return diag_layout(T, inner, _seen | {name})
        else:
            esize, _ = T._scalar_size_align(f["type"], f.get("ptr") or 0)
            if esize is None:
                return (f"스칼라 크기 미상: {f['type']!r}", f"{name}.{f['name']}")
        for d in (f.get("dims") or []):
            if d is not None and not isinstance(d, int):
                return (f"배열 차원 비정수: {d!r}", f"{name}.{f['name']}")
    return ("원인 미특정(상위 성공?)", name)

def classify(T, macros, struct_or_decl, has_layout, n_obl):
    if struct_or_decl is None: return "L1 타입 복구(선언 미발견)"
    if not has_layout: return "L2 레이아웃 계산"
    if n_obl == 0: return "L3 S 생성"
    return "OK"

realA = Counter(); realdet = []; l2det = Counter(); unkreason = Counter()
standB = Counter(); standdet = []
for spec in SPECS:
    drv, usr, hdr = rd(spec["driver"]), rd(spec["user"]), rd(spec["header"])
    if not drv: continue
    if not usr: usr = dict(hdr) or dict(drv)
    try:
        raw = {}
        for g in (hdr, drv, usr):
            for p, d in g.items(): raw[p] = d.decode("utf-8", "replace")
        expanded = cpp.expand_includes(raw); macros = cpp.collect_macros(expanded)
        T = structs.parse_types({p: t.encode("utf-8") for p, t in expanded.items()}, macros)
        consts = T._macros
        chain0 = mapper.analyze(usr, drv, hdr)["driver"]
        idx = interproc.ProjectIndex(drv, macros)
    except Exception as e:
        say(f"[{spec['name']}] 준비 실패 {type(e).__name__}: {e}"); continue

    try:
        du = defuse.analyze(usr, drv, hdr)
        for c in du["cases"]:
            if not c.get("supported"):
                e = str(c.get("error", "?"))
                e = re.sub(r"\(.*?\)", "", e).strip()[:46]
                if "타입 해석 실패" in e:
                    dt = (c.get("input_buffer") or {}).get("decl_type")
                    realA["A_L1_type"] += 1
                    realdet.append((spec["name"], c.get("ioctl", "?"), "L1", f"decl={dt!r}"))
                else:
                    realA[f"A_other:{e}"] += 1
                continue
            st = c["input_buffer"]["struct"]
            lay = T.layout(st)
            if lay is None:
                realA["A_L2_layout"] += 1
                why, where = diag_layout(T, st)
                l2det[f"{why}  @ {where}"] += 1
                realdet.append((spec["name"], c.get("ioctl", "?"), "L2", f"{st}: {why} @ {where}"))
                continue
            try:
                vc = safety.verify_case(c, T, consts, drv, macros)
            except Exception as ex:
                realA["A_verify_except"] += 1; continue
            obl = vc.get("S_obligations") or []
            if not obl:
                realA["A_L3_S"] += 1
                realdet.append((spec["name"], c.get("ioctl", "?"), "L3", f"{st}: 접근 {len(c.get('accesses') or [])}"))
                continue
            realA["A_OK_cases"] += 1
            for o in obl:
                realA["A_obl_" + (o.get("direct", {}).get("status") or "unknown")] += 1
            for u in (vc.get("unknown") or []):
                unkreason[re.sub(r"'.*?'", "'…'", str(u))[:70]] += 1
    except Exception as e:
        say(f"[{spec['name']}] (A) 실패 {type(e).__name__}: {e}")

    has_retr = {nm for nm, fi in idx.funcs.items()
                if RETR.search(astutil.source(fi.data, fi.node))}
    roots = {r for r in (set(chain0.get("dispatch_functions") or []) | {chain0.get("handler")})
             if r and r in idx.funcs}
    seen, fr = set(roots), deque(roots)
    while fr:
        nm = fr.popleft(); fi = idx.funcs.get(nm)
        if fi is None: continue
        for n in astutil.walk(fi.node):
            if n.type == "call_expression":
                f = n.child_by_field_name("function")
                if f is not None and f.type == "identifier":
                    cc = astutil.source(fi.data, f)
                    if cc in idx.funcs and cc not in seen: seen.add(cc); fr.append(cc)
    az = defuse.Analyzer(drv, usr, macros, T)
    for nm in sorted(has_retr - seen):
        try:
            k = az.analyze_kernel_case(dict(chain0, handler=nm, dispatch_functions=[nm]),
                                       {"name": "__ENTRY__"})
        except Exception: standB["B_except"] += 1; continue
        if not k.get("supported"):
            e = re.sub(r"\(.*?\)", "", str(k.get("error", "?"))).strip()
            if "타입 해석 실패" in e:
                dt = (k.get("input_buffer") or {}).get("decl_type")
                standB["B_L1_type"] += 1
                standdet.append((spec["name"], nm, "L1", f"decl={dt!r}"))
            else:
                standB[f"B_other:{e[:40]}"] += 1
            continue
        st = k["input_buffer"]["struct"]
        lay = T.layout(st)
        if lay is None:
            standB["B_L2_layout"] += 1
            why, where = diag_layout(T, st)
            standdet.append((spec["name"], nm, "L2", f"{st}: {why} @ {where}"))
            continue
        na = len(k.get("accesses") or [])
        if na == 0:
            standB["B_no_access"] += 1; continue
        standB["B_L3_or_OK"] += 1
        standdet.append((spec["name"], nm, "L3?", f"{st}: layout OK size={lay['size']} 접근 {na}"))

say("=== (A) 실제 파이프라인 ===")
for k, v in sorted(realA.items()): say(f"  {v:>4}  {k}")
say("\n--- (A) L2 레이아웃 실패 원인 ---")
for k, v in l2det.most_common(): say(f"  {v:>4}  {k}")
say("\n--- (A) 상세 (L1/L2/L3 만) ---")
for d, io, L, msg in realdet: say(f"  {d[:12]:<13}{L:<5}{io[:30]:<31}{msg}")
say("\n--- (A) 기존 unknown 사유 ---")
for k, v in unkreason.most_common(12): say(f"  {v:>4}  {k}")
say("\n=== (B) 독립 진입점 모드 (진입점 확장 채택 시에만 유효) ===")
for k, v in sorted(standB.items()): say(f"  {v:>4}  {k}")
say("\n--- (B) 상세 ---")
for d, nm, L, msg in standdet: say(f"  {d[:12]:<13}{L:<5}{nm[:36]:<37}{msg}")
