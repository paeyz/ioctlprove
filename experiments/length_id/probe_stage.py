#!/usr/bin/env python3
"""'접근 인식 → 길이 식별 → S 생성 → 판정' 단계별 측정 (읽기 전용)."""
import json, re, sys
from collections import Counter
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ioctl_fw import cpp, defuse, safety, structs  # noqa: E402

OUT = open(sys.argv[1] if len(sys.argv) > 1 else "/tmp/w31/stage.txt", "w")
def say(*a): print(*a, file=OUT); OUT.flush()
SPECS = json.loads((ROOT / "experiments/driver_hunt/targets.json").read_text())

def rd(ps):
    o = {}
    for p in ps:
        fp = ROOT / p
        try: o[str(fp)] = fp.read_bytes()
        except OSError: pass
    return o

agg, det, reason = Counter(), [], Counter()
for spec in SPECS:
    drv, usr, hdr = rd(spec["driver"]), rd(spec["user"]), rd(spec["header"])
    if not drv: continue
    if not usr: usr = dict(hdr) or dict(drv)
    try:
        raw = {}
        for g in (hdr, drv, usr):
            for pp, dd in g.items(): raw[pp] = dd.decode("utf-8", "replace")
        expanded = cpp.expand_includes(raw)
        macros = cpp.collect_macros(expanded)
        T = structs.parse_types({pp: t.encode("utf-8") for pp, t in expanded.items()}, macros)
        consts = T._macros
        du = defuse.analyze(usr, drv, hdr)
    except Exception as e:
        say(f"[{spec['name']}] 실패 {type(e).__name__}: {e}"); continue
    for case in du["cases"]:
        io = case.get("ioctl") or "?"
        if not case.get("supported"):
            e = re.sub(r"\(.*?\)", "", str(case.get("error", "?"))).strip()[:46]
            agg[f"S0_fail:{e}"] += 1; continue
        agg["S0_supported"] += 1
        ib = case.get("input_buffer") or {}
        st = ib.get("struct")
        nacc = len(case.get("accesses") or []) + len(case.get("index_uses") or []) \
            + len(case.get("copy_sites") or [])
        lin = ib.get("length") or {}
        haslen = bool(lin.get("vars") or lin.get("exprs"))
        try:
            vc = safety.verify_case(case, T, consts, drv, macros)
        except Exception as ex:
            agg["S_verify_except"] += 1
            det.append((spec["name"], io, "EXC", f"{st}: {type(ex).__name__} {ex}")); continue
        obl = vc.get("S_obligations") or []
        lay = T.layout(st) if st else None
        stage = ("S1_no_access" if nacc == 0 else
                 "S2_no_length" if not haslen else
                 "S3_no_obligation" if not obl else "S4_ok")
        agg[stage] += 1
        if lay is None: agg["X_no_layout"] += 1
        if stage != "S4_ok":
            det.append((spec["name"], io, stage,
                        f"{st} lay={'OK' if lay else 'None'} acc={nacc} "
                        f"f={len(case.get('fields') or [])} len={haslen}"))
        for o in obl:
            agg["V_" + (o.get("direct", {}).get("status") or "unknown")] += 1
        for u in (vc.get("unknown") or []):
            reason[re.sub(r"'.*?'", "'…'", str(u))[:76]] += 1

say("=== 단계별 ===")
for k in sorted(agg):
    say(f"  {agg[k]:>4}  {k}")
say("\n--- 막힌 case 상세 ---")
for d, io, s, m in det:
    say(f"  {d[:12]:<13}{s:<18}{io[:34]:<35}{m}")
say("\n--- unknown 사유 ---")
for k, v in reason.most_common(15): say(f"  {v:>4}  {k}")
