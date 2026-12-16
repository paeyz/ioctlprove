#!/usr/bin/env python3
"""기존 tree-sitter Def-Use(ioctl_fw/defuse.py) 로 케이스 측정."""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = Path(__file__).resolve().parent / "src"
sys.path.insert(0, str(ROOT))
from ioctl_fw import defuse  # noqa: E402

GT = {
    "t0_direct":        dict(guard={0}, loop={0},  kind="대조군 직접 필드"),
    "t1_retval":        dict(guard={0}, loop={0},  kind="반환값 전파"),
    "t1fp_argsens":     dict(guard={0}, loop={1},  kind="반환값 인자 민감도(가드 A/루프 B)"),
    "t2a_localalias":   dict(guard={0}, loop={0},  kind="지역 포인터 별칭"),
    "t2b_structfield":  dict(guard={0}, loop={0},  kind="구조체 필드 경유 별칭"),
    "t2c_doubleptr":    dict(guard={0}, loop={0},  kind="이중 간접"),
    "t2fp_otherobj":    dict(guard=set(), loop=set(), kind="다른 객체(입력 귀속되면 FP)"),
    "t3_interproc":     dict(guard=set(), loop={1},  kind="함수 간 필드 전파"),
    "t3fp_othercaller": dict(guard=set(), loop={0},  kind="호출부 구분(SET_B는 타객체)"),
}
FIELD_RE = re.compile(r"Sets\[(\d+)\]\.count")
SYMB_RE = re.compile(r"Sets\[([A-Za-z_]\w*)\]\.count")


def rd(paths):
    return {str(p): Path(p).read_bytes() for p in paths}


def measure(case):
    r = defuse.analyze(rd([SRC / "t_common.h"]), rd([SRC / f"{case}.c"]), rd([SRC / "t_common.h"]))
    c = next((x for x in r.get("cases", []) if x.get("ioctl") == "IOCTL_T"), None)
    if c is None or not c.get("supported"):
        return {"supported": False, "err": (c or {}).get("error", "IOCTL_T 케이스 없음")}
    guards, loops = [], []
    for k in c.get("kernel_constraints", []):
        idx, symb = set(), set()
        for f in k.get("fields", []):
            idx |= {int(m) for m in FIELD_RE.findall(f)}
            symb |= set(SYMB_RE.findall(f))
        row = {"expr": (k.get("expr") or "")[:44], "fn": k.get("function"), "idx": idx, "symb": symb,
               "fields": k.get("fields", [])}
        if k["effect"]["type"] == "reject":
            guards.append(row)
        elif k["effect"]["type"] == "loop_bound":
            loops.append(row)
    agg = lambda rows, key: set().union(*[r[key] for r in rows]) if rows else set()
    return {"supported": True, "guards": guards, "loops": loops,
            "guard_idx": agg(guards, "idx"), "loop_idx": agg(loops, "idx"),
            "guard_symb": agg(guards, "symb"), "loop_symb": agg(loops, "symb"),
            "linked": agg(guards, "idx") | agg(loops, "idx"),
            "symbolic": agg(guards, "symb") | agg(loops, "symb"),
            "aliases": [(a["var"], a["fields"], a.get("via")) for a in c.get("scalar_aliases", [])],
            "return_flows": [(x["var"], x["status"], x.get("field") or x.get("reason"))
                             for x in c.get("return_flows", [])]}


def verdict(case, m):
    g = GT[case]
    if not m["supported"]:
        return "unsupported", "🟡 degrade(명시)"
    probs, oks = [], []
    for site, exp in (("guard", g["guard"]), ("loop", g["loop"])):
        got, symb = m[f"{site}_idx"], m[f"{site}_symb"]
        wrong = got - exp
        if wrong:
            probs.append(f"🔴{site}→set{sorted(wrong)}(오귀속)")
        elif got == exp and exp:
            oks.append(f"{site}✅{sorted(exp)}")
        elif not exp and not got and not symb:
            oks.append(f"{site}⬜무귀속")
        elif symb:
            probs.append(f"⚠️{site} 심볼릭({','.join(sorted(symb))})")
        elif exp and not got:
            probs.append(f"❌{site} 미연결")
    if any(p.startswith("🔴") for p in probs):
        return "false_flow", " ".join(probs + oks)
    if probs:
        return ("partial" if oks else "miss"), " ".join(probs + oks)
    return "ok", " ".join(oks)


def main():
    rows = []
    print(f"{'case':<18}{'kind':<28}{'판정':<46}")
    print("-" * 96)
    for case in GT:
        m = measure(case)
        v, note = verdict(case, m)
        rows.append({"case": case, "kind": GT[case]["kind"],
                     "expect": {"guard": sorted(GT[case]["guard"]), "loop": sorted(GT[case]["loop"])},
                     "measure": {k: (sorted(x) if isinstance(x, set) else x) for k, x in m.items()},
                     "verdict": v, "note": note})
        print(f"{case:<18}{GT[case]['kind']:<28}{note:<46}")
        if m["supported"]:
            for q in m["guards"]:
                print(f"    guard fn={q['fn']:<12} idx={sorted(q['idx'])} symb={sorted(q['symb'])} expr={q['expr']}")
            for lp in m["loops"]:
                print(f"    loop  fn={lp['fn']:<12} idx={sorted(lp['idx'])} symb={sorted(lp['symb'])} expr={lp['expr']}")
            if m["aliases"]:
                print(f"    alias {m['aliases']}")
            rf = [x for x in m["return_flows"] if x[1] == "resolved"]
            if rf:
                print(f"    return→field {rf}")
    out = Path(__file__).resolve().parent / "results_treesitter.json"
    out.write_text(json.dumps(rows, ensure_ascii=False, indent=2,
                              default=lambda o: sorted(o) if isinstance(o, set) else str(o)), encoding="utf-8")
    print(f"\n→ {out}")


if __name__ == "__main__":
    main()
