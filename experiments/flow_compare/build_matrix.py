#!/usr/bin/env python3
"""최종 비교 매트릭스."""
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "joern_hybrid"))
from joern_defuse_poc import alias_closure, select_guards  # noqa: E402  (Joern PoC 규칙 재사용)
from ioctl_fw import structs  # noqa: E402
from ioctl_fw.cpp import collect_macros, expand_includes  # noqa: E402

CASE2P = {"t0_direct": "T0", "t1_retval": "T1", "t1fp_argsens": "T1FP", "t2a_localalias": "T2A",
          "t2b_structfield": "T2B", "t2c_doubleptr": "T2C", "t2fp_otherobj": "T2FP",
          "t3_interproc": "T3", "t3fp_othercaller": "T3FP"}
FLOW_GROUP = {"T0": "대조군", "T1": "①반환값", "T1FP": "①반환값(FP)", "T2A": "②포인터별칭(지역)",
              "T2B": "②포인터별칭(구조체필드)", "T2C": "②포인터별칭(이중간접)", "T2FP": "②포인터별칭(FP)",
              "T3": "③함수간필드", "T3FP": "③함수간필드(FP)"}
SETNAME = {"SET_A": 0, "SET_B": 1}


def parse_joern(path):
    cases, cur = {}, None
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        p = line.split("\t")
        if p[0] == "CASE":
            cur = p[1]
            cases[cur] = {"buf": p[2].replace("buf=", ""), "flow": {}, "paths": [],
                          "asgn": [], "ifret": [], "guards": [], "loopc": [], "calleeloop": []}
        elif cur is None:
            continue
        elif p[0] == "FLOW":
            cases[cur]["flow"] = dict(kv.split("=") for kv in p[1:])
        elif p[0] == "PATH":
            cases[cur]["paths"].append((p[1], p[2]))
        elif p[0] == "GUARD":
            cases[cur]["guards"].append(p[1])
        elif p[0] == "LOOPC":
            cases[cur]["loopc"].append(p[1])
        elif p[0] == "CALLEELOOP":
            cases[cur]["calleeloop"].append((p[1], p[2]))
        elif p[0] == "ASGN":
            cases[cur]["asgn"].append({"lhs": p[1], "hasCall": p[2] == "1", "idents": p[3],
                                       "rhs": p[4] if len(p) > 4 else ""})
        elif p[0] == "IFRET":
            cases[cur]["ifret"].append({"line": p[1], "cond": p[2], "idents": p[3] if len(p) > 3 else ""})
    return cases


def consts_for_cases():
    src = HERE / "src"
    raw = {str(f): f.read_text(encoding="utf-8", errors="replace")
           for f in src.iterdir() if f.suffix in (".c", ".h")}
    expanded = expand_includes(raw)
    macros = collect_macros(expanded)
    types = structs.parse_types({p: t.encode("utf-8") for p, t in expanded.items()}, macros)
    return types._macros


def joern_engine_verdict(P, j):
    """Stage A: Joern 엔진 단독. 경로 내용으로 판정(흐름 수만으로는 자명한 동일-표현식 흐름과 구분 불가)."""
    b2g, b2l = int(j["flow"].get("B2G", 0)), int(j["flow"].get("B2L", 0))
    cross = [(w, pt) for (w, pt) in j["paths"] if "RET" in pt.split(" => ")]
    resolved = set()
    for _, pt in cross:
        for m in re.finditer(r"\w+\(\s*\w+\s*,\s*(SET_[AB])\s*\)", pt):
            resolved.add(SETNAME[m.group(1)])
    return {"buf_attribution": (b2g + b2l) > 0, "cross_fn_return": bool(cross),
            "callsite_resolved_sets": sorted(resolved),
            "cross_paths": [pt for _, pt in cross][:2]}


def joern_rule_verdict(P, j, consts):
    """Stage B: Joern PoC 규칙(별칭 폐포 + 가드 판정) 그대로 적용. 케이스 전용 규칙 추가 없음."""
    buf = j["buf"]
    alias = alias_closure(buf, j["asgn"], consts)
    guards = select_guards(j["ifret"], buf, alias)
    resolvable = [g for g in guards if buf + "->" in g[1]]
    return {"alias": sorted(alias.keys()), "guards_selected": [(l, c[:44]) for l, c in guards],
            "guards_resolvable": [(l, c[:44]) for l, c in resolvable]}


def main():
    ts = {r["case"]: r for r in json.loads((HERE / "results_treesitter.json").read_text(encoding="utf-8"))}
    jo = parse_joern(HERE / "joern_flow.log")
    consts = consts_for_cases()

    rows = []
    for case, P in CASE2P.items():
        t = ts[case]
        j = jo.get(P, {"buf": "", "flow": {}, "paths": [], "asgn": [], "ifret": [], "guards": [], "loopc": [], "calleeloop": []})
        A = joern_engine_verdict(P, j)
        B = joern_rule_verdict(P, j, consts)
        rows.append({"case": case, "P": P, "group": FLOW_GROUP[P], "kind": t["kind"],
                     "treesitter": {"verdict": t["verdict"], "note": t["note"],
                                    "linked": t["measure"].get("linked"), "symbolic": t["measure"].get("symbolic")},
                     "joern_engine": A, "joern_rules": B, "joern_flow_counts": j["flow"]})

    print("=" * 118)
    print(f"{'흐름':<22}{'케이스':<18}{'tree-sitter':<30}{'Joern 엔진 단독':<30}{'Joern+PoC규칙':<18}")
    print("=" * 118)
    for r in rows:
        A, B = r["joern_engine"], r["joern_rules"]
        ja = ("✅교차복원" + (f"(set{A['callsite_resolved_sets']})" if A["callsite_resolved_sets"] else "")) \
             if A["cross_fn_return"] else ("✅버퍼귀속" if A["buf_attribution"] else "❌귀속/교차 없음")
        jb = "✅해석가능" if B["guards_resolvable"] else ("⚠️식별만" if B["guards_selected"] else "❌미식별")
        print(f"{r['group']:<22}{r['case']:<18}{r['treesitter']['note']:<30}{ja:<30}{jb:<18}")

    print("\n" + "-" * 118)
    print("false flow 평가 (FP 케이스: 입력에 귀속되면 안 되는 접근)")
    print("-" * 118)
    for r in rows:
        if "FP" not in r["P"]:
            continue
        A = r["joern_engine"]
        tsfp = "🔴" if r["treesitter"]["verdict"] == "false_flow" else (
               "⚠️심볼릭(모호)" if r["treesitter"]["verdict"] in ("ambiguous_fp", "partial_symbolic") else "⬜없음")
        jfp = "🔴버퍼귀속" if A["buf_attribution"] else (
              f"⬜없음(교차경로 set{A['callsite_resolved_sets']} 로 구분)" if A["callsite_resolved_sets"] else "⬜없음")
        print(f"  {r['case']:<20} tree-sitter={tsfp:<18} joern_engine={jfp}")

    print("\n" + "-" * 118)
    print("Joern 엔진이 복원한 교차함수 경로(증거)")
    print("-" * 118)
    for r in rows:
        for pt in r["joern_engine"]["cross_paths"]:
            print(f"  [{r['P']}] {pt[:150]}")

    out = HERE / "results_matrix.json"
    out.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n→ {out}")


if __name__ == "__main__":
    main()
