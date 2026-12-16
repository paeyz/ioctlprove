#!/usr/bin/env python3
"""Joern Def-Use 추출 PoC (a) — 산술 별칭 폐포 + 읽기/쓰기 S 재현 + 기존 Z3 연결."""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ioctl_fw import structs, safety, writes  # noqa: E402 (읽기 전용 참조)
from ioctl_fw.cpp import collect_macros, expand_includes, eval_const  # noqa: E402
import z3  # noqa: E402

HDR = ["public.h", "viosock.h", "vio_sockets.h"]
IDENT = re.compile(r"^[A-Za-z_]\w*$")


def parse_log(path):
    o = {"dup": [], "pfcount": None, "pf": None, "buf": None, "asgn": [], "ifret": [],
         "loops": [], "ipcalls": [], "walias": [], "wwrite": [], "fdc": []}
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        p = line.split("\t")
        k = p[0]
        if k == "PFCOUNT": o["pfcount"] = int(p[1])
        elif k == "PF": o["pf"] = p[1]
        elif k == "BUF": o["buf"] = p[1]
        elif k == "DUP": o["dup"].append(p[1:])
        elif k == "ASGN": o["asgn"].append({"lhs": p[1], "hasCall": p[2] == "1", "idents": p[3], "rhs": p[4] if len(p) > 4 else ""})
        elif k == "IFRET": o["ifret"].append({"line": p[1], "cond": p[2], "idents": p[3] if len(p) > 3 else ""})
        elif k == "LOOP": o["loops"].append({"fn": p[1], "line": p[2], "cond": p[3]})
        elif k == "IPCALL": o["ipcalls"].append({"callee": p[1], "line": p[2], "args": [a.strip() for a in p[3].split("|")]})
        elif k == "WALIAS": o["walias"].append({"fn": p[1], "lhs": p[2], "rhs": p[3], "base": p[4], "btype": p[5] if len(p) > 5 else ""})
        elif k == "WWRITE": o["wwrite"].append({"fn": p[1], "lhs": p[2], "rhs": p[3]})
        elif k == "FDC": o["fdc"].append({"fn": p[1], "lhs": p[2], "rhs": p[3]})
    return o


def alias_closure(buf, asgns, consts):
    """지역 스칼라 L 이 '입력 별칭'이 되는 조건(이름 하드코딩 없음):"""
    alias = {}
    changed = True
    while changed:
        changed = False
        for a in asgns:
            lhs = a["lhs"]
            if not IDENT.match(lhs) or lhs in alias or a["hasCall"]:
                continue
            ids = [i for i in a["idents"].split(",") if i]
            refs_input = (buf in ids) or any(i in alias for i in ids)
            if not refs_input:
                continue
            ok = all(i == buf or i in alias or eval_const(i, consts) is not None for i in ids)
            if ok:
                alias[lhs] = a["rhs"]
                changed = True
    return alias


def select_guards(ifret, buf, alias):
    """reject 가드 = then-분기 return + 조건이 buf 또는 (직접/전이)별칭 참조."""
    out = []
    for g in ifret:
        ids = [i for i in g["idents"].split(",") if i]
        if buf in ids or any(i in alias for i in ids):
            out.append((int(g["line"]), g["cond"]))
    return out


def build_types(sanitized_dir):
    raw = {str(f): f.read_text(encoding="utf-8", errors="replace")
           for f in Path(sanitized_dir).iterdir() if f.suffix in (".c", ".h")}
    expanded = expand_includes(raw)
    macros = collect_macros(expanded)
    exp_bytes = {p: t.encode("utf-8") for p, t in expanded.items()}
    types = structs.parse_types(exp_bytes, macros)
    return types, types._macros, macros


def make_translator(types, consts, buf, struct, pf, alias):
    return safety.Translator(types, consts, buf, struct, {pf: dict(alias)})


def K_terms(tr, pf, guards):
    terms, used, unknown = [], [], []
    for line, expr in guards:
        try:
            terms.append(z3.Not(safety.as_bool(safety.translate(tr, expr, pf))))
            used.append((line, expr))
        except Exception as e:
            unknown.append(f"K 가드 변환 실패(line {line}): {expr[:40]} :: {e}")
    return terms, used, unknown


def read_S(tr, types, struct, K):
    size = types.array_size(struct, safety._parse_path("Fdss[0].fd_array"))
    rows = []
    for k in (0, 1, 2):
        c = f"Fdss[{k}].fd_count"
        e, bits, _ = tr.var_for(c)
        notS = z3.Not(z3.ULE(e, z3.BitVecVal(size, bits)))
        rows.append({"set": k, "obligation": f"{c} <= {size}", "status": safety._solve(K + [notS], tr)["status"]})
    return size, rows


def write_S(j, tr, types, consts, macros, struct, K):
    notes = []
    wtarget = None
    for w in j["wwrite"]:
        m = re.match(r"([A-Za-z_]\w*)\[([^\]]+)\]", w["lhs"])
        if not m:
            continue
        ptr, idx = m.group(1), m.group(2).strip()
        al = next((a for a in j["walias"] if a["fn"] == w["fn"] and a["lhs"] == ptr), None)
        if not al:
            continue
        am = re.match(r"&\s*([A-Za-z_]\w*)->([A-Za-z_]\w*)\[(.+)\]$", al["rhs"])
        if not am:
            continue
        base, field, off = am.group(1), am.group(2), am.group(3).strip()
        if not IDENT.match(off):
            continue
        rv = types.resolve_var_type(al["btype"], macros)
        size = types.array_size(rv[0], [("field", field)]) if rv else None
        wtarget = {"fn": w["fn"], "base": base, "field": field, "off_param": off, "size": size, "loopvar": idx}
        break
    if not wtarget:
        return None, ["쓰기 대상(포인터-오프셋 별칭+인덱스 쓰기) 미식별 → write-S unsupported"]
    if not wtarget["size"]:
        return None, [f"쓰기 대상 {wtarget['base']}->{wtarget['field']} 배열 크기 미해석 → unsupported"]

    fdc_field = None
    for f in j["fdc"]:
        mm = re.match(r"[A-Za-z_]\w*->([A-Za-z_]\w*)\[", f["lhs"])
        if mm:
            fdc_field = mm.group(1)
    rel_ok = fdc_field is not None
    if not rel_ok:
        notes.append("FdCount=loopvar 관계 미식별 → 복사개수 상한 가정 없음(write-S 보수적으로 불가 처리)")

    calls = [c for c in j["ipcalls"] if c["callee"] == wtarget["fn"]]
    rows = []
    size = wtarget["size"]
    for c in calls:
        args = c["args"]
        if len(args) < 2:
            notes.append(f"{wtarget['fn']} 호출(line {c['line']}): 인자 부족 → unknown"); continue
        k = eval_const(args[-2], consts)
        off_expr = args[-1]
        if k not in (0, 1, 2):
            notes.append(f"{wtarget['fn']} 호출(line {c['line']}): set 인덱스 해석 실패({args[-2]}) → unknown"); continue
        off_sets = []
        if eval_const(off_expr, consts) == 0:
            off_sets = []
        elif fdc_field:
            for mm in re.finditer(re.escape(fdc_field) + r"\[([^\]]+)\]", off_expr):
                jv = eval_const(mm.group(1), consts)
                if jv is not None:
                    off_sets.append(jv)
            if not off_sets:
                notes.append(f"offset 식 해석 실패: {off_expr} → unknown"); continue
        else:
            notes.append(f"offset 식 {off_expr} 해석 불가(관계 미식별) → unknown"); continue

        Ck = tr.var_for(f"Fdss[{k}].fd_count")[0]
        R, offs, rel = [], [], []
        for jj in off_sets:
            Cj = tr.var_for(f"Fdss[{jj}].fd_count")[0]
            name = f"FdCount[{jj}]"
            if name not in tr.vars:
                tr.vars[name] = (z3.BitVec(name, 32), 32, False)
            Fj = tr.vars[name][0]
            if rel_ok:
                R.append(z3.ULE(Fj, Cj)); rel.append(f"FdCount[{jj}]<=Fdss[{jj}].fd_count")
            offs.append(z3.ZeroExt(32, Fj))
        off64 = offs[0] if len(offs) == 1 else (sum(offs[1:], offs[0]) if offs else z3.BitVecVal(0, 64))
        total = off64 + z3.ZeroExt(32, Ck)
        notS = z3.Not(z3.ULE(total, z3.BitVecVal(size, 64)))
        res = safety._solve(K + R + [notS], tr)
        rows.append({"set": k, "offset_sets": off_sets, "array_size": size,
                     "obligation": f"({'+'.join('FdCount[%d]'%x for x in off_sets) or '0'}) + Fdss[{k}].fd_count <= {size}",
                     "status": res["status"], "counterexample": res.get("counterexample")})
    tgt = f"{wtarget['base']}->{wtarget['field']}"
    return {"target": tgt, "size": size, "fn": wtarget["fn"], "rel_ok": rel_ok, "rows": rows}, notes


def writes_reference(ver, types, consts, macros):
    snap = ROOT / "eval/ground_truth" / "snapshots" / ver
    driver = {str(snap / "Device.c"): (snap / "Device.c").read_bytes()}
    try:
        obs, nts = writes.write_obligations(driver, macros, types, consts, "VIOSockSelect")
        return obs
    except Exception as e:
        return [{"error": str(e)}]


def gt_6of6(ver):
    snap = ROOT / "eval/ground_truth" / "snapshots" / ver
    gt = ROOT / "eval/ground_truth" / "ground_truth.json"
    def rd(ps): return {str(p): Path(p).read_bytes() for p in ps}
    r = safety.analyze(rd([snap / "viosocklib.c", snap / "native.c"]), rd([snap / "Device.c"]),
                       rd([snap / h for h in HDR]), ground_truth=json.loads(gt.read_text(encoding="utf-8")))
    c = next(x for x in r["cases"] if x.get("ioctl") == "IOCTL_SELECT")
    return (c.get("ground_truth_6of6") or {}).get("achieved")


def run(ver, expected):
    print(f"\n{'='*74}\n[{ver}] expected={expected}\n{'='*74}")
    log = ROOT / "joern_hybrid" / f"poc_{ver}.log"
    san = ROOT / "joern_hybrid" / f"{ver}_sanitized"
    j = parse_log(log)
    types, consts, macros = build_types(san)
    buf, pf, struct = j["buf"], j["pf"], "_VIRTIO_VSOCK_SELECT"

    alias = alias_closure(buf, j["asgn"], consts)
    guards = select_guards(j["ifret"], buf, alias)
    print(f"처리함수 후보 {j['pfcount']}개(중복 축약) → PF={pf} | 입력버퍼={buf}")
    print(f"별칭 폐포: {list(alias.keys())}")
    print(f"K 가드(선택): {[ (ln, e[:52]) for ln,e in guards ]}")

    copy_lines = [int(c['line']) for c in j['ipcalls'] if 'CopyFds' in c['callee']]
    first_access = min(copy_lines) if copy_lines else 10**9
    before = [ln for ln, _ in guards if ln < first_access]
    print(f"가드-선행성: 복사호출 최소라인={first_access}, 그 이전 가드 {len(before)}/{len(guards)}개")

    tr = make_translator(types, consts, buf, struct, pf, alias)
    K, usedK, unkK = K_terms(tr, pf, guards)

    # 2) 읽기 S
    rsize, rrows = read_S(tr, types, struct, K)
    print(f"\n[읽기 S] fd_array 크기={rsize}")
    for r in rrows:
        print(f"   set{r['set']}: {r['obligation']}  -> {r['status']}")
    read_verdict = "SAT(취약)" if any(r['status'] == 'sat' for r in rrows) else "UNSAT(안전)"

    # 3) 쓰기 S
    w, wnotes = write_S(j, tr, types, consts, macros, struct, K)
    print(f"\n[쓰기 S]")
    if w:
        print(f"   대상={w['target']} 크기={w['size']} 복사함수={w['fn']} 관계(FdCount<=count)={w['rel_ok']}")
        for r in w['rows']:
            print(f"   set{r['set']} offsets={r['offset_sets']}: {r['obligation']}  -> {r['status']}")
        write_verdict = "SAT(취약)" if any(r['status'] == 'sat' for r in w['rows']) else "UNSAT(안전)"
    else:
        write_verdict = "unsupported"
    for n in wnotes:
        print(f"   [note] {n}")
    for n in unkK:
        print(f"   [unknown] {n}")

    ref = writes_reference(ver, types, consts, macros)
    print(f"\n[writes.py(기존) 참조 의무 {len(ref)}건]")
    for o in ref:
        if 'error' in o:
            print(f"   ERROR {o['error']}"); continue
        print(f"   target={o['write_target']} size={o['array_size']} bound_set={o['bound_set']} offset_sets={o['offset_sets']}")

    if w:
        cum = next((r for r in w['rows'] if len(r['offset_sets']) == 2 and r['status'] == 'sat'), None)
        if cum and cum['counterexample']:
            m = cum['counterexample']
            def dec(n): return m.get(n, {}).get('dec')
            print(f"\n[반례(pre 누적 쓰기)] {cum['obligation']}")
            for n in ("Fdss[0].fd_count", "Fdss[1].fd_count", "Fdss[2].fd_count", "FdCount[0]", "FdCount[1]"):
                if n in m:
                    print(f"     {n} = {dec(n)}")
    return {"read": read_verdict, "write": write_verdict, "usedK": [l for l, _ in usedK], "alias": list(alias.keys()),
            "w": w, "ref_n": len([o for o in ref if 'error' not in o])}


def main():
    res = {}
    for ver, exp in (("pre", "VULN"), ("post", "SAFE")):
        res[ver] = run(ver, exp)
    print(f"\n{'#'*74}\n결과 구분 보고 (GT 는 tree-sitter 전체 파이프라인; Joern PoC 와 분리)\n{'#'*74}")
    for ver in ("pre", "post"):
        gt = gt_6of6(ver)
        r = res[ver]
        print(f"[{ver}] 기존 GT(tree-sitter)={gt}  ||  Joern PoC: 읽기S={r['read']}  쓰기S={r['write']}  "
              f"(K가드 라인={r['usedK']}, 별칭={r['alias']})")
    print("\n주의: Joern PoC 는 '추출→기존 Z3' 재현일 뿐 전면 이식 아님. GT 6/6 은 기존 파이프라인 결과.")


if __name__ == "__main__":
    main()
