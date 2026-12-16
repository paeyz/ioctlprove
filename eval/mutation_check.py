#!/usr/bin/env python3
"""UNSAT 정확도의 독립 검증 — 길이 검사 제거 변이(mutation)."""
import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ioctl_fw import astutil, defuse, safety  # noqa: E402

SETS = ["experiments/driver_hunt/targets.json", "experiments/real_drivers/targets_real.json",
        "experiments/soundness/targets_build.json"]
LEN_FIELD = re.compile(r"\b(?:Input|Output)BufferLength\b")
LEN_EXPR_FULL = re.compile(r"[A-Za-z_]\w*(?:\s*(?:->|\.)\s*\w+)*?\s*(?:->|\.)\s*Parameters\s*\.\s*\w+\s*\.\s*(?:Input|Output)BufferLength\b")
WDF_MIN = {"WdfRequestRetrieveInputBuffer": 1, "WdfRequestRetrieveOutputBuffer": 1,
           "WdfRequestRetrieveUnsafeUserInputBuffer": 1,
           "WdfRequestRetrieveUnsafeUserOutputBuffer": 1}
LEN_OBL = ("buffer-length", "copy-length")
_PURE_CALLS = {"FIELD_OFFSET", "UFIELD_OFFSET", "offsetof", "FIELD_SIZE", "RTL_FIELD_SIZE",
               "RTL_SIZEOF_THROUGH_FIELD", "sizeof"}


def rd(ps):
    o = {}
    for p in ps:
        fp = ROOT / p
        try:
            o[str(fp)] = fp.read_bytes()
        except OSError:
            pass
    return o


def specs():
    seen, out = set(), []
    for s in SETS:
        for sp in json.loads((ROOT / s).read_text()):
            key = (sp["name"], tuple(sp["driver"]))
            if key not in seen:
                seen.add(key)
                out.append(sp)
    return out


def mutate(data, path, names, flip_else=False):
    """길이를 언급하는 비교식을 비결정 값(`__mut_ndN`, 서로 다른 미선언 식별자)으로 바꾼다."""
    root = astutil.tree(data, path=path)
    edits, done, keep = [], [], {}
    counter = [0]

    def mentions(txt):
        return bool(LEN_FIELD.search(txt)) or any(
            re.search(r"\b%s\b" % re.escape(v), txt) for v in names)

    _REL = ("<", "<=", ">", ">=", "==", "!=")

    def put(nd, new):
        nl = data[nd.start_byte:nd.end_byte].count(b"\n") - new.count("\n")
        edits.append((nd.start_byte, nd.end_byte, new + "\n" * max(nl, 0)))
        done.append((nd.start_byte, nd.end_byte))

    def fn_of(nd):
        p = nd
        while p is not None and p.type != "function_definition":
            p = p.parent
        return p

    def nd_value(x):
        counter[0] += 1
        f = fn_of(x)
        if f is not None:
            for m in LEN_EXPR_FULL.finditer(astutil.source(data, x)):
                keep.setdefault((f.start_byte, f.end_byte), set()).add(" ".join(m.group(0).split()))
        return "(__mut_nd%d)" % counter[0]

    def neutralize(cnd):
        before = len(edits)
        for x in astutil.walk(cnd):
            if x.type != "binary_expression" or any(a <= x.start_byte < b for a, b in done):
                continue
            op = x.child_by_field_name("operator")
            if op is None or astutil.source(data, op).strip() not in _REL:
                continue
            if any(y.type == "call_expression" and astutil.call_name(data, y) not in _PURE_CALLS
                   and not astutil.call_name(data, y).startswith("(")
                   for y in astutil.walk(x)):
                continue
            if not mentions(astutil.source(data, x)):
                continue
            put(x, nd_value(x))
        if len(edits) == before and not any(a <= cnd.start_byte < b for a, b in done) \
                and not any(x.type == "call_expression" for x in astutil.walk(cnd)):
            put(cnd, nd_value(cnd))

    for nd in astutil.walk(root):
        if any(a <= nd.start_byte < b for a, b in done):
            continue
        if nd.type in ("if_statement", "conditional_expression", "while_statement",
                       "for_statement", "do_statement"):
            cnd = nd.child_by_field_name("condition")
            if cnd is not None and mentions(astutil.source(data, cnd)):
                neutralize(cnd)
        elif nd.type == "call_expression":
            fn = nd.child_by_field_name("function")
            nm = astutil.source(data, fn) if fn is not None else ""
            if nm in WDF_MIN:
                args = list(nd.child_by_field_name("arguments").named_children or [])
                k = WDF_MIN[nm]
                if len(args) > k:
                    put(args[k], "(0 * (%s))" % astutil.source(data, args[k]))
    for (fs, fe), exprs in keep.items():
        f = next((n for n in astutil.walk(root) if n.type == "function_definition"
                  and n.start_byte == fs and n.end_byte == fe), None)
        body = f.child_by_field_name("body") if f is not None else None
        if body is None:
            continue
        ins = " ".join("(void)(%s);" % e for e in sorted(exprs))
        edits.append((body.start_byte + 1, body.start_byte + 1, " " + ins + " "))
    out = bytearray(data)
    for s_, e_, new in sorted(edits, key=lambda x: (x[0], x[1]), reverse=True):
        out[s_:e_] = new.encode("utf-8")
    assert out.count(b"\n") == data.count(b"\n"), "변이가 줄 수를 바꿨다"
    return bytes(out), len(edits)


def _macros(usr, drv, hdr):
    from ioctl_fw.cpp import collect_macros, expand_includes
    raw = {}
    for g in (hdr, drv, usr):
        for pth, d in g.items():
            raw[pth] = d.decode("utf-8", "replace")
    return collect_macros(expand_includes(raw))


def length_names(usr, drv, hdr):
    names = set()
    du = defuse.analyze(usr, drv, hdr)
    for c in du["cases"]:
        lin = (c.get("input_buffer") or {}).get("length") or {}
        for k in ("vars", "out_vars"):
            names |= {v for v in (lin.get(k) or []) if v}
    return names


_PREMISE_FREE = set()


def obligations(res):
    out = {}
    for vc in res["cases"]:
        for o in vc.get("S_obligations") or []:
            if o.get("kind") not in LEN_OBL:
                continue
            ob = str(o.get("obligation") or "")
            if "입력길이" not in ob and "출력길이" not in ob:
                continue
            key = (vc.get("ioctl"), o.get("kind"), o.get("line"), o.get("access"),
                   str(o.get("target"))[:60])
            out.setdefault(key, []).append((o.get("direct") or {}).get("status"))
            if not (o.get("K_used") or o.get("cond_facts") or o.get("loop_facts")):
                _PREMISE_FREE.add(key)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "eval" / "mutation_result.json"))
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--sets", nargs="*", help="명세 파일(기본: 개발 코퍼스 3종). 결과는 명세별 파일로도 저장")
    a = ap.parse_args()
    global SETS
    if a.sets:
        SETS = list(a.sets)
        if a.out == str(ROOT / "eval" / "mutation_result.json") and len(SETS) == 1:
            a.out = str(ROOT / "eval" / ("mutation_result_%s.json" % Path(SETS[0]).stem))
    rows, tally = [], Counter()
    for sp in specs():
        if a.only and sp["name"] not in a.only:
            continue
        drv, usr, hdr = rd(sp["driver"]), rd(sp["user"]), rd(sp["header"])
        if not drv:
            continue
        usr = usr or dict(hdr) or dict(drv)
        try:
            orig = obligations(safety.analyze(usr, drv, hdr))
        except Exception as e:
            rows.append({"t": sp["name"] + ("+build" if sp.get("note") else ""), "error": f"원본 분석 실패: {e}"}); continue
        if not any("unsat" in v for v in orig.values()):
            continue
        names = length_names(usr, drv, hdr)
        xdrv = defuse.expand_stmt_macros(drv, _macros(usr, drv, hdr))
        muts, nmut, err = [], 0, None
        for flip in (False,):
            mdrv = {}
            for p, d in xdrv.items():
                mdrv[p], k = mutate(d, p, names, flip_else=flip)
                nmut += k
            try:
                muts.append(obligations(safety.analyze(usr, mdrv, hdr)))
            except Exception as e:
                err = e
        if not muts:
            rows.append({"t": sp["name"] + ("+build" if sp.get("note") else ""), "error": f"변이 분석 실패: {err}"}); continue
        mut = {}
        for mm in muts:
            for k_, v_ in mm.items():
                mut.setdefault(k_, []).extend(v_)
        for key, sts in orig.items():
            if "unsat" not in sts:
                continue
            m = mut.get(key)
            cls = ("missing" if m is None else "killed" if "sat" in m
                   else "survived" if set(m) == {"unsat"} else "unknown")
            if cls == "survived" and key in _PREMISE_FREE:
                cls = "equivalent"
            if cls == "missing":
                if any(k2[:2] == key[:2] and k2[3] == key[3] and "sat" in v2
                       for k2, v2 in mut.items()):
                    cls = "killed_merged"
            tally[cls] += 1
            rows.append({"t": sp["name"] + ("+build" if sp.get("note") else ""), "ioctl": key[0], "kind": key[1], "line": key[2],
                         "access": key[3], "target": key[4], "class": cls,
                         "mutant": m, "mutated_conditions": nmut})
    total = sum(tally.values())
    summary = {"unsat_len_obligations": total, **dict(tally),
               "kill_rate": round((tally["killed"] + tally["killed_merged"]) / max(1, total - tally["equivalent"]), 3)
               if total else None}
    Path(a.out).write_text(json.dumps({"summary": summary, "rows": rows},
                                      ensure_ascii=False, indent=1))
    print(json.dumps(summary, ensure_ascii=False))
    for r in rows:
        if r.get("class") in ("survived", "unknown", "missing") or r.get("error"):
            print("  ", r.get("class") or "ERR", r.get("t"), r.get("ioctl"), r.get("line"),
                  r.get("access"), r.get("target"), r.get("mutant") or r.get("error"))


if __name__ == "__main__":
    main()
