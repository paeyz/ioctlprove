#!/usr/bin/env python3
"""진입점 확장의 '정밀도 비용'을 정답 아는 땅에서 측정한다 (읽기 전용)."""
import json, re, sys, traceback
from collections import Counter, deque
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ioctl_fw import astutil, cpp, defuse, interproc, mapper, safety, structs  # noqa: E402

OUT = open("/tmp/w30/ablation.txt", "w")
def say(*a):
    print(*a, file=OUT); OUT.flush()

SPECS = json.loads((ROOT / "experiments/driver_hunt/targets.json").read_text())
RETR = re.compile(r"WdfRequestRetrieveInputBuffer|WdfRequestRetrieveInputMemory"
                  r"|WdfRequestRetrieveUnsafeUserInputBuffer"
                  r"|AssociatedIrp\s*\.\s*SystemBuffer|Type3InputBuffer|->\s*UserBuffer")
REQP = re.compile(r"\b(PIRP|IRP\s*\*|WDFREQUEST|WDFQUEUE|PDEVICE_OBJECT)\b")


def rd(paths):
    out = {}
    for p in paths:
        fp = ROOT / p
        try:
            out[str(fp)] = fp.read_bytes()
        except OSError:
            pass
    return out


def tally(vc):
    c = Counter()
    for o in vc.get("S_obligations") or []:
        c[o.get("direct", {}).get("status") or "unknown"] += 1
    return c


def main():
    tot = Counter()
    newsat_detail = []
    per = []
    for spec in SPECS:
        drv, usr, hdr = rd(spec["driver"]), rd(spec["user"]), rd(spec["header"])
        if not drv:
            continue
        if not usr:
            usr = dict(hdr) or dict(drv)
        try:
            raw = {}
            for g in (hdr, drv, usr):
                for p, d in g.items():
                    raw[p] = d.decode("utf-8", "replace")
            expanded = cpp.expand_includes(raw)
            macros = cpp.collect_macros(expanded)
            exp_bytes = {p: t.encode("utf-8") for p, t in expanded.items()}
            types = structs.parse_types(exp_bytes, macros)
            consts = types._macros
            boundary = mapper.analyze(usr, drv, hdr)
            chain0 = boundary["driver"]
            idx = interproc.ProjectIndex(drv, macros)
        except Exception as e:
            say(f"[{spec['name']}] 준비 실패: {type(e).__name__}: {e}"); continue

        base = {}
        try:
            sf = safety.analyze(usr, drv, hdr)
            for c in sf.get("cases", []):
                if not c.get("supported"):
                    continue
                pfn = c.get("processing_function")
                if not pfn:
                    continue
                b = base.setdefault(pfn, Counter())
                b.update(tally(c))
        except Exception as e:
            say(f"[{spec['name']}] baseline 실패: {type(e).__name__}: {e}")

        has_retr, selfc = set(), set()
        for nm, fi in idx.funcs.items():
            if RETR.search(astutil.source(fi.data, fi.node)):
                has_retr.add(nm)
                dcl = fi.node.child_by_field_name("declarator")
                if dcl is not None and REQP.search(astutil.source(fi.data, dcl)):
                    selfc.add(nm)
        roots = set(chain0.get("dispatch_functions") or [])
        if chain0.get("handler"):
            roots.add(chain0["handler"])
        roots = {r for r in roots if r in idx.funcs}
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

        az = defuse.Analyzer(drv, usr, macros, types)
        stand = {}
        for nm in sorted(has_retr):
            try:
                ch = dict(chain0, handler=nm, dispatch_functions=[nm])
                k = az.analyze_kernel_case(ch, {"name": "__ENTRY__"})
                if not k.get("supported"):
                    stand[nm] = ("unsupported", k.get("error", "")[:48], Counter())
                    continue
                try:
                    k["user_side"] = az.analyze_user_struct(k["input_buffer"]["struct"])
                    k["field_correspondence"] = defuse._correspond(k)
                except Exception:
                    k.setdefault("user_side", []); k.setdefault("field_correspondence", [])
                k["user_path"] = "direct/unknown"
                vc = safety.verify_case(k, types, consts, drv, macros)
                stand[nm] = ("ok", "", tally(vc))
            except Exception as e:
                stand[nm] = ("error", f"{type(e).__name__}: {e}"[:48], Counter())

        # ---- 집계 ----
        unre = sorted(has_retr - seen)
        reach = sorted(has_retr & seen)
        a = Counter()
        a["retr"] = len(has_retr); a["reach"] = len(reach); a["unreach"] = len(unre)
        a["unre_self"] = len(set(unre) & selfc)
        for nm in unre:
            st, err, c = stand.get(nm, ("none", "", Counter()))
            if st == "ok":
                a["unre_supported"] += 1
                if sum(c.values()) > 0:
                    a["unre_withobl"] += 1
                    a["unre_sat"] += c["sat"]; a["unre_unsat"] += c["unsat"]
                    a["unre_unk"] += c["unknown"] + c.get("unknown_obl", 0)
        for nm in reach:
            if nm not in base:
                continue
            st, err, c = stand.get(nm, ("none", "", Counter()))
            if st != "ok":
                a["reach_lost"] += 1          # 독립으로는 분석 안 됨
                continue
            a["reach_cmp"] += 1
            bs, ss = base[nm]["sat"], c["sat"]
            if ss > bs:
                a["fp_funcs"] += 1
                a["fp_obl"] += ss - bs
                newsat_detail.append((spec["name"], nm, bs, ss))
            elif ss < bs:
                a["lostsat_funcs"] += 1
                newsat_detail.append((spec["name"], nm + " (SAT감소)", bs, ss))
        per.append((spec["name"], a))
        for k, v in a.items():
            tot[k] += v

    say(f"{'target':<15}{'retr':>5}{'도달':>5}{'미도달':>6}{'그중self':>8}"
        f"{'미도달supported':>15}{'의무≥1':>7}{'SAT':>5}{'비교':>5}{'거짓SAT함수':>11}{'거짓SAT의무':>11}")
    for nm, a in per:
        say(f"{nm[:14]:<15}{a['retr']:>5}{a['reach']:>5}{a['unreach']:>6}{a['unre_self']:>8}"
            f"{a['unre_supported']:>15}{a['unre_withobl']:>7}{a['unre_sat']:>5}"
            f"{a['reach_cmp']:>5}{a['fp_funcs']:>11}{a['fp_obl']:>11}")
    say(f"{'합계':<15}{tot['retr']:>5}{tot['reach']:>5}{tot['unreach']:>6}{tot['unre_self']:>8}"
        f"{tot['unre_supported']:>15}{tot['unre_withobl']:>7}{tot['unre_sat']:>5}"
        f"{tot['reach_cmp']:>5}{tot['fp_funcs']:>11}{tot['fp_obl']:>11}")
    say("")
    say(f"[점3] 미도달 {tot['unreach']}개 중: 구문상 self-contained {tot['unre_self']}, "
        f"실제 supported {tot['unre_supported']}, 의무 생성 {tot['unre_withobl']}")
    say(f"[점3] 새 의무 판정: SAT {tot['unre_sat']}, UNSAT {tot['unre_unsat']}, unknown {tot['unre_unk']}")
    say(f"[점1] 도달검증 함수 중 비교가능 {tot['reach_cmp']}, 독립분석 실패 {tot['reach_lost']}")
    say(f"[점1] 상위 K 누락으로 SAT 증가: 함수 {tot['fp_funcs']}, 의무 {tot['fp_obl']}"
        + (f"  ({tot['fp_funcs']*100//tot['reach_cmp']}% of 비교대상)" if tot['reach_cmp'] else ""))
    say(f"[점1] SAT 감소(있으면 이상): 함수 {tot['lostsat_funcs']}")
    say("")
    say("=== 차이 난 함수 상세 (baseline SAT -> standalone SAT) ===")
    for d, nm, bs, ss in newsat_detail:
        say(f"  {d[:14]:<15}{nm:<42}{bs:>4} -> {ss:>4}")

main()
