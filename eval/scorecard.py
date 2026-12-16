#!/usr/bin/env python3
"""4지표 스코어카드 — 단계별 성공을 전체 성공으로 오인하지 않기 위해 분리해서 잰다."""
import json, sys
from collections import Counter
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ioctl_fw import defuse, safety  # noqa: E402

SETS = sys.argv[1:] or ["experiments/driver_hunt/targets.json"]
VER = ROOT / "private" / "verification" / "verified_findings.json"


def rd(ps):
    o = {}
    for p in ps:
        fp = ROOT / p
        try:
            o[str(fp)] = fp.read_bytes()
        except OSError:
            pass
    return o


def main():
    verified = {(v["target"], v["ioctl"], v["kind"], v["line"])
                for v in (json.loads(VER.read_text()) if VER.exists() else [])}
    for s in SETS:
        specs = json.loads((ROOT / s).read_text())
        acc_total = acc_obl = 0
        no_obl = Counter()
        st = Counter()
        n_obl = 0
        sat_keys, vacuous, gated = [], 0, 0
        sup = unsup = 0
        for sp in specs:
            drv, usr, hdr = rd(sp["driver"]), rd(sp["user"]), rd(sp["header"])
            if not drv:
                continue
            usr = usr or dict(hdr) or dict(drv)
            du = defuse.analyze(usr, drv, hdr)
            res = safety.analyze(usr, drv, hdr)
            vcs = {}
            for vc in res["cases"]:
                vcs.setdefault(vc.get("ioctl"), []).append(vc)
            seen_case = set()
            for c in du["cases"]:
                if not c.get("supported"):
                    unsup += 1
                    continue
                sup += 1
                key = (sp["name"], c["ioctl"])
                if key in seen_case:
                    continue
                seen_case.add(key)
                obls = [o for vc in vcs.get(c["ioctl"], []) for o in vc.get("S_obligations") or []]
                ol = set()
                for o in obls:
                    if o.get("kind") in ("buffer-length", "copy-length", "index-bound"):
                        ol.add(o.get("line"))
                        ol |= set(o.get("covers") or [])
                for a in c.get("accesses") or []:
                    acc_total += 1
                    if a.get("line") in ol:
                        acc_obl += 1
                    else:
                        lin = (c.get("input_buffer") or {}).get("length") or {}
                        if a.get("user_unreachable"):
                            no_obl["사용자 도달 불가(게이트)"] += 1
                        elif not (lin.get("vars") or lin.get("exprs") or lin.get("min_expr")):
                            no_obl["입력 길이 미식별"] += 1
                        else:
                            no_obl["범위 해석 실패·번역 실패(사유는 unknown 목록)"] += 1
            for io, lst in vcs.items():
                for vc in lst:
                    for o in vc.get("S_obligations") or []:
                        n_obl += 1
                        d = o.get("direct") or {}
                        st[d.get("status")] += 1
                        if d.get("vacuous"):
                            vacuous += 1
                        if d.get("user_unreachable") or o.get("user_unreachable"):
                            gated += 1
                        if d.get("status") == "sat":
                            sat_keys.append((sp["name"], io, o.get("kind"), o.get("line")))
        assert sum(st.values()) == n_obl, "판정 합계 ≠ 의무 수"
        assert acc_obl + sum(no_obl.values()) == acc_total, "의무 생성 집계 불일치"
        uniq_sat = sorted(set(sat_keys))
        ver_hit = [k for k in uniq_sat if k in verified]
        cand = [k for k in uniq_sat if k not in verified]
        mf = ROOT / "eval" / ("mutation_result_%s.json" % Path(s).stem)
        mut = json.loads(mf.read_text())["summary"] if mf.exists() else None
        labels = []
        for lf in sorted((ROOT / "private" / "blind_review").glob("*/labels.json")):
            try:
                lab = json.loads(lf.read_text())
            except Exception:
                continue
            if any((v.get("verdict") in ("safe", "vulnerable", "unsure")) or v.get("access_lines")
                   for v in lab.values()):
                labels.append(lf)
        print(f"=== {s} ===")
        print(f"[1] 접근 인식률   : " + ("블라인드 라벨 %d개 파일 — eval/blind_sample.py --score 로 산출" % len(labels)
                                     if labels else "독립 기준 없음(블라인드 라벨 대기) — 대체 지표로 채우지 않음"))
        print(f"    (참고) 지원 case {sup} / 미지원 {unsup}, 인식 접근 {acc_total}")
        print(f"[2] 의무 생성률   : {acc_obl}/{acc_total} = {acc_obl / max(1, acc_total):.1%}")
        for k, v in no_obl.most_common():
            print(f"      미생성 {v:>4}  {k}")
        print(f"[3] 판정 정확도   : 의무 {n_obl} = SAT {st['sat']} / UNSAT {st['unsat']} / unknown {st['unknown']}"
              f"  (공허 {vacuous}, 게이트 제외 {gated})")
        print(f"    SAT: 검증 일치 {len(ver_hit)} / 미검증 후보 {len(cand)}"
              + (f"  ← 후보: {cand[:4]}" if cand else ""))
        print("    UNSAT: " + (f"변이 kill rate {mut.get('kill_rate')} (대상 {mut.get('unsat_len_obligations')}, "
                               f"생존 {mut.get('survived', 0)}, unknown {mut.get('unknown', 0)}, "
                               f"missing {mut.get('missing', 0)})" if mut else
                               f"미측정 — python3 eval/mutation_check.py --sets {s}"))
        print(f"[4] 취약점 발견   : 검증 {len(ver_hit)} (원본+실행), 새 SAT 후보 {len(cand)}")


if __name__ == "__main__":
    main()
