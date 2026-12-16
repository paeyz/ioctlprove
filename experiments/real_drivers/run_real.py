#!/usr/bin/env python3
"""E2E — 실제 드라이버에 전체 파이프라인을 돌리고 단계별 실패를 계측."""
import json
import sys
import time
import traceback
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from ioctl_fw import mapper, defuse, safety  # noqa: E402


def rd(paths):
    out = {}
    for p in paths:
        fp = ROOT / p
        try:
            out[str(fp)] = fp.read_bytes()
        except OSError:
            pass
    return out


def stage_of(res):
    """가장 먼저 막힌 단계 이름."""
    if not res["chain_verified"]:
        return "S1_dispatch_chain"
    if res["driver_cases_resolved"] == 0:
        return "S2_ioctl_value"
    if res["matched"] == 0:
        return "S3_user_match"
    if res["defuse_supported"] == 0:
        return "S4_defuse_input_buffer"
    if res["fields"] == 0:
        return "S5_fields"
    if res["obligations"] == 0:
        return "S6_obligations"
    return "S7_done"


def run_one(spec):
    r = {"name": spec["name"], "dir": spec["dir"],
         "chain_verified": False, "framework": None,
         "driver_cases_total": 0, "driver_cases_resolved": 0,
         "user_calls": 0, "matched": 0,
         "defuse_cases": 0, "defuse_supported": 0, "defuse_errors": [],
         "fields": 0, "guards": 0, "loops": 0,
         "obligations": 0, "sat": 0, "unsat": 0, "unknown_obl": 0,
         "verdicts": [], "unsupported": [], "error": None}
    drv, usr, hdr = rd(spec["driver"]), rd(spec["user"]), rd(spec["header"])
    if not drv:
        r["error"] = "드라이버 소스 없음"
        r["stage"] = "S0_no_source"
        return r
    if not usr:
        usr = dict(hdr) or dict(drv)
    t0 = time.perf_counter()
    try:
        mp = mapper.analyze(usr, drv, hdr)
        cap = mp["capabilities"]
        r.update(chain_verified=bool(mp.get("driver", {}).get("chain_verified")),
                 framework=mp.get("framework_detected"),
                 driver_cases_total=cap.get("driver_cases_total", 0),
                 driver_cases_resolved=cap.get("driver_cases_resolved", 0),
                 user_calls=cap.get("user_calls_total", 0),
                 matched=cap.get("matched", 0))
        r["unsupported"] = (cap.get("unsupported_patterns") or [])[:4]
    except Exception as e:
        r["error"] = f"mapper: {e}"
        r["stage"] = "S1_dispatch_chain"
        r["seconds"] = round(time.perf_counter() - t0, 2)
        return r
    try:
        sf = safety.analyze(usr, drv, hdr)
        cases = sf.get("cases", [])
        r["defuse_cases"] = len(cases)
        for c in cases:
            if not c.get("supported"):
                if c.get("error"):
                    r["defuse_errors"].append(str(c["error"])[:70])
                continue
            r["defuse_supported"] += 1
            obl = c.get("S_obligations") or []
            r["obligations"] += len(obl)
            for o in obl:
                st = o.get("direct", {}).get("status")
                if st == "sat":
                    r["sat"] += 1
                elif st == "unsat":
                    r["unsat"] += 1
                else:
                    r["unknown_obl"] += 1
            r["guards"] += len(c.get("K_guards") or [])
            r["verdicts"].append({"ioctl": c.get("ioctl"),
                                  "direct": (c.get("verdict") or {}).get("direct_path"),
                                  "n_obl": len(obl),
                                  "sat": sum(1 for o in obl if o.get("direct", {}).get("status") == "sat")})
    except Exception as e:
        r["error"] = f"safety: {type(e).__name__}: {e}"
        r["trace"] = traceback.format_exc()[-400:]
    try:
        du = defuse.analyze(usr, drv, hdr)
        for c in du.get("cases", []):
            if c.get("supported"):
                r["fields"] += len(c.get("fields") or [])
                r["loops"] += sum(1 for k in c.get("kernel_constraints", [])
                                  if k["effect"]["type"] == "loop_bound")
    except Exception as e:
        r.setdefault("error", None)
        r["error"] = r["error"] or f"defuse: {e}"
    r["seconds"] = round(time.perf_counter() - t0, 2)
    r["stage"] = stage_of(r)
    return r


def main():
    specs = json.loads((HERE / "targets_real.json").read_text(encoding="utf-8"))
    limit = int(sys.argv[1]) if len(sys.argv) > 1 else len(specs)
    rows = []
    for sp in specs[:limit]:
        rows.append(run_one(sp))
        print(".", end="", flush=True)
    print()
    (HERE / "e2e_real.json").write_text(
        json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")

    st = Counter(r["stage"] for r in rows)
    print(f"\n{'='*86}\n대상 {len(rows)}개 — '가장 먼저 막힌 단계' 분포\n{'='*86}")
    order = ["S0_no_source", "S1_dispatch_chain", "S2_ioctl_value", "S3_user_match",
             "S4_defuse_input_buffer", "S5_fields", "S6_obligations", "S7_done"]
    for k in order:
        if st.get(k):
            print(f"  {k:<26}{st[k]:>4}  {'#'*st[k]}")
    fw = Counter(r["framework"] for r in rows)
    print(f"\n프레임워크 판별: {dict(fw)}")
    print(f"체인 검증 성공: {sum(1 for r in rows if r['chain_verified'])}/{len(rows)}")
    print(f"Def-Use 지원 케이스 보유: {sum(1 for r in rows if r['defuse_supported'])}/{len(rows)}")
    print(f"S 의무 생성: {sum(1 for r in rows if r['obligations'])}/{len(rows)}")
    tot = Counter()
    for r in rows:
        tot["sat"] += r["sat"]; tot["unsat"] += r["unsat"]; tot["unknown"] += r["unknown_obl"]
    print(f"의무 판정 합계: SAT={tot['sat']} UNSAT={tot['unsat']} unknown={tot['unknown']}")
    errs = Counter()
    for r in rows:
        for e in r["defuse_errors"]:
            errs[e] += 1
    if errs:
        print(f"\nDef-Use 실패 사유 상위:")
        for e, n in errs.most_common(6):
            print(f"  {n:>3}  {e}")
    un = Counter()
    for r in rows:
        for u in r["unsupported"]:
            un[u.split("(")[0].strip()] += 1
    if un:
        print(f"\n매핑 미지원 사유 상위:")
        for e, n in un.most_common(6):
            print(f"  {n:>3}  {e}")
    crash = [r for r in rows if r.get("error")]
    if crash:
        print(f"\n예외 발생 {len(crash)}건:")
        for r in crash[:5]:
            print(f"  {r['name']}: {r['error'][:90]}")
    print(f"\n→ {HERE / 'e2e_results.json'}")


if __name__ == "__main__":
    main()
