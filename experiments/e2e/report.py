#!/usr/bin/env python3
"""분석 성공 대상의 실제 결과(필드/가드/루프/의무/판정) 상세 리포트."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from ioctl_fw import defuse, safety  # noqa: E402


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
    specs = json.loads((HERE / "targets.json").read_text(encoding="utf-8"))
    res = {r["name"]: r for r in json.loads((HERE / "e2e_results.json").read_text(encoding="utf-8"))}
    rows = []
    for sp in specs:
        r = res.get(sp["name"], {})
        if not r.get("defuse_supported"):
            continue
        drv, hdr = rd(sp["driver"]), rd(sp["header"])
        usr = rd(sp["user"]) or hdr or drv
        try:
            du = defuse.analyze(usr, drv, hdr)
            sf = safety.analyze(usr, drv, hdr)
        except Exception as e:
            print(f"[{sp['name']}] 예외: {e}")
            continue
        sfm = {c.get("ioctl"): c for c in sf.get("cases", [])}
        for c in du.get("cases", []):
            if not c.get("supported"):
                continue
            s = sfm.get(c["ioctl"], {})
            arrays = [f["field"] for f in c.get("fields", []) if "[" in f["field"]]
            obl = s.get("S_obligations") or []
            rows.append({
                "driver": sp["name"], "ioctl": c["ioctl"],
                "struct": c["input_buffer"]["struct"],
                "pf": c["processing_function"],
                "n_fields": len(c.get("fields") or []),
                "arrays": arrays[:3],
                "guards": len([k for k in c.get("kernel_constraints", [])
                               if k["effect"]["type"] == "reject"]),
                "loops": len([k for k in c.get("kernel_constraints", [])
                              if k["effect"]["type"] == "loop_bound"]),
                "n_obl": len(obl),
                "sat": sum(1 for o in obl if o.get("direct", {}).get("status") == "sat"),
                "verdict": (s.get("verdict") or {}).get("direct_path", "")[:34],
                "unknown": len(s.get("unknown") or []),
            })
    hdrs = f"{'driver':<22}{'ioctl':<30}{'struct':<26}{'fld':>4}{'grd':>4}{'lp':>3}{'obl':>4}{'SAT':>4}  {'verdict'}"
    print(hdrs); print("-" * len(hdrs))
    for x in rows:
        print(f"{x['driver'][:21]:<22}{x['ioctl'][:29]:<30}{x['struct'][:25]:<26}"
              f"{x['n_fields']:>4}{x['guards']:>4}{x['loops']:>3}{x['n_obl']:>4}{x['sat']:>4}  {x['verdict']}")
    print()
    print(f"분석 성공 IOCTL 케이스: {len(rows)}건 / 드라이버 {len({x['driver'] for x in rows})}개")
    print(f"  배열 필드 보유: {sum(1 for x in rows if x['arrays'])}건")
    print(f"  S 의무 생성   : {sum(1 for x in rows if x['n_obl'])}건")
    print(f"  SAT(취약 후보): {sum(1 for x in rows if x['sat'])}건")
    arr = [x for x in rows if x['arrays']]
    if arr:
        print("\n배열 필드가 있는 케이스(의무 생성 여부 확인용):")
        for x in arr:
            print(f"  {x['driver']}/{x['ioctl']}: arrays={x['arrays']} loops={x['loops']} obl={x['n_obl']}")
    (HERE / "report.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n→ {HERE / 'report.json'}")


if __name__ == "__main__":
    main()
