#!/usr/bin/env python3
"""**포인터 분석** 손실 계측 (읽기 전용)."""
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ioctl_fw import defuse, safety  # noqa: E402

SPECS = json.loads((ROOT / "experiments/driver_hunt/targets.json").read_text())

PTR_ERR = re.compile(r"구조체 타입 해석 실패|별칭|간접|포인터")


def rd(ps):
    o = {}
    for rel in ps:
        p = ROOT / rel
        if p.exists():
            o[str(p)] = p.read_bytes()
    return o


def main():
    agg = Counter()
    offs, ptr_errs = [], []
    for spec in SPECS:
        drv, usr, hdr = rd(spec["driver"]), rd(spec.get("user", [])), rd(spec.get("header", []))
        if not drv:
            continue
        src = usr or hdr or drv
        try:
            sf = safety.analyze(src, drv, hdr)
            du = defuse.analyze(src, drv, hdr)
        except Exception as e:
            print(f"  !! {spec['name']}: {type(e).__name__}: {e}")
            continue
        for c in sf.get("cases", []):
            for ob in c.get("S_obligations") or []:
                st = ob.get("direct", {}).get("status")
                agg["obl_" + str(st)] += 1
                if ob.get("via_ptr_offset"):
                    agg["via_ptr_offset"] += 1
                    if st == "unknown":
                        agg["via_ptr_offset_lost"] += 1
                        offs.append((spec["name"], c.get("ioctl"), ob.get("kind"),
                                     ob.get("target"), ob.get("line")))
        for c in du.get("cases", []):
            if not c.get("supported"):
                e = str(c.get("error") or "")
                if PTR_ERR.search(e):
                    agg["du_ptr_fail"] += 1
                    ptr_errs.append((spec["name"], c.get("ioctl"), e[:46]))
                continue
            # 간접 사용 비율
            for a in c.get("accesses") or []:
                agg["acc_total"] += 1
                if a.get("via_ptr_offset"):
                    agg["acc_via_off"] += 1
                if (a.get("field") or "").count("->") or (a.get("source") or "").count("(*"):
                    agg["acc_deref"] += 1
            if c.get("ptr_aliases") or c.get("alias_bindings"):
                agg["case_with_alias"] += 1

    print("== 의무 판정 ==")
    for k in ("obl_sat", "obl_unsat", "obl_unknown"):
        print(f"  {k:<16}{agg[k]}")
    print("\n== 포인터 귀속 손실 ==")
    print(f"  via_ptr_offset 표시 의무      {agg['via_ptr_offset']}")
    print(f"  그중 UNSAT→unknown (증명 상실) {agg['via_ptr_offset_lost']}")
    print(f"  별칭/타입해석으로 Def-Use 실패 {agg['du_ptr_fail']}")
    print(f"\n  접근 총수 {agg['acc_total']}, 그중 오프셋 경유 {agg['acc_via_off']}")
    print("\n== via_ptr_offset 로 증명을 잃은 지점 ==")
    for x in offs:
        print(f"  {x[0]:<14} {str(x[1])[:28]:<29} {x[2]:<14} {str(x[3])[:26]:<27} L{x[4]}")
    print("\n== 별칭/타입 해석 실패 case ==")
    for x in ptr_errs[:14]:
        print(f"  {x[0]:<14} {str(x[1])[:28]:<29} {x[2]}")
    out = Path(__file__).resolve().parent / "census_ptr.json"
    out.write_text(json.dumps({"agg": dict(agg), "offsets": offs, "ptr_errs": ptr_errs},
                              indent=1, ensure_ascii=False))
    print(f"\n→ {out}")


if __name__ == "__main__":
    main()
