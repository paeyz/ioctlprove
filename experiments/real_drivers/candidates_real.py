#!/usr/bin/env python3
"""SAT(취약 후보)를 반례·K·근거와 함께 전부 열거한다(수동 삼중 확인용)."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from ioctl_fw import safety  # noqa: E402

E2E = ROOT / "e2e"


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
    specs = json.loads((E2E / "targets.json").read_text(encoding="utf-8"))
    res = {r["name"]: r for r in json.loads((E2E / "e2e_results.json").read_text(encoding="utf-8"))}
    out = []
    for sp in specs:
        if not res.get(sp["name"], {}).get("obligations"):
            continue
        drv, hdr = rd(sp["driver"]), rd(sp["header"])
        usr = rd(sp["user"]) or hdr or drv
        try:
            sf = safety.analyze(usr, drv, hdr)
        except Exception as e:
            print(f"[{sp['name']}] 예외: {e}")
            continue
        for c in sf.get("cases", []):
            for o in (c.get("S_obligations") or []):
                if o.get("direct", {}).get("status") != "sat":
                    continue
                ce = o["direct"].get("counterexample") or {}
                out.append({
                    "driver": sp["name"], "ioctl": c.get("ioctl"),
                    "pf": c.get("processing_function"), "struct": c.get("struct"),
                    "kind": o["kind"], "target": o["target"], "line": o.get("line"),
                    "obligation": o["obligation"], "basis": o.get("basis"),
                    "K_used": o.get("K_used"), "loop_facts": o.get("loop_facts"),
                    "library": o.get("library", {}).get("status"),
                    "counterexample": {k: v.get("dec") for k, v in ce.items() if isinstance(v, dict)},
                    "assumptions": c.get("assumptions"),
                    "input_length": c.get("input_length"),
                })
    print("=" * 94)
    print(f"SAT(취약 후보) {len(out)}건 — 수동 확인 대상")
    print("=" * 94)
    for i, x in enumerate(out, 1):
        print(f"\n[{i}] {x['driver']} / {x['ioctl']}  ({x['kind']})")
        print(f"    처리함수 {x['pf']}  struct {x['struct']}  line {x['line']}")
        print(f"    대상   : {x['target']}")
        print(f"    의무   : {x['obligation']}")
        print(f"    근거   : {x['basis']}")
        print(f"    K      : {x['K_used']}")
        print(f"    루프사실: {x['loop_facts']}")
        print(f"    길이출처: {(x['input_length'] or {}).get('sources')} min={(x['input_length'] or {}).get('min_expr')} "
              f"min_guarded={(x['input_length'] or {}).get('min_guarded')}")
        print(f"    반례   : {x['counterexample']}")
        print(f"    라이브러리 경로: {x['library']}")
    (HERE / "candidates.json").write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n→ {HERE / 'candidates.json'}")


if __name__ == "__main__":
    main()
