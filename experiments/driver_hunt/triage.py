#!/usr/bin/env python3
"""SAT 후보를 **자동 추출 사실**만으로 정리해 출력/저장."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from ioctl_fw import safety  # noqa: E402


def rd(paths):
    out = {}
    for p in paths:
        fp = ROOT / p
        try:
            out[str(fp)] = fp.read_bytes()
        except OSError:
            pass
    return out


def main():
    specs = json.loads((HERE / "targets.json").read_text(encoding="utf-8"))
    review = {}
    rp = HERE / "triage_review.json"
    if rp.exists():
        review = json.loads(rp.read_text(encoding="utf-8"))
    rows = []
    for sp in specs:
        drv, hdr = rd(sp["driver"]), rd(sp["header"])
        usr = rd(sp["user"]) or hdr or drv
        if not drv:
            continue
        try:
            r = safety.analyze(usr, drv, hdr)
        except Exception as e:
            print(f"!! {sp['name']}: {type(e).__name__}: {e}")
            continue
        for c in r.get("cases", []):
            for o in (c.get("S_obligations") or []):
                st = (o.get("direct") or {}).get("status")
                if st != "sat":
                    continue
                key = f"{sp['name']}|{c.get('ioctl')}|{o.get('kind')}|{o.get('line')}"
                rows.append({
                    "target": sp["name"], "ioctl": c.get("ioctl"),
                    "kind": o.get("kind"), "side": o.get("side"),
                    "line": o.get("line"),
                    "processing_function": c.get("processing_function"),
                    "obligation": o.get("obligation"),
                    "K_used": o.get("K_used"),
                    "cond_facts": o.get("cond_facts"),
                    "transfer_method": o.get("transfer_method") or (c.get("transfer") or {}).get("name"),
                    "counterexample": (o.get("direct") or {}).get("counterexample"),
                    "via_ptr_offset": bool(o.get("via_ptr_offset")),
                    "review": review.get(key, {"verdict": "미검토"}),
                })
    print(f"SAT 후보 {len(rows)}건 (자동)")
    for x in rows:
        rv = x["review"]
        print(f"\n[{x['target']}] {x['ioctl']}  {x['kind']}({x.get('side') or '-'}) "
              f"L{x['line']} in {x['processing_function']}")
        print(f"   의무 : {x['obligation']}")
        print(f"   K    : {x['K_used']}")
        print(f"   전송 : {x['transfer_method']}   오프셋경유: {x['via_ptr_offset']}")
        print(f"   반례 : {json.dumps(x['counterexample'], ensure_ascii=False)}")
        print(f"   소스검토: {rv.get('verdict')} — {rv.get('note', '')}")
    (HERE / "candidates.json").write_text(
        json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n→ {HERE / 'candidates.json'}")


if __name__ == "__main__":
    main()
