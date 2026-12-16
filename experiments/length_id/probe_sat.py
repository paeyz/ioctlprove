#!/usr/bin/env python3
"""SAT/unknown 판정의 **근거**를 case·필드 단위로 나열한다 (읽기 전용)."""
import json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ioctl_fw import safety  # noqa: E402
OUT = open(sys.argv[1] if len(sys.argv) > 1 else "/tmp/w31/sat.txt", "w")
def say(*a): print(*a, file=OUT); OUT.flush()
SPECS = json.loads((ROOT / "experiments/driver_hunt/targets.json").read_text())
WANT = set(sys.argv[2:]) or None
def rd(ps):
    o = {}
    for p in ps:
        fp = ROOT / p
        try: o[str(fp)] = fp.read_bytes()
        except OSError: pass
    return o
for spec in SPECS:
    if WANT and spec["name"] not in WANT: continue
    drv, usr, hdr = rd(spec["driver"]), rd(spec["user"]), rd(spec["header"])
    if not drv: continue
    if not usr: usr = dict(hdr) or dict(drv)
    try: res = safety.analyze(usr, drv, hdr)
    except Exception as e:
        say(f"[{spec['name']}] 실패 {e}"); continue
    for vc in res["cases"]:
        for o in (vc.get("S_obligations") or []):
            st = (o.get("direct") or {}).get("status")
            if st != "sat": continue
            say(f"[{spec['name']}] {vc.get('ioctl')}  {o.get('kind')}  {o.get('field')}")
            say(f"    file={o.get('file')}:{o.get('line')}  expr={str(o.get('expr'))[:90]}")
            say(f"    S={str(o.get('S'))[:150]}")
            say(f"    K={[str(k.get('reject_if'))[:60] for k in (vc.get('K_evidence') or [])]}")
            for k in ("candidate_only", "len_guard_downgrade", "assumed_layout",
                      "offset_downgrade", "cf_downgrade"):
                if o.get(k) or (o.get("direct") or {}).get(k):
                    say(f"    {k}={o.get(k) or (o.get('direct') or {}).get(k)}")
            say(f"    model={str((o.get('direct') or {}).get('model'))[:160]}")
