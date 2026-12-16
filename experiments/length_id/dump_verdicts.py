#!/usr/bin/env python3
"""case·의무 단위 판정 덤프(전후 비교용, 읽기 전용). 사용: dump_verdicts.py <repo_root> <out.json>"""
import json, sys
from pathlib import Path
ROOT = Path(sys.argv[1]).resolve()
DATA = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ioctl_fw import defuse, safety  # noqa: E402
SPECS = json.loads((DATA / (sys.argv[3] if len(sys.argv) > 3 else "experiments/driver_hunt/targets.json")).read_text())
def rd(ps):
    o = {}
    for p in ps:
        fp = DATA / p
        try: o[str(fp)] = fp.read_bytes()
        except OSError: pass
    return o
out = []
from ioctl_fw import cpp as _cpp  # noqa: E402
for spec in SPECS:
    _cpp.EXPLICIT_UNDEFINED.clear()
    _cpp.EXPLICIT_UNDEFINED.update(spec.get("build_undefined") or [])
    drv, usr, hdr = rd(spec["driver"]), rd(spec["user"]), rd(spec["header"])
    if not drv: continue
    if not usr: usr = dict(hdr) or dict(drv)
    try: res = safety.analyze(usr, drv, hdr)
    except Exception as e:
        out.append({"t": spec["name"], "err": str(e)}); continue
    for vc in res["cases"]:
        obs = []
        for o in vc.get("S_obligations") or []:
            obs.append({"kind": o.get("kind"), "line": o.get("line"), "access": o.get("access"),
                        "target": str(o.get("target"))[:60],
                        "ob": str(o.get("obligation"))[:90],
                        "st": (o.get("direct") or {}).get("status"),
                        "cand": bool(o.get("candidate_only") or (o.get("direct") or {}).get("candidate_only"))})
        out.append({"t": spec["name"], "io": vc.get("ioctl"), "sup": vc.get("supported", True),
                    "obs": obs})
Path(sys.argv[2]).write_text(json.dumps(out, ensure_ascii=False, indent=0))
