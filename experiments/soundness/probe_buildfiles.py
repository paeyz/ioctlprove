#!/usr/bin/env python3
"""대상 명세의 드라이버 파일 목록 vs **빌드 파일(vcxproj ClCompile)** 비교 (읽기 전용)."""
import json, re, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
specs = json.loads((ROOT / "experiments/driver_hunt/targets.json").read_text())
out = {}
for sp in specs:
    drv = [ROOT / p for p in sp["driver"]]
    if not drv: continue
    d = drv[0].parent
    projs = sorted(d.glob("*.vcxproj")) or sorted(d.parent.glob("*.vcxproj"))
    if not projs:
        print(f"{sp['name']:<16} vcxproj 없음"); continue
    listed = set()
    for pj in projs:
        for m in re.finditer(r'<ClCompile\s+Include="([^"]+)"', pj.read_text(errors="replace")):
            f = (pj.parent / m.group(1).replace("\\", "/")).resolve()
            if f.suffix.lower() in (".c", ".cpp") and f.exists():
                listed.add(f)
    have = {p.resolve() for p in drv}
    missing = sorted(listed - have)
    extra = sorted(have - listed)
    out[sp["name"]] = [str(p.relative_to(ROOT)) for p in missing]
    print(f"{sp['name']:<16} 명세 {len(have):>3}  빌드 {len(listed):>3}  누락 {len(missing):>2}  명세에만 {len(extra):>2}"
          + (f"  예: {missing[0].relative_to(ROOT)}" if missing else ""))
(ROOT / "experiments/soundness/buildfiles_missing.json").write_text(json.dumps(out, indent=1))
