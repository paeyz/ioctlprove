#!/usr/bin/env python3
"""미공개 평가셋 명세를 **빌드 파일에서 기계적으로** 만든다(사람이 파일을 고르지 않는다)."""
import json, re, shutil
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
H = ROOT / "heldout"
import sys
SET = sys.argv[1] if len(sys.argv) > 1 else "A"
DRIVERS = {"A": {"HEVD": "HackSysExtremeVulnerableDriver/Driver/HEVD/Windows/HackSysExtremeVulnerableDriver.vcxproj",
                 "ImDisk": "ImDisk/sys/sys.vcxproj",
                 "ovpn-dco-win": "ovpn-dco-win/ovpn-dco-win.vcxproj"},
           "B": {"npcap-npf": "npcap/packetWin7/npf/npf/npf.vcxproj",
                 "ce-dbk": "cheat-engine/DBKKernel/DBKKernel.vcxproj"}}[SET]


def cl(pj):
    out = []
    for m in re.finditer(r'<ClCompile\s+Include="([^"]+)"', pj.read_text(errors="replace")):
        f = (pj.parent / m.group(1).replace("\\", "/")).resolve()
        if f.suffix.lower() in (".c", ".cpp") and f.exists():
            out.append(f)
    return out


def rel(p):
    return str(Path(p).resolve().relative_to(ROOT))


specs = []
for name, pj in DRIVERS.items():
    pj = H / pj
    repo = H / pj.relative_to(H).parts[0]
    drv = cl(pj)
    hdirs = {pj.parent}
    for m in re.finditer(r"<AdditionalIncludeDirectories>([^<]*)</AdditionalIncludeDirectories>",
                         pj.read_text(errors="replace")):
        for d in m.group(1).split(";"):
            d = d.strip()
            if not d or "$(" in d or "%(" in d:
                continue
            q = (pj.parent / d.replace("\\", "/")).resolve()
            if q.is_dir() and str(q).startswith(str(repo.resolve())):
                hdirs.add(q)
    hdr = sorted({p.resolve() for d in hdirs for p in d.iterdir() if p.suffix.lower() in (".h", ".hpp")})
    usr = []
    for other in repo.rglob("*.vcxproj"):
        if other == pj:
            continue
        if "<ConfigurationType>Application</ConfigurationType>" in other.read_text(errors="replace"):
            usr += cl(other)
    specs.append({"name": name, "driver": [rel(p) for p in drv], "header": [rel(p) for p in hdr],
                  "user": [rel(p) for p in sorted(set(usr))]})
if SET == "B":
    (ROOT / "experiments/heldout_eval/targets_B.json").write_text(json.dumps(specs, ensure_ascii=False, indent=1))
    for s_ in specs:
        print(f"{s_['name']:<14} 드라이버 {len(s_['driver']):>3}  헤더 {len(s_['header']):>3}  사용자 {len(s_['user']):>3}")
    raise SystemExit
src = H / "HackSysExtremeVulnerableDriver"
dst = H / "HEVD_SECURE"
if not dst.exists():
    shutil.copytree(src / "Driver", dst / "Driver")
common = dst / "Driver/HEVD/Windows/Common.h"
t = common.read_text(errors="replace")
if "#define SECURE" not in t:
    common.write_text(t.rstrip("\n") + "\n#define SECURE\n")
base = specs[0]
specs.append({"name": "HEVD_SECURE",
              "driver": [p.replace("heldout/HackSysExtremeVulnerableDriver/Driver", "heldout/HEVD_SECURE/Driver") for p in base["driver"]],
              "header": [p.replace("heldout/HackSysExtremeVulnerableDriver/Driver", "heldout/HEVD_SECURE/Driver") for p in base["header"]],
              "user": base["user"]})
(ROOT / "experiments/heldout_eval/targets_A.json").write_text(json.dumps(specs, ensure_ascii=False, indent=1))
for s in specs:
    print(f"{s['name']:<14} 드라이버 {len(s['driver']):>3}  헤더 {len(s['header']):>3}  사용자 {len(s['user']):>3}")
