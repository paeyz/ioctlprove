#!/usr/bin/env python3
"""실제 오픈소스 드라이버 대상 자동 발굴."""
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
USER_DIRS = re.compile(r"(exe|test|app|user|cli|dll|lib|tool|util)$", re.I)


def driver_dirs():
    out = subprocess.run(
        ["grep", "-rl", "-E", "IRP_MJ_DEVICE_CONTROL|EvtIoDeviceControl",
         "--include=*.c", "--include=*.cpp", "tap-windows6", "wintun", "dokany", "windivert", "vigembus", "winfsp", "usbdk", "kvm-guest-drivers-windows"],
        cwd=ROOT, capture_output=True, text=True).stdout.splitlines()
    dirs = {}
    for f in out:
        d = str(Path(f).parent)
        dirs.setdefault(d, []).append(f)
    return dirs


def collect(d):
    dp = ROOT / d
    drv = sorted(str(p.relative_to(ROOT)) for p in dp.glob("*.c"))
    drv += sorted(str(p.relative_to(ROOT)) for p in dp.glob("*.cpp"))
    hdr = sorted(str(p.relative_to(ROOT)) for p in dp.glob("*.h"))
    parent = dp.parent
    for p in parent.glob("*.h"):
        hdr.append(str(p.relative_to(ROOT)))
    usr = []
    for sib in parent.iterdir():
        if not sib.is_dir() or sib == dp:
            continue
        if USER_DIRS.search(sib.name) or sib.name.lower() in ("exe", "test", "app"):
            usr += sorted(str(p.relative_to(ROOT)) for p in sib.glob("*.c"))
            usr += sorted(str(p.relative_to(ROOT)) for p in sib.glob("*.cpp"))
            hdr += sorted(str(p.relative_to(ROOT)) for p in sib.glob("*.h"))
    REPOS = ("tap-windows6", "wintun", "dokany", "windivert", "vigembus", "winfsp", "usbdk", "kvm-guest-drivers-windows")
    sample_root = dp
    for anc in dp.parents:
        if anc.name in REPOS:
            if sample_root == dp:
                sample_root = anc
            break
        sample_root = anc
    for h in sorted(sample_root.rglob("*.h"))[:60]:
        hdr.append(str(h.relative_to(ROOT)))
    return {"name": dp.name if dp.name not in ("sys", "driver", "func")
            else f"{parent.name}/{dp.name}",
            "dir": d, "driver": drv[:40], "user": usr[:8], "header": sorted(set(hdr))[:70]}


def main():
    REG = re.compile(r"MajorFunction\s*\[\s*IRP_MJ_DEVICE_CONTROL\s*\]\s*=|"
                     r"\[\s*IRP_MJ_DEVICE_CONTROL\s*\]\s*=|"
                     r"\.\s*EvtIo(?:Internal)?DeviceControl\s*=|\.\s*EvtIoInCallerContext\s*=")
    specs = []
    for d in sorted(driver_dirs()):
        sp = collect(d)
        if not sp["driver"]:
            continue
        if not any(REG.search((ROOT / f).read_text(encoding="utf-8", errors="replace"))
                   for f in sp["driver"] if (ROOT / f).exists()):
            print(f"  제외(디스패치 등록 없음): {sp['name']}")
            continue
        specs.append(sp)
    out = Path(__file__).resolve().parent / "targets.json"
    out.write_text(json.dumps(specs, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"드라이버 디렉터리 {len(specs)}개 → {out}")
    with_user = sum(1 for s in specs if s["user"])
    print(f"  사용자 측 소스 동반: {with_user}개")
    for s in specs[:10]:
        print(f"  {s['name']:<28} drv={len(s['driver'])} usr={len(s['user'])} hdr={len(s['header'])}")


if __name__ == "__main__":
    main()
