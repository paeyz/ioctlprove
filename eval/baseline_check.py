#!/usr/bin/env python3
"""프레임워크의 현재 구현과 회귀 결과를 고정하고 이탈을 검출한다."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]  # 저장소 루트
HERE = Path(__file__).resolve().parent
BASELINE = HERE / "framework_baseline.json"
sys.path.insert(0, str(ROOT))

SAMPLE_SETS = {
    "sioctl": (["Windows-driver-samples/general/ioctl/wdm/sys/sioctl.c"],
               ["Windows-driver-samples/general/ioctl/wdm/sys/sioctl.h"]),
    "nonpnp": (["Windows-driver-samples/general/ioctl/kmdf/sys/nonpnp.c"],
               ["Windows-driver-samples/general/ioctl/kmdf/sys/nonpnp.h",
                "Windows-driver-samples/general/ioctl/kmdf/sys/public.h"]),
    "KasanDemo": (["Windows-driver-samples/tools/kasan/samples/KasanDemo-WDM/sys/kasantrigger.c"],
                  ["Windows-driver-samples/tools/kasan/samples/KasanDemo-WDM/sys/kasantrigger.h"]),
}


def rd(paths):
    out = {}
    for p in paths:
        fp = ROOT / p
        if fp.exists():
            out[str(fp.resolve())] = fp.read_bytes()
    return out


def unit_tests():
    r = subprocess.run([sys.executable, "tests/test_ioctl_fw.py"], cwd=ROOT,
                       capture_output=True, text=True)
    ok = sum(1 for l in r.stdout.split("\n") if l.startswith("ok "))
    gt = any("GT 6/6" in l for l in r.stdout.split("\n"))
    done = r.stdout.rstrip().endswith("done")
    return {"passed": ok, "ground_truth_6of6": gt, "completed": done}


def sample_corpus():
    from ioctl_fw import safety
    per, total = {}, 0
    for name, (drv, hdr) in SAMPLE_SETS.items():
        d, h = rd(drv), rd(hdr)
        if not d:
            per[name] = None
            continue
        res = safety.analyze(h, d, h)
        sat = sum(1 for c in res["cases"] for o in (c.get("S_obligations") or [])
                  if (o.get("direct") or {}).get("status") == "sat")
        per[name] = sat
        total += sat
    return {"per_set": per, "total_sat": total}


def target_set(script):
    """run.py / run_real.py 의 집계를 읽어 온다(스크립트가 json 을 남긴다)."""
    r = subprocess.run([sys.executable, script], cwd=ROOT, capture_output=True, text=True)
    out = {"sat": None, "unsat": None, "unknown": None, "defuse_supported_targets": None}
    for line in r.stdout.split("\n"):
        if "의무 판정 합계" in line:
            for key, tok in (("sat", "SAT="), ("unsat", "UNSAT="), ("unknown", "unknown=")):
                if tok in line:
                    out[key] = int(line.split(tok)[1].split()[0])
        if "Def-Use 지원 케이스 보유" in line:
            out["defuse_supported_targets"] = line.split(":")[1].strip()
    return out


def collect():
    return {
        "unit_tests": unit_tests(),
        "sample_corpus": sample_corpus(),
        "hunt_targets": target_set("experiments/driver_hunt/run.py"),
        "real_targets": target_set("experiments/real_drivers/run_real.py"),
    }


def diff(base, cur, path=""):
    out = []
    if isinstance(base, dict) and isinstance(cur, dict):
        for k in sorted(set(base) | set(cur)):
            out += diff(base.get(k), cur.get(k), f"{path}.{k}" if path else k)
    elif base != cur:
        out.append((path, base, cur))
    return out


def main():
    cur = collect()
    if "--write" in sys.argv:
        BASELINE.write_text(json.dumps(cur, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps(cur, ensure_ascii=False, indent=2))
        print(f"\n→ 기준 저장: {BASELINE}")
        return 0
    if not BASELINE.exists():
        print("기준 파일이 없다. `--write` 로 먼저 저장하라.", file=sys.stderr)
        return 2
    base = json.loads(BASELINE.read_text(encoding="utf-8"))
    d = diff(base, cur)
    for k, v in sorted(cur.items()):
        print(f"{k}: {json.dumps(v, ensure_ascii=False)}")
    if d:
        print("\n!! 기준 이탈:")
        for path, b, c in d:
            print(f"   {path}: 기준={b} → 현재={c}")
        return 1
    print("\n기준 일치 — 프레임워크 상태 보존됨")
    return 0


if __name__ == "__main__":
    sys.exit(main())
