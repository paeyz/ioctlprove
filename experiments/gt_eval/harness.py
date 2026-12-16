#!/usr/bin/env python3
"""Week5 프레임워크 평가 하니스."""
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
SNAP = ROOT / "eval/ground_truth" / "snapshots"
CASES = Path(__file__).resolve().parent / "cases"
WDS = ROOT / "Windows-driver-samples"
GT = ROOT / "eval/ground_truth" / "ground_truth.json"

from ioctl_fw import mapper, defuse, safety  # noqa: E402

HDR = ["public.h", "viosock.h", "vio_sockets.h"]


def rd(paths):
    return {str(p): Path(p).read_bytes() for p in paths}


def classify(saf_case):
    if not saf_case.get("supported", True):
        return "unsupported"
    obs = saf_case.get("S_obligations", [])
    if not obs:
        return "unknown-no-obligation"
    if any(o["direct"]["status"] == "sat" for o in obs):
        return "vulnerable"
    if all(o["direct"]["status"] == "unsat" for o in obs):
        return "safe-within-model"
    return "unknown-mixed"


def run_target(name, user, driver, header, truth, note, ioctl="IOCTL_SELECT", gt=None):
    t0 = time.perf_counter()
    mapcaps, unsupp = {}, []
    try:
        mp = mapper.analyze(rd(user), rd(driver), rd(header))
        mapcaps = mp["capabilities"]
        matched = mapcaps["matched"]
        fw = mp.get("framework_detected")
        unsupp = mapcaps.get("unsupported_patterns", []) or []
    except Exception as e:
        matched, fw = f"ERR:{e}", None
    try:
        gtd = json.loads(Path(gt).read_text(encoding="utf-8")) if gt else None
        saf = safety.analyze(rd(user), rd(driver), rd(header), ground_truth=gtd)
        case = next((c for c in saf["cases"] if c.get("ioctl") == ioctl), None)
    except Exception as e:
        case = {"supported": False, "error": f"safety 예외: {e}"}
    dt = time.perf_counter() - t0

    if case is None:
        case = {"supported": False, "error": f"{ioctl} 케이스 없음"}
    cls = classify(case)
    obs = case.get("S_obligations", []) if case.get("supported") else []
    reads = [o for o in obs if o["kind"] == "read-array"]
    writes = [o for o in obs if o["kind"] == "write-array"]

    def stat(lst, path):
        return [o[path]["status"] for o in lst]

    verdict_ok = {
        "vulnerable": truth == "VULN",
        "safe-within-model": truth == "SAFE",
        "unsupported": truth == "UNSUPPORTED",
        "unknown-no-obligation": truth in ("UNKNOWN", "UNSUPPORTED"),
        "unknown-mixed": truth == "UNKNOWN",
    }[cls]
    outcome = "correct" if verdict_ok else "mismatch"
    if cls == "vulnerable" and truth == "SAFE":
        outcome = "FALSE_POSITIVE"
    elif cls in ("safe-within-model",) and truth == "VULN":
        outcome = "FALSE_NEGATIVE"
    elif cls == "unknown-no-obligation" and truth == "VULN":
        outcome = "FALSE_SAFE_RISK"

    return {
        "name": name, "note": note, "truth_label": truth,
        "framework_detected": fw, "ioctl_matched": matched,
        "map_user_calls_total": mapcaps.get("user_calls_total"),
        "map_user_calls_resolved": mapcaps.get("user_calls_resolved"),
        "map_driver_cases_total": mapcaps.get("driver_cases_total"),
        "map_unsupported_patterns": unsupp,
        "supported": case.get("supported", False), "error": case.get("error"),
        "classification": cls, "outcome": outcome,
        "read_array_direct": stat(reads, "direct"),
        "read_array_library": stat(reads, "library"),
        "write_array_direct": stat(writes, "direct"),
        "write_array_library": stat(writes, "library"),
        "n_obligations": len(obs),
        "array_size_derived": case.get("array_size_derived"),
        "write_target_S_connected": case.get("write_target_S_connected"),
        "gt_6of6": (case.get("ground_truth_6of6") or {}).get("achieved"),
        "unknown_entries": len(case.get("unknown", []) or []),
        "seconds": round(dt, 3),
    }


def lib(d):
    return ([d / "viosocklib.c", d / "native.c"], [d / "Device.c"], [d / h for h in HDR])


def main():
    targets = []
    for nm, d, truth, note in [
        ("viosock_pre", SNAP / "pre", "VULN", "실제 CVE 취약본(단일 32bit 합산)"),
        ("viosock_post", SNAP / "post", "SAFE", "실제 수정본(필드별+비오버플로 합계+0검사)"),
    ]:
        u, dr, h = lib(d)
        targets.append(run_target(nm, u, dr, h, truth, note, gt=GT))

    for nm, truth, note in [
        ("s1_perfield_only", "VULN", "필드별 상한만 → 누적 쓰기 OOB (읽기는 안전)"),
        ("s2_cast64_safe", "SAFE", "64bit 캐스트 합산(오버플로 없음) = 올바른 수정"),
        ("s3_noguard", "VULN", "가드 전무"),
    ]:
        u, dr, h = lib(CASES / nm)
        targets.append(run_target(nm, u, dr, h, truth, note, gt=GT))

    d = CASES / "g1_generic_wdf"
    u, dr, h = lib(d)
    targets.append(run_target("g1_generic_wdf", u, dr, h, "VULN",
                              "pre 와 동일 취약 로직, 필드명에 fd/fd_count 없음", gt=GT))

    np6 = WDS / "network" / "ndis" / "ndisprot" / "6x"
    if (np6 / "sys" / "ntdisp.c").is_file():
        user = [np6 / "test" / "prottest.c"]
        drv = [np6 / "sys" / "ntdisp.c", np6 / "sys" / "ndisbind.c"]
        hdr = [np6 / "sys" / "protuser.h"]
        r = run_target("ndisprot", user, drv, hdr, "UNSUPPORTED",
                       "NDIS WDM, Irp->AssociatedIrp.SystemBuffer (WDF retrieve 아님)",
                       ioctl="IOCTL_NDISPROT_QUERY_BINDING", gt=None)
        targets.append(r)
    else:
        targets.append({"name": "ndisprot", "error": "소스 없음(skip)", "outcome": "skip"})

    ev = [t for t in targets if t.get("outcome") not in (None, "skip")]
    summary = {
        "targets_evaluated": len(ev),
        "manual_ground_truth": "각 타깃의 truth_label 은 수동으로 라벨링(쓰기 대상 OOB 기준). GT 는 대조에만 사용.",
        "correct": sum(t["outcome"] == "correct" for t in ev),
        "false_positive": sum(t["outcome"] == "FALSE_POSITIVE" for t in ev),
        "false_negative": sum(t["outcome"] == "FALSE_NEGATIVE" for t in ev),
        "false_safe_risk": sum(t["outcome"] == "FALSE_SAFE_RISK" for t in ev),
        "mismatch_other": sum(t["outcome"] == "mismatch" for t in ev),
        "classification_counts": {
            k: sum(t.get("classification") == k for t in ev)
            for k in ("vulnerable", "safe-within-model", "unsupported",
                      "unknown-no-obligation", "unknown-mixed")},
        "ioctl_mapping": {
            "targets_fully_mapped": sum((t.get("ioctl_matched") or 0) >= 1 for t in ev
                                        if isinstance(t.get("ioctl_matched"), int)),
            "targets_mapping_failed": sum(t.get("ioctl_matched") == 0 for t in ev),
        },
        "total_seconds": round(sum(t.get("seconds", 0) for t in ev), 3),
    }
    out = {"generated": time.strftime("%Y-%m-%d %H:%M"),
           "z3": __import__("z3").get_version_string(),
           "summary": summary, "targets": targets}
    outdir = Path(__file__).resolve().parent / "results"
    outdir.mkdir(exist_ok=True)
    (outdir / "eval_results.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")

    # --- 표 출력 ---
    hdr = f"{'target':<18}{'truth':<13}{'fw':<5}{'match':<6}{'class':<22}{'outcome':<16}{'rd(dir)':<10}{'wr(dir)':<12}{'sec':<6}"
    print(hdr); print("-" * len(hdr))
    for t in targets:
        if t.get("outcome") == "skip":
            print(f"{t['name']:<18}SKIP ({t.get('error')})"); continue
        print(f"{t['name']:<18}{t['truth_label']:<13}{str(t['framework_detected']):<5}"
              f"{str(t['ioctl_matched']):<6}{t['classification']:<22}{t['outcome']:<16}"
              f"{str(t['read_array_direct']):<10}{str(t['write_array_direct']):<12}{t['seconds']:<6}")
    s = summary
    print(f"\n집계: 평가 {s['targets_evaluated']}건 | 정답 {s['correct']} | 오탐(FP) {s['false_positive']}"
          f" | 미탐(FN) {s['false_negative']} | false-safe위험 {s['false_safe_risk']}"
          f" | 매핑실패 {s['ioctl_mapping']['targets_mapping_failed']} | 총 {s['total_seconds']}s")
    print(f"→ {outdir / 'eval_results.json'}")


if __name__ == "__main__":
    main()
