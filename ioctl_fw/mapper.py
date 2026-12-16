"""사용자 호출 ↔ 드라이버 case 매칭과 JSON 조립."""

from . import driverside, interproc, userside
from .cpp import collect_macros, expand_includes

_PREFIXES = ["\\??\\", "\\dosdevices\\", "\\\\.\\", "\\\\?\\", "\\device\\", "\\global??\\"]


def normalize_device(path):
    r"""\??\X, \DosDevices\X, \\.\X, \Device\X → 'x' (leaf)."""
    if not path:
        return None
    low = path.lower()
    for pre in _PREFIXES:
        if low.startswith(pre):
            return low[len(pre):]
    return low


def _match(call, driver):
    if not call["resolved"]:
        return {"matched": False, "reason": "사용자 호출이 완전히 해석되지 않음"}
    if not driver.get("chain_verified"):
        return {"matched": False, "reason": "드라이버 디스패치 체인 미확인"}
    dev = normalize_device(call["device"]["path"] if call.get("device") else None)
    drv_names = {normalize_device(driver.get("nt_device")), normalize_device(driver.get("dos_device"))}
    drv_names.discard(None)
    if dev not in drv_names:
        return {"matched": False, "reason": f"장치 경로 불일치 (user={dev}, driver={sorted(drv_names)})"}
    value = call["ioctl"].get("value")
    for case in driver["cases"]:
        if case["ioctl"].get("resolved") and case["ioctl"]["value"] == value:
            return {"matched": True, "reason": "장치 경로와 IOCTL 숫자값 일치",
                    "case": {"name": case["name"], "line": case["line"], "hex": case["ioctl"]["hex"]}}
    return {"matched": False, "reason": "핸들러에 같은 IOCTL 값을 가진 case가 없음"}


def analyze(user_files, driver_files, header_files):
    raw = {}
    for group in (header_files, driver_files, user_files):
        for path, data in group.items():
            raw[path] = data.decode("utf-8", "replace")
    expanded = expand_includes(raw)
    macros = collect_macros(expanded)

    driver = driverside.analyze_driver(driver_files, macros)
    index = interproc.ProjectIndex(user_files, macros)
    user = userside.analyze_user(user_files, macros, index)

    for call in user["calls"]:
        call["match"] = _match(call, driver)

    matched_names = {c["match"]["case"]["name"] for c in user["calls"] if c["match"]["matched"]}
    unmatched_cases = [{"name": c["name"], "line": c["line"],
                        "hex": c["ioctl"].get("hex"), "resolved": c["ioctl"]["resolved"]}
                       for c in driver["cases"] if c["name"] not in matched_names]

    reasons = {r for c in user["calls"] for r in c["unsupported_reasons"]}
    for c in driver["cases"]:
        if not c["ioctl"]["resolved"]:
            reasons.add(f"드라이버 case '{c['name']}'의 IOCTL 값을 매크로로 해석 못함")

    return {
        "framework_detected": driver.get("framework"),
        "driver": driver,
        "user": user,
        "unmatched_driver_cases": unmatched_cases,
        "capabilities": {
            "source_files_scanned": len(expanded),
            "macros_collected": len(macros),
            "driver_chain_verified": bool(driver.get("chain_verified")),
            "driver_cases_total": len(driver["cases"]),
            "driver_cases_resolved": sum(c["ioctl"]["resolved"] for c in driver["cases"]),
            "user_calls_total": len(user["calls"]),
            "user_calls_resolved": sum(c["resolved"] for c in user["calls"]),
            "user_calls_interprocedural": sum(c["resolved"] and c.get("interprocedural", False) for c in user["calls"]),
            "matched": sum(c["match"]["matched"] for c in user["calls"]),
            "unsupported_patterns": sorted(reasons),
        },
    }
