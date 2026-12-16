#!/usr/bin/env python3
"""프런트엔드(파싱) 손실 계측."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ioctl_fw import astutil  # noqa: E402

TARGETS = {
    "dokany":    ["dokany/sys"],
    "winfsp":    ["winfsp/src/sys"],
    "wintun":    ["wintun"],
    "windivert": ["windivert/dll", "windivert/sys"],
    "tap":       ["tap-windows6/src"],
    "usbdk":     ["usbdk/UsbDk"],
    "vigembus":  ["vigembus/sys"],
    "netkvm":    ["kvm-guest-drivers-windows/NetKVM"],
    "viosock":   ["kvm-guest-drivers-windows/viosock"],
    "vioinput":  ["kvm-guest-drivers-windows/vioinput"],
    "vioserial": ["kvm-guest-drivers-windows/vioserial"],
    "viocrypt":  ["kvm-guest-drivers-windows/viocrypt"],
    "pci":       ["kvm-guest-drivers-windows/pciserial", "kvm-guest-drivers-windows/vioscsi"],
    "ivshmem":   ["kvm-guest-drivers-windows/ivshmem"],
}

EXT_C = {".c", ".h"}
EXT_CPP = {".cpp", ".hpp", ".cxx"}


def walk(root, node, acc):
    acc["nodes"] += 1
    if node.type == "ERROR":
        acc["error"] += 1
        acc["error_bytes"] += node.end_byte - node.start_byte
    if node.is_missing:
        acc["missing"] += 1
    if node.type == "function_definition":
        body = node.child_by_field_name("body")
        acc["fdef"] += 1
        if body is not None and body.type == "compound_statement":
            if not _has_error(body):
                acc["fdef_clean"] += 1
    for ch in node.children:
        walk(root, ch, acc)


def _has_error(node):
    st = [node]
    while st:
        n = st.pop()
        if n.type == "ERROR" or n.is_missing:
            return True
        st.extend(n.children)
    return False


def census(name, dirs):
    acc = {"files": 0, "cpp_files": 0, "bytes": 0, "nodes": 0, "error": 0,
           "error_bytes": 0, "missing": 0, "fdef": 0, "fdef_clean": 0}
    for d in dirs:
        base = ROOT / d
        if not base.exists():
            continue
        for f in sorted(base.rglob("*")):
            if not f.is_file():
                continue
            if f.suffix.lower() in EXT_CPP:
                acc["cpp_files"] += 1
            elif f.suffix.lower() not in EXT_C:
                continue
            raw = f.read_bytes()
            data = astutil.sanitize(raw)
            tree = astutil.PARSER.parse(data)
            acc["files"] += 1
            acc["bytes"] += len(data)
            walk(data, tree.root_node, acc)
    acc["name"] = name
    acc["err_per_kloc"] = round(acc["error"] / max(acc["bytes"] / 1000.0, 1e-9), 2)
    acc["fdef_clean_pct"] = round(100.0 * acc["fdef_clean"] / max(acc["fdef"], 1), 1)
    return acc


def main():
    rows = [census(n, d) for n, d in TARGETS.items()]
    rows.sort(key=lambda r: -r["error"])
    hdr = f"{'target':<10}{'files':>6}{'cpp':>5}{'KB':>7}{'ERROR':>7}{'ERRkb':>7}{'MISS':>6}{'fdef':>6}{'clean':>6}{'clean%':>8}"
    print(hdr)
    print("-" * len(hdr))
    for r in rows:
        print(f"{r['name']:<10}{r['files']:>6}{r['cpp_files']:>5}{r['bytes']//1024:>7}"
              f"{r['error']:>7}{r['error_bytes']//1024:>7}{r['missing']:>6}"
              f"{r['fdef']:>6}{r['fdef_clean']:>6}{r['fdef_clean_pct']:>8}")
    out = Path(__file__).resolve().parent / "census_parse.json"
    out.write_text(json.dumps(rows, indent=1))
    print(f"\n→ {out}")


if __name__ == "__main__":
    main()
