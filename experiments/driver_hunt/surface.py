#!/usr/bin/env python3
"""실사용 드라이버의 **공격면**을 구문적으로 센다(파이프라인 독립)."""
import collections
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from ioctl_fw import astutil, defuse  # noqa: E402

IN_RETR = re.compile(r"WdfRequestRetrieve(?:Unsafe)?(?:User)?InputBuffer|"
                     r"WdfRequestRetrieveInputMemory|AssociatedIrp\s*\.\s*SystemBuffer|"
                     r"Type3InputBuffer|->\s*UserBuffer\b")
LENISH = re.compile(r"InputBufferLength|inBufLen|inbuflen|InputLength|Length\b")
COPY = set(defuse._COPY_API)


def main():
    specs = json.loads((HERE / "targets.json").read_text(encoding="utf-8"))
    rows = []
    for sp in specs:
        agg = collections.Counter()
        for rel in sp["driver"]:
            fp = ROOT / rel
            try:
                raw = fp.read_bytes()
            except OSError:
                continue
            txt = raw.decode("utf-8", "replace")
            agg["입력획득"] += len(IN_RETR.findall(txt))
            try:
                data = astutil.sanitize(raw)
                root = astutil.tree(data)
            except Exception:
                continue
            agg["파싱오류"] += sum(1 for n in astutil.walk(root) if n.type == "ERROR")
            for n in astutil.walk(root):
                if n.type == "call_expression":
                    fn = astutil.call_name(data, n)
                    if fn in COPY:
                        args = astutil.arguments(n)
                        spec = defuse._COPY_API.get(fn)
                        if spec and len(args) > spec[2]:
                            ltxt = astutil.source(data, args[spec[2]])
                            if not re.fullmatch(r"\s*(\d+|0[xX][0-9a-fA-F]+)\s*", ltxt):
                                agg["복사(비상수 길이)"] += 1
                                if LENISH.search(ltxt):
                                    agg["복사(입력길이)"] += 1
                elif n.type == "subscript_expression":
                    idx = n.child_by_field_name("index")
                    if idx is not None:
                        itxt = astutil.source(data, idx)
                        if not re.fullmatch(r"\s*(\d+|0[xX][0-9a-fA-F]+)\s*", itxt):
                            agg["비상수 인덱스"] += 1
        rows.append((sp["name"], agg))
    hdr = f"{'대상':<16}{'입력획득':>8}{'복사(비상수)':>12}{'복사(입력길이)':>14}{'비상수인덱스':>12}{'파싱오류':>8}"
    print(hdr); print("-" * len(hdr))
    for nm, a in sorted(rows, key=lambda r: -(r[1]["복사(입력길이)"] * 10 + r[1]["입력획득"])):
        print(f"{nm:<16}{a['입력획득']:>8}{a['복사(비상수 길이)']:>12}{a['복사(입력길이)']:>14}"
              f"{a['비상수 인덱스']:>12}{a['파싱오류']:>8}")
    (HERE / "surface.json").write_text(
        json.dumps({n: dict(a) for n, a in rows}, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n→ {HERE / 'surface.json'}")


if __name__ == "__main__":
    main()
