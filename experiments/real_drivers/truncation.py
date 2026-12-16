#!/usr/bin/env python3
"""파싱 실패로 **분석에서 빠진 실제 접근**을 센다."""
import collections
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from ioctl_fw import astutil, defuse  # noqa: E402

SEH = re.compile(r"\b(__try|__except|__finally|__leave)\b|(?<![\w.])except\s*\(")
COPY = set(defuse._COPY_API)


def main():
    specs = json.loads((ROOT / "e2e/targets.json").read_text(encoding="utf-8"))
    res = {r["name"]: r for r in json.loads((ROOT / "e2e/e2e_results.json").read_text(encoding="utf-8"))}
    rows, agg = [], collections.Counter()
    for sp in specs:
        if not res.get(sp["name"], {}).get("chain_verified"):
            continue
        for p in sp["driver"]:
            try:
                data = astutil.sanitize((ROOT / p).read_bytes())
            except OSError:
                continue
            try:
                root = astutil.tree(data)
            except Exception:
                continue
            cases = [n for n in astutil.walk(root) if n.type == "case_statement"]
            if not cases:
                continue
            crng = [(n.start_byte, n.end_byte) for n in cases]
            switches = [n for n in astutil.walk(root) if n.type == "switch_statement"]
            for sw in switches:
                inside_case = lambda b: any(a <= b < e for a, e in crng)
                lost = []
                for n in astutil.walk(sw):
                    if n.start_byte < sw.start_byte or n.start_byte >= sw.end_byte:
                        continue
                    if inside_case(n.start_byte):
                        continue
                    if n.type == "call_expression" and astutil.call_name(data, n) in COPY:
                        lost.append(("복사", astutil.line_of(n), astutil.call_name(data, n)))
                    elif n.type == "subscript_expression":
                        lost.append(("인덱스", astutil.line_of(n),
                                     " ".join(astutil.source(data, n).split())[:40]))
                if not lost:
                    continue
                seh = bool(SEH.search(data[sw.start_byte:sw.end_byte].decode("utf-8", "replace")))
                agg["SEH 포함 switch" if seh else "기타 switch"] += 1
                for kind, ln, what in lost:
                    agg[kind] += 1
                rows.append({"target": sp["name"], "file": p.split("/")[-1],
                             "switch_line": astutil.line_of(sw), "seh": seh,
                             "lost": [[k, l, w] for k, l, w in lost[:8]], "n_lost": len(lost)})
    print("=" * 92)
    print("디스패치 switch 안이지만 **어떤 case 에도 속하지 않는** 접근 (= 분석 누락)")
    print("=" * 92)
    rows.sort(key=lambda r: -r["n_lost"])
    for r in rows[:12]:
        print(f"  {r['target']:<22}{r['file']:<14}switch@{r['switch_line']:<6}"
              f"누락 {r['n_lost']:>3}건{'  [SEH]' if r['seh'] else ''}")
        for k, l, w in r["lost"][:4]:
            print(f"        {k} @{l}: {w}")
    print(f"\n누락 보유 switch: {len(rows)}개 "
          f"(SEH {agg['SEH 포함 switch']} / 기타 {agg['기타 switch']})")
    print(f"누락된 복사 호출 {agg['복사']}건, 인덱스 접근 {agg['인덱스']}건")
    (HERE / "truncation.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2),
                                          encoding="utf-8")
    print(f"→ {HERE / 'truncation.json'}")


if __name__ == "__main__":
    main()
