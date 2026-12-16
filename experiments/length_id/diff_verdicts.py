#!/usr/bin/env python3
"""두 덤프의 의무 단위 차이: 사라진 의무, 판정 변화, 새 의무(판정별)."""
import json, sys
from collections import Counter
def load(p):
    m = Counter(); st = {}
    for c in json.load(open(p)):
        for o in c.get("obs") or []:
            k = (c["t"], c.get("io"), o["kind"], o["line"], o["access"], o["target"])
            m[k] += 1; st.setdefault(k, []).append(o["st"] + ("*" if o["cand"] else ""))
    return st
a, b = load(sys.argv[1]), load(sys.argv[2])
def cnt(d): return Counter(s for v in d.values() for s in v)
print("전:", dict(cnt(a)), " 후:", dict(cnt(b)))
lost = [k for k in a if k not in b]
new = [k for k in b if k not in a]
chg = [k for k in a if k in b and sorted(a[k]) != sorted(b[k])]
print(f"\n사라진 의무 {len(lost)}:")
for k in lost: print("  ", k, a[k])
print(f"\n판정 변화 {len(chg)}:")
for k in chg: print("  ", k, a[k], "->", b[k])
print(f"\n새 의무 {len(new)}: {dict(Counter(s for k in new for s in b[k]))}")
for k in new: print("  ", k, b[k])
