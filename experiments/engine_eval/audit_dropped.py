#!/usr/bin/env python3
"""분기 선택의 **건전성 감사**: 지워진 구간이 가드를 품고 있었는가."""
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ioctl_fw import cpp  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
from census_parse import TARGETS, EXT_C, EXT_CPP  # noqa: E402

GUARDISH = re.compile(
    rb"(InputBufferLength|OutputBufferLength|BufferLength|InputLength|Length)\s*[<>=!]"
    rb"|sizeof\s*\(" rb"|STATUS_BUFFER_TOO_SMALL|STATUS_INVALID_(PARAMETER|BUFFER_SIZE)")


def region_text(data, lines, start_line):
    """지시문 다음 줄부터 짝이 맞는 #endif/#else 전까지의 바이트."""
    depth, out = 0, []
    for i in range(start_line - 1, len(lines)):
        ln = lines[i]
        st = ln.strip()
        if re.match(rb"#\s*(if|ifdef|ifndef)\b", st):
            depth += 1
        elif re.match(rb"#\s*endif\b", st):
            depth -= 1
            if depth <= 0:
                break
        elif depth == 1 and re.match(rb"#\s*(else|elif)\b", st):
            break
        elif depth >= 1:
            out.append(ln)
    return b"\n".join(out)


def main():
    kinds, per_target, samples = Counter(), Counter(), []
    for name, dirs in TARGETS.items():
        for d in dirs:
            base = ROOT / d
            if not base.exists():
                continue
            for f in sorted(base.rglob("*")):
                if not f.is_file():
                    continue
                s = f.suffix.lower()
                if s not in EXT_C and s not in EXT_CPP:
                    continue
                raw = f.read_bytes()
                _out, dropped = cpp.select_config(raw, path=str(f))
                if not dropped:
                    continue
                lines = raw.split(b"\n")
                for drec in dropped:
                    body = region_text(raw, lines, drec["line"])
                    g = bool(GUARDISH.search(body))
                    kinds["guardish" if g else "benign"] += 1
                    per_target[name] += 1
                    if g:
                        samples.append((name, str(f.relative_to(ROOT)), drec["line"],
                                        drec["cond"], len(body)))
    print("지워진 구간 분류:", dict(kinds))
    print("\n대상별 지워진 구간 수:")
    for k, v in per_target.most_common():
        print(f"  {k:<12}{v}")
    print(f"\n가드를 품은 것으로 의심되는 구간 {len(samples)}건:")
    for t, f, ln, cond, sz in samples[:25]:
        print(f"  {t:<10}{f}:{ln}  #if {cond[:34]:<34} {sz}B")
    out = Path(__file__).resolve().parent / "audit_dropped.json"
    out.write_text(json.dumps({"kinds": dict(kinds), "guardish": samples}, indent=1,
                              ensure_ascii=False))
    print(f"\n→ {out}")


if __name__ == "__main__":
    main()
