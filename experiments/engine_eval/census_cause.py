#!/usr/bin/env python3
"""ERROR 노드의 원인 귀속 + C++ 문법 기여도 측정 (읽기 전용)."""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ioctl_fw import astutil  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from census_parse import TARGETS  # noqa: E402

try:
    import tree_sitter_cpp
    from tree_sitter import Language, Parser
    PARSER_CPP = Parser(Language(tree_sitter_cpp.language()))
except Exception:
    PARSER_CPP = None

_DIRECTIVE = re.compile(rb"^\s*#\s*(if|ifdef|ifndef|else|elif|endif)\b", re.M)
EXT_C = {".c", ".h"}
EXT_CPP = {".cpp", ".hpp", ".cxx"}


def errors(parser, data):
    t = parser.parse(data)
    out, st = [], [t.root_node]
    while st:
        n = st.pop()
        if n.type == "ERROR":
            out.append(n)
            continue
        st.extend(n.children)
    return out


def main():
    rows = []
    for name, dirs in TARGETS.items():
        r = {"name": name, "cond": 0, "cond_bytes": 0, "cpp": 0, "cpp_bytes": 0,
             "other": 0, "other_bytes": 0, "cascade_files": 0, "cascade_bytes": 0,
             "cpp_err_c_grammar": 0, "cpp_err_cpp_grammar": 0, "bytes": 0}
        for d in dirs:
            base = ROOT / d
            if not base.exists():
                continue
            for f in sorted(base.rglob("*")):
                if not f.is_file():
                    continue
                sfx = f.suffix.lower()
                is_cpp = sfx in EXT_CPP
                if not is_cpp and sfx not in EXT_C:
                    continue
                data = astutil.sanitize(f.read_bytes())
                r["bytes"] += len(data)
                errs = errors(astutil.PARSER, data)
                if len(errs) == 1 and (errs[0].end_byte - errs[0].start_byte) > 0.7 * len(data):
                    r["cascade_files"] += 1
                    r["cascade_bytes"] += errs[0].end_byte - errs[0].start_byte
                for n in errs:
                    span = data[n.start_byte:n.end_byte]
                    sz = n.end_byte - n.start_byte
                    if _DIRECTIVE.search(span):
                        r["cond"] += 1; r["cond_bytes"] += sz
                    elif is_cpp:
                        r["cpp"] += 1; r["cpp_bytes"] += sz
                    else:
                        r["other"] += 1; r["other_bytes"] += sz
                if is_cpp and PARSER_CPP is not None:
                    r["cpp_err_c_grammar"] += len(errs)
                    r["cpp_err_cpp_grammar"] += len(errors(PARSER_CPP, data))
        rows.append(r)

    rows.sort(key=lambda x: -(x["cond_bytes"] + x["cpp_bytes"] + x["other_bytes"]))
    h = (f"{'target':<10}{'cond':>6}{'condKB':>8}{'cpp':>6}{'cppKB':>7}"
         f"{'other':>7}{'othKB':>7}{'casc':>6}{'cascKB':>8}")
    print("== ERROR 원인 귀속 ==")
    print(h); print("-" * len(h))
    for r in rows:
        print(f"{r['name']:<10}{r['cond']:>6}{r['cond_bytes']//1024:>8}{r['cpp']:>6}"
              f"{r['cpp_bytes']//1024:>7}{r['other']:>7}{r['other_bytes']//1024:>7}"
              f"{r['cascade_files']:>6}{r['cascade_bytes']//1024:>8}")
    tot = {k: sum(r[k] for r in rows) for k in
           ("cond", "cond_bytes", "cpp", "cpp_bytes", "other", "other_bytes", "cascade_bytes")}
    print(f"{'TOTAL':<10}{tot['cond']:>6}{tot['cond_bytes']//1024:>8}{tot['cpp']:>6}"
          f"{tot['cpp_bytes']//1024:>7}{tot['other']:>7}{tot['other_bytes']//1024:>7}"
          f"{'':>6}{tot['cascade_bytes']//1024:>8}")

    print("\n== C++ 파일: tree-sitter-c vs tree-sitter-cpp (ERROR 노드 수) ==")
    print(f"{'target':<10}{'c-grammar':>11}{'cpp-grammar':>13}{'감소':>8}")
    for r in rows:
        if r["cpp_err_c_grammar"]:
            a, b = r["cpp_err_c_grammar"], r["cpp_err_cpp_grammar"]
            print(f"{r['name']:<10}{a:>11}{b:>13}{f'{100*(a-b)/max(a,1):.0f}%':>8}")
    out = Path(__file__).resolve().parent / "census_cause.json"
    out.write_text(json.dumps(rows, indent=1))
    print(f"\n→ {out}")


if __name__ == "__main__":
    main()
