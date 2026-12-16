#!/usr/bin/env python3
"""실제 오픈소스 드라이버에서 미지원/왜곡 유발 패턴의 빈도 측정."""
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ioctl_fw import astutil  # noqa: E402

IDENT = re.compile(r"^[A-Za-z_]\w*$")


def walk(n):
    return astutil.walk(n)


def src(data, n):
    return astutil.source(data, n) if n is not None else ""


def analyze_file(path):
    """한 파일에서 패턴별 발생 수. 함수 단위로 센다."""
    c = Counter()
    try:
        raw = Path(path).read_bytes()
    except OSError:
        return c
    data = astutil.sanitize(raw)
    try:
        root = astutil.tree(data)
    except Exception:
        c["parse_error"] += 1
        return c
    c["files"] += 1

    for fn in walk(root):
        if fn.type != "function_definition":
            continue
        c["functions"] += 1
        # 함수 내 대입 수집
        assigns = []
        for nd in walk(fn):
            if nd.type == "assignment_expression":
                assigns.append((src(data, nd.child_by_field_name("left")),
                                nd.child_by_field_name("left"),
                                nd.child_by_field_name("right")))
            elif nd.type == "init_declarator":
                assigns.append((src(data, nd.child_by_field_name("declarator")),
                                nd.child_by_field_name("declarator"),
                                nd.child_by_field_name("value")))
        n_assign = Counter(l for l, _, _ in assigns if IDENT.match(l or ""))

        for lhs, lnode, rnode in assigns:
            if rnode is None or lnode is None:
                continue
            rtxt = " ".join(src(data, rnode).split())
            is_ident_lhs = bool(IDENT.match(lhs or ""))
            has_call = any(x.type == "call_expression" for x in walk(rnode))
            is_field_rhs = ("->" in rtxt or re.search(r"\w\.\w", rtxt)) and not has_call
            if is_ident_lhs and n_assign[lhs] > 1:
                if is_field_rhs:
                    c["multi_assigned_from_field"] += 1
                elif rtxt.startswith("&"):
                    c["multi_assigned_addressof"] += 1       # ← D3 류
            if (not is_ident_lhs) and lnode.type in ("field_expression", "subscript_expression"):
                if IDENT.match(rtxt) or rtxt.startswith("&"):
                    c["field_store_ptr"] += 1
            if is_ident_lhs and has_call:
                c["assign_from_call"] += 1

        # (4) 이중 간접 접근
        for nd in walk(fn):
            if nd.type in ("field_expression", "subscript_expression"):
                t = " ".join(src(data, nd).split())
                if re.search(r"\(\s*\*\s*\w+\s*\)\s*(->|\.)", t):
                    c["double_indirection"] += 1

        for nd in walk(fn):
            if nd.type == "return_statement":
                t = " ".join(src(data, nd).split())
                if "->" in t and "(" not in t:
                    c["return_param_field"] += 1

        for nd in walk(fn):
            if nd.type != "if_statement":
                continue
            if not any(x.type == "return_statement" for x in walk(nd)):
                continue
            depth = 0
            p = nd.parent
            while p is not None and p != fn:
                if p.type in ("if_statement", "for_statement", "while_statement",
                              "do_statement", "switch_statement"):
                    depth += 1
                p = p.parent
            if depth == 0:
                c["guard_toplevel"] += 1
            else:
                c["guard_nested"] += 1
    return c


def main():
    targets = []
    lst = Path("/tmp/ioctl_drivers.txt")
    if lst.exists():
        targets = [l.strip() for l in lst.read_text().splitlines() if l.strip()]
    if not targets:
        print("대상 목록 없음"); return
    total, per = Counter(), {}
    for t in targets:
        c = analyze_file(t)
        if not c:
            continue
        total.update(c)
        per[t] = dict(c)
    keys = ["files", "functions", "parse_error", "guard_toplevel", "guard_nested",
            "multi_assigned_from_field", "multi_assigned_addressof",
            "field_store_ptr", "assign_from_call", "double_indirection",
            "return_param_field"]
    print(f"{'패턴':<30}{'건수':>8}")
    print("-" * 40)
    for k in keys:
        print(f"{k:<30}{total.get(k, 0):>8}")
    gt, gn = total.get("guard_toplevel", 0), total.get("guard_nested", 0)
    if gt + gn:
        print(f"\n중첩 가드 비율(비지배 위험): {gn}/{gt+gn} = {100.0*gn/(gt+gn):.1f}%")
    out = Path(__file__).resolve().parent / "census.json"
    out.write_text(json.dumps({"total": dict(total), "per_file": per},
                              ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n→ {out}")


if __name__ == "__main__":
    main()
