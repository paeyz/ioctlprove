"""복사 루프의 '쓰기 대상' 배열 접근 분석 → OOB-write 안전조건 S 의무 도출."""

from . import astutil, interproc, structs
from .cpp import eval_const
from .defuse import decompose


def _param_types(func):
    """함수 매개변수: {이름: 타입문자열} (선언 순서 인덱스는 func.params 로)."""
    fd = interproc._find_function_declarator(func.node.child_by_field_name("declarator"))
    out = {}
    if not fd:
        return out
    plist = fd.child_by_field_name("parameters")
    if not plist:
        return out
    for pd in plist.named_children:
        if pd.type != "parameter_declaration":
            continue
        tnode = pd.child_by_field_name("type")
        name = interproc._last_identifier(func.data, pd.child_by_field_name("declarator") or pd)
        if name and tnode is not None:
            ptr = astutil.source(func.data, pd).count("*")
            out[name] = astutil.source(func.data, tnode) + ("*" * ptr)
    return out


def _loop_info(func):
    """for (V=..; V<BOUND; ..) 에서 (loopvar, BOUND_base, BOUND_comps). 못 찾으면 None."""
    for node in astutil.walk(func.node):
        if node.type != "for_statement":
            continue
        cond = node.child_by_field_name("condition")
        if cond is None:
            continue
        c = cond.named_children[0] if cond.type == "expression_statement" else cond
        cexpr = None
        for n in astutil.walk(node):
            if n.type == "binary_expression" and astutil.source(func.data, n.child_by_field_name("operator") or n) in ("<", "<="):
                cexpr = n
                break
        if cexpr is None:
            continue
        lv = astutil.source(func.data, cexpr.child_by_field_name("left")).strip()
        base, comps = decompose(func.data, cexpr.child_by_field_name("right"))
        return lv, base, comps, astutil.line_of(node)
    return None


def _pointer_offset_aliases(func):
    """P = &BUF->ARR[OFF] 형태. 반환 {P: (buf_base, arr_comps_without_index, off_expr_node)}."""
    out = {}
    for node in astutil.walk(func.node):
        if node.type != "init_declarator":
            continue
        val = node.child_by_field_name("value")
        name = interproc._last_identifier(func.data, node.child_by_field_name("declarator"))
        if val is None or not name or val.type != "pointer_expression":
            continue
        inner = val.named_children[-1] if val.named_children else None
        if inner is None or inner.type != "subscript_expression":
            continue
        base, comps = decompose(func.data, inner)
        if base is None or not comps or comps[-1][0] != "index":
            continue
        off_node = inner.child_by_field_name("index")
        out[name] = (base, comps[:-1], off_node)
    return out


def _analyze_copy_fn(func, types, consts, macros):
    """복사 함수에서 쓰기 대상 배열·오프셋·루프·FdCount 관계 추출. 못 하면 None."""
    ptypes = _param_types(func)
    params = func.params
    loop = _loop_info(func)
    if not loop:
        return None
    loopvar, bound_base, bound_comps, loop_line = loop
    if bound_base not in params or not bound_comps or bound_comps[-1][0] != "field":
        return None
    set_param = None
    for kind, val in bound_comps:
        if kind == "index" and val in params:
            set_param = val
    if set_param is None:
        return None

    aliases = _pointer_offset_aliases(func)
    write = None
    for node in astutil.walk(func.node):
        if node.type != "assignment_expression":
            continue
        base, comps = decompose(func.data, node.child_by_field_name("left"))
        if base in aliases and comps and comps[0][0] == "index" and comps[0][1].strip() == loopvar:
            write = (base, astutil.line_of(node))
            break
    if not write:
        return None
    ptr, write_line = write
    buf_base, arr_comps, off_node = aliases[ptr]
    if buf_base not in params:
        return None
    rv = types.resolve_var_type(ptypes.get(buf_base, ""), macros)
    if not rv:
        return None
    arr_size = types.array_size(rv[0], arr_comps)
    if not arr_size:
        return None

    fdc_field = None
    for node in astutil.walk(func.node):
        if node.type != "assignment_expression":
            continue
        rhs = astutil.source(func.data, node.child_by_field_name("right")).strip()
        base, comps = decompose(func.data, node.child_by_field_name("left"))
        if base == buf_base and rhs == loopvar and len(comps) == 2 and comps[0][0] == "field" and comps[1][0] == "index":
            fdc_field = comps[0][1]

    return {
        "function": func.name,
        "input_param": bound_base, "input_param_idx": params.index(bound_base),
        "count_container": bound_comps[0][1] if bound_comps[0][0] == "field" else None,
        "count_leaf": bound_comps[-1][1],
        "set_param": set_param, "set_param_idx": params.index(set_param),
        "array_param": buf_base,
        "array_field": arr_comps[0][1] if arr_comps and arr_comps[0][0] == "field" else None,
        "array_size": arr_size,
        "offset_param_idx": None,
        "offset_param": astutil.source(func.data, off_node).strip(),
        "fdcount_field": fdc_field,
        "fdcount_relation": fdc_field is not None,
        "evidence": {"loop_line": loop_line, "write_line": write_line, "pointer": ptr},
    }


def _offset_sets(expr_text, array_param, fdcount_field, consts):
    """오프셋 식에서 FdCount[k] 참조 집합 추출. 리터럴 0 → []. 그 외 → None(unknown)."""
    v = eval_const(expr_text, consts)
    if v == 0:
        return []
    data = b"int _v = (" + expr_text.encode("utf-8") + b");"
    root = astutil.tree(data)
    sets, ok = [], True
    seen_terms = 0
    for n in astutil.walk(root):
        if n.type == "subscript_expression":
            base, comps = decompose(data, n)
            if base == array_param and len(comps) == 2 and comps[0] == ("field", fdcount_field):
                k = eval_const(comps[1][1], consts)
                if k is None:
                    ok = False
                else:
                    sets.append(k)
        elif n.type in ("call_expression",):
            ok = False
    return sets if ok and sets else (None if v is None else [])


def write_obligations(driver_files, macros, types, consts, processing_func_name):
    """반환: (obligations[], notes[]). 각 obligation 은 호출부별 S 의무 템플릿."""
    didx = interproc.ProjectIndex(driver_files, macros)
    pf = didx.funcs.get(processing_func_name)
    if not pf:
        return [], ["처리 함수 없음"]
    obligations, notes = [], []
    analyzed = {}
    for node in astutil.walk(pf.node):
        if node.type != "call_expression":
            continue
        callee = didx.funcs.get(astutil.call_name(pf.data, node))
        if not callee:
            continue
        if callee.name not in analyzed:
            analyzed[callee.name] = _analyze_copy_fn(callee, types, consts, macros)
        info = analyzed[callee.name]
        if not info:
            continue
        args = astutil.arguments(node)
        if info["set_param_idx"] >= len(args):
            continue
        set_k = eval_const(astutil.source(pf.data, args[info["set_param_idx"]]), consts)
        off_idx = callee.params.index(info["offset_param"]) if info["offset_param"] in callee.params else None
        off_text = astutil.source(pf.data, args[off_idx]).strip() if off_idx is not None and off_idx < len(args) else None
        off_sets = _offset_sets(off_text, info["array_param"], info["fdcount_field"], consts) if off_text is not None else None
        if set_k is None or off_sets is None:
            notes.append(f"{callee.name} 호출(라인 {astutil.line_of(node)}): set/offset 해석 실패 → unknown")
            continue
        obligations.append({
            "copy_function": callee.name,
            "call_line": astutil.line_of(node),
            "write_target": f"{info['array_param']}->{info['array_field']}",
            "array_size": info["array_size"],
            "index_expr": f"{info['offset_param']} + {_loopvar(info)}",
            "bound_set": set_k,
            "offset_sets": off_sets,
            "count_container": info["count_container"],
            "count_leaf": info["count_leaf"],
            "fdcount_relation": info["fdcount_relation"],
            "evidence": info["evidence"],
        })
    return obligations, notes


def _loopvar(info):
    return "i"
