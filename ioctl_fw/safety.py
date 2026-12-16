"""Z3 기반 안전성 검증 (K ∧ ¬S)."""

import json
import re
import sys
from pathlib import Path

import z3

from . import astutil, defuse, structs, writes
from .cpp import (BUILD_CONFIG, BUILTIN_TYPED_CONSTANTS, collect_macros, eval_const,
                  expand_includes)


class Unsupported(Exception):
    pass


def _parse_expr(text):
    root = astutil.tree(b"int _v = (" + text.encode("utf-8") + b");")
    for n in astutil.walk(root):
        if n.type == "init_declarator":
            return n.child_by_field_name("value")
    return None


def _parse_path(cpath):
    comps, i, n, tok = [], 0, len(cpath), ""
    while i < n:
        c = cpath[i]
        if c == ".":
            if tok:
                comps.append(("field", tok)); tok = ""
            i += 1
        elif c == "[":
            if tok:
                comps.append(("field", tok)); tok = ""
            j = cpath.index("]", i)
            comps.append(("index", cpath[i + 1:j])); i = j + 1
        else:
            tok += c; i += 1
    if tok:
        comps.append(("field", tok))
    return comps


class Translator:
    """C 조건식 → Z3. 입력 필드는 BitVec 변수, 스칼라 별칭/상수는 해석."""

    def __init__(self, types, consts, buffer_var, struct, aliases_by_func, ptr_aliases=None,
                 length=None):
        self.T = types
        self.consts = consts
        self.buf = buffer_var
        self.struct = struct
        self.aliases = aliases_by_func
        self.ptr_aliases = ptr_aliases or {}
        self.vars = {}
        self.use_signed = {}
        self.fact_mode = False
        self.free_terms = []
        self.len_info = length or {}
        self.len_bits = int(self.len_info.get("bits") or 64)
        self.len_vars = set(self.len_info.get("vars") or [])
        self.len_exprs = set(self.len_info.get("exprs") or [])
        self.out_vars = set(self.len_info.get("out_vars") or [])
        self.out_exprs = set(self.len_info.get("out_exprs") or [])
        self.free_vars = {}
        self._depth = 0

    def var_for(self, canon):
        if canon == defuse.OUTLEN_TOKEN:
            if canon not in self.vars:
                self.vars[canon] = (z3.BitVec(canon, self.len_bits), self.len_bits, False)
            return self.vars[canon]
        if canon == defuse.LEN_TOKEN:
            if canon not in self.vars:
                self.vars[canon] = (z3.BitVec(canon, self.len_bits), self.len_bits, False)
            return self.vars[canon]
        if canon not in self.vars:
            ft = self.T.field_type(self.struct, _parse_path(canon), self.consts) or {}
            bits = ft.get("bits") or 32
            signed = bool(ft.get("signed"))
            self.vars[canon] = (z3.BitVec(canon, bits), bits, signed)
        e, bits, signed = self.vars[canon]
        if canon in getattr(self, "use_signed", {}):
            signed = bool(self.use_signed[canon])
        return (e, bits, signed)

    def _coerce(self, a, b):
        (ea, ba, sa), (eb, bb, sb) = a, b
        bits = max(ba, bb)
        signed = sa and sb
        if ba < bits:
            ea = z3.SignExt(bits - ba, ea) if sa else z3.ZeroExt(bits - ba, ea)
        if bb < bits:
            eb = z3.SignExt(bits - bb, eb) if sb else z3.ZeroExt(bits - bb, eb)
        return ea, eb, bits, signed

    def bv(self, node, data, func):
        """식 node → ('bv', z3term, bits, signed) 또는 ('bool', z3term). data=해당 노드의 원본 바이트."""
        t = node.type
        if t == "parenthesized_expression":
            return self.bv(node.named_children[0], data, func)
        if t == "call_expression":
            fn = node.child_by_field_name("function")
            if fn is not None and fn.type in ("identifier", "type_identifier"):
                _nm = node_text(fn, data).strip()
                if _nm in ("FIELD_OFFSET", "UFIELD_OFFSET", "offsetof", "FIELD_SIZE"):
                    _an = node.child_by_field_name("arguments")
                    _ar = [a for a in (_an.named_children if _an is not None else [])]
                    if len(_ar) == 2:
                        _ty = node_text(_ar[0], data)
                        _fl = node_text(_ar[1], data)
                        if _nm == "FIELD_SIZE":
                            _v = self.T.field_size_of(_ty, _fl)
                        else:
                            _v = self.T.offset_of(_ty, _fl)
                        if _v is not None:
                            return ("bv", z3.BitVecVal(_v, 32), 32, False)
                        raise Unsupported("%s(%s, %s) 해석 실패(타입/필드 미해석)"
                                          % (_nm, _ty.strip(), _fl.strip()))
            if fn is not None and fn.type == "parenthesized_expression":
                inner = [c for c in fn.named_children]
                args = [a for a in (node.child_by_field_name("arguments").named_children
                                    if node.child_by_field_name("arguments") is not None else [])]
                if (len(inner) == 1 and inner[0].type in ("identifier", "type_identifier")
                        and len(args) == 1):
                    tname = node_text(inner[0], data)
                    sc = self.T._scalar(tname)
                    sub = self.bv(args[0], data, func)
                    if sc and sub[0] == "bv":
                        tbits, tsigned = sc
                        e, ebits, esigned = sub[1], sub[2], sub[3]
                        if tbits > ebits:
                            e = z3.SignExt(tbits - ebits, e) if esigned else z3.ZeroExt(tbits - ebits, e)
                        elif tbits < ebits:
                            e = z3.Extract(tbits - 1, 0, e)
                        return ("bv", e, tbits, tsigned)
                    return sub
            raise Unsupported(f"호출 미지원: {node_text(node, data)[:40]}")
        if t == "cast_expression":
            inner = self.bv(node.child_by_field_name("value"), data, func)
            tnode = node.child_by_field_name("type")
            if tnode is not None and inner[0] == "bv":
                sc = self.T._scalar(structs._norm_type(node_text(tnode, data)))
                if sc:
                    tbits, tsigned = sc
                    e, ebits, esigned = inner[1], inner[2], inner[3]
                    if tbits > ebits:
                        e = z3.SignExt(tbits - ebits, e) if esigned else z3.ZeroExt(tbits - ebits, e)
                    elif tbits < ebits:
                        e = z3.Extract(tbits - 1, 0, e)
                    return ("bv", e, tbits, tsigned)
            return inner
        if t == "number_literal":
            s = node_text(node, data)
            val = eval_const(s, self.consts)
            if val is None:
                raise Unsupported(f"리터럴 해석 실패: {s}")
            return ("bv", z3.BitVecVal(val, 32), 32, False)
        if t == "null":
            return ("bv", z3.BitVecVal(0, 64), 64, False)
        if t == "sizeof_expression":
            tn = node.child_by_field_name("type") or node.child_by_field_name("value")
            if tn is None:
                raise Unsupported("sizeof 대상 없음")
            txt = node_text(tn, data).strip()
            bare = txt.strip("()").strip()
            if bare.startswith("*"):
                bare = bare.lstrip("* ").strip("()").strip()
            if bare.endswith("[0]"):
                bare = bare[:-3].strip()
            if bare == self.buf:
                lay = self.T.layout(self.struct)
                sz = lay["size"] if lay else None
                if not sz:
                    mem = (self.T.structs.get(self.struct) or [])
                    if len(mem) == 1 and mem[0].get("dims") == [None]:
                        sz = (self.T.sizeof(mem[0].get("type") or "", self.consts)
                              or self.T.pointee_sizeof(mem[0].get("type") or "", self.consts))
            else:
                sz = self.T.sizeof(txt, self.consts)
                if sz is None:
                    sz = self.T.sizeof(bare, self.consts)
                if sz is None and bare in BUILTIN_TYPED_CONSTANTS:
                    sz = self.T.sizeof(BUILTIN_TYPED_CONSTANTS[bare], self.consts)
                if sz is None:
                    m = self.consts.get(bare)
                    body = str(m.get("body") or "") if isinstance(m, dict) else ""
                    cm = re.match(r"^\s*\(*\s*\(\s*([A-Za-z_]\w*)\s*\)", body)
                    if cm:
                        sz = self.T.sizeof(cm.group(1), self.consts)
            if sz is None:
                raise Unsupported(f"sizeof 해석 실패: {txt}")
            return ("bv", z3.BitVecVal(sz, self.len_bits), self.len_bits, False)
        if t == "identifier":
            name = node_text(node, data)
            amap0 = self.aliases.get(func, {})
            if amap0.get(name) == defuse.AMBIG_LEN:
                if self.fact_mode:
                    nm = "#free%d" % len(self.free_terms)
                    self.free_terms.append({"sym": nm, "expr": name, "func": func})
                    return ("bv", z3.BitVec(nm, 64), 64, False)
                raise Unsupported(f"길이 변수 {name} 의 도달 정의가 입력 길이가 아니거나 모호")
            if name in amap0:
                txt0 = amap0[name]
                ft0 = self.T.field_type(self.struct, _parse_path(txt0), self.consts)
                if ft0 and ft0.get("bits"):
                    e, bits, signed = self.var_for(txt0)
                    return ("bv", e, bits, signed)
                sub = _parse_expr(txt0)
                return self.bv(sub, _wrap(txt0), func)
            if name == defuse.LEN_TOKEN or name in self.len_vars:
                e, bits, signed = self.var_for(defuse.LEN_TOKEN)
                return ("bv", e, bits, signed)
            if name == defuse.OUTLEN_TOKEN or name in self.out_vars:
                e, bits, signed = self.var_for(defuse.OUTLEN_TOKEN)
                return ("bv", e, bits, signed)
            if name in self.free_vars:
                if self.free_vars[name] is None:
                    self.free_vars[name] = z3.BitVec("loop:" + name, 64)
                return ("bv", self.free_vars[name], 64, False)
            cv = eval_const(name, self.consts)
            if cv is not None:
                return ("bv", z3.BitVecVal(cv, 32), 32, False)
            amap = self.aliases.get(func, {})
            if name in amap:
                sub_data = _wrap(amap[name])
                sub = _parse_expr(amap[name])
                return self.bv(sub, sub_data, func)
            mac = self.consts.get(name)
            if isinstance(mac, dict) and not mac.get("params") and mac.get("body"):
                body = str(mac["body"]).strip()
                if body and body != name and self._depth < 8:
                    self._depth += 1
                    try:
                        return self.bv(_parse_expr(body), _wrap(body), func)
                    finally:
                        self._depth -= 1
            if self.fact_mode:
                nm = "#free%d" % len(self.free_terms)
                self.free_terms.append({"sym": nm, "expr": name, "func": func})
                return ("bv", z3.BitVec(nm, 64), 64, False)
            raise Unsupported(f"식별자 미해석: {name} (함수 {func})")
        if t in ("field_expression", "subscript_expression"):
            _t0 = " ".join(node_text(node, data).split())
            if _t0 in self.len_exprs:
                e, bits, signed = self.var_for(defuse.LEN_TOKEN)
                return ("bv", e, bits, signed)
            if _t0 in self.out_exprs:
                e, bits, signed = self.var_for(defuse.OUTLEN_TOKEN)
                return ("bv", e, bits, signed)
            base, comps = defuse.decompose(data, node)
            head = []
            if base == self.buf:
                comps = list(comps or [])
                if comps and comps[0][0] == "deref":
                    comps = comps[1:]
            else:
                rules = (self.ptr_aliases.get(func) or {}).get(base) or []
                nc = defuse._norm_comps(comps)
                hit = None
                for pre, target in sorted(rules, key=lambda r: -len(r[0])):
                    if len(pre) <= len(nc) and nc[:len(pre)] == pre:
                        hit = (pre, target)
                        break
                if hit is None:
                    if self.fact_mode:
                        txt = " ".join(node_text(node, data).split())
                        nm = "#free%d" % len(self.free_terms)
                        self.free_terms.append({"sym": nm, "expr": txt, "func": func})
                        return ("bv", z3.BitVec(nm, 32), 32, False)
                    raise Unsupported(f"입력버퍼 밖 접근: {node_text(node, data)}")
                pre, target = hit
                head = list(target)
                comps = list(comps)[len(pre):]
            if any(k == "deref" for k, _ in comps):
                raise Unsupported(f"미지원 다중 간접: {node_text(node, data)}")
            canon = defuse.canon(head + comps, self.consts)
            e, bits, signed = self.var_for(canon)
            return ("bv", e, bits, signed)
        if t == "conditional_expression":
            ch = [x for x in node.named_children]
            if len(ch) != 3:
                raise Unsupported("삼항 연산 형태 미지원")
            cond = as_bool(self.bv(ch[0], data, func))
            A, B = self.bv(ch[1], data, func), self.bv(ch[2], data, func)
            if A[0] == "bool" or B[0] == "bool":
                return ("bool", z3.If(cond, as_bool(A), as_bool(B)))
            ea, eb, bits, signed = self._coerce(A[1:], B[1:])
            return ("bv", z3.If(cond, ea, eb), bits, signed)
        if t == "unary_expression":
            op = op_text(node, data)
            sub = self.bv(node.child_by_field_name("argument"), data, func)
            if op == "!":
                return ("bool", z3.Not(as_bool(sub)))
            if op == "-":
                return ("bv", -sub[1], sub[2], sub[3])
            if op == "~":
                return ("bv", ~sub[1], sub[2], sub[3])
            raise Unsupported(f"단항 연산 미지원: {op}")
        if t == "binary_expression":
            op = op_text(node, data)
            L = self.bv(node.child_by_field_name("left"), data, func)
            R = self.bv(node.child_by_field_name("right"), data, func)
            if op in ("&&", "||"):
                return ("bool", z3.And(as_bool(L), as_bool(R)) if op == "&&"
                        else z3.Or(as_bool(L), as_bool(R)))
            ea, eb, bits, signed = self._coerce(L[1:], R[1:])
            if op == "==":
                return ("bool", ea == eb)
            if op == "!=":
                return ("bool", ea != eb)
            if op in ("<", "<=", ">", ">="):
                if signed:
                    cmp = {"<": ea < eb, "<=": ea <= eb, ">": ea > eb, ">=": ea >= eb}[op]
                else:
                    cmp = {"<": z3.ULT(ea, eb), "<=": z3.ULE(ea, eb),
                           ">": z3.UGT(ea, eb), ">=": z3.UGE(ea, eb)}[op]
                return ("bool", cmp)
            arith = {"+": ea + eb, "-": ea - eb, "*": ea * eb,
                     "&": ea & eb, "|": ea | eb, "^": ea ^ eb,
                     "<<": ea << eb, ">>": (ea >> eb if signed else z3.LShR(ea, eb)),
                     "/": (ea / eb if signed else z3.UDiv(ea, eb)),
                     "%": (z3.SRem(ea, eb) if signed else z3.URem(ea, eb))}
            if op not in arith:
                raise Unsupported(f"이항 연산 미지원: {op}")
            return ("bv", arith[op], bits, signed)
        raise Unsupported(f"노드 미지원: {t} ({node_text(node, data)})")


def _wrap(expr_text):
    return b"int _v = (" + expr_text.encode("utf-8") + b");"


def node_text(node, data):
    return data[node.start_byte:node.end_byte].decode("utf-8", "replace")


def op_text(node, data):
    o = node.child_by_field_name("operator")
    return node_text(o, data) if o is not None else ""


def as_bool(res):
    return res[1] if res[0] == "bool" else (res[1] != 0)


def translate(translator, expr_text, func):
    data = _wrap(expr_text)
    node = _parse_expr(expr_text)
    if node is None:
        raise Unsupported("식 파싱 실패")
    return translator.bv(node, data, func)


def _loop_induction_var(expr_text):
    """루프 조건에서 귀납 변수(단순 식별자 피연산자)를 찾는다. 예: `i < X` → 'i'."""
    if not expr_text:
        return None
    try:
        node = _parse_expr(expr_text)
    except Exception:
        return None
    data = _wrap(expr_text)
    while node is not None and node.type == "parenthesized_expression":
        node = node.named_children[0] if node.named_children else None
    if node is None or node.type != "binary_expression":
        return None
    for side in ("left", "right"):
        c = node.child_by_field_name(side)
        if c is not None and c.type == "identifier":
            return node_text(c, data)
    return None


def _derive_S_structural(case, types, consts):
    """이름에 의존하지 않는 S 도출 — '루프 ↔ 그 루프변수로 인덱싱되는 배열 ↔ 배열 선언 크기'."""
    struct = case["input_buffer"]["struct"]
    accesses = case.get("accesses", [])
    obligations, size_seen = [], None
    for k in case.get("kernel_constraints", []):
        if k["effect"]["type"] != "loop_bound":
            continue
        lv = _loop_induction_var(k.get("expr") or "")
        if not lv:
            continue
        bound_fields = list(k.get("fields") or [])
        if not bound_fields:
            continue
        kbind = k.get("binding") or {}
        suffix = "[" + lv + "]"
        for a in accesses:
            f = a.get("field") or ""
            if not f.endswith(suffix) or a.get("function") != k.get("function"):
                continue
            abind = a.get("binding")
            if abind is not None and kbind and abind != kbind:
                continue
            arr = f[: -len(suffix)]
            sz = types.array_size(struct, _parse_path(arr))
            if not sz:
                continue
            size_seen = size_seen or sz
            for bf in bound_fields:
                if bf == f:
                    continue
                obligations.append({
                    "field": bf, "array_size": sz, "condition": f"{bf} <= {sz}",
                    "array": arr, "loop_var": lv,
                    "basis": (f"루프 `{' '.join((k.get('expr') or '').split())}` 의 상한 {bf} + "
                              f"같은 루프변수로 인덱싱되는 배열 {arr}[{lv}] 의 선언 크기 {sz}"),
                    "derivation": "structural",
                    **({"binding": kbind} if kbind else {})})
    seen, out = set(), []
    for o in obligations:
        key = (o["field"], o["array_size"])
        if key not in seen:
            seen.add(key)
            out.append(o)
    return out, size_seen


def _derive_S(case, types, consts):
    """구조 기반 도출을 우선 적용하고, 아무것도 못 뽑으면 기존 이름 휴리스틱으로 폴백."""
    obs, size = _derive_S_structural(case, types, consts)
    if obs:
        return obs, size
    return _derive_S_legacy(case, types, consts)


_SYMBOLIC_TAIL = re.compile(r"\[([^\]]*)\]$")


def _symbolic_elem_access(field):
    """`…[<심볼릭>]` 로 끝나는 배열 원소 접근이면 배열 필드까지의 경로, 아니면 None."""
    m = _SYMBOLIC_TAIL.search(field or "")
    if m is None or m.group(1).strip().isdigit() or not m.group(1).strip():
        return None
    return field[:m.start()]


def _derive_S_legacy(case, types, consts):
    """(폴백) 구조 기반 도출이 실패할 때만 쓰는 경로."""
    struct = case["input_buffer"]["struct"]
    array_size = None
    for a in case["accesses"]:
        f = a["field"]
        _base = _symbolic_elem_access(f)
        if _base:
            comps = _parse_path(_base)
            sz = types.array_size(struct, comps)
            if sz:
                array_size = sz
                break
    loop_count_fields = set()
    for k in case["kernel_constraints"]:
        if k["effect"]["type"] == "loop_bound":
            loop_count_fields |= set(k["fields"] or [])
    _tails = {f.rsplit(".", 1)[-1] for f in loop_count_fields if "." in f}
    concrete = [f["field"] for f in defuse._scalar_indexed_fields(case)
                if f["field"].rsplit(".", 1)[-1] in _tails]
    obligations = []
    if array_size and (loop_count_fields or concrete):
        for c in concrete:
            obligations.append({"field": c, "array_size": array_size,
                                "condition": f"{c} <= {array_size}",
                                "basis": "(폴백/이름기반) 배열 크기 %d + 루프 i<%s" % (array_size, c),
                                "derivation": "legacy-name-heuristic"})
    return obligations, array_size


_ARR_IDX = re.compile(r"\[[^\]]*[A-Za-z_][^\]]*\]$")


def _dominating_K(case):
    """사용 지점(배열 접근)을 지배하는 early-return reject 가드만. 반환 (guards, cutoff, dropped)."""
    pf = case["processing_function"]
    arr_funcs, arr_lines_in_pf = set(), []
    for a in case.get("accesses", []):
        if not _ARR_IDX.search(a.get("field") or ""):
            continue
        arr_funcs.add(a.get("function"))
        if a.get("function") == pf and a.get("line"):
            arr_lines_in_pf.append(a["line"])
    use_lines = list(arr_lines_in_pf)
    for e in case.get("interproc_edges", []):
        if e.get("from") == pf and e.get("to") in arr_funcs and e.get("line"):
            use_lines.append(e["line"])
    cutoff = min(use_lines) if use_lines else 10 ** 9
    rej = [k for k in case["kernel_constraints"]
           if k["effect"]["type"] == "reject" and k["function"] == pf]
    guards, dropped = [], []
    for k in rej:
        dom = k.get("dominates_use")
        if dom is True:
            guards.append(k)
        elif dom is False:
            dropped.append(dict(k, _drop=k.get("dom_reason") or "사용 지점 비지배"))
        elif k["line"] >= cutoff:
            dropped.append(dict(k, _drop="사용 지점(라인 %d) 이후라 지배 미보장" % cutoff))
        elif k.get("nest_depth", 0) > 0:
            dropped.append(dict(k, _drop="조건/반복 내부 가드(중첩 %d) → 지배 미보장"
                                % k.get("nest_depth", 0)))
        else:
            guards.append(k)
    return guards, cutoff, dropped


def _user_U(case):
    """사용자 값-가드(reject)에서 필드별 범위 U 도출. 반환: [(field_pattern, op, bound)]."""
    out = []
    for u in case.get("user_side", []):
        for g in u.get("user_value_guards", []):
            if g["effect"]["type"] != "reject":
                continue
            out.append({"expr": g["expr"], "guards_fields": g["guards_fields"]})
    return out


def verify_case(case, types, consts, driver_files=None, macros=None):
    struct = case["input_buffer"]["struct"]
    if struct and struct.startswith("#scalar:"):
        types.synth_scalar_struct(struct.split(":", 1)[1])
    _lay = types.layout(struct) if struct else None
    _assumed_reasons = list((_lay or {}).get("assumed_reasons") or [])
    aliases_by_func, _alias_conflict = {}, []
    for a in case.get("scalar_aliases", []):
        tgt = aliases_by_func.setdefault(a["function"], {})
        if a["var"] in tgt and tgt[a["var"]] != a["expr"]:
            tgt[a["var"]] = None
            _alias_conflict.append((a["function"], a["var"]))
        elif a["var"] not in tgt:
            tgt[a["var"]] = a["expr"]
    for fk in list(aliases_by_func):
        aliases_by_func[fk] = {k: v for k, v in aliases_by_func[fk].items() if v is not None}
    for fk, m in (case.get("const_locals") or {}).items():
        tgt = aliases_by_func.setdefault(fk, {})
        for k, v in m.items():
            tgt.setdefault(k, v)
    ptr_aliases = {}
    for pa in case.get("pointer_aliases", []):
        if not pa.get("certain"):
            continue
        pre = tuple(tuple(x) for x in (pa.get("prefix_components") or []))
        tgt = [tuple(x) for x in (pa.get("path_components") or [])]
        ptr_aliases.setdefault(pa["function"], {}).setdefault(pa["var"], []).append((pre, tgt))
    _edge_tgt = {}
    for e in case.get("interproc_edges", []):
        if e.get("path_components") is None or not e.get("to") or not e.get("param"):
            continue
        key = (e["to"], e["param"])
        tgt = tuple(tuple(x) for x in e["path_components"])
        _edge_tgt.setdefault(key, set()).add(tgt)
    for (fn_, pv), tgts in _edge_tgt.items():
        if len(tgts) != 1:
            continue
        ptr_aliases.setdefault(fn_, {}).setdefault(pv, []).append(((), [list(c) for c in next(iter(tgts))]))
    len_info = (case["input_buffer"].get("length") or {})
    tr = Translator(types, consts, case["input_buffer"]["var"], struct, aliases_by_func,
                    ptr_aliases=ptr_aliases, length=len_info)

    unknown = []
    for _f, _v in dict.fromkeys(_alias_conflict):
        unknown.append({"what": "scalar alias", "expr": f"{_f}.{_v}",
                        "reason": "호출부마다 값이 달라 함수 단위 별칭에서 제외(의무별 문맥으로만 사용)"})
    kguards, cutoff, dropped_guards = _dominating_K(case)
    K_terms, K_evidence = [], []
    for g in kguards:
        _binds = g.get("alias_bindings") or {}
        _fnk = g["function"]
        _saved = dict(tr.aliases.get(_fnk) or {}) if _binds else None
        if _binds:
            tr.aliases.setdefault(_fnk, {}).update(_binds)
        try:
            r = translate(tr, g["expr"], g["function"])
            K_terms.append(z3.Not(as_bool(r)))
            K_evidence.append({"line": g["line"], "reject_if": g["expr"], "role": "K (pass=¬reject)"})
        except Unsupported as e:
            unknown.append({"what": "kernel guard", "line": g["line"], "expr": g["expr"], "reason": str(e)})
        finally:
            if _binds:
                tr.aliases[_fnk] = _saved
    for g in dropped_guards:
        unknown.append({"what": "kernel guard", "line": g["line"], "expr": g["expr"],
                        "approx": bool(g.get("_approx")),
                        "reason": (g.get("_drop") or "지배 미보장") + " → K 에서 제외"})
    _lv = set(len_info.get("vars") or [])
    _RETR_GUARD = re.compile(r"NT_SUCCESS\s*\(\s*Wdf\w*Retrieve\w*\s*\(")

    def _mentions_len(expr):
        e = str(expr)
        return (defuse.LEN_TOKEN in e
                or any(re.search(r"\b%s\b" % re.escape(v), e) for v in _lv)
                or any(x in e for x in (len_info.get("exprs") or [])))

    len_guard_lost = [u for u in unknown
                      if u.get("what") == "kernel guard"
                      and not str(u.get("reason", "")).endswith("K 에서 제외")
                      and not _RETR_GUARD.search(str(u.get("expr", "")))
                      and _mentions_len(u.get("expr", ""))]
    assumptions = []
    len_min_terms = []
    if len_info.get("min_expr") and len_info.get("min_guarded"):
        try:
            mr = translate(tr, len_info["min_expr"], case["processing_function"])
            if mr[0] == "bv":
                lo, lbits, _ls = tr.var_for(defuse.LEN_TOKEN)
                mv = mr[1]
                if mr[2] < lbits:
                    mv = z3.ZeroExt(lbits - mr[2], mv)
                elif mr[2] > lbits:
                    mv = z3.Extract(lbits - 1, 0, mv)
                K_terms.append(z3.UGE(lo, mv))
                len_min_terms.append(z3.UGE(lo, mv))
                K_evidence.append({"line": (case["input_buffer"].get("retrieve") or [{}])[0].get("line"),
                                   "reject_if": f"retrieve 실패(최소 길이 {len_info['min_expr']})",
                                   "role": "K (길이 >= 최소길이)"})
                assumptions.append("WDF retrieve 성공 → 입력 길이 >= %s (실패 가드가 사용 지점을 지배)"
                                   % len_info["min_expr"])
        except Unsupported as e:
            unknown.append({"what": "length min", "expr": len_info["min_expr"], "reason": str(e)})
    if len_info.get("vars") and len_info.get("exprs"):
        assumptions.append("WDF 계약에 따라 retrieve 의 실제 길이 = InputBufferLength 로 동일 기호 모델링")

    obligations, array_size = _derive_S(case, types, consts)

    U_terms, U_evidence = [], []
    _lcf = set()
    for _k in case["kernel_constraints"]:
        if _k["effect"]["type"] == "loop_bound":
            _lcf |= set(_k["fields"] or [])
    _lt = {f.rsplit(".", 1)[-1] for f in _lcf if "." in f}
    concrete_counts = list(dict.fromkeys(o["field"] for o in obligations)) or \
        [f["field"] for f in defuse._scalar_indexed_fields(case)
         if f["field"].rsplit(".", 1)[-1] in _lt]
    for ug in _user_U(case):
        bound = _extract_bound(ug["expr"], consts)
        if bound is None:
            unknown.append({"what": "user guard", "expr": ug["expr"], "reason": "bound 상수 추출 실패"})
            continue
        for c in concrete_counts:
            e, bits, signed = tr.var_for(c)
            U_terms.append(z3.ULE(e, z3.BitVecVal(bound[1], bits)))
        U_evidence.append({"user_reject_if": ug["expr"], "derived_U": f"each count <= {bound[1]}"})

    def run(extra, ctx=()):
        return {"direct": _vacuous(_solve(K_terms + extra, tr), K_terms + list(ctx), tr),
                "library": (_vacuous(_solve(K_terms + U_terms + extra, tr),
                                     K_terms + U_terms + list(ctx), tr) if U_terms
                            else {"status": "unknown", "reason": "사용자 검증(U) 미발견 → 직접 경로와 동일"})}

    results = []
    for ob in obligations:
        e, bits, signed = tr.var_for(ob["field"])
        notS = z3.Not(z3.ULE(e, z3.BitVecVal(ob["array_size"], bits)))
        tgt = (f"{ob['array']}[{ob['loop_var']}]" if ob.get("array")
                   else f"{ob.get('field') or '<배열>'}[<인덱스>]")
        results.append({"kind": "read-array", "target": tgt,
                        "obligation": ob["condition"], "basis": ob["basis"],
                        "derivation": ob.get("derivation"), "array_size": ob["array_size"],
                        "field": ob["field"], **run([notS])})

    write_obs = []
    if driver_files is not None and macros is not None:
        try:
            write_obs, wnotes = writes.write_obligations(driver_files, macros, types, consts,
                                                         case["processing_function"])
            unknown += [{"what": "write-S", "reason": n} for n in wnotes]
        except Exception as e:
            unknown.append({"what": "write-S", "reason": f"예외: {e}"})
    write_connected = False
    for w in write_obs:
        container, leaf, k = w["count_container"], w["count_leaf"], w["bound_set"]
        Ck = tr.var_for(f"{container}[{k}].{leaf}")[0]
        R, off_terms, rel_desc = [], [], []
        for j in w["offset_sets"]:
            Cj = tr.var_for(f"{container}[{j}].{leaf}")[0]
            fname = f"FdCount[{j}]"
            if fname not in tr.vars:
                tr.vars[fname] = (z3.BitVec(fname, 32), 32, False)
            Fj = tr.vars[fname][0]
            if w["fdcount_relation"]:
                R.append(z3.ULE(Fj, Cj))
                rel_desc.append(f"FdCount[{j}] <= {container}[{j}].{leaf}")
            off_terms.append(z3.ZeroExt(32, Fj))
        off64 = off_terms[0] if len(off_terms) == 1 else (
            sum(off_terms[1:], off_terms[0]) if off_terms else z3.BitVecVal(0, 64))
        total = off64 + z3.ZeroExt(32, Ck)
        notS = z3.Not(z3.ULE(total, z3.BitVecVal(w["array_size"], 64)))
        off_str = " + ".join(f"FdCount[{j}]" for j in w["offset_sets"]) or "0"
        results.append({
            "kind": "write-array", "target": f"{w['write_target']}[{w['index_expr']}]",
            "obligation": f"({off_str}) + {container}[{k}].{leaf} <= {w['array_size']}",
            "basis": (f"쓰기 대상 {w['write_target']} 크기 {w['array_size']}(struct에서) + 복사 루프 i<{container}[{k}].{leaf} "
                      f"+ 누적 오프셋(호출부에서); 관계: {', '.join(rel_desc) or '없음'}"),
            "array_size": w["array_size"], "index_expr": w["index_expr"],
            "offset_sets": w["offset_sets"], "fdcount_relations": rel_desc,
            "evidence": w["evidence"], **run(R + [notS], R)})
        write_connected = True

    W = 128
    _m = ((case.get("transfer") or {}).get("method"))
    _has_in = bool(len_info.get("vars") or len_info.get("exprs") or len_info.get("min_expr"))
    _out_only = (not _has_in and _m == 0
                 and bool(len_info.get("out_vars") or len_info.get("out_exprs")))
    _accs = list(case.get("accesses") or []) + list(case.get("copy_sites") or [])
    _gated = bool(_accs) and all(a.get("user_unreachable") for a in _accs)
    if not _has_in and not _out_only:
        if _gated:
            g0 = _accs[0]["user_unreachable"]
            unknown.append({"what": "length-S", "user_unreachable": g0,
                            "reason": "길이 불필요: 모든 입력 접근이 사용자 모드 도달 불가"
                                      "(RequestorMode 게이트 L%s) → 길이 의무 미도출" % g0.get("line")})
        else:
            unknown.append({"what": "length-S",
                            "reason": "입력 버퍼 길이 식 미식별 → 길이 의무 미도출(안전 아님)"})
    else:
        lobls, lnotes = _derive_S_length(case, types, consts)
        if _out_only:
            _rd = [ob for ob in lobls if ob.get("access") != "write"]
            if _rd:
                unknown.append({"what": "length-S",
                                "reason": f"입력 길이 미식별 → 읽기 의무 {len(_rd)}건 미도출"
                                          "(출력 길이만으로는 읽기 경계를 정할 수 없음, 안전 아님)"})
            lobls = [ob for ob in lobls if ob.get("access") == "write"]
        unknown += [{"what": "length-S", "reason": x} for x in lnotes]
        lo, lbits, _ls = tr.var_for(defuse.LEN_TOKEN)
        lenw = z3.ZeroExt(W - lbits, lo)
        _wlen = lenw
        if _m == 0:
            _ol, _obits, _ = tr.var_for(defuse.OUTLEN_TOKEN)
            _olw = z3.ZeroExt(W - _obits, _ol) if _obits < W else _ol
            _wlen = z3.If(z3.UGT(_olw, lenw), _olw, lenw)
        len_K_base = list(len_min_terms)
        for ob in lobls:
            fnk = ob["function"]
            _merge = dict(ob.get("ctx_aliases") or {})
            _merge.update(ob["alias_bindings"])  # 도달 정의가 우선
            saved = dict(tr.aliases.get(fnk) or {}) if _merge else None
            if saved is not None:
                tr.aliases.setdefault(fnk, {}).update(_merge)
            try:
                extent = z3.BitVecVal(ob["const"] + ob["elem"], W)
                neg = []
                desc = []
                kl = list(len_K_base)
                ob_lost = []
                _fsym = []
                for g in ob["guards"]:
                    gf = g.get("function") or fnk
                    gb = g.get("alias_bindings") or {}
                    sv = dict(tr.aliases.get(gf) or {}) if gb else None
                    if sv is not None:
                        tr.aliases.setdefault(gf, {}).update(gb)
                    try:
                        tr.fact_mode = True
                        _nf0 = len(tr.free_terms)
                        try:
                            kl.extend(_guard_terms(tr, g["expr"], gf))
                        except PartialUnsupported as _pe:
                            kl.extend(_pe.terms)
                            raise
                        _fsym.append((g, tr.free_terms[_nf0:]))
                    except Unsupported as e:
                        rec = {"what": "length-K", "line": g["line"],
                               "expr": g["expr"], "reason": str(e)}
                        unknown.append(rec)
                        _rtx = " || ".join(getattr(e, "failed", None) or [g["expr"]])
                        if _mentions_len(_rtx) and not _RETR_GUARD.search(str(g["expr"])):
                            ob_lost.append(rec)
                    finally:
                        if sv is not None:
                            tr.aliases[gf] = sv
                ob_lost += [{"what": "length-K", "line": g["line"], "expr": g["expr"],
                             "reason": "미해석 식별자 → 자유 기호(길이 제약 약화)"}
                            for g, nf in _fsym if not _RETR_GUARD.search(str(g["expr"]))
                            and _free_weakens(g["expr"], nf, _mentions_len)]
                tr.free_vars = {v: None for v in
                                (_loop_induction_var(lc) for lc in ob["loops"]) if v}
                facts = []
                for lc in ob["loops"]:
                    try:
                        tr.fact_mode = True
                        facts.append(as_bool(translate(tr, lc, fnk)))
                    except Unsupported:
                        pass
                for cf in (ob.get("conds") or []):
                    facts += _fact_terms(tr, cf["expr"], fnk, cf["negate"])
                for expr_text, stride in ob["terms"]:
                    r = translate(tr, expr_text, fnk)
                    if r[0] != "bv":
                        raise Unsupported(f"인덱스식이 불리언: {expr_text}")
                    e, bits, signed = r[1], r[2], r[3]
                    if signed:
                        neg.append(e < 0)  # 음수 인덱스도 위반이다
                        ew = z3.SignExt(W - bits, e)
                    else:
                        ew = z3.ZeroExt(W - bits, e)
                    extent = extent + ew * z3.BitVecVal(stride, W)
                    desc.append(f"({expr_text})×{stride}")
                _bound = _wlen if ob.get("access") == "write" else lenw
                notS = z3.And(*(facts + [z3.Or(*([z3.UGT(extent, _bound)] + neg))])) \
                    if facts else z3.Or(*([z3.UGT(extent, _bound)] + neg))
                _notS_max = None
                if _m is None and ob.get("access") == "write":
                    _ol2, _ob2, _ = tr.var_for(defuse.OUTLEN_TOKEN)
                    _ow2 = z3.ZeroExt(W - _ob2, _ol2) if _ob2 < W else _ol2
                    _mx2 = z3.If(z3.UGT(_ow2, lenw), _ow2, lenw)
                    _v2 = z3.Or(*([z3.UGT(extent, _mx2)] + neg))
                    _notS_max = z3.And(*(facts + [_v2])) if facts else _v2
                _J = _join_terms(tr, ob.get("joins"), fnk, _mentions_len)
            except Unsupported as e:
                unknown.append({"what": "length-S", "target": ob["target"],
                                "reason": f"인덱스식 번역 실패: {e} → 이 의무 미도출"})
                continue
            finally:
                tr.free_vars = {}
                tr.fact_mode = False
                if saved is not None:
                    tr.aliases[fnk] = saved
            _bname = ("max(입력길이, 출력길이)" if (_m == 0 and ob.get("access") == "write")
                      else "입력길이")
            cond = (f"{ob['const']} + " + " + ".join(desc) + f" + {ob['elem']} <= {_bname}"
                    if desc else f"{ob['const'] + ob['elem']} <= {_bname}")
            row = {"kind": "buffer-length", "target": ob["target"],
                   "obligation": cond,
                   "basis": ("타입 레이아웃(x64/자연정렬)에서 오프셋 %d, 원소 %d%s"
                             % (ob["const"], ob["elem"],
                                ", 가변 길이 꼬리 배열" if ob["flexible"] else "")
                             + (f"; {ob['aggregate']}" if ob.get("aggregate") else "")),
                   "derivation": "length-layout", "flexible": ob["flexible"],
                   "loop_facts": ob["loops"],
                   "cond_facts": [("!" if c["negate"] else "") + c["expr"]
                                  for c in (ob.get("conds") or [])],
                   "access": ob["access"], "line": ob["line"],
                   "covers": sorted(set(ob.get("covers") or [ob["line"]]))}
            row["K_used"] = [g["expr"][:70] for g in ob["guards"]]
            row.update({"direct": _solve_joined(kl, notS, _J, tr, facts),
                        "library": (_solve_joined(kl + U_terms, notS, _J, tr, facts) if U_terms else
                                    {"status": "unknown",
                                     "reason": "사용자 검증(U) 미발견 → 직접 경로와 동일"})})
            if _notS_max is not None:
                for _side, _base in (("direct", kl), ("library", kl + U_terms if U_terms else None)):
                    if _base is None or (row.get(_side) or {}).get("status") != "sat":
                        continue
                    if _solve_joined(_base, _notS_max, _J, tr, facts).get("status") != "sat":
                        row[_side] = {"status": "unknown", "transfer_unknown": True,
                                      "reason": "전송 방식 미상 — 입력 길이로는 위반이나 max(입력, 출력)로는 "
                                                "안전 → 판정 보류(METHOD_BUFFERED 면 안전)"}
            _len_guard_downgrade(row, len_guard_lost + ob_lost
                                  + list(ob.get("len_merge_lost") or []))
            _offset_downgrade(row, ob)
            _cf_downgrade(row, ob)
            _assumed_layout_downgrade(row, _assumed_reasons)
            _user_unreachable_downgrade(row, ob.get("user_unreachable"))
            results.append(row)

    iobls, inotes = _derive_S_index(case, types, consts)
    unknown += [{"what": "index-S", "reason": x} for x in inotes]
    for ob in iobls:
        fnk = ob["function"]
        _merge = dict(ob.get("ctx_aliases") or {})
        _merge.update(ob["alias_bindings"])
        saved = dict(tr.aliases.get(fnk) or {}) if _merge else None
        if saved is not None:
            tr.aliases.setdefault(fnk, {}).update(_merge)
        lost = []
        try:
            tr.free_vars = {v: None for v in
                            (_loop_induction_var(lc) for lc in ob["loops"]) if v}
            tr.use_signed = dict(ob.get("use_elem_signed") or {})
            kl, facts = [], []
            _fsym = []
            for g in ob["guards"]:
                gf = g.get("function") or fnk
                gb = g.get("alias_bindings") or {}
                sv = dict(tr.aliases.get(gf) or {}) if gb else None
                if sv is not None:
                    tr.aliases.setdefault(gf, {}).update(gb)
                try:
                    tr.fact_mode = True
                    try:
                        _nf0 = len(tr.free_terms)
                        try:
                            kl.extend(_guard_terms(tr, g["expr"], gf))
                        except PartialUnsupported as _pe:
                            kl.extend(_pe.terms)
                            raise
                        _fsym.append((g, tr.free_terms[_nf0:]))
                    finally:
                        tr.fact_mode = False
                except Unsupported as e:
                    txt = " || ".join(getattr(e, "failed", None) or [g["expr"]])
                    rel = any(re.search(r"\b%s\b" % re.escape(t), txt)
                              for t in ([ob["raw_index"]] + list(ob["fields"])
                                        + re.findall(r"[A-Za-z_]\w*", ob["raw_index"])))
                    (lost if rel else unknown).append(
                        {"what": "index-K", "line": g["line"], "expr": txt, "reason": str(e)})
                finally:
                    if sv is not None:
                        tr.aliases[gf] = sv
            _fl = [{"what": "index-K", "line": g["line"], "expr": g["expr"],
                    "reason": "미해석 식별자 → 자유 기호(인덱스 제약 약화)"}
                   for g, nf in _fsym if _free_weakens(g["expr"], nf, lambda t: any(
                       re.search(r"\b%s\b" % re.escape(x), t) for x in ([ob["raw_index"]] + list(ob["fields"])
                                                                   + re.findall(r"[A-Za-z_]\w*", ob["raw_index"]))))]
            for lc in ob["loops"]:
                try:
                    tr.fact_mode = True
                    try:
                        facts.append(as_bool(translate(tr, lc, fnk)))
                    finally:
                        tr.fact_mode = False
                except Unsupported:
                    pass
            for cf in (ob.get("conds") or []):
                facts += _fact_terms(tr, cf["expr"], fnk, cf["negate"])
            tr.fact_mode = False
            r = translate(tr, ob["index_expr"], fnk)
            if r[0] != "bv":
                raise Unsupported("인덱스식이 불리언")
            e, bits, signed = r[1], r[2], r[3]
            iw = z3.SignExt(W - bits, e) if signed else z3.ZeroExt(W - bits, e)
            if ob["size"]:
                upper = z3.BitVecVal(ob["size"] - 1, W)
                size_desc = str(ob["size"])
            else:
                sr = translate(tr, ob["alloc_size_expr"], fnk)
                if sr[0] != "bv":
                    raise Unsupported("할당 크기식이 불리언")
                sw = (z3.SignExt(W - sr[2], sr[1]) if sr[3] else z3.ZeroExt(W - sr[2], sr[1]))
                esz = (types.pointee_sizeof(ob.get("elem_type") or "", consts)
                       or types.sizeof(ob.get("elem_type") or "", consts) or 1)
                upper = z3.UDiv(sw, z3.BitVecVal(esz, W)) - z3.BitVecVal(1, W)
                size_desc = f"({ob['alloc_size_expr']})/{esz}"
            notS = z3.Or(*([z3.UGT(iw, upper)] + ([e < 0] if signed else [])))
            if facts:
                notS = z3.And(*(facts + [notS]))
            _J = _join_terms(tr, ob.get("joins"), fnk, _mentions_len)
        except Unsupported as e:
            unknown.append({"what": "index-S", "reason": "%s[%s]: 인덱스식 번역 실패: %s → 의무 미도출"
                                                         % (ob["array"], ob["index_expr"], e)})
            continue
        finally:
            tr.free_vars = {}
            tr.use_signed = {}
            tr.fact_mode = False
            if saved is not None:
                tr.aliases[fnk] = saved
        row = {"kind": "index-bound",
               "target": f"{ob['array']}[{ob['index_expr']}]",
               "obligation": f"{ob['index_expr']} <= {size_desc} - 1",
               "basis": ("커널 배열 %s 크기 %s(%s) + 입력 유래 인덱스 %s"
                         % (ob["array"], size_desc, ob.get("elem_type") or "?",
                            ", ".join(ob["fields"]))),
               "derivation": "index-decl-size" if ob["size"] else "index-alloc-size",
               "array_size": ob["size"],
               "access": ob["access"], "line": ob["line"],
               "loop_facts": ob["loops"],
               "cond_facts": [("!" if c["negate"] else "") + c["expr"]
                              for c in (ob.get("conds") or [])],
               "K_used": [g["expr"][:70] for g in ob["guards"]]}
        if lost:
            row.update({"direct": {"status": "unknown",
                                   "reason": "인덱스 관련 가드 번역 실패(%s) → 판정 보류"
                                             % lost[0]["expr"][:60]},
                        "library": {"status": "unknown", "reason": "동일"}})
            unknown += lost
        else:
            row.update({"direct": _solve_joined(kl, notS, _J, tr, facts),
                        "library": (_solve_joined(kl + U_terms, notS, _J, tr, facts) if U_terms else
                                    {"status": "unknown",
                                     "reason": "사용자 검증(U) 미발견 → 직접 경로와 동일"})})
        _len_guard_downgrade(row, list(ob.get("len_merge_lost") or []) + _fl)
        _offset_downgrade(row, ob)
        _cf_downgrade(row, ob)
        _assumed_layout_downgrade(row, _assumed_reasons)
        _user_unreachable_downgrade(row, ob.get("user_unreachable"))
        results.append(row)

    cobls, cnotes = _derive_S_copy(case, types, consts)
    unknown += [{"what": "copy-S", "reason": x} for x in cnotes]
    for ob in cobls:
        fnk = ob["function"]
        _merge = dict(ob.get("ctx_aliases") or {})
        _merge.update(ob["alias_bindings"])
        saved = dict(tr.aliases.get(fnk) or {}) if _merge else None
        if saved is not None:
            tr.aliases.setdefault(fnk, {}).update(_merge)
        lost = []
        try:
            tr.free_vars = {v: None for v in
                            (_loop_induction_var(lc) for lc in ob["loops"]) if v}
            kl, facts = [], []
            _fsym = []
            for g in ob["guards"]:
                gf = g.get("function") or fnk
                gb = g.get("alias_bindings") or {}
                sv = dict(tr.aliases.get(gf) or {}) if gb else None
                if sv is not None:
                    tr.aliases.setdefault(gf, {}).update(gb)
                try:
                    tr.fact_mode = True
                    try:
                        _nf0 = len(tr.free_terms)
                        try:
                            kl.extend(_guard_terms(tr, g["expr"], gf))
                        except PartialUnsupported as _pe:
                            kl.extend(_pe.terms)
                            raise
                        _fsym.append((g, tr.free_terms[_nf0:]))
                    finally:
                        tr.fact_mode = False
                except Unsupported as e:
                    _ftx = " || ".join(getattr(e, "failed", None) or [g["expr"]])
                    rel = any(re.search(r"\b%s\b" % re.escape(t), _ftx)
                              for t in (re.findall(r"[A-Za-z_]\w*", ob["length_expr"])
                                        + list(ob["length_fields"])))
                    (lost if rel else unknown).append(
                        {"what": "copy-K", "line": g["line"], "expr": g["expr"], "reason": str(e)})
                finally:
                    if sv is not None:
                        tr.aliases[gf] = sv
            _fl = [{"what": "copy-K", "line": g["line"], "expr": g["expr"],
                    "reason": "미해석 식별자 → 자유 기호(길이 제약 약화)"}
                   for g, nf in _fsym if _free_weakens(g["expr"], nf, lambda t: any(
                       re.search(r"\b%s\b" % re.escape(x), t) for x in (re.findall(r"[A-Za-z_]\w*", ob["length_expr"])
                                                                   + list(ob["length_fields"]))) or _mentions_len(t))]
            for lc in ob["loops"]:
                try:
                    tr.fact_mode = True
                    try:
                        facts.append(as_bool(translate(tr, lc, fnk)))
                    finally:
                        tr.fact_mode = False
                except Unsupported:
                    pass
            for cf in (ob.get("conds") or []):
                facts += _fact_terms(tr, cf["expr"], fnk, cf["negate"])
            lr = translate(tr, ob["length_expr"], fnk)
            if lr[0] != "bv":
                raise Unsupported("길이식이 불리언")
            lw = (z3.SignExt(W - lr[2], lr[1]) if lr[3] else z3.ZeroExt(W - lr[2], lr[1]))
            if ob["against"] == "size":
                sr = translate(tr, ob["size_expr"], fnk)
                if sr[0] != "bv":
                    raise Unsupported("크기식이 불리언")
                sw = (z3.SignExt(W - sr[2], sr[1]) if sr[3] else z3.ZeroExt(W - sr[2], sr[1]))
                notS = z3.UGT(lw, sw)
                cond = f"{ob['length_expr']} <= {ob['size_expr']}"
                basis = (f"복사 대상 {ob['target']} 크기식 {ob['size_expr']}({ob['size_kind']})"
                         f" + 입력 유래 길이 {', '.join(ob['length_fields'])}")
            else:
                lo, lbits, _ls = tr.var_for(defuse.LEN_TOKEN)
                lenw = z3.ZeroExt(W - lbits, lo)
                notS = z3.UGT(z3.BitVecVal(ob["offset"], W) + lw, lenw)
                cond = f"{ob['offset']} + {ob['length_expr']} <= 입력길이"
                basis = (f"{'원본' if ob['side'] == 'src' else '대상'}이 입력 버퍼"
                         f"({ob['target']}, 오프셋 {ob['offset']}) + 입력 유래 길이")
            if facts:
                notS = z3.And(*(facts + [notS]))
            _J = _join_terms(tr, ob.get("joins"), fnk, _mentions_len)
        except Unsupported as e:
            unknown.append({"what": "copy-S",
                            "reason": f"{ob['api']}@{ob['line']} {ob['side']}: 식 번역 실패: {e} → 의무 미도출"})
            continue
        finally:
            tr.free_vars = {}
            tr.fact_mode = False
            if saved is not None:
                tr.aliases[fnk] = saved
        row = {"kind": "copy-length", "target": f"{ob['api']}({ob['target']}) [{ob['side']}]",
               "obligation": cond, "basis": basis, "derivation": "copy-api",
               "transfer_method": ob.get("transfer_method"),
               "user_observable": (ob.get("dst_user_visible")
                                   if ob["side"] == "src" else None),
               "side": ob["side"], "line": ob["line"],
               "loop_facts": ob["loops"],
               "cond_facts": [("!" if c["negate"] else "") + c["expr"] for c in (ob.get("conds") or [])],
               "K_used": [g["expr"][:70] for g in ob["guards"]]}
        if lost:
            row.update({"direct": {"status": "unknown",
                                   "reason": "길이 관련 가드 번역 실패(%s) → 판정 보류"
                                             % lost[0]["expr"][:60]},
                        "library": {"status": "unknown", "reason": "동일"}})
            unknown += lost
        else:
            row.update({"direct": _solve_joined(kl, notS, _J, tr, facts),
                        "library": (_solve_joined(kl + U_terms, notS, _J, tr, facts) if U_terms else
                                    {"status": "unknown",
                                     "reason": "사용자 검증(U) 미발견 → 직접 경로와 동일"})})
        _len_guard_downgrade(row, list(ob.get("len_merge_lost") or []) + _fl)
        _offset_downgrade(row, ob)
        _cf_downgrade(row, ob)
        _assumed_layout_downgrade(row, _assumed_reasons)
        _user_unreachable_downgrade(row, ob.get("user_unreachable"))
        results.append(row)

    vuln_direct = any(r["direct"]["status"] == "sat" for r in results)
    vuln_lib = any(r.get("library", {}).get("status") == "sat" for r in results)
    if not results:
        unknown.append({"what": "safety", "reason": "S 의무 미도출(배열 접근/복사 패턴 미식별) → 분석불가, 안전 아님"})
        direct_verdict = "unknown (S 의무 미도출 — 분석불가, 안전 아님)"
        library_verdict = direct_verdict
    else:
        unk_direct = [r for r in results if r["direct"]["status"] == "unknown"]
        unk_lib = [r for r in results if r.get("library", {}).get("status") == "unknown"]
        if vuln_direct:
            direct_verdict = "VULNERABLE (K∧¬S SAT)"
        elif unk_direct:
            direct_verdict = ("unknown (의무 %d/%d 판정 보류 — 분석불가, 안전 아님)"
                              % (len(unk_direct), len(results)))
        else:
            direct_verdict = "no counterexample (K∧¬S UNSAT, 모델링 범위 내)"
        if vuln_lib:
            library_verdict = "VULNERABLE"
        elif not U_terms:
            library_verdict = "unknown (U 미발견)"
        elif unk_lib:
            library_verdict = ("unknown (의무 %d/%d 판정 보류)" % (len(unk_lib), len(results)))
        else:
            library_verdict = "safe-within-model (K∧U∧¬S UNSAT)"
    return {
        "ioctl": case["ioctl"], "processing_function": case["processing_function"],
        "struct": struct, "array_size_derived": array_size,
        "K_guards": K_evidence, "U_derived": U_evidence,
        "transfer": case.get("transfer"),
        "input_length": len_info,
        "build_config": dict(BUILD_CONFIG),
        "assumptions": assumptions + [
            "조건부 컴파일을 한 구성으로 해석: "
            + ", ".join(f"{k}={v}" for k, v in sorted(BUILD_CONFIG.items()))],
        "write_target_S_connected": write_connected,
        "S_obligations": results,
        "verdict": {"direct_path": direct_verdict, "library_path": library_verdict},
        "unknown": unknown,
        "supported": True,
    }


def _derive_S_copy(case, types, consts):
    """복사 길이 안전성 의무."""
    struct = case["input_buffer"]["struct"]
    out, notes, seen = [], [], set()
    for cs in case.get("copy_sites", []):
        bind = cs.get("binding") or {}
        lexpr = _subst_idents(cs["length_expr"], bind) if bind else cs["length_expr"]
        base = {"api": cs["api"], "length_expr": lexpr,
                "transfer_method": cs.get("transfer_method"),
                "dst_user_visible": cs.get("dst_user_visible"),
                "length_fields": cs["length_fields"],
                "function": cs["function"], "line": cs["line"],
                "alias_bindings": cs.get("alias_bindings") or {},
                "ctx_aliases": cs.get("ctx_aliases") or {},
                "loops": [_subst_idents(lc, bind) if bind else lc
                          for lc in (cs.get("enclosing_loops") or [])],
                "conds": [{"expr": _subst_idents(cf["expr"], bind) if bind else cf["expr"],
                           "negate": cf["negate"]} for cf in (cs.get("enclosing_conds") or [])],
                "guards": cs.get("dominating_guards") or [],
                "len_merge_lost": cs.get("len_merge_lost") or [], "joins": cs.get("merge_joins") or [], "user_unreachable": cs.get("user_unreachable"),
                "cf_untrusted": cs.get("cf_untrusted"),
                "via_ptr_offset": bool(cs.get("via_ptr_offset"))}
        d, sr = cs["dst"], cs["src"]
        # (1) 대상 쪽
        if d["kind"] in ("kernel-array", "kernel-alloc") and d.get("size_expr"):
            k = ("dst", d["name"], lexpr, d["size_expr"], cs["function"])
            if k not in seen:
                seen.add(k)
                out.append({**base, "side": "dst", "target": d["name"],
                            "size_expr": d["size_expr"], "size_kind": d["kind"],
                            "offset": 0, "against": "size"})
        elif d["kind"] == "input" and d.get("path_components"):
            ext = types.path_extent(struct, [tuple(c) for c in d["path_components"]])
            if ext is not None and not ext["terms"]:
                k = ("dst-in", d["name"], lexpr, cs["function"])
                if k not in seen:
                    seen.add(k)
                    out.append({**base, "side": "dst", "target": d["name"],
                                "size_expr": None, "size_kind": "input",
                                "offset": ext["const"], "against": "length"})
            else:
                notes.append(f"{cs['api']}@{cs['line']}: 대상 입력 경로 범위 해석 실패 → 의무 미도출")
        else:
            notes.append(f"{cs['api']}@{cs['line']}: 대상 {d['name']} 크기 미해석"
                         f"({d['kind']}) → 대상 의무 미도출")
        # (2) 원본 쪽
        if sr["kind"] in ("kernel-array", "kernel-alloc") and sr.get("size_expr"):
            k = ("src-k", sr["name"], lexpr, sr["size_expr"], cs["function"])
            if k not in seen:
                seen.add(k)
                out.append({**base, "side": "src", "target": sr["name"],
                            "size_expr": sr["size_expr"], "size_kind": sr["kind"],
                            "offset": 0, "against": "size"})
        if sr["kind"] == "input" and sr.get("path_components"):
            ext = types.path_extent(struct, [tuple(c) for c in sr["path_components"]])
            if ext is not None and not ext["terms"]:
                k = ("src", sr["name"], lexpr, cs["function"])
                if k not in seen:
                    seen.add(k)
                    out.append({**base, "side": "src", "target": sr["name"],
                                "size_expr": None, "size_kind": "input",
                                "offset": ext["const"], "against": "length"})
            else:
                notes.append(f"{cs['api']}@{cs['line']}: 원본 입력 경로 범위 해석 실패 → 의무 미도출")
    return out, notes


def _conjuncts(expr_text):
    """식을 최상위 `&&` 기준으로 분해한다(괄호는 유지)."""
    try:
        node = _parse_expr(expr_text)
    except Exception:
        return [expr_text]
    out = []

    def walk(nd, data):
        if nd is None:
            return
        if nd.type == "parenthesized_expression" and nd.named_children:
            return walk(nd.named_children[0], data)
        if nd.type == "binary_expression" and op_text(nd, data) == "&&":
            walk(nd.child_by_field_name("left"), data)
            walk(nd.child_by_field_name("right"), data)
            return
        out.append(node_text(nd, data))

    walk(node, _wrap(expr_text))
    return out or [expr_text]


class PartialUnsupported(Unsupported):
    """reject 가드의 일부 `||` 피연산자만 번역 실패. `failed` = 실패한 피연산자 텍스트."""

    def __init__(self, msg, failed):
        super().__init__(msg)
        self.failed = failed


def _guard_terms(tr, expr, func):
    """reject 가드의 통과 사실 `¬guard`. 전체 번역이 안 되면 최상위 `||` 피연산자별로"""
    try:
        return [z3.Not(as_bool(translate(tr, expr, func)))]
    except Unsupported as e0:
        parts = _disjuncts(expr)
        if len(parts) < 2:
            raise
        terms, failed = [], []
        for pt in parts:
            try:
                terms.append(z3.Not(as_bool(translate(tr, pt, func))))
            except Unsupported:
                failed.append(pt)
        if failed:
            err = PartialUnsupported(f"부분 번역 불가: {'; '.join(failed)[:100]}", failed)
            err.terms = terms
            raise err
        return terms


def _disjuncts(expr_text):
    """최상위 `||` 피연산자들(괄호 벗김). 하나뿐이면 [식]."""
    try:
        root = _parse_expr(expr_text)
    except Exception:
        return [expr_text]
    data = _wrap(expr_text)
    out = []

    def go(nd):
        while nd is not None and nd.type == "parenthesized_expression" and nd.named_children:
            nd = nd.named_children[0]
        if nd is not None and nd.type == "binary_expression":
            o = nd.child_by_field_name("operator")
            if o is not None and node_text(o, data).strip() == "||":
                go(nd.child_by_field_name("left"))
                go(nd.child_by_field_name("right"))
                return
        if nd is not None:
            out.append(node_text(nd, data))
    go(root)
    return out or [expr_text]


def _fact_terms(tr, expr_text, func, negate):
    """경로 사실을 Z3 항으로. 참으로 알려진 식은 `A && B` → A, B 로 쪼개 쓸 수 있다."""
    tr.fact_mode = True
    try:
        if negate:
            try:
                return [z3.Not(as_bool(translate(tr, expr_text, func)))]
            except Unsupported:
                pass
            terms = []
            for part in _disjuncts(expr_text):
                try:
                    terms.append(z3.Not(as_bool(translate(tr, part, func))))
                except Unsupported:
                    continue
            return terms
        terms = []
        for part in _conjuncts(expr_text):
            try:
                terms.append(as_bool(translate(tr, part, func)))
            except Unsupported:
                continue
        return terms
    finally:
        tr.fact_mode = False


def _derive_S_index(case, types, consts):
    """커널 배열을 입력 유래 값으로 인덱싱하는 접근의 경계 의무."""
    obls, notes, seen = [], [], set()
    for iu in case.get("index_uses", []):
        if not iu.get("array_size") and not iu.get("alloc_size_expr"):
            notes.append("%s[%s]: 배열 크기 미해석(포인터/가변) → 인덱스 의무 미도출"
                         % (iu["array"], iu["index_expr"]))
            continue
        bind = iu.get("binding") or {}
        iexpr = _subst_idents(iu["index_expr"], bind) if bind else iu["index_expr"]
        key = (iu["array"], iexpr, iu["function"],
               tuple(sorted((g["line"], g["expr"]) for g in (iu.get("dominating_guards") or []))))
        if key in seen:
            continue
        seen.add(key)
        obls.append({"ctx_aliases": iu.get("ctx_aliases") or {},
                     "array": iu["array"], "size": iu["array_size"],
                     "alloc_size_expr": iu.get("alloc_size_expr"), "index_expr": iexpr,
                     "raw_index": iu["index_expr"], "fields": iu["index_fields"],
                     "access": iu["access"], "function": iu["function"], "line": iu["line"],
                     "elem_type": iu.get("elem_type"),
                     "alias_bindings": iu.get("alias_bindings") or {},
                     "loops": [_subst_idents(lc, bind) if bind else lc
                               for lc in (iu.get("enclosing_loops") or [])],
                     "conds": [{"expr": _subst_idents(cf["expr"], bind) if bind else cf["expr"],
                                "negate": cf["negate"]} for cf in (iu.get("enclosing_conds") or [])],
                     "guards": iu.get("dominating_guards") or [],
                     "len_merge_lost": iu.get("len_merge_lost") or [], "joins": iu.get("merge_joins") or [], "user_unreachable": iu.get("user_unreachable"),
                     "cf_untrusted": iu.get("cf_untrusted"),
                     "use_elem_signed": iu.get("use_elem_signed") or {},
                     "via_ptr_offset": bool(iu.get("via_ptr_offset"))})
    return obls, notes


def _subst_idents(text, mapping):
    """식 안의 식별자를 호출부 바인딩 값으로 치환(전체 단어 단위)."""

    def _r(m):
        v = mapping.get(m.group(0))
        return str(v) if v is not None else m.group(0)
    return re.sub(r"[A-Za-z_]\w*", _r, text)


def _derive_S_length(case, types, consts):
    """입력 버퍼 실제 길이 기준 안전 의무를 접근 경로에서 구조적으로 도출한다."""
    struct = case["input_buffer"]["struct"]
    obls, notes, fixed_best, seen = [], [], {}, set()
    for a in case.get("accesses", []):
        comps = [tuple(c) for c in (a.get("path_components") or [])]
        if not comps:
            comps = _parse_path(a["field"])
        ext = types.path_extent(struct, comps)
        if ext is None:
            notes.append(f"{a['field']}: 바이트 범위 해석 실패(타입/차원/간접) → 길이 의무 미도출")
            continue
        bind = a.get("binding") or {}
        if bind:
            ext["terms"] = [(_subst_idents(t, bind), st) for t, st in ext["terms"]]
        folded = []
        for t, st in ext["terms"]:
            cv = eval_const(t, consts)
            folded.append((str(cv) if cv is not None else t, st))
        ext["terms"] = folded
        rec = {"ctx_aliases": a.get("ctx_aliases") or {},
               "target": a["field"], "const": ext["const"], "terms": ext["terms"],
               "elem": ext["elem"], "flexible": ext["flexible"],
               "function": a["function"], "line": a["line"], "access": a["access"],
               "loops": [_subst_idents(lc, bind) if bind else lc
                         for lc in (a.get("enclosing_loops") or [])],
               "conds": [{"expr": _subst_idents(cf["expr"], bind) if bind else cf["expr"],
                          "negate": cf["negate"]} for cf in (a.get("enclosing_conds") or [])],
               "guards": a.get("dominating_guards") or [],
               "len_merge_lost": (a.get("len_merge_lost") or []) + (
                   [{"line": a.get("line"), "expr": "입력 버퍼 변수 재대입 — 이 지점의 도달 정의 모호"}]
                   if a.get("root_ambiguous") else []),
               "joins": a.get("merge_joins") or [], "user_unreachable": a.get("user_unreachable"),
               "via_ptr_offset": bool(a.get("via_ptr_offset")),
               "cf_untrusted": a.get("cf_untrusted"),
               "alias_bindings": a.get("alias_bindings") or {}}
        if not ext["terms"]:
            gkey = (rec["access"],) + tuple(sorted((g["line"], g["expr"]) for g in rec["guards"]))
            cur = fixed_best.get(gkey)
            cov = (cur[1].get("covers") if cur else []) + [a.get("line")]
            if cur is None or (ext["const"] + ext["elem"]) > cur[0]:
                fixed_best[gkey] = (ext["const"] + ext["elem"], rec)
            fixed_best[gkey][1]["covers"] = cov
            continue
        key = (a["field"], tuple(ext["terms"]), tuple(rec["loops"]),
               tuple(sorted((g["line"], g["expr"]) for g in rec["guards"])))
        if key in seen:
            continue
        seen.add(key)
        obls.append(rec)
    for _gk, (_mx, _rec) in sorted(fixed_best.items(), key=lambda kv: -kv[1][0]):
        r = dict(_rec)
        r["aggregate"] = "고정 오프셋 접근 중 최대 extent(같은 지배 가드 집합)"
        obls.insert(0, r)
    return obls, notes


def _extract_bound(expr, consts):
    """'X OP CONST' 형태에서 (op, const) 추출. 실패 시 None."""
    node = _parse_expr(expr)
    if node is None:
        return None
    data = _wrap(expr)
    for n in astutil.walk(node):
        if n.type == "binary_expression":
            op = op_text(n, data)
            if op in (">", ">=", "<", "<="):
                r = n.child_by_field_name("right")
                val = eval_const(node_text(r, data), consts)
                if val is not None:
                    return (op, val)
    return None


def _gt_compare(vc, gt):
    """Z3 결과를 Ground Truth(오라클)와 대조. GT는 라벨로만 쓰고 분석엔 안 넣는다."""
    core = (gt or {}).get("core_check", {})
    nk = len(vc.get("K_guards", []))
    version = "pre-like (single-summed guard)" if nk == 1 else \
              ("post-like (per-field+sum guards)" if nk >= 2 else "unknown")
    gt_pre_sat = (core.get("prefix_positive") or {}).get("sat")
    gt_post_sat = (core.get("postfix_negative") or {}).get("sat")
    expected_sat = gt_pre_sat if nk == 1 else (gt_post_sat if nk >= 2 else None)
    actual_sat = any(o["direct"]["status"] == "sat" for o in vc["S_obligations"])
    gt_witness = (core.get("prefix_positive") or {}).get("witness")
    return {
        "inferred_version_from_analysis": version,
        "ground_truth_expected_direct_SAT": expected_sat,
        "analysis_direct_SAT": actual_sat,
        "match": (expected_sat == actual_sat) if expected_sat is not None else None,
        "note": "반례는 분석이 Z3로 자체 생성(아래 counterexample). GT의 witness와 값이 달라도 무방 — 하드코딩 안 함.",
        "ground_truth_witness_for_reference": gt_witness,
        "ground_truth_fix_commit": (gt or {}).get("fix_commit", {}).get("hash"),
    }


def _combine_6of6(defuse_cmp, vc):
    """defuse GT 비교(5개) + write-S(6번째)를 종합해 6/6 판정."""
    if not defuse_cmp:
        return None
    checks = [dict(c) for c in defuse_cmp.get("checks", [])]
    for c in checks:
        if c["check"].startswith("S(") and vc.get("write_target_S_connected"):
            wrows = [r for r in vc["S_obligations"] if r["kind"] == "write-array"]

            definite = all(r["direct"]["status"] in ("sat", "unsat") for r in wrows) and wrows
            c["status"] = "auto" if definite else c["status"]
            c["found"] = ("쓰기 대상 S 자동 도출·연결됨: " +
                          "; ".join(f"{r['target']} direct={r['direct']['status']}" for r in wrows))
    auto = sum(c["status"] == "auto" for c in checks)
    return {"checks": checks, "auto_matched": auto, "total_checks": len(checks),
            "achieved": f"{auto}/{len(checks)}"}


def _len_guard_downgrade(row, len_guard_lost):
    """길이 가드를 잃었으면 SAT 만 보류로 내린다. UNSAT 은 그대로 둔다."""
    if not len_guard_lost:
        return
    why = ("길이 관련 가드를 K 에 넣지 못함(%s) → 반례 무효 가능 → 판정 보류"
           % str(len_guard_lost[0].get("expr", ""))[:60])
    for side in ("direct", "library"):
        cur = row.get(side) or {}
        if cur.get("status") == "sat":
            row[side] = {"status": "unknown", "reason": why,
                         "len_guard_lost": {"expr": str(len_guard_lost[0].get("expr", ""))[:120],
                                            "line": len_guard_lost[0].get("line"),
                                            "approx": bool(len_guard_lost[0].get("approx"))}}


def _user_unreachable_downgrade(row, gate):
    """사용자 모드 요청이 도달할 수 없는 접근(RequestorMode 게이트)."""
    if not gate:
        return
    row["user_unreachable"] = gate
    for side in ("direct", "library"):
        cur = row.get(side) or {}
        if cur.get("status") == "sat":
            row[side] = {"status": "unknown", "user_unreachable": True,
                         "reason": "사용자 모드 도달 불가(RequestorMode 게이트 L%s: %s) → 취약점 아님"
                                   % (gate.get("line"), str(gate.get("expr"))[:60]),
                         "kernel_only_counterexample": cur.get("counterexample")}


def _assumed_layout_downgrade(row, reasons):
    """레이아웃이 검증되지 않은 플랫폼 사실에 의존하면 UNSAT 을 보류로 내린다."""
    if not reasons:
        return
    why = ("레이아웃이 추정 정보에 의존(%s) → 안전 근거로 불충분 → 판정 보류"
           % str(reasons[0])[:70])
    for side in ("direct", "library"):
        cur = row.get(side) or {}
        st = cur.get("status")
        if st == "unsat":
            row[side] = {"status": "unknown", "reason": why,
                         "assumed_layout": {"reasons": [str(r)[:120] for r in reasons[:3]]}}
        elif st == "sat":
            row[side] = dict(cur, assumed_layout={"reasons": [str(r)[:120] for r in reasons[:3]],
                                                  "verified": False},
                             candidate_only="검증 전 후보(추정 레이아웃 사용)")


def _offset_downgrade(row, ob):
    """미모델링 포인터 오프셋을 거친 경로의 UNSAT 은 안전의 근거가 아니다."""
    if not ob.get("via_ptr_offset"):
        return
    row["via_ptr_offset"] = True
    for k in ("direct", "library"):
        if (row.get(k) or {}).get("status") == "unsat":
            row[k] = {"status": "unknown",
                      "reason": "입력 포인터에 미모델링 오프셋이 더해진 경로 "
                                "→ 모델 UNSAT 을 안전 근거로 쓸 수 없음"}


def _cf_downgrade(row, ob):
    """파싱 오류로 지배 가드/제어 흐름을 신뢰할 수 없는 접근은 판정을 보류한다."""
    cf = ob.get("cf_untrusted")
    if not cf:
        return
    row["cf_untrusted"] = cf
    for k in ("direct", "library"):
        if (row.get(k) or {}).get("status") in ("sat", "unsat"):
            row[k] = {"status": "unknown",
                      "reason": "파싱 오류로 이 접근의 제어 흐름을 신뢰할 수 없음 → "
                                "판정 보류: %s (줄 %s)" % (cf.get("reason"), cf.get("line")),
                      "cf_untrusted": cf}


def _join_terms(tr, joins, fnk, mentions_len):
    """합류점 선언(Def-Use `merge_joins`)을 Z3 항으로. 반환 (full, strict, notes, unreachable)."""
    full, strict, notes, unreachable = [], [], [], False
    for j in joins or []:
        f_or, s_or, reach = [], [], 0
        for arm in j.get("arms") or []:
            if arm.get("exits"):
                continue
            reach += 1
            terms, opaque = [], list(arm.get("opaque") or [])
            for fct in arm.get("facts") or []:
                n0 = len(tr.free_terms)
                tr.fact_mode = True
                try:
                    terms.append(z3.Not(as_bool(translate(tr, fct["expr"], fnk))))
                except Unsupported:
                    if mentions_len(fct["expr"]):
                        opaque.append(f"번역 불가 L{fct['line']} {fct['expr'][:50]}")
                    continue
                finally:
                    tr.fact_mode = False
                if len(tr.free_terms) > n0 and mentions_len(fct["expr"]):
                    opaque.append(f"미해석 식별자 L{fct['line']} {fct['expr'][:50]}")
            a = z3.And(*terms) if terms else z3.BoolVal(True)
            f_or.append(a)
            if opaque:
                notes += [f"합류 L{j.get('line')}: {o}" for o in opaque]
            else:
                s_or.append(a)
        if reach == 0:
            unreachable = True
            continue
        full.append(z3.Or(*f_or))
        strict.append(z3.Or(*s_or) if s_or else z3.BoolVal(False))
    return full, strict, notes, unreachable


def _vacuous(row_status, premise, tr):
    """UNSAT 이 공허한가 — 위반 조건 없이 전제(K ∧ 경로 사실)만으로 이미 불만족인가."""
    if row_status.get("status") != "unsat":
        return row_status
    pre = _solve(list(premise), tr)
    if pre.get("status") == "unsat":
        return {"status": "unknown", "vacuous": True,
                "reason": "K ∧ 경로 사실이 모순 — 이 지점은 모델상 도달 불가(공허한 UNSAT), 안전 아님"}
    return row_status


def _solve_joined(base, notS, J, tr, ctx=()):
    """합류점 선언까지 넣어 판정. J = `_join_terms` 결과 또는 None."""
    full = list((J or ((), (), (), False))[0])
    return _vacuous(_solve_joined0(base, notS, J, tr), list(base) + full + list(ctx), tr)


def _solve_joined0(base, notS, J, tr):
    if not J or not (J[0] or J[3]):
        return _solve(base + [notS], tr)
    full, strict, notes, unreachable = J
    if unreachable:
        return {"status": "unknown",
                "reason": "if/else 합류점에 닿는 분기가 없음 → 도달성 미보장, 판정 안 함"}
    r = _solve(base + full + [notS], tr)
    if r["status"] != "sat" or not notes:
        if r["status"] == "unsat" and notes:
            r["join_overapprox"] = notes[:3]
        return r
    r2 = _solve(base + strict + [notS], tr)
    if r2["status"] == "sat":
        return r2
    return {"status": "unknown",
            "reason": "반례가 불완전 모델링 분기에서만 나옴 → 판정 보류 (" + "; ".join(notes[:2]) + ")",
            "join_opaque": notes[:5]}


def _free_weakens(expr, new_free, mentions):
    """reject 가드 번역에서 생긴 자유 기호가 길이 제약을 약화시키는가."""
    names = {f["expr"] for f in new_free}
    if not names or not mentions(expr):
        return False
    try:
        root = _parse_expr(expr)
    except Exception:
        return True
    data = _wrap(expr)

    def ops(nd):
        while nd is not None and nd.type == "parenthesized_expression" and nd.named_children:
            nd = nd.named_children[0]
        if nd is not None and nd.type == "binary_expression":
            o = nd.child_by_field_name("operator")
            if o is not None and node_text(o, data).strip() == "||":
                return ops(nd.child_by_field_name("left")) + ops(nd.child_by_field_name("right"))
        return [nd]
    for op in ops(root):
        if op is None:
            return True
        t = node_text(op, data)
        if mentions(t) and any(re.search(r"\b%s\b" % re.escape(n), t) for n in names):
            return True
    return False


def _solve(terms, tr):
    s = z3.Solver()
    s.add(z3.And(*terms) if terms else z3.BoolVal(True))
    r = s.check()
    if r == z3.sat:
        m = s.model()
        model = {}
        for canon, (e, bits, signed) in tr.vars.items():
            v = m.eval(e, model_completion=True)
            try:
                iv = v.as_long()
                model[canon] = {"dec": iv, "hex": f"0x{iv:0{bits // 4}X}", "bits": bits}
            except Exception:
                model[canon] = {"raw": str(v)}
        return {"status": "sat", "counterexample": model}
    if r == z3.unsat:
        return {"status": "unsat"}
    return {"status": "unknown", "reason": str(r)}


def analyze(user_files, driver_files, header_files, ground_truth=None):
    raw = {}
    for group in (header_files, driver_files, user_files):
        for p, d in group.items():
            raw[p] = d.decode("utf-8", "replace")
    expanded = expand_includes(raw)
    macros = collect_macros(expanded)
    exp_bytes = {p: t.encode("utf-8") for p, t in expanded.items()}
    types = structs.parse_types(exp_bytes, macros)
    consts = types._macros

    du = defuse.analyze(user_files, driver_files, header_files, ground_truth)
    out = []
    for case in du["cases"]:
        if not case.get("supported"):
            out.append({"ioctl": case["ioctl"], "supported": False, "error": case.get("error")})
            continue
        try:
            vc = verify_case(case, types, consts, driver_files, macros)
            if ground_truth is not None:
                vc["ground_truth_comparison"] = _gt_compare(vc, ground_truth)
                vc["ground_truth_6of6"] = _combine_6of6(case.get("ground_truth_comparison"), vc)
            out.append(vc)
        except Exception as e:
            out.append({"ioctl": case["ioctl"], "supported": False, "error": f"검증 예외: {e}"})
    return {
        "framework": du["framework"],
        "z3_version": z3.get_version_string(),
        "disclaimer": ("UNSAT 은 '모델링한 지배 가드 K 와 자동 도출한 S 의무' 범위 안에서 반례가 없다는 뜻이며, "
                       "모든 실행 경로의 안전성 증명이 아니다. 변환 불가 식/흐름은 unknown 으로 남긴다."),
        "cases": out,
    }


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    import argparse
    ap = argparse.ArgumentParser(prog="ioctl_fw.safety")
    ap.add_argument("--user", nargs="+", required=True)
    ap.add_argument("--driver", nargs="+", required=True)
    ap.add_argument("--header", nargs="*", default=[])
    ap.add_argument("--ground-truth", default=None)
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)

    def rd(ps):
        return {str(p): Path(p).read_bytes() for p in ps}

    gt = json.loads(Path(a.ground_truth).read_text(encoding="utf-8")) if a.ground_truth else None
    result = analyze(rd(a.user), rd(a.driver), rd(a.header), ground_truth=gt)
    result["files"] = {"user": a.user, "driver": a.driver, "header": a.header}
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
        print(f"작성됨: {a.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
