"""필드 단위 Def-Use 분석."""

import json
import re
import sys
from pathlib import Path

from . import astutil, driverside, interproc, mapper, structs
from .cpp import collect_macros, eval_const, expand_includes

_RETRIEVE = {
    "WdfRequestRetrieveInputBuffer": (2, 1, 3, "input"),
    "WdfRequestRetrieveOutputBuffer": (2, 1, 3, "output"),
    "WdfRequestRetrieveUnsafeUserInputBuffer": (2, 1, 3, "input"),
    "WdfRequestRetrieveUnsafeUserOutputBuffer": (2, 1, 3, "output"),
}
LEN_TOKEN = "__ioctl_input_length"
AMBIG_LEN = "__ioctl_len_ambiguous"
OUTLEN_TOKEN = "__ioctl_output_length"
_WDM_LENEXPR = re.compile(r"Parameters\s*\.\s*\w+\s*\.\s*InputBufferLength\b")
_WDM_OUTLENEXPR = re.compile(r"Parameters\s*\.\s*\w+\s*\.\s*OutputBufferLength\b")
_MEM_RETRIEVE = {"WdfRequestRetrieveInputMemory": (1, "input"),
                 "WdfRequestRetrieveOutputMemory": (1, "output"),
                 }
_MEM_PROBE = {"WdfRequestProbeAndLockUserBufferForRead": (3, 2, "input"),
              "WdfRequestProbeAndLockUserBufferForWrite": (3, 2, "output")}
_MEM_GETBUF = "WdfMemoryGetBuffer"
_WDM_BUFEXPR = re.compile(
    r"->\s*AssociatedIrp\s*\.\s*SystemBuffer\b"
    r"|->\s*UserBuffer\b"
    r"|Parameters\s*\.\s*\w+\s*\.\s*Type3InputBuffer\b")
_WDM_BUF_TAIL = re.compile(r"(?:\bSystemBuffer|\bUserBuffer|\bType3InputBuffer)\s*\Z")
_CAST_T = re.compile(r"^\s*\(\s*([A-Za-z_]\w*)\s*\*?\s*\)")

SYNTH_WDM_BUF = "__ioctl_wdm_buffer"

_PURE_WDM_BUF = re.compile(
    r"[A-Za-z_]\w*\s*->\s*AssociatedIrp\s*\.\s*SystemBuffer\Z"
    r"|[A-Za-z_]\w*\s*->\s*UserBuffer\Z"
    r"|[A-Za-z_][\w.\->\s]*?Parameters\s*\.\s*\w+\s*\.\s*Type3InputBuffer\Z")


def _pure_wdm_buf(text):
    """텍스트가 WDM 입력 버퍼 식 자체인가(괄호만 허용)."""
    t = (text or "").strip()
    for _ in range(4):
        if t.startswith("(") and t.endswith(")"):
            t = t[1:-1].strip()
        else:
            break
    return _PURE_WDM_BUF.fullmatch(t) is not None


def _inline_wdm_cast(data, node):
    """`(T*)<버퍼식>` 캐스트 노드면 캐스트 타입 이름을, 아니면 None."""
    if node is None:
        return None
    if node.type == "call_expression":
        inner = _cast_shaped_call(node)
        if inner is None or not _pure_wdm_buf(astutil.source(data, inner)):
            return None
        fn = node.child_by_field_name("function")
        m = re.match(r"[\s(]*([A-Za-z_]\w*)", astutil.source(data, fn))
        return m.group(1) if m else None
    if node.type != "cast_expression":
        return None
    v = node.child_by_field_name("value")
    if v is None or not _pure_wdm_buf(astutil.source(data, v)):
        return None
    t = node.child_by_field_name("type")
    if t is None:
        return None
    m = re.match(r"\s*([A-Za-z_]\w*)", astutil.source(data, t))
    return m.group(1) if m else None

METHOD_NAMES = {0: "METHOD_BUFFERED", 1: "METHOD_IN_DIRECT",
                2: "METHOD_OUT_DIRECT", 3: "METHOD_NEITHER"}
USER_VISIBLE_METHODS = {1, 2, 3}

line_of = astutil.line_of

_VOIDISH = ("PVOID", "LPVOID", "void", "void*", "VOID", "PUCHAR", "PCHAR", "PBYTE")

_WRITERS = {"memcpy", "RtlCopyMemory", "RtlCopyBytes", "memmove", "RtlMoveMemory"}
_COPY_API = {
    "memcpy": (0, 1, 2), "memmove": (0, 1, 2),
    "RtlCopyMemory": (0, 1, 2), "RtlMoveMemory": (0, 1, 2), "RtlCopyBytes": (0, 1, 2),
    "memset": (0, None, 2), "RtlFillMemory": (0, None, 1), "RtlFillBytes": (0, None, 1),
    "RtlZeroMemory": (0, None, 1), "RtlZeroBytes": (0, None, 1),
}
_ALLOC_API = {"ExAllocatePool2": 1, "ExAllocatePoolZero": 1, "ExAllocatePoolWithTag": 1,
              "ExAllocatePoolWithQuotaTag": 1, "ExAllocatePool": 1}
MAX_DEPTH = 5


_NULLISH = {"NULL", "nullptr", "0", "0L", "0UL", "((void*)0)", "(void*)0"}


def _out_len_var(text):
    t = astutil.strip_amp(text or "")
    if not t or t in _NULLISH or (text or "").strip() in _NULLISH:
        return None
    return t


def _untyped_decl(decl):
    """선언 타입이 타입 없는 포인터(`PVOID`, `LPVOID`, `void *`, `VOID *`) 인가. 없으면 True."""
    if not decl:
        return True
    d = " ".join(decl.replace("const", " ").replace("volatile", " ").split())
    return d in ("PVOID", "LPVOID", "PVOID64") or re.fullmatch(r"(?:void|VOID)\s*\*", d) is not None


def _self_advancing(data, fn_node, names, skip=None):
    """names 중 함수 안에서 자기 자신을 기준으로 전진하는 포인터 이름들."""
    out = set()
    if not names:
        return out
    for nd in astutil.walk(fn_node):
        if skip is not None and skip(nd):
            continue
        if nd.type == "update_expression":
            a = _peel_parens(nd.child_by_field_name("argument"))
            if a is not None and a.type == "identifier" and astutil.source(data, a) in names:
                out.add(astutil.source(data, a))
        elif nd.type == "assignment_expression":
            l = _peel_parens(nd.child_by_field_name("left"))
            if l is None or l.type != "identifier":
                continue
            nm = astutil.source(data, l)
            if nm not in names:
                continue
            op = nd.child_by_field_name("operator")
            ot = astutil.source(data, op).strip() if op is not None else "="
            if ot in ("+=", "-="):
                out.add(nm)
                continue
            r = _unwrap(nd.child_by_field_name("right"))
            if r is not None and r.type == "binary_expression":
                o2 = r.child_by_field_name("operator")
                if o2 is not None and astutil.source(data, o2).strip() in ("+", "-"):
                    for side in (r.child_by_field_name("left"), r.child_by_field_name("right")):
                        s2 = _unwrap(side)
                        if s2 is not None and s2.type == "identifier" and astutil.source(data, s2) == nm:
                            out.add(nm)
    return out


def _dedup(items, key):
    seen, out = set(), []
    for it in items:
        k = key(it)
        if k not in seen:
            seen.add(k)
            out.append(it)
    return out


def _cast_shaped_call(node):
    """`(TYPE)(expr)` 를 호출로 파싱한 노드면 그 안의 expr 를 돌려준다."""
    if node is None or node.type != "call_expression":
        return None
    fn = node.child_by_field_name("function")
    if fn is None or fn.type != "parenthesized_expression":
        return None
    inner = list(fn.named_children)
    if len(inner) != 1 or inner[0].type not in ("identifier", "type_identifier"):
        return None
    argn = node.child_by_field_name("arguments")
    args = list(argn.named_children) if argn is not None else []
    return args[0] if len(args) == 1 else None


def _peel_parens(node):
    """괄호만 벗긴다(캐스트는 남긴다)."""
    while node is not None and node.type == "parenthesized_expression":
        node = (node.child_by_field_name("value")
                or (node.named_children[-1] if node.named_children else None))
    return node


def _unwrap(node):
    while node is not None:
        if node.type in ("parenthesized_expression", "cast_expression"):
            node = (node.child_by_field_name("value")
                    or (node.named_children[-1] if node.named_children else None))
            continue
        nxt = _cast_shaped_call(node)
        if nxt is None:
            return node
        node = nxt
    return node


def decompose(data, node):
    """lvalue/식 노드를 (base_identifier, components) 로."""
    _pre = _peel_parens(node)
    if _pre is not None and _pre.type in ("cast_expression", "call_expression") \
            and _inline_wdm_cast(data, _pre):
        return SYNTH_WDM_BUF, []
    node = _unwrap(node)
    if node is None:
        return None, None
    if node.type == "identifier":
        return astutil.source(data, node), []
    if node.type == "pointer_expression":
        op = node.child_by_field_name("operator")
        if op is None or astutil.source(data, op).strip() != "*":
            return None, None
        b, comps = decompose(data, node.child_by_field_name("argument"))
        if b is None:
            return None, None
        return b, comps + [("deref", "")]
    if node.type == "cast_expression":
        if _inline_wdm_cast(data, node):
            return SYNTH_WDM_BUF, []
        return None, None
    if node.type == "field_expression":
        b, comps = decompose(data, node.child_by_field_name("argument"))
        if b is None:
            return None, None
        return b, comps + [("field", astutil.source(data, node.child_by_field_name("field")))]
    if node.type == "subscript_expression":
        b, comps = decompose(data, node.child_by_field_name("argument"))
        if b is None:
            return None, None
        idx = node.child_by_field_name("index")
        return b, comps + [("index", astutil.source(data, idx) if idx else "?")]
    return None, None


def canon(components, consts, env=None):
    """components → 'Fdss[0].fd_count' 식 정규 경로."""
    out = []
    for kind, val in components:
        if kind == "deref":
            out.append(".(*)")
            continue
        if kind == "field":
            out.append("." + val)
        else:
            tok = val.strip()
            if env and tok in env:
                tok = env[tok]
            v = eval_const(tok, consts)
            out.append("[%s]" % (v if v is not None else tok))
    s = "".join(out)
    return s[1:] if s.startswith(".") else s


def _norm_comps(comps):
    return tuple((k, v.strip() if isinstance(v, str) else v) for k, v in (comps or []))


def resolve_root(roots, froots, base, comps):
    """(base, comps) → 입력 버퍼 기준 components. 못 하면 None."""
    nc = _norm_comps(comps)
    if base in roots:
        c = list(comps or [])
        if c and c[0][0] == "deref":
            c = c[1:]
        if any(k == "deref" for k, _ in c):
            return None
        return list(roots[base]) + c
    best = None
    for (b, prefix), target in (froots or {}).items():
        if b != base or len(prefix) > len(nc):
            continue
        if nc[:len(prefix)] == prefix:
            if best is None or len(prefix) > len(best[0]):
                best = (prefix, target)
    if best is None:
        return None
    prefix, target = best
    rest = list(comps[len(prefix):])
    if any(k == "deref" for k, _ in rest):
        return None
    return list(target) + rest


IDENT_RE = re.compile(r"^[A-Za-z_]\w*$")

_COND_TYPES = ("if_statement", "switch_statement", "for_statement",
               "while_statement", "do_statement")


def _nk(n):
    """tree-sitter 노드 식별키. 노드 객체는 접근마다 새로 생성되므로 `is` 를 쓰면 안 된다"""
    return (n.start_byte, n.end_byte, n.type)


def _chain(node, fn_node):
    """node → fn_node 사이 조상 리스트(node 포함, fn_node 제외, 아래→위)."""
    stop = _nk(fn_node) if fn_node is not None else None
    out, p = [], node
    while p is not None and _nk(p) != stop:
        out.append(p)
        p = p.parent
    return out


def _chain_nopp(node, fn_node):
    """조상 리스트에서 전처리 분기 노드를 제거한 것."""
    return [x for x in _chain(node, fn_node) if not x.type.startswith("preproc")]


_JUMP_SCOPES = ("for_statement", "while_statement", "do_statement", "switch_statement")


_STATUS_FAIL = (
    r"!\s*NT_SUCCESS\s*\(\s*%s\s*\)",
    r"%s\s*!=\s*STATUS_SUCCESS",
    r"!\s*NT_SUCCESS\s*\(\s*%s\s*\)\s*",
)
_STATUS_OK = (
    r"NT_SUCCESS\s*\(\s*%s\s*\)",
    r"%s\s*==\s*STATUS_SUCCESS",
)


def _status_polarity(cond_text, st):
    """상태 검사 조건의 극성. True=조건참이면 실패, False=조건참이면 성공, None=불명."""
    t = " ".join(cond_text.split()).strip()
    while t.startswith("(") and t.endswith(")"):
        inner = t[1:-1].strip()
        if inner.count("(") != inner.count(")"):
            break
        t = inner
    if "&&" in t or "||" in t:
        return None
    e = re.escape(st)
    for pat in _STATUS_FAIL:
        if re.fullmatch(pat % e, t):
            return True
    for pat in _STATUS_OK:
        if re.fullmatch(pat % e, t):
            return False
    return None


def _implies_neq(data, anode, fnode, var, const):
    """anode 에 도달하는 경로에서 `var != const` 가 보장되는가."""
    t_eq = re.compile(r"^\(*\s*(?:%s\s*==\s*%s|%s\s*==\s*%s)\s*\)*$"
                      % (re.escape(var), re.escape(const), re.escape(const), re.escape(var)))
    t_ne = re.compile(r"^\(*\s*(?:%s\s*!=\s*%s|%s\s*!=\s*%s)\s*\)*$"
                      % (re.escape(var), re.escape(const), re.escape(const), re.escape(var)))
    chain = _chain(anode, fnode)
    for i, nd in enumerate(chain[1:], start=1):
        if nd.type not in ("if_statement", "conditional_expression"):
            continue
        cond = nd.child_by_field_name("condition")
        if cond is None:
            continue
        ctxt = " ".join(astutil.source(data, cond).split())
        if "&&" in ctxt or "||" in ctxt:
            continue
        child = chain[i - 1]
        cons = nd.child_by_field_name("consequence")
        alt = nd.child_by_field_name("alternative")
        in_cons = cons is not None and _nk(cons) == _nk(child)
        in_alt = alt is not None and _nk(alt) == _nk(child)
        if t_eq.match(ctxt) and in_alt:
            return True
        if t_ne.match(ctxt) and in_cons:
            return True
    return False


def _under(node, sub):
    """node 가 sub 서브트리 안에 있는가."""
    return sub is not None and sub.start_byte <= node.start_byte < sub.end_byte


def _under_sizeof(node, limit=None):
    """`sizeof(...)` 안의 식인가."""
    cur = node.parent if node is not None else None
    while cur is not None and cur is not limit:
        if cur.type == "sizeof_expression":
            return True
        cur = cur.parent
    return False


def _exit_kind(body):
    """조건 본문이 무조건 그 지점 이후를 건너뛰는지와 그 탈출 종류를 돌려준다."""
    if body is None:
        return None
    for x in astutil.walk(body):
        if x.type in ("return_statement", "goto_statement"):
            if not any(y.type in _COND_TYPES for y in _chain(x, body)[1:]):
                return "return" if x.type == "return_statement" else "goto"
            continue
        if x.type not in ("break_statement", "continue_statement"):
            continue
        inner = [y for y in _chain(x, body)[1:]
                 if y.type in _JUMP_SCOPES or y.type == "if_statement"]
        if inner:
            continue
        return "break" if x.type == "break_statement" else "continue"
    return None


def _jump_scope(node, fn_node):
    """break/continue 가 벗어나는 가장 내부의 루프/스위치 노드."""
    for y in _chain(node, fn_node)[1:]:
        if y.type in _JUMP_SCOPES:
            return y
    return None


def _has_goto(fn_node):
    for x in astutil.walk(fn_node):
        if x.type in ("goto_statement", "labeled_statement"):
            return True
    return False


def _label_between(fn_node, lo, hi):
    """바이트 구간 (lo, hi) 안에 점프 착지점(label) 이 있는가."""
    for x in astutil.walk(fn_node):
        if x.type == "labeled_statement" and lo < x.start_byte < hi:
            return True
    return False


def _else_if_head(a, b, fn_node):
    """a 가 `else if` 사슬 안의 가드면, 앞선 분기가 모두 무조건 탈출할 때 사슬의 머리로."""
    cur = a
    for _ in range(16):
        par = cur.parent
        if par is not None and par.type == "else_clause":
            par = par.parent
        if par is None or par.type != "if_statement":
            return cur
        alt = par.child_by_field_name("alternative")
        if alt is None:
            return cur
        alt_if = alt.named_children[0] if alt.type == "else_clause" and alt.named_children else alt
        if _nk(alt_if) != _nk(cur):
            return cur
        con = par.child_by_field_name("consequence")
        ek = _exit_kind(con)
        if ek == "return":
            pass
        elif ek in ("break", "continue"):
            js = None
            for x in astutil.walk(con):
                if x.type in ("break_statement", "continue_statement"):
                    js = _jump_scope(x, fn_node)
                    break
            if js is None or not (js.start_byte <= b.start_byte < js.end_byte):
                return a
        else:
            return a
        cur = par
    return cur


def _is_null_def(data, d):
    """정의 노드가 `x = NULL`(또는 0) 인가 — 다른 객체를 가리키게 하는 재대입이 아니다."""
    if d.type not in ("init_declarator", "assignment_expression"):
        return False
    rv = d.child_by_field_name("value" if d.type == "init_declarator" else "right")
    rv = _peel_parens(rv) if rv is not None else None
    return rv is not None and " ".join(astutil.source(data, rv).split()) in _NULLISH


def _or_operands(data, cond):
    """조건의 최상위 `||` 피연산자들(괄호 벗김)."""
    nd = cond
    while nd is not None and nd.type == "parenthesized_expression" and nd.named_children:
        nd = nd.named_children[0]
    if nd is not None and nd.type == "binary_expression":
        o = nd.child_by_field_name("operator")
        if o is not None and astutil.source(data, o).strip() == "||":
            return (_or_operands(data, nd.child_by_field_name("left"))
                    + _or_operands(data, nd.child_by_field_name("right")))
    return [nd] if nd is not None else []


def _null_test_var(data, nd):
    """`!p` / `p == NULL` / `NULL == p` / `p == 0` 이면 p, 아니면 None."""
    while nd is not None and nd.type == "parenthesized_expression" and nd.named_children:
        nd = nd.named_children[0]
    if nd is None:
        return None
    if nd.type == "unary_expression" and astutil.source(data, nd).lstrip().startswith("!"):
        a = _peel_parens(nd.child_by_field_name("argument"))
        return astutil.source(data, a) if a is not None and a.type == "identifier" else None
    if nd.type == "binary_expression":
        o = nd.child_by_field_name("operator")
        if o is None or astutil.source(data, o).strip() != "==":
            return None
        l = _peel_parens(nd.child_by_field_name("left"))
        r = _peel_parens(nd.child_by_field_name("right"))
        for x, y in ((l, r), (r, l)):
            if x is not None and y is not None and x.type == "identifier" and \
                    " ".join(astutil.source(data, y).split()) in _NULLISH:
                return astutil.source(data, x)
    return None


def _assigns_null_top(data, body, p):
    """body 의 최상위 문장이 `p = NULL` 을 무조건 실행하고, 그 뒤 p 를 다시 바꾸지 않는가."""
    stmts = list(body.named_children) if body.type == "compound_statement" else [body]
    hit = False
    for st in stmts:
        if st.type == "expression_statement" and st.named_children:
            e = st.named_children[0]
            if e.type == "assignment_expression":
                l = _peel_parens(e.child_by_field_name("left"))
                r = _peel_parens(e.child_by_field_name("right"))
                if l is not None and l.type == "identifier" and astutil.source(data, l) == p:
                    hit = r is not None and " ".join(astutil.source(data, r).split()) in _NULLISH
                    continue
        if hit and any(x.type == "assignment_expression" and
                       astutil.source(data, _peel_parens(x.child_by_field_name("left")) or x) == p
                       for x in astutil.walk(st)):
            return False
    return hit


def _defines(data, body, p):
    for x in astutil.walk(body):
        if x.type == "assignment_expression":
            l = _peel_parens(x.child_by_field_name("left"))
            if l is not None and l.type == "identifier" and astutil.source(data, l) == p:
                return True
        if x.type in ("pointer_expression",) and astutil.source(data, x).lstrip().startswith("&") \
                and astutil.source(data, _peel_parens(x.child_by_field_name("argument")) or x) == p:
            return True
    return False


def _null_encoded_conds(data, froot, guard, p, p_defs):
    """guard(`if (!p) exit`) 를 통과한 지점에서 거짓이 보장되는 조건 노드들."""
    out = []
    for h in astutil.walk(froot):
        if h.type != "if_statement" or h.end_byte > guard.start_byte:
            continue
        par = h.parent
        if par is not None and (par.type == "else_clause" or
                                (par.type == "if_statement" and
                                 _nk(par.child_by_field_name("alternative") or par) == _nk(h))):
            continue  # 사슬의 머리만 본다
        arms, cur, final_else = [], h, None
        while cur is not None and cur.type == "if_statement":
            arms.append((cur.child_by_field_name("condition"), cur.child_by_field_name("consequence")))
            alt = cur.child_by_field_name("alternative")
            if alt is not None and alt.type == "else_clause":
                alt = alt.named_children[0] if alt.named_children else None
            if alt is not None and alt.type == "if_statement":
                cur = alt
                continue
            final_else = alt
            break
        if not any(_assigns_null_top(data, b, p) for _c, b in arms if b is not None):
            continue
        if not ast_dominates(h, guard, froot):
            continue
        if any(h.end_byte <= d.start_byte < guard.start_byte for d in p_defs):
            continue

        def ok_other(c, b):
            if b is None:
                return False
            if _exit_kind(b) is not None or _assigns_null_top(data, b, p):
                return True
            return c is not None and _null_test_var(data, c) == p and not _defines(data, b, p)
        if final_else is not None and not ok_other(None, final_else):
            continue
        for k, (ck, bk) in enumerate(arms):
            if ck is None or bk is None or not _assigns_null_top(data, bk, p):
                continue
            if all(ok_other(c, b) for j, (c, b) in enumerate(arms) if j != k):
                out.append(ck)
    return out


def ast_dominates(a, b, fn_node):
    """a 가 b 를 지배하는지 AST 기준 보수적 판정(C 한정). 확신 없으면 False."""
    if a is None or b is None or fn_node is None:
        return False
    a = _else_if_head(a, b, fn_node)
    if _label_between(fn_node, a.start_byte, b.start_byte):
        return False
    ca_chain, cb_chain = _chain_nopp(a, fn_node), _chain_nopp(b, fn_node)
    if not ca_chain or not cb_chain:
        return False
    cb_keys = {_nk(x) for x in cb_chain}
    ca = next((x for x in ca_chain if _nk(x) in cb_keys), None)
    if ca is None or ca.type not in ("compound_statement", "case_statement"):
        return False
    if ca.parent is not None and ca.parent.type == "switch_statement":
        lo, hi = a.end_byte, b.start_byte
        if lo >= hi:
            return False
        if any(lo <= x.start_byte < hi for x in astutil.walk(ca)
               if x.type in ("case_statement", "labeled_statement")):
            return False

    def direct_child(chain):
        prev = None
        ck = _nk(ca)
        for x in chain:
            if _nk(x) == ck:
                return prev
            prev = x
        return None

    sa, sb = direct_child(ca_chain), direct_child(cb_chain)
    if sa is None or sb is None or _nk(sa) == _nk(sb):
        return False
    if sa.start_byte >= sb.start_byte:
        return False
    idx_sa = next((i for i, x in enumerate(ca_chain) if _nk(x) == _nk(sa)), None)
    if idx_sa is None:
        return False
    for x in ca_chain[1:idx_sa + 1]:
        if x.type in _COND_TYPES:
            return False
    return True


def reaching_def(defs, use_node, fn_node):
    """정의 목록에서 use_node 에 도달하는 유일한 정의. 모호하면 None."""
    cands = [(k, nd) for k, nd in defs if ast_dominates(nd, use_node, fn_node)]
    if not cands:
        return None
    best = max(cands, key=lambda kn: kn[1].start_byte)
    bkey = _nk(best[1])
    loops_u = {_nk(x) for x in _chain(use_node, fn_node)
               if x.type in ("for_statement", "while_statement", "do_statement")}
    loops_b = {_nk(x) for x in _chain(best[1], fn_node)}
    for k, nd in defs:
        if _nk(nd) == bkey:
            continue
        if best[1].start_byte < nd.start_byte < use_node.start_byte:
            return None
        inter = loops_u & {_nk(x) for x in _chain(nd, fn_node)}
        if inter and not inter <= loops_b:
            return None
    return best


def _cf_untrusted(node, func_node=None):
    """이 접근의 제어 흐름/지배 가드 문맥을 파싱 오류 때문에 신뢰할 수 없는지 판정."""
    _SCOPES = ("compound_statement", "if_statement", "switch_statement",
               "while_statement", "for_statement", "do_statement", "case_statement")
    n, fdefs = node, 0
    for _ in range(64):
        if n is None:
            break
        if n.type == "ERROR" or n.is_missing:
            return {"rule": "ancestor-error", "line": line_of(n),
                    "reason": "접근을 감싸는 노드가 파싱 오류(ERROR)"}
        if n.type == "function_definition":
            fdefs += 1
            if fdefs >= 2:
                return {"rule": "nested-function", "line": line_of(n),
                        "reason": "중첩 function_definition — 오파싱이 만든 가짜 함수 "
                                  "경계 안의 접근(원래 지배 조건 소실)"}
        par = n.parent
        if par is not None and n.type in _SCOPES:
            kids = list(par.children)
            try:
                i = kids.index(n)
            except ValueError:
                i = -1
            if i > 0 and kids[i - 1].type == "ERROR":
                return {"rule": "severed-scope", "line": line_of(kids[i - 1]),
                        "reason": "이 범위 바로 앞이 파싱 오류(ERROR) — 범위를 지배하던 "
                                  "조건이 복구되지 않음"}
        n = par
    return None


def _enclosing_loop_conds(data, node, fn_node):
    """node 를 감싸는 루프들의 조건식(바깥→안쪽)."""
    out = []
    for x in _chain(node, fn_node):
        if x.type not in ("for_statement", "while_statement"):
            continue
        body = x.child_by_field_name("body")
        if body is None or not (body.start_byte <= node.start_byte < body.end_byte):
            continue
        cond = x.child_by_field_name("condition")
        if cond is None:
            continue
        out.append(" ".join(astutil.source(data, cond).split()))
    return list(reversed(out))


def _fallthrough_body(case_node):
    """case 라벨에 자기 문장이 없으면(순수 폴스루) 공통 본문을 가진 다음 라벨을 돌려준다."""

    def has_stmt(n):
        for ch in n.named_children:
            if ch.type.endswith("statement") and ch.type != "case_statement":
                return True
            if ch.type in ("declaration", "compound_statement"):
                return True
        return False

    cur = case_node
    for _ in range(16):
        if has_stmt(cur):
            return cur
        nxt = cur.next_named_sibling
        if nxt is None or nxt.type != "case_statement":
            return case_node
        cur = nxt
    return case_node


_SC_OPS = ("&&", "||")


def _shortcircuit_facts(data, node, fn_node):
    """단축평가로 그 지점에서 이미 참/거짓인 좌측 피연산자들."""
    out, cur = [], node
    for _ in range(64):
        par = cur.parent
        if par is None:
            break
        if par.type == "binary_expression":
            op = par.child_by_field_name("operator")
            opx = astutil.source(data, op).strip() if op is not None else ""
            if opx in _SC_OPS:
                left = par.child_by_field_name("left")
                right = par.child_by_field_name("right")
                if (left is not None and right is not None
                        and right.start_byte <= cur.start_byte < right.end_byte):
                    out.append({"expr": " ".join(astutil.source(data, left).split()),
                                "negate": opx == "||"})
        if fn_node is not None and par is fn_node:
            break
        cur = par
    return list(reversed(out))


def _enclosing_cond_facts(data, node, fn_node, consts=None):
    """node 를 감싸는 if / 삼항 연산자의 조건과 그 분기 방향(바깥→안쪽)."""
    out = []
    for x in _chain(node, fn_node):
        if x.type not in ("if_statement", "conditional_expression"):
            continue
        cond = x.child_by_field_name("condition")
        if cond is None:
            continue
        con = x.child_by_field_name("consequence")
        alt = x.child_by_field_name("alternative")
        neg = None
        if con is not None and con.start_byte <= node.start_byte < con.end_byte:
            neg = False
        elif alt is not None and alt.start_byte <= node.start_byte < alt.end_byte:
            neg = True
        if neg is None:
            continue  # 조건식 자체 안의 접근
        body = alt if neg else con
        if any(y.type == "labeled_statement" for y in astutil.walk(body)):
            continue
        _e = " ".join(astutil.source(data, cond).split())
        if consts is not None:
            _e = _subst_consts(_e, const_locals_at(data, fn_node, cond, consts))
        out.append({"expr": _e, "negate": neg})
    return list(reversed(out)) + _shortcircuit_facts(data, node, fn_node)


_SIZEOF_GROUP = re.compile(r"\bsizeof\s*\(([^()]|\([^()]*\))*\)|\bsizeof\s+[A-Za-z_]\w*")
_IDENT_TOK = re.compile(r"\b[A-Za-z_]\w*\b")


def const_locals(data, fn_node, consts):
    """함수 안에서 값이 컴파일 타임 상수로 고정된 지역 변수 → 초기화 식 텍스트."""
    decls, dup = {}, set()
    for nd in astutil.walk(fn_node):
        if nd.type != "init_declarator":
            continue
        d, v = nd.child_by_field_name("declarator"), nd.child_by_field_name("value")
        if d is None or v is None or d.type != "identifier":
            continue
        name = astutil.source(data, d)
        if name in decls:
            dup.add(name)
        decls[name] = " ".join(astutil.source(data, v).split())
    bad = _mutated_names(data, fn_node, consts) | dup
    return {n: i for n, i in decls.items() if n not in bad and _const_init_ok(i, consts)}


def _const_init_ok(init, consts):
    rest = _SIZEOF_GROUP.sub(" 0 ", init)
    return all(eval_const(t, consts) is not None for t in _IDENT_TOK.findall(rest))


_MACRO_ASSIGN_OWNERS = []


def _mac_cache(macros):
    for obj, c in _MACRO_ASSIGN_OWNERS:
        if obj is macros:
            return c
    c = {}
    _MACRO_ASSIGN_OWNERS.append((macros, c))
    del _MACRO_ASSIGN_OWNERS[:-4]
    return c


def macro_assigned_params(macros, name, _depth=0):
    """함수형 매크로 name 이 대입할 수 있는 매개변수 위치들(set of index)."""
    if not macros:
        return set()
    cache = _mac_cache(macros)
    if name in cache:
        return cache[name]
    cache[name] = set()  # 재귀 방지
    m = macros.get(name)
    if not isinstance(m, dict) or m.get("params") is None or _depth > 8:
        return set()
    body, ps = str(m.get("body") or ""), list(m["params"])
    out = set()
    for i, prm in enumerate(ps):
        if prm in ("...", "__VA_ARGS__"):
            continue
        P = r"\(?\s*\b%s\b\s*\)?" % re.escape(prm)
        if re.search(P + r"\s*(?:[-+*/%&|^]|<<|>>)?=(?!=)", body) \
                or re.search(P + r"\s*(?:\+\+|--)", body) \
                or re.search(r"(?:\+\+|--)\s*" + P, body) \
                or re.search(r"&\s*" + P, body):
            out.add(i)
            continue
        for cm in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", body):
            inner = cm.group(1)
            if inner == name or not isinstance(macros.get(inner), dict) \
                    or macros[inner].get("params") is None:
                continue
            dep, k = 0, cm.end() - 1
            while k < len(body):
                if body[k] == "(":
                    dep += 1
                elif body[k] == ")":
                    dep -= 1
                    if dep == 0:
                        break
                k += 1
            args = _split_macro_args(body[cm.end():k])
            hit = {j for j, a in enumerate(args)
                   if re.fullmatch(r"\s*\(*\s*%s\s*\)*\s*" % re.escape(prm), a)}
            if hit & macro_assigned_params(macros, inner, _depth + 1):
                out.add(i)
                break
    cache[name] = out
    return out


def _split_macro_args(text):
    out, dep, cur = [], 0, []
    for ch in text:
        if ch == "," and dep == 0:
            out.append("".join(cur)); cur = []
            continue
        if ch in "([{":
            dep += 1
        elif ch in ")]}":
            dep -= 1
        cur.append(ch)
    out.append("".join(cur))
    return out


def _mutated_names(data, fn_node, consts=None):
    """함수 안에서 대입·증감·주소 취득·함수형 매크로 인자 전달되는 식별자 이름들"""
    bad = set()
    for nd in astutil.walk(fn_node):
        if nd.type == "call_expression" and consts:
            fn = nd.child_by_field_name("function")
            if fn is not None and fn.type == "identifier":
                ap = macro_assigned_params(consts, astutil.source(data, fn))
                for j, a in enumerate(astutil.arguments(nd)):
                    if j not in ap:
                        continue
                    u = _unwrap(a)
                    if u is not None and u.type == "identifier":
                        bad.add(astutil.source(data, u))
            continue
        if nd.type == "assignment_expression":
            l = _peel_parens(nd.child_by_field_name("left"))
            if l is not None and l.type == "identifier":
                bad.add(astutil.source(data, l))
        elif nd.type == "update_expression":
            a = nd.child_by_field_name("argument")
            if a is not None and a.type == "identifier":
                bad.add(astutil.source(data, a))
        elif nd.type == "pointer_expression":
            op, a = nd.child_by_field_name("operator"), nd.child_by_field_name("argument")
            if op is not None and astutil.source(data, op).strip() == "&" \
                    and a is not None and a.type == "identifier":
                bad.add(astutil.source(data, a))
    return bad


def const_locals_at(data, fn_node, at_node, consts, _bad=None):
    """`at_node` 에서 C 블록 스코프 규칙으로 보이는 값 고정 지역 상수 {이름: 초기화식}."""
    bad = _mutated_names(data, fn_node, consts) if _bad is None else _bad
    chain = [x for x in _chain(at_node, fn_node) if x.type == "compound_statement"]
    if fn_node is not None:
        body = fn_node.child_by_field_name("body")
        if body is not None and all(_nk(body) != _nk(c) for c in chain):
            chain.append(body)
    out = {}
    for blk in reversed(chain):  # 바깥 → 안쪽
        for st in blk.named_children:
            if st.start_byte >= at_node.start_byte:
                break
            if st.type != "declaration":
                continue
            for d in st.named_children:
                if d.type != "init_declarator":
                    continue
                nm_, v = d.child_by_field_name("declarator"), d.child_by_field_name("value")
                if nm_ is None or v is None or nm_.type != "identifier":
                    continue
                name = astutil.source(data, nm_)
                init = " ".join(astutil.source(data, v).split())
                if name in bad or not _const_init_ok(init, consts):
                    out.pop(name, None)
                    continue
                out[name] = init
    return out


def _subst_consts(expr, binds):
    if not binds:
        return expr
    return _IDENT_TOK.sub(lambda m: "(%s)" % binds[m.group(0)]
                          if m.group(0) in binds else m.group(0), expr)


def _nest_depth(node, fn_node):
    """node 를 감싸는 조건/반복 구문의 개수(자신 제외). 0 이면 함수 본문 레벨."""
    d, p = 0, node.parent
    while p is not None and p != fn_node:
        if p.type in ("if_statement", "for_statement", "while_statement",
                      "do_statement", "switch_statement"):
            d += 1
        p = p.parent
    return d


def _same(a, b):
    return a is not None and b is not None and a.start_byte == b.start_byte and a.end_byte == b.end_byte


def _is_maximal(node):
    """더 큰 필드/첨자 접근의 base(argument)로 쓰인 하위 접근이면 False."""
    p = node.parent
    if p is None or p.type not in ("field_expression", "subscript_expression"):
        return True
    return not _same(p.child_by_field_name("argument"), node)


class Analyzer:
    def __init__(self, driver_files, user_files, macros, types):
        self.macros = macros
        self.T = types
        self.consts = types._macros
        self.driver = interproc.ProjectIndex(driver_files, macros)
        self.user = interproc.ProjectIndex(user_files, macros)
        self._retsum = {}
        self._dom = {"guards": [], "uses": [], "calls": [], "accesses": [], "index_uses": [],
                     "copies": [], "call_assigns": []}  # 지배 판정 후처리용
        self._case_scope = None
        self._case_node = None
        self._case_nodes = []
        self._other_cases = []
        self._dispatch_stable = False
        self._handler_name = None
        self._param_exclude = []
        self._param_binds = {}
        self._pf_name = None
        self._case_exclude = []
        self._len_vars = set()
        self._len_exprs = set()
        self._out_vars = set()  # 출력 버퍼 길이 변수
        self._out_exprs = set()  # 출력 버퍼 길이 식
        self._len_func = None
        self._len_funcs = set()
        self._len_def_node = None
        self._value_alias = None
        self._roots_cache = {}
        self._mem_handle_cache = None
        self._mem_probe_len = {}
        self._mem_skipped = []
        self._base_var = None

    @staticmethod
    def _subst_env(comps, env):
        """components 의 인덱스 토큰을 인덱스 환경(env)으로 치환(중첩 전달에서도 구체성 유지)."""
        if not env:
            return list(comps)
        out = []
        for kind, val in comps:
            if kind == "index":
                tok = val.strip()
                if tok in env:
                    val = env[tok]
            out.append((kind, val))
        return out

    def _return_field_summary(self, fi):
        """fi 가 매개변수에 뿌리를 둔 필드만 반환하면 (param, components)."""
        key = (fi.file, fi.start)
        if key in self._retsum:
            return self._retsum[key]
        found, ok, sentinel = None, True, False
        for node in astutil.walk(fi.node):
            if node.type != "return_statement":
                continue
            kids = list(node.named_children)
            expr = _unwrap(kids[0]) if kids else None
            if expr is None:
                sentinel = True  # return;
                continue
            b, comps = decompose(fi.data, expr)
            if b in fi.params and comps:
                if found is None:
                    found = (b, comps)
                elif found != (b, comps):
                    ok = False
                    break
            else:
                sentinel = True
        summary = (found[0], found[1], sentinel) if (ok and found) else None
        self._retsum[key] = summary
        return summary

    def _return_alias_path(self, index, data, roots, call_node, env=None, froots=None):
        """`x = callee(a0,a1,…)` 에서 callee 가 인자 필드를 반환하면 '그 호출부' 인자로 치환한 정규 경로."""
        callee = astutil.call_name(data, call_node)
        fi = index.funcs.get(callee)
        if not fi:
            return None, f"{callee}: 콜리 정의 없음"
        summary = self._return_field_summary(fi)
        if not summary:
            return None, f"{callee}: 매개변수 필드 반환 아님(또는 반환 경로 모호)"
        pname, comps, sentinel = summary
        pi = fi.params.index(pname)
        args = astutil.arguments(call_node)
        if pi >= len(args):
            return None, f"{callee}: 기준 인자 부족"
        a = _unwrap(args[pi])
        inner = a
        if a is not None and a.type == "pointer_expression":
            inner = a.named_children[-1] if a.named_children else None
        b, acomps = decompose(data, inner) if inner else (None, None)

        env = dict(env or {})
        subst = []
        for kind, val in comps:
            if kind == "index":
                tok = val.strip()
                if tok in fi.params:
                    j = fi.params.index(tok)
                    if j >= len(args):
                        return None, f"{callee}: 인덱스 인자 부족"
                    val = astutil.source(data, args[j])
            subst.append((kind, val))
        base_path = resolve_root(roots, froots, b, acomps)
        if base_path is None:
            return None, f"{callee}: 기준 인자가 입력 taint 아님"
        full = self._subst_env(base_path + subst, env)
        for kind, val in full:
            if kind == "index" and eval_const(env.get(val.strip(), val.strip()), self.consts) is None:
                return None, f"{callee}: 인덱스 미해석({val.strip()})"
        return canon(full, self.consts, env), ("sentinel" if sentinel else "exact")

    def _is_type_name(self, name):
        """식별자가 '타입 이름' 인가(스칼라/구조체 별칭/enum/표준 포인터 typedef)."""
        if not name:
            return False
        return bool(self.T._scalar(name) or name in self.T.enums
                    or name in structs.PTR_TYPES
                    or self.T.resolve_var_type(name, self.macros))

    def _cast_call(self, data, node):
        """`(TYPE)(expr)` 는 tree-sitter 가 call_expression 으로 파싱한다."""
        if node is None or node.type != "call_expression":
            return None
        fn = node.child_by_field_name("function")
        if fn is None or fn.type != "parenthesized_expression":
            return None
        inner = [c for c in fn.named_children]
        if len(inner) != 1 or inner[0].type not in ("identifier", "type_identifier"):
            return None
        if not self._is_type_name(astutil.source(data, inner[0])):
            return None
        args = astutil.arguments(node)
        return args[0] if len(args) == 1 else None

    def _alloc_size(self, func, name):
        """`p = ExAllocatePool2(flags, SIZE, tag)` 에서 그 포인터의 바이트 크기 식."""
        hits = []
        assigns = 0
        for node in astutil.walk(func.node):
            if node.type not in ("assignment_expression", "init_declarator"):
                continue
            lf = "left" if node.type == "assignment_expression" else "declarator"
            vf = "right" if node.type == "assignment_expression" else "value"
            ln, rn = node.child_by_field_name(lf), node.child_by_field_name(vf)
            if ln is None or ln.type != "identifier" or astutil.source(func.data, ln) != name:
                continue
            assigns += 1
            if rn is None:
                continue
            r0 = _unwrap(rn)
            cc = self._cast_call(func.data, r0)
            if cc is not None:
                r0 = _unwrap(cc)
            if r0 is None or r0.type != "call_expression":
                continue
            fn = astutil.call_name(func.data, r0)
            si = _ALLOC_API.get(fn)
            if si is None:
                continue
            args = astutil.arguments(r0)
            if len(args) > si:
                hits.append(" ".join(astutil.source(func.data, args[si]).split()))
        if assigns == 1 and len(hits) == 1:
            return hits[0]
        return None

    def _array_dim(self, func, name):
        """배열 변수의 (원소 개수, 타입 텍스트, 원소 바이트 크기)."""
        try:
            root = self._roots_cache.setdefault(
                func.file, astutil.tree(func.data, path=func.file))
        except Exception:
            root = None
        for scope_node in ([func.node] + ([root] if root is not None else [])):
            for node in astutil.walk(scope_node):
                if node.type != "declaration":
                    continue
                tnode = node.child_by_field_name("type")
                if tnode is None:
                    continue
                for d in node.named_children:
                    if d is tnode:
                        continue
                    nm, dims, ptr = structs._declarator_name_dims(d, func.data, self.consts)
                    if nm != name or ptr:
                        continue
                    t = astutil.source(func.data, tnode).strip()
                    if dims and isinstance(dims[0], int):
                        return dims[0], t, self.T.sizeof(t, self.consts)
                    val = d.child_by_field_name("value") if d.type == "init_declarator" else None
                    if val is not None:
                        if val.type == "string_literal":
                            txt = astutil.source(func.data, val)
                            body = txt[1:-1] if len(txt) >= 2 else ""
                            body = body.replace("\\\\", "\x00")
                            esz = (self.T.pointee_sizeof(t, self.consts)
                                   or self.T.sizeof(t, self.consts))
                            return len(body) + 1, t, esz  # NUL 포함
                        if val.type == "initializer_list":
                            cnt = len([x for x in val.named_children
                                       if x.type != "comment"])
                            if cnt:
                                esz = (self.T.sizeof(t, self.consts)
                                       or self.T.pointee_sizeof(t, self.consts))
                                return cnt, t, esz
                    return None, t, None
        return None, None, None

    def _use_elem_signed(self, func, var):
        """`var[i]` 로 읽을 때의 실제 원소 타입 부호. 모르면 None."""
        t = self._decl_type(func, var)
        if not t:
            for pd in astutil.walk(func.node):
                if pd.type != "parameter_declaration":
                    continue
                ids = [x for x in astutil.walk(pd) if x.type == "identifier"]
                if ids and astutil.source(func.data, ids[-1]) == var:
                    t = " ".join(astutil.source(func.data, pd).split())
                    break
        if not t or "*" not in t:
            return None
        t = re.sub(r"\b" + re.escape(var) + r"\b", "", t)
        sc = self.T._scalar(t.replace("*", " ").strip())
        return None if sc is None else bool(sc[1])

    def _decl_type(self, func, var, scope=None):
        """var 의 선언 타입. scope(해당 case 본문)가 있으면 그 안을 먼저 본다."""
        if scope is not None:
            t = self._decl_type_in(func, var, scope)
            if t:
                return t
        return self._decl_type_in(func, var, func.node)

    def _decl_type_in(self, func, var, root):
        _ex = self._excl_here(func) and root is func.node
        for node in astutil.walk(root):
            if _ex and self._excluded(node):
                continue
            if node.type == "declaration":
                tnode = node.child_by_field_name("type")
                for d in node.named_children:
                    if d is tnode:
                        continue
                    name, _, _ = structs._declarator_name_dims(d, func.data, self.consts)
                    if name == var and tnode is not None:
                        ptr = astutil.source(func.data, d).count("*")
                        return astutil.source(func.data, tnode) + ("*" * ptr)
        return None

    def _processing_function(self, index, handler_name, case_name):
        handler = index.funcs.get(handler_name)
        self._case_scope = None
        self._case_node = None
        self._case_exclude = []
        self._param_exclude = []
        self._param_binds = {}
        self._pf_name = None
        if not handler:
            return None, None
        all_cases = [n for n in astutil.walk(handler.node) if n.type == "case_statement"]
        matches = []
        for node in astutil.walk(handler.node):
            if node.type != "case_statement":
                continue
            val = node.child_by_field_name("value")
            if val is not None and astutil.source(handler.data, val) == case_name:
                matches.append(_fallthrough_body(node))
        self._case_nodes = sorted(matches, key=lambda x: x.start_byte)
        _sw_ids = set()
        for m in matches:
            par = m.parent
            while par is not None and par.type != "switch_statement":
                par = par.parent
            if par is not None:
                cnd = par.child_by_field_name("condition")
                if cnd is not None:
                    _sw_ids |= set(re.findall(r"[A-Za-z_]\w*",
                                              astutil.source(handler.data, cnd)))
        _assigned = set()
        for nd in astutil.walk(handler.node):
            if nd.type in ("assignment_expression", "init_declarator"):
                lf = "left" if nd.type == "assignment_expression" else "declarator"
                ln = nd.child_by_field_name(lf)
                if ln is not None and ln.type == "identifier":
                    _assigned.add(astutil.source(handler.data, ln))
        self._dispatch_stable = bool(_sw_ids) and not (_sw_ids & _assigned)
        mkeys = {_nk(m) for m in matches}
        self._other_cases = [(c.start_byte, c.end_byte) for c in all_cases
                             if _nk(c) not in mkeys
                             and not any(m.start_byte <= c.start_byte < m.end_byte
                                         for m in matches)]
        for node in matches:
            if True:
                self._case_node = node
                if self._find_retrieve_in(handler, node):
                    self._case_scope = node
                    self._case_exclude = list(self._other_cases)
                    return handler, {"via": "handler_case", "case_line": astutil.line_of(node),
                                     "case_bodies": len(matches)}
                seen, frontier, lvl = set(), [], 0
                for sub in astutil.walk(node):
                    if sub.type == "call_expression":
                        nm = astutil.call_name(handler.data, sub)
                        if nm:
                            frontier.append((nm, astutil.line_of(sub), sub))
                while frontier and lvl < MAX_DEPTH:
                    nxt = []
                    for nm, ln, cnode in frontier:
                        if nm in seen:
                            continue
                        seen.add(nm)
                        fi = index.funcs.get(nm)
                        if not fi:
                            continue
                        if self._find_retrieve(fi):
                            if lvl == 0 and cnode is not None:
                                self._bind_const_args(handler, cnode, fi)
                            return fi, {"via": "case_call", "call_line": ln, "call_depth": lvl + 1}
                        for sub2 in astutil.walk(fi.node):
                            if sub2.type == "call_expression":
                                nm2 = astutil.call_name(fi.data, sub2)
                                if nm2 and nm2 not in seen:
                                    nxt.append((nm2, ln, None))
                    frontier, lvl = nxt, lvl + 1
                self._case_exclude = list(self._other_cases)
                break
        if self._retrieves(handler, None):
            return handler, {"via": "handler_shared" if self._case_exclude else "handler"}
        self._case_exclude = []
        return None, None

    def _helper_retrieve_in(self, func, root):
        """root 안에서 버퍼 헬퍼의 반환값을 받는 대입(`buf = GetInputBuffer(Irp)`)."""
        for node in astutil.walk(root):
            if node.type not in ("assignment_expression", "init_declarator"):
                continue
            r = node.child_by_field_name("right" if node.type == "assignment_expression" else "value")
            u = _unwrap(r) if r is not None else None
            if u is not None and u.type == "call_expression" and \
                    self._helper_kind(astutil.call_name(func.data, u) or "") == "buffer":
                return node
        return None

    def _returns_request_buffer(self, func):
        """요청 버퍼(SystemBuffer/UserBuffer/Type3InputBuffer)를 담은 값을 return 하는"""
        bufvars = set()
        for nd in astutil.walk(func.node):
            if nd.type in ("init_declarator", "assignment_expression"):
                l = _peel_parens(nd.child_by_field_name("declarator" if nd.type == "init_declarator" else "left"))
                if nd.type == "init_declarator":
                    l = self._decl_ident(l)
                r = nd.child_by_field_name("value" if nd.type == "init_declarator" else "right")
                u = _unwrap(r) if r is not None else None
                if l is not None and l.type == "identifier" and u is not None and \
                        u.type == "field_expression" and _WDM_BUF_TAIL.search(astutil.source(func.data, u)):
                    bufvars.add(astutil.source(func.data, l))
        for r in (n for n in astutil.walk(func.node) if n.type == "return_statement"):
            e = _unwrap(r.named_children[0]) if r.named_children else None
            if e is None:
                continue
            tx = astutil.source(func.data, e)
            if (e.type == "identifier" and tx in bufvars) or _pure_wdm_buf(tx):
                return True
        return False

    def _find_retrieve_in(self, func, scope):
        """scope(예: case_statement) 안에서만 retrieve 를 찾는다."""
        if self._mem_retrieves(func, scope):
            return scope
        if self._helper_retrieve_in(func, scope) is not None:
            return scope
        for node in astutil.walk(scope):
            if node.type == "call_expression" and astutil.call_name(func.data, node) in _RETRIEVE:
                return node
            if node.type in ("assignment_expression", "init_declarator"):
                vf = "right" if node.type == "assignment_expression" else "value"
                r = node.child_by_field_name(vf)
                if r is not None and _WDM_BUFEXPR.search(astutil.source(func.data, r)):
                    return node
            if _inline_wdm_cast(func.data, node):
                return node
        return None

    def _find_retrieve(self, func):
        if self._helper_kind(func.name) or self._returns_request_buffer(func):
            return None
        mr = self._mem_retrieves(func)
        if mr:
            return mr[0]["node"]
        hr = self._helper_retrieve_in(func, func.node)
        if hr is not None:
            return hr
        for node in astutil.walk(func.node):
            if node.type == "call_expression" and astutil.call_name(func.data, node) in _RETRIEVE:
                return node
        for node in astutil.walk(func.node):
            if _inline_wdm_cast(func.data, node):
                return node
            if node.type in ("assignment_expression", "init_declarator"):
                vf = "right" if node.type == "assignment_expression" else "value"
                r = node.child_by_field_name(vf)
                if r is not None and _WDM_BUFEXPR.search(astutil.source(func.data, r)):
                    return node
        return None

    @staticmethod
    def _handle_key(expr):
        """핸들 식에서 식별 키를 뽑는다. 지역변수는 그 이름, `ctx->Field` 는 `Field`."""
        e = (expr or "").strip().lstrip("&").strip()
        m = re.findall(r"[A-Za-z_]\w*", e)
        return m[-1] if m else None

    def _project_memory_handles(self):
        """프로젝트 전체에서 입력/출력 메모리 객체의 식별 키 → 방향."""
        if self._mem_handle_cache is not None:
            return self._mem_handle_cache
        seen, lens = {}, {}
        for fi in self.driver.func_by_key.values():
            for node in astutil.walk(fi.node):
                if node.type != "call_expression":
                    continue
                fn = astutil.call_name(fi.data, node)
                args = astutil.arguments(node)
                if fn in _MEM_RETRIEVE:
                    ai, direction = _MEM_RETRIEVE[fn]
                    if len(args) <= ai:
                        continue
                    k = self._handle_key(astutil.source(fi.data, args[ai]))
                    if k:
                        seen.setdefault(k, set()).add(direction)
                elif fn in _MEM_PROBE:
                    ai, li, direction = _MEM_PROBE[fn]
                    if len(args) <= max(ai, li):
                        continue
                    k = self._handle_key(astutil.source(fi.data, args[ai]))
                    if not k:
                        continue
                    seen.setdefault(k, set()).add(direction)
                    plen = " ".join(astutil.source(fi.data, args[li]).split())
                    lens.setdefault(k, set()).add(
                        plen in self._request_length_vars(fi))
        self._mem_handle_cache = {k: next(iter(v)) for k, v in seen.items() if len(v) == 1}
        self._mem_probe_len = {k: (next(iter(v)) if len(v) == 1 else False)
                               for k, v in lens.items()}
        return self._mem_handle_cache

    def _memory_handles(self, func):
        """이 함수에서 보이는 메모리 객체 핸들 {키: 방향} + 프로젝트 전역 키."""
        out = dict(self._project_memory_handles())
        for node in astutil.walk(func.node):
            if node.type != "call_expression":
                continue
            fn = astutil.call_name(func.data, node)
            if fn not in _MEM_RETRIEVE:
                continue
            ai, direction = _MEM_RETRIEVE[fn]
            args = astutil.arguments(node)
            if len(args) > ai:
                k = self._handle_key(astutil.source(func.data, args[ai]))
                if k:
                    out[k] = direction
        return out

    def _request_length_vars(self, func):
        """이 함수에서 요청의 길이를 담는 변수 이름들."""
        out = set()
        for node in astutil.walk(func.node):
            if node.type == "call_expression":
                fn = astutil.call_name(func.data, node)
                spec = _RETRIEVE.get(fn)
                if spec:
                    _b, _m, oi, _d = spec
                    args = astutil.arguments(node)
                    if len(args) > oi:
                        v = astutil.strip_amp(astutil.source(func.data, args[oi]))
                        if v and IDENT_RE.match(v):
                            out.add(v)
            elif node.type in ("assignment_expression", "init_declarator"):
                lf = "left" if node.type == "assignment_expression" else "declarator"
                vf = "right" if node.type == "assignment_expression" else "value"
                ln, rn = node.child_by_field_name(lf), node.child_by_field_name(vf)
                if (ln is not None and rn is not None and ln.type == "identifier"
                        and (_WDM_LENEXPR.search(astutil.source(func.data, rn))
                             or _WDM_OUTLENEXPR.search(astutil.source(func.data, rn)))):
                    out.add(astutil.source(func.data, ln))
        return out

    def _mem_retrieves(self, func, scope=None):
        """`X = WdfMemoryGetBuffer(M, &S)` — M 이 입력 메모리면 X 가 입력 버퍼, S 가 길이."""
        handles = self._memory_handles(func)
        if not handles:
            return []
        out = []
        for node in astutil.walk(scope if scope is not None else func.node):
            if scope is None and self._excluded(node, func):
                continue
            if node.type not in ("assignment_expression", "init_declarator"):
                continue
            lf = "left" if node.type == "assignment_expression" else "declarator"
            vf = "right" if node.type == "assignment_expression" else "value"
            lnode, rnode = _peel_parens(node.child_by_field_name(lf)), node.child_by_field_name(vf)
            if lnode is None or rnode is None or lnode.type != "identifier":
                continue
            r0 = _unwrap(rnode)
            cast = None
            cc = self._cast_call(func.data, r0)
            if cc is not None:
                m = _CAST_T.match(astutil.source(func.data, r0))
                cast = m.group(1) if m else None
                r0 = _unwrap(cc)
            if r0 is None or r0.type != "call_expression":
                continue
            if astutil.call_name(func.data, r0) != _MEM_GETBUF:
                continue
            args = astutil.arguments(r0)
            if not args:
                continue
            h = self._handle_key(astutil.source(func.data, args[0]))
            if h not in handles:
                continue
            if h in (self._mem_probe_len or {}) and not self._mem_probe_len[h]:
                self._mem_skipped.append(
                    {"handle": h, "line": astutil.line_of(node),
                     "reason": "probe&lock 길이가 요청 길이와 다름 → IOCTL 버퍼 아님"})
                continue
            out.append({
                "api": _MEM_GETBUF, "direction": handles[h],
                "buffer_var": astutil.source(func.data, lnode),
                "cast_type": cast,
                "min_length_expr": None,
                "length_var": (_out_len_var(astutil.source(func.data, args[1]))
                               if len(args) > 1 else None),
                "node": node,
                "line": astutil.line_of(node)})
        return out

    @staticmethod
    def _decl_ident(node):
        """선언자에서 변수 식별자를 꺼낸다."""
        for _ in range(8):
            if node is None:
                return None
            if node.type == "identifier":
                return node
            if node.type not in ("pointer_declarator", "parenthesized_declarator"):
                return None
            node = node.child_by_field_name("declarator")
        return None

    @staticmethod
    def _declared_type(init_decl):
        """`TYPE *name = …` 의 선언 타입 이름. 캐스트가 없을 때 구조체 타입원이 된다."""
        parent = init_decl.parent
        if parent is None or parent.type not in ("declaration", "field_declaration"):
            return None
        t = parent.child_by_field_name("type")
        if t is None:
            return None
        if t.type in ("type_identifier", "primitive_type"):
            return t
        for ch in t.children:
            if ch.type == "type_identifier":
                return ch
        return None

    _IN_BUF_ONLY = re.compile(r"->\s*AssociatedIrp\s*\.\s*SystemBuffer\b"
                              r"|Parameters\s*\.\s*\w+\s*\.\s*Type3InputBuffer\b")

    def _outcheck_param(self, name):
        """출력 길이 검사 헬퍼면, 참을 돌려줄 때 `출력길이 >= 인자[k]` 가 보장되는 k. 아니면 None."""
        cache = getattr(self, "_outchk_cache", None)
        if cache is None:
            cache = self._outchk_cache = {}
        if name in cache:
            return cache[name]
        cache[name] = None
        fi = self.driver.funcs.get(name)
        if fi is None or not fi.params:
            return None
        data = fi.data
        outvars = set()
        for nd in astutil.walk(fi.node):
            if nd.type in ("init_declarator", "assignment_expression"):
                l = _peel_parens(nd.child_by_field_name("declarator" if nd.type == "init_declarator" else "left"))
                r = nd.child_by_field_name("value" if nd.type == "init_declarator" else "right")
                u = _unwrap(r) if r is not None else None
                if l is not None and l.type == "identifier" and u is not None and \
                        u.type == "field_expression" and _WDM_OUTLENEXPR.search(astutil.source(data, u)):
                    outvars.add(astutil.source(data, l))

        def is_out(n):
            n = _unwrap(n)
            if n is None:
                return False
            tx = " ".join(astutil.source(data, n).split())
            return (n.type == "identifier" and tx in outvars
                    and len(self._def_sites(data, fi.node).get(tx) or []) <= 1) \
                or (n.type == "field_expression" and _WDM_OUTLENEXPR.search(tx) is not None)
        checks = []
        for nd in astutil.walk(fi.node):
            if nd.type != "if_statement" or nd.child_by_field_name("alternative") is not None:
                continue
            body = nd.child_by_field_name("consequence")
            rs = [x for x in astutil.walk(body) if x.type == "return_statement"]
            if _exit_kind(body) != "return" or not rs or not all(
                    x.named_children and eval_const(astutil.source(data, x.named_children[0]).strip(), self.consts) == 0
                    for x in rs):
                continue
            c = nd.child_by_field_name("condition")
            while c is not None and c.type == "parenthesized_expression" and c.named_children:
                c = c.named_children[0]
            if c is None or c.type != "binary_expression":
                continue
            op = astutil.source(data, c.child_by_field_name("operator")).strip()
            l, r = c.child_by_field_name("left"), c.child_by_field_name("right")
            p = None
            if op == "<" and is_out(l):
                p = _unwrap(r)
            elif op == ">" and is_out(r):
                p = _unwrap(l)
            if p is None or p.type != "identifier":
                continue
            pn = astutil.source(data, p)
            if pn in fi.params and not self._def_sites(data, fi.node).get(pn):
                checks.append((nd, fi.params.index(pn)))
        if not checks:
            return None
        trues = [x for x in astutil.walk(fi.node) if x.type == "return_statement" and x.named_children
                 and (eval_const(astutil.source(data, x.named_children[0]).strip(), self.consts) or 0) != 0]
        if not trues:
            return None
        for chk, k in checks:
            if all(ast_dominates(chk, x, fi.node) for x in trues):
                cache[name] = k
                return k
        return None

    def _helper_kind(self, name):
        cache = getattr(self, "_helper_cache", None)
        if cache is None:
            cache = self._helper_cache = {}
        if name in cache:
            return cache[name]
        cache[name] = None
        fi = self.driver.funcs.get(name)
        if fi is None:
            return None
        data = fi.data
        rets = [n for n in astutil.walk(fi.node) if n.type == "return_statement"]
        exprs = []
        for r in rets:
            e = r.named_children[0] if r.named_children else None
            if e is None:
                return None
            exprs.append(_unwrap(e))
        if not exprs:
            return None

        def nullish(n):
            return n is not None and " ".join(astutil.source(data, n).split()) in _NULLISH
        # 길이 헬퍼
        lens = 0
        ok = True
        for e in exprs:
            txt = " ".join(astutil.source(data, e).split()) if e is not None else ""
            if e is not None and e.type == "field_expression" and _WDM_LENEXPR.search(txt) \
                    and _WDM_LENEXPR.search(txt).end() == len(txt):
                lens += 1
            elif e is not None and eval_const(txt, self.consts) == 0:
                pass
            else:
                ok = False
                break
        if ok and lens:
            cache[name] = "length"
            return "length"

        # 버퍼 헬퍼
        defs = self._def_sites(data, fi.node)
        for e in exprs:
            if e is None:
                return None
            if nullish(e):
                continue
            txt = " ".join(astutil.source(data, e).split())
            if e.type == "field_expression" and self._IN_BUF_ONLY.search(txt):
                continue
            if e.type != "identifier":
                return None
            v = txt
            dnodes = [n for n in astutil.walk(fi.node)
                      if n.start_byte in set(defs.get(v) or [])
                      and n.type in ("init_declarator", "assignment_expression")]
            if not dnodes or len(dnodes) != len(defs.get(v) or []):
                return None
            for d in dnodes:
                rv = d.child_by_field_name("value" if d.type == "init_declarator" else "right")
                rv = _unwrap(rv) if rv is not None else None
                if rv is None:
                    return None
                rtx = " ".join(astutil.source(data, rv).split())
                if nullish(rv):
                    continue
                if rv.type == "field_expression" and self._IN_BUF_ONLY.search(rtx):
                    continue
                return None
        cache[name] = "buffer"
        return "buffer"

    def _wdm_retrieves(self, func, scope=None):
        """`X = (TYPE)Irp->AssociatedIrp.SystemBuffer` 형태의 WDM 입력 버퍼 획득."""
        out = []
        for node in astutil.walk(scope if scope is not None else func.node):
            if scope is None and self._excluded(node, func):
                continue
            if node.type not in ("assignment_expression", "init_declarator"):
                continue
            lf = "left" if node.type == "assignment_expression" else "declarator"
            vf = "right" if node.type == "assignment_expression" else "value"
            lnode, rnode = _peel_parens(node.child_by_field_name(lf)), node.child_by_field_name(vf)
            if node.type == "init_declarator":
                lnode = self._decl_ident(lnode)
            if lnode is None or rnode is None or lnode.type != "identifier":
                continue
            rtxt = astutil.source(func.data, rnode)
            _hr = _unwrap(rnode)
            if _hr is not None and _hr.type == "call_expression" and \
                    self._helper_kind(astutil.call_name(func.data, _hr) or "") == "buffer":
                m = _CAST_T.match(rtxt)
                cast_type = m.group(1) if m else None
                if cast_type is None and node.type == "init_declarator":
                    dt = self._declared_type(node)
                    if dt is not None:
                        cast_type = astutil.source(func.data, dt)
                out.append({
                    "deref_value": False,
                    "api": "helper:" + (astutil.call_name(func.data, _hr) or "?"),
                    "direction": "input",
                    "buffer_var": astutil.source(func.data, lnode),
                    "cast_type": cast_type,
                    "min_length_expr": None,
                    "length_var": None,
                    "node": node,
                    "line": astutil.line_of(node)})
                continue
            if not _WDM_BUFEXPR.search(rtxt):
                continue
            _core = re.sub(r"^[\s*]*(?:\(\s*[A-Za-z_]\w*\s*\**\s*\)\s*|\(\s*|[*\s])*", "", rtxt).strip()
            _core = _core.rstrip(") \t\r\n;")
            if not _WDM_BUFEXPR.search(_core) or "(" in _core.split("->")[0]:
                continue
            if re.search(r"\w\s*\(", rtxt.split("Irp")[0] if "Irp" in rtxt else rtxt):
                continue
            r0 = _unwrap(rnode)
            deref_value = bool(r0 is not None and r0.type == "pointer_expression"
                               and (r0.child_by_field_name("operator") is None
                                    or astutil.source(func.data, r0).lstrip().startswith("*")))
            _r1 = _unwrap(r0.child_by_field_name("argument")) if deref_value else r0
            if _r1 is None or _r1.type != "field_expression" or not _WDM_BUF_TAIL.search(
                    astutil.source(func.data, _r1)):
                continue
            m = _CAST_T.match(rtxt if not deref_value else rtxt.lstrip().lstrip("*").lstrip())
            cast_type = m.group(1) if m else None
            if cast_type is None and node.type == "init_declarator":
                dt = self._declared_type(node)
                if dt is not None:
                    cast_type = astutil.source(func.data, dt)
            out.append({
                "deref_value": deref_value,
                "api": "Irp->AssociatedIrp.SystemBuffer" if "SystemBuffer" in rtxt else
                       ("Type3InputBuffer" if "Type3InputBuffer" in rtxt else "Irp->UserBuffer"),
                "direction": "input",
                "buffer_var": astutil.source(func.data, lnode),
                "cast_type": cast_type,
                "min_length_expr": None,
                "length_var": None,
                "node": node,
                "line": astutil.line_of(node)})
        seen_ct = {r.get("cast_type") for r in out}
        for node in astutil.walk(scope if scope is not None else func.node):
            if scope is None and self._excluded(node, func):
                continue
            ct = _inline_wdm_cast(func.data, node)
            if not ct or ct in seen_ct:
                continue
            seen_ct.add(ct)
            src = astutil.source(func.data, node)
            out.append({
                "deref_value": False,
                "api": ("Irp->AssociatedIrp.SystemBuffer" if "SystemBuffer" in src else
                        ("Type3InputBuffer" if "Type3InputBuffer" in src else "Irp->UserBuffer")),
                "direction": "input",
                "buffer_var": SYNTH_WDM_BUF,
                "cast_type": ct,
                "min_length_expr": None,
                "length_var": None,
                "inline_cast": True,
                "node": node,
                "line": astutil.line_of(node)})
        return out

    def _cast_struct_type(self, func, var, scope=None):
        """사용 지점 캐스트로 구조체 타입 복구."""
        if scope is not None:
            return self._cast_struct_type_in(func, var, scope)
        return self._cast_struct_type_in(func, var, func.node)

    def _excl_here(self, func):
        """이 함수에 case 제외 규칙이 적용되는가(= 핸들러 본문)."""
        return bool(self._case_exclude) and func.name == self._handler_name

    def _cast_struct_type_in(self, func, var, root):
        """`(TYPE)var` / `((TYPE)var)->f` 형태의 캐스트에서 구조체 타입을 복구."""
        _ex = self._excl_here(func) and root is func.node
        for node in astutil.walk(root):
            if node.type != "cast_expression":
                continue
            if _ex and self._excluded(node):
                continue
            val = _unwrap(node.child_by_field_name("value"))
            if val is None or val.type != "identifier":
                continue
            if astutil.source(func.data, val) != var:
                continue
            tnode = node.child_by_field_name("type")
            if tnode is None:
                continue
            t = astutil.source(func.data, tnode).strip()
            rv = self.T.resolve_var_type(t, self.macros)
            if rv:
                return t
        return None

    def _callee_struct_type(self, index, func, var, depth=2):
        """버퍼를 그대로 넘겨받은 콜리에서 구조체 타입을 복구."""
        if depth <= 0 or index is None:
            return None
        found = set()
        for node in astutil.walk(func.node):
            if node.type != "call_expression":
                continue
            nm = astutil.call_name(func.data, node)
            if not nm:
                continue
            fi = index.funcs.get(nm)
            if fi is None or _nk(fi.node) == _nk(func.node):
                continue
            params = list(fi.params or [])
            args = astutil.arguments(node)
            for i, a in enumerate(args):
                if i >= len(params) or not params[i] or not IDENT_RE.match(params[i]):
                    continue
                if astutil.source(func.data, _unwrap(a)).strip() != var:
                    continue
                pv = params[i]
                ct = self._cast_struct_type_in(fi, pv, fi.node)
                if ct:
                    found.add(ct)
                for nd in astutil.walk(fi.node):
                    if nd.type not in ("assignment_expression", "init_declarator"):
                        continue
                    lf = "left" if nd.type == "assignment_expression" else "declarator"
                    vf = "right" if nd.type == "assignment_expression" else "value"
                    ln, rn = nd.child_by_field_name(lf), nd.child_by_field_name(vf)
                    if ln is None or rn is None:
                        continue
                    if astutil.source(fi.data, _unwrap(rn)).strip() != pv:
                        continue
                    lid = self._decl_ident(ln) if ln.type != "identifier" else ln
                    if lid is None or lid.type != "identifier":
                        continue
                    dt = self._decl_type(fi, astutil.source(fi.data, lid), None)
                    if dt and self.T.resolve_var_type(dt, self.macros):
                        found.add(dt)
                if not found:
                    deeper = self._callee_struct_type(index, fi, pv, depth - 1)
                    if deeper:
                        found.add(deeper)
        if len(found) == 1:
            return next(iter(found))
        return None

    def _input_length(self, pf, handler_name, inp, uses_scope, retr=None):
        """이 case 의 입력 버퍼 실제 길이를 뜻하는 변수/식과 그 하한을 식별한다."""
        info = {"vars": [], "exprs": [], "min_expr": None, "sources": [],
                "min_guarded": False, "bits": None, "out_vars": [], "out_exprs": []}
        lv = inp.get("length_var")
        if lv and IDENT_RE.match(lv) and lv not in _NULLISH:
            info["vars"].append(lv)
            info["sources"].append("wdf-retrieve-out")
        for r in (retr or []):
            rv = r.get("length_var")
            if not rv or not IDENT_RE.match(rv) or rv in _NULLISH:
                continue
            if r.get("direction") == "output":
                info["out_vars"].append(rv)
            elif rv not in info["vars"]:
                info["vars"].append(rv)
        if inp.get("min_length_expr"):
            info["min_expr"] = inp["min_length_expr"]
        if pf.name == handler_name:
            params = list(pf.params or [])
            if len(params) == 5 and params[3] and IDENT_RE.match(params[3]):
                info["vars"].append(params[3])
                info["sources"].append("wdf-handler-param")
            if len(params) == 5 and params[2] and IDENT_RE.match(params[2]):
                info["out_vars"].append(params[2])
        else:
            self._bind_len_params_from_handler(info, pf, handler_name)
        txt = astutil.source(pf.data, pf.node)
        if _WDM_LENEXPR.search(txt):
            info["sources"].append("wdm-irp-stack")
            for node in astutil.walk(pf.node):
                if node.type in ("field_expression",) and _WDM_LENEXPR.search(
                        astutil.source(pf.data, node)) and _is_maximal(node):
                    info["exprs"].append(" ".join(astutil.source(pf.data, node).split()))
                if node.type in ("assignment_expression", "init_declarator"):
                    _lf = "left" if node.type == "assignment_expression" else "declarator"
                    _vf = "right" if node.type == "assignment_expression" else "value"
                    _l, _r = node.child_by_field_name(_lf), node.child_by_field_name(_vf)
                    if (_l is not None and _r is not None and _l.type == "identifier"
                            and _WDM_LENEXPR.search(astutil.source(pf.data, _r))):
                        info["vars"].append(astutil.source(pf.data, _l))
        for node in astutil.walk(pf.node):
            if node.type not in ("assignment_expression", "init_declarator"):
                continue
            _lf = "left" if node.type == "assignment_expression" else "declarator"
            _vf = "right" if node.type == "assignment_expression" else "value"
            _l, _r = _peel_parens(node.child_by_field_name(_lf)), node.child_by_field_name(_vf)
            _r = _unwrap(_r) if _r is not None else None
            if (_l is not None and _r is not None and _l.type == "identifier"
                    and _r.type == "call_expression"
                    and self._helper_kind(astutil.call_name(pf.data, _r) or "") == "length"):
                info["vars"].append(astutil.source(pf.data, _l))
                if "helper-length" not in info["sources"]:
                    info["sources"].append("helper-length")
        for node in astutil.walk(pf.node):
            if node.type == "field_expression" and _WDM_OUTLENEXPR.search(
                    astutil.source(pf.data, node)) and _is_maximal(node):
                info["out_exprs"].append(" ".join(astutil.source(pf.data, node).split()))
            if node.type in ("assignment_expression", "init_declarator"):
                _lf = "left" if node.type == "assignment_expression" else "declarator"
                _vf = "right" if node.type == "assignment_expression" else "value"
                _l, _r = node.child_by_field_name(_lf), node.child_by_field_name(_vf)
                if (_l is not None and _r is not None and _l.type == "identifier"
                        and _WDM_OUTLENEXPR.search(astutil.source(pf.data, _r))):
                    info["out_vars"].append(astutil.source(pf.data, _l))
        for k in ("vars", "exprs", "out_vars", "out_exprs"):
            info[k] = list(dict.fromkeys(info[k]))
        for v in info["vars"]:
            t = self._decl_type(pf, v, uses_scope)
            sc = self.T._scalar(t) if t else None
            if sc:
                info["bits"] = sc[0]
                break
        if info["bits"] is None:
            info["bits"] = 32 if "wdm-irp-stack" in info["sources"] else 64
        return info

    def _wdm_length_in(self, fi):
        """한 함수 안의 WDM 입력 길이 식과 그것을 받는 변수. (exprs, vars)"""
        exprs, vars_ = [], []
        txt = astutil.source(fi.data, fi.node)
        if not _WDM_LENEXPR.search(txt):
            return exprs, vars_
        for node in astutil.walk(fi.node):
            if node.type == "field_expression" and _is_maximal(node) and \
                    _WDM_LENEXPR.search(astutil.source(fi.data, node)):
                exprs.append(" ".join(astutil.source(fi.data, node).split()))
            if node.type in ("assignment_expression", "init_declarator"):
                _lf = "left" if node.type == "assignment_expression" else "declarator"
                _vf = "right" if node.type == "assignment_expression" else "value"
                _l, _r = node.child_by_field_name(_lf), node.child_by_field_name(_vf)
                if (_l is not None and _r is not None and _l.type == "identifier"
                        and _WDM_LENEXPR.search(astutil.source(fi.data, _r))):
                    vars_.append(astutil.source(fi.data, _l))
        return exprs, vars_

    _CONST_WORDS = {"TRUE": 1, "FALSE": 0, "true": 1, "false": 0}

    def _const_of(self, text):
        """식이 컴파일 타임 상수면 정수로, 아니면 None."""
        t = (text or "").strip()
        if t in self._CONST_WORDS:
            return self._CONST_WORDS[t]
        return eval_const(t, self.macros)

    def _decide_cond(self, text, binds):
        """상수 바인딩으로 조건이 결정되는가. True/False, 결정 못 하면 None."""
        t = (text or "").strip()
        while t.startswith("(") and t.endswith(")"):
            t = t[1:-1].strip()
        neg = False
        while t.startswith("!"):
            neg, t = not neg, t[1:].strip()
            while t.startswith("(") and t.endswith(")"):
                t = t[1:-1].strip()
        if IDENT_RE.match(t):
            if t not in binds:
                return None
            val = bool(binds[t])
            return (not val) if neg else val
        m = re.match(r"^([A-Za-z_]\w*)\s*(==|!=)\s*(.+)$", t)
        if m and m.group(1) in binds:
            rhs = self._const_of(m.group(3))
            if rhs is None:
                return None
            eq = binds[m.group(1)] == rhs
            val = eq if m.group(2) == "==" else (not eq)
            return (not val) if neg else val
        return None

    _CODE_CMP = re.compile(r"^\s*([A-Za-z_]\w*)\s*(==|!=)\s*([A-Za-z_]\w*)\s*$")

    def _code_vars_in(self, pf):
        """이 함수에서 IRP 의 IOCTL 코드 필드를 그대로 받는 지역 변수들."""
        out = set()
        for nd in astutil.walk(pf.node):
            if nd.type not in ("assignment_expression", "init_declarator"):
                continue
            lf = "left" if nd.type == "assignment_expression" else "declarator"
            vf = "right" if nd.type == "assignment_expression" else "value"
            ln, rn = nd.child_by_field_name(lf), nd.child_by_field_name(vf)
            if ln is None or rn is None:
                continue
            ln = self._decl_ident(ln) if ln.type != "identifier" else ln
            if ln is None or ln.type != "identifier":
                continue
            rtxt = " ".join(astutil.source(pf.data, rn).split())
            if driverside._CODE_FIELD.search(rtxt) and "Parameters" in rtxt:
                out.add(astutil.source(pf.data, ln))
        return out

    def _decide_code_cond(self, data, cond, codes, mine, sibling_vals, sibling_names, my_name):
        """조건이 IOCTL 코드 값으로 결정되는가. True/False, 못 하면 None."""
        t = " ".join(astutil.source(data, cond).split())
        while t.startswith("(") and t.endswith(")"):
            t = t[1:-1].strip()
        neg = False
        while t.startswith("!"):
            neg, t = not neg, t[1:].strip()
            while t.startswith("(") and t.endswith(")"):
                t = t[1:-1].strip()
        m = self._CODE_CMP.match(t)
        if not m:
            return None
        a, op, b = m.group(1), m.group(2), m.group(3)
        if a in codes and b not in codes:
            lbl = b
        elif b in codes and a not in codes:
            lbl = a
        else:
            return None
        if lbl not in sibling_names:
            return None
        ov = eval_const(lbl, self.macros)
        if ov is not None and mine is not None:
            eq = (ov & 0xFFFFFFFF) == (mine & 0xFFFFFFFF)
        else:
            eq = (lbl == my_name)
        val = eq if op == "==" else (not eq)
        return (not val) if neg else val

    def _prune_code_branches(self, pf, case, all_cases):
        """처리 함수 안에서 IOCTL 코드 값으로 결정되는 분기를 제외한다."""
        my_name = case.get("name") or ""
        mine = (case.get("ioctl") or {}).get("value")
        if mine is None:
            mine = eval_const(my_name, self.macros)
        sibs, sib_names = set(), set()
        for c in all_cases or []:
            nm = c.get("name") or ""
            if nm:
                sib_names.add(nm)
            v = (c.get("ioctl") or {}).get("value")
            if v is None:
                v = eval_const(nm, self.macros)
            if v is not None:
                sibs.add(v & 0xFFFFFFFF)
        if len(sib_names) < 2 or my_name not in sib_names:
            return
        codes = self._code_vars_in(pf)
        excl = []
        for nd in astutil.walk(pf.node):
            if nd.type != "if_statement":
                continue
            cond = nd.child_by_field_name("condition")
            if cond is None:
                continue
            got = self._decide_code_cond(pf.data, cond, codes, mine, sibs,
                                         sib_names, my_name)
            if got is None:
                continue
            drop = nd.child_by_field_name("alternative" if got else "consequence")
            keep = nd.child_by_field_name("consequence" if got else "alternative")
            if drop is not None:
                excl.append((drop.start_byte, drop.end_byte))
                if keep is not None:
                    self._code_taken.append((nd, keep, _nk(pf.node)))
        excl += self._prune_code_switches(pf, codes, mine, sibs, sib_names, my_name)
        if excl:
            self._param_exclude = list(self._param_exclude) + excl
            self._pf_name = pf.name
            self._code_pruned = len(excl)

    def _prune_code_switches(self, pf, codes, mine, sibs, sib_names, my_name):
        """처리 함수 안의 IOCTL 코드로 다시 분기하는 `switch` 에서 이 case 가 타지 않는"""
        out = []
        for sw in astutil.walk(pf.node):
            if sw.type != "switch_statement":
                continue
            cond = sw.child_by_field_name("condition")
            body = sw.child_by_field_name("body")
            if cond is None or body is None:
                continue
            ct = " ".join(astutil.source(pf.data, cond).split()).strip("() ")
            if not (ct in codes or (driverside._CODE_FIELD.search(ct) and "Parameters" in ct
                                    and re.fullmatch(r"[\w\s.\->\[\]()]+", ct))):
                continue
            cases = [c for c in body.named_children if c.type == "case_statement"]
            if not cases:
                continue
            mine_nodes, default, ok = [], None, True
            for c in cases:
                val = c.child_by_field_name("value")
                if val is None:
                    default = c
                    continue
                lbl = " ".join(astutil.source(pf.data, val).split())
                ov = eval_const(lbl, self.macros)
                if ov is not None and mine is not None:
                    hit = (ov & 0xFFFFFFFF) == (mine & 0xFFFFFFFF)
                elif lbl in sib_names:
                    hit = (lbl == my_name)
                else:
                    ok = False
                    break
                if hit:
                    mine_nodes.append(c)
            if not ok:
                continue
            keep_from = mine_nodes or ([default] if default is not None else [])
            kept = []
            for c in keep_from:
                b = _fallthrough_body(c)
                kept.append((c.start_byte, b.end_byte))
            for c in cases:
                if any(a <= c.start_byte < b for a, b in kept):
                    continue
                out.append((c.start_byte, c.end_byte))
        return out

    def _bind_const_args(self, handler, call_node, pf):
        """디스패처가 상수로 고정한 인자를 콜리 매개변수에 묶고, 이 case 가 타지 않는"""
        params = list(pf.params or [])
        if not params:
            return
        args = astutil.arguments(call_node)
        binds = {}
        for i, a in enumerate(args):
            if i >= len(params) or not params[i] or not IDENT_RE.match(params[i]):
                continue
            v = self._const_of(astutil.source(handler.data, a))
            if v is not None:
                binds[params[i]] = v
        if not binds:
            return
        excl = []
        for nd in astutil.walk(pf.node):
            if nd.type != "if_statement":
                continue
            cond = nd.child_by_field_name("condition")
            if cond is None:
                continue
            got = self._decide_cond(astutil.source(pf.data, cond), binds)
            if got is None:
                continue
            drop = nd.child_by_field_name("alternative" if got else "consequence")
            if drop is not None:
                excl.append((drop.start_byte, drop.end_byte))
        self._param_binds = binds
        if excl:
            self._param_exclude = excl
            self._pf_name = pf.name

    def _bind_len_params_from_handler(self, info, pf, handler_name):
        """디스패처 → 처리 함수 호출에서 길이 인자를 받는 콜리 매개변수를 길이 기호로 등록."""
        h = self.driver.funcs.get(handler_name)
        if h is None:
            return
        hp = list(h.params or [])
        if len(hp) != 5:
            return
        in_name, out_name = hp[3], hp[2]
        cp = list(pf.params or [])
        if not cp:
            return
        for node in astutil.walk(h.node):
            if node.type != "call_expression":
                continue
            if astutil.call_name(h.data, node) != pf.name:
                continue
            args = astutil.arguments(node)
            for i, a in enumerate(args):
                if i >= len(cp) or not cp[i] or not IDENT_RE.match(cp[i]):
                    continue
                atxt = astutil.source(h.data, a).strip()
                if in_name and atxt == in_name and cp[i] not in info["vars"]:
                    info["vars"].append(cp[i])
                    info["sources"].append("wdf-handler-param-passed")
                elif out_name and atxt == out_name and cp[i] not in info["out_vars"]:
                    info["out_vars"].append(cp[i])

    def _extend_length_interproc(self, index, lin, reached):
        """처리 함수에 길이 식이 없으면 taint 가 도달한 함수들에서 찾는다."""
        added = []
        for nm in reached:
            fi = index.funcs.get(nm)
            if fi is None:
                continue
            ex, vs = self._wdm_length_in(fi)
            for e in ex:
                if e not in lin["exprs"]:
                    lin["exprs"].append(e); added.append((nm, e))
            for v in vs:
                if v not in lin["vars"]:
                    lin["vars"].append(v); added.append((nm, v))
        if added:
            lin["sources"].append("wdm-irp-stack(interproc)")
            lin["interproc_length"] = [{"function": f, "token": t} for f, t in added]
            if not lin.get("bits"):
                lin["bits"] = 32
        return bool(added)

    def _status_guard_dominates(self, pf, retr_node, uses):
        """retrieve 실패를 걸러내는 가드가 모든 사용 지점을 지배하는가."""
        if retr_node is None or not uses:
            return False
        st = None
        pnode = retr_node
        while pnode is not None and pnode.type not in ("assignment_expression", "init_declarator"):
            pnode = pnode.parent
        if pnode is not None:
            lf = "left" if pnode.type == "assignment_expression" else "declarator"
            ln = pnode.child_by_field_name(lf)
            if ln is not None and ln.type == "identifier":
                st = astutil.source(pf.data, ln)
        if not st:
            return False
        for node in astutil.walk(pf.node):
            if node.type != "if_statement":
                continue
            cond = node.child_by_field_name("condition")
            if cond is None or st not in astutil.source(pf.data, cond):
                continue
            eff = self._effect(pf.data, node)
            if eff["type"] == "reject":
                if all(ast_dominates(node, u, pf.node) for u in uses):
                    return True
            pol = _status_polarity(astutil.source(pf.data, cond), st)
            if pol is None:
                continue
            ok_branch = (node.child_by_field_name("alternative") if pol
                         else node.child_by_field_name("consequence"))
            if ok_branch is not None and all(_under(u, ok_branch) for u in uses):
                return True
        return False

    def _excluded(self, node, func=None):
        """다른 case 본문 안의 retrieve 인가(공유 retrieve 판정 시 제외)."""
        if any(a <= node.start_byte < b for a, b in (self._case_exclude or [])):
            return True
        if func is not None and self._param_exclude and func.name == self._pf_name:
            return any(a <= node.start_byte < b for a, b in self._param_exclude)
        return False

    def _retrieves(self, func, scope=None):
        out = []
        for node in astutil.walk(scope if scope is not None else func.node):
            if scope is None and self._excluded(node, func):
                continue
            if node.type == "call_expression":
                fn = astutil.call_name(func.data, node)
                if fn in _RETRIEVE:
                    bi, li, oi, direction = _RETRIEVE[fn]
                    args = astutil.arguments(node)
                    if len(args) > max(bi, li):
                        out.append({
                            "api": fn, "direction": direction,
                            "buffer_var": astutil.strip_amp(astutil.source(func.data, args[bi])),
                            "min_length_expr": astutil.source(func.data, args[li]),
                            "length_var": (_out_len_var(astutil.source(func.data, args[oi]))
                                           if len(args) > oi else None),
                            "node": node,
                            "line": astutil.line_of(node)})
        return out + self._mem_retrieves(func, scope) + self._wdm_retrieves(func, scope)

    def taint(self, index, func, roots, struct_name, depth, visited, result, env=None, froots=None,
              scope=None, sal=None, off=None):
        env = dict(env or {})
        froots = dict(froots or {})
        sal = dict(sal or {})
        off = set(off or ())
        key = (func.file, func.start, tuple(sorted(env.items())),
               tuple(sorted((b, pre, tuple(t)) for (b, pre), t in froots.items())),
               tuple(sorted((k, tuple(v)) for k, v in sal.items())))
        if depth > MAX_DEPTH or key in visited:
            return
        visited = visited | {key}
        data = func.data
        troot = scope if scope is not None else func.node
        _excl_on = bool(self._case_exclude) and func.name == self._handler_name
        _pexcl = (self._param_exclude
                  if (self._param_exclude and func.name == self._pf_name) else [])
        skip = (lambda nd: (_excl_on and self._excluded(nd))
                or any(a <= nd.start_byte < b for a, b in _pexcl)
                or _under_sizeof(nd, troot))
        off |= _self_advancing(func.data, func.node,
                               set(roots or {}) | {b for (b, _pre) in froots}, skip)
        froot = func.node
        scalars = {}
        scalars_multi = {}
        write_src = {}

        for _p, _fl in sal.items():
            scalars[_p] = {"fields": set(_fl), "expr": _fl[0] if len(_fl) == 1 else "",
                           "line": 0, "via": "scalar-arg", "via_expr": _p}

        if self._value_alias and func.name == self._len_func:
            _va, _vf = self._value_alias
            scalars[_va] = {"fields": {_vf}, "expr": _vf, "line": 0,
                            "via": "scalar-input", "via_expr": "*" + _va}

        _len_here = self._len_vars if func.name in self._len_funcs else set()
        _lexpr_here = self._len_exprs if func.name in self._len_funcs else set()
        _out_here = self._out_vars if func.name in self._len_funcs else set()
        _oexpr_here = self._out_exprs if func.name in self._len_funcs else set()

        def fields_in(node):
            """식 node 안에서 taint 필드 접근(최대 접근) + 스칼라 별칭 참조 → canonical 집합."""
            found = set()
            for n in astutil.walk(node):
                if n.type in ("field_expression", "subscript_expression"):
                    if not _is_maximal(n):
                        continue
                    _ntxt = " ".join(astutil.source(data, n).split())
                    if _lexpr_here and _ntxt in _lexpr_here:
                        found.add(LEN_TOKEN)
                        continue
                    if _oexpr_here and _ntxt in _oexpr_here:
                        found.add(OUTLEN_TOKEN)
                        continue
                    b, comps = decompose(data, n)
                    rp = resolve_root(roots, froots, b, comps) if comps else None
                    if rp is not None:
                        found.add(canon(rp, self.consts, env))
                elif n.type == "identifier":
                    nm = astutil.source(data, n)
                    if nm in _len_here and nm not in scalars and nm not in scalars_multi:
                        found.add(LEN_TOKEN)
                    if nm in _out_here and nm not in scalars and nm not in scalars_multi:
                        found.add(OUTLEN_TOKEN)
                    if nm in scalars:
                        found |= scalars[nm]["fields"]
                    elif nm in scalars_multi:
                        hit = reaching_def([(fl, nd) for fl, _e, nd in scalars_multi[nm]],
                                           n, func.node)
                        if hit is not None:
                            found |= hit[0]
            return found

        assign_n, fassign_n = {}, {}

        defs_all = {}
        for node in astutil.walk(troot):
            if skip(node):
                continue
            if node.type in ("assignment_expression", "init_declarator"):
                _lf = "left" if node.type == "assignment_expression" else "declarator"
                _ln = _peel_parens(node.child_by_field_name(_lf))
                if _ln is None:
                    continue
                if _ln.type == "identifier":
                    _nm = astutil.source(data, _ln)
                    assign_n[_nm] = assign_n.get(_nm, 0) + 1

                    defs_all.setdefault(_nm, []).append(node)
                elif _ln.type in ("field_expression", "subscript_expression"):
                    _b, _c = decompose(data, _ln)
                    if _b and _c:
                        _k = (_b, _norm_comps(_c))
                        fassign_n[_k] = fassign_n.get(_k, 0) + 1
            elif node.type == "call_expression":
                _fn = node.child_by_field_name("function")
                _cal = astutil.source(data, _fn) if _fn is not None else ""
                _ap = (macro_assigned_params(self.macros, _cal)
                       if _fn is not None and _fn.type == "identifier" else set())
                for _j, _a in enumerate(astutil.arguments(node)):
                    _t = astutil.source(data, _a).strip()
                    _id = None
                    if _t.startswith("&"):
                        _id = astutil.strip_amp(_t)
                    elif _j in _ap:
                        _u = _unwrap(_a)
                        if _u is not None and _u.type == "identifier":
                            _id = astutil.source(data, _u)
                    if _id and IDENT_RE.match(_id):
                        assign_n[_id] = assign_n.get(_id, 0) + 1

                        defs_all.setdefault(_id, []).append(node)

        def _is_len_def(_lv, _d):
            if _d.type == "call_expression":
                _cn = astutil.call_name(data, _d) or ""
                if _cn in _RETRIEVE:
                    _bi, _li, _oi, _dir = _RETRIEVE[_cn]
                elif _cn == _MEM_GETBUF:
                    _oi, _dir = 1, "input"
                else:
                    return False
                _as = astutil.arguments(_d)
                return _dir == "input" and len(_as) > _oi and \
                    _out_len_var(astutil.source(data, _as[_oi])) == _lv
            if _d.type not in ("init_declarator", "assignment_expression"):
                return False
            _rv = _d.child_by_field_name("value" if _d.type == "init_declarator" else "right")
            _u = _unwrap(_rv) if _rv is not None else None
            if _u is None:
                return False
            if _u.type == "call_expression":
                return self._helper_kind(astutil.call_name(data, _u) or "") == "length"
            _tx = " ".join(astutil.source(data, _u).split())
            _m = _WDM_LENEXPR.search(_tx)
            return _u.type == "field_expression" and _m is not None and _m.end() == len(_tx)

        for _lv in _len_here:
            _ds = defs_all.get(_lv, [])
            _lens = [d for d in _ds if _is_len_def(_lv, d)]
            if len(_lens) == len(_ds):
                continue
            assign_n[_lv] = max(assign_n.get(_lv, 0), 2)
            for _d in _lens:
                scalars_multi.setdefault(_lv, []).append(({LEN_TOKEN}, LEN_TOKEN, _d))

        def ctx_aliases():
            """이 호출 문맥의 스칼라 별칭 {변수: 식}."""
            return {v: i["expr"] for v, i in scalars.items() if i.get("expr")}

        def binds_at(node):
            """이 지점에 도달하는 정의의 식을 {변수: 식} 으로 (흐름 민감 보조 정보)."""
            out = {}
            for _n in astutil.walk(node):
                if _n.type != "identifier":
                    continue
                _nm = astutil.source(data, _n)
                if _nm not in scalars_multi:
                    continue
                _known = [(e, nd) for _f, e, nd in scalars_multi[_nm]]
                _seen = {_nk(nd) for _e, nd in _known}
                _cand = _known + [(None, nd) for nd in defs_all.get(_nm, [])
                                  if _nk(nd) not in _seen]
                _hit = reaching_def(_cand, _n, func.node)
                if _hit is not None and _hit[0]:
                    out[_nm] = _hit[0]
                elif _nm in _len_here:
                    out[_nm] = AMBIG_LEN
            return out

        _bdn = getattr(self, "_buf_def_node", None)
        _bvar = getattr(self, "_base_var", None)
        _bfn = getattr(self, "_len_func", None)

        def root_def(node, base):
            """입력 버퍼 루트 변수를 통한 접근에서, 그 지점의 변수가 아직 입력 버퍼인가."""
            if (_bdn is None or base != _bvar or func.name != _bfn
                    or not (func.node.start_byte <= _bdn.start_byte < func.node.end_byte)):
                return "input"
            _rn = [_bdn] + list(getattr(self, "_retr_nodes", None) or [])

            def _is_retr(d):
                return any(d.start_byte <= r.start_byte < d.end_byte
                           or r.start_byte <= d.start_byte < r.end_byte for r in _rn if r is not None)
            others = [d for d in defs_all.get(base, [])
                      if not _is_retr(d) and not _is_null_def(data, d)]
            if not others:
                return "input"
            hit = reaching_def([("input", _bdn)] + [(None, d) for d in others], node, func.node)
            if hit is None:
                return "ambiguous"
            return "input" if hit[0] == "input" else "other"

        for node in astutil.walk(troot):
            if skip(node):
                continue
            if node.type not in ("assignment_expression", "init_declarator"):
                continue
            lf = "left" if node.type == "assignment_expression" else "declarator"
            vf = "right" if node.type == "assignment_expression" else "value"
            lnode, rnode = _peel_parens(node.child_by_field_name(lf)), node.child_by_field_name(vf)
            if lnode is None or rnode is None or lnode.type != "identifier":
                continue
            r0 = _unwrap(rnode)
            if self._cast_call(data, r0) is not None:
                r0 = None
            if r0 is not None and r0.type == "call_expression":
                vname = astutil.source(data, lnode)
                cpath, info = self._return_alias_path(index, data, roots, r0, env, froots)
                rec = {"function": func.name, "var": vname, "line": astutil.line_of(node),
                       "call": " ".join(astutil.source(data, r0).split())}
                if cpath and assign_n.get(vname, 0) != 1:
                    rec.update({"status": "unresolved",
                                "reason": f"{vname} 이 함수 내 {assign_n.get(vname, 0)}회 대입 → 모호(미귀속)"})
                    result.setdefault("return_flows", []).append(rec)
                    continue
                if cpath:
                    base = self._base_var or next((k for k, v in roots.items() if not v), None)
                    scalars[vname] = {"fields": {cpath},
                                      "expr": f"{base}->{cpath}" if base else cpath,
                                      "line": astutil.line_of(node),
                                      "via": "return" if info == "exact" else "return-or-sentinel",
                                      "via_expr": rec["call"]}
                    rec.update({"status": "resolved", "field": cpath, "equality": info})
                else:
                    rec.update({"status": "unresolved", "reason": info})
                result.setdefault("return_flows", []).append(rec)
                continue
            if any(n.type == "call_expression" and self._cast_call(data, n) is None
                   for n in astutil.walk(rnode)):
                _lv0 = astutil.source(data, lnode)
                if assign_n.get(_lv0, 0) > 1 and IDENT_RE.match(_lv0 or ""):
                    scalars_multi.setdefault(_lv0, []).append((set(), "", node))
                continue
            flds = fields_in(rnode)
            _lv = astutil.source(data, lnode)
            if flds and assign_n.get(_lv, 0) == 1:
                scalars[_lv] = {"fields": set(flds),
                                "expr": astutil.source(data, rnode),
                                "line": astutil.line_of(node)}
            elif assign_n.get(_lv, 0) > 1 and IDENT_RE.match(_lv or ""):
                scalars_multi.setdefault(_lv, []).append(
                    (set(flds), astutil.source(data, rnode), node))

        for _v, _info in scalars.items():
            _rec = {"function": func.name, "var": _v,
                    "expr": _info["expr"], "fields": sorted(_info["fields"])}
            if _info.get("via"):
                _rec["via"] = _info["via"]
                _rec["via_expr"] = _info["via_expr"]
            result["scalar_aliases"].append(_rec)

        for node in astutil.walk(troot):
            if skip(node):
                continue
            if node.type not in ("assignment_expression", "init_declarator"):
                continue
            lf = "left" if node.type == "assignment_expression" else "declarator"
            vf = "right" if node.type == "assignment_expression" else "value"
            lnode, rnode = _peel_parens(node.child_by_field_name(lf)), node.child_by_field_name(vf)
            if lnode is None or rnode is None or lnode.type != "identifier":
                continue
            r = _unwrap(rnode)
            inner, took_addr = r, False
            if r is not None and r.type == "pointer_expression":  # &expr
                inner = r.named_children[-1] if r.named_children else None
                took_addr = True
            b, comps = decompose(data, inner) if inner else (None, None)
            vname = astutil.source(data, lnode)
            multi_v = assign_n.get(vname, 0) != 1
            if not multi_v and b is not None and not comps and not took_addr:
                for (fb, pre), tgt in list(froots.items()):
                    if fb == b:
                        froots[(vname, pre)] = list(tgt)
            if b is None and inner is not None and inner.type == "binary_expression":
                _opn = inner.child_by_field_name("operator")
                if (astutil.source(data, _opn) if _opn is not None else "") == "+":
                    _l, _r = inner.child_by_field_name("left"), inner.child_by_field_name("right")
                    for _side, _other in ((_l, _r), (_r, _l)):
                        if _side is None or _other is None:
                            continue
                        _sb, _sc = decompose(data, _unwrap(_side))
                        if _sb is None:
                            continue
                        _sp = resolve_root(roots, froots, _sb, _sc)
                        if _sp is None:
                            continue
                        _np = self._subst_env(_sp, env)
                        _pt = self.T.field_type(struct_name, _np, self.consts)
                        if _pt and _pt.get("bits"):
                            continue
                        _agree = True
                        for _nd in astutil.walk(troot):
                            if _nd.type not in ("assignment_expression", "init_declarator"):
                                continue
                            _lf2 = "left" if _nd.type == "assignment_expression" else "declarator"
                            _vf2 = "right" if _nd.type == "assignment_expression" else "value"
                            _l2 = _nd.child_by_field_name(_lf2)
                            _r2 = _nd.child_by_field_name(_vf2)
                            if (_l2 is None or _l2.type != "identifier"
                                    or astutil.source(data, _l2) != vname):
                                continue
                            if _r2 is None:
                                _agree = False
                                break
                            if re.fullmatch(r"\(?\s*(?:\(\s*[A-Za-z_]\w*\s*\**\s*\)\s*)?"
                                            r"(?:NULL|0)\s*\)?",
                                            astutil.source(data, _r2).strip()):
                                continue
                            _i2 = _unwrap(_r2)
                            _hit2 = False
                            if _i2 is not None and _i2.type == "binary_expression":
                                _o2 = _i2.child_by_field_name("operator")
                                if (astutil.source(data, _o2) if _o2 is not None else "") == "+":
                                    for _s2 in (_i2.child_by_field_name("left"),
                                                _i2.child_by_field_name("right")):
                                        if _s2 is None:
                                            continue
                                        _b2, _c2 = decompose(data, _unwrap(_s2))
                                        if (_b2 is not None
                                                and resolve_root(roots, froots, _b2, _c2) == _sp):
                                            _hit2 = True
                                            break
                            if not _hit2 and _i2 is not None:
                                _b3, _c3 = decompose(data, _i2)
                                _hit2 = (_b3 is not None
                                         and resolve_root(roots, froots, _b3, _c3) == _sp)
                            if not _hit2:
                                _agree = False
                                break
                        if not multi_v or _agree:
                            roots[vname] = _np
                            off.add(vname)
                        result.setdefault("pointer_aliases", []).append({
                            "function": func.name, "var": vname, "kind": "ptr-offset",
                            "path": canon(_np, self.consts, env) or "(whole)",
                            "path_components": [[k, v] for k, v in _np],
                            "offset_expr": " ".join(astutil.source(data, _other).split()),
                            "expr": " ".join(astutil.source(data, rnode).split()),
                            "line": astutil.line_of(node),
                            "certain": bool(not multi_v or _agree),
                            **({"all_defs_agree": True} if (multi_v and _agree) else {}),
                            "note": "오프셋 미모델링 → 이 경로의 의무는 UNSAT 근거로 쓰지 않음"})
                        break
            bp = resolve_root(roots, froots, b, comps)
            if bp is not None:
                newpath = self._subst_env(bp, env)
                if took_addr and not comps:
                    if not multi_v:
                        froots[(vname, (("deref", ""),))] = newpath
                elif not multi_v:
                    roots[vname] = newpath
                kind = ("indirect-1" if (took_addr and not comps)
                        else "address-of" if took_addr
                        else "ptr-copy" if not comps else "value-copy")
                multi = multi_v
                certain = (kind != "value-copy") and not multi
                rec = {"function": func.name, "var": vname, "kind": kind,
                       "path": canon(newpath, self.consts, env) or "(whole)",
                       "path_components": [[k, v] for k, v in newpath],
                       **({"prefix_components": [["deref", ""]], "prefix": "(*)"}
                          if kind == "indirect-1" else {}),
                       "expr": " ".join(astutil.source(data, rnode).split()),
                       "line": astutil.line_of(node), "certain": certain}
                if not certain:
                    rec["reason"] = (f"{vname} 이 함수 내 {assign_n.get(vname, 0)}회 대입 → 모호"
                                     if multi else "스칼라 값 복사(포인터 별칭 아님)") + " → Safety 미사용"
                result.setdefault("pointer_aliases", []).append(rec)

        for node in astutil.walk(troot):
            if skip(node):
                continue
            if node.type not in ("assignment_expression", "init_declarator"):
                continue
            lf = "left" if node.type == "assignment_expression" else "declarator"
            vf = "right" if node.type == "assignment_expression" else "value"
            lnode, rnode = node.child_by_field_name(lf), node.child_by_field_name(vf)
            if lnode is None or rnode is None:
                continue
            if lnode.type not in ("field_expression", "subscript_expression"):
                continue
            lb, lc = decompose(data, lnode)
            if not lb or not lc:
                continue
            r = _unwrap(rnode)
            inner, took_addr = r, False
            if (r is not None and r.type == "pointer_expression"
                    and astutil.source(data, r).lstrip().startswith("&")):
                inner = r.named_children[-1] if r.named_children else None
                took_addr = True
            rb, rcomps = decompose(data, inner) if inner else (None, None)
            tgt = resolve_root(roots, froots, rb, rcomps) if rb else None
            if tgt is None:
                continue
            if not took_addr and rcomps:
                continue
            _rft = self.T.field_type(struct_name, tgt, self.consts)
            if not took_addr and _rft and _rft.get("bits"):
                continue
            prefix = _norm_comps(self._subst_env(lc, env))
            key = (lb, prefix)
            idx_ok = all(eval_const(v, self.consts) is not None for k, v in prefix if k == "index")
            _cloops = [x for x in _chain(node, froot)
                       if x.type in ("for_statement", "while_statement", "do_statement")]
            cont_ok = not any(
                d.start_byte > node.start_byte
                or any(lp.start_byte <= d.start_byte < lp.end_byte for lp in _cloops)
                for d in defs_all.get(lb, []))
            once = fassign_n.get(key, 0) == 1
            certain = bool(once and cont_ok and idx_ok)
            rec = {"function": func.name, "var": lb, "kind": "field-store",
                   "prefix": canon(list(prefix), self.consts, env),
                   "prefix_components": [[k, v] for k, v in prefix],
                   "path": canon(self._subst_env(tgt, env), self.consts, env) or "(whole)",
                   "path_components": [[k, v] for k, v in self._subst_env(tgt, env)],
                   "expr": " ".join(astutil.source(data, node).split())[:120],
                   "line": astutil.line_of(node), "certain": certain}
            if certain:
                froots[key] = self._subst_env(tgt, env)
            else:
                why = []
                if not once:
                    why.append(f"같은 필드가 {fassign_n.get(key, 0)}회 대입")
                if not cont_ok:
                    why.append(f"컨테이너 {lb} 재대입 {assign_n.get(lb, 0)}회")
                if not idx_ok:
                    why.append("접두사 인덱스 미해석")
                rec["reason"] = ", ".join(why) + " → 모호(미귀속)"
            result.setdefault("pointer_aliases", []).append(rec)

        for node in astutil.walk(troot):
            if skip(node):
                continue
            if node.type == "pointer_expression":
                if not astutil.source(data, node).lstrip().startswith("*"):
                    continue
            elif node.type not in ("field_expression", "subscript_expression"):
                continue
            if node.type != "pointer_expression" and not _is_maximal(node):
                continue  # 더 큰 접근의 일부
            b, comps = decompose(data, node)
            full = resolve_root(roots, froots, b, comps) if comps else None
            if not full:
                continue
            _rd = root_def(node, b)
            if _rd == "other":
                continue
            cpath = canon(full, self.consts, env)
            ftype = self.T.field_type(struct_name, full, self.consts)
            write = self._write_ctx(data, node)
            _abinds = binds_at(node)
            result["accesses"].append({
                **({"root_ambiguous": True} if _rd == "ambiguous" else {}),
                "field": cpath, "access": "write" if write else "read",
                "type": ftype, "function": func.name, "file": func.file,
                "line": astutil.line_of(node), "source": astutil.source(data, node),
                "path_components": [list(c) for c in full],
                **({"enclosing_loops": _loops} if (_loops := _enclosing_loop_conds(data, node, func.node)) else {}),
                **({"enclosing_conds": _cfacts} if (_cfacts := self._cond_facts(func, data, node)) else {}),
                **({"alias_bindings": _abinds} if _abinds else {}),
                **({"ctx_aliases": _ctx} if (_ctx := ctx_aliases()) else {}),
                **({"via_ptr_offset": True} if b in off else {}),
                **({"binding": dict(env)} if env else {})})
            self._dom["accesses"].append(
                (func.name, node, func.node, result["accesses"][-1]))
            if re.search(r"\[[^\]]*[A-Za-z_][^\]]*\]$", cpath):
                self._dom["uses"].append((func.name, node, func.node))
            if write and node.parent is not None and node.parent.type == "assignment_expression":
                rbase = astutil.strip_casts(astutil.source(data, node.parent.child_by_field_name("right")) or "")
                rnode = node.parent.child_by_field_name("right")
                rb2, _ = decompose(data, _unwrap(rnode)) if rnode else (None, None)
                base_var = rb2 or rbase
                if base_var:
                    write_src.setdefault(base_var, set()).add(cpath)

        for node in astutil.walk(troot):
            if skip(node):
                continue
            if node.type != "subscript_expression":
                continue
            bnode = node.child_by_field_name("argument")
            inode = node.child_by_field_name("index")
            if bnode is None or inode is None or bnode.type != "identifier":
                continue
            bname = astutil.source(data, bnode)
            if resolve_root(roots, froots, bname, [("index", "0")]) is not None:
                continue
            iflds = fields_in(inode)
            if not iflds:
                continue
            dim, etype, edim = self._array_dim(func, bname)
            asize = None
            if not dim:
                asize = self._alloc_size(func, bname)
            _ab = binds_at(inode)
            _el = _enclosing_loop_conds(data, node, func.node)
            rec = {"array": bname, "array_size": dim, "elem_type": etype,
                   "elem_size": edim, "alloc_size_expr": asize,
                   "index_expr": " ".join(astutil.source(data, inode).split()),
                   "index_fields": sorted(iflds),
                   "access": "write" if self._write_ctx(data, node) else "read",
                   "function": func.name, "file": func.file, "line": astutil.line_of(node),
                   **({"alias_bindings": _ab} if _ab else {}),
                   **({"ctx_aliases": _ca} if (_ca := ctx_aliases()) else {}),
                   **({"enclosing_loops": _el} if _el else {}),
                   **({"enclosing_conds": _ec} if (_ec := self._cond_facts(func, data, node)) else {}),
                   **({"binding": dict(env)} if env else {})}
            _usg = {}
            for _idn in astutil.walk(inode):
                if _idn.type != "subscript_expression":
                    continue
                _ib = _idn.child_by_field_name("argument")
                if _ib is None or _ib.type != "identifier":
                    continue
                _ibn = astutil.source(data, _ib)
                _ip = resolve_root(roots, froots, _ibn, [("index", "0")])
                if _ip is None:
                    continue
                _sg = self._use_elem_signed(func, _ibn)
                if _sg is None:
                    continue
                _ic = canon(resolve_root(roots, froots, _ibn,
                                         list(decompose(data, _idn)[1] or [])),
                            self.consts, env)
                if _ic:
                    _usg[_ic] = _sg
            if _usg:
                rec["use_elem_signed"] = _usg
            result.setdefault("index_uses", []).append(rec)
            self._dom["index_uses"].append((func.name, node, func.node, rec))

        for node in astutil.walk(troot):
            if skip(node):
                continue
            if node.type != "call_expression":
                continue
            fn = astutil.call_name(data, node)
            spec = _COPY_API.get(fn)
            if spec is None:
                continue
            di, si, li = spec
            args = astutil.arguments(node)
            if len(args) <= max(di, li):
                continue
            lexpr = " ".join(astutil.source(data, args[li]).split())
            lflds = fields_in(args[li])
            if not lflds:
                continue
            _off_hit = set()

            def _describe(an):
                """인자가 가리키는 버퍼를 (종류, 이름/경로, 크기식) 으로."""
                a0 = _unwrap(an)
                if a0 is not None and a0.type == "pointer_expression" and \
                        astutil.source(data, a0).lstrip().startswith("&"):
                    a0 = a0.named_children[-1] if a0.named_children else None
                b, comps = decompose(data, a0) if a0 is not None else (None, None)
                rp = resolve_root(roots, froots, b, comps) if b else None
                if rp is not None:
                    if b in off:
                        _off_hit.add(b)
                    return ("input", canon(rp, self.consts, env), None, [list(c) for c in rp])
                nm = astutil.source(data, a0).strip() if a0 is not None else ""
                if IDENT_RE.match(nm or ""):
                    dim, et, esz = self._array_dim(func, nm)
                    if dim and esz:
                        return ("kernel-array", nm, str(dim * esz), None)
                    asz = self._alloc_size(func, nm)
                    if asz:
                        return ("kernel-alloc", nm, asz, None)
                return ("unknown", nm or astutil.source(data, an)[:40], None, None)
            dkind, dname, dsize, dpath = _describe(args[di])
            skind, sname, ssize, spath = (("none", "", None, None) if si is None
                                          else _describe(args[si]))
            rec = {"api": fn, "length_expr": lexpr, "length_fields": sorted(lflds),
                   "dst": {"kind": dkind, "name": dname, "size_expr": dsize,
                           "path_components": dpath},
                   "src": {"kind": skind, "name": sname, "size_expr": ssize,
                           "path_components": spath},
                   "function": func.name, "file": func.file, "line": astutil.line_of(node),
                   **({"alias_bindings": _cb} if (_cb := binds_at(node)) else {}),
                   **({"ctx_aliases": _cc} if (_cc := ctx_aliases()) else {}),
                   **({"enclosing_loops": _cl} if (_cl := _enclosing_loop_conds(data, node, func.node)) else {}),
                   **({"enclosing_conds": _cd} if (_cd := self._cond_facts(func, data, node)) else {}),
                   **({"via_ptr_offset": True} if _off_hit else {}),
                   **({"binding": dict(env)} if env else {})}
            result.setdefault("copy_sites", []).append(rec)
            self._dom["copies"].append((func.name, node, func.node, rec))

        for node in astutil.walk(froot):
            if node.type not in ("if_statement", "while_statement", "for_statement"):
                continue
            cond = node.child_by_field_name("condition")
            if cond is None:
                continue
            flds = fields_in(cond)
            if not flds:
                continue
            _binds = binds_at(cond)
            types = [{"field": f, **(self.T.field_type(struct_name, self._parse_path(f), self.consts) or {})}
                     for f in sorted(flds)]
            bits = [t["bits"] for t in types if t.get("bits")]
            result["constraints"].append({
                "kind": "loop" if node.type == "for_statement" else
                        ("loop" if node.type == "while_statement" else "guard"),
                "expr": self._subst_sizeof_deref(func, _subst_consts(
                    " ".join(astutil.source(data, cond).split()),
                    const_locals_at(data, func.node, cond, self.consts))),
                "fields": sorted(flds),
                "operand_types": types,
                "arith_bits": max([32] + bits) if bits else None,
                "signed": all(t.get("signed") for t in types) if types else None,
                "effect": self._effect(data, node),
                "function": func.name, "file": func.file, "line": astutil.line_of(node),
                "nest_depth": _nest_depth(node, func.node),
                **({"alias_bindings": _binds} if _binds else {}),
                **({"binding": dict(env)} if env else {})})
            if result["constraints"][-1]["effect"]["type"] == "reject":
                self._dom["guards"].append(
                    (result["constraints"][-1], node, func.node, func.name))

        for node in astutil.walk(froot):
            if skip(node) or node.type != "if_statement" \
                    or node.child_by_field_name("alternative") is not None:
                continue
            if _exit_kind(node.child_by_field_name("consequence")) is None:
                continue
            gcond = node.child_by_field_name("condition")
            if gcond is None:
                continue
            _eff = None
            for op in _or_operands(data, gcond):
                p = _null_test_var(data, op)
                if not p:
                    continue
                for ck in _null_encoded_conds(data, froot, node, p, defs_all.get(p, [])):
                    if not fields_in(ck):
                        continue
                    _eff = _eff or self._effect(data, node)
                    _ctx = " ".join(astutil.source(data, ck).split())
                    _ctx = _subst_consts(_ctx, const_locals_at(data, func.node, ck, self.consts))
                    _ctx = self._subst_sizeof_deref(func, _ctx)
                    _b2 = binds_at(ck)
                    rec = {"kind": "guard", "expr": _ctx, "fields": sorted(fields_in(ck)),
                           "operand_types": [], "arith_bits": None, "signed": None,
                           "effect": _eff, "function": func.name, "file": func.file,
                           "line": astutil.line_of(ck),
                           "nest_depth": _nest_depth(node, func.node),
                           "derived": f"NULL 인코딩(포인터 {p}, reject 가드 L{astutil.line_of(node)})",
                           **({"alias_bindings": _b2} if _b2 else {}),
                           **({"binding": dict(env)} if env else {})}
                    result["constraints"].append(rec)
                    self._dom["guards"].append((rec, node, func.node, func.name))

        for node in astutil.walk(froot):
            if skip(node) or node.type != "if_statement" \
                    or node.child_by_field_name("alternative") is not None:
                continue
            if _exit_kind(node.child_by_field_name("consequence")) is None:
                continue
            gcond = node.child_by_field_name("condition")
            for op in (_or_operands(data, gcond) if gcond is not None else []):
                while op is not None and op.type == "parenthesized_expression" and op.named_children:
                    op = op.named_children[0]
                if op is None or op.type != "unary_expression" or \
                        not astutil.source(data, op).lstrip().startswith("!"):
                    continue
                call = _unwrap(op.child_by_field_name("argument"))
                if call is None or call.type != "call_expression":
                    continue
                k = self._outcheck_param(astutil.call_name(data, call) or "")
                args = astutil.arguments(call)
                if k is None or len(args) <= k:
                    continue
                atx = self._subst_sizeof_deref(func, " ".join(astutil.source(data, args[k]).split()))
                rec = {"kind": "guard", "expr": f"(({atx}) > {OUTLEN_TOKEN})",
                       "fields": [OUTLEN_TOKEN], "operand_types": [], "arith_bits": None, "signed": None,
                       "effect": self._effect(data, node), "function": func.name, "file": func.file,
                       "line": astutil.line_of(node), "nest_depth": _nest_depth(node, func.node),
                       "derived": f"출력 길이 검사 헬퍼 {astutil.call_name(data, call)}(인자 {k})",
                       **({"binding": dict(env)} if env else {})}
                result["constraints"].append(rec)
                self._dom["guards"].append((rec, node, func.node, func.name))
                self._outhelper_used = True

        for node in astutil.walk(froot):
            if node.type not in ("if_statement", "while_statement", "for_statement"):
                continue
            cond = node.child_by_field_name("condition")
            if cond is None:
                continue
            guarded = set()
            for n in astutil.walk(cond):
                if n.type == "identifier":
                    nm = astutil.source(data, n)
                    if nm in write_src:
                        guarded |= write_src[nm]
            if not guarded:
                continue
            types = [{"field": f, **(self.T.field_type(struct_name, self._parse_path(f), self.consts) or {})}
                     for f in sorted(guarded)]
            bits = [t["bits"] for t in types if t.get("bits")]
            result["value_guards"].append({
                "expr": " ".join(astutil.source(data, cond).split()),
                "guards_fields": sorted(guarded),
                "operand_types": types,
                "arith_bits": max([32] + bits) if bits else None,
                "signed": all(t.get("signed") for t in types) if types else None,
                "effect": self._effect(data, node),
                "function": func.name, "file": func.file, "line": astutil.line_of(node),
                **({"binding": dict(env)} if env else {})})

        for node in astutil.walk(troot):
            if skip(node):
                continue
            if node.type != "call_expression":
                continue
            callee = astutil.call_name(data, node)
            callee_fi = index.funcs.get(callee)
            if not callee_fi:
                continue
            args = astutil.arguments(node)
            callee_env = {}
            for j, a2 in enumerate(args):
                if j >= len(callee_fi.params):
                    break
                txt = astutil.source(data, a2).strip()
                txt = env.get(txt, txt)
                v = eval_const(txt, self.consts)
                if v is not None:
                    callee_env[callee_fi.params[j]] = str(v)
            roots_c, froots_c, sal_c, off_c = {}, {}, {}, set()
            for i, arg in enumerate(args):
                if i >= len(callee_fi.params):
                    break
                pname = callee_fi.params[i]
                a = _unwrap(arg)
                inner = a
                took_addr = False
                if (a is not None and a.type == "pointer_expression"
                        and astutil.source(data, a).lstrip().startswith("&")):
                    inner = a.named_children[-1] if a.named_children else None
                    took_addr = True
                b, comps = decompose(data, inner) if inner else (None, None)
                newpath = None
                if b is not None and b in off:
                    off_c.add(pname)
                if b is not None:
                    bp = resolve_root(roots, froots, b, comps)
                    if bp is not None:
                        newpath = self._subst_env(bp, env)
                sub_froots = {}
                if b is not None and not comps and not took_addr:
                    for (fb, pre), tgt in froots.items():
                        if fb == b:
                            sub_froots[(pname, pre)] = list(tgt)
                sub_sal = {}
                if inner is not None and inner.type == "identifier" and not took_addr:
                    f0 = fields_in(inner)
                    if f0:
                        sub_sal[pname] = sorted(f0)
                if newpath is None and not sub_froots and not sub_sal:
                    continue
                result["interproc_edges"].append({
                    "from": func.name, "to": callee, "param": pname,
                    "path": (canon(newpath, self.consts, env) or "(whole)") if newpath is not None
                            else "(field-alias only)",
                    **({"path_components": [list(c) for c in newpath]}
                       if newpath is not None else {}),
                    "took_address": took_addr, "file": func.file, "line": astutil.line_of(node),
                    **({"binding": dict(callee_env)} if callee_env else {}),
                    **({"field_alias_prefixes": [canon(list(pre), self.consts, env)
                                                 for (_, pre) in sub_froots]} if sub_froots else {}),
                    **({"scalar_args": sub_sal} if sub_sal else {})})
                if newpath is not None:
                    _ft = self.T.field_type(struct_name, newpath, self.consts)
                    if not took_addr and _ft and _ft.get("bits"):
                        sal_c[pname] = [canon(newpath, self.consts, env)]
                    else:
                        roots_c[pname] = newpath
                froots_c.update(sub_froots)
                sal_c.update(sub_sal)
            if not roots_c and not froots_c:
                for rr in self._retrieves(callee_fi, scope=callee_fi.node):
                    if rr.get("direction") != "input" or rr.get("deref_value"):
                        continue
                    bv = rr.get("buffer_var")
                    if not bv or bv in callee_fi.params:
                        continue
                    rtxt = astutil.source(callee_fi.data, rr["node"])
                    hits = [q for q in callee_fi.params
                            if re.search(r"\b" + re.escape(q) + r"\b", rtxt)]
                    if len(hits) != 1:
                        continue
                    hi = callee_fi.params.index(hits[0])
                    if hi >= len(args):
                        continue
                    atxt = astutil.source(data, args[hi]).strip()
                    if not re.fullmatch(r"[A-Za-z_]\w*", atxt):
                        continue
                    roots_c[bv] = []
                    result["interproc_edges"].append({
                        "from": func.name, "to": callee, "param": hits[0],
                        "kind": "context-handle", "path": "(whole)", "path_components": [],
                        "handle_arg": atxt, "retrieve_api": rr.get("api"),
                        "rederived_var": bv, "took_address": False,
                        "file": func.file, "line": astutil.line_of(node),
                        "retrieve_line": rr.get("line")})
            if roots_c or froots_c or sal_c:
                self._dom["calls"].append((func.name, callee, node, func.node))
                _par, _av = node.parent, None
                while _par is not None and _par.type in ("parenthesized_expression",
                                                         "cast_expression"):
                    _par = _par.parent
                if _par is not None and _par.type in ("assignment_expression", "init_declarator"):
                    _lf3 = "left" if _par.type == "assignment_expression" else "declarator"
                    _ln3 = _par.child_by_field_name(_lf3)
                    if _ln3 is not None and _ln3.type == "identifier":
                        _av = astutil.source(data, _ln3)
                if _av:
                    self._dom["call_assigns"].append((func.name, callee, node, func.node, _av))
                self.taint(index, callee_fi, roots_c, struct_name, depth + 1, visited, result,
                           env=callee_env, froots=froots_c or None, sal=sal_c or None,
                           off=off_c or None)

    def _write_ctx(self, data, node):
        p = node.parent
        if p is None:
            return False
        if p.type == "assignment_expression" and _same(p.child_by_field_name("left"), node):
            return True
        if p.type == "update_expression":
            return True
        if p.type == "argument_list" and p.parent and p.parent.type == "call_expression":
            if astutil.call_name(data, p.parent) in _WRITERS and p.named_children and _same(p.named_children[0], node):
                return True
        return False

    def _effect(self, data, node):
        body = node.child_by_field_name("consequence") or node.child_by_field_name("body")
        txt = astutil.source(data, body) if body else ""
        if node.type == "for_statement":
            return {"type": "loop_bound"}
        if node.type == "if_statement":
            ek = _exit_kind(body)
            if ek == "return":
                m = txt.split("return", 1)[1].strip().split(";")[0].strip()
                return {"type": "reject", "detail": (m or "return")[:60]}
            if ek == "goto":
                return {"type": "reject",
                        "detail": "goto " + txt.split("goto", 1)[1].strip().split(";")[0].strip()[:30]}
            if ek in ("break", "continue"):
                return {"type": "reject", "detail": ek, "exit": ek}
        return {"type": "branch"}

    def _parse_path(self, cpath):
        """'Fdss[0].fd_count' → components. 타입 조회용."""
        comps, i, n = [], 0, len(cpath)
        token = ""
        while i < n:
            c = cpath[i]
            if c == ".":
                if token:
                    comps.append(("field", token)); token = ""
                i += 1
            elif c == "[":
                if token:
                    comps.append(("field", token)); token = ""
                j = cpath.index("]", i)
                comps.append(("index", cpath[i + 1:j])); i = j + 1
            else:
                token += c; i += 1
        if token:
            comps.append(("field", token))
        return comps

    def analyze_kernel_case(self, driver_chain, case):
        handler = driver_chain.get("handler")
        pf, how = self._processing_function(self.driver, handler, case["name"])
        if not pf:
            return {"ioctl": case["name"], "error": "처리 함수를 찾지 못함(핸들러/케이스에서 retrieve 미발견)",
                    "supported": False}
        self._code_pruned = 0
        self._code_taken = []
        self._prune_code_branches(pf, case, driver_chain.get("cases"))
        self._caller_gate = self._caller_requestor_gate(handler, pf)
        retr = self._retrieves(pf, self._case_scope)
        if not retr:
            return {"ioctl": case["name"], "processing_function": pf.name,
                    "error": "WdfRequestRetrieveInputBuffer 미발견", "supported": False}
        inp = next((r for r in retr if r["direction"] == "input"), None)
        _ins = [r for r in retr if r["direction"] == "input"]
        if len(_ins) > 1:
            _sites = self._def_sites(pf.data, pf.node)

            _rspans = [(x["node"].start_byte, x["node"].end_byte) for x in retr if x.get("node") is not None]

            _cspans = [(x.start_byte, x.end_byte) for x in (self._case_nodes or [])] \
                if pf.name == handler else []

            def _reassigned(r):
                n = r.get("node")
                v = r.get("buffer_var")
                if n is None or not v or r.get("deref_value"):
                    return False
                _nulls = {x.start_byte for x in astutil.walk(pf.node)
                          if x.type in ("init_declarator", "assignment_expression")
                          and _is_null_def(pf.data, x)}
                return any(d > n.start_byte and d not in _nulls
                           and not any(a <= d < b for a, b in _rspans)
                           and (not _cspans or any(a <= d < b for a, b in _cspans))
                           for d in (_sites.get(v) or []))
            inp = next((r for r in _ins if not _reassigned(r)), inp)
        if inp is None:
            return {"ioctl": case["name"], "processing_function": pf.name,
                    "error": "입력 버퍼 없음(이 case 는 출력 전용 retrieve 만 가짐)",
                    "supported": False}
        buf = inp["buffer_var"]
        sc = self._case_scope
        cnode = self._case_node if pf.name == handler else None
        self._handler_name = pf.name if pf.name == handler else None
        if self._case_nodes and pf.name == handler:
            self._case_exclude = list(self._other_cases)
        type_from_cast = False
        _ds = None if self._excl_here(pf) else (sc or cnode)
        decl = inp.get("cast_type") or self._decl_type(pf, buf, _ds)
        if not decl or not self.T.resolve_var_type(decl, self.macros):
            for alt in (self._decl_type(pf, buf, _ds), inp.get("cast_type")):
                if alt and self.T.resolve_var_type(alt, self.macros):
                    decl = alt
                    break
            else:
                ct = self._cast_struct_type(pf, buf, None if self._excl_here(pf) else (sc or cnode))
                if not ct:
                    ct = self._callee_struct_type(self.driver, pf, buf)
                if ct:
                    decl = ct
                    type_from_cast = True
        resolved = self.T.resolve_var_type(decl, self.macros) if decl else None
        scalar_input = False
        untyped_input = False
        if not resolved:
            sraw = (decl or "").replace("*", " ").strip()
            for pre in ("const ", "volatile "):
                if sraw.startswith(pre):
                    sraw = sraw[len(pre):].strip()
            cand = sraw.split()[-1] if sraw.split() else sraw
            if cand.upper().startswith("P") and self.T._scalar(cand[1:]) is not None:
                cand = cand[1:]
            sname = self.T.synth_scalar_struct(cand) if cand else None
            if sname:
                resolved, scalar_input = (sname, 1), True
        if not resolved and _untyped_decl(decl):
            sname = self.T.synth_scalar_struct("UCHAR") or self.T.synth_scalar_struct("unsigned char")
            if sname:
                resolved, scalar_input, untyped_input = (sname, 1), True, True
        if not resolved:
            return {"ioctl": case["name"], "processing_function": pf.name,
                    "input_buffer": {"var": buf, "decl_type": decl},
                    "error": "버퍼 구조체 타입 해석 실패", "supported": False}
        struct_name = resolved[0]
        result = {"accesses": [], "constraints": [], "interproc_edges": [], "value_guards": [],
                  "scalar_aliases": [], "return_flows": [], "pointer_aliases": []}
        self._base_var = buf
        self._dom = {"guards": [], "uses": [], "calls": [], "accesses": [], "index_uses": [],
                     "copies": [], "call_assigns": []}
        lin = self._input_length(pf, handler, inp, sc or cnode, retr)
        self._len_vars = set(lin["vars"])
        self._out_vars = set(lin.get("out_vars") or [])
        self._out_exprs = set(lin.get("out_exprs") or [])
        self._len_exprs = set(lin["exprs"])
        self._len_func = pf.name
        self._len_funcs = {pf.name}
        self._len_def_node = inp.get("node")
        self._outhelper_used = False
        self._buf_def_node = inp.get("node")
        self._retr_nodes = [r.get("node") for r in retr if r.get("node") is not None]
        _froots0, _roots0, self._value_alias = None, {buf: []}, None
        if scalar_input:
            if inp.get("deref_value"):
                _roots0, _froots0 = {}, None
                self._value_alias = (buf, structs.Types.SCALAR_FIELD)
            else:
                _roots0 = {}
                _froots0 = {(buf, ()): [("field", structs.Types.SCALAR_FIELD)],
                            (buf, (("deref", ""),)): [("field", structs.Types.SCALAR_FIELD)]}
        self.taint(self.driver, pf, _roots0, struct_name, 0, set(), result,
                   froots=_froots0, scope=None)
        if not lin["vars"] and not lin["exprs"] and result.get("interproc_edges"):
            _reached = {e["to"] for e in result["interproc_edges"] if e.get("to")}
            _reached |= {a.get("function") for a in result.get("accesses") or []}
            _reached |= {c.get("function") for c in result.get("copy_sites") or []}
            _reached.discard(pf.name)
            if self._extend_length_interproc(self.driver, lin, sorted(filter(None, _reached))):
                self._len_vars = set(lin["vars"])
                self._len_exprs = set(lin["exprs"])
                self._len_funcs |= {d["function"] for d in (lin.get("interproc_length") or [])}
                for _k in list(result):
                    if isinstance(result[_k], list):
                        result[_k] = []
                self._dom = {"guards": [], "uses": [], "calls": [], "accesses": [],
                             "index_uses": [], "copies": [], "call_assigns": []}
                self.taint(self.driver, pf, _roots0, struct_name, 0, set(), result,
                           froots=_froots0, scope=None)
        if getattr(self, "_outhelper_used", False):
            if OUTLEN_TOKEN not in lin["out_vars"]:
                lin["out_vars"].append(OUTLEN_TOKEN)
            self._out_vars.add(OUTLEN_TOKEN)
        self._annotate_dominance()
        self._clone_callee_status_guards(self.driver)
        self._annotate_access_dominance()
        _uses = [nd for _f, nd, _fn, _r in self._dom["accesses"] if _f == pf.name] + \
                [nd for _f, _c, nd, _fn in self._dom["calls"] if _f == pf.name]
        lin["min_guarded"] = self._status_guard_dominates(pf, inp.get("node"), _uses)
        result["accesses"] = _dedup(result["accesses"], lambda a: (a["file"], a["line"], a["field"], a["access"]))
        _bind = lambda k: tuple(sorted((k.get("binding") or {}).items()))
        result["constraints"] = _dedup(result["constraints"],
                                       lambda k: (k["file"], k["line"], k["expr"], _bind(k)))
        result["interproc_edges"] = _dedup(result["interproc_edges"], lambda e: (e["file"], e["line"], e["to"], e["path"]))
        result["value_guards"] = _dedup(result["value_guards"],
                                        lambda k: (k["file"], k["line"], k["expr"], _bind(k)))
        result["scalar_aliases"] = _dedup(result["scalar_aliases"], lambda a: (a["function"], a["var"], a["expr"]))
        result["return_flows"] = _dedup(result.get("return_flows", []),
                                        lambda r: (r["function"], r["var"], r["line"], r.get("status")))
        result["pointer_aliases"] = _dedup(result.get("pointer_aliases", []),
                                           lambda a: (a["function"], a["var"], a["path"], a["line"]))
        fields = self._aggregate_fields(struct_name, result["accesses"])
        _m = (case.get("ioctl") or {}).get("method")
        xfer = {"method": _m, "name": METHOD_NAMES.get(_m),
                "output_user_visible": (_m in USER_VISIBLE_METHODS) if _m is not None else None}
        for _cs in result.get("copy_sites", []):
            _cs["transfer_method"] = xfer["name"]
            _cs["dst_user_visible"] = xfer["output_user_visible"]
        _touched = {pf.name}
        for _k in ("accesses", "constraints", "value_guards", "index_uses", "copy_sites"):
            _touched |= {x.get("function") for x in result.get(_k) or [] if x.get("function")}
        _clocals = {}
        for _fn in sorted(_touched):
            _fi = self.driver.funcs.get(_fn) if _fn != pf.name else pf
            if _fi is None:
                continue
            try:
                _m = const_locals(_fi.data, _fi.node, self.consts)
            except Exception:
                _m = {}
            if _m:
                _clocals[_fn] = _m
        return {
            "const_locals": _clocals,
            "ioctl": case["name"], "handler": handler, "processing_function": pf.name,
            "transfer": xfer,
            "entry": how,
            "param_dispatch": ({"binds": dict(self._param_binds),
                                "excluded_ranges": len(self._param_exclude)}
                               if self._param_binds else None),
            "input_buffer": {"var": buf, "decl_type": decl, "struct": struct_name,
                             "retrieve": [{k: v for k, v in r.items() if k != "node"} for r in retr],
                             "length": lin},
            "fields": fields,
            "accesses": result["accesses"],
            "interproc_edges": result["interproc_edges"],
            "kernel_constraints": result["constraints"],
            "kernel_value_guards": result["value_guards"],
            "scalar_aliases": result["scalar_aliases"],
            "return_flows": result["return_flows"],
            "pointer_aliases": result["pointer_aliases"],
            "index_uses": result.get("index_uses", []),
            "copy_sites": result.get("copy_sites", []),
            "supported": True,
        }

    def _same_label_earlier(self, g, u):
        """같은 case 라벨의 앞선 본문에 있는 가드는 뒤 본문의 사용 지점에 적용된다."""
        if not self._dispatch_stable or len(self._case_nodes) < 2:
            return False
        gi = ui = None
        for i, b in enumerate(self._case_nodes):
            if b.start_byte <= g.start_byte < b.end_byte:
                gi = i
            if b.start_byte <= u.start_byte < b.end_byte:
                ui = i
        return gi is not None and ui is not None and gi < ui

    def _dominates_via_decided_branch(self, rec, gnode, use, fnode):
        """도달 불가 분기로 갈린 `if` 를 지나 합류점을 지배하는가."""
        if not (rec.get("effect") or {}).get("type") == "reject":
            return False
        if (rec.get("effect") or {}).get("exit"):
            return False
        for ifnode, branch, pfkey in (getattr(self, "_code_taken", None) or []):
            if _nk(fnode) != pfkey:
                continue
            if not (branch.start_byte <= gnode.start_byte < branch.end_byte):
                continue
            if use.start_byte < ifnode.end_byte:
                continue
            n, ok = gnode.parent, True
            while n is not None and _nk(n) != _nk(branch):
                if n.type != "compound_statement":
                    ok = False
                    break
                n = n.parent
            if ok and n is not None:
                return True
        return False

    def _guard_applies(self, rec, gnode, use, fnode):
        """가드가 이 사용 지점에 적용되는가 = 지배(또는 같은 라벨의 앞선 본문)."""
        if (not ast_dominates(gnode, use, fnode)
                and not self._same_label_earlier(gnode, use)
                and not self._dominates_via_decided_branch(rec, gnode, use, fnode)):
            return False
        if (rec.get("effect") or {}).get("exit"):
            js = _jump_scope(gnode, fnode)
            if js is None or _nk(js) not in {_nk(x) for x in _chain(use, fnode)}:
                return False
        return True

    def _gdata(self, fnode):
        """함수 노드가 속한 파일의 원본 바이트."""
        for fi in self.driver.func_by_key.values():
            if _nk(fi.node) == _nk(fnode):
                return fi.data
        return b""

    def _clone_callee_status_guards(self, index):
        """콜리가 검증하고 상태를 반환, 호출자가 그 상태로 분기하는 관용구를 K 로."""
        by_func = {}
        for rec, gnode, gfnode, gfname in self._dom["guards"]:
            by_func.setdefault(gfname, []).append((rec, gnode, gfnode))
        added = []
        for fname, callee, cnode, cfnode, var in self._dom["call_assigns"]:
            gi = index.funcs.get(callee)
            if gi is None:
                continue
            gbody = astutil.source(gi.data, gi.node)
            for rec, gnode, gfnode in by_func.get(callee, []):
                if _nk(gfnode) != _nk(gi.node):
                    continue
                eff = rec.get("effect") or {}
                if eff.get("type") != "reject":
                    continue
                det = str(eff.get("detail") or "").strip()
                if not re.fullmatch(r"[A-Za-z_]\w*", det):
                    continue
                if len(re.findall(r"\breturn\s+" + re.escape(det) + r"\s*;", gbody)) != 1:
                    continue
                clone = dict(rec)
                clone["function"] = fname
                clone["line"] = astutil.line_of(cnode)
                clone["callee_status"] = {"callee": callee, "var": var, "const": det,
                                          "guard_line": rec.get("line"),
                                          "guard_function": callee}
                clone.pop("dominates_use", None)
                clone.pop("dom_reason", None)
                added.append((clone, cnode, cfnode, fname))
        self._dom["guards"] += added
        return [c for c, _n, _f, _fn in added]

    def _annotate_access_dominance(self):
        """각 입력 접근에 그 접근을 지배하는 reject 가드를 붙인다."""
        calls = {}
        incoming = {}
        for f, callee, nd, fnode in self._dom["calls"]:
            calls.setdefault((f, callee), []).append((nd, fnode))
            incoming.setdefault(callee, []).append((f, nd, fnode))

        def _entry_funcs(grec, gnode, gfnode, gfname):
            """가드가 함수 진입 시 이미 성립하는 함수 집합(호출 체인 고정점)."""
            ok_set = set()
            for _ in range(len(incoming) + 1):
                grew = False
                for C, ins in incoming.items():
                    if C in ok_set:
                        continue
                    good = bool(ins)
                    for F, nd, fnode_c in ins:
                        if F == gfname and _nk(fnode_c) == _nk(gfnode):
                            if self._guard_applies(grec, gnode, nd, gfnode):
                                continue
                            good = False
                            break
                        if F in ok_set:
                            continue
                        good = False
                        break
                    if good:
                        ok_set.add(C)
                        grew = True
                if not grew:
                    break
            return ok_set

        _entry_cache = {}
        for fname, anode, fnode, arec in (self._dom["accesses"] + self._dom["index_uses"]
                                          + self._dom["copies"]):
            _cf = _cf_untrusted(anode, fnode)
            if _cf is not None:
                arec["cf_untrusted"] = _cf
            ds = []
            for gi, (grec, gnode, gfnode, gfname) in enumerate(self._dom["guards"]):
                cst = grec.get("callee_status")
                if cst is not None:
                    ok = (gfname == fname and _nk(gfnode) == _nk(fnode)
                          and ast_dominates(gnode, anode, fnode)
                          and _implies_neq(self._gdata(gfnode), anode, fnode,
                                           cst["var"], cst["const"]))
                elif gfname == fname and _nk(gfnode) == _nk(fnode):
                    ok = self._guard_applies(grec, gnode, anode, fnode)
                else:
                    if gi not in _entry_cache:
                        _entry_cache[gi] = _entry_funcs(grec, gnode, gfnode, gfname)
                    ok = fname in _entry_cache[gi]
                if ok:
                    ds.append({"line": grec["line"], "expr": grec["expr"],
                               "function": grec["function"],
                               "alias_bindings": grec.get("alias_bindings") or {}})
            if ds:
                arec["dominating_guards"] = ds
            joins, ml = self._merge_joins(anode, fnode)
            if joins:
                arec["merge_joins"] = joins
            if ml:
                arec["len_merge_lost"] = ml
            _g = self._requestor_gate(anode, fnode) or getattr(self, "_caller_gate", None)
            if _g:
                arec["user_unreachable"] = _g

    @staticmethod
    def _if_arms(ifnode):
        """if/else 사슬의 모든 분기 본문. else 가 없으면 None(합류 보장 없음)."""
        out, cur = [], ifnode
        while cur is not None and cur.type == "if_statement":
            c = cur.child_by_field_name("consequence")
            if c is None:
                return None
            out.append(c)
            a = cur.child_by_field_name("alternative")
            if a is None:
                return None
            if a.type == "else_clause":  # 문법 버전별 차이 흡수
                a = a.named_children[0] if a.named_children else None
            if a is None:
                return None
            if a.type == "if_statement":
                cur = a
                continue
            out.append(a)
            return out
        return out or None


    @staticmethod
    def _param_decl(fnode, data, name):
        dec = fnode.child_by_field_name("declarator")
        while dec is not None and dec.type != "function_declarator":
            dec = dec.child_by_field_name("declarator")
        pl = dec.child_by_field_name("parameters") if dec is not None else None
        for p in (pl.named_children if pl is not None else []):
            if p.type != "parameter_declaration":
                continue
            txt = " ".join(astutil.source(data, p).split())
            if re.search(r"\b%s\s*$" % re.escape(name), txt):
                return txt
        return None

    def _mode_atom(self, data, fnode, nd):
        """`<모드식> ==/!= KernelMode|UserMode` → 그 원자가 참이 되는 모드 집합({"K"}|{"U"})."""
        while nd is not None and nd.type == "parenthesized_expression" and nd.named_children:
            nd = nd.named_children[0]
        if nd is None or nd.type != "binary_expression":
            return None
        op = nd.child_by_field_name("operator")
        o = astutil.source(data, op).strip() if op is not None else ""
        if o not in ("==", "!="):
            return None
        l, r = nd.child_by_field_name("left"), nd.child_by_field_name("right")
        lt = " ".join(astutil.source(data, l).split()).strip("() ") if l is not None else ""
        rt = " ".join(astutil.source(data, r).split()).strip("() ") if r is not None else ""
        if lt in ("KernelMode", "UserMode"):
            lt, rt = rt, lt
        if rt not in ("KernelMode", "UserMode"):
            return None
        m = re.fullmatch(r"([A-Za-z_]\w*)\s*->\s*RequestorMode", lt)
        kind = "irp"
        if not m:
            m = re.fullmatch(r"WdfRequestGetRequestorMode\s*\(\s*([A-Za-z_]\w*)\s*\)", lt)
            kind = "wdf"
        if not m:
            return None
        obj = m.group(1)
        decl = self._param_decl(fnode, data, obj) or ""
        if kind == "irp" and not re.search(r"\bP?IRP\b|\bIRP\s*\*", decl):
            return None
        if kind == "wdf" and "WDFREQUEST" not in decl:
            return None
        if self._def_sites(data, fnode).get(obj):
            return None
        true_mode = ("K" if rt == "KernelMode" else "U") if o == "==" else \
            ("U" if rt == "KernelMode" else "K")
        return {true_mode}

    def _bool_ops(self, data, nd, op):
        while nd is not None and nd.type == "parenthesized_expression" and nd.named_children:
            nd = nd.named_children[0]
        if nd is not None and nd.type == "binary_expression":
            o = nd.child_by_field_name("operator")
            if o is not None and astutil.source(data, o).strip() == op:
                return (self._bool_ops(data, nd.child_by_field_name("left"), op)
                        + self._bool_ops(data, nd.child_by_field_name("right"), op))
        return [nd]

    def _true_for_user(self, data, fnode, cond):
        """cond 가 사용자 모드 요청에서 반드시 참인가(최상위 `||` 중 하나가 U-원자)."""
        return any(self._mode_atom(data, fnode, x) == {"U"} for x in self._bool_ops(data, cond, "||"))

    def _true_only_kernel(self, data, fnode, cond):
        """cond 가 참이면 반드시 커널 모드인가(최상위 `&&` 중 하나가 K-원자)."""
        return any(self._mode_atom(data, fnode, x) == {"K"} for x in self._bool_ops(data, cond, "&&"))

    def _requestor_gate(self, anode, fnode, data=None):
        """anode 가 사용자 모드 요청으로는 도달 불가함을 보이는 게이트. 없으면 None."""
        data = data or self._gdata(fnode)
        for nd in astutil.walk(fnode):
            if nd.type != "if_statement":
                continue
            cond = nd.child_by_field_name("condition")
            con = nd.child_by_field_name("consequence")
            alt = nd.child_by_field_name("alternative")
            if cond is None or "RequestorMode" not in astutil.source(data, cond):
                continue
            ln = cond.start_point[0] + 1
            txt = " ".join(astutil.source(data, cond).split())
            if alt is None and _exit_kind(con) in ("return", "goto") \
                    and nd.end_byte <= anode.start_byte \
                    and self._true_for_user(data, fnode, cond) \
                    and ast_dominates(nd, anode, fnode):
                return {"line": ln, "expr": txt, "how": "reject-user"}
            if con is not None and con.start_byte <= anode.start_byte < con.end_byte \
                    and self._true_only_kernel(data, fnode, cond) \
                    and not _label_between(fnode, con.start_byte, anode.start_byte):
                return {"line": ln, "expr": txt, "how": "kernel-branch"}
            if alt is not None and alt.start_byte <= anode.start_byte < alt.end_byte \
                    and self._true_for_user(data, fnode, cond) \
                    and not _label_between(fnode, alt.start_byte, anode.start_byte):
                return {"line": ln, "expr": txt, "how": "kernel-else"}
        return None

    def _caller_requestor_gate(self, handler_name, pf):
        """디스패처가 같은 IRP 로 게이트한 뒤 처리 함수를 부르는가(호출 경로 판정)."""
        if pf is None or pf.name == handler_name:
            return None
        h = self.driver.funcs.get(handler_name)
        if h is None:
            return None
        calls = [n for body in (getattr(self, "_case_nodes", None) or [])
                 for n in astutil.walk(body)
                 if n.type == "call_expression" and astutil.call_name(h.data, n) == pf.name]
        if not calls:
            return None
        got = None
        for c in calls:
            g = self._requestor_gate(c, h.node, h.data)
            if g is None:
                return None
            m = re.search(r"([A-Za-z_]\w*)\s*->\s*RequestorMode|"
                          r"WdfRequestGetRequestorMode\s*\(\s*([A-Za-z_]\w*)", g["expr"])
            obj = (m.group(1) or m.group(2)) if m else None
            if not obj or obj not in [astutil.source(h.data, a).strip() for a in astutil.arguments(c)]:
                return None
            got = dict(g, how="caller-" + g["how"], function=handler_name)
        return got

    _SIZEOF_DEREF = re.compile(r"sizeof\s*\(\s*\*\s*((?:\(\s*)*)([A-Za-z_]\w*)((?:\s*\))*)\s*\)")

    def _subst_sizeof_deref(self, func, text, scope=None):
        """`sizeof(*p)` 를 p 의 선언 타입이 가리키는 것의 바이트 수로 바꾼다."""

        def repl(m):
            if m.group(1).count("(") != m.group(3).count(")"):
                return m.group(0)
            v = m.group(2)
            decl = self._decl_type(func, v, scope)
            if not decl:
                return m.group(0)
            n = self.T.pointee_sizeof(decl, self.consts)
            if not n:
                return m.group(0)
            nt = " ".join(decl.replace("*", " ").split())
            base = nt.split()[-1] if nt.split() else nt
            tgt = self.T.alias.get(base, (base, 0))[0] if "*" not in decl else nt
            st = self.T._struct_of(tgt)
            if st:
                lay = self.T.layout(st)
                if not lay or lay.get("assumed"):
                    return m.group(0)
            return "%d" % n
        out = self._SIZEOF_DEREF.sub(repl, text or "")
        return self._SIZEOF_VAR.sub(lambda m: self._sizeof_local(func, m), out)

    _SIZEOF_VAR = re.compile(r"sizeof\s*\(\s*([A-Za-z_]\w*)\s*\)|sizeof\s+([A-Za-z_]\w*)\b")

    def _sizeof_local(self, func, m):
        """`sizeof(x)` 의 x 가 함수 안 지역 변수(배열 포함) 면 바이트 수로. 타입 이름이면 그대로."""
        name = m.group(1) or m.group(2)
        if self.T._struct_of(name) or self.T._scalar(name) or name in self.T.alias:
            return m.group(0)  # 타입 이름
        for nd in astutil.walk(func.node):
            if nd.type != "declaration":
                continue
            for d in nd.named_children:
                dd = d.child_by_field_name("declarator") if d.type == "init_declarator" else d
                if dd is None or dd.type not in ("array_declarator", "identifier"):
                    continue
                try:
                    nm, dims, ptr = structs._declarator_name_dims(dd, func.data, self.consts)
                except Exception:
                    continue
                if nm != name:
                    continue
                if ptr or any(not isinstance(x, int) for x in (dims or [])):
                    return m.group(0)
                tnode = nd.child_by_field_name("type")
                ttxt = astutil.source(func.data, tnode) if tnode is not None else ""
                esz = self.T.sizeof(ttxt, self.consts)
                st = self.T._struct_of(ttxt)
                if not esz or (st and (self.T.layout(st) or {}).get("assumed")):
                    return m.group(0)
                n = esz
                for x in dims or []:
                    n *= x
                return "%d" % n
        return m.group(0)

    def _cond_facts(self, func, data, node):
        """경로 사실 + `sizeof(*p)` 를 검증된 크기로 치환(가드와 같은 규칙)."""
        out = _enclosing_cond_facts(data, node, func.node, self.consts)
        for f in out:
            f["expr"] = self._subst_sizeof_deref(func, f["expr"])
        return out

    def _def_sites(self, data, fnode):
        """함수 안 식별자별 정의 지점(대입·선언 초기화·증감·`&` 인자·매크로 인자)."""
        key = (_nk(fnode), id(data))
        cache = getattr(self, "_defsite_cache", None)
        if cache is None:
            cache = self._defsite_cache = {}
        if key in cache:
            return cache[key]
        out = {}

        def add(nm, nd):
            out.setdefault(nm, []).append(nd.start_byte)
        for nd in astutil.walk(fnode):
            if nd.type == "init_declarator":
                d = nd.child_by_field_name("declarator")
                if d is not None and d.type == "identifier" and nd.child_by_field_name("value") is not None:
                    add(astutil.source(data, d), nd)
            elif nd.type == "assignment_expression":
                l = _peel_parens(nd.child_by_field_name("left"))
                if l is not None and l.type == "identifier":
                    add(astutil.source(data, l), nd)
            elif nd.type == "update_expression":
                a = nd.child_by_field_name("argument")
                if a is not None and a.type == "identifier":
                    add(astutil.source(data, a), nd)
            elif nd.type == "call_expression":
                fn = nd.child_by_field_name("function")
                cal = astutil.source(data, fn) if fn is not None else ""
                ap = (macro_assigned_params(self.macros, cal)
                      if fn is not None and fn.type == "identifier" else set())
                for j, a in enumerate(astutil.arguments(nd)):
                    t = astutil.source(data, a).strip()
                    if t.startswith("&"):
                        i = astutil.strip_amp(t)
                        if i and IDENT_RE.match(i):
                            add(i, nd)
                    elif j in ap:
                        u = _unwrap(a)
                        if u is not None and u.type == "identifier":
                            add(astutil.source(data, u), nd)
        cache[key] = out
        return out

    def _unstable_in(self, data, fnode, cond, use):
        """cond 안 식별자 중 값이 고정되지 않은 것: 정의가 둘 이상이거나,"""
        sites = self._def_sites(data, fnode)
        bad = set()
        for x in astutil.walk(cond):
            if x.type != "identifier":
                continue
            nm = astutil.source(data, x)
            if eval_const(nm, self.consts) is not None:
                continue
            ds = sites.get(nm) or []
            if len(ds) > 1 or any(cond.end_byte <= d < use.start_byte for d in ds):
                bad.add(nm)
        return bad

    def _merge_joins(self, anode, fnode):
        """접근 앞에서 끝난 if/else 의 합류점 사실(분기별 사실의 선언)을 만든다."""
        lv = set(getattr(self, "_len_vars", ()) or ())
        lx = set(getattr(self, "_len_exprs", ()) or ())
        if not lv and not lx:
            return [], []
        base = getattr(self, "_base_var", None)
        data = self._gdata(fnode)

        def mentions_len(txt):
            if any(x and x in txt for x in lx):
                return True
            return any(re.search(r"\b%s\b" % re.escape(v), txt) for v in lv if v)

        def opaque_call(nd):
            """버퍼와 길이를 함께 받는 정의 없는 호출(불투명 검증 API)."""
            fn = nd.child_by_field_name("function")
            if fn is None or fn.type != "identifier":
                return None
            cal = astutil.source(data, fn)
            if cal in self.driver.funcs:
                return None
            args = nd.child_by_field_name("arguments")
            atxt = astutil.source(data, args) if args is not None else ""
            if mentions_len(atxt) and base and re.search(r"\b%s\b" % re.escape(base), atxt):
                return cal + atxt
            return None

        _pfi = self.driver.funcs.get(self._pf_name) if self._pf_name else None
        _pex = (self._param_exclude
                if (self._param_exclude and _pfi is not None
                    and _nk(fnode) == _nk(_pfi.node) and self._gdata(fnode) is _pfi.data)
                else [])

        def arm_info(arm):
            info = {"exits": _exit_kind(arm) is not None, "facts": [], "opaque": []}
            if any(a <= arm.start_byte < b for a, b in _pex):
                info["exits"] = True
                info["excluded"] = True
                return info
            stmts = list(arm.named_children) if arm.type == "compound_statement" else [arm]
            top = set()
            for st in stmts:
                if st.type != "if_statement" or st.child_by_field_name("alternative") is not None:
                    continue
                cnd, body = st.child_by_field_name("condition"), st.child_by_field_name("consequence")
                if cnd is None or body is None or _exit_kind(body) is None:
                    continue
                txt = " ".join(astutil.source(data, cnd).split())
                top.add(_nk(st))
                unstable = self._unstable_in(data, fnode, cnd, anode)
                if unstable:
                    if mentions_len(txt):
                        info["opaque"].append(
                            f"재정의 변수({', '.join(sorted(unstable))}) 든 길이 가드 L{cnd.start_point[0] + 1}")
                    continue
                txt = _subst_consts(txt, const_locals_at(data, fnode, cnd, self.consts))
                _fi = next((f for f in self.driver.funcs.values() if _nk(f.node) == _nk(fnode)), None)
                if _fi is not None:
                    txt = self._subst_sizeof_deref(_fi, txt)
                info["facts"].append({"line": cnd.start_point[0] + 1, "expr": txt})
            for nd in astutil.walk(arm):
                if nd.type == "if_statement" and _nk(nd) not in top:
                    cnd, body = nd.child_by_field_name("condition"), nd.child_by_field_name("consequence")
                    if cnd is not None and body is not None and _exit_kind(body) is not None \
                            and mentions_len(astutil.source(data, cnd)):
                        if not any(_nk(y) in top for y in _chain(nd, arm)):
                            info["opaque"].append(f"중첩 길이 가드 L{cnd.start_point[0] + 1}")
                elif nd.type == "call_expression":
                    oc = opaque_call(nd)
                    if oc and not any(_nk(y) in top for y in _chain(nd, arm)):
                        info["opaque"].append(f"불투명 검증 호출 L{nd.start_point[0] + 1}")
            return info

        joins, lost = [], []
        cur = anode
        while cur is not None and cur is not fnode:
            par = cur.parent
            if par is not None and par.type == "compound_statement":
                for st in par.named_children:
                    if st.type != "if_statement" or st.end_byte > anode.start_byte:
                        continue
                    arms = self._if_arms(st)
                    if not arms or len(arms) < 2:
                        continue
                    infos = [arm_info(a) for a in arms]
                    relevant = any(any(mentions_len(f["expr"]) for f in i["facts"]) or i["opaque"]
                                   for i in infos)
                    if not relevant:
                        continue
                    if _label_between(fnode, st.start_byte, anode.start_byte):
                        if all(i["facts"] or i["opaque"] for i in infos if not i["exits"]):
                            for i in infos:
                                if i["facts"]:
                                    lost.append(dict(i["facts"][0], why="라벨로 합류 선언 불성립"))
                        continue
                    joins.append({"line": st.start_point[0] + 1, "arms": infos})
            cur = par
        return joins, _dedup(lost, key=lambda g: (g["line"], g["expr"]))

    def _annotate_dominance(self):
        """각 reject 가드가 '실제 메모리 접근(사용 지점)'을 지배하는지 AST 기준으로 표시."""
        arr_funcs = {f for f, _nd, _fn in self._dom["uses"]}
        for rec, gnode, fnode, fname in self._dom["guards"]:
            uses = [nd for f, nd, fn in self._dom["uses"] if f == fname and fn is fnode]
            uses += [nd for f, callee, nd, fn in self._dom["calls"]
                     if f == fname and fn is fnode and callee in arr_funcs]
            if not uses:
                rec["dominates_use"] = None
                rec["dom_reason"] = "이 함수에 사용 지점 없음 → 판단 보류"
                continue
            bad = [u for u in uses if not ast_dominates(gnode, u, fnode)]
            ek = (rec.get("effect") or {}).get("exit")
            esc = None
            if ek and not bad:
                js = _jump_scope(gnode, fnode)
                if js is None:
                    esc = "탈출 대상 구조를 찾지 못함"
                else:
                    jk = _nk(js)
                    out = [u for u in uses if jk not in {_nk(x) for x in _chain(u, fnode)}]
                    if out:
                        esc = "%s 가 벗어나는 구조가 사용 지점 %d개를 포함하지 않음" % (ek, len(out))
            if esc:
                rec["dominates_use"] = False
                rec["dom_reason"] = esc
                continue
            rec["dominates_use"] = not bad
            rec["dom_reason"] = ("사용 지점 %d개 모두 지배" % len(uses) if not bad
                                 else "사용 지점 %d/%d 를 지배하지 못함" % (len(bad), len(uses)))

    def _aggregate_fields(self, struct_name, accesses):
        agg = {}
        for a in accesses:
            f = a["field"]
            agg.setdefault(f, {"field": f, "type": a["type"], "reads": [], "writes": []})
            agg[f]["reads" if a["access"] == "read" else "writes"].append(
                {"function": a["function"], "line": a["line"], "source": a["source"]})
        return list(agg.values())

    def analyze_user_struct(self, struct_name):
        """같은 struct 타입의 지역 변수를 쓰는 사용자 함수에서 필드 쓰기·가드 수집."""
        out = []
        for fi in self.user.func_by_key.values():
            for node in astutil.walk(fi.node):
                if node.type != "declaration":
                    continue
                tnode = node.child_by_field_name("type")
                if not tnode:
                    continue
                rt = self.T.resolve_var_type(astutil.source(fi.data, tnode), self.macros)
                if not rt or rt[0] != struct_name:
                    continue
                for d in node.named_children:
                    if d is tnode:
                        continue
                    var, _, ptr = structs._declarator_name_dims(d, fi.data, self.consts)
                    if not var or ptr:
                        continue
                    result = {"accesses": [], "constraints": [], "interproc_edges": [], "value_guards": [],
                              "scalar_aliases": [], "return_flows": []}
                    self._base_var = var
                    self.taint(self.user, fi, {var: []}, struct_name, 0, set(), result)
                    result["accesses"] = _dedup(result["accesses"], lambda a: (a["file"], a["line"], a["field"], a["access"]))
                    _ub = lambda k: tuple(sorted((k.get("binding") or {}).items()))
                    result["constraints"] = _dedup(result["constraints"],
                                                   lambda k: (k["file"], k["line"], k["expr"], _ub(k)))
                    result["value_guards"] = _dedup(result["value_guards"],
                                                    lambda k: (k["file"], k["line"], k["expr"], _ub(k)))
                    if result["accesses"] or result["constraints"] or result["value_guards"]:
                        out.append({"function": fi.name, "file": fi.file, "struct_var": var,
                                    "fields": self._aggregate_fields(struct_name, result["accesses"]),
                                    "accesses": result["accesses"],
                                    "user_constraints": result["constraints"],
                                    "user_value_guards": result["value_guards"],
                                    "interproc_edges": result["interproc_edges"],
                                    "return_flows": result.get("return_flows", [])})
        return out


_NUMERIC_INDEX = re.compile(r"\[([^\]]*)\]")


def _scalar_indexed_fields(case):
    """구체(숫자) 인덱스를 가진 스칼라 말단 입력 필드만. 이름이 아니라 구조로 식별."""
    out = []
    for f in case.get("fields", []):
        t = f.get("type") or {}
        name = f["field"]
        idx = _NUMERIC_INDEX.findall(name)
        if t.get("bits") and idx and all(x.strip().isdigit() for x in idx):
            out.append(f)
    return out


def compare_ground_truth(case, gt):
    """분석 결과를 Ground Truth(오라클)와 대조. GT는 비교에만 쓰고 분석 로직엔 안 쓴다."""
    checks = []

    def add(name, expected, found, status):
        checks.append({"check": name, "expected": expected, "found": found, "status": status})

    scal = [f for f in _scalar_indexed_fields(case) if f["field"].endswith(".fd_count")]
    add("per-set count 스칼라 필드 3개", "3 (Fdss[0/1/2].fd_count)",
        f"{len(scal)}: {[f['field'] for f in scal]}", "auto" if len(scal) == 3 else "missing")

    ok_t = all((f["type"] or {}).get("bits") == 32 and (f["type"] or {}).get("signed") is False for f in scal) and scal
    add("count 필드 타입 = UINT(32, unsigned)", "bits=32, signed=False",
        f"{[((f['type'] or {}).get('bits'), (f['type'] or {}).get('signed')) for f in scal]}",
        "auto" if ok_t else "missing")

    rej = [k for k in case.get("kernel_constraints", []) if k["effect"]["type"] == "reject"]
    cnt_names = {f["field"] for f in scal}
    cnt_rej = [k for k in rej if set(k["fields"]) & cnt_names]
    if len(cnt_rej) == 1:
        shape = "single-summed (overflow-prone)"
    elif len(cnt_rej) >= 2:
        shape = "multiple (per-field bound + sum)"
    else:
        shape = "none"
    add("커널 입력검증(K) 가드가 카운트 필드 참조", "pre=single-summed / post=per-field+sum",
        f"shape={shape}, n={len(cnt_rej)}, guards={[k['expr'][:36] for k in cnt_rej]}",
        "auto" if cnt_rej else "missing")

    loops = [k for k in case.get("kernel_constraints", []) if k["effect"]["type"] == "loop_bound"
             and any("fd_count" in f for f in k["fields"])]
    add("복사 루프 종료조건 = count 필드", "i < Fdss[k].fd_count",
        f"{[k['expr'][:40] for k in loops]}", "auto" if loops else "missing")

    uvg = []
    for u in case.get("user_side", []):
        uvg += [g for g in u.get("user_value_guards", []) if g["effect"]["type"] == "reject"
                and any(".fd_count" in f for f in g["guards_fields"])]
    add("사용자 입력검증(U): count ≤ FD_SETSIZE", "Src->fd_count > FD_SETSIZE → reject",
        f"{[g['expr'][:40] for g in uvg]}", "auto" if uvg else "missing")

    add("S(복사 대상 배열 OOB) 자동 판정", "fd_count 합계 ≤ FD_SETSIZE (복사 대상 Fds[64])",
        "미구현: 복사 대상 pPkt->Fds는 입력 버퍼가 아니라 커널 스크래치 → taint 밖",
        "not_implemented")

    return {"fix_commit_oracle": (gt or {}).get("fix_commit", {}).get("hash") if gt else None,
            "checks": checks,
            "auto_matched": sum(c["status"] == "auto" for c in checks),
            "total_checks": len(checks)}


def expand_stmt_macros(files, macros):
    """드라이버 파일의 문장 위치 문장 매크로 호출을 본문으로 전개한다."""
    from .cpp import expand_fn_macros, is_stmt_macro
    if not macros:
        return dict(files)
    cache, out = {}, {}
    for path, data in files.items():
        root = astutil.tree(data, path=path)
        edits = []
        for nd in astutil.walk(root):
            if nd.type != "expression_statement" or not nd.named_children:
                continue
            call = nd.named_children[0]
            if call.type != "call_expression":
                continue
            fn = call.child_by_field_name("function")
            if fn is None or fn.type != "identifier":
                continue
            name = astutil.source(data, fn)
            if name not in cache:
                cache[name] = is_stmt_macro(name, macros)
            if not cache[name]:
                continue
            if any(a <= nd.start_byte < b for a, b, _ in edits):
                continue
            src = data[nd.start_byte:nd.end_byte].decode("utf-8", "replace")
            exp = expand_fn_macros(src, macros)
            if exp == src:
                continue
            one = re.sub(r"[\r\n]+", " ", exp)
            new = (one + "\n" * src.count("\n")).encode("utf-8")
            edits.append((nd.start_byte, nd.end_byte, new))
        if not edits:
            out[path] = data
            continue
        buf = bytearray(data)
        for s_, e_, new in sorted(edits, reverse=True):
            buf[s_:e_] = new
        out[path] = bytes(buf)
    return out


def analyze(user_files, driver_files, header_files, ground_truth=None):
    raw = {}
    for group in (header_files, driver_files, user_files):
        for p, d in group.items():
            raw[p] = d.decode("utf-8", "replace")
    expanded = expand_includes(raw)
    macros = collect_macros(expanded)
    exp_bytes = {p: t.encode("utf-8") for p, t in expanded.items()}
    types = structs.parse_types(exp_bytes, macros)
    driver_files = expand_stmt_macros(driver_files, macros)

    boundary = mapper.analyze(user_files, driver_files, header_files)
    driver_chain = boundary["driver"]
    az = Analyzer(driver_files, user_files, macros, types)

    cases_out = []
    matched_names = {c["match"]["case"]["name"] for c in boundary["user"]["calls"] if c["match"]["matched"]}
    dispatch_fns = driver_chain.get("dispatch_functions") or [driver_chain.get("handler")]
    for case in driver_chain.get("cases", []):
        results = []
        for _fn in dispatch_fns:
            if not _fn:
                continue
            _chain = dict(driver_chain, handler=_fn)
            _k = az.analyze_kernel_case(_chain, case)
            if _fn != driver_chain.get("handler"):
                _k["dispatch_function"] = _fn
            results.append(_k)
        sup = [x for x in results if x.get("supported")]
        if len(sup) > 1:
            withacc = [x for x in sup if (x.get("accesses") or x.get("copy_sites")
                                          or x.get("index_uses"))]
            sup = withacc or sup[:1]
        for k in (sup or results[:1]):
            if k.get("supported"):
                k["user_side"] = az.analyze_user_struct(k["input_buffer"]["struct"])
                k["field_correspondence"] = _correspond(k)
                has_user_validation = any(u.get("user_value_guards") or u.get("user_constraints")
                                          for u in k["user_side"])
                k["user_path"] = "library (사용자 검증 있음)" if has_user_validation \
                    else "direct/unknown (사용자 측 검증 미발견 — 커널 K가 유일 관문)"
                if ground_truth is not None:
                    k["ground_truth_comparison"] = compare_ground_truth(k, ground_truth)
            k["mapped_from_user"] = case["name"] in matched_names
            cases_out.append(k)

    return {
        "framework": driver_chain.get("framework"),
        "driver_file": driver_chain.get("file"),
        "boundary_summary": boundary["capabilities"],
        "cases": cases_out,
    }


def _correspond(kernel_case):
    """같은 struct 필드 경로로 사용자 쓰기 ↔ 커널 읽기 대응."""
    kfields = {f["field"] for f in kernel_case["fields"]}
    out = []
    for f in sorted(kfields):
        kacc = [a for a in kernel_case["accesses"] if a["field"] == f]
        uacc = []
        for u in kernel_case.get("user_side", []):
            uacc += [{**a, "function": u["function"]} for a in u["accesses"] if a["field"] == f]
        out.append({
            "field": f,
            "kernel_reads": sum(a["access"] == "read" for a in kacc),
            "kernel_writes": sum(a["access"] == "write" for a in kacc),
            "user_writes": sum(a["access"] == "write" for a in uacc),
            "user_reads": sum(a["access"] == "read" for a in uacc),
            "correspondence": "same struct field path" if uacc else "kernel only (user write not resolved)",
        })
    return out


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    import argparse
    ap = argparse.ArgumentParser(prog="ioctl_fw.defuse")
    ap.add_argument("--user", nargs="+", required=True)
    ap.add_argument("--driver", nargs="+", required=True)
    ap.add_argument("--header", nargs="*", default=[])
    ap.add_argument("--ground-truth", default=None, help="오라클 JSON(비교 전용, 분석 로직 미사용)")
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
