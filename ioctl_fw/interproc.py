"""함수 간 인자 전달 추적 (경량 interprocedural)."""

from . import astutil, names
from .cpp import eval_ctl_code, resolve_string

MAX_DEPTH = 6


def _find_function_declarator(node):
    if node is None:
        return None
    if node.type == "function_declarator":
        return node
    for ch in node.named_children:
        found = _find_function_declarator(ch)
        if found:
            return found
    return None


def _last_identifier(data, node):
    if node is None:
        return ""
    last = ""
    for n in astutil.walk(node):
        if n.type == "identifier":
            last = astutil.source(data, n)
    return last


def _signature(data, func_node):
    fdecl = _find_function_declarator(func_node.child_by_field_name("declarator"))
    if not fdecl:
        return "", []
    name = _last_identifier(data, fdecl.child_by_field_name("declarator"))
    params = []
    plist = fdecl.child_by_field_name("parameters")
    if plist:
        for pd in plist.named_children:
            if pd.type == "parameter_declaration":
                params.append(_last_identifier(data, pd.child_by_field_name("declarator") or pd))
    return name, params


class FuncInfo:
    __slots__ = ("name", "file", "data", "node", "params", "start")

    def __init__(self, name, file, data, node, params):
        self.name, self.file, self.data, self.node, self.params = name, file, data, node, params
        self.start = node.start_byte


class CallSite:
    __slots__ = ("callee", "file", "data", "node", "args", "caller_key", "line", "before")

    def __init__(self, callee, file, data, node, args, caller_key):
        self.callee, self.file, self.data, self.node, self.args = callee, file, data, node, args
        self.caller_key = caller_key
        self.line = astutil.line_of(node)
        self.before = node.start_byte


class ProjectIndex:
    def __init__(self, files, macros):
        self.macros = macros
        self.funcs = {}
        self.func_by_key = {}
        self.callsites = {}
        self.bindings = {}
        self.oa_vars = {}
        self._opener = {}
        for path, data in files.items():
            root = astutil.tree(data, path=path)
            self.bindings[path] = names.unicode_bindings(data, macros, path=path)
            self.oa_vars[path] = names.object_name_vars(data, path=path)
            for node in astutil.walk(root):
                if node.type == "function_definition":
                    nm, params = _signature(data, node)
                    fi = FuncInfo(nm, path, data, node, params)
                    self.func_by_key[(path, node.start_byte)] = fi
                    if nm and nm not in self.funcs:
                        self.funcs[nm] = fi
            for node in astutil.walk(root):
                if node.type == "call_expression":
                    callee = astutil.call_name(data, node)
                    enc = astutil.enclosing_function(node)
                    if not enc:
                        continue
                    self.callsites.setdefault(callee, []).append(
                        CallSite(callee, path, data, node, astutil.arguments(node), (path, enc.start_byte)))

    def func_of(self, file, node):
        enc = astutil.enclosing_function(node)
        return self.func_by_key.get((file, enc.start_byte)) if enc else None


def _last_assignment(func, ident, before):
    """func 안에서 before 이전에 ident에 대입한 마지막 문. 반환 dict 또는 None."""
    best = None
    for node in astutil.walk(func.node):
        if node.start_byte >= before:
            continue
        if node.type == "assignment_expression":
            left = astutil.source(func.data, node.child_by_field_name("left")).strip()
            if left == ident:
                rhs = node.child_by_field_name("right")
                if rhs and (best is None or node.start_byte > best["at"]):
                    best = {"rhs": rhs, "at": node.start_byte}
        elif node.type == "init_declarator":
            name = _last_identifier(func.data, node.child_by_field_name("declarator"))
            if name == ident:
                rhs = node.child_by_field_name("value")
                if rhs and (best is None or node.start_byte > best["at"]):
                    best = {"rhs": rhs, "at": node.start_byte}
    return best


def _param_index(func, ident):
    return func.params.index(ident) if ident and ident in func.params else None


def _opener(index, func):
    """func가 open 호출을 하고 그 핸들을 반환하면 (opener), 장치/근거 반환."""
    key = (func.file, func.start)
    if key in index._opener:
        return index._opener[key]
    result = None
    for node in astutil.walk(func.node):
        if node.type == "call_expression" and names.is_open_call(astutil.call_name(func.data, node)):
            dev = names.open_device(func.data, node, index.macros,
                                    index.bindings[func.file], index.oa_vars[func.file])
            if dev:
                result = {"dev": dev, "ev": [{"step": "opener_open", "function": func.name,
                                              "via": dev["via"], "macro": dev["macro"],
                                              "file": func.file, "line": dev["line"]}]}
            break
    index._opener[key] = result
    return result


def _classify_code(index, func, part, before):
    if part[0] == "resolved":
        return {"kind": "resolved", "value": part[1], "ev": part[2]}
    expr = part[1]
    r = eval_ctl_code(expr, index.macros)
    if r:
        return {"kind": "resolved", "value": r,
                "ev": [{"step": "ioctl_constant", "expr": expr, "file": func.file}]}
    ident = astutil.strip_casts(expr)
    la = _last_assignment(func, ident, before) if ident else None
    if la:
        rhs_text = astutil.source(func.data, la["rhs"])
        r2 = eval_ctl_code(rhs_text, index.macros)
        if r2:
            return {"kind": "resolved", "value": r2,
                    "ev": [{"step": "local_assign", "var": ident, "expr": rhs_text, "file": func.file},
                           {"step": "ioctl_constant", "expr": rhs_text, "file": func.file}]}
        idx2 = _param_index(func, astutil.strip_casts(rhs_text))
        if idx2 is not None:
            return {"kind": "param", "index": idx2, "ev": []}
    idx = _param_index(func, ident)
    if idx is not None:
        return {"kind": "param", "index": idx, "ev": []}
    return {"kind": "unresolved",
            "reason": f"IOCTL 코드 미해석 (expr={expr}, 함수={func.name})"}


def _classify_handle(index, func, part, before):
    if part[0] == "resolved":
        return {"kind": "resolved", "value": part[1], "ev": part[2]}
    expr = part[1]
    ident = astutil.strip_casts(expr)
    if not ident:
        return {"kind": "unresolved", "reason": f"핸들 식이 단순 변수가 아님 (expr={expr})"}
    la = _last_assignment(func, ident, before)
    if la:
        rhs = la["rhs"]
        if rhs.type == "call_expression":
            callee = astutil.call_name(func.data, rhs)
            if names.is_open_call(callee):
                dev = names.open_device(func.data, rhs, index.macros,
                                        index.bindings[func.file], index.oa_vars[func.file])
                if dev:
                    return {"kind": "resolved", "value": dev,
                            "ev": [{"step": "handle_open", "via": dev["via"], "macro": dev["macro"],
                                    "device": dev["path"], "file": func.file, "line": dev["line"]}]}
                return {"kind": "unresolved", "reason": "open 호출의 장치 경로 해석 실패"}
            callee_fi = index.funcs.get(callee)
            if callee_fi:
                od = _opener(index, callee_fi)
                if od:
                    return {"kind": "resolved", "value": od["dev"],
                            "ev": [{"step": "opener_call", "callee": callee, "file": func.file,
                                    "line": astutil.line_of(rhs)}] + od["ev"]}
        else:
            rtext = astutil.source(func.data, rhs)
            if astutil.strip_casts(rtext) and astutil.strip_casts(rtext) != ident:
                return _classify_handle(index, func, ("expr", rtext), la["at"])
    idx = _param_index(func, ident)
    if idx is not None:
        return {"kind": "param", "index": idx, "ev": []}
    return {"kind": "unresolved", "reason": f"핸들 '{ident}'의 출처(open/opener/상위 인자)를 못 찾음 (함수={func.name})"}


def _next_part(cls, cs):
    """호출부 cs로 내려갈 때 code/handle의 다음 상태."""
    if cls["kind"] == "resolved":
        return ("resolved", cls["value"], cls["ev"])
    if cls["kind"] == "param":
        i = cls["index"]
        return ("expr", astutil.source(cs.data, cs.args[i])) if i < len(cs.args) else None
    return None


def _resolve(index, func, code, handle, before, depth, trail, visited):
    results, reasons = [], []
    c = _classify_code(index, func, code, before)
    h = _classify_handle(index, func, handle, before)

    if c["kind"] == "resolved" and h["kind"] == "resolved":
        results.append({"ioctl": c["value"], "device": h["value"]["path"],
                        "device_macro": h["value"].get("macro"),
                        "evidence_chain": trail + c["ev"] + h["ev"]})
        return results, reasons

    if c["kind"] == "param" or h["kind"] == "param":
        key = (func.file, func.start)
        if depth >= MAX_DEPTH or key in visited:
            reasons.append(f"함수 간 추적 깊이/재귀 한계 (함수={func.name})")
            return results, reasons
        callers = index.callsites.get(func.name, [])
        if not callers:
            reasons.append(f"함수 '{func.name}'의 호출부를 주어진 파일에서 못 찾음")
            return results, reasons
        for cs in callers:
            caller = index.func_by_key.get(cs.caller_key)
            if not caller:
                continue
            nc, nh = _next_part(c, cs), _next_part(h, cs)
            if nc is None or nh is None:
                reasons.append(f"호출부 인자 부족 ({func.name} @ {cs.file}:{cs.line})")
                continue
            hop = {"step": "arg_from_caller", "callee": func.name, "caller": caller.name,
                   "file": cs.file, "line": cs.line,
                   "code_param": c.get("index") if c["kind"] == "param" else None,
                   "handle_param": h.get("index") if h["kind"] == "param" else None}
            sub, subr = _resolve(index, caller, nc, nh, cs.before, depth + 1,
                                 trail + [hop], visited | {key})
            results += sub
            reasons += subr
        return results, reasons

    if c["kind"] != "resolved":
        reasons.append(c["reason"])
    if h["kind"] != "resolved":
        reasons.append(h["reason"])
    return results, reasons


def resolve_transport(index, func, code_expr, handle_expr, transport_step, before):
    """전송부 하나를 해석. 반환: (boundaries, reasons)."""
    if func is None:
        return [], ["전송 호출이 함수 밖에 있음(또는 함수 인덱싱 실패)"]
    boundaries, reasons = _resolve(
        index, func, ("expr", code_expr), ("expr", handle_expr),
        before, 0, [transport_step], set())
    seen, uniq = set(), []
    for b in boundaries:
        tag = (b["device"], b["ioctl"].get("value"))
        if tag not in seen:
            seen.add(tag)
            uniq.append(b)
    return uniq, sorted(set(reasons))
