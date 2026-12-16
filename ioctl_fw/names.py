"""UNICODE_STRING 변수 → 장치명 문자열 바인딩 수집."""

import re

from . import astutil
from .cpp import resolve_string


def unicode_bindings(data: bytes, macros, path=None):
    """반환: {(function_scope, var_name): {path, line, macro, define_line}}."""
    root = astutil.tree(data, path=path)
    out = {}

    def record(scope, var, macro_expr, line):
        var = var.strip()
        path = resolve_string(macro_expr, macros)
        if not var or path is None:
            return
        macro_name = macro_expr.strip()

        define_line = macros.get(macro_name, {}).get("line")
        out[(scope, var)] = {"path": path, "line": line,
                             "macro": macro_name, "define_line": define_line}

    for node in astutil.walk(root):
        if node.type == "call_expression":
            name = astutil.call_name(data, node)
            args = astutil.arguments(node)
            scope = astutil.function_id(node)
            line = astutil.line_of(node)
            if name == "RtlInitUnicodeString" and len(args) >= 2:
                record(scope, astutil.strip_amp(astutil.source(data, args[0])),
                       astutil.source(data, args[1]), line)
            elif name == "DECLARE_CONST_UNICODE_STRING" and len(args) >= 2:
                record(scope, astutil.source(data, args[0]),
                       astutil.source(data, args[1]), line)
        elif node.type == "init_declarator":
            value = node.child_by_field_name("value")
            declr = node.child_by_field_name("declarator")
            if value and declr and value.type == "call_expression":
                if astutil.call_name(data, value) == "RTL_CONSTANT_STRING":
                    a = astutil.arguments(value)
                    if a:
                        record(astutil.function_id(node), astutil.source(data, declr),
                               astutil.source(data, a[0]), astutil.line_of(node))
    return out


OPEN_FNS = {"CreateFile", "CreateFileA", "CreateFileW", "NtCreateFile"}


def is_open_call(name: str) -> bool:
    return name in OPEN_FNS


def open_device(data, call, macros, bindings, oa_vars):
    """open 호출 노드에서 장치 경로를 해석. 반환: {path, via, macro, line} 또는 None."""
    fn = astutil.call_name(data, call)
    args = astutil.arguments(call)
    line = astutil.line_of(call)
    if fn in {"CreateFile", "CreateFileA", "CreateFileW"} and args:
        expr = astutil.source(data, args[0])
        path = resolve_string(expr, macros)
        if path is not None:
            return {"path": path, "via": fn, "macro": expr.strip(), "line": line}
        return None
    if fn == "NtCreateFile" and len(args) >= 3:
        scope = astutil.function_id(call)
        oa = astutil.strip_amp(astutil.source(data, args[2]))
        name_var = oa_vars.get((scope, oa))
        b = bindings.get((scope, name_var)) if name_var else None
        if b:
            return {"path": b["path"], "via": "NtCreateFile", "macro": b["macro"], "line": line}
    return None


def object_name_vars(data: bytes, path=None):
    """InitializeObjectAttributes(&oa, &name, ...) → {(scope, oa_var): name_var}."""
    root = astutil.tree(data, path=path)
    out = {}
    for node in astutil.walk(root):
        if node.type == "call_expression" and astutil.call_name(data, node) == "InitializeObjectAttributes":
            args = astutil.arguments(node)
            if len(args) >= 2:
                oa = astutil.strip_amp(astutil.source(data, args[0]))
                nm = astutil.strip_amp(astutil.source(data, args[1]))
                if oa and nm:
                    out[(astutil.function_id(node), oa)] = nm
    return out
