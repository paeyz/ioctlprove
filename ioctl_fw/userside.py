"""사용자 코드 스캔: 장치 open과 IOCTL 전송 호출을 찾아 (함수 간 추적으로) 연결한다."""

import re

from . import astutil, interproc, names

_OPEN_FNS = {"CreateFile", "CreateFileA", "CreateFileW", "NtCreateFile"}
_TRANSPORTS = {
    "DeviceIoControl":       {"abi": "win32",  "handle": 0, "code": 1, "in": 2, "inlen": 3, "out": 4, "outlen": 5},
    "NtDeviceIoControlFile": {"abi": "native", "handle": 0, "code": 5, "in": 6, "inlen": 7, "out": 8, "outlen": 9},
}


def _assigned_handle(data, call):
    node = call.parent
    while node and node.type != "function_definition":
        if node.type in {"assignment_expression", "init_declarator"}:
            vfield = "right" if node.type == "assignment_expression" else "value"
            nfield = "left" if node.type == "assignment_expression" else "declarator"
            value = node.child_by_field_name(vfield)
            if value and value.start_byte <= call.start_byte <= call.end_byte <= value.end_byte:
                name = astutil.source(data, node.child_by_field_name(nfield))
                return name.strip() if re.fullmatch(r"[A-Za-z_]\w*", name.strip()) else ""
        node = node.parent
    return ""


def _arg(data, args, idx):
    return astutil.source(data, args[idx]).strip() if idx < len(args) else None


def _opens(path, data, macros, bindings, oa_vars):
    root = astutil.tree(data, path=path)
    out = []
    for node in astutil.walk(root):
        if node.type != "call_expression":
            continue
        fn = astutil.call_name(data, node)
        if fn not in _OPEN_FNS:
            continue
        dev = names.open_device(data, node, macros, bindings, oa_vars)
        args = astutil.arguments(node)
        if fn == "NtCreateFile":
            handle = astutil.strip_amp(_arg(data, args, 0) or "")  # 첫 인자 &hFile
        else:
            handle = _assigned_handle(data, node)
        out.append({
            "abi": "native" if fn == "NtCreateFile" else "win32",
            "function": fn, "file": path, "line": astutil.line_of(node),
            "handle": handle,
            "device_path": dev["path"] if dev else None,
            "device_macro": dev["macro"] if dev else None,
            "device_resolved": dev is not None,
        })
    return out


def analyze_user(files, macros, index):
    """files: {path: bytes}. index: interproc.ProjectIndex. 반환: {opens, calls}."""
    opens, calls = [], []
    for path, data in files.items():
        opens += _opens(path, data, macros, index.bindings[path], index.oa_vars[path])

    for path, data in files.items():
        root = astutil.tree(data, path=path)
        for node in astutil.walk(root):
            if node.type != "call_expression":
                continue
            fn = astutil.call_name(data, node)
            if fn not in _TRANSPORTS:
                continue
            spec = _TRANSPORTS[fn]
            args = astutil.arguments(node)
            code_expr = _arg(data, args, spec["code"])
            handle_expr = _arg(data, args, spec["handle"])
            buffers = {k: _arg(data, args, spec[k]) for k in ("in", "inlen", "out", "outlen")}
            transport_step = {"step": "transport", "function": fn, "file": path,
                              "line": astutil.line_of(node)}
            func = index.func_of(path, node)
            boundaries, reasons = interproc.resolve_transport(
                index, func, code_expr, handle_expr, transport_step, node.start_byte)

            base = {"abi": spec["abi"], "transport": fn, "file": path,
                    "line": astutil.line_of(node),
                    "handle_expr": handle_expr, "code_expr": code_expr,
                    "buffers": {"input": buffers["in"], "input_length": buffers["inlen"],
                                "output": buffers["out"], "output_length": buffers["outlen"]}}
            if boundaries:
                for b in boundaries:
                    calls.append({**base, "resolved": True,
                                  "ioctl": {"expr": code_expr, "resolved": True, **b["ioctl"]},
                                  "device": {"path": b["device"], "macro": b.get("device_macro")},
                                  "interprocedural": len(b["evidence_chain"]) > 3,
                                  "evidence_chain": b["evidence_chain"],
                                  "unsupported_reasons": []})
            else:
                calls.append({**base, "resolved": False,
                              "ioctl": {"expr": code_expr, "resolved": False},
                              "device": None, "evidence_chain": [transport_step],
                              "unsupported_reasons": reasons})
    return {"opens": opens, "calls": calls}
