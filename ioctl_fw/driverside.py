"""드라이버 스캔: 장치명·심볼릭 링크·IOCTL 디스패치·switch case를 찾는다."""

import re

from . import astutil, names
from .cpp import eval_ctl_code

_CODE_FIELD = re.compile(r"\w*(?:Io|Fs)ControlCode\b")
_MAJOR_FUNCS = ("IRP_MJ_DEVICE_CONTROL", "IRP_MJ_FILE_SYSTEM_CONTROL")


def _code_names(data, fn, positional=True):
    """이 함수에서 IOCTL 코드를 담는 식별자들."""
    names = set()
    plist = fn.child_by_field_name("declarator")
    plist = plist.child_by_field_name("parameters") if plist is not None else None
    params = []
    if plist is not None:
        for pd in plist.named_children:
            if pd.type == "parameter_declaration":
                ids = [x for x in astutil.walk(pd) if x.type == "identifier"]
                if ids:
                    params.append(astutil.source(data, ids[-1]))
    if positional and len(params) == 5:
        names.add(params[4])
    for _ in range(3):  # 전이적 대입 몇 단계
        for nd in astutil.walk(fn):
            if nd.type not in ("assignment_expression", "init_declarator"):
                continue
            lf = "left" if nd.type == "assignment_expression" else "declarator"
            vf = "right" if nd.type == "assignment_expression" else "value"
            ln, rn = nd.child_by_field_name(lf), nd.child_by_field_name(vf)
            if ln is None or rn is None or ln.type != "identifier":
                continue
            rtxt = " ".join(astutil.source(data, rn).split())
            if re.search(r"\w\s*\(", rtxt) or "->" in rtxt or re.search(r"\w\s*\.", rtxt):
                continue
            if not re.fullmatch(r"[\w\s()&|^~<>+\-*/]+", rtxt):
                continue
            hit = (_CODE_FIELD.search(rtxt)
                   or any(re.search(r"\b" + re.escape(v) + r"\b", rtxt) for v in names))
            if hit:
                names.add(astutil.source(data, ln))
    return names


def _find_cases(data, root, handler, macros):
    """handler 함수 안의 디스패치 switch 에서 case 라벨을 수집."""
    for fn in astutil.walk(root):
        if fn.type != "function_definition":
            continue
        decl = astutil.source(data, fn.child_by_field_name("declarator"))
        if not re.search(r"\b" + re.escape(handler) + r"\s*\(", decl):
            continue
        codes = _code_names(data, fn)
        all_cases, first_decl, first_sw = [], astutil.line_of(fn), None
        taken = []
        for sw in astutil.walk(fn):
            if sw.type != "switch_statement":
                continue
            cond = astutil.source(data, sw.child_by_field_name("condition"))
            if not _CODE_FIELD.search(cond) and not any(
                    re.search(r"\b" + re.escape(v) + r"\b", cond) for v in codes):
                continue
            if any(a <= sw.start_byte < b for a, b in taken):
                continue
            taken.append((sw.start_byte, sw.end_byte))
            body = sw.child_by_field_name("body")
            stop = astutil.closing_brace(data, body.start_byte) if body else sw.end_byte
            section = data[sw.start_byte:stop].decode("utf-8", "replace")
            inner = [(x.start_byte - sw.start_byte, x.end_byte - sw.start_byte)
                     for x in astutil.walk(sw)
                     if x.type == "switch_statement" and x.start_byte != sw.start_byte]
            cases = []
            for m in re.finditer(r"(?m)(?:^|[{};:])[ \t]*case[ \t]+([A-Za-z_]\w*)[ \t]*:", section):
                if any(a <= m.start() < b for a, b in inner):
                    continue
                name = m.group(1)
                line = sw.start_point.row + section[:m.start()].count("\n") + 1
                resolved = eval_ctl_code(name, macros)
                cases.append({"name": name, "line": line,
                              "ioctl": {"resolved": resolved is not None, **(resolved or {})}})
            if first_sw is None:
                first_sw = astutil.line_of(sw)
            seen = {c["name"] for c in all_cases}
            all_cases += [c for c in cases if c["name"] not in seen]
        if all_cases or first_sw is not None:
            return {"handler_decl_line": first_decl,
                    "switch_line": first_sw, "cases": all_cases}
    return {"handler_decl_line": None, "switch_line": None, "cases": []}


def _dispatch_handler(data, root):
    """디스패치 핸들러 이름과 근거를 (framework별로) 찾는다."""
    wdm = wdf = None
    for node in astutil.walk(root):
        if node.type != "assignment_expression":
            continue
        left = astutil.source(data, node.child_by_field_name("left"))
        right = astutil.source(data, node.child_by_field_name("right")).strip()
        line = astutil.line_of(node)
        mj = None
        for cand in _MAJOR_FUNCS:
            if re.fullmatch(r"\s*[A-Za-z_]\w*\s*->\s*MajorFunction\s*\[\s*"
                            + cand + r"\s*\]\s*", left):
                mj = (cand, {"handler": right, "line": line,
                             "object": left.split("->")[0].strip()})
                break
            if re.fullmatch(r"\s*[A-Za-z_][\w.\->]*\[\s*" + cand + r"\s*\]\s*", left):
                mj = (cand, {"handler": right, "line": line,
                             "object": re.split(r"[\[.]|->", left.strip())[0]})
                break
        if mj is not None:
            cand, rec = mj
            rec["major"] = cand
            if wdm is None or (_MAJOR_FUNCS.index(cand)
                               < _MAJOR_FUNCS.index(wdm.get("major", _MAJOR_FUNCS[-1]))):
                wdm = rec
        elif re.fullmatch(r"\s*[A-Za-z_][\w.]*\.\s*EvtIoDeviceControl\s*", left):
            wdf = {"handler": right, "line": line}
        elif re.fullmatch(r"\s*[A-Za-z_][\w.]*\.\s*EvtIoInternalDeviceControl\s*", left):
            wdf = wdf or {"handler": right, "line": line, "kind": "internal"}
        elif re.fullmatch(r"\s*[A-Za-z_][\w.]*\.\s*EvtIoInCallerContext\s*", left):
            wdf = wdf or {"handler": right, "line": line, "kind": "caller-context"}
    return wdm, wdf


def _wdf_device(data, root, macros, bindings):
    """WDF 장치 식별: 이름/심볼릭 링크. 없으면 (None, None, {})."""
    nt = dos = None
    ev = {}
    for node in astutil.walk(root):
        if node.type != "call_expression":
            continue
        fn = astutil.call_name(data, node)
        args = astutil.arguments(node)
        scope = astutil.function_id(node)
        if fn == "WdfDeviceInitAssignName" and len(args) >= 2:
            b = bindings.get((scope, astutil.strip_amp(astutil.source(data, args[1]))))
            if b:
                nt = b
                ev["wdf_assign_name_line"] = astutil.line_of(node)
        elif fn == "WdfDeviceCreateSymbolicLink" and len(args) >= 2:
            b = bindings.get((scope, astutil.strip_amp(astutil.source(data, args[1]))))
            if b:
                dos = b
                ev["wdf_create_symlink_line"] = astutil.line_of(node)
    return nt, dos, ev


def _wdm_device(data, root, macros, bindings):
    """WDM 장치 식별: IoCreateDevice + IoCreateSymbolicLink 쌍(같은 함수 범위)."""
    created, links = [], []
    for node in astutil.walk(root):
        if node.type != "call_expression":
            continue
        fn = astutil.call_name(data, node)
        args = astutil.arguments(node)
        scope = astutil.function_id(node)
        line = astutil.line_of(node)
        if fn in ("IoCreateDevice", "IoCreateDeviceSecure") and len(args) >= 3:
            created.append((scope, astutil.strip_amp(astutil.source(data, args[2])), line))
        elif fn == "IoCreateSymbolicLink" and len(args) >= 2:
            links.append((scope, astutil.strip_amp(astutil.source(data, args[0])),
                          astutil.strip_amp(astutil.source(data, args[1])), line))
    for scope, nt_var, create_line in created:
        nt = bindings.get((scope, nt_var))
        if not nt:
            continue
        for lscope, dos_var, link_nt, link_line in links:
            if lscope != scope or link_nt != nt_var:
                continue
            dos = bindings.get((lscope, dos_var))
            if dos:
                return nt, dos, {"io_create_device_line": create_line,
                                 "io_create_symbolic_link_line": link_line,
                                 "nt_name_line": nt["line"], "dos_name_line": dos["line"]}
        return nt, None, {"io_create_device_line": create_line, "nt_name_line": nt["line"]}
    return None, None, {}


def _device_interfaces(data, root):
    """현대 WDF/WDM 의 디바이스 인터페이스(GUID) 등록 — 심볼릭 링크 대신 쓰인다."""
    out = []
    for node in astutil.walk(root):
        if node.type != "call_expression":
            continue
        fn = astutil.call_name(data, node)
        if fn in ("WdfDeviceCreateDeviceInterface", "IoRegisterDeviceInterface"):
            args = astutil.arguments(node)
            if len(args) >= 2:
                out.append({"api": fn, "line": astutil.line_of(node),
                            "guid": astutil.strip_amp(astutil.source(data, args[1]))})
    return out


def _callees(data, root, fname, depth=3):
    """fname 에서 호출로 도달하는 함수 이름들(깊이 제한). 디스패치 본체 추적용."""
    bodies = {}
    for fn in astutil.walk(root):
        if fn.type != "function_definition":
            continue
        d = astutil.source(data, fn.child_by_field_name("declarator"))
        m = re.match(r"\s*\**\s*([A-Za-z_]\w*)\s*\(", d)
        if m:
            bodies[m.group(1)] = fn
    seen, frontier = set(), [fname]
    for _ in range(depth):
        nxt = []
        for nm in frontier:
            fn = bodies.get(nm)
            if fn is None or nm in seen:
                continue
            seen.add(nm)
            for c in astutil.walk(fn):
                if c.type == "call_expression":
                    cn = astutil.call_name(data, c)
                    if cn and cn not in seen:
                        nxt.append(cn)
        frontier = nxt
    return seen


def _any_ioctl_switch(data, root, macros):
    """파일 안에서 디스패치 switch 를 가진 함수 이름 목록."""
    out = []
    for fn in astutil.walk(root):
        if fn.type != "function_definition":
            continue
        d = astutil.source(data, fn.child_by_field_name("declarator"))
        m = re.match(r"\s*\**\s*([A-Za-z_]\w*)\s*\(", d)
        if not m:
            continue
        codes = _code_names(data, fn, positional=False)
        for sw in astutil.walk(fn):
            if sw.type != "switch_statement":
                continue
            cond = sw.child_by_field_name("condition")
            if cond is None:
                continue
            ctxt = astutil.source(data, cond)
            if _CODE_FIELD.search(ctxt) or any(
                    re.search(r"\b" + re.escape(v) + r"\b", ctxt) for v in codes):
                out.append(m.group(1))
                break
    return out


def _find_cases_any(parsed, handler, macros):
    """핸들러 '정의'가 있는 파일을 모든 파일에서 찾아 case 를 수집."""
    best, bfile = {"handler_decl_line": None, "switch_line": None, "cases": []}, None
    for path, (data, root) in parsed.items():
        found = _find_cases(data, root, handler, macros)
        if found["cases"]:
            found["case_source"] = "handler"
            return found, path
        if found["handler_decl_line"] is not None and bfile is None:
            best, bfile = found, path
    reach = set()
    for path, (data, root) in parsed.items():
        reach |= _callees(data, root, handler)
    for path, (data, root) in parsed.items():
        for nm in _any_ioctl_switch(data, root, macros):
            if nm in reach:
                f2 = _find_cases(data, root, nm, macros)
                if f2["cases"]:
                    f2["case_source"] = f"callee:{nm}"
                    f2["dispatch_function"] = nm
                    return f2, path
    for path, (data, root) in parsed.items():
        for nm in _any_ioctl_switch(data, root, macros):
            f2 = _find_cases(data, root, nm, macros)
            if f2["cases"]:
                f2["case_source"] = f"switch-only:{nm}"
                f2["dispatch_function"] = nm
                return f2, path
    return best, bfile


def analyze_driver(files, macros):
    """드라이버 파일들을 합쳐서 하나의 디스패치 체인을 조립한다."""
    parsed = {}
    wdm_h = wdf_h = None
    nt = dos = None
    dev_ev = {}
    ifaces = []
    for path, data in files.items():
        try:
            root = astutil.tree(data, path=path)
        except Exception:
            continue
        parsed[path] = (data, root)
        bindings = names.unicode_bindings(data, macros, path=path)
        w1, w2 = _dispatch_handler(data, root)
        if w2 and wdf_h is None:
            wdf_h = dict(w2, file=path)
        if w1 and wdm_h is None:
            wdm_h = dict(w1, file=path)
        if nt is None and dos is None:
            n2, d2, e2 = _wdf_device(data, root, macros, bindings)
            if n2 or d2:
                nt, dos, dev_ev = n2, d2, e2
            else:
                n3, d3, e3 = _wdm_device(data, root, macros, bindings)
                if n3 or d3:
                    nt, dos, dev_ev = n3, d3, e3
        ifaces += _device_interfaces(data, root)

    handler = wdf_h or wdm_h
    framework = "WDF" if wdf_h else ("WDM" if wdm_h else None)
    if handler is None:
        return {"chain_verified": False, "framework": None, "cases": [],
                "nt_device": None, "dos_device": None, "handler": None,
                "device_interfaces": ifaces,
                "diagnostics": "IOCTL 디스패치 핸들러를 찾지 못함"
                               " (MajorFunction[IRP_MJ_DEVICE_CONTROL|IRP_MJ_FILE_SYSTEM_CONTROL]"
                               " / *.EvtIoDeviceControl)"}
    found, cfile = _find_cases_any(parsed, handler["handler"], macros)
    chain = {
        "framework": framework,
        "nt_device": nt["path"] if nt else None,
        "dos_device": dos["path"] if dos else None,
        "device_interfaces": ifaces,
        "handler": found.get("dispatch_function") or handler["handler"],
        "registered_handler": handler["handler"],
        "case_source": found.get("case_source"),
        "file": cfile or handler.get("file"),
        "evidence": {
            "device_name_macro": nt["macro"] if nt else None,
            "symlink_macro": dos["macro"] if dos else None,
            "dispatch_assign_line": handler.get("line"),
            "dispatch_assign_file": handler.get("file"),
            "cases_file": cfile,
            **dev_ev,
            **{k: found[k] for k in ("handler_decl_line", "switch_line")},
        },
        "cases": found["cases"],
    }
    dfs, seen = [], set()
    for nm in [chain["handler"], handler["handler"]]:
        if nm and nm not in seen:
            dfs.append(nm); seen.add(nm)
    for path, (data, root) in parsed.items():
        for nm in _any_ioctl_switch(data, root, macros):
            if nm not in seen:
                dfs.append(nm); seen.add(nm)
    chain["dispatch_functions"] = dfs
    known = {c["name"] for c in chain["cases"]}
    for nm in dfs:
        if nm == chain["handler"]:
            continue
        for path, (data, root) in parsed.items():
            extra = _find_cases(data, root, nm, macros)
            for c in extra["cases"]:
                if c["name"] in known:
                    continue
                known.add(c["name"])
                chain["cases"].append(dict(c, dispatch_function=nm, file=path))
    chain["chain_verified"] = bool(chain["handler"] and found["cases"])
    if not found["cases"]:
        chain["diagnostics"] = (f"핸들러 {chain['handler']} 는 찾았으나 "
                                f"switch(Io/FsControlCode) case 를 찾지 못함")
    elif not (nt or dos):
        chain["diagnostics"] = ("장치명/심볼릭 링크 미발견 — 드라이버 측 분석은 가능하나 "
                                "사용자 측 매칭은 불가" +
                                (f" (디바이스 인터페이스 {len(ifaces)}건 발견)" if ifaces else ""))
    return chain
