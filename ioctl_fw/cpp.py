"""경량 전처리기: #define 수집, 매크로 확장, 상수식/CTL_CODE 평가."""

import os
import re
from pathlib import Path

BUILTIN_TYPED_CONSTANTS = {"UNICODE_NULL": "WCHAR", "ANSI_NULL": "CHAR"}

BUILTIN_CONSTANTS = {
    "UNICODE_NULL": 0, "ANSI_NULL": 0,
    "METHOD_BUFFERED": 0, "METHOD_IN_DIRECT": 1,
    "METHOD_OUT_DIRECT": 2, "METHOD_NEITHER": 3,
    "FILE_ANY_ACCESS": 0, "FILE_READ_ACCESS": 1,
    "FILE_WRITE_ACCESS": 2, "FILE_READ_DATA": 1, "FILE_WRITE_DATA": 2,
    "FILE_DEVICE_BEEP": 0x01, "FILE_DEVICE_CD_ROM": 0x02, "FILE_DEVICE_CD_ROM_FILE_SYSTEM": 0x03, "FILE_DEVICE_CONTROLLER": 0x04,
    "FILE_DEVICE_DATALINK": 0x05, "FILE_DEVICE_DFS": 0x06, "FILE_DEVICE_DISK": 0x07, "FILE_DEVICE_DISK_FILE_SYSTEM": 0x08,
    "FILE_DEVICE_FILE_SYSTEM": 0x09, "FILE_DEVICE_INPORT_PORT": 0x0a, "FILE_DEVICE_KEYBOARD": 0x0b, "FILE_DEVICE_MAILSLOT": 0x0c,
    "FILE_DEVICE_MIDI_IN": 0x0d, "FILE_DEVICE_MIDI_OUT": 0x0e, "FILE_DEVICE_MOUSE": 0x0f, "FILE_DEVICE_MULTI_UNC_PROVIDER": 0x10,
    "FILE_DEVICE_NAMED_PIPE": 0x11, "FILE_DEVICE_NETWORK": 0x12, "FILE_DEVICE_NETWORK_BROWSER": 0x13, "FILE_DEVICE_NETWORK_FILE_SYSTEM": 0x14,
    "FILE_DEVICE_NULL": 0x15, "FILE_DEVICE_PARALLEL_PORT": 0x16, "FILE_DEVICE_PHYSICAL_NETCARD": 0x17, "FILE_DEVICE_PRINTER": 0x18,
    "FILE_DEVICE_SCANNER": 0x19, "FILE_DEVICE_SERIAL_MOUSE_PORT": 0x1a, "FILE_DEVICE_SERIAL_PORT": 0x1b, "FILE_DEVICE_SCREEN": 0x1c,
    "FILE_DEVICE_SOUND": 0x1d, "FILE_DEVICE_STREAMS": 0x1e, "FILE_DEVICE_TAPE": 0x1f, "FILE_DEVICE_TAPE_FILE_SYSTEM": 0x20,
    "FILE_DEVICE_TRANSPORT": 0x21, "FILE_DEVICE_UNKNOWN": 0x22, "FILE_DEVICE_VIDEO": 0x23, "FILE_DEVICE_VIRTUAL_DISK": 0x24,
    "FILE_DEVICE_WAVE_IN": 0x25, "FILE_DEVICE_WAVE_OUT": 0x26, "FILE_DEVICE_8042_PORT": 0x27, "FILE_DEVICE_NETWORK_REDIRECTOR": 0x28,
    "FILE_DEVICE_BATTERY": 0x29, "FILE_DEVICE_BUS_EXTENDER": 0x2a, "FILE_DEVICE_MODEM": 0x2b, "FILE_DEVICE_VDM": 0x2c,
    "FILE_DEVICE_MASS_STORAGE": 0x2d, "FILE_DEVICE_SMB": 0x2e, "FILE_DEVICE_KS": 0x2f, "FILE_DEVICE_CHANGER": 0x30,
    "FILE_DEVICE_SMARTCARD": 0x31, "FILE_DEVICE_ACPI": 0x32, "FILE_DEVICE_DVD": 0x33, "FILE_DEVICE_FULLSCREEN_VIDEO": 0x34,
    "FILE_DEVICE_DFS_FILE_SYSTEM": 0x35, "FILE_DEVICE_DFS_VOLUME": 0x36, "FILE_DEVICE_SERENUM": 0x37, "FILE_DEVICE_TERMSRV": 0x38,
    "FILE_DEVICE_KSEC": 0x39, "FILE_DEVICE_FIPS": 0x3a, "FILE_DEVICE_INFINIBAND": 0x3b, "FILE_DEVICE_VMBUS": 0x3e,
    "FILE_DEVICE_CRYPT_PROVIDER": 0x3f, "FILE_DEVICE_WPD": 0x40, "FILE_DEVICE_BLUETOOTH": 0x41, "FILE_DEVICE_MT_COMPOSITE": 0x42,
    "FILE_DEVICE_MT_TRANSPORT": 0x43, "FILE_DEVICE_BIOMETRIC": 0x44, "FILE_DEVICE_PMI": 0x45, "FILE_DEVICE_EHSTOR": 0x46,
    "FILE_DEVICE_DEVAPI": 0x47, "FILE_DEVICE_GPIO": 0x48, "FILE_DEVICE_USBEX": 0x49, "FILE_DEVICE_CONSOLE": 0x50,
    "FILE_DEVICE_NFP": 0x51, "FILE_DEVICE_SYSENV": 0x52, "FILE_DEVICE_VIRTUAL_BLOCK": 0x53, "FILE_DEVICE_POINT_OF_SERVICE": 0x54,
    "FILE_DEVICE_STORAGE_REPLICATION": 0x55, "FILE_DEVICE_TRUST_ENV": 0x56, "FILE_DEVICE_UCM": 0x57, "FILE_DEVICE_UCMTCPCI": 0x58,
    "FILE_DEVICE_PERSISTENT_MEMORY": 0x59, "FILE_DEVICE_NVDIMM": 0x5a, "FILE_DEVICE_HOLOGRAPHIC": 0x5b, "FILE_DEVICE_SDFXHCI": 0x5c,
    "FILE_DEVICE_UCMUCSI": 0x5d,
}

_DEFINE = re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)(\([^)]*\))?[ \t]*(.*)$")
_IDENT = re.compile(r"[A-Za-z_]\w*")
_SAFE_EXPR = re.compile(r"^[0-9xXa-fA-F_()<>&|^~+\-*/ \t]*$")
_INT_SUFFIX = re.compile(r"\b(0[xX][0-9a-fA-F]+|\d+)[uUlL]+\b")


_INCLUDE = re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.M)
_INCLUDE_ANGLE = re.compile(r'^\s*#\s*include\s+<([^>]+)>', re.M)


def _search_upward(base, rel, levels=4):
    """상위 levels 단계의 디렉터리(+ inc/include 하위)에서 rel 을 찾는다. 유일하면 반환."""
    hits, d = [], base
    for _ in range(levels):
        d = os.path.dirname(d)
        if not d or d in ("/", os.path.sep):
            break
        for sub in ("", "inc", "include"):
            c = os.path.normpath(os.path.join(d, sub, rel))
            if os.path.isfile(c):
                hits.append(c)
    uniq = sorted(set(hits))
    return uniq[0] if len(uniq) == 1 else None


def expand_includes(sources, max_files=400):
    """sources: {path: text}. 따옴표(#include "x.h") 인클루드를 따라가며 추가 파일을 모은다."""
    seen = dict(sources)
    queue = list(sources.items())
    while queue and len(seen) < max_files:
        path, text = queue.pop()
        base = os.path.dirname(os.path.abspath(path))
        cands = [(m.group(1), False) for m in _INCLUDE.finditer(text)]
        cands += [(m.group(1), True) for m in _INCLUDE_ANGLE.finditer(text)]
        for raw_rel, angle in cands:
            rel = raw_rel.replace("\\", "/")
            cand = None if angle else os.path.normpath(os.path.join(base, rel))
            if cand is None or not os.path.isfile(cand):
                cand = _search_upward(base, rel)
                if cand is None:
                    continue
            if cand in seen:
                continue
            try:
                t = Path(cand).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            seen[cand] = t
            queue.append((cand, t))
    return seen


def collect_macros(sources):
    """sources: {path: text}. 반환: name -> {params|None, body, line, file}."""
    macros = {}
    for path, text in sources.items():
        lines = text.splitlines()
        i = 0
        while i < len(lines):
            first = i + 1
            stmt = lines[i]
            while stmt.rstrip().endswith("\\") and i + 1 < len(lines):
                stmt = stmt.rstrip()[:-1] + " " + lines[i + 1].lstrip()
                i += 1
            m = _DEFINE.match(stmt)
            if m:
                name, params, body = m.group(1), m.group(2), m.group(3).strip()
                if name not in macros:
                    plist = None
                    if params is not None:
                        inner = params[1:-1].strip()
                        plist = [p.strip() for p in inner.split(",")] if inner else []
                    macros[name] = {"params": plist, "body": body, "line": first, "file": path}
            i += 1
    return macros


def _split_args(text):
    """최상위 쉼표로 인자 분리 (괄호 깊이 고려)."""
    args, depth, cur = [], 0, []
    for ch in text:
        if ch == "(":
            depth += 1; cur.append(ch)
        elif ch == ")":
            depth -= 1; cur.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(cur).strip()); cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip() or args:
        args.append("".join(cur).strip())
    return args


def expand(expr, macros, depth=0):
    """식 안의 매크로를 재귀적으로 확장. 객체형/함수형 모두 지원."""
    if depth > 40:
        return expr
    out = []
    i = 0
    while i < len(expr):
        m = _IDENT.match(expr, i)
        if not m:
            out.append(expr[i]); i += 1; continue
        name = m.group(0)
        j = m.end()
        macro = macros.get(name)
        if macro is None:
            out.append(name); i = j; continue
        if macro["params"] is None:
            out.append(expand(macro["body"], macros, depth + 1)); i = j
        else:
            k = j
            while k < len(expr) and expr[k] in " \t":
                k += 1
            if k >= len(expr) or expr[k] != "(":
                out.append(name); i = j; continue
            dep, p = 0, k
            while p < len(expr):
                if expr[p] == "(":
                    dep += 1
                elif expr[p] == ")":
                    dep -= 1
                    if dep == 0:
                        break
                p += 1
            arglist = _split_args(expr[k + 1:p])
            body = macro["body"]
            if len(arglist) == len(macro["params"]):
                def repl(mo, _args=arglist, _ps=macro["params"]):
                    tok = mo.group(0)
                    return _args[_ps.index(tok)] if tok in _ps else tok
                body = _IDENT.sub(repl, body)
            out.append(expand(body, macros, depth + 1)); i = p + 1
    return "".join(out)


_CHAR_LIT = re.compile(r"'((?:\\.|[^'\\])+)'")
_CHAR_ESC = {"n": 10, "t": 9, "r": 13, "0": 0, "a": 7, "b": 8, "f": 12, "v": 11,
             "\\": 92, "'": 39, '"': 34, "?": 63}


def _char_literal(text):
    """C 문자 상수를 정수로. 다문자 상수는 MSVC 처럼 big-endian 으로 묶는다."""
    out, i = [], 0
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text):
            nxt = text[i + 1]
            if nxt == "x":
                j = i + 2
                while j < len(text) and text[j] in "0123456789abcdefABCDEF":
                    j += 1
                if j == i + 2:
                    return None
                out.append(int(text[i + 2:j], 16)); i = j; continue
            if nxt not in _CHAR_ESC:
                return None
            out.append(_CHAR_ESC[nxt]); i += 2; continue
        ch = ord(text[i])
        if ch > 0xFF:
            return None
        out.append(ch); i += 1
    if not out or len(out) > 4:
        return None
    value = 0
    for b in out:
        value = (value << 8) | b
    return value


def eval_const(expr, macros):
    """상수식을 정수로. 평가 불가면 None."""
    expanded = expand(expr, macros, 0)

    def subst(mo):
        tok = mo.group(0)
        if tok in BUILTIN_CONSTANTS:
            return str(BUILTIN_CONSTANTS[tok])
        return tok

    expanded = _INT_SUFFIX.sub(r"\1", expanded)

    def _chr(mo):
        v = _char_literal(mo.group(1))
        return str(v) if v is not None else mo.group(0)

    expanded = _CHAR_LIT.sub(_chr, expanded)
    substituted = _IDENT.sub(subst, expanded)
    if not _SAFE_EXPR.match(substituted) or not substituted.strip():
        return None
    try:
        value = eval(substituted, {"__builtins__": {}}, {})  # noqa: S307 (허용 문자만 통과)
    except Exception:
        return None
    return value if isinstance(value, int) else None


def eval_ctl_code(name_or_expr, macros):
    """IOCTL 이름/식을 32비트 값으로. 반환: dict 또는 None."""
    expanded = expand(name_or_expr, macros, 0)
    m = re.search(r"CTL_CODE\s*\((.*)\)\s*$", expanded, re.DOTALL)
    if m:
        fields = _split_args(m.group(1))
        if len(fields) != 4:
            return None
        vals = [eval_const(f, macros) for f in fields]
        if any(v is None for v in vals):
            return None
        dev, func, method, access = vals
        value = ((dev << 16) | (access << 14) | (func << 2) | method) & 0xFFFFFFFF
        return {"value": value, "hex": f"0x{value:08X}", "device_type": dev,
                "function": func, "method": method, "access": access, "form": "CTL_CODE"}
    value = eval_const(expanded, macros)
    if value is None:
        return None
    value &= 0xFFFFFFFF
    return {"value": value, "hex": f"0x{value:08X}", "method": value & 3, "form": "constant"}


def resolve_string(name_or_expr, macros):
    """장치명 매크로(와이드 문자열 포함)를 파이썬 문자열로. 아니면 None."""
    from .astutil import c_string
    expanded = expand(name_or_expr, macros, 0).strip()
    s = c_string(expanded)
    return s or None


BUILD_CONFIG = {
    "_WIN64": 1, "_AMD64_": 1, "AMD64": 1, "_M_AMD64": 1, "_M_X64": 1,
    "DBG": 0, "_DEBUG": 0, "DEBUG": 0, "NDEBUG": 1,
    "_KERNEL_MODE": 1,
}

_CONDLINE = re.compile(rb"^[ \t]*#[ \t]*(if|ifdef|ifndef|elif|else|endif)\b[ \t]*(.*)$")
_DEFLINE = re.compile(rb"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)")
_UNDEFLINE = re.compile(rb"^[ \t]*#[ \t]*undef[ \t]+([A-Za-z_]\w*)")
_DEFINED_CALL = re.compile(r"defined\s*(?:\(\s*([A-Za-z_]\w*)\s*\)|([A-Za-z_]\w*))")


def _mask_comments(data: bytes) -> bytes:
    """주석·문자열을 같은 길이 공백으로 지운 사본. 지시문 탐지 전용."""
    out = bytearray(data)
    n, i = len(data), 0
    while i < n:
        two = data[i:i + 2]
        if two == b"/*":
            j = data.find(b"*/", i + 2)
            j = n if j < 0 else j + 2
        elif two == b"//":
            j = data.find(b"\n", i)
            j = n if j < 0 else j
        elif data[i] in (0x22, 0x27):  # " '
            q, j = data[i], i + 1
            while j < n and data[j] != q and data[j] != 0x0A:
                j += 2 if data[j] == 0x5C else 1
            j = min(j + 1, n)
        else:
            i += 1
            continue
        for k in range(i, j):
            if out[k] != 0x0A:
                out[k] = 0x20
        i = j
    return bytes(out)


EXPLICIT_UNDEFINED = set()


def _cond_value(kind, expr, defined_now, value_macros):
    """조건 지시문의 값. True / False / None(해석 불가)."""
    if kind in ("ifdef", "ifndef"):
        m = _IDENT.match(expr.strip())
        if not m:
            return None
        name = m.group(0)
        if name in EXPLICIT_UNDEFINED:
            return False if kind == "ifdef" else True
        if name not in defined_now:
            return None
        return True if kind == "ifdef" else False

    def sub_defined(mo):
        return "1" if (mo.group(1) or mo.group(2)) in defined_now else "0"

    text = _DEFINED_CALL.sub(sub_defined, expr)
    val = eval_const(text, value_macros)
    return None if val is None else bool(val)


def select_config(data: bytes, path=None, macros=None, config=None):
    """선택되지 않은 조건부 컴파일 분기를 같은 길이 공백으로 지운다."""
    cfg = BUILD_CONFIG if config is None else config
    base = {}
    for name, m in (macros or {}).items():
        if path is not None and m.get("file") == path:
            continue
        base[name] = m
    value_macros = dict(base)
    for name, v in cfg.items():
        value_macros[name] = {"params": None, "body": str(v), "line": 0, "file": "<config>"}

    scan = _mask_comments(data)
    out = bytearray(data)

    defined_now = set(cfg) | set(base)
    stack, dropped = [], []

    offs, pos = [], 0
    for line in scan.split(b"\n"):
        offs.append((pos, pos + len(line)))
        pos += len(line) + 1

    def blank(s, e):
        for k in range(s, e):
            if out[k] != 0x0A:
                out[k] = 0x20

    i = 0
    while i < len(offs):
        s, e = offs[i]
        line = scan[s:e]
        active = all(f["keep"] for f in stack)

        j, text = i, line
        while text.rstrip().endswith(b"\\") and j + 1 < len(offs):
            j += 1
            text = text.rstrip()[:-1] + b" " + scan[offs[j][0]:offs[j][1]].strip()
        span_end = offs[j][1]

        m = _CONDLINE.match(text)
        if m is None:
            if not active:
                blank(s, span_end)
            else:
                md = _DEFLINE.match(text) or _UNDEFLINE.match(text)
                if md:
                    name = md.group(1).decode()
                    if _DEFLINE.match(text):
                        defined_now.add(name)
                    else:
                        defined_now.discard(name)
            i = j + 1
            continue

        kind = m.group(1).decode()
        expr = m.group(2).decode("utf-8", "replace").strip()
        ln = i + 1

        if kind in ("if", "ifdef", "ifndef"):
            parent = active
            val = _cond_value(kind, expr, defined_now, value_macros) if parent else False
            keep = bool(val) if val is not None else True
            keep = keep and parent
            stack.append({"keep": keep, "taken": keep, "parent": parent,
                          "unknown": val is None, "line": ln, "cond": expr})
            if parent and not keep:
                dropped.append({"line": ln, "kind": kind, "cond": expr,
                                "reason": "조건이 거짓"})
        elif kind == "elif":
            if stack:
                f = stack[-1]
                if f["parent"] and not f["taken"]:
                    val = _cond_value("if", expr, defined_now, value_macros)
                    f["keep"] = bool(val) if val is not None else True
                    f["unknown"] = f["unknown"] or val is None
                else:
                    f["keep"] = False
                f["taken"] = f["taken"] or f["keep"]
                if f["parent"] and not f["keep"]:
                    dropped.append({"line": ln, "kind": "elif", "cond": expr,
                                    "reason": "앞 분기가 이미 선택됨" if f["taken"] else "조건이 거짓"})
        elif kind == "else":
            if stack:
                f = stack[-1]
                f["keep"] = f["parent"] and not f["taken"]
                if f["parent"] and not f["keep"]:
                    dropped.append({"line": ln, "kind": "else", "cond": f["cond"],
                                    "reason": "앞 분기가 이미 선택됨"})
                f["taken"] = True
        else:  # endif
            if stack:
                stack.pop()

        blank(s, span_end)
        i = j + 1

    return bytes(out), dropped


_ALIGN_FORMS = (
    re.compile(rb"__declspec\s*\(\s*align\s*\(\s*([^()]*?)\s*\)\s*\)"),
    re.compile(rb"__attribute__\s*\(\s*\(\s*aligned\s*\(\s*([^()]*?)\s*\)\s*\)\s*\)"),
    re.compile(rb"\bDECLSPEC_ALIGN\s*\(\s*([^()]*?)\s*\)"),
)
_ALIGN_BODY = tuple(re.compile(r.pattern.decode("ascii")) for r in _ALIGN_FORMS)


def _align_macro_names(macros):
    """본문이 정렬 지정자 하나인 object-like 매크로 이름 → 정렬식."""
    out = {}
    for name, m in (macros or {}).items():
        if m.get("params") is not None:
            continue
        body = (m.get("body") or "").strip()
        if not body:
            continue
        for rx in _ALIGN_BODY:
            mm = rx.fullmatch(body)
            if mm:
                out[name] = mm.group(1).strip()
                break
    return out


def align_specifiers(data: bytes, macros=None):
    """정렬 지정자의 바이트 구간 목록."""
    found = []
    masked = _mask_comments(data)
    for rx in _ALIGN_FORMS:
        for m in rx.finditer(masked):
            found.append((m.start(), m.end(), m.group(1).decode("utf-8", "replace").strip()))
    names = _align_macro_names(macros)
    if names:
        rx = re.compile(rb"\b(" + b"|".join(re.escape(n.encode()) for n in sorted(names)) + rb")\b")
        for m in rx.finditer(masked):
            found.append((m.start(), m.end(), names[m.group(1).decode()]))

    def _on_directive_line(pos):
        ls = masked.rfind(b"\n", 0, pos) + 1
        return masked[ls:pos].lstrip().startswith(b"#") or \
            masked[ls:ls + 40].lstrip().startswith(b"#")

    out = []
    for s, e, expr in found:
        if _on_directive_line(s):
            continue
        val = None
        try:
            v = eval_const(expr, macros or {})
            if isinstance(v, int) and v > 0:
                val = v
        except Exception:
            val = None
        out.append((s, e, val, expr))
    out.sort()
    pruned, last_end = [], -1
    for s, e, v, x in out:
        if s < last_end:
            continue
        pruned.append((s, e, v, x))
        last_end = e
    return pruned


def blank_align_specifiers(data: bytes, macros=None):
    """정렬 지정자를 같은 길이의 공백으로 지운다. 반환: (bytes, regions)."""
    regions = align_specifiers(data, macros)
    if not regions:
        return data, []
    b = bytearray(data)
    for s, e, _v, _x in regions:
        for i in range(s, e):
            if b[i] not in (0x0A, 0x0D):  # 줄 번호 보존
                b[i] = 0x20
    return bytes(b), regions


_LIT_SPLIT = re.compile(r'("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')')
_STMT_KW = re.compile(r"\b(?:if|return|break|continue|goto|for|while|do|__leave)\b")


def _subst_params(body, params, args):
    names = list(params)
    va = None
    if names and names[-1] in ("...", "__VA_ARGS__"):
        va = ", ".join(a.strip() for a in args[len(names) - 1:])
        names = names[:-1]
        args = args[:len(names)]
    if len(args) != len(names):
        return None
    amap = {p: a.strip() for p, a in zip(names, args)}
    if va is not None:
        amap["__VA_ARGS__"] = va

    def repl(mo):
        tok = mo.group(0)
        return amap.get(tok, tok)
    parts = _LIT_SPLIT.split(body)
    return "".join(pt if _LIT_SPLIT.fullmatch(pt or "") else _IDENT.sub(repl, pt) for pt in parts)


def _match_paren(text, k):
    """text[k] == '(' 의 짝 ')' 위치(리터럴 안의 괄호는 무시). 없으면 None."""
    dep, p = 0, k
    while p < len(text):
        lm = _LIT_SPLIT.match(text, p)
        if lm:
            p = lm.end(); continue
        c = text[p]
        if c == "(":
            dep += 1
        elif c == ")":
            dep -= 1
            if dep == 0:
                return p
        p += 1
    return None


def _split_args_lit(text):
    """최상위 쉼표로 인자 분리(괄호 깊이·리터럴 고려)."""
    out, dep, cur, p = [], 0, [], 0
    while p < len(text):
        lm = _LIT_SPLIT.match(text, p)
        if lm:
            cur.append(lm.group(0)); p = lm.end(); continue
        c = text[p]
        if c == "," and dep == 0:
            out.append("".join(cur)); cur = []
        else:
            if c in "([{":
                dep += 1
            elif c in ")]}":
                dep -= 1
            cur.append(c)
        p += 1
    out.append("".join(cur))
    return out


def expand_fn_macros(text, macros, depth=0):
    """text 안의 함수형 매크로 호출만 재귀 전개(객체형은 둔다). 실패하면 원문 유지."""
    if depth > 24:
        return text
    out, i = [], 0
    while i < len(text):
        lm = _LIT_SPLIT.match(text, i)
        if lm:
            out.append(lm.group(0)); i = lm.end(); continue
        m = _IDENT.match(text, i)
        if not m:
            out.append(text[i]); i += 1; continue
        name, j = m.group(0), m.end()
        mac = macros.get(name)
        if not isinstance(mac, dict) or mac.get("params") is None or "#" in str(mac.get("body") or ""):
            out.append(name); i = j; continue
        k = j
        while k < len(text) and text[k] in " \t\r\n":
            k += 1
        if k >= len(text) or text[k] != "(":
            out.append(name); i = j; continue
        p = _match_paren(text, k)
        if p is None:
            out.append(name); i = j; continue
        args = _split_args_lit(text[k + 1:p]) if text[k + 1:p].strip() else []
        body = _subst_params(str(mac.get("body") or ""), mac["params"], args)
        if body is None:
            out.append(text[i:p + 1]); i = p + 1; continue
        out.append(expand_fn_macros(body, macros, depth + 1)); i = p + 1
    return "".join(out)


_JUMP_KW = re.compile(r"\b(?:return|break|continue|goto|__leave)\b")


def is_stmt_macro(name, macros):
    """전개할 문장 매크로인가: 끝까지 전개한 본문에 점프(return/break/continue/goto/"""
    mac = macros.get(name)
    if not isinstance(mac, dict) or mac.get("params") is None or "#" in str(mac.get("body") or ""):
        return False
    body = expand_fn_macros(str(mac.get("body") or ""), macros)
    if _JUMP_KW.search(body):
        return True
    for prm in mac["params"]:
        if prm in ("...", "__VA_ARGS__"):
            continue
        P = r"\(?\s*\b%s\b\s*\)?" % re.escape(prm)
        if re.search(P + r"\s*(?:[-+*/%&|^]|<<|>>)?=(?!=)", body):
            return True
    return False
