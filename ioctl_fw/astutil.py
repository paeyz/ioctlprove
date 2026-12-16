"""tree-sitter C/C++ 파싱과 AST 보조 함수."""

import ast
import re

import tree_sitter_c
from tree_sitter import Language, Parser

from . import cpp

PARSER = Parser(Language(tree_sitter_c.language()))

try:
    import tree_sitter_cpp
    PARSER_CPP = Parser(Language(tree_sitter_cpp.language()))
except Exception:
    PARSER_CPP = None

_CPP_SUFFIX = (".cpp", ".cxx", ".cc", ".hpp", ".hxx", ".c++")

_CPP_SNIFF = re.compile(
    rb"^[ \t]*(class|namespace)[ \t]+[A-Za-z_]"
    rb"|^[ \t]*template[ \t]*<"
    rb"|\b(public|private|protected)[ \t]*:"
    rb"|[A-Za-z_]\w*::[A-Za-z_~]", re.M)


def looks_cpp(data: bytes) -> bool:
    """내용이 C++ 인가. 주석/문자열은 제외하고 본다."""
    return bool(_CPP_SNIFF.search(cpp._mask_comments(data)))


def parser_for(path=None, data=None):
    """확장자 + 내용으로 문법을 고른다. C++ 문법이 없으면 C 문법으로 떨어진다."""
    if PARSER_CPP is None:
        return PARSER
    if path and str(path).lower().endswith(_CPP_SUFFIX):
        return PARSER_CPP
    if data is not None and looks_cpp(data):
        return PARSER_CPP
    return PARSER


_SAL = re.compile(
    rb"(?<![A-Za-z0-9_])"
    rb"(_[A-Za-z][A-Za-z0-9_]*_|IN|OUT|OPTIONAL|WSPAPI|WINAPIV?|NTAPI|APIENTRY|CALLBACK|FAR"
    rb"|__inline|__forceinline|__cdecl|__stdcall|__fastcall"
    rb"|__(?:inout|in|out|deref|ecount|bcount|field|range|success|checkReturn|typefix"
    rb"|reserved|notnull|maybenull|nullnullterminated|nullterminated|readableTo|writableTo"
    rb"|elem|byte|analysis|drv|callback|format|override|post|pre|blocksOn|control|kernel"
    rb"|data|refparam|valid|notvalid|string|struct|possibly)(?:_[A-Za-z0-9]+)*"
    rb")"
    rb"(?![A-Za-z0-9_])")


_SEH_KW = re.compile(rb"(?<![A-Za-z0-9_])(__try|__finally|__leave)(?![A-Za-z0-9_])")
_SEH_EXCEPT = re.compile(rb"(?<![A-Za-z0-9_.])(__except|except)\s*(?=\()")


def _blank(out, s, e):
    for i in range(s, e):
        if out[i] != 0x0A:
            out[i] = 0x20


def _balanced_end(data, j, n):
    """data[j] == '(' 일 때 균형 잡힌 닫는 괄호 다음 위치."""
    depth, k = 0, j
    while k < n:
        if data[k] == ord("("):
            depth += 1
        elif data[k] == ord(")"):
            depth -= 1
            if depth == 0:
                return k + 1
        k += 1
    return n


def sanitize(data: bytes) -> bytes:
    """SAL/호출규약/MSVC SEH 토큰을 같은 길이 공백으로 치환(바이트 오프셋 보존)."""
    out = bytearray(data)
    n = len(data)
    for m in _SEH_KW.finditer(data):
        _blank(out, m.start(), m.end())
    for m in _SEH_EXCEPT.finditer(data):
        j = m.end()
        while j < n and data[j] in (0x20, 0x09):
            j += 1
        e = _balanced_end(data, j, n) if j < n and data[j] == ord("(") else m.end()
        _blank(out, m.start(), e)
    for m in _SAL.finditer(data):
        s, e = m.start(), m.end()
        j = e
        while j < n and data[j] in (0x20, 0x09):
            j += 1
        if j < n and data[j] == ord("("):
            depth, k = 0, j
            while k < n:
                if data[k] == ord("("):
                    depth += 1
                elif data[k] == ord(")"):
                    depth -= 1
                    if depth == 0:
                        k += 1
                        break
                k += 1
            e = k
        for i in range(s, e):
            if out[i] != 0x0A:
                out[i] = 0x20
    return bytes(out)


def parse(data: bytes):
    return PARSER.parse(data).root_node


def prepare(data: bytes, path=None, macros=None):
    """파싱 전 정규화: 조건부 컴파일 분기 선택 → SAL/SEH 공백화."""
    selected, _dropped = cpp.select_config(data, path=path, macros=macros)
    return sanitize(selected)


_LEAVE_RE = re.compile(rb"(?<![A-Za-z0-9_])__leave(?![A-Za-z0-9_])")
_TRY_RE = re.compile(rb"(?<![A-Za-z0-9_])__try(?![A-Za-z0-9_])")
_FINALLY_RE = re.compile(rb"\s*(?:/\*.*?\*/\s*|//[^\n]*\n\s*)*__finally(?![A-Za-z0-9_])", re.S)
_JUMP_SCOPE_T = ("for_statement", "while_statement", "do_statement", "switch_statement")


def _seh_leave_rewrite(orig, prepped, parser):
    """`__try { A } __finally { B }` 의 `__leave` 를 점프 범위까지 모델링한다."""
    root = parser.parse(prepped).root_node
    blocks = []
    for m in _TRY_RE.finditer(orig):
        j = m.end()
        while j < len(orig) and orig[j:j + 1] in (b" ", b"\t", b"\r", b"\n"):
            j += 1
        if orig[j:j + 1] != b"{":
            continue
        blk = None
        stack = [root]
        while stack:
            nd = stack.pop()
            if nd.type == "compound_statement" and nd.start_byte == j:
                blk = nd
                break
            if nd.start_byte <= j < nd.end_byte:
                stack.extend(nd.named_children)
        if blk is None:
            continue
        fm = _FINALLY_RE.match(orig, blk.end_byte)
        blocks.append((m, blk, fm))
    spans = [(b.start_byte, b.end_byte) for _m, b, _f in blocks]
    out = bytearray(prepped)
    changed = False
    for m, blk, fm in blocks:
        if fm is None:
            continue
        leaves = [x for x in _LEAVE_RE.finditer(orig, blk.start_byte, blk.end_byte)]
        if not leaves:
            continue
        ok = True
        stack = [blk]
        while stack and ok:
            nd = stack.pop()
            if nd.type in ("break_statement", "continue_statement"):
                p, bound = nd.parent, False
                while p is not None and p.start_byte >= blk.start_byte and p.end_byte <= blk.end_byte:
                    if p.type in _JUMP_SCOPE_T and (nd.type == "break_statement" or p.type != "switch_statement"):
                        bound = True
                        break
                    p = p.parent
                if not bound:
                    ok = False
            stack.extend(nd.named_children)
        for lv in leaves:
            if not ok:
                break
            inner = [s for s in spans if s[0] <= lv.start() < s[1]]
            if min(inner, key=lambda s: s[1] - s[0]) != (blk.start_byte, blk.end_byte):
                ok = False
                break
            nd = root.descendant_for_byte_range(lv.start(), lv.start())
            p = nd
            while p is not None and p.start_byte >= blk.start_byte and p.end_byte <= blk.end_byte:
                if p.type in _JUMP_SCOPE_T and (p.start_byte, p.end_byte) != (blk.start_byte, blk.end_byte):
                    ok = False
                    break
                p = p.parent
        if not ok:
            continue
        out[m.start():m.end()] = b"do   "
        kw = fm.end() - 9
        out[kw:fm.end()] = b"while(0);"
        for lv in leaves:
            out[lv.start():lv.end()] = b"break  "
        changed = True
    return bytes(out) if changed else prepped


def tree(data: bytes, path=None, macros=None):
    """prepare 후 파싱한 root. source()에는 원본 data를 그대로 쓴다(오프셋 동일)."""
    parser = parser_for(path, data)
    prepped = prepare(data, path, macros)
    if b"__leave" in data and b"__finally" in data:
        prepped = _seh_leave_rewrite(data, prepped, parser)
    return parser.parse(prepped).root_node


def walk(node):
    yield node
    for child in node.named_children:
        yield from walk(child)


def source(data: bytes, node) -> str:
    return data[node.start_byte:node.end_byte].decode("utf-8", "replace") if node else ""


def line_of(node) -> int:
    return node.start_point.row + 1


def call_name(data: bytes, node) -> str:
    """call_expression의 함수 이름. (C++ 한정자/템플릿은 그대로 둔다)"""
    return source(data, node.child_by_field_name("function")).strip() if node.type == "call_expression" else ""


def arguments(call):
    node = call.child_by_field_name("arguments")
    return [c for c in node.named_children if c.type != "comment"] if node else []


def function_id(node) -> int:
    """node가 속한 함수 정의의 시작 바이트 (없으면 -1)."""
    cur = node
    while cur and cur.type != "function_definition":
        cur = cur.parent
    return cur.start_byte if cur else -1


def enclosing_function_name(data: bytes, node) -> str:
    cur = node
    while cur and cur.type != "function_definition":
        cur = cur.parent
    if not cur:
        return ""
    decl = cur.child_by_field_name("declarator")
    text = source(data, decl)
    m = re.search(r"([A-Za-z_]\w*)\s*\(", text)
    return m.group(1) if m else ""


def closing_brace(data: bytes, opening: int) -> int:
    """주석·문자열 속 중괄호를 건너뛰고 함수 본문의 끝 '}' 다음 위치를 찾는다."""
    depth = 0
    i = opening
    n = len(data)
    while i < n:
        if data.startswith(b"//", i):
            end = data.find(b"\n", i + 2)
            i = n if end < 0 else end
        elif data.startswith(b"/*", i):
            end = data.find(b"*/", i + 2)
            i = n if end < 0 else end + 2
        elif data[i] in (ord('"'), ord("'")):
            quote = data[i]
            i += 1
            while i < n and data[i] != quote:
                i += 2 if data[i] == ord("\\") else 1
            i += 1
        else:
            if data[i] == ord("{"):
                depth += 1
            elif data[i] == ord("}"):
                depth -= 1
                if depth == 0:
                    return i + 1
            i += 1
    return n


def c_string(expression: str) -> str:
    """C 문자열 리터럴(L"..." 포함)을 파이썬 문자열로. 아니면 ""."""
    m = re.fullmatch(r'\s*L?("(?:\\.|[^"\\])*")\s*', expression)
    return ast.literal_eval(m.group(1)) if m else ""


def strip_amp(expression: str) -> str:
    """'&var' / 'var' / '(CAST)&var' 에서 식별자만. 그 밖이면 "" (미지원 표시용)."""
    m = re.fullmatch(r"\s*(?:\(\s*[A-Za-z_]\w*\s*\**\s*\)\s*)?&?\s*([A-Za-z_]\w*)\s*",
                     expression)
    return m.group(1) if m else ""


_CAST = re.compile(r"^\s*\(\s*[A-Za-z_]\w*\s*\*?\s*\)\s*")


def strip_casts(expression: str) -> str:
    """선행 '&'와 C 캐스트((SOCKET),(HANDLE),(ULONG_PTR) 등)를 걷어낸 단순 식별자."""
    if not expression:
        return ""
    s = expression.strip()
    changed = True
    while changed:
        changed = False
        if s.startswith("&"):
            s = s[1:].strip(); changed = True
        m = _CAST.match(s)
        if m:
            s = s[m.end():].strip(); changed = True
    return s if re.fullmatch(r"[A-Za-z_]\w*", s) else ""


def enclosing_function(node):
    cur = node
    while cur and cur.type != "function_definition":
        cur = cur.parent
    return cur
