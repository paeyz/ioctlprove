"""구조체/typedef/enum 파싱과 타입 폭·signedness 해석."""

import re

from . import astutil
from .cpp import blank_align_specifiers as cpp_blank_align, eval_const

TYPE_BITS = {
    "UINT": (32, False), "ULONG": (32, False), "DWORD": (32, False), "ULONG32": (32, False),
    "UINT32": (32, False), "u_int": (32, False), "unsigned int": (32, False), "unsigned": (32, False),
    "unsigned long": (32, False), "NTSTATUS": (32, True),
    "INT": (32, True), "LONG": (32, True), "LONG32": (32, True), "INT32": (32, True),
    "int": (32, True), "long": (32, True),
    "ULONGLONG": (64, False), "UINT64": (64, False), "ULONG64": (64, False), "DWORD64": (64, False),
    "unsigned long long": (64, False), "SIZE_T": (64, False), "size_t": (64, False),
    "LONGLONG": (64, True), "INT64": (64, True), "LONG64": (64, True), "long long": (64, True),
    "USHORT": (16, False), "WORD": (16, False), "UINT16": (16, False), "unsigned short": (16, False),
    "SHORT": (16, True), "INT16": (16, True), "short": (16, True),
    "UCHAR": (8, False), "BYTE": (8, False), "UINT8": (8, False), "unsigned char": (8, False),
    "CHAR": (8, True), "char": (8, True), "INT8": (8, True),
    "WCHAR": (16, False), "wchar_t": (16, False), "USHORT16": (16, False),
    "BOOLEAN": (8, False), "BOOL": (32, True), "LOGICAL": (32, False),
    "FLOAT": (32, True), "float": (32, True), "DOUBLE": (64, True), "double": (64, True),
    "ULONG_PTR": (64, False), "DWORD_PTR": (64, False), "SIZE_T64": (64, False),
    "LONG_PTR": (64, True), "SSIZE_T": (64, True), "INT_PTR": (64, True), "UINT_PTR": (64, False),
    "LARGE_INTEGER": (64, True), "ULARGE_INTEGER": (64, False),
    "uint8_t": (8, False), "int8_t": (8, True),
    "uint16_t": (16, False), "int16_t": (16, True),
    "uint32_t": (32, False), "int32_t": (32, True),
    "uint64_t": (64, False), "int64_t": (64, True),
    "uintptr_t": (64, False), "intptr_t": (64, True), "ptrdiff_t": (64, True),
    "u_char": (8, False), "u_short": (16, False), "u_long": (32, False),
}


WDK_ASSUMED_BITS = {
    "ADDRESS_FAMILY": (16, False),
    "ACCESS_MASK": (32, False),
    "LCID": (32, False), "LANGID": (16, False),
    "KPROCESSOR_MODE": (8, True), "KIRQL": (8, False),
    "SECURITY_INFORMATION": (32, False),
    "FILE_INFORMATION_CLASS": (32, True), "DEVICE_TYPE": (32, False),
    "NTSTATUS32": (32, True), "RTL_ATOM": (16, False),
}


PTR_TYPES = {
    "HANDLE", "PVOID", "LPVOID", "PVOID64", "HWND", "HKEY", "HMODULE", "HINSTANCE",
    "PCHAR", "PUCHAR", "PSTR", "PCSTR", "PWCHAR", "PWSTR", "PCWSTR", "LPSTR", "LPCSTR",
    "LPWSTR", "LPCWSTR", "PSHORT", "PUSHORT", "PLONG", "PULONG", "PINT", "PUINT",
    "PDWORD", "PBYTE", "PBOOLEAN", "PFILE_OBJECT", "PDEVICE_OBJECT", "PIRP", "PKEVENT",
    "PEPROCESS", "PETHREAD", "SOCKET", "WDFREQUEST", "WDFQUEUE", "WDFDEVICE", "WDFOBJECT",
    "WDFMEMORY", "WDFFILEOBJECT", "WDFDMATRANSACTION", "WDFTIMER", "WDFWORKITEM",
}


def _norm_type(text):
    return re.sub(r"\s+", " ", text.strip())


def _declarator_name_dims(node, data, consts):
    """declarator 노드에서 (이름, 배열차원리스트, 포인터수)."""
    name, dims, ptr = "", [], 0
    cur = node
    while cur is not None:
        if cur.type == "pointer_declarator":
            ptr += 1
            cur = cur.child_by_field_name("declarator")
        elif cur.type == "array_declarator":
            size = cur.child_by_field_name("size") or (cur.named_children[1] if len(cur.named_children) > 1 else None)
            dim = None
            if size is not None:
                dim = eval_const(astutil.source(data, size), consts)
            dims.append(dim)
            cur = cur.child_by_field_name("declarator")
        elif cur.type in ("field_identifier", "identifier", "type_identifier"):
            name = astutil.source(data, cur)
            break
        else:
            child = cur.child_by_field_name("declarator")
            if child is None:
                break
            cur = child
    return name, dims, ptr


class Types:
    def __init__(self):
        self.structs = {}
        self.alias = {}
        self.consts = {}
        self.enums = set()
        self.packs = {}
        self.unions = set()
        self.scalars = {}

    def resolve_var_type(self, type_text, macros):
        """변수 타입 표기(PVIRTIO_VSOCK_SELECT 등) -> (struct 이름, ptr) 또는 None."""
        t = _norm_type(type_text).replace("*", " *")
        ptr = t.count("*")
        base = t.replace("*", "").strip().split()[-1] if t.replace("*", "").strip() else ""
        if base in self.alias:
            sname, aptr = self.alias[base]
            return (sname, ptr + aptr)
        if base in self.structs:
            return (base, ptr)
        return None

    def field_type(self, struct_name, components, macros):
        """필드 경로 components(('field',n)/('index',e))를 따라 말단 타입 반환."""
        cur_struct = struct_name
        cur_type = None
        for kind, val in components:
            if kind == "index":
                continue
            fields = self.structs.get(cur_struct)
            if not fields:
                return None
            fld = next((f for f in fields if f["name"] == val), None)
            if not fld:
                return None
            cur_type = fld["type"]
            nt = _norm_type(cur_type)
            base = nt.replace("*", "").strip().split()[-1] if nt.replace("*", "").strip() else nt
            if base in self.alias:
                cur_struct = self.alias[base][0]
            elif base in self.structs:
                cur_struct = base
            else:
                cur_struct = None  # 스칼라 말단
        if cur_type is None:
            return None
        bits_signed = self._scalar(cur_type)
        return {"type": _norm_type(cur_type),
                "bits": bits_signed[0] if bits_signed else None,
                "signed": bits_signed[1] if bits_signed else None}

    SCALAR_FIELD = "(*)"

    def synth_scalar_struct(self, scalar_type):
        """스칼라 타입을 필드 하나짜리 합성 구조체로 등록하고 그 이름을 돌려준다."""
        base = _norm_type(scalar_type).replace("*", "").strip()
        if self._scalar(base) is None and base not in self.enums:
            return None
        name = "#scalar:" + base
        if name not in self.structs:
            self.structs[name] = [{"name": self.SCALAR_FIELD, "type": base,
                                   "dims": [None], "ptr": 0}]
        return name

    PTR_SIZE = 8
    MAX_ALIGN = 8

    def _scalar_size_align(self, type_text, ptr=0):
        size, align, _assumed = self._scalar_size_align_p(type_text, ptr)
        return (size, align)

    def _scalar_size_align_p(self, type_text, ptr=0):
        """(크기, 정렬, 추정여부). 추정여부 True = WDK 표에서 가져옴."""
        if ptr:
            return (self.PTR_SIZE, self.PTR_SIZE, False)
        nt = _norm_type(type_text).replace("*", "").strip()
        base = nt.split()[-1] if nt.split() else nt
        if base in self.enums:
            return (4, 4, False)
        if base in PTR_TYPES:
            return (self.PTR_SIZE, self.PTR_SIZE, False)
        sc = self._scalar(type_text)
        if sc:
            n = sc[0] // 8
            return (n, min(n, self.MAX_ALIGN), False)
        wk = WDK_ASSUMED_BITS.get(base)
        if wk:
            n = wk[0] // 8
            return (n, min(n, self.MAX_ALIGN), True)
        return (None, None, False)

    def _struct_of(self, type_text):
        nt = _norm_type(type_text).replace("*", "").strip()
        base = nt.split()[-1] if nt.split() else nt
        if base in self.alias:
            return self.alias[base][0]
        return base if base in self.structs else None

    _TRANSPARENT = re.compile(r"^DUMMY(?:UNION|STRUCT)NAME\d*$")

    def _member_struct(self, struct_name, member):
        """그 멤버의 타입이 가리키는 구조체 이름(아니면 None)."""
        for m in self.structs.get(struct_name) or []:
            if m.get("name") == member:
                return self._struct_of(m.get("type") or "")
        return None

    def offset_of(self, type_text, field_path):
        """`FIELD_OFFSET(T, f)` / `offsetof(T, f)` 의 값. 해석 못하면 None."""
        st = self._struct_of(type_text)
        if st is None:
            return None
        total = 0
        parts = [x.strip() for x in str(field_path).split(".") if x.strip()]
        if not parts:
            return None
        for part in parts:
            lay = self.layout(st) if st else None
            if not lay:
                return None
            fields = lay["fields"]
            if part in fields:
                total += fields[part][0]
                st = self._member_struct(st, part)
                continue
            hit = None
            for mname, info in fields.items():
                if not self._TRANSPARENT.match(mname):
                    continue
                inner = self._member_struct(st, mname)
                ilay = self.layout(inner) if inner else None
                if ilay and part in ilay["fields"]:
                    hit = (info[0] + ilay["fields"][part][0],
                           self._member_struct(inner, part))
                    break
            if hit is None:
                return None
            total += hit[0]
            st = hit[1]
        return total

    def field_size_of(self, type_text, field_path):
        """`FIELD_SIZE(T, f)` — 그 필드의 크기. 해석 못하면 None."""
        st = self._struct_of(type_text)
        parts = [x.strip() for x in str(field_path).split(".") if x.strip()]
        if st is None or not parts:
            return None
        for i, part in enumerate(parts):
            lay = self.layout(st) if st else None
            if not lay:
                return None
            fields = lay["fields"]
            if part not in fields:
                for mname, _info in fields.items():
                    if not self._TRANSPARENT.match(mname):
                        continue
                    inner = self._member_struct(st, mname)
                    ilay = self.layout(inner) if inner else None
                    if ilay and part in ilay["fields"]:
                        fields, st = ilay["fields"], inner
                        break
                else:
                    return None
            if i == len(parts) - 1:
                return fields[part][1]
            st = self._member_struct(st, part)
        return None

    def pack_of(self, struct_name):
        """그 구조체 정의가 `#pragma pack(n)` 영역 안이면 n, 아니면 None."""
        return self.packs.get(struct_name)

    def layout(self, struct_name, _seen=None):
        """구조체의 (필드별 오프셋/크기, 전체 크기, 정렬) 또는 None(해석 실패)."""
        _seen = _seen or set()
        if struct_name in _seen:
            return None
        fields = self.structs.get(struct_name)
        if not fields:
            return None
        pack = self.pack_of(struct_name)
        is_union = struct_name in self.unions
        out, off, salign = {}, 0, 1
        assumed = []
        for f in fields:
            inner = None if f.get("ptr") else self._struct_of(f["type"])
            if inner:
                sub = self.layout(inner, _seen | {struct_name})
                if sub is None:
                    return None
                esize, ealign = sub["size"], sub["align"]
                assumed.extend(sub.get("assumed_reasons") or [])
            else:
                esize, ealign, _asm = self._scalar_size_align_p(f["type"], f.get("ptr") or 0)
                if esize is None:
                    return None
                if _asm:
                    assumed.append(f"{struct_name}.{f['name']}: 타입 {f['type']!r} 폭을 "
                                   f"WDK 추정 표에서 가져옴")
            dims = f.get("dims") or []
            total = esize
            flexible = False
            for d in dims:
                if d is None:
                    flexible = True
                    total = 0
                elif isinstance(d, int):
                    total = total * d
                else:
                    return None
            if pack:
                ealign = min(ealign or 1, pack)
            fa = f.get("align")
            if fa:
                ealign = max(ealign or 1, fa)
            elif f.get("align_unresolved"):
                assumed.append(f"{struct_name}.{f['name']}: 정렬 지정자 "
                               f"{f.get('align_expr')!r} 값을 해석 못함")
            if is_union:
                if ealign:
                    salign = max(salign, ealign)
                out[f["name"]] = (0, total, ealign, esize, flexible)
                off = max(off, total)
                continue
            if ealign:
                off = (off + ealign - 1) // ealign * ealign
                salign = max(salign, ealign)
            out[f["name"]] = (off, total, ealign, esize, flexible)
            off += total
        size = (off + salign - 1) // salign * salign if salign else off
        return {"fields": out, "size": size, "align": salign,
                "assumed": bool(assumed), "assumed_reasons": assumed}

    _TYPENAME = re.compile(r"^(?:[A-Za-z_]\w*\s+)*[A-Za-z_]\w*\s*\**$")

    def sizeof(self, type_text, consts=None):
        """타입 표기의 바이트 크기 또는 None. 스칼라/포인터/구조체/별칭 모두 처리."""
        nt = _norm_type(type_text)
        if not self._TYPENAME.match(nt):
            return None
        ptr = nt.count("*")
        if ptr:
            return self.PTR_SIZE
        base = nt.replace("*", "").strip()
        base = base.split()[-1] if base.split() else base
        if base in self.alias and self.alias[base][1]:
            return self.PTR_SIZE
        st = self._struct_of(nt)
        if st:
            lay = self.layout(st)
            return lay["size"] if lay else None
        n, _a = self._scalar_size_align(nt)
        return n

    def pointee_sizeof(self, type_text, consts=None):
        """포인터 타입이 가리키는 것의 크기. `PCHAR`→1, `PULONG`→4, `PMY`→sizeof(MY)."""
        nt = _norm_type(type_text or "")
        if "*" in nt:
            return self.sizeof(nt.replace("*", "").strip(), consts)
        base = nt.split()[-1] if nt.split() else nt
        if base in self.alias and self.alias[base][1]:
            return self.sizeof(self.alias[base][0], consts)
        if base in PTR_TYPES and len(base) > 1 and base.startswith("P"):
            inner = base[1:]
            if self._scalar(inner) or inner in self.structs or inner in self.alias:
                return self.sizeof(inner, consts)
            if inner in ("VOID",):
                return 1
        if base in ("PVOID", "LPVOID"):
            return 1
        return None

    def path_extent(self, struct_name, components):
        """필드 경로가 차지하는 바이트 범위를 기호적으로 돌려준다."""
        cur = struct_name
        const, terms, elem, flexible = 0, [], None, False
        i, n = 0, len(components)
        while i < n:
            kind, val = components[i]
            if kind != "field":
                return None
            lay = self.layout(cur) if cur else None
            if lay is None or val not in lay["fields"]:
                return None
            off, total, _al, esize, flex = lay["fields"][val]
            const += off
            elem, flexible = esize, flexible or flex
            fields = self.structs.get(cur) or []
            fld = next((f for f in fields if f["name"] == val), None)
            dims = (fld.get("dims") if fld else None) or []
            j, used = i + 1, 0
            while j < n and components[j][0] == "index" and used < len(dims):
                stride = esize
                for d in dims[used + 1:]:
                    if not isinstance(d, int):
                        return None
                    stride *= d
                terms.append((components[j][1], stride))
                j += 1
                used += 1
            if j < n and components[j][0] == "index":
                return None
            i = j
            if i < n:
                nxt = None if (fld and fld.get("ptr")) else self._struct_of(fld["type"])
                if nxt is None:
                    return None
                cur = nxt
        if elem is None:
            return None
        return {"const": const, "terms": terms, "elem": elem, "flexible": flexible}

    def array_size(self, struct_name, components):
        """components 경로의 '마지막 배열 필드'의 첫 차원 크기(정수) 또는 None."""
        cur_struct = struct_name
        last = None
        for kind, val in components:
            if kind == "index":
                continue
            fields = self.structs.get(cur_struct)
            if not fields:
                return None
            fld = next((f for f in fields if f["name"] == val), None)
            if not fld:
                return None
            if fld.get("dims"):
                d = fld["dims"][0]
                last = d if isinstance(d, int) else None
            nt = _norm_type(fld["type"]).replace("*", "").strip()
            base = nt.split()[-1] if nt.split() else nt
            cur_struct = self.alias[base][0] if base in self.alias else (base if base in self.structs else None)
        return last

    def _scalar(self, type_text):
        nt = _norm_type(type_text).replace("*", "").strip()
        if nt in TYPE_BITS:
            return TYPE_BITS[nt]
        if nt in self.scalars:
            return self.scalars[nt]
        last = nt.split()[-1] if nt.split() else nt
        if last in TYPE_BITS:
            return TYPE_BITS[last]
        return self.scalars.get(last)


def parse_types(sources, macros):
    """sources: {path: bytes}. 모든 파일에서 구조체/typedef/enum 수집."""
    T = Types()
    prepped = {}
    for path, data in sources.items():
        try:
            prepped[path] = cpp_blank_align(data, macros)
        except Exception:
            prepped[path] = (data, [])
    for path, (data, _aligns) in prepped.items():
        root = astutil.tree(data, path=path)
        _collect_enums(root, data, T, macros)
        _collect_scalar_typedefs(root, data, T)
    merged = dict(macros)
    consts = {k: {"params": None, "body": str(v), "line": 0, "file": ""} for k, v in T.consts.items()}
    merged.update(consts)
    for path, (data, aligns) in prepped.items():
        root = astutil.tree(data, path=path)
        _collect_structs(root, data, T, merged, aligns)
    T._macros = merged
    return T


def _collect_scalar_typedefs(root, data, T):
    """`typedef <스칼라> NAME;` 형태의 스칼라 typedef 를 모은다."""
    out = {}
    for node in astutil.walk(root):
        if node.type != "type_definition":
            continue
        t = node.child_by_field_name("type")
        if t is None or t.type not in ("primitive_type", "sized_type_specifier", "type_identifier"):
            continue
        base = astutil.source(data, t).strip()
        names = [d for d in node.named_children
                 if d is not t and d.type in ("type_identifier", "primitive_type")]
        for d in names:
            nm = astutil.source(data, d).strip()
            if nm and nm != base:
                out.setdefault(nm, base)
    for _ in range(4):
        grew = False
        for nm, base in out.items():
            if nm in T.scalars:
                continue
            bs = T._scalar(base)
            if bs is not None:
                T.scalars[nm] = bs
                grew = True
        if not grew:
            break


def _collect_enums(root, data, T, macros):
    for node in astutil.walk(root):
        if node.type == "enum_specifier":
            nm = node.child_by_field_name("name")
            if nm is not None:
                T.enums.add(astutil.source(data, nm))
        if node.type == "type_definition":
            tnode = node.child_by_field_name("type")
            if tnode is not None and tnode.type == "enum_specifier":
                for d in node.named_children:
                    if d is tnode:
                        continue
                    nm2, _d, _p = _declarator_name_dims(d, data, {})
                    if nm2:
                        T.enums.add(nm2)
    for node in astutil.walk(root):
        if node.type != "enumerator_list":
            continue
        val = 0
        for en in node.named_children:
            if en.type != "enumerator":
                continue
            name = astutil.source(data, en.child_by_field_name("name"))
            vnode = en.child_by_field_name("value")
            if vnode is not None:
                ev = eval_const(astutil.source(data, vnode), macros)
                if ev is not None:
                    val = ev
            T.consts[name] = val
            val += 1


def _align_for_field(aligns, data, fd, prev_end):
    """필드 바로 앞에 붙은 정렬 지정자 구간을 찾는다."""
    if not aligns:
        return (None, None, None)
    best = None
    for s, e, val, expr in aligns:
        if e <= fd.start_byte and s >= prev_end:
            if data[e:fd.start_byte].strip() == b"":
                best = (s, e, val, expr)
    if best is None:
        return (None, None, None)
    return (best[2], best[2] is None, best[3])


def _struct_fields(body, data, consts, T=None, aligns=None):
    """구조체/공용체 본문의 필드 목록."""
    fields = []
    prev_end = body.start_byte
    for fd in body.named_children:
        if fd.type != "field_declaration":
            continue
        falign, fa_unres, fa_expr = _align_for_field(aligns, data, fd, prev_end)
        prev_end = fd.end_byte
        type_node = fd.child_by_field_name("type")
        type_text = astutil.source(data, type_node) if type_node else ""
        if (T is not None and type_node is not None
                and type_node.type in ("struct_specifier", "union_specifier")
                and type_node.child_by_field_name("body") is not None
                and type_node.child_by_field_name("name") is None):
            tag = f"__anon_{type_node.start_byte}"
            T.structs[tag] = _struct_fields(type_node.child_by_field_name("body"),
                                            data, consts, T, aligns)
            if type_node.type == "union_specifier":
                T.unions.add(tag)
            type_text = tag
        for ch in fd.named_children:
            if ch is type_node or ch.type in ("comment",):
                continue
            if ch.type in ("field_identifier", "array_declarator", "pointer_declarator"):
                name, dims, ptr = _declarator_name_dims(ch, data, consts)
                if name:
                    rec = {"name": name, "type": type_text, "dims": dims, "ptr": ptr}
                    if falign:
                        rec["align"] = falign
                    if fa_unres:
                        rec["align_unresolved"] = True
                        rec["align_expr"] = fa_expr
                    fields.append(rec)
    return fields


_PACK_RE = re.compile(rb"#\s*pragma\s+pack\s*\(([^)]*)\)")


def _pack_regions(data):
    """`#pragma pack` 영역을 (시작바이트, 정렬값) 변화점 목록으로 만든다."""
    pts, stack, cur = [], [], None
    for m in _PACK_RE.finditer(data):
        arg = m.group(1).decode("utf-8", "replace").strip().lower()
        toks = [t.strip() for t in arg.split(",") if t.strip()]
        if not toks:
            cur = None
        elif toks[0] == "push":
            stack.append(cur)
            cur = int(toks[1]) if len(toks) > 1 and toks[1].isdigit() else cur
        elif toks[0] == "pop":
            cur = stack.pop() if stack else None
        elif toks[0].isdigit():
            cur = int(toks[0])
        pts.append((m.end(), cur))
    return pts


def _pack_at(pts, pos):
    val = None
    for start, v in pts:
        if start <= pos:
            val = v
        else:
            break
    return val


def _collect_structs(root, data, T, consts, aligns=None):
    packs = _pack_regions(data)
    for node in astutil.walk(root):
        if node.type in ("struct_specifier", "union_specifier") and node.child_by_field_name("body"):
            nm = node.child_by_field_name("name")
            body = node.child_by_field_name("body")
            fields = _struct_fields(body, data, consts, T, aligns)
            _pk = _pack_at(packs, node.start_byte)
            _is_union = node.type == "union_specifier"
            if nm:
                T.structs[astutil.source(data, nm)] = fields
                if _is_union:
                    T.unions.add(astutil.source(data, nm))
                if _pk:
                    T.packs[astutil.source(data, nm)] = _pk
            parent = node.parent
            if parent and parent.type == "type_definition":
                tag = astutil.source(data, nm) if nm else f"__anon_{node.start_byte}"
                T.structs[tag] = fields
                if _is_union:
                    T.unions.add(tag)
                if _pk:
                    T.packs[tag] = _pk
                for decl in parent.named_children:
                    if decl is node:
                        continue
                    aname, _, aptr = _declarator_name_dims(decl, data, consts)
                    if aname:
                        T.alias[aname] = (tag, aptr)
