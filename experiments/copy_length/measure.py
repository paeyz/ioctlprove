#!/usr/bin/env python3
"""세 후보 병목의 실제 크기를 측정한다(구현 전)."""
import collections
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from ioctl_fw import astutil, defuse, driverside, interproc, structs  # noqa: E402
from ioctl_fw.cpp import collect_macros, expand_includes  # noqa: E402

E2E = ROOT / "e2e"
COPY = {"memcpy", "memmove", "RtlCopyMemory", "RtlMoveMemory", "RtlCopyBytes",
        "RtlZeroMemory", "RtlFillMemory", "RtlZeroBytes", "memset",
        "RtlStringCbCopyA", "RtlStringCchCopyA", "RtlCopyUnicodeString"}
ALLOC = {"ExAllocatePool2", "ExAllocatePoolWithTag", "ExAllocatePoolZero",
         "ExAllocatePoolWithQuotaTag", "ExAllocatePool", "WdfMemoryCreate"}
BUFWORD = re.compile(r"buf|Buf|BUF|data|Data|ptr|Ptr", )


def rd(ps):
    o = {}
    for p in ps:
        fp = ROOT / p
        try:
            o[str(fp)] = fp.read_bytes()
        except OSError:
            pass
    return o


def main():
    specs = json.loads((E2E / "targets.json").read_text(encoding="utf-8"))
    res = {r["name"]: r for r in json.loads((E2E / "e2e_results.json").read_text(encoding="utf-8"))}
    c1 = collections.Counter(); c1ex = collections.defaultdict(list)
    c2 = collections.Counter(); c2ex = collections.defaultdict(list)
    c3 = collections.Counter(); c3ex = collections.defaultdict(list)
    for sp in specs:
        r = res.get(sp["name"], {})
        if not r.get("chain_verified"):
            continue
        drv, hdr = rd(sp["driver"]), rd(sp["header"])
        usr = rd(sp["user"]) or hdr or drv
        try:
            du = defuse.analyze(usr, drv, hdr)
            raw = {p: d.decode("utf-8", "replace") for g in (hdr, drv, usr) for p, d in g.items()}
            exp = expand_includes(raw)
            macros = collect_macros(exp)
            T = structs.parse_types({k: v.encode("utf-8") for k, v in exp.items()}, macros)
        except Exception as e:
            print(f"[{sp['name']}] 예외: {e}")
            continue
        inputs = set()
        for c in du.get("cases", []):
            if not c.get("supported"):
                continue
            inputs.add(c["input_buffer"]["var"])
            inputs |= {a["var"] for a in c.get("scalar_aliases", [])}
            inputs |= set((c["input_buffer"].get("length") or {}).get("vars") or [])
        for path, data in drv.items():
            try:
                root = astutil.tree(data)
            except Exception:
                continue
            for node in astutil.walk(root):
                if node.type != "call_expression":
                    continue
                fn = astutil.call_name(data, node)
                args = astutil.arguments(node)
                if fn in COPY and len(args) >= 3:
                    a = [astutil.source(data, x).strip() for x in args[:3]]
                    idents = set(re.findall(r"[A-Za-z_]\w*", " ".join(a)))
                    tainted = bool(idents & inputs)
                    lenarg = a[2]
                    lk = ("상수" if re.fullmatch(r"\d+|0[xX][0-9a-fA-F]+", lenarg)
                          else "sizeof" if lenarg.startswith("sizeof") else
                          ("입력유래" if set(re.findall(r"[A-Za-z_]\w*", lenarg)) & inputs else "기타"))
                    key = f"{'입력관련' if tainted else '무관'} / 길이={lk}"
                    c1[key] += 1
                    if len(c1ex[key]) < 3:
                        c1ex[key].append(f"{sp['name']}:{astutil.line_of(node)} {fn}({', '.join(a)})"[:110])
                if fn in ALLOC and len(args) >= 2:
                    sz = astutil.source(data, args[1]).strip()
                    ok = "상수/해석가능" if (re.fullmatch(r"[\w\s*+\-()]+", sz) and
                                       not (set(re.findall(r"[A-Za-z_]\w*", sz)) - set(macros)
                                            - {"sizeof"})) else "기타"
                    c3[f"{fn} / {ok}"] += 1
                    if len(c3ex[f"{fn} / {ok}"]) < 2:
                        c3ex[f"{fn} / {ok}"].append(f"{sp['name']}:{astutil.line_of(node)} size={sz}"[:100])
        try:
            ch = driverside.analyze_driver(drv, macros)
            idx = interproc.ProjectIndex(drv, macros)
            fi = idx.funcs.get(ch.get("handler"))
        except Exception:
            fi = None
        bad = {c["ioctl"] for c in du.get("cases", [])
               if not c.get("supported") and str(c.get("error", "")).startswith("처리 함수")}
        if fi and bad:
            cases = {}
            for nd in astutil.walk(fi.node):
                if nd.type == "case_statement":
                    v = nd.child_by_field_name("value")
                    if v is not None:
                        cases[astutil.source(fi.data, v)] = nd
            for nm in bad:
                nd = cases.get(nm)
                if nd is None:
                    c2["case 노드 미발견"] += 1
                    continue
                txt = astutil.source(fi.data, nd)
                calls = [x for x in astutil.walk(nd) if x.type == "call_expression"]
                has_sysbuf = bool(defuse._WDM_BUFEXPR.search(txt))
                passes_buf = any(
                    any(re.search(r"\b(?:" + "|".join(map(re.escape, inputs)) + r")\b",
                                  astutil.source(fi.data, a))
                        for a in astutil.arguments(x)) if inputs else False
                    for x in calls)
                k = ("case 안에 SystemBuffer 식 있음(미지원 형태)" if has_sysbuf else
                     "입력 변수를 인자로 넘김" if passes_buf else
                     "호출 있음(입력 인자 아님)" if calls else "호출 없음(입력 없는 case)")
                c2[k] += 1
                if len(c2ex[k]) < 3:
                    c2ex[k].append(f"{sp['name']}/{nm}")
    def dump(title, cnt, ex):
        print("=" * 90); print(title); print("=" * 90)
        tot = sum(cnt.values())
        for k, v in cnt.most_common():
            print(f"  {v:4d} ({v / tot * 100:5.1f}%)  {k}")
            for e in ex[k]:
                print(f"            예: {e}")
        print(f"  합계 {tot}")
    dump("C1 복사 API 호출", c1, c1ex)
    dump("C2 '처리 함수 미발견' case 의 모양", c2, c2ex)
    dump("C3 동적 버퍼 할당", c3, c3ex)
    (HERE / "measure.json").write_text(json.dumps(
        {"copy": c1, "nopf": c2, "alloc": c3}, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n→ {HERE / 'measure.json'}")


if __name__ == "__main__":
    main()
