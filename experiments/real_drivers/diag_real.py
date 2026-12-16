#!/usr/bin/env python3
"""'S 의무를 못 만드는 이유'를 case 단위로 분해 측정한다."""
import collections
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from ioctl_fw import defuse, safety, structs  # noqa: E402
from ioctl_fw.cpp import collect_macros, expand_includes  # noqa: E402

E2E = ROOT / "real_drivers"
LEN_RE = re.compile(r"\b(\w*[Ll]ength|\w*[Ll]en|\w*[Ss]ize|bufSize|cb\w*)\b")


def rd(ps):
    o = {}
    for p in ps:
        fp = ROOT / p
        try:
            o[str(fp)] = fp.read_bytes()
        except OSError:
            pass
    return o


def flexible_arrays(T, struct):
    """선언 크기가 없는 꼬리 배열 필드 이름들."""
    out = []
    for f in (T.structs.get(struct) or []):
        if f.get("dims") and f["dims"][0] is None:
            out.append(f["name"])
    return out


def main():
    specs = json.loads((E2E / "targets_real.json").read_text(encoding="utf-8"))
    res = {r["name"]: r for r in json.loads((E2E / "e2e_real.json").read_text(encoding="utf-8"))}
    cls, rows = collections.Counter(), []
    lenguard_total = lenguard_dropped = 0
    for sp in specs:
        if not res.get(sp["name"], {}).get("defuse_supported"):
            continue
        drv, hdr = rd(sp["driver"]), rd(sp["header"])
        usr = rd(sp["user"]) or hdr or drv
        try:
            du = defuse.analyze(usr, drv, hdr)
            sf = safety.analyze(usr, drv, hdr)
            exp = expand_includes({p: d.decode("utf-8", "replace")
                                   for g in (hdr, drv, usr) for p, d in g.items()})
            macros = collect_macros(exp)
            T = structs.parse_types({k: v.encode("utf-8") for k, v in exp.items()}, macros)
        except Exception as e:
            print(f"[{sp['name']}] 예외: {e}")
            continue
        sfm = {c.get("ioctl"): c for c in sf.get("cases", [])}
        unk = sf.get("unknown") or []
        for c in du.get("cases", []):
            if not c.get("supported"):
                continue
            s = sfm.get(c["ioctl"], {})
            struct = c["input_buffer"]["struct"]
            obl = s.get("S_obligations") or []
            flex = flexible_arrays(T, struct)
            arr_acc = [a for a in c.get("accesses", []) if "[" in a["field"]]
            loops = [k for k in c.get("kernel_constraints", []) if k["effect"]["type"] == "loop_bound"]
            loop_fields = {f for k in loops for f in k["fields"]}
            idx = set()
            for a in arr_acc:
                idx |= set(re.findall(r"\[([^\]]+)\]", a["field"]))
            sym_idx = {x for x in idx if not x.isdigit()}
            kinds = sorted({o["kind"] for o in obl})
            if obl:
                k = "L5 의무 생성됨 (" + ",".join(kinds) + ")"
            elif not arr_acc and not flex:
                k = "L1 배열 필드/접근 없음"
            elif flex:
                k = "L2 가변 길이 배열(flexible array member)"
            elif sym_idx and not loops:
                k = "L3 기호 인덱스 + 루프 없음"
            elif loops and not loop_fields:
                k = "L4 루프 상한이 입력 필드 아님"
            else:
                k = "L6 기타"
            cls[k] += 1
            # 길이 가드 집계
            lg = [g for g in c.get("kernel_constraints", []) if LEN_RE.search(g["expr"])]
            lenguard_total += len(lg)
            dropped = [u for u in unk if u.get("what") == "kernel guard" and LEN_RE.search(u.get("expr", ""))]
            lenguard_dropped += len(dropped)
            rows.append({"driver": sp["name"], "ioctl": c["ioctl"], "struct": struct,
                         "class": k, "flex": flex, "arr_access": len(arr_acc),
                         "sym_idx": sorted(sym_idx), "loops": len(loops),
                         "len_guards": [g["expr"][:60] for g in lg], "obl": len(obl)})
    print("=" * 86)
    print("S 의무 미도출 원인 분해 (분석 성공 case)")
    print("=" * 86)
    tot = sum(cls.values())
    for k, v in cls.most_common():
        print(f"  {v:3d} ({v / tot * 100:5.1f}%)  {k}")
    print(f"  합계 {tot}건\n")
    print(f"길이 관련 커널 가드: 총 {lenguard_total}건 / Safety 에서 번역 불가로 버려진 것 {lenguard_dropped}건")
    print("\n주목 case:")
    for r in rows:
        if r["class"] in ("L2 가변 길이 배열(flexible array member)", "L3 기호 인덱스 + 루프 없음") or r["obl"]:
            print(f"  [{r['class'][:2]}] {r['driver']}/{r['ioctl']} struct={r['struct']} "
                  f"flex={r['flex']} 배열접근={r['arr_access']} 기호인덱스={r['sym_idx']} 루프={r['loops']} 의무={r['obl']}")
            if r["len_guards"]:
                print(f"        길이가드: {r['len_guards']}")
    (HERE / "diag.json").write_text(json.dumps({"classes": cls, "rows": rows}, ensure_ascii=False, indent=2),
                                    encoding="utf-8")
    print(f"\n→ {HERE / 'diag.json'}")


if __name__ == "__main__":
    main()
