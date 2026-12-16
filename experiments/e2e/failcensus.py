#!/usr/bin/env python3
"""체인 검증된 대상의 case 별 실패 사유를 **원인별로 분해**한다."""
import collections
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from ioctl_fw import defuse, structs  # noqa: E402
from ioctl_fw.cpp import collect_macros, expand_includes  # noqa: E402

SCALAR = {"CHAR", "UCHAR", "SHORT", "USHORT", "INT", "UINT", "LONG", "ULONG",
          "LONGLONG", "ULONGLONG", "BOOLEAN", "BYTE", "WORD", "DWORD", "NTSTATUS",
          "VOID", "WCHAR", "SIZE_T", "FLOAT", "DOUBLE", "HANDLE"}


def _base(t):
    t = (t or "").replace("*", " ").strip()
    for p in ("const ", "volatile ", "unsigned ", "signed ", "struct ", "union "):
        if t.startswith(p):
            t = t[len(p):].strip()
    u = t.upper()
    return u[1:] if u.startswith("P") and u[1:] in SCALAR else u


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
    specs = json.loads((HERE / "targets.json").read_text(encoding="utf-8"))
    res = {r["name"]: r for r in json.loads((HERE / "e2e_results.json").read_text(encoding="utf-8"))}
    cnt, types, ex = collections.Counter(), collections.Counter(), collections.defaultdict(list)
    for sp in specs:
        if not res.get(sp["name"], {}).get("chain_verified"):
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
        for c in du.get("cases", []):
            tag = sp["name"] + "/" + str(c.get("ioctl"))
            if c.get("supported"):
                cnt["지원(분석 성공)"] += 1
                continue
            err = c.get("error") or "기타"
            if err.startswith("버퍼 구조체 타입"):
                t = (c.get("input_buffer") or {}).get("decl_type")
                b = _base(t)
                types[str(t)] += 1
                if b in SCALAR:
                    k = "타입 해석 실패: 스칼라/문자 버퍼 → 구조체 필드 없음(정답)"
                elif b and not T.resolve_var_type(str(t), macros):
                    k = "타입 해석 실패: 구조체 정의 파일 미제공(WDK 등)"
                else:
                    k = "타입 해석 실패: 기타"
            elif err.startswith("입력 버퍼 없음"):
                k = "출력 전용 case → 공격자 입력 없음(정답)"
            elif err.startswith("처리 함수"):
                k = "처리 함수 미발견(입력 없는 case 포함)"
            else:
                k = err[:50]
            cnt[k] += 1
            if len(ex[k]) < 3:
                ex[k].append(tag)
    print("=" * 86)
    print("체인 검증 대상의 case 별 결과 — 원인 분해")
    print("=" * 86)
    tot = sum(cnt.values())
    for k, v in cnt.most_common():
        print(f"  {v:4d} ({v / tot * 100:4.1f}%)  {k}")
        for e in ex[k]:
            print(f"               예: {e}")
    print(f"\n  합계 {tot}건")
    print("\n타입 해석 실패의 선언 타입 분포:")
    for t, v in types.most_common(12):
        print(f"  {v:4d}  {t}")
    (HERE / "failcensus.json").write_text(
        json.dumps({"counts": cnt, "decl_types": types}, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n→ {HERE / 'failcensus.json'}")


if __name__ == "__main__":
    main()
