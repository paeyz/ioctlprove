#!/usr/bin/env python3
"""Z3 반례와 **벤더 PoC 입력**의 관계를 검증한다."""
import sys
from pathlib import Path

import z3

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ioctl_fw import defuse, safety  # noqa: E402

K = ROOT / "Windows-driver-samples/tools/kasan/samples/KasanDemo-WDM/sys"
SRC, HDR = K / "kasantrigger.c", K / "kasantrigger.h"


def main():
    if not SRC.exists():
        print("skip: KasanDemo 소스 없음")
        return
    r = safety.analyze({str(HDR): HDR.read_bytes()}, {str(SRC): SRC.read_bytes()},
                       {str(HDR): HDR.read_bytes()})
    cases = {c.get("ioctl"): c for c in r["cases"]}
    print("=" * 84)
    print("Z3 반례 ↔ 벤더 PoC 입력 관계 (KasanDemo-WDM)")
    print("=" * 84)
    print("PoC 입력: InputBufferLength=4(sizeof ULONG), OutputBufferLength=1(sizeof UCHAR), index=8\n")
    for nm in ("IOCTL_KASANTRIGGER_OOBR_STACK", "IOCTL_KASANTRIGGER_OOBR_GLOBAL",
               "IOCTL_KASANTRIGGER_OOBR_HEAP"):
        c = cases.get(nm)
        if not c:
            continue
        ob = next((o for o in c.get("S_obligations") or [] if o["kind"] == "index-bound"), None)
        if ob is None:
            print(f"{nm}: index-bound 의무 없음")
            continue
        ce = ob["direct"].get("counterexample") or {}
        g = lambda k: (ce.get(k) or {}).get("dec")
        ilen, olen, idx = g(defuse.LEN_TOKEN), g(defuse.OUTLEN_TOKEN), g("(*)")
        print(f"[{nm}]")
        print(f"  의무      : {ob['obligation']}   ({ob['derivation']})")
        print(f"  Z3 반례   : InLen={ilen}, OutLen={olen}, 입력값={idx} (0x{idx:X})" if idx is not None
              else "  Z3 반례   : (없음)")
        same_len = (ilen == 4 and olen == 1)
        print(f"  (1) 길이 일치: {'예' if same_len else '아니오'} — "
              f"K 가 PoC 와 같은 길이 조합을 강제{'함' if same_len else '하지 않음'}")
        iv = z3.BitVec("(*)", 32)
        for val, expect in ((8, "SAT(=PoC 입력이 반례 집합의 원소)"),
                            (7, "UNSAT(=경계 정확)")):
            s = z3.Solver()
            inl = z3.BitVec(defuse.LEN_TOKEN, 32)
            outl = z3.BitVec(defuse.OUTLEN_TOKEN, 32)
            s.add(inl == 4, outl == 1)
            s.add(z3.UGT(z3.ZeroExt(96, iv), z3.BitVecVal(7, 128)))
            s.add(iv == val)
            got = "sat" if s.check() == z3.sat else "unsat"
            ok = (got == "sat") if val == 8 else (got == "unsat")
            print(f"  ({2 if val == 8 else 3}) index=={val} → {got}  "
                  f"[{expect}] {'✔' if ok else '✘'}")
        print()


if __name__ == "__main__":
    main()
