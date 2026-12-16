"""ioctl_fw 경계 매핑 회귀 테스트."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ioctl_fw import defuse, mapper, safety  # noqa: E402

V = ROOT / "kvm-guest-drivers-windows" / "viosock"
W = ROOT / "Windows-driver-samples" / "general" / "ioctl" / "wdm"
SNAP = ROOT / "eval/ground_truth" / "snapshots"


def _run(users, drivers, headers):
    def rd(ps):
        return {str(p): Path(p).read_bytes() for p in ps}
    return mapper.analyze(rd(users), rd(drivers), rd(headers))


def _have(*paths):
    return all(Path(p).is_file() for p in paths)


def _matched_cases(result):
    return {c["match"]["case"]["name"] for c in result["user"]["calls"] if c["match"]["matched"]}


def test_viosock_both_paths():
    """직접(DeviceIoControl)과 라이브러리(래퍼→NtDeviceIoControlFile) 경로를 함께 매핑."""
    files = [V / "inc/vio_sockets.h", V / "lib/viosocklib.c", V / "lib/native.c"]
    drv = [V / "sys/Device.c"]
    hdr = [V / "sys/public.h", V / "inc/vio_sockets.h", V / "sys/viosock.h"]
    if not _have(*files, *drv, *hdr):
        print("skip: viosock 소스 없음"); return
    r = _run(files, drv, hdr)
    assert r["framework_detected"] == "WDF"
    names = _matched_cases(r)
    assert {"IOCTL_GET_AF", "IOCTL_GET_CONFIG", "IOCTL_SELECT"} <= names, names
    sel = [c for c in r["user"]["calls"]
           if c["resolved"] and c["match"]["matched"] and c["match"]["case"]["name"] == "IOCTL_SELECT"][0]
    assert sel["interprocedural"] is True
    assert sel["transport"] == "NtDeviceIoControlFile"
    assert sel["device"]["path"] == "\\??\\Viosock"
    steps = [s["step"] for s in sel["evidence_chain"]]
    assert steps == ["transport", "arg_from_caller", "ioctl_constant", "opener_call", "opener_open"], steps
    print("ok viosock: ", sorted(names))


def test_wdm_pristine_direct():
    """원본 WDM 샘플: 직접 호출 4건 매핑(함수 간 추적 불필요)."""
    user = W / "exe/testapp.c"
    if not _have(user, W / "sys/sioctl.c", W / "sys/sioctl.h"):
        print("skip: WDM 소스 없음"); return
    r = _run([user], [W / "sys/sioctl.c"], [W / "sys/sioctl.h"])
    assert r["framework_detected"] == "WDM"
    assert r["capabilities"]["matched"] == 4, r["capabilities"]
    print("ok WDM: matched=4, interproc=", r["capabilities"]["user_calls_interprocedural"])


def _defuse(users, drivers, headers):
    def rd(ps):
        return {str(p): Path(p).read_bytes() for p in ps}
    return defuse.analyze(rd(users), rd(drivers), rd(headers))


def _select_case(result):
    return next(c for c in result["cases"] if c["ioctl"] == "IOCTL_SELECT")


def _count_guards(case):
    scal = {f["field"] for f in defuse._scalar_indexed_fields(case) if f["field"].endswith(".fd_count")}
    return [k for k in case["kernel_constraints"]
            if k["effect"]["type"] == "reject" and set(k["fields"]) & scal]


def test_defuse_pre_vs_post():
    """수정 전/후 커널 입력검증 구조를 소스에서 자동 구분(단일 합산 vs 필드별+합계)."""
    pre, post = SNAP / "pre", SNAP / "post"
    if not _have(pre / "Device.c", post / "Device.c", pre / "viosocklib.c"):
        print("skip: 스냅샷 없음"); return
    hdr = ["public.h", "viosock.h", "vio_sockets.h"]
    for d, expect_guards, struct_ok in ((pre, 1, True), (post, 2, True)):
        r = _defuse([d / "viosocklib.c", d / "native.c"], [d / "Device.c"], [d / h for h in hdr])
        c = _select_case(r)
        assert c["supported"] and c["input_buffer"]["struct"] == "_VIRTIO_VSOCK_SELECT"
        assert c["processing_function"] == "VIOSockSelect"
        scal = [f for f in defuse._scalar_indexed_fields(c) if f["field"].endswith(".fd_count")]
        assert len(scal) == 3, [f["field"] for f in scal]
        assert all((f["type"] or {}).get("bits") == 32 and (f["type"] or {})["signed"] is False for f in scal)
        assert len(_count_guards(c)) == expect_guards, [k["expr"] for k in _count_guards(c)]
        assert c["user_path"].startswith("library")
    print("ok defuse pre/post: pre=1 guard, post=2 guards, 3 count fields (UINT/32/unsigned)")


def test_defuse_direct_has_no_user_validation():
    """직접 경로(사용자 라이브러리 미제공): 커널 필드/가드는 찾되 사용자 검증은 없음."""
    pre = SNAP / "pre"
    if not _have(pre / "Device.c", pre / "vio_sockets.h"):
        print("skip: 스냅샷 없음"); return
    hdr = ["public.h", "viosock.h", "vio_sockets.h"]
    r = _defuse([pre / "vio_sockets.h"], [pre / "Device.c"], [pre / h for h in hdr])
    c = _select_case(r)
    assert c["supported"]
    assert len(_count_guards(c)) == 1
    assert not c["user_path"].startswith("library")
    print("ok defuse direct: 커널 K 식별, 사용자 검증 없음 →", c["user_path"])


def _safety(users, drivers, headers):
    def rd(ps):
        return {str(p): Path(p).read_bytes() for p in ps}
    return safety.analyze(rd(users), rd(drivers), rd(headers))


def test_safety_pre_sat_post_unsat():
    """수정 전: 직접 경로 K∧¬S SAT(취약). 수정 후: UNSAT(안전). 배열크기는 struct에서 도출."""
    pre, post = SNAP / "pre", SNAP / "post"
    if not _have(pre / "Device.c", post / "Device.c", pre / "viosocklib.c"):
        print("skip: 스냅샷 없음"); return
    hdr = ["public.h", "viosock.h", "vio_sockets.h"]
    rpre = _safety([pre / "viosocklib.c", pre / "native.c"], [pre / "Device.c"], [pre / h for h in hdr])
    cpre = next(c for c in rpre["cases"] if c.get("ioctl") == "IOCTL_SELECT")
    assert cpre["array_size_derived"] == 64
    assert any(o["direct"]["status"] == "sat" for o in cpre["S_obligations"])  # 직접: 취약
    assert all(o["library"]["status"] == "unsat" for o in cpre["S_obligations"])  # 라이브러리: U가 막음
    sat = next(o for o in cpre["S_obligations"] if o["direct"]["status"] == "sat")
    assert sat["direct"]["counterexample"], "모델 없음"

    rpost = _safety([post / "viosocklib.c", post / "native.c"], [post / "Device.c"], [post / h for h in hdr])
    cpost = next(c for c in rpost["cases"] if c.get("ioctl") == "IOCTL_SELECT")
    assert all(o["direct"]["status"] == "unsat" for o in cpost["S_obligations"])  # 수정 후: 안전
    print("ok safety: pre direct=SAT/library=UNSAT, post direct=UNSAT, array_size=64 (derived)")


def _safety_gt(users, drivers, headers, gt):
    def rd(ps):
        return {str(p): Path(p).read_bytes() for p in ps}
    import json
    gtd = json.loads(Path(gt).read_text(encoding="utf-8"))
    return safety.analyze(rd(users), rd(drivers), rd(headers), ground_truth=gtd)


def test_safety_write_target_oob_and_6of6():
    """실제 쓰기 대상 pPkt->Fds[uStartIndex+i]의 OOB-write S를 자동 도출·연결, GT 6/6."""
    pre, post = SNAP / "pre", SNAP / "post"
    gt = ROOT / "eval/ground_truth" / "ground_truth.json"
    if not _have(pre / "Device.c", post / "Device.c", pre / "viosocklib.c", gt):
        print("skip: 스냅샷/GT 없음"); return
    hdr = ["public.h", "viosock.h", "vio_sockets.h"]
    rpre = _safety_gt([pre / "viosocklib.c", pre / "native.c"], [pre / "Device.c"], [pre / h for h in hdr], gt)
    cpre = next(c for c in rpre["cases"] if c.get("ioctl") == "IOCTL_SELECT")
    assert cpre["write_target_S_connected"] is True
    wrows = [r for r in cpre["S_obligations"] if r["kind"] == "write-array"]
    assert wrows and all("pPkt->Fds" in r["target"] for r in wrows)  # 실제 쓰기 대상
    assert any(r["offset_sets"] for r in wrows)
    assert all(r["direct"]["status"] == "sat" for r in wrows)
    assert all(r["library"]["status"] == "unsat" for r in wrows)  # 라이브러리: U가 막음
    cum = next(r for r in wrows if len(r["offset_sets"]) == 2)
    m = cum["direct"]["counterexample"]
    v = lambda n: m[n]["dec"]
    assert v("FdCount[0]") <= v("Fdss[0].fd_count") and v("FdCount[1]") <= v("Fdss[1].fd_count")
    assert v("FdCount[0]") + v("FdCount[1]") + v("Fdss[2].fd_count") > cum["array_size"]
    assert cpre["ground_truth_6of6"]["achieved"].startswith("6/")

    rpost = _safety_gt([post / "viosocklib.c", post / "native.c"], [post / "Device.c"], [post / h for h in hdr], gt)
    cpost = next(c for c in rpost["cases"] if c.get("ioctl") == "IOCTL_SELECT")
    assert all(r["direct"]["status"] == "unsat" for r in cpost["S_obligations"] if r["kind"] == "write-array")
    assert cpost["ground_truth_6of6"]["achieved"].startswith("6/")
    print("ok write-S: pPkt->Fds OOB write auto-derived; pre direct=SAT/lib=UNSAT, post UNSAT; GT 6/6")


EVAL = ROOT / "experiments/gt_eval" / "cases"


def test_cast_widening_no_false_positive():
    """(ULONGLONG)캐스트 합산(오버플로 없는 올바른 수정)을 32bit 로 오인하지 않는다 → 오탐 금지."""
    d = EVAL / "s2_cast64_safe"
    if not _have(d / "Device.c", d / "viosocklib.c"):
        print("skip: s2 케이스 없음"); return
    hdr = ["public.h", "viosock.h", "vio_sockets.h"]
    r = _safety([d / "viosocklib.c", d / "native.c"], [d / "Device.c"], [d / h for h in hdr])
    c = next(x for x in r["cases"] if x.get("ioctl") == "IOCTL_SELECT")
    obs = c["S_obligations"]
    assert obs and all(o["direct"]["status"] == "unsat" for o in obs), \
        [(o["kind"], o["direct"]["status"]) for o in obs]
    print("ok cast-widening: (ULONGLONG) 합산 → 안전(UNSAT), 오탐 없음")


def test_no_obligation_verdict_is_unknown():
    """S 의무를 하나도 못 뽑으면 '안전'이 아니라 'unknown(분석불가)'으로 보고한다."""
    from ioctl_fw import structs
    types = structs.parse_types({"h": b"typedef struct _S{unsigned int c;} S;"}, {})
    case = {"ioctl": "IOCTL_X", "processing_function": "NoSuchFn",
            "input_buffer": {"var": "p", "struct": "_S"},
            "accesses": [], "kernel_constraints": [], "fields": [], "user_side": [],
            "scalar_aliases": [], "interproc_edges": []}
    vc = safety.verify_case(case, types, types._macros,
                            driver_files={"d": b"void NoSuchFn(){}"}, macros={})
    assert not vc["S_obligations"]
    assert "unknown" in vc["verdict"]["direct_path"] and "안전 아님" in vc["verdict"]["direct_path"]
    assert any(u.get("what") == "safety" for u in vc["unknown"])
    print("ok no-obligation: verdict=unknown (안전으로 오인하지 않음)")


def test_generic_names_write_s_generalizes():
    """필드명에 fd/fd_count 가 없어도 구조 기반 쓰기-S 가 취약을 잡는다(이름 비의존)."""
    d = EVAL / "g1_generic_wdf"
    if not _have(d / "Device.c", d / "viosocklib.c"):
        print("skip: g1 케이스 없음"); return
    hdr = ["public.h", "viosock.h", "vio_sockets.h"]
    r = _safety([d / "viosocklib.c", d / "native.c"], [d / "Device.c"], [d / h for h in hdr])
    c = next(x for x in r["cases"] if x.get("ioctl") == "IOCTL_SELECT")
    wr = [o for o in c["S_obligations"] if o["kind"] == "write-array"]
    assert wr and any(o["direct"]["status"] == "sat" for o in wr)  # 이름 달라도 취약 포착
    print("ok generic-names: 구조 기반 write-S 가 일반이름 드라이버에서도 취약 포착")


W7 = ROOT / "experiments/flow_compare" / "src"


def _defuse_case(driver_c, ioctl="IOCTL_T"):
    hdr = W7 / "t_common.h"
    r = _defuse([hdr], [driver_c], [hdr])
    return next(c for c in r["cases"] if c["ioctl"] == ioctl)


def _site_idx(case, effect):
    import re as _re
    out = set()
    for k in case["kernel_constraints"]:
        if k["effect"]["type"] == effect:
            for f in k["fields"]:
                out |= {int(m) for m in _re.findall(r"Sets\[(\d+)\]\.count", f)}
    return out


def test_return_value_propagation():
    """콜리가 '매개변수 필드'를 반환하면 호출부 실인자로 치환해 입력 필드에 연결한다."""
    if not _have(W7 / "t1_retval.c", W7 / "t_common.h"):
        print("skip: 케이스 없음"); return
    c = _defuse_case(W7 / "t1_retval.c")
    assert _site_idx(c, "reject") == {0}, c["kernel_constraints"]
    assert _site_idx(c, "loop_bound") == {0}
    al = [a for a in c["scalar_aliases"] if a.get("via", "").startswith("return")]
    assert al and al[0]["fields"] == ["Sets[0].count"], al
    print("ok return-prop: 반환값 → 입력 필드 연결(가드·루프)")


def test_return_prop_is_callsite_sensitive():
    """같은 헬퍼를 다른 인자로 부르면 호출부별로 서로 다른 필드에 연결(혼합 금지)."""
    if not _have(W7 / "t1fp_argsens.c"):
        print("skip: 케이스 없음"); return
    c = _defuse_case(W7 / "t1fp_argsens.c")
    assert _site_idx(c, "reject") == {0}, "가드는 SET_A 인자 호출 결과여야 함"
    assert _site_idx(c, "loop_bound") == {1}, "루프는 SET_B 인자 호출 결과여야 함"
    c2 = _defuse_case(W7 / "t2fp_otherobj.c")
    assert _site_idx(c2, "reject") == set() and _site_idx(c2, "loop_bound") == set()
    print("ok return-prop: 호출부별 구분(set0/set1), 타객체 미귀속")


def test_viosock_user_total_check_now_linked():
    """실제 viosock: 반환값 유래 사용자 총합 검사가 세 count 필드에 연결된다(기존 미지원 해소)."""
    pre = SNAP / "pre"
    if not _have(pre / "viosocklib.c", pre / "Device.c"):
        print("skip: 스냅샷 없음"); return
    hdr = ["public.h", "viosock.h", "vio_sockets.h"]
    r = _defuse([pre / "viosocklib.c", pre / "native.c"], [pre / "Device.c"], [pre / h for h in hdr])
    c = _select_case(r)
    us = c["user_side"]
    rf = [x for u in us for x in u.get("return_flows", []) if x["status"] == "resolved"]
    assert {x["field"] for x in rf} >= {"Fdss[0].fd_count", "Fdss[1].fd_count", "Fdss[2].fd_count"}, rf
    total = [g for u in us for g in u.get("user_constraints", [])
             if "+" in g["expr"] and len(g["fields"]) == 3]
    assert total, "총합 검사 가드가 세 필드에 연결되지 않음"
    print("ok viosock user: 총합 검사 → 세 count 필드 연결(반환값 전파)")


def test_interproc_index_concretized():
    """콜리의 `p->Sets[k]` 를 호출부 실인자로 구체화한다(심볼릭 잔존 없음)."""
    if not _have(W7 / "t3_interproc.c"):
        print("skip: 케이스 없음"); return
    c = _defuse_case(W7 / "t3_interproc.c")
    loops = [k for k in c["kernel_constraints"] if k["effect"]["type"] == "loop_bound"]
    assert loops, "콜리 루프를 못 찾음"
    flds = {f for k in loops for f in k["fields"]}
    assert flds == {"Sets[1].count"}, flds
    assert not any("[k]" in f for f in flds), flds  # 심볼릭 잔존 없음
    print("ok interproc-index: 콜리 Sets[k] → Sets[1] 구체화")


def test_interproc_index_callsite_precision():
    """같은 콜리를 입력(SET_A)과 타객체(SET_B)로 호출 → 입력에는 SET_A 만 귀속."""
    if not _have(W7 / "t3fp_othercaller.c"):
        print("skip: 케이스 없음"); return
    c = _defuse_case(W7 / "t3fp_othercaller.c")
    flds = {f for k in c["kernel_constraints"]
            if k["effect"]["type"] == "loop_bound" for f in k["fields"]}
    assert flds == {"Sets[0].count"}, flds
    print("ok interproc-index: 호출부 구분(타객체 SET_B 미귀속)")


def test_viosock_copy_loop_concretized():
    """실제 viosock: 복사 루프가 호출부별 Fdss[0/1/2] 로 구체화되고 binding 이 보존된다."""
    pre = SNAP / "pre"
    if not _have(pre / "Device.c", pre / "viosocklib.c"):
        print("skip: 스냅샷 없음"); return
    hdr = ["public.h", "viosock.h", "vio_sockets.h"]
    r = _defuse([pre / "viosocklib.c", pre / "native.c"], [pre / "Device.c"], [pre / h for h in hdr])
    c = _select_case(r)
    loops = [k for k in c["kernel_constraints"]
             if k["effect"]["type"] == "loop_bound" and k["function"] == "VIOSockSelectCopyFds"]
    flds = {f for k in loops for f in k["fields"]}
    assert flds == {"Fdss[0].fd_count", "Fdss[1].fd_count", "Fdss[2].fd_count"}, flds
    binds = {tuple(sorted((k.get("binding") or {}).get("iFdSet", "?") for _ in [0])) for k in loops}
    assert len(loops) == 3 and len(binds) == 3, (len(loops), binds)
    assert not any("iFdSet" in f["field"] for f in c["fields"]), [f["field"] for f in c["fields"]]
    print("ok viosock copy-loop: Fdss[iFdSet] → Fdss[0/1/2] (호출부별 3건)")


def _safety_case(driver_c, ioctl="IOCTL_T"):
    hdr = W7 / "t_common.h"
    r = _safety([hdr], [driver_c], [hdr])
    return next(c for c in r["cases"] if c.get("ioctl") == ioctl)


def test_structural_S_on_viosock():
    """viosock 읽기-S 가 이름 휴리스틱이 아니라 '루프 상한 ≤ 배열 크기' 구조로 도출된다."""
    pre = SNAP / "pre"
    if not _have(pre / "Device.c", pre / "viosocklib.c"):
        print("skip: 스냅샷 없음"); return
    hdr = ["public.h", "viosock.h", "vio_sockets.h"]
    r = _safety([pre / "viosocklib.c", pre / "native.c"], [pre / "Device.c"], [pre / h for h in hdr])
    c = next(x for x in r["cases"] if x.get("ioctl") == "IOCTL_SELECT")
    ro = [o for o in c["S_obligations"] if o["kind"] == "read-array"]
    assert len(ro) == 3 and all(o.get("derivation") == "structural" for o in ro), ro
    assert {o["field"] for o in ro} == {"Fdss[0].fd_count", "Fdss[1].fd_count", "Fdss[2].fd_count"}
    assert all("fd_array[i]" in o["target"] for o in ro), [o["target"] for o in ro]
    assert c["array_size_derived"] == 64
    print("ok structural-S: viosock 읽기-S 3건을 구조(루프↔배열)로 도출")


def test_structural_S_name_independent():
    """필드명이 전혀 다른 구조체(Sets/count/items)에서도 읽기-S 가 도출된다(이름 비의존)."""
    if not _have(W7 / "t0_direct.c"):
        print("skip: 케이스 없음"); return
    c = _safety_case(W7 / "t0_direct.c")
    ro = [o for o in c["S_obligations"] if o["kind"] == "read-array"]
    assert ro and all(o.get("derivation") == "structural" for o in ro), ro
    assert ro[0]["field"] == "Sets[0].count" and ro[0]["array_size"] == 64, ro[0]
    assert ro[0]["direct"]["status"] == "unsat"
    print("ok structural-S: 일반 이름(Sets/count/items)에서도 S 도출 + 가드 반영")


def test_use_point_after_return_helper():
    """필드를 반환만 하는 헬퍼 호출 때문에 그 뒤의 정당한 가드가 K 에서 빠지지 않는다."""
    if not _have(W7 / "t1_retval.c"):
        print("skip: 케이스 없음"); return
    c = _safety_case(W7 / "t1_retval.c")
    ro = [o for o in c["S_obligations"] if o["kind"] == "read-array"]
    assert ro and ro[0]["direct"]["status"] == "unsat", ro  # 가드가 반영돼 안전
    assert any("n > LIMIT" in g["reject_if"] for g in c["K_guards"]), c["K_guards"]
    print("ok use-point: 반환 헬퍼 뒤의 가드도 K 에 반영(UNSAT)")


def test_shared_pointer_alias_guard_translated():
    """`q = pReq` 뒤의 `q->Sets[0].count` 가드를 입력 필드 K 로 해석(공유 별칭)."""
    if not _have(W7 / "t2a_localalias.c"):
        print("skip: 케이스 없음"); return
    c = _safety_case(W7 / "t2a_localalias.c")
    ro = [o for o in c["S_obligations"] if o["kind"] == "read-array"]
    assert ro and ro[0]["direct"]["status"] == "unsat", ro  # 가드 반영 → 안전
    assert any("q->Sets" in g["reject_if"] for g in c["K_guards"]), c["K_guards"]
    assert not any("입력버퍼 밖 접근" in (u.get("reason") or "") for u in c["unknown"]), c["unknown"]
    print("ok shared-alias: q->... 가드가 입력 필드 K 로 번역(UNSAT)")


def test_shared_alias_only_certain_ones():
    """값 복사/모호한 별칭은 Safety 로 넘기지 않는다(viosock 는 전부 value-copy)."""
    pre = SNAP / "post"
    if not _have(pre / "Device.c", pre / "viosocklib.c"):
        print("skip: 스냅샷 없음"); return
    hdr = ["public.h", "viosock.h", "vio_sockets.h"]
    r = _defuse([pre / "viosocklib.c", pre / "native.c"], [pre / "Device.c"], [pre / h for h in hdr])
    c = _select_case(r)
    pa = c.get("pointer_aliases", [])
    assert pa, "별칭 레코드가 비었음"
    assert all(not a["certain"] for a in pa if a["kind"] == "value-copy"), pa
    assert all(a["kind"] in ("address-of", "ptr-copy", "field-store")
               for a in pa if a["certain"]), pa
    assert any(a["kind"] == "field-store" and a["certain"] and a["var"] == "pPkt"
               for a in pa), pa
    c2 = _defuse_case(W7 / "t2a_localalias.c") if _have(W7 / "t2a_localalias.c") else None
    if c2:
        assert any(a["kind"] == "ptr-copy" and a["certain"] for a in c2["pointer_aliases"])
    print("ok shared-alias: 확실한 포인터 별칭만 공유(값복사/모호 제외)")


def test_double_indirection_resolved():
    """`pp = &pReq` 뒤의 `(*pp)->Sets[0].count` 가 입력 필드로 귀속되고 K 로 번역된다."""
    name = "t2c_doubleptr.c"
    if not _have(W7 / name):
        print("skip: 케이스 없음"); return
    d = _defuse_case(W7 / name)
    assert any(a["kind"] == "indirect-1" and a["certain"] and a["var"] == "pp"
               for a in d["pointer_aliases"]), d["pointer_aliases"]
    assert _site_idx(d, "reject") == {0} and _site_idx(d, "loop_bound") == {0}
    c = _safety_case(W7 / name)
    ro = [o for o in c["S_obligations"] if o["kind"] == "read-array"]
    assert ro and ro[0]["direct"]["status"] == "unsat", ro
    assert any("(*pp)->Sets" in g["reject_if"] for g in c["K_guards"]), c["K_guards"]
    print("ok deref: (*pp)->... 가 입력 필드로 귀속 + K 번역(UNSAT)")


def test_deref_model_stays_conservative():
    """역참조 모델이 과하게 귀속하지 않는다: 깊은 간접/타객체는 미귀속."""
    if _have(W7 / "t2fp_otherobj.c"):
        d = _defuse_case(W7 / "t2fp_otherobj.c")
        assert _site_idx(d, "reject") == set() and _site_idx(d, "loop_bound") == set()
    if _have(W7 / "t2c_doubleptr.c"):
        d2 = _defuse_case(W7 / "t2c_doubleptr.c")
        assert all("(*)" not in f["field"] for f in d2["fields"]), [f["field"] for f in d2["fields"]]
    print("ok deref: 과잉 귀속 없음(타객체 미귀속, 경로에 deref 누출 없음)")


def test_field_store_alias_resolved():
    """`ctx.inner = pReq` 뒤의 `ctx.inner->Sets[0].count` 가 입력 필드로 귀속되고 K 로 번역된다."""
    if not _have(W7 / "t2b_structfield.c"):
        print("skip: 케이스 없음"); return
    d = _defuse_case(W7 / "t2b_structfield.c")
    assert any(a["kind"] == "field-store" and a["certain"] and a["var"] == "ctx"
               for a in d["pointer_aliases"]), d["pointer_aliases"]
    assert _site_idx(d, "reject") == {0} and _site_idx(d, "loop_bound") == {0}
    c = _safety_case(W7 / "t2b_structfield.c")
    ro = [o for o in c["S_obligations"] if o["kind"] == "read-array"]
    assert ro and ro[0]["direct"]["status"] == "unsat", ro
    assert any("ctx.inner->Sets" in g["reject_if"] for g in c["K_guards"]), c["K_guards"]
    print("ok field-store: ctx.inner->... 가 입력 필드로 귀속 + K 번역(UNSAT)")


def test_field_store_no_false_flow():
    """다른 객체를 담은 필드(c2.inner = &gOther)는 입력에 귀속되지 않는다."""
    if not _have(W7 / "t2fp_otherobj.c"):
        print("skip: 케이스 없음"); return
    d = _defuse_case(W7 / "t2fp_otherobj.c")
    assert _site_idx(d, "reject") == set() and _site_idx(d, "loop_bound") == set()
    assert all(a["var"] != "c2" for a in d["pointer_aliases"] if a["certain"]), d["pointer_aliases"]
    print("ok field-store: 타객체 필드는 미귀속(false flow 없음)")


def test_viosock_checkpkt_now_tracked():
    """실제 viosock: pPkt->pSelect 경유 CheckPkt 접근이 입력 필드로 귀속된다(기존 미지원 해소)."""
    pre = SNAP / "pre"
    if not _have(pre / "Device.c", pre / "viosocklib.c"):
        print("skip: 스냅샷 없음"); return
    hdr = ["public.h", "viosock.h", "vio_sockets.h"]
    r = _defuse([pre / "viosocklib.c", pre / "native.c"], [pre / "Device.c"], [pre / h for h in hdr])
    c = _select_case(r)
    assert any(a["kind"] == "field-store" and a["certain"] and a["var"] == "pPkt"
               for a in c["pointer_aliases"]), c["pointer_aliases"]
    chk = {a["field"] for a in c["accesses"] if a["function"] == "VIOSockSelectCheckPkt"}
    assert {"Fdss[0].fd_count", "Fdss[1].fd_count", "Fdss[2].fd_count"} <= chk, chk
    assert all(not a["certain"] for a in c["pointer_aliases"] if a["var"] == "pFds")
    print("ok viosock CheckPkt: pPkt->pSelect 경유 입력 필드 접근 포착")


W15 = ROOT / "experiments/flow_census" / "src"


def _safety_case15(driver_c):
    hdr = W15 / "t_common.h"
    r = _safety([hdr], [driver_c], [hdr])
    return next(c for c in r["cases"] if c.get("ioctl") == "IOCTL_T")


def test_nondominating_guard_not_counted_as_K():
    """조건 분기 안의 early-return 가드는 K 에 넣지 않는다(지배 미보장 → false-safe 방지)."""
    name = "d1_nondominating_guard.c"
    if not _have(W15 / name):
        print("skip: 프로브 없음"); return
    c = _safety_case15(W15 / name)
    ro = [o for o in c["S_obligations"] if o["kind"] == "read-array"]
    assert ro and any(o["direct"]["status"] == "sat" for o in ro), ro  # 취약이 정답
    assert not [g for g in c["K_guards"] if "count" in (g.get("reject_if") or "")], c["K_guards"]
    assert any("지배" in (u.get("reason") or "") for u in c["unknown"]), c["unknown"]
    print("ok no-false-safe: 중첩 가드는 K 제외 + 사유 기록(SAT 유지)")


def test_reassigned_scalar_alias_not_used_as_K():
    """입력과 무관하게 재대입된 스칼라는 별칭으로 쓰지 않는다(K 오귀속 → false-safe 방지)."""
    name = "d2_scalar_reassigned.c"
    if not _have(W15 / name):
        print("skip: 프로브 없음"); return
    d = _defuse([W15 / "t_common.h"], [W15 / name], [W15 / "t_common.h"])
    dc = next(x for x in d["cases"] if x.get("ioctl") == "IOCTL_T")
    assert all(a["var"] != "n" for a in dc["scalar_aliases"]), dc["scalar_aliases"]
    c = _safety_case15(W15 / name)
    ro = [o for o in c["S_obligations"] if o["kind"] == "read-array"]
    assert ro and any(o["direct"]["status"] == "sat" for o in ro), ro  # 취약이 정답
    print("ok no-false-safe: 재대입 스칼라는 별칭 미등록(SAT 유지)")


def test_reassigned_pointer_alias_not_used_as_K():
    """다른 객체로 재대입된 포인터 별칭도 K 로 쓰지 않는다."""
    name = "d3_ptr_reassigned.c"
    if not _have(W15 / name):
        print("skip: 프로브 없음"); return
    c = _safety_case15(W15 / name)
    ro = [o for o in c["S_obligations"] if o["kind"] == "read-array"]
    assert ro and any(o["direct"]["status"] == "sat" for o in ro), ro
    assert not [g for g in c["K_guards"]
                if "count" in (g.get("reject_if") or "")], c["K_guards"]
    print("ok no-false-safe: 재대입 포인터는 K 제외(SAT 유지)")


def test_dominating_nested_guard_recovered():
    """중첩이지만 사용 지점을 '실제로 지배'하는 가드는 K 에 포함된다(과보수 회복)."""
    name = "r1_dominating_nested_guard.c"
    if not _have(W15 / name):
        print("skip: 복구 프로브 없음"); return
    d = _defuse([W15 / "t_common.h"], [W15 / name], [W15 / "t_common.h"])
    dc = next(x for x in d["cases"] if x.get("ioctl") == "IOCTL_T")
    rej = [k for k in dc["kernel_constraints"]
           if k["effect"]["type"] == "reject" and any(".count" in f for f in k["fields"])]
    assert rej and all(k["dominates_use"] is True for k in rej), rej
    c = _safety_case15(W15 / name)
    ro = [o for o in c["S_obligations"] if o["kind"] == "read-array"]
    assert ro and all(o["direct"]["status"] == "unsat" for o in ro), ro  # 안전이 정답
    assert c["K_guards"], c["K_guards"]
    print("ok dominance: 지배하는 중첩 가드 복구(K 포함 → UNSAT)")


def test_reaching_def_recovers_reassigned_scalar():
    """재대입 변수도 사용 지점에 도달하는 정의로 연결된다(가드별 바인딩)."""
    name = "r2_scalar_reassigned_after.c"
    if not _have(W15 / name):
        print("skip: 복구 프로브 없음"); return
    d = _defuse([W15 / "t_common.h"], [W15 / name], [W15 / "t_common.h"])
    dc = next(x for x in d["cases"] if x.get("ioctl") == "IOCTL_T")
    rej = [k for k in dc["kernel_constraints"] if k["effect"]["type"] == "reject"]
    assert rej and rej[0].get("alias_bindings"), rej  # n → 필드식 바인딩
    assert "Sets[0].count" in str(rej[0]["fields"]), rej[0]
    c = _safety_case15(W15 / name)
    ro = [o for o in c["S_obligations"] if o["kind"] == "read-array"]
    assert ro and all(o["direct"]["status"] == "unsat" for o in ro), ro
    assert any("n > LIMIT" in g["reject_if"] for g in c["K_guards"]), c["K_guards"]
    print("ok reaching-def: 재대입 스칼라의 도달 정의로 K 복구(UNSAT)")


def test_ast_dominance_uses_byte_keys():
    """tree-sitter 노드 identity 함정 회귀 방지: 지배 판정이 바이트 키로 동작."""
    from ioctl_fw import astutil as _au
    from ioctl_fw import defuse as _du
    src = W15 / "r1_dominating_nested_guard.c"
    if not _have(src):
        print("skip: 복구 프로브 없음"); return
    data = _au.sanitize(src.read_bytes())
    root = _au.tree(data)
    fn = next(n for n in _au.walk(root)
              if n.type == "function_definition" and "R1Process" in _au.source(data, n)[:160])
    inner = next(n for n in _au.walk(fn) if n.type == "if_statement")
    chain = [x.type for x in _du._chain(inner, fn)]
    assert "function_definition" not in chain and "translation_unit" not in chain, chain
    print("ok byte-keys: 조상 체인이 함수 경계에서 정확히 멈춤")


W17 = ROOT / "experiments/e2e" / "src"


def _w17_cases(driver_c):
    hdr = W17 / "common.h"
    r = _defuse([hdr], [driver_c], [hdr])
    return {c["ioctl"]: c for c in r["cases"]}


def test_per_case_input_buffer_not_shared():
    """공용 PVOID 버퍼를 case 마다 다른 타입으로 캐스트하면 case 별로 해석한다."""
    if not _have(W17 / "percase.c", W17 / "common.h"):
        print("skip: 케이스 없음"); return
    cs = _w17_cases(W17 / "percase.c")
    a, b = cs["IOCTL_W17_A"], cs["IOCTL_W17_B"]
    assert a["supported"] and b["supported"], (a.get("error"), b.get("error"))
    assert a["input_buffer"]["struct"] == "_WA", a["input_buffer"]
    assert b["input_buffer"]["struct"] == "_WB", b["input_buffer"]
    fa = {f["field"] for f in a["fields"]}
    fb = {f["field"] for f in b["fields"]}
    assert fa and not any(x.startswith("b") for x in fa), fa  # B 필드 유입 없음
    assert fb and not any(x.startswith("a") for x in fb), fb  # A 필드 유입 없음
    print("ok per-case: 공용 버퍼의 case 별 캐스트/필드를 분리 귀속(_WA/_WB)")


def test_output_only_case_is_not_input():
    """출력 전용(RetrieveOutputBuffer) case 는 입력 버퍼로 대체 귀속하지 않는다."""
    if not _have(W17 / "percase.c"):
        print("skip: 케이스 없음"); return
    c = _w17_cases(W17 / "percase.c")["IOCTL_W17_C"]
    assert c["supported"] is False, c
    assert "출력 전용" in (c.get("error") or ""), c.get("error")
    print("ok output-only: 커널 쓰기 버퍼를 공격자 입력으로 오귀속하지 않음")


def test_shared_pre_switch_retrieve_still_attributed():
    """switch 앞에서 한 번만 retrieve 하는 관용구는 모든 case 에 그대로 귀속한다."""
    if not _have(W17 / "shared.c"):
        print("skip: 케이스 없음"); return
    cs = _w17_cases(W17 / "shared.c")
    a, b = cs["IOCTL_W17_A"], cs["IOCTL_W17_B"]
    assert a["supported"] and b["supported"], (a.get("error"), b.get("error"))
    assert a["input_buffer"]["struct"] == "_WB" == b["input_buffer"]["struct"]
    assert {f["field"] for f in a["fields"]} >= {"bmode"}, a["fields"]
    print("ok shared-retrieve: switch 앞 공유 retrieve 는 case 전체에 귀속")


def test_break_guard_counted_only_when_it_protects_use():
    """`if (bad) break;` 는 그 case 의 가드(K)지만, 루프만 벗어나는 break 는 가드가 아니다."""
    if not _have(W17 / "escape.c", W17 / "percase.c"):
        print("skip: 케이스 없음"); return
    hdr = W17 / "common.h"
    ok = _safety([hdr], [W17 / "percase.c"], [hdr])
    ca = next(c for c in ok["cases"] if c.get("ioctl") == "IOCTL_W17_A")
    assert ca["S_obligations"] and all(o["direct"]["status"] == "unsat" for o in ca["S_obligations"])
    r = _safety([hdr], [W17 / "escape.c"], [hdr])
    ea = next(c for c in r["cases"] if c.get("ioctl") == "IOCTL_W17_A")
    eb = next(c for c in r["cases"] if c.get("ioctl") == "IOCTL_W17_B")
    assert any(o["direct"]["status"] == "sat" for o in ea["S_obligations"]), ea
    assert any(o["direct"]["status"] == "sat" for o in eb["S_obligations"]), eb
    bg = [k for k in _defuse_case_of(W17 / "escape.c", "IOCTL_W17_B")["kernel_constraints"]
          if (k["effect"] or {}).get("exit") == "break"]
    assert bg and all(k["dominates_use"] is False for k in bg), bg
    print("ok break-guard: 보호하는 break 만 K (루프 탈출 break 는 false-safe 유발 안 함)")


def _defuse_case_of(driver_c, ioctl):
    hdr = W17 / "common.h"
    r = _defuse([hdr], [driver_c], [hdr])
    return next(c for c in r["cases"] if c["ioctl"] == ioctl)


def test_processing_function_found_two_levels_down():
    """case → 래퍼 → 실제 처리(retrieve) 처럼 2단계 아래의 처리 함수도 찾는다."""
    if not _have(W17 / "deep.c"):
        print("skip: 케이스 없음"); return
    c = _defuse_case_of(W17 / "deep.c", "IOCTL_W17_A")
    assert c["supported"], c.get("error")
    assert c["processing_function"] == "W17DeepCore", c["processing_function"]
    assert c["input_buffer"]["struct"] == "_WB"
    assert {f["field"] for f in c["fields"]} >= {"bmode"}
    print("ok deep-pf: 2단계 아래 처리 함수 탐색(깊이 제한 BFS)")


W18 = ROOT / "experiments/s_diag" / "src"


def _w18(driver_c):
    hdr = W18 / "common.h"
    r = safety.analyze({str(hdr): hdr.read_bytes()},
                       {str(driver_c): driver_c.read_bytes()},
                       {str(hdr): hdr.read_bytes()})
    return {c.get("ioctl"): c for c in r["cases"]}


def _st(case, kind):
    return [o["direct"]["status"] for o in (case.get("S_obligations") or []) if o["kind"] == kind]


def test_buffer_length_obligation():
    """접근 바이트 범위 <= 입력 버퍼 실제 길이 의무를 타입 레이아웃에서 도출한다."""
    if not _have(W18 / "len.c", W18 / "common.h"):
        print("skip: 케이스 없음"); return
    cs = _w18(W18 / "len.c")
    assert _st(cs["IOCTL_W18_A"], "buffer-length") == ["unsat"], cs["IOCTL_W18_A"]["S_obligations"]
    assert "sat" in _st(cs["IOCTL_W18_B"], "buffer-length"), cs["IOCTL_W18_B"]["S_obligations"]
    cst = _st(cs["IOCTL_W18_C"], "buffer-length")
    assert cst and all(x == "unsat" for x in cst), cs["IOCTL_W18_C"]["S_obligations"]
    bad = next(o for o in cs["IOCTL_W18_B"]["S_obligations"]
               if o["kind"] == "buffer-length" and o["direct"]["status"] == "sat")
    assert "__ioctl_input_length" in (bad["direct"].get("counterexample") or {})
    print("ok length-S: 짧은 버퍼 OOB 포착 / 최소길이·가변배열 안전 증명")


def test_index_bound_obligation_and_precision():
    """커널 배열을 입력 유래 인덱스로 접근하는 경계 의무 + 오탐/보류 경계."""
    if not _have(W18 / "index.c"):
        print("skip: 케이스 없음"); return
    cs = _w18(W18 / "index.c")
    assert _st(cs["IOCTL_W18_A"], "index-bound") == ["sat"], cs["IOCTL_W18_A"]["S_obligations"]
    assert _st(cs["IOCTL_W18_B"], "index-bound") == ["unsat"], cs["IOCTL_W18_B"]["S_obligations"]
    assert _st(cs["IOCTL_W18_C"], "index-bound") == ["unknown"], cs["IOCTL_W18_C"]["S_obligations"]
    vuln = next(o for o in cs["IOCTL_W18_A"]["S_obligations"] if o["kind"] == "index-bound")
    ce = vuln["direct"].get("counterexample") or {}
    assert any(v.get("dec", 0) > 15 for v in ce.values() if isinstance(v, dict)), ce
    assert cs["IOCTL_W18_C"]["verdict"]["direct_path"].startswith("unknown"), \
        cs["IOCTL_W18_C"]["verdict"]
    print("ok index-S: 미검증 인덱스 SAT / 검증됨 UNSAT / 번역불가 unknown")


def test_scalar_input_buffer_and_arg_propagation():
    """스칼라 입력 버퍼(`*(PULONG)SystemBuffer`)와 그 값의 함수 간 전파."""
    k = ROOT / "Windows-driver-samples/tools/kasan/samples/KasanDemo-WDM/sys/kasantrigger.c"
    h = ROOT / "Windows-driver-samples/tools/kasan/samples/KasanDemo-WDM/sys/kasantrigger.h"
    if not _have(k, h):
        print("skip: KasanDemo 소스 없음"); return
    d = _defuse([h], [k], [h])
    c = next(x for x in d["cases"] if x.get("ioctl") == "IOCTL_KASANTRIGGER_OOBR_STACK")
    assert c["supported"] and c["input_buffer"]["struct"].startswith("#scalar:"), c["input_buffer"]
    vias = {a.get("via") for a in c["scalar_aliases"]}
    assert "scalar-input" in vias and "scalar-arg" in vias, c["scalar_aliases"]
    iu = c.get("index_uses") or []
    assert any(x["array"] == "StackVariable" and x["array_size"] == 8 for x in iu), iu
    print("ok scalar-input: 스칼라 입력 + 인자 전파 + 커널 배열 인덱스 포착")


def test_real_driver_oob_detected_with_counterexample():
    """실제(의도적으로 취약한) 드라이버 KasanDemo-WDM 의 OOB 읽기를 반례와 함께 탐지."""
    k = ROOT / "Windows-driver-samples/tools/kasan/samples/KasanDemo-WDM/sys/kasantrigger.c"
    h = ROOT / "Windows-driver-samples/tools/kasan/samples/KasanDemo-WDM/sys/kasantrigger.h"
    if not _have(k, h):
        print("skip: KasanDemo 소스 없음"); return
    r = safety.analyze({str(h): h.read_bytes()}, {str(k): k.read_bytes()}, {str(h): h.read_bytes()})
    cs = {c.get("ioctl"): c for c in r["cases"]}
    for name, arr in (("IOCTL_KASANTRIGGER_OOBR_STACK", "StackVariable"),
                      ("IOCTL_KASANTRIGGER_OOBR_GLOBAL", "GlobalVariable")):
        c = cs[name]
        ob = next(o for o in c["S_obligations"] if o["kind"] == "index-bound")
        assert ob["direct"]["status"] == "sat", ob
        assert ob["array_size"] == 8 and arr in ob["target"], ob
        ce = ob["direct"]["counterexample"]
        assert any(v.get("dec", 0) > 7 for v in ce.values() if isinstance(v, dict)), ce
        assert c["verdict"]["direct_path"].startswith("VULNERABLE"), c["verdict"]
    heap = cs["IOCTL_KASANTRIGGER_OOBR_HEAP"]
    hob = [o for o in (heap.get("S_obligations") or []) if o["kind"] == "index-bound"]
    assert hob and hob[0]["direct"]["status"] == "sat", hob
    assert hob[0]["derivation"] == "index-alloc-size", hob[0]
    assert heap["verdict"]["direct_path"].startswith("VULNERABLE"), heap["verdict"]
    print("ok real-OOB: KasanDemo stack/global/heap OOB 3건 모두 반례 탐지")


def test_wdm_length_check_proves_safe():
    """실제 WDM 샘플(event)의 `InputBufferLength < SIZEOF_X` 검사를 K 로 번역해 안전 증명."""
    e = ROOT / "Windows-driver-samples/general/event/wdm/event.c"
    h = ROOT / "Windows-driver-samples/general/event/wdm/public.h"
    if not _have(e, h):
        print("skip: event 샘플 없음"); return
    r = safety.analyze({str(h): h.read_bytes()}, {str(e): e.read_bytes()}, {str(h): h.read_bytes()})
    c = next(x for x in r["cases"] if x.get("ioctl") == "IOCTL_REGISTER_EVENT")
    bl = [o for o in c["S_obligations"] if o["kind"] == "buffer-length"]
    assert bl and all(o["direct"]["status"] == "unsat" for o in bl), bl
    assert any("InputBufferLength" in (k.get("reject_if") or "") for k in c["K_guards"]) or \
        any("InputBufferLength" in x for o in bl for x in (o.get("K_used") or [])), c["K_guards"]
    print("ok WDM length: 실제 길이 검사로 안전 증명(오탐 없음)")


def test_struct_layout_respects_pragma_pack():
    """`#pragma pack(n)` 영역의 구조체는 그 정렬로 레이아웃한다(길이 의무 오탐 방지)."""
    src = (b"#pragma pack(push, 1)\n"
           b"typedef struct _PK1 { unsigned char a; unsigned long b; } PK1;\n"
           b"#pragma pack(pop)\n"
           b"typedef struct _PK2 { unsigned char a; unsigned long b; } PK2;\n")
    from ioctl_fw import structs
    T = structs.parse_types({"pk.h": src}, {})
    assert T.pack_of("_PK1") == 1 and T.pack_of("_PK2") is None
    l1, l2 = T.layout("_PK1"), T.layout("_PK2")
    assert l1["fields"]["b"][0] == 1 and l1["size"] == 5, l1
    assert l2["fields"]["b"][0] == 4 and l2["size"] == 8, l2
    print("ok pragma pack: packed/비packed 오프셋 구분")


def test_positive_condition_facts_split_conjuncts():
    """`if (번역불가 && len == sizeof(S)) { use }` — 결합항을 쪼개 길이 사실만 사용한다."""
    if not _have(W18 / "posguard.c"):
        print("skip: 케이스 없음"); return
    cs = _w18(W18 / "posguard.c")
    a, b = cs["IOCTL_W18_A"], cs["IOCTL_W18_B"]
    assert _st(a, "buffer-length") == ["unsat"], a["S_obligations"]
    assert "sat" in _st(b, "buffer-length"), b["S_obligations"]
    facts = [o.get("cond_facts") for o in a["S_obligations"] if o["kind"] == "buffer-length"]
    assert facts and facts[0], facts
    print("ok pos-cond: 긍정 조건 사실 + && 분해(번역불가 항 무시)")


W19 = ROOT / "experiments/copy_length" / "src"


def _w19(driver_c):
    hdr = W19 / "common.h"
    r = safety.analyze({str(hdr): hdr.read_bytes()},
                       {str(driver_c): driver_c.read_bytes()},
                       {str(hdr): hdr.read_bytes()})
    return {c.get("ioctl"): c for c in r["cases"]}


def test_memory_object_retrieve_supported():
    """`WdfRequestRetrieveInputMemory` + `WdfMemoryGetBuffer(mem, &size)` 2단계 관용구."""
    if not _have(W19 / "copy.c", W19 / "common.h"):
        print("skip: 케이스 없음"); return
    cs = _w19(W19 / "copy.c")
    a = cs["IOCTL_W19_A"]
    assert a["supported"], a.get("error")
    assert a["struct"] == "_W19REQ", a["struct"]
    li = a.get("input_length") or {}
    assert li.get("vars"), li
    assert not li.get("min_expr")
    print("ok mem-retrieve: 메모리 객체 2단계 retrieve + 길이 식별")


def test_copy_length_obligation():
    """`RtlCopyMemory(dst, src, n)` 의 길이 안전성 — 대상 크기와 입력 길이 양쪽."""
    if not _have(W19 / "copy.c"):
        print("skip: 케이스 없음"); return
    cs = _w19(W19 / "copy.c")
    a, b, c = cs["IOCTL_W19_A"], cs["IOCTL_W19_B"], cs["IOCTL_W19_C"]
    assert "sat" in _st(a, "copy-length"), a["S_obligations"]
    assert _st(b, "copy-length") and all(x == "unsat" for x in _st(b, "copy-length")), b["S_obligations"]
    assert all(o["direct"]["status"] == "unsat" for o in b["S_obligations"]), b["S_obligations"]
    assert "sat" in _st(c, "copy-length"), c["S_obligations"]
    sides = {o["side"] for o in a["S_obligations"] if o["kind"] == "copy-length"}
    assert sides == {"dst", "src"}, sides
    bad = next(o for o in a["S_obligations"]
               if o["kind"] == "copy-length" and o["direct"]["status"] == "sat")
    ce = bad["direct"]["counterexample"]
    assert any(v.get("dec", 0) > 32 for v in ce.values() if isinstance(v, dict)), ce
    print("ok copy-S: 복사 길이 의무(대상/원본), 검사 있으면 UNSAT")


def test_dynamic_alloc_size_bound():
    """동적 버퍼는 할당 지점 크기 식으로 경계를 만든다(포인터가 가리키는 원소 크기 사용)."""
    if not _have(W19 / "copy.c"):
        print("skip: 케이스 없음"); return
    c = _w19(W19 / "copy.c")["IOCTL_W19_C"]
    dst = [o for o in c["S_obligations"]
           if o["kind"] == "copy-length" and o["side"] == "dst"]
    assert dst and "W19_DST" in dst[0]["obligation"], dst
    assert dst[0]["direct"]["status"] == "sat", dst[0]
    print("ok alloc-size: 할당 크기 식을 대상 크기로 사용")


def test_kasan_counterexample_matches_vendor_poc():
    """Z3 반례와 벤더 PoC 입력의 관계: 길이 조합 일치 + PoC 값이 반례 집합의 원소 + 경계 정확."""
    import z3
    k = ROOT / "Windows-driver-samples/tools/kasan/samples/KasanDemo-WDM/sys/kasantrigger.c"
    h = ROOT / "Windows-driver-samples/tools/kasan/samples/KasanDemo-WDM/sys/kasantrigger.h"
    if not _have(k, h):
        print("skip: KasanDemo 소스 없음"); return
    r = safety.analyze({str(h): h.read_bytes()}, {str(k): k.read_bytes()}, {str(h): h.read_bytes()})
    cs = {c.get("ioctl"): c for c in r["cases"]}
    for nm in ("IOCTL_KASANTRIGGER_OOBR_STACK", "IOCTL_KASANTRIGGER_OOBR_GLOBAL",
               "IOCTL_KASANTRIGGER_OOBR_HEAP"):
        ob = next(o for o in cs[nm]["S_obligations"] if o["kind"] == "index-bound")
        ce = ob["direct"]["counterexample"]
        assert ce[defuse.LEN_TOKEN]["dec"] == 4, (nm, ce)
        assert ce[defuse.OUTLEN_TOKEN]["dec"] == 1, (nm, ce)
        assert "7" in ob["obligation"] or "8 - 1" in ob["obligation"] or "/1 - 1" in ob["obligation"], ob
    iv = z3.BitVec("idx", 32)
    s8 = z3.Solver(); s8.add(z3.UGT(z3.ZeroExt(96, iv), z3.BitVecVal(7, 128)), iv == 8)
    s7 = z3.Solver(); s7.add(z3.UGT(z3.ZeroExt(96, iv), z3.BitVecVal(7, 128)), iv == 7)
    assert s8.check() == z3.sat and s7.check() == z3.unsat
    print("ok PoC 관계: 길이 조합 일치, PoC 입력 8 이 반례 집합, 경계 7 정확")


def test_real_driver_kernel_source_overread():
    """실제 샘플 드라이버의 커널 원본 과다 읽기를 탐지한다."""
    cands = [(ROOT / "Windows-driver-samples/general/ioctl/wdm/sys/sioctl.c",
              ROOT / "Windows-driver-samples/general/ioctl/wdm/sys/sioctl.h",
              "IOCTL_SIOCTL_METHOD_BUFFERED"),
             (ROOT / "Windows-driver-samples/general/ioctl/kmdf/sys/nonpnp.c",
              ROOT / "Windows-driver-samples/general/ioctl/kmdf/sys/public.h",
              "IOCTL_NONPNP_METHOD_BUFFERED")]
    ran = 0
    for src, hdr, ioctl in cands:
        if not _have(src, hdr):
            continue
        r = safety.analyze({str(hdr): hdr.read_bytes()}, {str(src): src.read_bytes()},
                           {str(hdr): hdr.read_bytes()})
        c = next((x for x in r["cases"] if x.get("ioctl") == ioctl), None)
        if c is None or not c.get("supported"):
            continue
        cl = [o for o in c["S_obligations"] if o["kind"] == "copy-length" and o["side"] == "src"]
        assert cl, c["S_obligations"]
        ob = cl[0]
        assert ob["direct"]["status"] == "sat", ob
        assert "38" in ob["obligation"], ob
        ce = ob["direct"]["counterexample"]
        assert (ce.get(defuse.OUTLEN_TOKEN) or {}).get("dec", 0) > 38, ce
        ran += 1
    if not ran:
        print("skip: ioctl 샘플 없음"); return
    print(f"ok kernel-src-overread: 실제 드라이버 {ran}개에서 커널 원본 과다 읽기 탐지")


WDS = ROOT / "Windows-driver-samples"


def test_seh_sanitize_keeps_switch_intact():
    """MSVC SEH(`try/except`)가 switch/case 노드를 절단하지 않아야 한다."""
    src = (b"void f(ULONG code, PVOID p){\n  switch(code){\n  case 1:\n"
           b"    __try { Probe(p); }\n"
           b"    __except (EXCEPTION_EXECUTE_HANDLER) { return; }\n"
           b"    RtlCopyMemory(p, p, 4);\n    break;\n"
           b"  case 2:\n    RtlZeroMemory(p, 4);\n    break;\n  }\n}\n")
    from ioctl_fw import astutil
    data = astutil.sanitize(src)
    assert len(data) == len(src)  # 오프셋 보존
    root = astutil.tree(data)
    assert not [n for n in astutil.walk(root) if n.type == "ERROR"], "ERROR 노드 남음"
    sw = [n for n in astutil.walk(root) if n.type == "switch_statement"]
    assert len(sw) == 1
    copies = [n for n in astutil.walk(sw[0]) if n.type == "call_expression"
              and astutil.call_name(data, n) in ("RtlCopyMemory", "RtlZeroMemory")]
    assert len(copies) == 2, [astutil.call_name(data, n) for n in copies]
    print("ok SEH: try/except 가 switch 를 절단하지 않음(복사 2곳 보존)")


def test_transfer_method_classifies_observability():
    """전송 방식에 따라 사용자 관찰 가능성이 달라지는 것을 분류한다."""
    S = WDS / "general/ioctl/kmdf/sys/nonpnp.c"
    H = WDS / "general/ioctl/kmdf/sys/public.h"
    if not _have(S, H):
        print("skip: nonpnp 없음"); return
    r = safety.analyze({str(H): H.read_bytes()}, {str(S): S.read_bytes()},
                       {str(H): H.read_bytes()})
    got = {}
    for c in r["cases"]:
        for o in (c.get("S_obligations") or []):
            if o["kind"] == "copy-length" and o["side"] == "src":
                got[c["ioctl"]] = (o.get("transfer_method"), o.get("user_observable"),
                                   o["direct"]["status"])
    assert got.get("IOCTL_NONPNP_METHOD_BUFFERED") == ("METHOD_BUFFERED", False, "sat"), got
    assert got.get("IOCTL_NONPNP_METHOD_OUT_DIRECT") == ("METHOD_OUT_DIRECT", True, "sat"), got
    assert got.get("IOCTL_NONPNP_METHOD_NEITHER") == ("METHOD_NEITHER", True, "sat"), got
    print("ok transfer: BUFFERED=비노출 / OUT_DIRECT·NEITHER=관찰 가능 (3 case 모두 탐지)")


def test_dispatch_switch_in_called_function():
    """등록된 콜백이 라우터일 뿐이고 다른 함수에 switch 가 있어도 체인을 잇는다."""
    src = (b"#define IOCTL_W20_A 0x222000\n"
           b"typedef void* WDFQUEUE; typedef void* WDFREQUEST; typedef unsigned long ULONG;\n"
           b"typedef struct _Q { void *EvtIoDeviceControl; } Q;\n"
           b"void Inner(void* irpSp, ULONG IoControlCode){\n"
           b"  switch(IoControlCode){\n  case IOCTL_W20_A:\n    break;\n  default:\n    break;\n  }\n}\n"
           b"void Router(WDFQUEUE q, WDFREQUEST r, unsigned long o, unsigned long i, ULONG code){\n"
           b"  Inner(0, code);\n}\n"
           b"void Init(void){ Q qc; qc.EvtIoDeviceControl = Router; }\n")
    from ioctl_fw import driverside
    from ioctl_fw.cpp import collect_macros, expand_includes
    mac = collect_macros(expand_includes({"d.c": src.decode()}))
    ch = driverside.analyze_driver({"d.c": src}, mac)
    assert ch["registered_handler"] == "Router", ch
    assert ch["handler"] == "Inner", ch
    assert ch["case_source"] == "callee:Inner", ch
    assert [c["name"] for c in ch["cases"]] == ["IOCTL_W20_A"], ch["cases"]
    assert ch["chain_verified"], ch
    print("ok dispatch: 라우터 → 호출된 함수의 switch 로 체인 연결(근거 기록)")


def test_union_input_struct_and_shared_guard():
    """공용체 입력 구조체 + switch 앞 공유 길이 검사로 실제 드라이버를 안전 증명한다."""
    W = ROOT / "windivert/sys/windivert.c"
    H = ROOT / "windivert/include/windivert_device.h"
    if not _have(W, H):
        print("skip: WinDivert 소스 없음"); return
    from ioctl_fw import structs
    from ioctl_fw.cpp import collect_macros, expand_includes
    raw = {str(H): H.read_text(encoding="utf-8", errors="replace")}
    exp = expand_includes(raw)
    T = structs.parse_types({k: v.encode("utf-8") for k, v in exp.items()}, collect_macros(exp))
    tag, ptr = T.resolve_var_type("PWINDIVERT_IOCTL", {})
    assert ptr == 1 and tag in T.unions, (tag, ptr)
    lay = T.layout(tag)
    assert lay["size"] == 16, lay
    assert all(v[0] == 0 for v in lay["fields"].values()), lay  # 모든 멤버 오프셋 0
    r = safety.analyze({str(H): H.read_bytes()}, {str(W): W.read_bytes()},
                       {str(H): H.read_bytes()})
    c = next(x for x in r["cases"] if x.get("ioctl") == "IOCTL_WINDIVERT_RECV")
    bl = [o for o in (c.get("S_obligations") or []) if o["kind"] == "buffer-length"]
    assert bl, c.get("S_obligations")
    assert all(o["direct"]["status"] == "unsat" for o in bl), bl
    assert any("inbuflen" in x for o in bl for x in (o.get("K_used") or [])), bl
    print("ok union+shared-guard: 공용체 레이아웃 + switch 앞 길이 검사로 UNSAT 증명")


def test_probe_lock_only_when_request_length():
    """probe&lock 메모리 객체는 길이가 요청 길이와 같을 때만 IOCTL 버퍼로 쓴다."""
    S = WDS / "general/ioctl/kmdf/sys/nonpnp.c"
    H = WDS / "general/ioctl/kmdf/sys/public.h"
    W = ROOT / "windivert/sys/windivert.c"
    if _have(S, H):
        r = safety.analyze({str(H): H.read_bytes()}, {str(S): S.read_bytes()},
                           {str(H): H.read_bytes()})
        c = next(x for x in r["cases"] if x.get("ioctl") == "IOCTL_NONPNP_METHOD_NEITHER")
        assert [o for o in (c.get("S_obligations") or []) if o["kind"] == "copy-length"], c
    if W.exists():
        r2 = safety.analyze({str(W): W.read_bytes()}, {str(W): W.read_bytes()},
                            {str(W): W.read_bytes()})
        sats = [o for x in r2["cases"] for o in (x.get("S_obligations") or [])
                if o["direct"]["status"] == "sat"]
        assert not sats, sats
    print("ok probe&lock: 요청 길이일 때만 IOCTL 버퍼로 인정(보조 버퍼 오탐 없음)")


def _ds(src, name="d.c"):
    from ioctl_fw import driverside
    from ioctl_fw.cpp import collect_macros, expand_includes
    mac = collect_macros(expand_includes({name: src.decode()}))
    return driverside.analyze_driver({name: src}, mac), mac


def test_dispatch_on_handler_parameter():
    """WDF 핸들러의 5번째 매개변수(IoControlCode)로 분기하는 형태를 인식한다."""
    src = (b"#define IOCTL_W21_A 0x222000\n#define IOCTL_W21_B 0x222004\n"
           b"typedef void* WDFQUEUE; typedef void* WDFREQUEST; typedef unsigned long ULONG;\n"
           b"typedef struct _Q { void *EvtIoDeviceControl; } Q;\n"
           b"void H(WDFQUEUE q, WDFREQUEST r, unsigned long o, unsigned long i, ULONG code){\n"
           b"  switch (code) {\n  case IOCTL_W21_A:\n    break;\n  case IOCTL_W21_B:\n    break;\n  }\n}\n"
           b"void Init(void){ Q qc; qc.EvtIoDeviceControl = H; }\n")
    ch, _ = _ds(src)
    assert ch["chain_verified"], ch
    assert sorted(c["name"] for c in ch["cases"]) == ["IOCTL_W21_A", "IOCTL_W21_B"], ch["cases"]
    print("ok param-dispatch: 핸들러 5번째 매개변수 분기 인식")


def test_nested_switch_cases_excluded():
    """디스패치 switch 안쪽 switch 의 case 는 IOCTL 분기가 아니다(오분류 금지)."""
    src = (b"#define IOCTL_W21_A 0x222000\n#define SUB_X 1\n#define SUB_Y 2\n"
           b"typedef void* WDFQUEUE; typedef void* WDFREQUEST; typedef unsigned long ULONG;\n"
           b"typedef struct _Q { void *EvtIoDeviceControl; } Q;\n"
           b"void H(WDFQUEUE q, WDFREQUEST r, unsigned long o, unsigned long i, ULONG code){\n"
           b"  ULONG sub = 0;\n  switch (code) {\n  case IOCTL_W21_A:\n"
           b"    switch (sub) {\n    case SUB_X:\n      break;\n    case SUB_Y:\n      break;\n    }\n"
           b"    break;\n  }\n}\n"
           b"void Init(void){ Q qc; qc.EvtIoDeviceControl = H; }\n")
    ch, _ = _ds(src)
    assert [c["name"] for c in ch["cases"]] == ["IOCTL_W21_A"], ch["cases"]
    print("ok nested-case: 중첩 switch 의 case 를 IOCTL 로 오분류하지 않음")


def test_fallthrough_group_and_multi_switch():
    """폴스루 그룹의 공통 본문 + 검증 switch → 처리 switch 구조를 함께 해석한다."""
    if not _have(W18 / "common.h"):
        print("skip: 공용 헤더 없음"); return
    hdr = W18 / "common.h"

    def build(exit_stmt):
        return (b'#include "common.h"\n'
                b"static void H(WDFQUEUE q, WDFREQUEST r, SIZE_T o, SIZE_T InputBufferLength, ULONG code){\n"
                b"  PVOID raw; SIZE_T len; NTSTATUS st; PW18FIX req; ULONG sink;\n"
                b"  switch (code) {\n  case IOCTL_W18_A:\n  case IOCTL_W18_B:\n"
                b"    st = WdfRequestRetrieveInputBuffer(r, 0, &raw, &len);\n"
                b"    if (st != STATUS_SUCCESS) { return; }\n"
                b"    if (len < sizeof(W18FIX)) { " + exit_stmt + b" }\n"
                b"    break;\n  }\n"
                b"  switch (code) {\n"
                b"  case IOCTL_W18_A:\n    req = (PW18FIX)raw;\n    sink = req->count;\n    break;\n"
                b"  case IOCTL_W18_B:\n    req = (PW18FIX)raw;\n    sink = req->mode;\n    break;\n  }\n}\n"
                b"static NTSTATUS Init(PWDFDEVICE_INIT di, WDFDEVICE d){\n"
                b"  WDF_IO_QUEUE_CONFIG qc; NTSTATUS st;\n"
                b'  DECLARE_CONST_UNICODE_STRING(N, L"\\\\Device\\\\W21");\n'
                b"  st = WdfDeviceInitAssignName(di, &N);\n  qc.EvtIoDeviceControl = H;\n  return st;\n}\n")

    def run(src):
        r = safety.analyze({str(hdr): hdr.read_bytes()}, {"w21.c": src},
                           {str(hdr): hdr.read_bytes()})
        return {c.get("ioctl"): c for c in r["cases"]}

    cs = run(build(b"return;"))
    for nm, want in (("IOCTL_W18_A", "count"), ("IOCTL_W18_B", "mode")):
        c = cs[nm]
        assert c["supported"], c.get("error")
        bl = [o for o in (c.get("S_obligations") or []) if o["kind"] == "buffer-length"]
        assert bl and all(o["direct"]["status"] == "unsat" for o in bl), (nm, bl)
        assert any("sizeof" in x for o in bl for x in (o.get("K_used") or [])), (nm, bl)
        tgts = {o["target"] for o in bl}
        other = "mode" if want == "count" else "count"
        assert want in tgts and other not in tgts, (nm, tgts)  # 교차 오귀속 없음

    cs2 = run(build(b"break;"))
    bl2 = [o for o in (cs2["IOCTL_W18_A"].get("S_obligations") or [])
           if o["kind"] == "buffer-length"]
    assert bl2 and any(o["direct"]["status"] == "sat" for o in bl2), bl2
    print("ok multi-switch: 폴스루+앞선 본문 검사 적용(UNSAT) / break 는 미적용(SAT 유지)")


W22 = ROOT / "tests/fixtures" / "guards"


def _w22(driver_c):
    hdr = W22 / "common.h"
    r = safety.analyze({str(hdr): hdr.read_bytes()},
                       {str(driver_c): driver_c.read_bytes()},
                       {str(hdr): hdr.read_bytes()})
    return {c.get("ioctl"): c for c in r["cases"]}


def test_null_compare_keeps_length_fact():
    """`if (ptr == NULL || len < sizeof(S))` — `NULL` 을 번역해 길이 사실을 지킨다."""
    if not _have(W22 / "guards.c"):
        print("skip: 케이스 없음"); return
    a = _w22(W22 / "guards.c")["IOCTL_W22_A"]
    assert _st(a, "buffer-length") == ["unsat"], a["S_obligations"]
    print("ok NULL 번역: 포인터 NULL 검사와 함께 있는 길이 사실이 K 에 남아 UNSAT")


def test_unmodeled_reassignment_blocks_alias():
    """모델링 불가 RHS 로 조건부 재대입된 변수는 선언 초기값으로 묶지 않는다."""
    if not _have(W22 / "guards.c"):
        print("skip: 케이스 없음"); return
    cs = _w22(W22 / "guards.c")
    b = cs["IOCTL_W22_B"]
    assert _st(b, "buffer-length") == ["sat"], b["S_obligations"]
    binds = [a.get("alias_bindings") or {} for a in (b.get("accesses") or [])]
    assert all(v.strip() != "NULL" for d in binds for v in d.values()), binds
    print("ok 재대입 모호: 선언 초기값을 사실로 쓰지 않음(거짓 UNSAT 방지)")


W26 = ROOT / "tests/fixtures" / "generality"


def _w26(driver_c):
    hdr = W26 / "common.h"
    d = W26 / driver_c
    r = safety.analyze({str(hdr): hdr.read_bytes()},
                       {str(d): d.read_bytes()},
                       {str(hdr): hdr.read_bytes()})
    du = defuse.analyze({str(hdr): hdr.read_bytes()},
                        {str(d): d.read_bytes()},
                        {str(hdr): hdr.read_bytes()})
    return ({c.get("ioctl"): c for c in r["cases"]},
            {c.get("ioctl"): c for c in du["cases"]})


def test_wdm_buffer_pointer_declarator():
    """`TYPE *name = Irp->AssociatedIrp.SystemBuffer;` 를 입력 버퍼로 인식한다."""
    if not _have(W26 / "ptrdecl.c"):
        print("skip: 케이스 없음"); return
    sf, du = _w26("ptrdecl.c")
    c = du["IOCTL_W26_PTRDECL"]
    assert c.get("supported"), c.get("error")
    assert (c.get("input_buffer") or {}).get("struct") == "W26_CFG", c.get("input_buffer")
    assert len(c.get("fields") or []) == 2, c.get("fields")
    assert _st(sf["IOCTL_W26_PTRDECL"], "buffer-length") == ["unsat"], \
        sf["IOCTL_W26_PTRDECL"]["S_obligations"]
    print("ok WDM 버퍼: `TYPE *p = ..SystemBuffer` 인식 + 선언 타입으로 구조체 해석")


def test_retrieve_arg_cast_stripped():
    """`WdfRequestRetrieveInputBuffer(Req, len, (PVOID)&in, NULL)` 의 버퍼 변수를 얻는다."""
    if not _have(W26 / "castarg.c"):
        print("skip: 케이스 없음"); return
    sf, du = _w26("castarg.c")
    c = du["IOCTL_W26_CASTARG"]
    assert c.get("supported"), c.get("error")
    assert (c.get("input_buffer") or {}).get("var") == "in", c.get("input_buffer")
    assert _st(sf["IOCTL_W26_CASTARG"], "buffer-length") == ["unsat"], \
        sf["IOCTL_W26_CASTARG"]["S_obligations"]
    print("ok retrieve 인자: `(PVOID)&in` 에서 버퍼 변수명 추출")


def test_handler_length_param_passed_to_callee():
    """디스패처가 처리 함수로 넘긴 길이 매개변수를 길이 기호로 바인딩한다."""
    if not _have(W26 / "lenparam.c"):
        print("skip: 케이스 없음"); return
    sf, _ = _w26("lenparam.c")
    row = sf["IOCTL_W26_LENPARAM"]
    assert _st(row, "buffer-length") == ["unsat"], row["S_obligations"]
    ks = [o.get("K_used") or [] for o in row["S_obligations"]]
    assert any(any("InputBufferLength" in k for k in kk) for kk in ks), ks
    print("ok 길이 매개변수 전달: 콜리의 reject 가드가 K 에 들어가 UNSAT")


def test_ifdef_severed_chain_recovered():
    """`#ifdef` 로 끊긴 `if`/`else if` 체인은 분기 선택으로 복구된다."""
    if not _have(W26 / "cfbroken.c"):
        print("skip: 케이스 없음"); return
    sf, _ = _w26("cfbroken.c")
    row = sf["IOCTL_W26_CFBROKEN"]
    assert _st(row, "buffer-length") == ["unsat"], row["S_obligations"]
    obs = [o for o in row["S_obligations"] if o.get("kind") == "buffer-length"]
    assert not any(o.get("cf_untrusted") for o in obs), obs
    facts = [f for o in obs for f in (o.get("cond_facts") or [])]
    assert any("sizeof(W26_CFG)" in f for f in facts), facts
    print("ok #ifdef 끊김 복구: 분기 선택으로 체인 복원 → 참답 UNSAT")


def test_macro_statement_severed_guard_is_unknown():
    """문장을 만드는 함수형 매크로로 지배 가드를 잃으면 판정을 보류한다."""
    if not _have(W26 / "macrostmt.c"):
        print("skip: 케이스 없음"); return
    sf, _ = _w26("macrostmt.c")
    row = sf["IOCTL_W26_MACSTMT"]
    assert _st(row, "buffer-length") == ["unknown"], row["S_obligations"]
    cf = [o.get("cf_untrusted") for o in row["S_obligations"] if o.get("kind") == "buffer-length"]
    assert cf and cf[0] and cf[0].get("rule") and cf[0].get("line"), cf
    print("ok 매크로 문장으로 끊긴 흐름: SAT 대신 unknown + 사유/위치 기록")


def test_conditional_compilation_branch_selected():
    """조건부 컴파일을 해석해 선택되지 않은 분기를 지운다(오프셋 보존)."""
    from ioctl_fw import cpp as _cpp
    src = (b"#ifndef G_H\n#define G_H\n"
           b"int keep_guarded = 1;\n"
           b"#if DBG\nint dbg_only = 1;\n#else\nint release_only = 1;\n#endif\n"
           b"#if 0\nint dead = 1;\n#endif\n"
           b"#ifdef SOME_UNKNOWN_FLAG\nint assumed = 1;\n#endif\n"
           b"#endif\n")
    out, dropped = _cpp.select_config(src, path="g.h")
    assert len(out) == len(src) and out.count(b"\n") == src.count(b"\n")  # ⑤
    assert b"release_only" in out and b"dbg_only" not in out  # ①
    assert b"dead" not in out  # ②
    assert b"keep_guarded" in out  # ③
    assert b"assumed" in out  # ④
    assert any(d["cond"] == "DBG" for d in dropped), dropped
    print("ok 조건부 컴파일: 구성에 따른 분기 선택(오프셋·가드·미해석 보존)")


def test_cpp_grammar_selected_by_content():
    """C++ 문법은 확장자가 아니라 내용으로 고른다."""
    from ioctl_fw import astutil as _at
    assert _at.looks_cpp(b"class CFoo {\npublic:\n    int m;\n};\n")
    assert not _at.looks_cpp(b"/* locked under FSP_X::Mutex */\nstruct S { int a; };\n")
    assert not _at.looks_cpp(b"typedef struct _IRP { int x; } IRP;\n")
    assert _at.parser_for("a.cpp") is _at.PARSER_CPP
    assert _at.parser_for("a.c", b"struct S { int a; };\n") is _at.PARSER
    print("ok C++ 문법 선택: 내용 기반(주석 제외) + 확장자")


W27 = ROOT / "tests" / "fixtures" / "param_dispatch"


def test_param_dispatched_shared_handler_not_misattributed():
    """여러 IOCTL 코드가 처리 함수를 공유하고 상수 인자로 경로를 가르는 구조."""
    if not _have(W27 / "paramdispatch.c"):
        print("skip: 케이스 없음"); return
    hdr, drv = W27 / "common.h", W27 / "paramdispatch.c"
    H = {str(hdr): hdr.read_bytes()}
    r = safety.analyze(H, {str(drv): drv.read_bytes()}, H)
    cs = {c.get("ioctl"): c for c in r["cases"]}
    w, rd = cs["IOCTL_W27_WRITE"], cs["IOCTL_W27_READ"]
    assert w["supported"] and rd["supported"], (w.get("error"), rd.get("error"))
    wob = [o for o in (w.get("S_obligations") or []) if o["kind"] == "buffer-length"]
    assert wob and {o["target"] for o in wob} == {"c"}, wob
    assert not (rd.get("S_obligations") or []), rd["S_obligations"]
    assert "unsat" not in str((rd.get("verdict") or {}).get("direct_path", "")), rd["verdict"]
    print("ok 상수 인자 디스패치: 타지 않는 분기 제외(거짓 SAT 제거, false-safe 아님)")


def test_lost_length_guard_downgrades_sat_only():
    """길이 가드를 잃으면 SAT 만 보류로 내린다. UNSAT 은 그대로 둔다."""
    lost = [{"expr": "(len < sizeof(T))", "line": 9}]
    sat_row = {"direct": {"status": "sat"}, "library": {"status": "sat"}}
    safety._len_guard_downgrade(sat_row, lost)
    assert sat_row["direct"]["status"] == "unknown", sat_row
    assert sat_row["direct"].get("len_guard_lost", {}).get("line") == 9, sat_row

    unsat_row = {"direct": {"status": "unsat"}, "library": {"status": "unsat"}}
    safety._len_guard_downgrade(unsat_row, lost)
    assert unsat_row["direct"]["status"] == "unsat", unsat_row  # 증명된 안전은 유지

    keep = {"direct": {"status": "sat"}}
    safety._len_guard_downgrade(keep, [])
    assert keep["direct"]["status"] == "sat", keep
    print("ok 잃은 길이 가드: SAT 만 보류(UNSAT 보존) — 건전성 비대칭")


W28 = ROOT / "tests" / "fixtures" / "dominance"


def _w28(driver_c):
    hdr, d = W28 / "common.h", W28 / driver_c
    H = {str(hdr): hdr.read_bytes()}
    r = safety.analyze(H, {str(d): d.read_bytes()}, H)
    return {c.get("ioctl"): c for c in r["cases"]}


def test_field_offset_resolved_through_transparent_union():
    """`FIELD_OFFSET(T, f)` 를 타입 레이아웃으로 계산한다 — 투명 union 안의 필드까지."""
    if not _have(W28 / "common.h"):
        print("skip: 케이스 없음"); return
    from ioctl_fw import structs as _st
    from ioctl_fw.cpp import collect_macros as _cm, expand_includes as _ei
    hdr = W28 / "common.h"
    raw = {str(hdr): hdr.read_text(encoding="utf-8")}
    exp = _ei(raw)
    T = _st.parse_types({k: v.encode("utf-8") for k, v in exp.items()}, _cm(exp))
    assert T.offset_of("W28_HDR", "Tag") == 0
    assert T.offset_of("W28_HDR", "Len") == 4
    assert T.offset_of("W28_HDR", "Gen") == 8  # 투명 union 안
    assert T.offset_of("W28_HDR", "DUMMYUNIONNAME.Gen") == 8  # 점 경로도
    assert T.offset_of("W28_HDR", "NoSuchField") is None  # 없는 필드는 None
    print("ok FIELD_OFFSET: 레이아웃 기반 오프셋(투명 union 관통)")


def test_shortcircuit_guard_in_same_condition():
    """`A && B` 의 B 안의 접근에서는 A 가 사실이다(단축평가)."""
    if not _have(W28 / "shortcircuit.c"):
        print("skip: 케이스 없음"); return
    row = _w28("shortcircuit.c")["IOCTL_W28_C"]
    assert row["supported"], row.get("error")
    obs = [o for o in (row.get("S_obligations") or []) if o["kind"] == "buffer-length"]
    assert obs and all(o["direct"]["status"] == "unsat" for o in obs), obs
    facts = [f for o in obs for f in (o.get("cond_facts") or [])]
    assert any("InputBufferLength" in f for f in facts), facts
    print("ok 단축평가: 같은 조건식 왼쪽의 길이 검사가 경로 사실로 쓰임")


def test_code_decided_branch_dominates_merge_point():
    """코드 값으로 갈린 if/else 뒤 합류점의 접근도 택한 분기의 가드가 지배한다."""
    if not _have(W28 / "merge.c"):
        print("skip: 케이스 없음"); return
    cs = _w28("merge.c")
    seen = {}
    for nm in ("IOCTL_W28_A", "IOCTL_W28_B"):
        row = cs[nm]
        assert row["supported"], (nm, row.get("error"))
        obs = [o for o in (row.get("S_obligations") or []) if o["kind"] == "buffer-length"]
        assert obs and all(o["direct"]["status"] == "unsat" for o in obs), (nm, obs)
        ks = [k for o in obs for k in (o.get("K_used") or [])]
        assert any("FIELD_OFFSET" in k for k in ks), (nm, ks)
        seen[nm] = tuple(sorted(ks))
    assert seen["IOCTL_W28_A"] != seen["IOCTL_W28_B"], seen  # 각자 자기 분기 가드
    print("ok 코드 결정 분기: 합류점 지배 + 분기별 가드 분리(UNSAT)")


def test_scalar_typedef_width_resolved():
    """`typedef unsigned long NAME;` 같은 프로젝트 정의 스칼라 typedef 의 폭을 안다."""
    hdr = W26 / "common.h"
    if not _have(hdr):
        print("skip: 케이스 없음"); return
    from ioctl_fw import structs as _structs
    from ioctl_fw.cpp import collect_macros as _cm, expand_includes as _ei
    raw = {str(hdr): hdr.read_text(encoding="utf-8")}
    exp = _ei(raw)
    T = _structs.parse_types({k: v.encode("utf-8") for k, v in exp.items()}, _cm(exp))
    assert T._scalar("W26ADDR") == (32, False), (T._scalar("W26ADDR"), T.scalars)
    assert T.synth_scalar_struct("W26ADDR") == "#scalar:W26ADDR"
    print("ok 스칼라 typedef: `typedef unsigned long W26ADDR` 폭/부호 해석")


W30 = ROOT / "tests" / "fixtures" / "layout"


def _w30_types():
    from ioctl_fw import structs as _st
    from ioctl_fw.cpp import collect_macros as _cm, expand_includes as _ei
    hdr = W30 / "common.h"
    raw = {str(hdr): hdr.read_text(encoding="utf-8")}
    exp = _ei(raw)
    return _st.parse_types({k: v.encode("utf-8") for k, v in exp.items()}, _cm(exp))


def test_c99_fixed_width_typedef_resolved():
    """프로젝트가 자체 정의한 `uint32_t` 류의 폭을 해석한다."""
    if not _have(W30 / "common.h"):
        print("skip: 케이스 없음"); return
    T = _w30_types()
    assert T._scalar("uint32_t") == (32, False)
    assert T._scalar("uint64_t") == (64, False)
    lay = T.layout("_W30_FIXED")
    assert lay is not None, "자체 정의 고정폭 타입만으로 된 구조체 레이아웃 실패"
    assert {f: v[0] for f, v in lay["fields"].items()} == {"Tag": 0, "Len": 4, "Cookie": 8}
    assert lay["size"] == 16 and lay["assumed"] is False
    print("ok C99 고정폭 typedef: 자체 정의도 폭 해석(검증된 정보)")


def test_declspec_align_member_offset():
    """멤버 앞 `__declspec(align(N))` 을 지우되 정렬값은 운반한다."""
    if not _have(W30 / "common.h"):
        print("skip: 케이스 없음"); return
    T = _w30_types()
    lay = T.layout("_W30_ALIGNED")
    assert lay is not None, "정렬 지정자가 있는 구조체 레이아웃 실패"
    offs = {f: v[0] for f, v in lay["fields"].items()}
    assert offs["Hdr"] == 0 and offs["Flag"] == 4
    assert offs["Tail"] == 8, f"정렬 지정자 무시 → 오프셋 {offs['Tail']} (8 이어야 함)"
    assert lay["align"] == 8
    assert lay["assumed"] is False
    print("ok __declspec(align(N)): 지정자 제거 + 정렬값 운반(오프셋 8)")


def test_align_specifier_keeps_directive_lines_intact():
    """정렬 지정자 제거가 `#define` 줄을 건드리면 뒤 구조체가 사라진다."""
    if not _have(W30 / "common.h"):
        print("skip: 케이스 없음"); return
    from ioctl_fw import astutil as _at, cpp as _cpp
    hdr = W30 / "common.h"
    data = hdr.read_bytes()
    macros = _cpp.collect_macros({str(hdr): data.decode("utf-8")})
    blanked, regions = _cpp.blank_align_specifiers(data, macros)
    assert len(blanked) == len(data), "바이트 길이가 보존되어야 한다(오프셋 호환)"
    assert len(regions) == 1, f"지시문 줄이 포함됨: {regions}"
    root = _at.tree(blanked, path=str(hdr))
    assert sum(1 for n in _at.walk(root) if n.type == "ERROR") == 0
    print("ok 정렬 지정자 제거: 지시문 줄 보존, 길이 보존, ERROR 0")


def test_assumed_layout_never_proves_safety():
    """추정 레이아웃(WDK 표)으로는 UNSAT 을 주장하지 않는다."""
    if not _have(W30 / "common.h"):
        print("skip: 케이스 없음"); return
    from ioctl_fw.safety import _assumed_layout_downgrade
    T = _w30_types()
    lay = T.layout("_W30_ASSUMED")
    assert lay is not None and lay["assumed"] is True
    assert lay["assumed_reasons"] and "ADDRESS_FAMILY" in lay["assumed_reasons"][0]
    assert T.layout("_W30_FIXED")["assumed"] is False
    row = {"direct": {"status": "unsat"}, "library": {"status": "unsat"}}
    _assumed_layout_downgrade(row, lay["assumed_reasons"])
    assert row["direct"]["status"] == "unknown", "추정 레이아웃이 안전을 증명했다"
    row2 = {"direct": {"status": "sat"}}
    _assumed_layout_downgrade(row2, lay["assumed_reasons"])
    assert row2["direct"]["status"] == "sat"
    assert row2["direct"]["candidate_only"], "추정 SAT 에 후보 표시가 없다"
    print("ok 추정 레이아웃: UNSAT 금지, SAT 은 검증 전 후보")


W31 = ROOT / "tests" / "fixtures" / "access_length"


def _w31(driver_c):
    hdr, d = W31 / "common.h", W31 / driver_c
    H = {str(hdr): hdr.read_bytes()}
    r = safety.analyze(H, {str(d): d.read_bytes()}, H)
    out = {}
    for c in r["cases"]:
        out.setdefault(c.get("ioctl"), []).append(c)
    return out


def _w31_ln(driver_c, needle, nth=1):
    """픽스처에서 needle 을 포함하는 nth 번째 줄 번호(주석 편집에 줄 번호가 흔들리지 않게)."""
    hits = [i for i, t in enumerate((W31 / driver_c).read_text(encoding="utf-8").splitlines(), 1)
            if needle in t]
    return hits[nth - 1]


def _w31_len(rows):
    """case(디스패치 함수별 중복 포함)의 buffer-length 의무 → {(줄, 접근): 판정 집합}."""
    got = {}
    for row in rows:
        assert row.get("supported", True), row.get("error")
        for o in row.get("S_obligations") or []:
            if o["kind"] == "buffer-length":
                got.setdefault((o["line"], o["access"]), set()).add(o["direct"]["status"])
    return got


def test_inline_cast_index_access_and_case_scope():
    """`((PULONG)(Irp->AssociatedIrp.SystemBuffer))[i]` 를 입력 버퍼 접근으로 인식한다."""
    if not _have(W31 / "wdm.c"):
        print("skip: 케이스 없음"); return
    cs = _w31("wdm.c")
    assert _w31_len(cs["IOCTL_W31_CAST_OK"]) == {(_w31_ln("wdm.c", "ULONG v = ((PULONG)"), "read"): {"unsat"}}
    assert _w31_len(cs["IOCTL_W31_CAST_BAD"]) == {(_w31_ln("wdm.c", "Consume(((ULONG *)"), "read"): {"sat"}}
    print("ok 인라인 캐스트+숫자 인덱스: 접근 인식, case 별 귀속, 부족한 가드는 SAT")


def test_ternary_condition_is_path_fact():
    """삼항 `C ? *(PUCHAR)buf : 0` 의 참 분기에서는 C 가 성립한다."""
    if not _have(W31 / "wdm.c"):
        print("skip: 케이스 없음"); return
    cs = _w31("wdm.c")
    assert _w31_len(cs["IOCTL_W31_TERN"]) == {(_w31_ln("wdm.c", "ULONG f = 0 < inLen"), "read"): {"unsat"}}
    print("ok 삼항 조건: 경로 사실로 사용(거짓 SAT 제거)")


def test_block_scoped_const_local_bound():
    """`const ULONG size = sizeof(ULONG) * N;` 을 블록 스코프 규칙으로 값 치환한다."""
    if not _have(W31 / "wdm.c"):
        print("skip: 케이스 없음"); return
    cs = _w31("wdm.c")
    assert _w31_len(cs["IOCTL_W31_SIZE_A"]) == {(_w31_ln("wdm.c", "[2] = 7;", 1), "write"): {"unsat"}}
    assert _w31_len(cs["IOCTL_W31_SIZE_B"]) == {(_w31_ln("wdm.c", "[2] = 7;", 2), "write"): {"sat"}}
    print("ok 블록 지역 상수: 섀도잉 구분, 부족한 상한은 SAT")


def test_read_not_absorbed_by_larger_write():
    """고정 오프셋 의무 합치기는 읽기/쓰기를 따로 한다(false-safe 수정)."""
    if not _have(W31 / "wdm.c"):
        print("skip: 케이스 없음"); return
    cs = _w31("wdm.c")
    assert _w31_len(cs["IOCTL_W31_RW"]) == {(_w31_ln("wdm.c", "ULONG t = r->Tag;"), "read"): {"sat"},
                                                (_w31_ln("wdm.c", "r->Data = t;"), "write"): {"unsat"}}
    print("ok 읽기/쓰기 분리: 작은 읽기가 큰 쓰기에 흡수되지 않음")


def test_output_length_only_judges_writes():
    """입력 길이를 전혀 안 읽는 처리 함수: 출력 길이만으로 쓰기만 판정한다."""
    if not _have(W31 / "wdm.c"):
        print("skip: 케이스 없음"); return
    cs = _w31("wdm.c")
    assert _w31_len(cs["IOCTL_W31_OUTONLY"]) == {(_w31_ln("wdm.c", "r->Data = 1;"), "write"): {"unsat"}}
    why = [u.get("reason") for row in cs["IOCTL_W31_OUTONLY"] for u in row.get("unknown") or []
           if u.get("what") == "length-S"]
    assert any("읽기 의무" in (w or "") for w in why), why
    print("ok 출력 길이만: 쓰기는 판정, 읽기는 미판정 사유 기록")


def test_merge_join_no_false_negative():
    """if/else 합류점: SAT 보류 규칙이 숨기던 실제 취약점을 다시 잡는다."""
    if not _have(W31 / "merge.c"):
        print("skip: 케이스 없음"); return
    cs = _w31("merge.c")
    want = {"IOCTL_W31_SHORT": "sat", "IOCTL_W31_OPAQUE": "sat",
            "IOCTL_W31_ENOUGH": "unsat", "IOCTL_W31_EXITS": "unsat"}
    for nm, st in want.items():
        got = _w31_len(cs[nm])
        assert got and all(v == {st} for v in got.values()), (nm, got)
    print("ok 합류점 선언: 부족한 분기 검사는 SAT, 충분/탈출 분기는 UNSAT")


W32 = ROOT / "tests" / "fixtures" / "soundness"


def _w32(driver_c):
    hdr, d = W32 / "common.h", W32 / driver_c
    H = {str(hdr): hdr.read_bytes()}
    r = safety.analyze(H, {str(d): d.read_bytes()}, H)
    out = {}
    for c in r["cases"]:
        out.setdefault(c.get("ioctl"), []).append(c)
    return out


def _w32_st(rows, line_needle, driver_c):
    """needle 이 있는 줄의 길이 의무 판정 집합(디스패치 중복 포함)."""
    ln = [i for i, t in enumerate((W32 / driver_c).read_text(encoding="utf-8").splitlines(), 1)
          if line_needle in t]
    got = set()
    for row in rows:
        assert row.get("supported", True), row.get("error")
        for o in row.get("S_obligations") or []:
            if o["kind"] in ("buffer-length", "copy-length") and o["line"] in ln:
                got.add(o["direct"]["status"])
    return got


def test_null_length_out_param_is_not_a_length():
    """WDF retrieve 의 길이 출력 인자 `NULL` 을 길이 변수로 등록하지 않는다."""
    if not _have(W32 / "nullout.c"):
        print("skip: 케이스 없음"); return
    cs = _w32("nullout.c")
    assert _w32_st(cs["IOCTL_W32_NULL_BAD"], "sink = in->Data;", "nullout.c") == {"sat"}
    assert _w32_st(cs["IOCTL_W32_NULL_OK"], "sink = in->Data;", "nullout.c") == {"unsat"}
    print("ok 길이 출력 NULL: 길이 변수 아님(SAT 보류 안 함)")


def test_hidden_definitions_macro_and_out_param():
    """매크로 인자·`&` 출력 인자로 넘긴 변수는 거기서 정의될 수 있다."""
    if not _have(W32 / "defs.c"):
        print("skip: 케이스 없음"); return
    cs = _w32("defs.c")
    f = "defs.c"
    assert _w32_st(cs["IOCTL_W32_MAC_BAD"], "Consume(req->Data);", f) == {"sat"}
    assert _w32_st(cs["IOCTL_W32_MAC_OK"], "Consume(req->Data);", f) == {"unsat"}
    assert _w32_st(cs["IOCTL_W32_OUT_BAD"], "Consume(req->Data);", f) == {"sat"}
    assert _w32_st(cs["IOCTL_W32_OUT_OK"], "Consume(req->Data);", f) == {"unsat"}
    print("ok 숨은 정의(매크로 인자·& 출력 인자): 공허한 UNSAT 제거")


def test_redefined_values_are_not_facts():
    """값이 바뀔 수 있는 변수를 상수 치환·분기 사실·길이 기호로 쓰지 않는다."""
    if not _have(W32 / "redef.c"):
        print("skip: 케이스 없음"); return
    cs = _w32("redef.c")
    f = "redef.c"
    assert "unsat" not in _w32_st(cs["IOCTL_W32_REDEF_BAD"], "Consume(req->Data);", f)
    assert _w32_st(cs["IOCTL_W32_REDEF_OK"], "Consume(req->Data);", f) == {"unsat"}
    assert "unsat" not in _w32_st(cs["IOCTL_W32_JREDEF_BAD"], "Consume(req->Data);", f)
    assert _w32_st(cs["IOCTL_W32_JREDEF_OK"], "Consume(req->Data);", f) == {"unsat"}
    cs2 = _w32("lenredef.c")
    f2 = "lenredef.c"
    assert "unsat" not in _w32_st(cs2["IOCTL_W32_LREDEF_BAD"], "Consume(req->Data);", f2)
    assert _w32_st(cs2["IOCTL_W32_LREDEF_OK"], "Consume(req->Data);", f2) == {"unsat"}
    print("ok 재정의 변수: 상수/분기 사실/길이 기호로 쓰지 않음(거짓 UNSAT 제거)")


def test_vacuous_unsat_is_not_safe():
    """K ∧ 경로 사실이 모순인 지점(도달 불가)의 UNSAT 은 안전 주장이 아니다 → unknown."""
    if not _have(W32 / "vacuous.c"):
        print("skip: 케이스 없음"); return
    cs = _w32("vacuous.c")
    f = "vacuous.c"
    dead = [o for r in cs["IOCTL_W32_VAC_DEAD"] for o in r.get("S_obligations") or []]
    assert dead and all(o["direct"]["status"] == "unknown" and o["direct"].get("vacuous")
                        for o in dead), dead
    assert _w32_st(cs["IOCTL_W32_VAC_LIVE"], "Consume(req->Data);", f) == {"unsat"}
    print("ok 공허한 UNSAT: 도달 불가 지점은 unknown")


def test_requestor_mode_gate_excludes_only_unreachable():
    """RequestorMode 게이트는 사용자 모드 요청이 도달할 수 없을 때만 SAT 을 제외한다."""
    if not _have(W32 / "gate.c"):
        print("skip: 케이스 없음"); return
    cs = _w32("gate.c")
    f, n = "gate.c", "Consume(req->Data);"
    for nm in ("IOCTL_W32_G_KERNEL", "IOCTL_W32_G_USEREQ", "IOCTL_W32_G_POS", "IOCTL_W32_G_CALLER"):
        obs = [o for r in cs[nm] for o in r.get("S_obligations") or [] if o["kind"] == "buffer-length"]
        assert obs and all(o["direct"]["status"] == "unknown" and o["direct"].get("user_unreachable")
                           for o in obs), (nm, obs)
    for nm in ("IOCTL_W32_G_USERONLY", "IOCTL_W32_G_AND", "IOCTL_W32_G_OTHER", "IOCTL_W32_G_PREV"):
        assert _w32_st(cs[nm], n, f) == {"sat"}, nm
    assert _w32_st(cs["IOCTL_W32_G_SAFE"], n, f) == {"unsat"}
    print("ok RequestorMode 게이트: 사용자 도달 불가만 제외, 안전 증명 유지")


def test_statement_macro_helpers_and_null_encoding():
    """버퍼 획득·길이 검사·탈출을 담은 함수형 매크로(실제 드라이버의 `GET_IRP_*` 구조)."""
    if not _have(W32 / "macro.c"):
        print("skip: 케이스 없음"); return
    cs = _w32("macro.c")
    f, n = "macro.c", "Consume(r->Data);"
    for ok, bad in (("IOCTL_W32_M_RET_OK", "IOCTL_W32_M_RET_BAD"),
                    ("IOCTL_W32_M_NUL_OK", "IOCTL_W32_M_NUL_BAD"),
                    ("IOCTL_W32_M_LV_OK", "IOCTL_W32_M_LV_BAD")):
        assert _w32_st(cs[ok], n, f) == {"unsat"}, ok
        assert _w32_st(cs[bad], n, f) == {"sat"}, bad
    print("ok 문장 매크로·헬퍼·NULL 인코딩·__leave: 길이 검사 반영, 부족한 검사는 SAT")


def test_reject_guard_block_scoped_const():
    """reject 가드의 블록 지역 상수(같은 이름이 case 마다 다른 값)를 가드 위치에서 치환한다."""
    if not _have(W32 / "rejconst.c"):
        print("skip: 케이스 없음"); return
    cs = _w32("rejconst.c")
    f, n = "rejconst.c", "Consume(req->Data);"
    assert _w32_st(cs["IOCTL_W32_RC_OK"], n, f) == {"unsat"}
    assert _w32_st(cs["IOCTL_W32_RC_BAD"], n, f) == {"sat"}
    print("ok reject 가드 블록 상수: 섀도잉 구분(OK UNSAT / BAD SAT)")


W33 = ROOT / "tests" / "fixtures" / "heldout_regress"


def _w33(driver_c):
    hdr, d = W33 / "common.h", W33 / driver_c
    H = {str(hdr): hdr.read_bytes()}
    r = safety.analyze(H, {str(d): d.read_bytes()}, H)
    out = {}
    for c in r["cases"]:
        out.setdefault(c.get("ioctl"), []).append(c)
    return out


def _w33_st(rows, kind=None):
    return {o["direct"]["status"] for row in rows for o in row.get("S_obligations") or []
            if kind is None or o["kind"] == kind}


def test_unknown_transfer_method_write_not_sat():
    """전송 방식을 모르면 출력 쓰기를 입력 길이로만 판정해 SAT 을 주장하지 않는다."""
    if not _have(W33 / "transfer.c"):
        print("skip: 케이스 없음"); return
    cs = _w33("transfer.c")
    ok = [o for r in cs["IOCTL_W33_UNK_OK"] for o in r.get("S_obligations") or []]
    assert ok and all(o["direct"]["status"] == "unknown" and o["direct"].get("transfer_unknown")
                      for o in ok), ok
    assert _w33_st(cs["IOCTL_W33_UNK_BAD"]) == {"sat"}
    print("ok 전송 방식 미상: 출력 쓰기 SAT 은 두 경계 모두 위반일 때만")


def test_untyped_input_buffer_copy():
    """타입 없는(PVOID) 입력 버퍼도 복사 의무를 만든다(HEVD `BufferOverflowStack` 구조)."""
    if not _have(W33 / "raw.c"):
        print("skip: 케이스 없음"); return
    cs = _w33("raw.c")
    bad = [o for r in cs["IOCTL_W33_RAW_BAD"] for o in r.get("S_obligations") or []
           if o["kind"] == "copy-length" and o.get("side") == "dst"]
    ok = [o for r in cs["IOCTL_W33_RAW_OK"] for o in r.get("S_obligations") or []
          if o["kind"] == "copy-length" and o.get("side") == "dst"]
    assert bad and all(o["direct"]["status"] == "sat" for o in bad), bad
    assert ok and all(o["direct"]["status"] == "unsat" for o in ok), ok
    print("ok 타입 없는 입력 버퍼: 커널 배열 복사 SAT / sizeof(지역배열) 가드 UNSAT")


def test_output_length_check_helper():
    """출력 길이 검사 헬퍼(`if (OutLen < Need) return FALSE; return TRUE;`) 를 K 로."""
    if not _have(W33 / "outhelper.c"):
        print("skip: 케이스 없음"); return
    cs = _w33("outhelper.c")
    assert _w33_st(cs["IOCTL_W33_OUTH_OK_B"], "buffer-length") == {"unsat"}
    assert _w33_st(cs["IOCTL_W33_OUTH_BAD_B"], "buffer-length") == {"sat"}
    print("ok 출력 길이 검사 헬퍼: 충분하면 UNSAT, 부족하면 SAT")


def test_self_advancing_pointer_not_safe():
    """입력 포인터가 스스로 전진하는 루프(`*p; p++`)의 접근을 오프셋 0 으로 안전 판정하지 않는다."""
    if not _have(W33 / "ptrinc.c"):
        print("skip: 케이스 없음"); return
    cs = _w33("ptrinc.c")
    assert "unsat" not in _w33_st(cs["IOCTL_W33_PINC_BAD"]), cs["IOCTL_W33_PINC_BAD"]
    assert _w33_st(cs["IOCTL_W33_PINC_OK"]) == {"unsat"}
    print("ok 스스로 전진하는 포인터: 거짓 UNSAT 제거, 다른 case 는 영향 없음")


def test_explicit_build_undefined():
    """명세가 밝힌 빌드 구성상 미정의 이름은 `#ifdef` 를 거짓으로 본다(기본은 해석 불가 → then)."""
    from ioctl_fw import cpp as _c
    src = b"int f(){\n#ifdef W33_FLAG\n a();\n#else\n b();\n#endif\n}\n"
    try:
        _c.EXPLICIT_UNDEFINED.clear()
        dflt = _c.select_config(src)[0]
        _c.EXPLICIT_UNDEFINED.add("W33_FLAG")
        cfg = _c.select_config(src)[0]
    finally:
        _c.EXPLICIT_UNDEFINED.clear()
    assert b"a();" in dflt and b"b();" not in dflt
    assert b"b();" in cfg and b"a();" not in cfg
    print("ok 빌드 구성 명시: 미정의 플래그는 else 분기(기본 동작 불변)")

if __name__ == "__main__":
    test_viosock_both_paths()
    test_wdm_pristine_direct()
    test_defuse_pre_vs_post()
    test_defuse_direct_has_no_user_validation()
    test_safety_pre_sat_post_unsat()
    test_safety_write_target_oob_and_6of6()
    test_cast_widening_no_false_positive()
    test_no_obligation_verdict_is_unknown()
    test_generic_names_write_s_generalizes()
    test_return_value_propagation()
    test_return_prop_is_callsite_sensitive()
    test_viosock_user_total_check_now_linked()
    test_interproc_index_concretized()
    test_interproc_index_callsite_precision()
    test_viosock_copy_loop_concretized()
    test_structural_S_on_viosock()
    test_structural_S_name_independent()
    test_use_point_after_return_helper()
    test_shared_pointer_alias_guard_translated()
    test_shared_alias_only_certain_ones()
    test_double_indirection_resolved()
    test_deref_model_stays_conservative()
    test_nondominating_guard_not_counted_as_K()
    test_reassigned_scalar_alias_not_used_as_K()
    test_reassigned_pointer_alias_not_used_as_K()
    test_dominating_nested_guard_recovered()
    test_reaching_def_recovers_reassigned_scalar()
    test_ast_dominance_uses_byte_keys()
    test_field_store_alias_resolved()
    test_field_store_no_false_flow()
    test_viosock_checkpkt_now_tracked()
    test_per_case_input_buffer_not_shared()
    test_output_only_case_is_not_input()
    test_shared_pre_switch_retrieve_still_attributed()
    test_break_guard_counted_only_when_it_protects_use()
    test_processing_function_found_two_levels_down()
    test_buffer_length_obligation()
    test_index_bound_obligation_and_precision()
    test_scalar_input_buffer_and_arg_propagation()
    test_real_driver_oob_detected_with_counterexample()
    test_wdm_length_check_proves_safe()
    test_struct_layout_respects_pragma_pack()
    test_positive_condition_facts_split_conjuncts()
    test_memory_object_retrieve_supported()
    test_copy_length_obligation()
    test_dynamic_alloc_size_bound()
    test_kasan_counterexample_matches_vendor_poc()
    test_real_driver_kernel_source_overread()
    test_seh_sanitize_keeps_switch_intact()
    test_transfer_method_classifies_observability()
    test_dispatch_switch_in_called_function()
    test_probe_lock_only_when_request_length()
    test_union_input_struct_and_shared_guard()
    test_dispatch_on_handler_parameter()
    test_nested_switch_cases_excluded()
    test_fallthrough_group_and_multi_switch()
    test_null_compare_keeps_length_fact()
    test_unmodeled_reassignment_blocks_alias()
    test_wdm_buffer_pointer_declarator()
    test_retrieve_arg_cast_stripped()
    test_handler_length_param_passed_to_callee()
    test_ifdef_severed_chain_recovered()
    test_macro_statement_severed_guard_is_unknown()
    test_conditional_compilation_branch_selected()
    test_cpp_grammar_selected_by_content()
    test_param_dispatched_shared_handler_not_misattributed()
    test_lost_length_guard_downgrades_sat_only()
    test_field_offset_resolved_through_transparent_union()
    test_shortcircuit_guard_in_same_condition()
    test_code_decided_branch_dominates_merge_point()
    test_scalar_typedef_width_resolved()
    test_c99_fixed_width_typedef_resolved()
    test_declspec_align_member_offset()
    test_align_specifier_keeps_directive_lines_intact()
    test_assumed_layout_never_proves_safety()
    test_inline_cast_index_access_and_case_scope()
    test_ternary_condition_is_path_fact()
    test_block_scoped_const_local_bound()
    test_read_not_absorbed_by_larger_write()
    test_output_length_only_judges_writes()
    test_merge_join_no_false_negative()
    test_null_length_out_param_is_not_a_length()
    test_hidden_definitions_macro_and_out_param()
    test_redefined_values_are_not_facts()
    test_vacuous_unsat_is_not_safe()
    test_requestor_mode_gate_excludes_only_unreachable()
    test_statement_macro_helpers_and_null_encoding()
    test_reject_guard_block_scoped_const()
    test_unknown_transfer_method_write_not_sat()
    test_untyped_input_buffer_copy()
    test_output_length_check_helper()
    test_self_advancing_pointer_not_safe()
    test_explicit_build_undefined()
    print("done")
