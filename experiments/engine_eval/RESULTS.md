# — 외부 정적분석 엔진 재평가 + 프런트엔드 일반화

> 질문: CodeQL / Joern CPG / SVF / Clang SA 가 우리 자체 분석기보다 **입력 전파와
> 메모리 안전 의무 생성까지** 더 잘 연결되는가. 선행: Joern·흐름 비교·CodeQL/SVF 평가(위키).
> 도구: CodeQL **2.27.3**, Joern **4.0.665** + JDK 21, tree-sitter-c 0.24.2 / -cpp 0.23.4.

## 1. 먼저 측정 — 우리는 어디서 정보를 잃고 있었나

`census_parse.py` / `census_cause.py` (읽기 전용). 14개 대상, sanitize 후 tree-sitter 파싱.

ERROR 노드의 원인 귀속 (개선 전):

| 원인 | ERROR 노드 | ERROR 바이트 |
|---|---|---|
| **조건부 컴파일**(`#if` 분기 미해석) | 56 | **155 KB** (그중 153 KB 가 '파일 전체 붕괴') |
| **C++ 문법**(.cpp/.hpp 를 C 문법으로) | 2079 | 37 KB |
| 그 외 | 1677 | 46 KB |

최악 단일 사례 — `winfsp/src/sys/driver.h`: **86 KB 전체가 ERROR 노드 1개**.
원인은 문장을 가로지르는 `#if`:

```c
#if DBG
    return DEBUGTEST(50) ||
#else
    return FspProcessBufferSizeMax >= BufferSize ||
#endif
        FspFsvolDeviceExtension(...)->VolumeParams.AlwaysUseDoubleBuffering;
```

어느 분기도 유효한 C 가 아니다 → ERROR → 그 ERROR 가 **감싸는 `#ifndef` 인클루드
가드까지 삼켜** FSCTL 정의와 구조체 전체를 잃었다. 인클루드 가드만 걷어내고 재측정하면
85,903 B → 22,863 B 로 줄었다(= 63 KB 는 순수 전파 손실).

조건 지시문 817개의 모양: `#ifdef/#ifndef` 418 · bare ident 153 · `defined(...)` 152 ·
그 외(WDK 버전 게이트) 78 · 리터럴 16. **90% 가 정의 여부/리터럴** = 해석 가능.

## 2. 실험 A — CodeQL buildless (최우선 검토)

`codeql database create --language=c-cpp --build-mode=none --source-root=winfsp/src`
→ 71개 추출 명령, **실패 0건, "Successfully created"**. 와 같은 '조용한 성공'.

`winfsp/src/sys` 동일 범위 비교:

| 지표 | 우리(tree-sitter) | CodeQL buildless | 비 |
|---|---|---|---|
| 함수 정의/본문 | 549 | 368 | 67% |
| **멤버 접근(FieldAccess)** | **6447** | **200** | **3.1%** |
| 호출 | 4647 | 1774 | 38% |
| struct | 49 | 46 | 94% |

**CodeQL 이 우리보다 나은 지점** (개선 전 기준): `#if` 로 쪼개진 함수를 복원한다 —
`FspReadIrpShouldUseProcessBuffer` = 1건 추출, `sys/driver.h` 에서 함수 58개.
CDT/clang 기반 추출기는 **실제 전처리를 하므로** §1 의 손실이 없다.

**그러나 의무 생성으로 연결되지 않는다.** `ntifs.h`·`<winfsp/fsctl.h>` 가 없어
WDK 타입이 미해석이고, 그 결과 멤버 접근이 **3%만** 남는다. 우리 U/K/S 의무는
멤버 접근(입력 필드 읽기·배열 인덱싱·복사 길이)을 기반으로 세워지므로,
`FSP_FSCTL_TRANSACT_REQ` struct = **0**, `Irp->…SystemBuffer` 필드 접근 = **0**,
`FSP_FSCTL*` 매크로 = 281개 중 4개인 DB 로는 **질문 자체가 성립하지 않는다.**
(우리 쪽은 `expand_includes` + `_search_upward` 로 프로젝트 인클루드를 직접 해결한다 —
buildless CodeQL 에는 `/I` 경로 개념이 없다.)

## 3. 실험 B — Joern c2cpg (C++ 대상)

`c2cpg.sh --output cpg_usbdk.bin usbdk/UsbDk` → 성공(487 KB CPG).

| 지표 | 우리 + **tree-sitter-cpp** | Joern c2cpg |
|---|---|---|
| 함수/메서드 본문 | **635** | 629 |
| 멤버 접근 | 941 | 1104 (+17%) |
| ERROR 노드 | 11 | — (CDT 전처리) |

**핵심: C++ 문법을 바꾸자 Joern 의 C++ 우위가 사실상 사라졌다.** 격차는 CPG 의 힘이
아니라 **우리의 문법 선택** 때문이었다. `WdfRequestRetrieveInputBuffer` 호출은 2건,
`SystemBuffer` 참조 0건으로, usbdk 의 병목은 파싱이 아니라 IOCTL 값 해석이다.

Joern 이 여전히 고유하게 주는 것: 실제 CFG·데이터플로 엔진(`reachableByFlows`)·
전처리(따라서 §5 의 '매크로 문장' 잔여 손실이 없다). 이미 확인했듯
**도메인 규칙(별칭 폐포·가드 판정·U/K/S·쓰기 의무)은 그래도 직접 써야 한다.**

## 4. 실험 C — SVF / Clang SA

결론 유지: 둘 다 **LLVM IR 또는 컴파일 명령**을 요구한다. `ntifs.h` 가 없어
Linux 에서 드라이버 IR 을 만들 수 없다("빌드 없이 임의 오픈소스 드라이버를 분석한다"는
전제가 깨진다). CodeQL buildless 가 '빌드 없는 추출'의 상한을 보여줬고 그 상한이
§2 였으므로, 전처리를 요구하는 엔진들에 대해 추가 측정은 하지 않았다 ❓.

## 5. 적용한 개선 (자체 구현)

| # | 개선 | 근거 |
|---|---|---|
| 1 | **조건부 컴파일 분기 선택** `cpp.select_config` — 선택 안 된 분기를 **같은 길이 공백**으로 지운다(바이트 오프셋·행 보존). 구성 = x64 릴리스 커널(`BUILD_CONFIG`) | §1 |
| 2 | **C++ 문법 선택** — 확장자 + **내용 스니핑**(주석 제외). C++ 드라이버는 클래스를 `.h` 에 둔다(usbdk 28개 중 19개) | §1, §3 |
| 3 | **C 문자 상수** `'U'` 평가 — `CTL_CODE(…, 0x800 + 'U', …)` | winfsp FSCTL 전부 미해석 |
| 4 | **IRP `Parameters` union arm 일반화** — `FileSystemControl.InputBufferLength` | winfsp 의무 0건 |
| 5 | **디스패치 상수 인자 바인딩** `_bind_const_args` — 이 case 가 타지 않는 분기 제외 | winfsp 거짓 SAT 4건 |
| 6 | **근사 탈락과 증명된 비지배를 구분** — 근사로 떨어뜨린 길이 가드는 **보류**(unknown) | winfsp 거짓 SAT 8건 |

### 건전성 감사 (`audit_dropped.py`)
분기 선택이 지운 구간 **251개**: benign 238 / 가드 의심 13.
13건 전부 **`#if 0` 사문(6)** 또는 **디버그·트레이싱 헬퍼(7)** 였고(`sizeof(` 때문에
걸렸다), IOCTL 입력 길이 가드는 **0건**. SAT 도 늘지 않았다.

### 프런트엔드 결과

| | 전 | 후 |
|---|---|---|
| ERROR 노드 | 4360 | **315** (−93%) |
| ERROR 바이트 | 241 KB | **36 KB** (−85%) |
| 함수 본문 | 3820 | **4221** |
| 본문이 깨끗한 함수 | 83.1% | **94.7%** |

잔여 36 KB 중 29 KB 는 단일 원인 — **문장을 만드는 함수형 매크로**
(`CASE_STR(IRP_MJ_CREATE)` → `case x: return #x;`). tree-sitter 는 확장할 수 없고,
확장하면 오프셋 보존이 깨진다. 해당 파일은 전부 로깅·문자열 헬퍼라 분석 가치는 낮다.
(한 대상의 `sys/util/log.c` 21 KB, vioscsi `utils.c` 9.9 KB.)

## 6. Coverage / Correctness 전후

프런트엔드 손실을 93% 줄였지만 **파이프라인 커버리지는 거의 움직이지 않았다**(+1 케이스).
회수한 238→36 KB 가 대부분 **IOCTL 의무를 지지 않는 코드**(헤더의 구조체·FSCTL 정의,
로깅 헬퍼, C++ 클래스 기구)였기 때문이다. 커버리지를 실제로 움직인 것은 §5 의 3·4번
— **상수식 해석과 IRP union arm** 이었다.

| | 전 | 후 |
|---|---|---|
| **파싱** ERROR 노드 / 바이트 | 4360 / 241 KB | **315 / 36 KB** |
| 본문이 깨끗한 함수 | 83.1% | **94.7%** |
| **IOCTL 값 해석**(winfsp) | 0/35 | **17/35** |
| 의무를 생성한 대상 | 5 | **6** |
| hunt 세트 UNSAT / unknown | 65 / 8 | **68 / 6** |
| real 세트 UNSAT / unknown | 64 / 3 | **67 / 0** |
| 회귀 테스트 | 63 | **68** |
| viosock GT · 샘플 코퍼스 | 6/6 · 9 SAT | **6/6 · 9 SAT** |

real 세트 의 `unknown` 3건이 전부 UNSAT 으로 바뀐 것은 §5-6(`_len_guard_downgrade`)
덕분이다 — 길이 가드 상실로 **UNSAT 까지** 보류하던 기존 동작을 **SAT 만** 보류로
고쳤다. 가드 상실은 K 를 약하게 만들 뿐이므로 UNSAT 은 건전하다(`_offset_downgrade`
와 거울 관계의 비대칭).

## 7. 새로 드러난 거짓 SAT 군 — winfsp 10건 (보고 대상 아님)

winfsp 가 의무 생성 단계에 도달하자 SAT 10건이 생겼다. **전부 거짓이다.** 소스와
대조해 원인을 분리했다(보고 대상 아님).

| case | SAT | 참답 | 원인 |
|---|---|---|---|
| `FSCTL_DELETE_REPARSE_POINT` | 4 | UNSAT | 정확 길이 가드가 `FIELD_OFFSET(REPARSE_DATA_BUFFER, GenericReparseBuffer)` — **익명 union 안의 필드**라 우리 layout 에서 오프셋을 못 찾는다 |
| `FSCTL_SET_REPARSE_POINT` | 4 | 판정 불가 | `FsRtlValidateReparsePointBuffer(InputBufferLength, InputBuffer)` + `if (!NT_SUCCESS(Result)) return;` — **불투명 커널 검증 API** |
| `FSP_FSCTL_MOUNTMGR` | 2 | UNSAT | `!(2*sizeof(WCHAR) <= InputBufferLength && … MountPointBuf[0] … )` — **같은 조건식 안의 단축평가(&&) 좌→우 지배**를 모델링하지 않는다 |

공통 가중 원인: 세 경우 모두 가드가 바깥 `if` 블록 안에 있어 **중첩 깊이 근사**로
탈락한다. 이 근사를 보류 사유로 쓰려 시도했으나 **쓸 수 없었다** — 같은 버킷에
"실제로는 지배하는 가드"와 "실제로 지배하지 않는 가드"(다른 switch 의 `break` 로
끝나는 검사)가 함께 들어오고 둘 다 `dom is None` 이라 구분할 정보가 없다. 후자까지
보류하면 false-safe 방지 성질이 깨진다(`test_fallthrough_group_and_multi_switch`).
→ 지배 판정 정교화를 후속 과제로 남긴다.

`FSCTL_GET_REPARSE_POINT` 의 거짓 SAT 4건은 §5-5 로 **제거**했다(상수 인자 가지치기).

## 8. 판정 — 하이브리드 전환 안 함, 프런트엔드만 자체 강화

| 단계 | 담당 | 근거 |
|---|---|---|
| 파싱·전처리 | **자체(tree-sitter + select_config + cpp 문법)** | CodeQL buildless 는 멤버 접근 3%(§2). Joern 의 C++ 우위는 문법 교체로 소멸(§3). 프로젝트 인클루드 해결은 우리만 가능 |
| IOCTL 경계·매핑 | **자체** | 외부 도구가 주지 않는 도메인 로직 |
| Def-Use / 별칭 | **자체** | Joern 추출로 재현 가능함을 확인했으나 **도메인 규칙은 그래도 자작**이었다 |
| K/U/S 의무 + Z3 | **자체** | 이 연구의 기여. 대체 후보 없음 |
| (선택) 실제 CFG·전처리 | Joern — **보류 유지** | 유일한 잔여 이점: 매크로 문장 전개(§5 잔여 29 KB, 전부 로깅 헬퍼)와 실제 CFG. 비용 대비 이득 미달 |

**CodeQL 우선 검토 결론**: buildless 추출은 `#if` 손실이 없다는 실질적 장점이 있지만,
WDK 타입이 없어 **의무 생성의 기반인 멤버 접근을 97% 잃는다**. 재검토 트리거는
와 동일하게 **Windows + WDK 추출 환경** 확보 시점이다. 그 전까지 도입 이득은
우리 대상에서 실현되지 않는다.

---

# — 거짓 SAT 10건의 근본 원인 제거 (정확도)

상세 서술은 위키. 여기엔 측정값만 남긴다.

## 진단 정정
`dominating_guards`(접근별)는 **이미 정확하고 완전**했다 — 의무의 K 는 이 경로로 만든다.
`nest_depth` 근사는 case 단위 보고 목록과 `len_guard_lost` 트리거에만 영향을 준다.

```
FSCTL_DELETE_REPARSE_POINT 접근별 지배 가드 (개선 전 측정)
  L215 ReparseDataLength  [191, 194, 211]
  L218 ReparseTag         [191, 194, 211, 215]   ← 정확 길이 가드 211 포함
  L232 ReparseTag         [191, 194]             ← 합류점(양쪽 분기 가드 소실)
```

## 진짜 원인과 처리

| 원인 | 처리 | 신설 |
|---|---|---|
| `FIELD_OFFSET` 미번역 | 타입 레이아웃으로 계산(투명 union 관통) | `structs.offset_of`, `field_size_of`, 번역기 가로채기 |
| 단축평가 `&&` 좌→우 | 좌측 피연산자를 경로 사실로 | `defuse._shortcircuit_facts` |
| 코드 결정 if/else 합류점 | 분기 가지치기 + 합류점 지배 | `_prune_code_branches`, `_decide_code_cond`, `_code_vars_in`, `_dominates_via_decided_branch` |
| 부분 번역 실패의 조용한 약화 | 의무 단위로 **SAT 만** 보류 | `_len_guard_downgrade` 호출을 의무 단위로 |

## 결과

| | 말 | 말 |
|---|---|---|
| hunt 세트 SAT / UNSAT / unknown | 16 / 68 / 6 | **6 / 70 / 11** |
| WinFsp SAT | 10 (전부 거짓) | **0** (UNSAT 2 + unknown 6) |
| 대상별 SAT 내역 | — | **(대상별 내역은 책임공개 절차 때문에 공개본에서 비공개 처리)** |
| real 세트 | 0 / 67 / 0 | **0 / 67 / 0** |
| 샘플 코퍼스 / viosock GT | 9 SAT / 6/6 | **9 SAT / 6/6** |
| 테스트 | 68 | **71** |

**SAT 정밀도 6/16 → 6/6.**

## 삭마 실험 (`tests/fixtures/dominance/`)

| 끈 규칙 | w28_merge / w28_shortcircuit |
|---|---|
| 단축평가 사실 | **SAT**(거짓) |
| 코드 가지치기 + 합류점 지배 | **SAT**(거짓) |
| `FIELD_OFFSET` | **unknown**(보류 — 안전망 작동) |
| 전부 켬 | **UNSAT**(참답) |

## unknown 11건 사유
한 대상 5건(미모델링 포인터 오프셋, 기존) · WinFsp 6(번역 불가 상수 — 그중 4건은
`REPARSE_GUID_DATA_BUFFER` 로 **프로젝트 소스에 없는 순수 WDK 타입**).
**(대상별 내역은 책임공개 절차 때문에 공개본에서 비공개 처리)**

## 넣지 않은 규칙과 근거
- WDK 구조체 레이아웃 표 / 검증 API 사후조건 → 틀리면 **거짓 UNSAT = false-safe**. 거부.
- 불투명 검증 API 로 SAT 억제 → `probe_validator.py` 측정 결과 코퍼스 의무 가드에 **0건**.
  이득 0, 참 양성 억제 위험만 있어 거부.
