# Week6 — Joern CPG 하이브리드 타당성 스파이크

목표: 손으로 짠 def-use/taint(`ioctl_fw/defuse.py`)의 두 가지 대가 — **지배 근사**(가드 라인<사용 라인)와 **데이터플로 부재** — 를
성숙한 소스 기반 프레임워크로 없앨 수 있는지 확인. 후보 중 **빌드 불필요**를 지키는 것은 Joern(CPG: AST+CFG+PDG + `reachableByFlows`).

전략: **앞단(파싱·CFG·데이터플로)만 Joern 으로 교체, 뒷단(Z3 K∧¬S)은 유지**하는 하이브리드.
이 스파이크는 전면 이식 전에 "Joern 이 viosock 의 함수 간 입력→사용 흐름을 실제로 복원하는가"만 검증한다.

## 실험 정의
- **대상**: `viosock_select_analysis/snapshots/pre/` (고정 커밋 스냅샷).
- **source**: `VIOSockSelect` 의 `WdfRequestRetrieveInputBuffer(...,&pSelect,...)` 로 정의되는 `pSelect`.
- **sink**: `VIOSockSelectCopyFds` 내부의 `pSelect->Fdss[iFdSet].fd_count`(루프 종료조건)와 `...fd_array[i]`(배열 읽기).
- **성공 기준**: 두 함수 모두 파싱 + `reachableByFlows`(pSelect → fd_count/fd_array) 흐름 ≥1 + 그 경로가 **VIOSockSelect→VIOSockSelectCopyFds 함수 경계를 통과**.
- 성공 시 의미: 지배/데이터플로를 Joern 이 주므로, 우리 로직에서 그 근사들을 제거하고 Z3 백엔드만 남길 수 있음.

## 실행
```bash
# JDK 준비 후 (tools/jdk-21*)
bash joern_hybrid/run.sh            # 내부에서 JAVA_HOME 설정 + joern --script feasibility.sc
```

## 예상 리스크 (미리 기록)
- Joern C 프런트엔드(c2cpg/Eclipse CDT)도 **SAL/MSVC 확장·WDK 매크로에 취약**할 수 있음 → 파싱 누락 시
  `ioctl_fw.astutil.sanitize` 로 전처리한 소스로 재시도(별도 산출).
- `&pSelect` out-파라미터로의 정의 모델링이 약하면 source 를 넓혀(`pSelect` 식별자 전체) 재시도. (스크립트는 식별자 기준)
- 함수 간 흐름은 Joern 데이터플로 엔진 설정(OSS 기본)에 의존.

## 상태
- ❓ 진행 중. JDK/Joern 설치 후 결과를 여기와 위키 에 기록(결과는 실제 실행 후에만).
