# Week5 평가 결과 (요약 표)

재현: `python3 gt_eval/harness.py` → `gt_eval/results/eval_results.json`. Z3 4.13.0. 총 2.56s.
정답(truth_label)은 **수동 라벨**(쓰기 대상 OOB 기준). Ground Truth JSON 은 대조에만 사용(분석 로직 미사용).
아래는 **버그 2건 수정 후** 수치(수정 전에는 s2 가 오탐).

## 타깃별
| 타깃 | 종류 | 라벨 | 프레임워크 | IOCTL 매핑 | 분류 | 결과 | 비고 |
|---|---|---|---|---|---|---|---|
| viosock_pre | 실제 CVE | VULN | WDF | 1/1 | vulnerable | 정답 | 단일 32bit 합산 |
| viosock_post | 실제 수정 | SAFE | WDF | 1/1 | safe-within-model | 정답 | 필드별+비오버플로 합계+0검사 |
| s1_perfield_only | 합성 | VULN | WDF | 1/1 | vulnerable | 정답 | 필드별만 → 누적 쓰기 OOB |
| s2_cast64_safe | 합성 | SAFE | WDF | 1/1 | safe-within-model | 정답 | (ULONGLONG) 합산=올바른 수정 |
| s3_noguard | 합성 | VULN | WDF | 1/1 | vulnerable | 정답 | 가드 전무 |
| g1_generic_wdf | 합성(일반이름) | VULN | WDF | 1/1 | vulnerable | 정답 | fd 이름 제거해도 쓰기-S 포착 |
| ndisprot | 실제 OSS | UNSUPPORTED | WDM | 0/4 | unsupported | 정답 | WDM SystemBuffer 미지원 |

## 정량 집계
| 지표 | 값 |
|---|---|
| 평가 타깃 | 7 |
| 정답 | 7 |
| 오탐(FP) | 0 (수정 전 1 = s2) |
| 미탐(FN) | 0 |
| false-safe 위험 | 0 |
| IOCTL 매핑 성공 / 실패 | 6 / 1 |
| 분류: vulnerable / safe / unsupported | 4 / 2 / 1 |
| 총 실행 시간 | 2.56s |
| 회귀 테스트 | 9/9 통과, viosock GT 6/6 유지 |

## 평가로 발견→수정한 버그
1. 캐스트 폭 무시 → 오탐: `(ULONGLONG)x` 를 32bit 로 모델 → s2 오보. 수정: 캐스트 폭 ZeroExt/SignExt.
2. S 의무 0개 → "안전" 오인: verdict 를 `unknown(분석불가, 안전 아님)` 으로 분리.

## 미지원(기능 공백, 하드코딩으로 숨기지 않음) → 개선 항목
- WDM `Irp->AssociatedIrp.SystemBuffer` 입력 retrieve (ndisprot/KASAN).
- 지역변수 별칭 기준 switch 디스패치 역추적.
- 읽기-S 의 카운트/배열 선택을 이름이 아닌 구조 기준으로 전환.
- WDK 표준 상수표 확장(FILE_DEVICE_* 등, 표준만).

자세한 분석·능력 티어: 위키.
