# 사전 고정 — 미공개 평가셋(held-out) 평가 (분석기 커밋 3ede32d, 수정 전)

결과를 보기 전에 작성한다. 평가 중 분석기를 고치지 않는다. 고친 뒤의 재측정은 **별도 표**로
보고하고, 그 수치는 미공개 평가가 아니다(튜닝된 수치)라고 명시한다.

## 선정 기준(결과 보기 전에 적용)
- 오픈소스 Windows 커널 드라이버, DeviceIoControl 로 입력을 받는다, C/C++.
- 1–분석·튜닝에 쓴 적이 없다(dokany, kvm-guest-drivers-windows, winfsp, usbdk,
  windivert, tap-windows6, vigembus, wintun, Windows-driver-samples 제외).
- 형태 다양성: WDM C, WDM C++, WDF C++. 하나는 **제작자가 정한 정답**이 있어야 한다.
- 선정 결과: HackSysExtremeVulnerableDriver(b1cc756), ImDisk(929dc28), ovpn-dco-win(450026e).
  Interception 은 저장소에 드라이버 소스가 없어 제외.
- 파일 목록은 **빌드 파일(vcxproj ClCompile)** 로 기계적으로 정한다(사람이 고르지 않음).

## HEVD 정답(제작자 정의, 차분)
HEVD 는 각 취약점의 수정본을 `#ifdef SECURE` 로 둔다. 분석기 의무 종류(공간적 경계: 입력 버퍼·
커널 버퍼에 대한 길이/인덱스/복사)에 **해당하는** IOCTL 8개:
BUFFER_OVERFLOW_STACK, BUFFER_OVERFLOW_STACK_GS, BUFFER_OVERFLOW_NON_PAGED_POOL,
BUFFER_OVERFLOW_NON_PAGED_POOL_NX, BUFFER_OVERFLOW_PAGED_POOL_SESSION, INTEGER_OVERFLOW,
MEMORY_DISCLOSURE_NON_PAGED_POOL, MEMORY_DISCLOSURE_NON_PAGED_POOL_NX.
해당하지 않는 것(시간적·타입·초기화·임의 포인터·자원): UAF ×8, TYPE_CONFUSION, NULL_POINTER,
UNINITIALIZED ×2, DOUBLE_FETCH, ARBITRARY_WRITE/INCREMENT/ARW, INSECURE_KERNEL_FILE_ACCESS, WRITE_NULL.

판정 규칙:
- **탐지(TP)**: 취약 빌드(SECURE 미정의)에서 그 IOCTL 에 SAT 이 1개 이상, 그리고 그 SAT 이
  제작자가 표시한 취약 문장을 가리킨다.
- **미탐(FN)**: 취약 빌드에서 SAT 없음(UNSAT/unknown/미지원). unknown·미지원은 따로 센다.
- **보안 빌드 오탐**: SECURE 정의 빌드에서 같은 문장의 SAT.
- 범위 밖 IOCTL 의 SAT 은 원본 대조로 따로 판정(부수적 실제 결함 / 오탐).

## 실제 드라이버(ImDisk, ovpn-dco-win)
정답이 없다. 새 SAT 은 **원본 검증 전까지 후보**. 검증은 작성자 검토(독립 아님)로 표시한다.
UNSAT 정확도는 변이 검사(기계)로 잰다. 접근 인식률은 라벨이 없으므로 **미측정**.

## 기대(정직하게 모름)
- 지원 case 비율은 개발 대상보다 낮을 것(과적합 여부를 보는 주된 지표).
- HEVD 탐지율 예측 없음. METHOD_NEITHER(사용자 포인터) + 길이 = InputBufferLength 직접 사용이라
  '입력 유래 길이' 인식 여부가 관건일 것.
