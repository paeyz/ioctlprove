# — 포인터 분석 외주화 평가 (재현 절차)

서술과 결론은 위키. 여기엔 재현 방법만 둔다.

## 1. 포인터 귀속 손실 계측
```bash
python3 experiments/pointer_eval/census_ptr.py      # → census_ptr.json
```

## 2. 별칭 능력 배터리
```bash
python3 experiments/flow_compare/measure_treesitter.py    # → results_treesitter.json
```
CodeQL 결과는 위키 §B-2 의 표와 비교한다.

## 3. 핵심 실험 — 루프 반송 오프셋을 엔진이 bound 할 수 있는가
`loopoff.c` 는 분석 대상 중 하나에서 놓치는 패턴의 최소 재현이다(`loopoff.O1.ll` 은 그 IR).

```bash
clang -O1 -S -emit-llvm -fno-discard-value-names -o loopoff.O1.ll loopoff.c
opt -passes='print<scalar-evolution>' -disable-output loopoff.O1.ll   # → full-set / Unpredictable
opt -passes='print<memoryssa>'        -disable-output loopoff.O1.ll   # → 메모리 순서만

# CodeQL SimpleRangeAnalysis
codeql database create DB --language=c-cpp --source-root=. \
       --command="clang -c -o /tmp/lo.o loopoff.c"
codeql query run --database=DB range.ql        # → [0, 2^64]
```

## 4. WDK/IR 장애물 우회 (shim 실제 빌드)
```bash
cd <비공개 재현 디렉터리>
clang -O1 -S -emit-llvm -I. -o repro.O1.ll repro.c          # IR 생성 성공
codeql database create DB_SHIM --language=c-cpp --source-root=. \
       --command="clang -c -I. -o /tmp/repro.o repro.c"
codeql query run --database=DB_SHIM shimfid.ql               # 멤버 접근 198/198
```
비교군: buildless 전체 추출은 멤버 접근 **3.1%**(`experiments/engine_eval/`).

## 주의
`private/` 는 공개 저장소에서 제외된다(`.gitignore`). shim 재현은 그 디렉터리가 있어야 한다.
