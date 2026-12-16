# 외부 도구

이 디렉터리의 내용은 저장소에 커밋하지 않는다(수 GB). 아래대로 직접 설치한다.
`ioctl_fw` 분석기 본체와 `eval/baseline_check.py` 는 **이 도구들 없이 동작한다** —
필요한 것은 Python 과 `z3-solver`, `tree-sitter` 뿐이다.

| 경로 | 무엇 | 쓰는 곳 |
| --- | --- | --- |
| `tools/joern-cli/` | [Joern](https://joern.io) CPG 분석기 | `experiments/week6_joern`, `week7_flowcmp` 의 비교 평가 |
| `tools/codeql/` | [CodeQL](https://codeql.github.com) CLI | `experiments/week13_alias_eval` 의 비교 평가 |
| `tools/jdk-21.0.13+9/` | JDK 21 (Joern 실행용) | 위 |

세 디렉터리는 **과거 마일스톤의 비교 평가에만** 쓰였다. 재현하지 않으려면 설치하지 않아도 된다.

설치는 각 프로젝트의 공식 배포본을 받아 이 디렉터리에 풀면 된다. 압축 파일은
풀고 나면 지워도 된다(이전에 2.6 GB 를 그렇게 차지하고 있었다).
