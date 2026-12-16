#!/usr/bin/env bash
# Joern 타당성 스파이크 실행기. 포터블 JDK 를 쓰고 시스템을 건드리지 않는다.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export JAVA_HOME="$(ls -d "$ROOT"/tools/jdk-21*/ | head -1)"
export PATH="$JAVA_HOME/bin:$PATH"
JOERN="$ROOT/tools/joern-cli/joern"
SRC="${1:-$ROOT/viosock_select_analysis/snapshots/pre}"

echo "JAVA_HOME=$JAVA_HOME"
echo "SRC=$SRC"
"$JOERN" --script "$ROOT/joern_hybrid/feasibility.sc" --param srcDir="$SRC"
