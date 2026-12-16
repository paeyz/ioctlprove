#!/usr/bin/env bash
# 합성 케이스를 LLVM IR 로 컴파일 (SVF/LLVM 계열 적용 가능성 실험용).
# WDK 매크로는 최소 스텁으로 치환 — 실제 드라이버 빌드가 아님을 명시.
set -e
cd "$(dirname "$0")/.."
OUT=alias_eval
for c in t2a_localalias t2b_structfield t2c_doubleptr t3fp_othercaller; do
  clang -S -emit-llvm -O0 -include stddef.h -w \
    -Wno-error=implicit-function-declaration \
    -Dstatic= -D'NT_SUCCESS(s)=((s)>=0)' \
    -D'DECLARE_CONST_UNICODE_STRING(n,s)=UNICODE_STRING n' \
    -o "$OUT/$c.O0.ll" "flow_compare/src/$c.c"
  echo "ok $c"
done
