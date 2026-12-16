/**
 * @name viosock hard-pattern probe
 * @description 실제 viosock 의 두 난제를 CodeQL 전역 데이터플로가 푸는지:
 *              (1) pPkt->pSelect 경유 함수 간 별칭  (2) 재대입 포인터 pFds 구분.
 * @kind table
 * @id urop/viosock-probe
 */
import cpp
import semmle.code.cpp.dataflow.new.DataFlow

/** WdfRequestRetrieveInputBuffer(..., &buf, ...) 의 buf 접근 */
class InputBufAccess extends Expr {
  InputBufAccess() {
    exists(FunctionCall fc, AddressOfExpr ao, Variable v |
      fc.getTarget().getName() = "WdfRequestRetrieveInputBuffer" and
      ao = fc.getAnArgument() and
      ao.getOperand() = v.getAnAccess() and
      this = v.getAnAccess()
    )
  }
}

module Cfg implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n.asExpr() instanceof InputBufAccess }

  predicate isSink(DataFlow::Node n) {
    exists(FieldAccess fa |
      fa.getTarget().getName() = "fd_count" and n.asExpr() = fa.getQualifier()
    )
  }
}

module Flow = DataFlow::Global<Cfg>;

from DataFlow::Node src, DataFlow::Node sink, string srcFn, string sinkFn
where
  Flow::flow(src, sink) and
  srcFn = src.getEnclosingCallable().getName() and
  sinkFn = sink.getEnclosingCallable().getName()
select srcFn as from_fn, sinkFn as to_fn, sink.asExpr().toString() as qualifier,
       sink.getLocation().getStartLine() as line
