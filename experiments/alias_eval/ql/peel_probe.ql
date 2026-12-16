/**
 * @name Peel + alias probe
 * @description 필드 접근 체인을 기준식까지 벗겨내고, 그 기준이 입력 버퍼인지 /
 *              전역 데이터플로가 입력 버퍼에서 그 기준까지 닿는지 한 번에 측정.
 * @kind table
 * @id urop/peel-probe
 */
import cpp
import semmle.code.cpp.dataflow.new.DataFlow

/** WdfRequestRetrieveInputBuffer(..., &buf, ...) 의 buf */
Variable inputBufVar() {
  exists(FunctionCall fc, AddressOfExpr ao |
    fc.getTarget().getName() = "WdfRequestRetrieveInputBuffer" and
    ao = fc.getAnArgument() and
    ao.getOperand() = result.getAnAccess()
  )
}

/** 접근 체인 한 겹 벗기기 */
Expr peel(Expr e) {
  result = e.(FieldAccess).getQualifier()
  or
  result = e.(ArrayExpr).getArrayBase()
  or
  result = e.(PointerDereferenceExpr).getOperand()
  or
  result = e.(Conversion).getExpr()
}

/** 더 못 벗길 때까지 벗긴 기준식 */
Expr rootOf(Expr e) {
  result = e and not exists(peel(e))
  or
  result = rootOf(peel(e))
}

module Cfg implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n.asExpr() = inputBufVar().getAnAccess() }

  predicate isSink(DataFlow::Node n) {
    exists(FieldAccess fa |
      fa.getTarget().getName() = ["count", "fd_count"] and n.asExpr() = rootOf(fa)
    )
  }
}

module Flow = DataFlow::Global<Cfg>;

from FieldAccess fa, Expr root
where
  fa.getTarget().getName() = ["count", "fd_count"] and
  root = rootOf(fa)
select fa.getEnclosingFunction().getName() as fn,
  fa.getLocation().getStartLine() as line,
  root.toString() as root_expr,
  root.getAPrimaryQlClass() as root_class,
  count(Variable v | v = root.(VariableAccess).getTarget() and v = inputBufVar()) as root_is_input,
  count(DataFlow::Node s | Flow::flow(s, DataFlow::exprNode(root))) as flow_from_input
