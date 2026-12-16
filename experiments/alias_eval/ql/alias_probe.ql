/**
 * @name Alias probe: input buffer -> field access qualifier
 * @description 입력 버퍼 포인터에서 필드 접근의 수식자까지 데이터플로가 닿는지(별칭 해석 능력).
 * @kind table
 * @id urop/alias-probe
 */
import cpp
import semmle.code.cpp.dataflow.new.DataFlow

/** WdfRequestRetrieveInputBuffer(..., &buf, ...) 의 buf */
Variable inputBufferVar() {
  exists(FunctionCall fc, AddressOfExpr ao |
    fc.getTarget().getName() = "WdfRequestRetrieveInputBuffer" and
    ao = fc.getAnArgument() and
    ao.getOperand() = result.getAnAccess()
  )
}

from FieldAccess fa, Variable buf, Function f
where
  buf = inputBufferVar() and
  f = fa.getEnclosingFunction() and
  fa.getTarget().getName() = "count" and
  DataFlow::localFlow(DataFlow::exprNode(buf.getAnAccess()), DataFlow::exprNode(fa.getQualifier()))
select f.getName() as func, fa.toString() as access, buf.getName() as buffer
