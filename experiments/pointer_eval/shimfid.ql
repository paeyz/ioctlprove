/**
 * @name Shim build fidelity
 * @kind table
 * @id urop/shimfid
 */
import cpp
predicate row(string k, int n) {
  k = "1 funcs_with_body" and n = count(Function f | f.hasDefinition())
  or k = "2 field_accesses" and n = count(FieldAccess fa)
  or k = "3 field_acc_resolved" and n = count(FieldAccess fa | exists(fa.getTarget()))
  or k = "4 calls" and n = count(FunctionCall c)
  or k = "5 structs_defined" and n = count(Struct s | s.hasDefinition())
  or k = "6 pointer_arith_exprs" and n = count(PointerAddExpr e)
  or k = "7 loops" and n = count(Loop l)
}
from string k, int n where row(k, n) select k, n
