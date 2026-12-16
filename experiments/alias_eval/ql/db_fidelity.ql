/**
 * @name DB fidelity probe
 * @description buildless 추출로 만든 DB 에 타입/필드/호출이 실제로 해석돼 들어왔는지 측정.
 * @kind table
 * @id urop/db-fidelity
 */
import cpp

predicate counted(string what, int n) {
  what = "1_functions_with_body" and n = count(Function f | f.hasDefinition())
  or
  what = "2_field_accesses" and n = count(FieldAccess fa)
  or
  what = "3_field_accesses_resolved" and n = count(FieldAccess fa | exists(fa.getTarget()))
  or
  what = "4_struct_types" and n = count(Struct s)
  or
  what = "5_calls_total" and n = count(FunctionCall c)
  or
  what = "6_calls_resolved_target" and n = count(FunctionCall c | exists(c.getTarget()))
  or
  what = "7_retrieve_calls" and
    n = count(FunctionCall c | c.getTarget().getName() = "WdfRequestRetrieveInputBuffer")
}

from string what, int n
where counted(what, n)
select what, n
