/**
 * @name Range analysis on a loop-accumulated offset
 * @kind table
 * @id urop/range
 */
import cpp
import semmle.code.cpp.rangeanalysis.SimpleRangeAnalysis

from VariableAccess va, string lo, string hi
where
  va.getTarget().getName() = "offset" and
  lo = lowerBound(va).toString() and
  hi = upperBound(va).toString()
select va.getLocation().getStartLine() as line, va.getTarget().getName() as v, lo, hi
