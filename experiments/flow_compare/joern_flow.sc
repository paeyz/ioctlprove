// Joern 흐름 추적 측정 (엔진 단독 지표 + PoC 규칙용 원재료).
// 케이스별 함수명이 고유하므로 CPG 1회 빌드로 전부 측정. 모든 기저 질의는 def/재질의(소진 회피).
@main def main(srcDir: String) = {
  importCode(inputPath = srcDir, projectName = "w7flow")
  def clean(s: String): String = s.replace("\n", " ").replace("\t", " ").replaceAll("\\s+", " ").trim
  val CMP = "<operator>.(greaterThan|lessThan|greaterEqualsThan|lessEqualsThan|equals|notEquals)"

  println("PARSE\tmethods=" + cpg.method.size + "\tcalls=" + cpg.call.size + "\tfiles=" + cpg.file.size)

  cpg.method.name(".*Process").filterNot(_.isExternal).l.sortBy(_.name).foreach { pm =>
    val P = pm.name.replace("Process", "")
    val full = pm.fullName
    def M = cpg.method.fullNameExact(full)
    val buf = M.call.name("WdfRequestRetrieveInputBuffer").argument(3).code.l.headOption
                .getOrElse("").replace("&", "").trim
    println("CASE\t" + P + "\tbuf=" + buf)

    // 1-hop 콜리(비-external) 포함 범위
    def callees = M.call.callee.filterNot(_.isExternal).dedup
    def scope = (M ++ callees).dedup

    // 노드 집합
    def guardCmps = M.controlStructure.controlStructureType("IF").filter(_.ast.isReturn.nonEmpty)
                      .condition.ast.isCall.name(CMP)
    def loopConds = scope.controlStructure.controlStructureType("FOR", "WHILE", "DO").condition.ast.isCall.name(CMP)
    def fieldReads = scope.ast.isCall.code(".*\\.count.*")
    def bufIdents = M.ast.isIdentifier.name(buf)

    println("NODES\tguards=" + guardCmps.size + "\tloops=" + loopConds.size +
            "\tfieldReads=" + fieldReads.size + "\tbufIdents=" + bufIdents.size)
    guardCmps.code.l.distinct.foreach(c => println("GUARD\t" + clean(c)))
    loopConds.code.l.distinct.foreach(c => println("LOOPC\t" + clean(c)))

    // 엔진 단독 흐름 지표
    val f2g = guardCmps.reachableByFlows(fieldReads).l
    val b2g = guardCmps.reachableByFlows(bufIdents).l
    val f2l = loopConds.reachableByFlows(fieldReads).l
    val b2l = loopConds.reachableByFlows(bufIdents).l
    println("FLOW\tF2G=" + f2g.size + "\tB2G=" + b2g.size + "\tF2L=" + f2l.size + "\tB2L=" + b2l.size)

    // 경로 증거(정밀도 판정용): 어떤 필드 읽기가 경로에 들어오나
    f2g.take(2).foreach(p => println("PATH\tF2G\t" + p.elements.map(e => clean(e.code)).mkString(" => ")))
    f2l.take(3).foreach(p => println("PATH\tF2L\t" + p.elements.map(e => clean(e.code)).mkString(" => ")))
    b2g.take(2).foreach(p => println("PATH\tB2G\t" + p.elements.map(e => clean(e.code)).mkString(" => ")))

    // PoC 규칙용 원재료(별칭 폐포 / 가드 판정) — Joern PoC 와 동일 포맷
    M.call.nameExact("<operator>.assignment").foreach { a =>
      val lhs = clean(a.argument.order(1).code.headOption.getOrElse(""))
      val hasCall = if (a.argument.order(2).ast.isCall.nameNot("<operator>.*").nonEmpty) 1 else 0
      val ids = a.argument.order(2).ast.isIdentifier.name.l.distinct.mkString(",")
      val rhs = clean(a.argument.order(2).code.headOption.getOrElse(""))
      println("ASGN\t" + lhs + "\t" + hasCall + "\t" + ids + "\t" + rhs)
    }
    M.controlStructure.controlStructureType("IF").filter(_.ast.isReturn.nonEmpty).foreach { ic =>
      println("IFRET\t" + ic.lineNumber.getOrElse(-1) + "\t" + clean(ic.condition.code.headOption.getOrElse("")) +
              "\t" + ic.condition.ast.isIdentifier.name.l.distinct.mkString(","))
    }
    // 콜리 루프 조건의 소속 함수(함수 간 판정용)
    callees.foreach { c =>
      val cf = c.fullName
      cpg.method.fullNameExact(cf).controlStructure.controlStructureType("FOR", "WHILE", "DO").foreach { ls =>
        println("CALLEELOOP\t" + c.name + "\t" + clean(ls.condition.code.headOption.getOrElse("")))
      }
    }
    println("ENDCASE\t" + P)
  }
  println("DONE")
}
