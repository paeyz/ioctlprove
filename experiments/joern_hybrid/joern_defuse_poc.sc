// Joern 기반 Def-Use 추출 PoC (a) — 산술 별칭 폐포 + 읽기/쓰기 의무 재료 추출.
// 기존 ioctl_fw/* 미사용·미변경. 출력 라인 프로토콜(KEY\t...). 특정 이름/행 하드코딩 금지.
// 별칭/가드 판정 규칙은 Python 래퍼가 소유(버퍼·상수 기준 일반 규칙).
@main def main(srcDir: String) = {
  importCode(inputPath = srcDir, projectName = "vs_poc")
  def clean(s: String): String = s.replace("\n", " ").replace("\t", " ").replaceAll("\\s+", " ").trim

  // 처리 함수: non-external + WdfRequestRetrieveInputBuffer 포함 (중복 정의 자동 축약)
  def pfCands = cpg.method.name("VIOSockSelect").filterNot(_.isExternal)
                   .where(_.call.name("WdfRequestRetrieveInputBuffer"))
  val cands = pfCands.l.sortBy(_.lineNumber.getOrElse(Integer.MAX_VALUE))
  cands.foreach(m => println("DUP\tVIOSockSelect\tline=" + m.lineNumber.getOrElse(-1) + "\tast=" + m.ast.size))
  println("PFCOUNT\t" + cands.size)
  val pfOpt = cands.headOption
  if (pfOpt.isEmpty) println("ERR\tno processing function def") else {
    val pf = pfOpt.get
    println("PF\t" + pf.name + "\tline=" + pf.lineNumber.getOrElse(-1))
    def PF = cpg.method.fullNameExact(pf.fullName)
    def bufArg = PF.call.name("WdfRequestRetrieveInputBuffer").argument(3)
    val bufVar = bufArg.code.l.headOption.getOrElse("").replace("&", "").trim
    println("BUF\t" + bufVar)

    // 모든 대입: lhs, 실호출(연산자 아닌 call) 여부, rhs 식별자들 → Python 이 별칭 폐포 계산
    PF.call.nameExact("<operator>.assignment").foreach { a =>
      val lhs = clean(a.argument.order(1).code.headOption.getOrElse(""))
      val hasCall = if (a.argument.order(2).ast.isCall.nameNot("<operator>.*").nonEmpty) 1 else 0
      val ids = a.argument.order(2).ast.isIdentifier.name.l.distinct.mkString(",")
      val rhs = clean(a.argument.order(2).code.headOption.getOrElse(""))
      println("ASGN\t" + lhs + "\t" + hasCall + "\t" + ids + "\t" + rhs)
    }

    // then-분기에 return 있는 IF 전부(가드 판정은 Python): line, cond, cond 식별자들
    PF.controlStructure.controlStructureType("IF").filter(_.ast.isReturn.nonEmpty).foreach { ic =>
      val cond = clean(ic.condition.code.headOption.getOrElse(""))
      val ids = ic.condition.ast.isIdentifier.name.l.distinct.mkString(",")
      println("IFRET\t" + ic.lineNumber.getOrElse(-1) + "\t" + cond + "\t" + ids)
    }

    // 1-hop 콜리(비-external) = 복사/검사 함수 후보
    def callees = PF.call.callee.filterNot(_.isExternal).dedup
    // 루프 조건(처리함수+콜리)에서 fd_count 참조
    (PF ++ callees).dedup.controlStructure.controlStructureType("FOR", "WHILE", "DO").foreach { ls =>
      val cond = clean(ls.condition.code.headOption.getOrElse(""))
      if (cond.contains("fd_count")) println("LOOP\t" + ls.method.name + "\t" + ls.lineNumber.getOrElse(-1) + "\t" + cond)
    }
    // 함수 간 호출 인자(스칼라 포함): 콜리 호출의 전체 인자
    PF.call.filter(c => callees.name.toSet.contains(c.name)).foreach { c =>
      println("IPCALL\t" + c.name + "\t" + c.lineNumber.getOrElse(-1) + "\t" + c.argument.code.l.map(clean).mkString(" | "))
    }

    // ---- 쓰기측 재료(콜리): 포인터-오프셋 별칭 / 인덱스 쓰기 / FdCount 관계 / 베이스 타입 ----
    callees.foreach { c =>
      c.call.nameExact("<operator>.assignment").foreach { a =>
        val lhs = clean(a.argument.order(1).code.headOption.getOrElse(""))
        val rhs = clean(a.argument.order(2).code.headOption.getOrElse(""))
        // P = &BUF->ARR[OFF]
        if (rhs.startsWith("&") && rhs.contains("[")) {
          // 베이스 식별자(예: pPkt)와 타입
          val base = rhs.replace("&", "").split("->").headOption.getOrElse("").split("\\[").headOption.getOrElse("").trim
          val btype = c.ast.isIdentifier.name(base).typeFullName.l.headOption.getOrElse("")
          println("WALIAS\t" + c.name + "\t" + lhs + "\t" + rhs + "\t" + base + "\t" + btype)
        }
        // 인덱스 쓰기 P[i].x = ... 또는 P[i] = ...
        if (lhs.matches("[A-Za-z_]\\w*\\[[^\\]]*\\].*")) println("WWRITE\t" + c.name + "\t" + lhs + "\t" + rhs)
        // FdCount 관계: BUF->FLD[idx] = <단일 식별자>(루프변수)
        if (lhs.contains("->") && lhs.contains("[") && rhs.matches("[A-Za-z_]\\w*"))
          println("FDC\t" + c.name + "\t" + lhs + "\t" + rhs)
      }
    }
    println("DONE")
  }
}
