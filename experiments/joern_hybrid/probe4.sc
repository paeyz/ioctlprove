// 프로토타입 vs 정의 혼선 확인 + 본문 파싱 여부 직접 확인. (중첩 문자열 회피)
@main def main(srcDir: String = "joern_hybrid/pre_sanitized") = {
  importCode(inputPath = srcDir, projectName = "viosock_pre_probe4")

  println("== CopyFds 매칭 메서드 ==")
  cpg.method.name("VIOSockSelectCopyFds").foreach { m =>
    println("  fullName=" + m.fullName + " isExternal=" + m.isExternal + " line=" + m.lineNumber +
            " astChildren=" + m.ast.size + " ids=" + m.ast.isIdentifier.size + " calls=" + m.call.size +
            " params=" + m.parameter.size)
  }
  println("== Select 매칭 메서드 ==")
  cpg.method.name("VIOSockSelect").foreach { m =>
    println("  fullName=" + m.fullName + " isExternal=" + m.isExternal + " line=" + m.lineNumber +
            " astChildren=" + m.ast.size + " ids=" + m.ast.isIdentifier.size + " calls=" + m.call.size)
  }

  val fd = "fd_"
  val defs = cpg.method.name("VIOSockSelectCopyFds").filterNot(_.isExternal).l
  println("== 비-external CopyFds 수=" + defs.size + " ==")
  defs.take(1).foreach { m =>
    val names = m.ast.isIdentifier.name.l.distinct.take(15)
    val fdCodes = m.call.code.l.filter(_.contains(fd)).take(6)
    val p = m.parameter.name("pSelect")
    val s = m.call.code(".*fd_count.*")
    val flows = s.reachableByFlows(p).size
    println("  식별자샘플=" + names)
    println("  fd포함call=" + fdCodes)
    println("  param pSelect=" + p.size + " fd_count sinks=" + s.size + " INTRA flows=" + flows)
  }
}
