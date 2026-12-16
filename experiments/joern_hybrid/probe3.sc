// 엔진이 이 CPG에서 흐름을 '내긴' 하는지 + 올바른 source/sink 관용구 탐색 + DDG 실제 내용.
@main def main(srcDir: String = "joern_hybrid/pre_sanitized") = {
  importCode(inputPath = srcDir, projectName = "viosock_pre_probe3")
  val M = cpg.method.name("VIOSockSelectCopyFds")

  // (1) 엔진 sanity: 아주 단순한 대입 기반 흐름. uStartIndex(param) → pHandleSet 초기화식.
  val p_uStart = M.parameter.name("uStartIndex")
  val useStart = M.ast.isCall.code(".*uStartIndex.*")
  println(s"(1) uStartIndex param=${p_uStart.size}, 사용식=${useStart.size}, flows=${useStart.reachableByFlows(p_uStart).size}")

  // (2) indirectIndexAccess 노드를 직접 sink 로: fd_array[i] 의 인덱스 접근
  val idx = M.ast.isCall.nameExact("<operator>.indirectIndexAccess").code(".*fd_array.*")
  val iIds = M.ast.isIdentifier.name("i")
  println(s"(2) indexAccess(fd_array)=${idx.size}, i ids=${iIds.size}, i→indexAccess flows=${idx.reachableByFlows(iIds).size}")

  // (3) fd_array 접근의 DDG 입력(무엇이 데이터 의존으로 들어오나)
  idx.take(1).foreach { n =>
    println(s"(3) sink.code=${n.code}")
    println(s"(3) ddgIn codes=${n.ddgIn.code.l.take(8)}")
    println(s"(3) reachingDefIn args=${n.argument.code.l}")
  }

  // (4) 공식 튜토리얼식: 두 '호출의 인자' 사이 흐름 — 전체 CPG에서 >0 나는 흐름이 하나라도 있나
  val anySrc = cpg.call.name("<operator>.assignment").argument(2)
  val anySnk = cpg.call.code(".*fd_count.*")
  println(s"(4) 전역 assignment-rhs → fd_count flows=${anySnk.reachableByFlows(anySrc).size} (엔진 작동 확인용)")

  // (5) 파라미터 pSelect 의 '사용 식별자'를 source 로 (param 노드가 아니라 참조 식별자)
  val pSelUses = M.ast.isIdentifier.name("pSelect")
  val sC = M.ast.isCall.code(".*fd_count.*")
  println(s"(5) pSelect 참조=${pSelUses.size}, pSelect-ids → fd_count flows=${sC.reachableByFlows(pSelUses).size}")
}
