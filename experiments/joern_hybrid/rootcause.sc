// Def-Use 0건 원인 분리. (기존 tree-sitter/Z3 미변경, Joern 실험만)
// 핵심 교훈 반영: 모든 기저 질의를 def 로 두어 Traversal(이터레이터) 소진 버그 회피.
// POST 스냅샷 사용 — 가드에 지역변수 체인(fdRead/fdWrite/fdExcpt/uTotalFdCount)이 있어
// 'field read -> local -> if/for 조건' 흐름을 제대로 가진다.
@main def main(srcDir: String = "joern_hybrid/post_sanitized") = {
  importCode(inputPath = srcDir, projectName = "vs_rootcause")

  def sel  = cpg.method.name("VIOSockSelect").filterNot(_.isExternal)
  def copy = cpg.method.name("VIOSockSelectCopyFds").filterNot(_.isExternal)
  println("=== 메서드: Select defs=" + sel.size + " Copy defs=" + copy.size + " ===")

  // 체인 노드 존재 확인
  def asgnFdRead = sel.call.nameExact("<operator>.assignment").where(_.argument(1).codeExact("fdRead"))
  println("[chain] fdRead 대입=" + asgnFdRead.code.l)
  def rhsFieldRead = sel.call.nameExact("<operator>.assignment").where(_.argument(1).codeExact("fdRead")).argument(2)
  println("[chain] rhs(field read)=" + rhsFieldRead.code.l)

  // --- R1 (inv2 intra): field read -> fdRead 사용들(def-use, 서로 다른 statement) ---
  def fdReadUses = sel.ast.isIdentifier.name("fdRead")
  println("[R1] field-read(fd_count) -> fdRead uses flows=" + fdReadUses.reachableByFlows(rhsFieldRead).size)

  // --- R2~R4 (inv1): source 선택 3종 -> 검증조건(>FD_SETSIZE) ---
  def gtCmp = sel.controlStructure.condition.ast.isCall.nameExact("<operator>.greaterThan")
  println("[guard] > 비교=" + gtCmp.code.l.take(6))
  println("[R2 inv1 src=field-read ] -> guard flows=" + gtCmp.reachableByFlows(rhsFieldRead).size)
  println("[R3 inv1 src=fdRead local] -> guard flows=" + gtCmp.reachableByFlows(fdReadUses).size)
  println("[R4 inv1 src=pSelect  ptr ] -> guard flows=" + gtCmp.reachableByFlows(sel.ast.isIdentifier.name("pSelect")).size)

  // --- R5: fdRead -> uTotalFdCount(합계) -> 두번째 검증조건 ---
  println("[R5] fdRead -> uTotalFdCount flows=" + sel.ast.isIdentifier.name("uTotalFdCount").reachableByFlows(fdReadUses).size)

  // --- R6 (inv2 loop, same-expression): CopyFds for( i < pSelect->...fd_count ) ---
  def forCond = copy.controlStructure.condition.ast.isCall.nameExact("<operator>.lessThan")
  def fieldInLoop = copy.ast.isCall.code(".*fd_count.*")
  println("[loop] for< =" + forCond.code.l.take(4) + " fd_count calls=" + fieldInLoop.size)
  println("[R6 same-expr] field-read -> for-condition flows=" + forCond.reachableByFlows(fieldInLoop).size)

  // --- R7/R8 (inv5): false flow (field-sensitivity) ---
  def readFd  = sel.call.code(".*FDSET_READ.*fd_count.*")
  println("[false] READ.fd_count reads=" + readFd.code.l)
  println("[R7 inv5 false? ] READ.fd_count -> fdExcpt flows(>0이면 false flow)=" + sel.ast.isIdentifier.name("fdExcpt").reachableByFlows(readFd).size)
  println("[R8 대조 정상   ] READ.fd_count -> fdRead flows(>0 기대)=" + sel.ast.isIdentifier.name("fdRead").reachableByFlows(readFd).size)

  // --- INV3 증거: R1(def-use via local) vs R6(same-expr) 대비로 원인 국소화 ---
  // (DDG 노드 덤프는 API 상이로 생략; 흐름 수 패턴이 곧 증거)

  // 최종 성공 판정: fd_count 가 검증조건/루프조건까지 이어지는 흐름 ≥1 재현했나
  val reproduced = (gtCmp.reachableByFlows(rhsFieldRead).size + gtCmp.reachableByFlows(fdReadUses).size
                    + forCond.reachableByFlows(fieldInLoop).size) > 0
  println("[FINAL] fd_count -> (검증/루프)조건 흐름 재현? " + reproduced)
}
