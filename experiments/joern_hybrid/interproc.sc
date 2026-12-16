// inv2 후반: 함수 간 흐름. 올바른 sourcing(스칼라 인자 vs 포인터)으로 구분.
@main def main(srcDir: String = "joern_hybrid/post_sanitized") = {
  importCode(inputPath = srcDir, projectName = "vs_interproc")
  def sel  = cpg.method.name("VIOSockSelect").filterNot(_.isExternal)
  def copy = cpg.method.name("VIOSockSelectCopyFds").filterNot(_.isExternal)

  // Select 안에서 CopyFds 호출의 '6번째 인자(uStartIndex 자리)' = 스칼라 값
  def callArgStart = sel.call.name("VIOSockSelectCopyFds").argument(6)
  println("[ip] CopyFds 호출 6번째 인자(스칼라)=" + callArgStart.code.l)
  // CopyFds 내부에서 uStartIndex 사용
  def useStart = copy.ast.isIdentifier.name("uStartIndex")
  println("[ip] CopyFds 내 uStartIndex 사용=" + useStart.size)
  println("[IP1 스칼라 함수간] callArg(uStartIndex) -> CopyFds.uStartIndex flows=" + useStart.reachableByFlows(callArgStart).size)

  // 대조: 포인터 pSelect 를 교차 source 로 (field 가드까지) — 예상 0(포인터는 value-DF 안 됨)
  def callArgPtr = sel.call.name("VIOSockSelectCopyFds").argument(3)   // pSelect
  def fdCountInCopy = copy.ast.isCall.code(".*fd_count.*")
  println("[ip] CopyFds 호출 3번째 인자=" + callArgPtr.code.l.distinct)
  println("[IP2 포인터 함수간] callArg(pSelect) -> CopyFds.fd_count flows=" + fdCountInCopy.reachableByFlows(callArgPtr).size)

  // 참고: CopyFds 내부는 intra 로 이미 연결됨(재확인)
  def forCond = copy.controlStructure.condition.ast.isCall.nameExact("<operator>.lessThan")
  println("[IP3 intra 재확인] CopyFds field-read -> for-cond flows=" + forCond.reachableByFlows(fdCountInCopy).size)
}
