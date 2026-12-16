// 흐름이 어디서 끊기는지 특정: (a) 함수 내부(CopyFds param→use) (b) 호출 해소 (c) 교차 대안식.
@main def main(srcDir: String = "joern_hybrid/pre_sanitized") = {
  importCode(inputPath = srcDir, projectName = "viosock_pre_probe")

  // (a) INTRA: CopyFds 의 파라미터 pSelect → 같은 함수 내 fd_count/fd_array 사용
  val pInCopy = cpg.method.name("VIOSockSelectCopyFds").parameter.name("pSelect")
  val sC = cpg.method.name("VIOSockSelectCopyFds").ast.isCall.code(".*fd_count.*")
  val sA = cpg.method.name("VIOSockSelectCopyFds").ast.isCall.code(".*fd_array.*")
  println(s"[a] param pSelect@CopyFds=${pInCopy.size}")
  println(s"[a] INTRA flows param→fd_count=${sC.reachableByFlows(pInCopy).size}, param→fd_array=${sA.reachableByFlows(pInCopy).size}")

  // (b) 호출 해소: Select 안에서 CopyFds 호출이 메서드로 연결되나?
  val calls = cpg.method.name("VIOSockSelect").call.name("VIOSockSelectCopyFds").l
  println(s"[b] CopyFds 호출 수@Select=${calls.size}")
  calls.take(1).foreach(c => println(s"[b] methodFullName=${c.methodFullName}, 인자수=${c.argument.size}"))
  println(s"[b] callee 연결됨? ${calls.flatMap(_.callee).name.toSet}")

  // (c) 교차 대안: source = Select 에서 CopyFds 로 넘기는 '인자' 자체(3번째 인자 pSelect)
  val callArg = cpg.method.name("VIOSockSelect").call.name("VIOSockSelectCopyFds").argument(3)
  println(s"[c] call arg3=${callArg.code.l}")
  println(s"[c] arg3 → fd_count@CopyFds flows=${sC.reachableByFlows(callArg).size}")
  println(s"[c] arg3 → fd_array@CopyFds flows=${sA.reachableByFlows(callArg).size}")

  // (d) 엔진 sanity: CopyFds 안의 로컬 i → 배열 인덱스 흐름이 잡히나(순수 intra 대조군)
  val iVar = cpg.method.name("VIOSockSelectCopyFds").local.name("i").referencingIdentifiers
  println(s"[d] sanity: i refs=${iVar.size}, i→fd_array flows=${sA.reachableByFlows(iVar).size}")
}
