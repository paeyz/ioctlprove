// Joern 타당성 스파이크 — viosock SELECT 의 '입력버퍼 → 배열/카운트 사용' 데이터플로를
// Joern CPG(실제 CFG + 함수 간 데이터플로)가 복원하는지 확인한다.
//
// 가설: 손으로 짠 taint(ioctl_fw/defuse.py)가 잡아낸 함수 간 흐름
//   source: VIOSockSelect 안의 pSelect (WdfRequestRetrieveInputBuffer 로 정의)
//   sink  : VIOSockSelectCopyFds 안의 pSelect->Fdss[iFdSet].fd_count / .fd_array[i]
// 를 Joern 이 연결하면 성공. source 를 Select, sink 를 CopyFds 로 '함수별로' 한정했으므로
// reachableByFlows 가 1개라도 나오면 그 자체로 VIOSockSelect→CopyFds 경계를 넘은 것.
//
// 실행: joern --script joern_hybrid/feasibility.sc --param srcDir=<snapshot pre dir>

@main def main(srcDir: String = "viosock_select_analysis/snapshots/pre") = {
  importCode(inputPath = srcDir, projectName = "viosock_pre")

  println("== 파싱 요약 ==")
  println(s"methods=${cpg.method.size}, calls=${cpg.call.size}, files=${cpg.file.size}")
  val haveSel  = cpg.method.name("VIOSockSelect").size
  val haveCopy = cpg.method.name("VIOSockSelectCopyFds").size
  println(s"VIOSockSelect=${haveSel}, VIOSockSelectCopyFds=${haveCopy}")

  // source: VIOSockSelect 내부의 pSelect (함수 한정)
  val srcSel = cpg.method.name("VIOSockSelect").ast.isIdentifier.name("pSelect")
  // sink: VIOSockSelectCopyFds 내부의 fd_count / fd_array 접근 (함수 한정)
  val sinkCount = cpg.method.name("VIOSockSelectCopyFds").ast.isCall.code(".*fd_count.*")
  val sinkArray = cpg.method.name("VIOSockSelectCopyFds").ast.isCall.code(".*fd_array.*")
  println(s"srcSel(pSelect in Select)=${srcSel.size}, sinkCount=${sinkCount.size}, sinkArray=${sinkArray.size}")

  println("== [교차] source=pSelect@Select → sink=fd_count@CopyFds ==")
  val f1 = sinkCount.reachableByFlows(srcSel).l
  println(s"flows(fd_count, 함수 간)=${f1.size}")
  f1.take(2).foreach { p => println("  --- flow ---"); p.elements.map(_.code).foreach(c => println("   " + c)) }

  println("== [교차] source=pSelect@Select → sink=fd_array@CopyFds ==")
  val f2 = sinkArray.reachableByFlows(srcSel).l
  println(s"flows(fd_array, 함수 간)=${f2.size}")
  f2.take(2).foreach { p => println("  --- flow ---"); p.elements.map(_.code).foreach(c => println("   " + c)) }

  val crossed = (f1.size + f2.size) > 0
  println(s"== 함수 간(VIOSockSelect→CopyFds) 흐름 복원? ${crossed} ==")
  println(s"RESULT parsed=${haveSel>0 && haveCopy>0} flows=${f1.size+f2.size} crossed=${crossed}")
  println("SUCCESS_CRITERIA: parsed && flows>0 && crossed")
}
