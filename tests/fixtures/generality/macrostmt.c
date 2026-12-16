/* **문장을 만들어내는 함수형 매크로**로 지배 가드를 잃은 경우.
   tree-sitter 는 `IDENT(ARG)` 가 `case X: …` 로 확장된다는 것을 알 수 없다. 매크로 호출
   둘이 블록 앞에 연달아 오면 `반환형 선언자(...) { … }` 로 읽혀 **가짜 중첩 함수**가
   생기고, 그 안의 접근은 바깥의 `if (InputBufferLength < sizeof(W26_CFG)) return;` 지배를
   잃는다. 가드를 신뢰할 수 없으므로 **SAT 도 UNSAT 도 주장하지 않고 판정을 보류**한다.
   조건부 컴파일과 달리 분기 선택으로는 복구되지 않는다 — 매크로 확장이 필요하고
   확장은 바이트 오프셋 보존을 깨뜨린다(별도 후속 과제).
   실측: 한 대상의 sys/util/log.c:185 `CASE_STR(IRP_MJ_CREATE)` → 파일 전체 21KB 가 ERROR 1개,
         kvm-guest-drivers-windows/vioscsi/utils.c:126 `MAKE_CASE(…)` → 9.9KB.
   인자가 **식별자**일 때 재현된다(숫자 리터럴은 tree-sitter 가 복구한다) — 실제 사례도
   `IRP_MJ_CREATE`/`SCSIOP_TEST_UNIT_READY` 처럼 enum·매크로 상수를 받는다. */
#include "common.h"

#define W26_LEN_A 12
#define W26_LEN_B 16

#define W26_CASE_STR(x) \
    case x:             \
        sink = 1;       \
        break;

static void W26DispatchMacStmt(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen,
                               SIZE_T InputBufferLength, ULONG IoControlCode)
{
    PIRP Irp = WdfRequestWdmGetIrp(Request);
    ULONG sink = 0;
    (void)Queue; (void)OutLen;

    switch (IoControlCode)
    {
    case IOCTL_W26_MACSTMT:
        if (InputBufferLength < sizeof(W26_CFG))
            return;
        W26_CASE_STR(W26_LEN_A)
        W26_CASE_STR(W26_LEN_B)
        {
            W26_CFG *cfg = Irp->AssociatedIrp.SystemBuffer;
            sink = cfg->c;
        }
        Consume(sink);
        break;
    }
}

NTSTATUS W26MacStmtInit(WDFDEVICE Device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    WDFQUEUE queue;
    queueConfig.EvtIoDeviceControl = W26DispatchMacStmt;
    return WdfIoQueueCreate(Device, &queueConfig, 0, &queue);
}
