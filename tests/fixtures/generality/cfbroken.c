/* `#ifdef` 가 `if` 와 `else if` 사이에 끼어 체인이 끊긴 경우.
   tree-sitter 는 고립된 `else if (...)` 를 ERROR 로 파싱하고 그 본문은 지배 조건을
   잃는다. 진짜 가드(`InputBufferLength == sizeof(W26_CFG)`)를 복구할 수 없으므로
   **SAT 을 주장하지 않고 판정을 보류**해야 한다(거짓 SAT 방지).
   정상 복구는 별도 후속 과제. */
#include "common.h"

static void W26DispatchCfBroken(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen,
                                SIZE_T InputBufferLength, ULONG IoControlCode)
{
    PIRP Irp = WdfRequestWdmGetIrp(Request);
    ULONG sink = 0;
    (void)Queue; (void)OutLen;

    switch (IoControlCode)
    {
    case IOCTL_W26_CFBROKEN:
        if (InputBufferLength == 0)
            sink = 0;
#ifdef _W26_64
        else if (InputBufferLength == sizeof(W26_CFG))
        {
            W26_CFG *cfg = Irp->AssociatedIrp.SystemBuffer;
            sink = cfg->c;
        }
#endif
        else
            return;
        Consume(sink);
        break;
    }
}

NTSTATUS W26CfBrokenInit(WDFDEVICE Device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    WDFQUEUE queue;
    queueConfig.EvtIoDeviceControl = W26DispatchCfBroken;
    return WdfIoQueueCreate(Device, &queueConfig, 0, &queue);
}
