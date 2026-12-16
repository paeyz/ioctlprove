/* `TYPE *name = Irp->AssociatedIrp.SystemBuffer;` — declarator 가 pointer_declarator 다.
   예전에는 identifier 만 받아서 이 흔한 표기의 입력 버퍼를 통째로 놓쳤다.
   캐스트가 없으므로 **선언 타입**이 구조체 타입원이어야 한다. */
#include "common.h"

static void W26DispatchPtrDecl(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen,
                               SIZE_T InputBufferLength, ULONG IoControlCode)
{
    PIRP Irp = WdfRequestWdmGetIrp(Request);
    (void)Queue; (void)OutLen;

    switch (IoControlCode)
    {
    case IOCTL_W26_PTRDECL:
        if (InputBufferLength < sizeof(W26_CFG))
            return;
        {
            W26_CFG *cfg = Irp->AssociatedIrp.SystemBuffer;
            Consume(cfg->a);
            Consume(cfg->c);
        }
        break;
    }
}

NTSTATUS W26PtrDeclInit(WDFDEVICE Device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    WDFQUEUE queue;
    queueConfig.EvtIoDeviceControl = W26DispatchPtrDecl;
    return WdfIoQueueCreate(Device, &queueConfig, 0, &queue);
}
