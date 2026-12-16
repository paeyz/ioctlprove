/* `WdfRequestRetrieveInputBuffer(Req, len, (PVOID)&in, NULL)` — 주소연산자 앞 캐스트.
   예전에는 strip_amp 가 "" 를 돌려줘 버퍼 변수명을 얻지 못했다. */
#include "common.h"

static NTSTATUS W26DispatchCastArg(PVOID Queue, PVOID Request, SIZE_T outLen,
                                   SIZE_T inLen, ULONG code)
{
    (void)Queue; (void)outLen;
    switch (code)
    {
    case IOCTL_W26_CASTARG:
    {
        PW26_CFG in;
        if (inLen != sizeof(W26_CFG))
            return STATUS_INVALID_PARAMETER;
        if (!NT_SUCCESS(WdfRequestRetrieveInputBuffer(Request, inLen, (PVOID)&in, NULL)))
            return STATUS_INVALID_PARAMETER;
        Consume(in->b);
        break;
    }
    }
    return STATUS_SUCCESS;
}

NTSTATUS W26CastArgInit(WDFDEVICE Device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    WDFQUEUE queue;
    queueConfig.EvtIoDeviceControl = W26DispatchCastArg;
    return WdfIoQueueCreate(Device, &queueConfig, 0, &queue);
}
