/* WDF 디스패처가 per-IOCTL 처리 함수로 InputBufferLength 를 **넘겨주는** 구조.
   그 바인딩이 없으면 콜리의 reject 가드가 탈락해 **근거 없는 SAT** 이 된다. */
#include "common.h"

static NTSTATUS w26_handle_cfg(PVOID Request, SIZE_T InputBufferLength)
{
    PW26_CFG in;
    if (InputBufferLength != sizeof(W26_CFG))
        return STATUS_INVALID_PARAMETER;
    if (!NT_SUCCESS(WdfRequestRetrieveInputBuffer(Request, InputBufferLength, (PVOID)&in, NULL)))
        return STATUS_INVALID_PARAMETER;
    Consume(in->c);
    return STATUS_SUCCESS;
}

static NTSTATUS W26DispatchLenParam(PVOID Queue, PVOID Request, SIZE_T OutputBufferLength,
                                    SIZE_T InputBufferLength, ULONG IoControlCode)
{
    (void)Queue; (void)OutputBufferLength;
    switch (IoControlCode)
    {
    case IOCTL_W26_LENPARAM:
        return w26_handle_cfg(Request, InputBufferLength);
    }
    return STATUS_SUCCESS;
}

NTSTATUS W26LenParamInit(WDFDEVICE Device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    WDFQUEUE queue;
    queueConfig.EvtIoDeviceControl = W26DispatchLenParam;
    return WdfIoQueueCreate(Device, &queueConfig, 0, &queue);
}
