#include "t_common.h"


static NTSTATUS R2Process(WDFREQUEST Request, SIZE_T *pLength)
{
    PTREQ pReq;
    SIZE_T len;
    NTSTATUS status;
    ULONG i;
    ULONGLONG sink[LIMIT];
    UINT n;

    status = WdfRequestRetrieveInputBuffer(Request, sizeof(*pReq), &pReq, &len);
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    n = pReq->Sets[SET_A].count;

    if (n > LIMIT)
    {
        return STATUS_INVALID_PARAMETER;
    }

    for (i = 0; i < pReq->Sets[SET_A].count; ++i)
    {
        sink[i] = pReq->Sets[SET_A].items[i];
    }

    n = 0;

    return STATUS_SUCCESS;
}

static void R2Handler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InLen, ULONG IoControlCode)
{
    NTSTATUS status;
    SIZE_T Length = 0;

    switch (IoControlCode)
    {
    case IOCTL_T:
        status = R2Process(Request, &Length);
        break;
    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS R2Init(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(R2_NT_NAME, L"\\Device\\R2Test");
    DECLARE_CONST_UNICODE_STRING(R2_DOS_NAME, L"\\DosDevices\\R2Test");

    status = WdfDeviceInitAssignName(DeviceInit, &R2_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &R2_DOS_NAME);

    queueConfig.EvtIoDeviceControl = R2Handler;
    return status;
}
