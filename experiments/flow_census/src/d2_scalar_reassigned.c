#include "t_common.h"


static NTSTATUS D2Process(WDFREQUEST Request, SIZE_T *pLength)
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
    n = 0;

    if (n > LIMIT)
    {
        return STATUS_INVALID_PARAMETER;
    }

    for (i = 0; i < pReq->Sets[SET_A].count; ++i)
    {
        sink[i] = pReq->Sets[SET_A].items[i];
    }

    return STATUS_SUCCESS;
}

static void D2Handler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InLen, ULONG IoControlCode)
{
    NTSTATUS status;
    SIZE_T Length = 0;

    switch (IoControlCode)
    {
    case IOCTL_T:
        status = D2Process(Request, &Length);
        break;
    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS D2Init(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(D2_NT_NAME, L"\\Device\\D2Test");
    DECLARE_CONST_UNICODE_STRING(D2_DOS_NAME, L"\\DosDevices\\D2Test");

    status = WdfDeviceInitAssignName(DeviceInit, &D2_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &D2_DOS_NAME);

    queueConfig.EvtIoDeviceControl = D2Handler;
    return status;
}
