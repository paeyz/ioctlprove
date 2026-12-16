#include "t_common.h"

static TREQ gD3Other;


static NTSTATUS D3Process(WDFREQUEST Request, SIZE_T *pLength)
{
    PTREQ pReq;
    SIZE_T len;
    NTSTATUS status;
    ULONG i;
    ULONGLONG sink[LIMIT];
    PTREQ q;

    status = WdfRequestRetrieveInputBuffer(Request, sizeof(*pReq), &pReq, &len);
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    q = pReq;
    q = &gD3Other;

    if (q->Sets[SET_A].count > LIMIT)
    {
        return STATUS_INVALID_PARAMETER;
    }

    for (i = 0; i < pReq->Sets[SET_A].count; ++i)
    {
        sink[i] = pReq->Sets[SET_A].items[i];
    }

    return STATUS_SUCCESS;
}

static void D3Handler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InLen, ULONG IoControlCode)
{
    NTSTATUS status;
    SIZE_T Length = 0;

    switch (IoControlCode)
    {
    case IOCTL_T:
        status = D3Process(Request, &Length);
        break;
    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS D3Init(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(D3_NT_NAME, L"\\Device\\D3Test");
    DECLARE_CONST_UNICODE_STRING(D3_DOS_NAME, L"\\DosDevices\\D3Test");

    status = WdfDeviceInitAssignName(DeviceInit, &D3_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &D3_DOS_NAME);

    queueConfig.EvtIoDeviceControl = D3Handler;
    return status;
}
