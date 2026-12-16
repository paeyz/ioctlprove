#include "t_common.h"

static UINT T1GetCount(PTREQ p, ULONG k)
{
    return p->Sets[k].count;
}


static NTSTATUS T1Process(WDFREQUEST Request, SIZE_T *pLength)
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

    n = T1GetCount(pReq, SET_A);

    if (n > LIMIT)
    {
        return STATUS_INVALID_PARAMETER;
    }

    for (i = 0; i < n; ++i)
    {
        sink[i] = pReq->Sets[SET_A].items[i];
    }

    return STATUS_SUCCESS;
}

static void T1Handler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InLen, ULONG IoControlCode)
{
    NTSTATUS status;
    SIZE_T Length = 0;

    switch (IoControlCode)
    {
    case IOCTL_T:
        status = T1Process(Request, &Length);
        break;
    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS T1Init(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(T1_NT_NAME, L"\\Device\\T1Test");
    DECLARE_CONST_UNICODE_STRING(T1_DOS_NAME, L"\\DosDevices\\T1Test");

    status = WdfDeviceInitAssignName(DeviceInit, &T1_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &T1_DOS_NAME);

    queueConfig.EvtIoDeviceControl = T1Handler;
    return status;
}
