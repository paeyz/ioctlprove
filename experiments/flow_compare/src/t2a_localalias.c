#include "t_common.h"


static NTSTATUS T2AProcess(WDFREQUEST Request, SIZE_T *pLength)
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

    if (q->Sets[SET_A].count > LIMIT)
    {
        return STATUS_INVALID_PARAMETER;
    }

    for (i = 0; i < q->Sets[SET_A].count; ++i)
    {
        sink[i] = q->Sets[SET_A].items[i];
    }

    return STATUS_SUCCESS;
}

static void T2AHandler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InLen, ULONG IoControlCode)
{
    NTSTATUS status;
    SIZE_T Length = 0;

    switch (IoControlCode)
    {
    case IOCTL_T:
        status = T2AProcess(Request, &Length);
        break;
    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS T2AInit(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(T2A_NT_NAME, L"\\Device\\T2ATest");
    DECLARE_CONST_UNICODE_STRING(T2A_DOS_NAME, L"\\DosDevices\\T2ATest");

    status = WdfDeviceInitAssignName(DeviceInit, &T2A_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &T2A_DOS_NAME);

    queueConfig.EvtIoDeviceControl = T2AHandler;
    return status;
}
