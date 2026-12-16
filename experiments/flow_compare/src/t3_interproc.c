#include "t_common.h"

static void T3Use(PTREQ p, ULONG k, ULONGLONG *out)
{
    ULONG i;

    for (i = 0; i < p->Sets[k].count; ++i)
    {
        out[i] = p->Sets[k].items[i];
    }
}


static NTSTATUS T3Process(WDFREQUEST Request, SIZE_T *pLength)
{
    PTREQ pReq;
    SIZE_T len;
    NTSTATUS status;
    ULONG i;
    ULONGLONG sink[LIMIT];

    status = WdfRequestRetrieveInputBuffer(Request, sizeof(*pReq), &pReq, &len);
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    T3Use(pReq, SET_B, sink);

    return STATUS_SUCCESS;
}

static void T3Handler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InLen, ULONG IoControlCode)
{
    NTSTATUS status;
    SIZE_T Length = 0;

    switch (IoControlCode)
    {
    case IOCTL_T:
        status = T3Process(Request, &Length);
        break;
    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS T3Init(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(T3_NT_NAME, L"\\Device\\T3Test");
    DECLARE_CONST_UNICODE_STRING(T3_DOS_NAME, L"\\DosDevices\\T3Test");

    status = WdfDeviceInitAssignName(DeviceInit, &T3_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &T3_DOS_NAME);

    queueConfig.EvtIoDeviceControl = T3Handler;
    return status;
}
