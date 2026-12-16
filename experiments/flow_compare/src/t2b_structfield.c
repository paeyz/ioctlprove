#include "t_common.h"


static NTSTATUS T2BProcess(WDFREQUEST Request, SIZE_T *pLength)
{
    PTREQ pReq;
    SIZE_T len;
    NTSTATUS status;
    ULONG i;
    ULONGLONG sink[LIMIT];
    TCTX ctx;

    status = WdfRequestRetrieveInputBuffer(Request, sizeof(*pReq), &pReq, &len);
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    ctx.inner = pReq;
    ctx.tag = 1;

    if (ctx.inner->Sets[SET_A].count > LIMIT)
    {
        return STATUS_INVALID_PARAMETER;
    }

    for (i = 0; i < ctx.inner->Sets[SET_A].count; ++i)
    {
        sink[i] = ctx.inner->Sets[SET_A].items[i];
    }

    return STATUS_SUCCESS;
}

static void T2BHandler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InLen, ULONG IoControlCode)
{
    NTSTATUS status;
    SIZE_T Length = 0;

    switch (IoControlCode)
    {
    case IOCTL_T:
        status = T2BProcess(Request, &Length);
        break;
    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS T2BInit(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(T2B_NT_NAME, L"\\Device\\T2BTest");
    DECLARE_CONST_UNICODE_STRING(T2B_DOS_NAME, L"\\DosDevices\\T2BTest");

    status = WdfDeviceInitAssignName(DeviceInit, &T2B_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &T2B_DOS_NAME);

    queueConfig.EvtIoDeviceControl = T2BHandler;
    return status;
}
