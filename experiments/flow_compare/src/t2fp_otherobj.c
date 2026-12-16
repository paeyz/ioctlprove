#include "t_common.h"

static TREQ gT2FPOther;


static NTSTATUS T2FPProcess(WDFREQUEST Request, SIZE_T *pLength)
{
    PTREQ pReq;
    SIZE_T len;
    NTSTATUS status;
    ULONG i;
    ULONGLONG sink[LIMIT];
    TCTX c1;
    TCTX c2;

    status = WdfRequestRetrieveInputBuffer(Request, sizeof(*pReq), &pReq, &len);
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    c1.inner = pReq;
    c2.inner = &gT2FPOther;

    if (c2.inner->Sets[SET_A].count > LIMIT)
    {
        return STATUS_INVALID_PARAMETER;
    }

    for (i = 0; i < c2.inner->Sets[SET_A].count; ++i)
    {
        sink[i] = c2.inner->Sets[SET_A].items[i];
    }

    return STATUS_SUCCESS;
}

static void T2FPHandler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InLen, ULONG IoControlCode)
{
    NTSTATUS status;
    SIZE_T Length = 0;

    switch (IoControlCode)
    {
    case IOCTL_T:
        status = T2FPProcess(Request, &Length);
        break;
    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS T2FPInit(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(T2FP_NT_NAME, L"\\Device\\T2FPTest");
    DECLARE_CONST_UNICODE_STRING(T2FP_DOS_NAME, L"\\DosDevices\\T2FPTest");

    status = WdfDeviceInitAssignName(DeviceInit, &T2FP_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &T2FP_DOS_NAME);

    queueConfig.EvtIoDeviceControl = T2FPHandler;
    return status;
}
