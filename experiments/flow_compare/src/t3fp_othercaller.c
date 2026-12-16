#include "t_common.h"

static TREQ gT3FPOther;

static void T3FPUse(PTREQ p, ULONG k, ULONGLONG *out)
{
    ULONG i;

    for (i = 0; i < p->Sets[k].count; ++i)
    {
        out[i] = p->Sets[k].items[i];
    }
}


static NTSTATUS T3FPProcess(WDFREQUEST Request, SIZE_T *pLength)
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

    T3FPUse(pReq, SET_A, sink);
    T3FPUse(&gT3FPOther, SET_B, sink);

    return STATUS_SUCCESS;
}

static void T3FPHandler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InLen, ULONG IoControlCode)
{
    NTSTATUS status;
    SIZE_T Length = 0;

    switch (IoControlCode)
    {
    case IOCTL_T:
        status = T3FPProcess(Request, &Length);
        break;
    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS T3FPInit(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(T3FP_NT_NAME, L"\\Device\\T3FPTest");
    DECLARE_CONST_UNICODE_STRING(T3FP_DOS_NAME, L"\\DosDevices\\T3FPTest");

    status = WdfDeviceInitAssignName(DeviceInit, &T3FP_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &T3FP_DOS_NAME);

    queueConfig.EvtIoDeviceControl = T3FPHandler;
    return status;
}
