#include "t_common.h"

static UINT T1FPGetCount(PTREQ p, ULONG k)
{
    return p->Sets[k].count;
}


static NTSTATUS T1FPProcess(WDFREQUEST Request, SIZE_T *pLength)
{
    PTREQ pReq;
    SIZE_T len;
    NTSTATUS status;
    ULONG i;
    ULONGLONG sink[LIMIT];
    UINT n0;
    UINT n1;

    status = WdfRequestRetrieveInputBuffer(Request, sizeof(*pReq), &pReq, &len);
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    n0 = T1FPGetCount(pReq, SET_A);
    n1 = T1FPGetCount(pReq, SET_B);

    if (n0 > LIMIT)
    {
        return STATUS_INVALID_PARAMETER;
    }

    for (i = 0; i < n1; ++i)
    {
        sink[i] = pReq->Sets[SET_B].items[i];
    }

    return STATUS_SUCCESS;
}

static void T1FPHandler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InLen, ULONG IoControlCode)
{
    NTSTATUS status;
    SIZE_T Length = 0;

    switch (IoControlCode)
    {
    case IOCTL_T:
        status = T1FPProcess(Request, &Length);
        break;
    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS T1FPInit(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(T1FP_NT_NAME, L"\\Device\\T1FPTest");
    DECLARE_CONST_UNICODE_STRING(T1FP_DOS_NAME, L"\\DosDevices\\T1FPTest");

    status = WdfDeviceInitAssignName(DeviceInit, &T1FP_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &T1FP_DOS_NAME);

    queueConfig.EvtIoDeviceControl = T1FPHandler;
    return status;
}
