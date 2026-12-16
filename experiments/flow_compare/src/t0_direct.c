#include "t_common.h"


static NTSTATUS T0Process(WDFREQUEST Request, SIZE_T *pLength)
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

    if (pReq->Sets[SET_A].count > LIMIT)
    {
        return STATUS_INVALID_PARAMETER;
    }

    for (i = 0; i < pReq->Sets[SET_A].count; ++i)
    {
        sink[i] = pReq->Sets[SET_A].items[i];
    }

    return STATUS_SUCCESS;
}

static void T0Handler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InLen, ULONG IoControlCode)
{
    NTSTATUS status;
    SIZE_T Length = 0;

    switch (IoControlCode)
    {
    case IOCTL_T:
        status = T0Process(Request, &Length);
        break;
    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS T0Init(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(T0_NT_NAME, L"\\Device\\T0Test");
    DECLARE_CONST_UNICODE_STRING(T0_DOS_NAME, L"\\DosDevices\\T0Test");

    status = WdfDeviceInitAssignName(DeviceInit, &T0_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &T0_DOS_NAME);

    queueConfig.EvtIoDeviceControl = T0Handler;
    return status;
}
