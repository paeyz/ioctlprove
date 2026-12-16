#include "t_common.h"


static NTSTATUS R1Process(WDFREQUEST Request, SIZE_T *pLength)
{
    PTREQ pReq;
    SIZE_T len;
    NTSTATUS status;
    ULONG i;
    ULONGLONG sink[LIMIT];
    ULONG someFlag;

    status = WdfRequestRetrieveInputBuffer(Request, sizeof(*pReq), &pReq, &len);
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    someFlag = (ULONG)len;

    if (someFlag)
    {
        if (pReq->Sets[SET_A].count > LIMIT)
        {
            return STATUS_INVALID_PARAMETER;
        }

        for (i = 0; i < pReq->Sets[SET_A].count; ++i)
        {
            sink[i] = pReq->Sets[SET_A].items[i];
        }
    }

    return STATUS_SUCCESS;
}

static void R1Handler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InLen, ULONG IoControlCode)
{
    NTSTATUS status;
    SIZE_T Length = 0;

    switch (IoControlCode)
    {
    case IOCTL_T:
        status = R1Process(Request, &Length);
        break;
    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS R1Init(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(R1_NT_NAME, L"\\Device\\R1Test");
    DECLARE_CONST_UNICODE_STRING(R1_DOS_NAME, L"\\DosDevices\\R1Test");

    status = WdfDeviceInitAssignName(DeviceInit, &R1_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &R1_DOS_NAME);

    queueConfig.EvtIoDeviceControl = R1Handler;
    return status;
}
