#include "t_common.h"


static NTSTATUS T2CProcess(WDFREQUEST Request, SIZE_T *pLength)
{
    PTREQ pReq;
    SIZE_T len;
    NTSTATUS status;
    ULONG i;
    ULONGLONG sink[LIMIT];
    PTREQ *pp;

    status = WdfRequestRetrieveInputBuffer(Request, sizeof(*pReq), &pReq, &len);
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    pp = &pReq;

    if ((*pp)->Sets[SET_A].count > LIMIT)
    {
        return STATUS_INVALID_PARAMETER;
    }

    for (i = 0; i < (*pp)->Sets[SET_A].count; ++i)
    {
        sink[i] = (*pp)->Sets[SET_A].items[i];
    }

    return STATUS_SUCCESS;
}

static void T2CHandler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InLen, ULONG IoControlCode)
{
    NTSTATUS status;
    SIZE_T Length = 0;

    switch (IoControlCode)
    {
    case IOCTL_T:
        status = T2CProcess(Request, &Length);
        break;
    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS T2CInit(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(T2C_NT_NAME, L"\\Device\\T2CTest");
    DECLARE_CONST_UNICODE_STRING(T2C_DOS_NAME, L"\\DosDevices\\T2CTest");

    status = WdfDeviceInitAssignName(DeviceInit, &T2C_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &T2C_DOS_NAME);

    queueConfig.EvtIoDeviceControl = T2CHandler;
    return status;
}
