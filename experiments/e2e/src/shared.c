#include "common.h"

/* 반대 관용구: retrieve 를 switch **앞**에서 한 번만 하고 모든 case 가 공유한다.
 * 이때는 case 범위에 retrieve 가 없어도 공유 retrieve 를 귀속해야 한다. */
static void W17SharedHandler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InLen, ULONG IoControlCode)
{
    PWB pb;
    SIZE_T bufSize;
    NTSTATUS status;
    ULONG sink;

    status = WdfRequestRetrieveInputBuffer(Request, sizeof(WB), &pb, &bufSize);
    if (status != STATUS_SUCCESS)
    {
        return;
    }

    switch (IoControlCode)
    {
    case IOCTL_W17_A:
        sink = pb->bmode;
        break;
    case IOCTL_W17_B:
        sink = pb->bflag;
        break;
    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS W17SharedInit(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(W17S_NT_NAME, L"\\Device\\W17Shared");
    DECLARE_CONST_UNICODE_STRING(W17S_DOS_NAME, L"\\DosDevices\\W17Shared");

    status = WdfDeviceInitAssignName(DeviceInit, &W17S_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &W17S_DOS_NAME);

    queueConfig.EvtIoDeviceControl = W17SharedHandler;
    return status;
}
