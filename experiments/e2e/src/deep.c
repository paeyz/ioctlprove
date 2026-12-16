#include "common.h"

/* 처리 함수가 case 에서 **2단계 아래**에 있는 모양(실제 드라이버에서 관측됨).
 * case → 래퍼 → 실제 처리(retrieve) */
static NTSTATUS W17DeepCore(WDFREQUEST Request)
{
    PWB pb;
    SIZE_T bufSize;
    NTSTATUS status;
    ULONG sink;

    status = WdfRequestRetrieveInputBuffer(Request, sizeof(WB), &pb, &bufSize);
    if (status != STATUS_SUCCESS)
    {
        return status;
    }
    sink = pb->bmode;
    return STATUS_SUCCESS;
}

static NTSTATUS W17DeepWrap(WDFREQUEST Request, ULONG flags)
{
    return W17DeepCore(Request);
}

static void W17DeepHandler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InLen, ULONG IoControlCode)
{
    NTSTATUS status;

    switch (IoControlCode)
    {
    case IOCTL_W17_A:
        status = W17DeepWrap(Request, 0);
        break;
    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS W17DeepInit(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(W17D_NT_NAME, L"\\Device\\W17Deep");
    DECLARE_CONST_UNICODE_STRING(W17D_DOS_NAME, L"\\DosDevices\\W17Deep");

    status = WdfDeviceInitAssignName(DeviceInit, &W17D_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &W17D_DOS_NAME);

    queueConfig.EvtIoDeviceControl = W17DeepHandler;
    return status;
}
