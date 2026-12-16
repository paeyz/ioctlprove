#include "common.h"

/* 실제 드라이버(예: serial/ioctl.c)에서 가장 흔한 거대 디스패치 관용구:
 * 공용 `PVOID buffer` 하나를 case 마다 **다른 타입으로 캐스트**해 쓴다.
 * case 범위로 한정하지 않으면 첫 캐스트 타입이 모든 case 에 오귀속된다. */
static void W17Handler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InLen, ULONG IoControlCode)
{
    PVOID buffer;
    SIZE_T bufSize;
    NTSTATUS status;
    UINT i;
    UINT n;
    UINT sink[W17_LIMIT];

    switch (IoControlCode)
    {
    case IOCTL_W17_A:
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(WA), &buffer, &bufSize);
        if (status != STATUS_SUCCESS)
        {
            break;
        }
        n = ((PWA)buffer)->acount;
        if (n > W17_LIMIT)
        {
            break;
        }
        for (i = 0; i < n; ++i)
        {
            sink[i] = ((PWA)buffer)->abuf[i];
        }
        break;

    case IOCTL_W17_B:
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(WB), &buffer, &bufSize);
        if (status != STATUS_SUCCESS)
        {
            break;
        }
        if (((PWB)buffer)->bmode > 3)
        {
            break;
        }
        sink[0] = (UINT)((PWB)buffer)->bflag;
        break;

    case IOCTL_W17_C:
        /* 출력 전용: 커널이 쓰는 버퍼. 공격자 입력이 아니다. */
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(WOUT), &buffer, &bufSize);
        if (status == STATUS_SUCCESS)
        {
            ((PWOUT)buffer)->ostate = 1;
        }
        break;

    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS W17Init(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(W17_NT_NAME, L"\\Device\\W17Test");
    DECLARE_CONST_UNICODE_STRING(W17_DOS_NAME, L"\\DosDevices\\W17Test");

    status = WdfDeviceInitAssignName(DeviceInit, &W17_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &W17_DOS_NAME);

    queueConfig.EvtIoDeviceControl = W17Handler;
    return status;
}
