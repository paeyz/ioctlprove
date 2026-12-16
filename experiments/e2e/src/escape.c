#include "common.h"

/* 탈출형 가드의 **건전성** 경계 확인용.
 * A: 가드가 전혀 없다 → 취약(SAT)이어야 한다.
 * B: break 가 루프만 벗어나고 복사 루프는 보호하지 않는다 → 가드로 인정하면 false-safe. */
static void W17EscHandler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InLen, ULONG IoControlCode)
{
    PVOID buffer;
    SIZE_T bufSize;
    NTSTATUS status;
    UINT i;
    UINT j;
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
        for (i = 0; i < n; ++i)
        {
            sink[i] = ((PWA)buffer)->abuf[i];
        }
        break;

    case IOCTL_W17_B:
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(WA), &buffer, &bufSize);
        if (status != STATUS_SUCCESS)
        {
            break;
        }
        n = ((PWA)buffer)->acount;
        for (j = 0; j < 4; ++j)
        {
            if (n > W17_LIMIT)
            {
                break;              /* 이 break 는 위 루프만 벗어난다 */
            }
        }
        for (i = 0; i < n; ++i)     /* 여기 도달 시 n > W17_LIMIT 일 수 있다 */
        {
            sink[i] = ((PWA)buffer)->abuf[i];
        }
        break;

    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS W17EscInit(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(W17E_NT_NAME, L"\\Device\\W17Esc");
    DECLARE_CONST_UNICODE_STRING(W17E_DOS_NAME, L"\\DosDevices\\W17Esc");

    status = WdfDeviceInitAssignName(DeviceInit, &W17E_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &W17E_DOS_NAME);

    queueConfig.EvtIoDeviceControl = W17EscHandler;
    return status;
}
