#include "common.h"

/* 길이 기반 안전 조건 검증용(WDF).
 *  A: retrieve 최소 길이 = sizeof(W18FIX) → 모든 필드 접근 안전
 *  B: 최소 길이가 sizeof(ULONG) 뿐인데 뒤쪽 필드를 읽는다 → 짧은 버퍼 OOB 읽기
 *  C: 가변 길이 꼬리 배열을 길이에서 계산한 개수만큼 읽는다 → 안전해야 함 */
static void W18LenHandler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InputBufferLength,
                          ULONG IoControlCode)
{
    PVOID buffer;
    SIZE_T len;
    NTSTATUS status;
    ULONG sink;
    ULONG i;
    ULONG n;

    switch (IoControlCode)
    {
    case IOCTL_W18_A:
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(W18FIX), &buffer, &len);
        if (status != STATUS_SUCCESS)
        {
            break;
        }
        sink = ((PW18FIX)buffer)->count;
        break;

    case IOCTL_W18_B:
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(ULONG), &buffer, &len);
        if (status != STATUS_SUCCESS)
        {
            break;
        }
        sink = ((PW18FIX)buffer)->count;      /* 오프셋 4..8 인데 최소 길이는 4 뿐 */
        break;

    case IOCTL_W18_C:
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(W18VAR) + sizeof(WCHAR), &buffer, &len);
        if (status != STATUS_SUCCESS)
        {
            break;
        }
        n = (ULONG)((len - sizeof(W18VAR)) / sizeof(WCHAR));
        for (i = 0; i < n; ++i)
        {
            sink = ((PW18VAR)buffer)->tail[i];
        }
        break;

    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS W18LenInit(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(W18L_NT_NAME, L"\\Device\\W18Len");
    DECLARE_CONST_UNICODE_STRING(W18L_DOS_NAME, L"\\DosDevices\\W18Len");

    status = WdfDeviceInitAssignName(DeviceInit, &W18L_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &W18L_DOS_NAME);

    queueConfig.EvtIoDeviceControl = W18LenHandler;
    return status;
}
