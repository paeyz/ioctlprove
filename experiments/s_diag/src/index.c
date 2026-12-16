#include "common.h"

typedef struct _W18IDX {
    ULONG idx;
    ULONG value;
} W18IDX, *PW18IDX;

static ULONG KernelSlots[W18_SLOTS];

static int W18IsValid(ULONG v);     /* 본문 없음 → 번역 불가 가드를 만들기 위함 */

/* 커널 배열을 입력 유래 인덱스로 접근하는 세 경우.
 *  A: 검사 없음        → 취약(SAT) 이어야 한다
 *  B: 경계 검사 있음    → 안전(UNSAT) 이어야 한다
 *  C: 검사가 호출이라 번역 불가 → unknown(판정 보류) 이어야 한다 (오탐 금지) */
static void W18IdxHandler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InputBufferLength,
                          ULONG IoControlCode)
{
    PVOID buffer;
    SIZE_T len;
    NTSTATUS status;
    ULONG sink;

    switch (IoControlCode)
    {
    case IOCTL_W18_A:
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(W18IDX), &buffer, &len);
        if (status != STATUS_SUCCESS)
        {
            break;
        }
        sink = KernelSlots[((PW18IDX)buffer)->idx];
        break;

    case IOCTL_W18_B:
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(W18IDX), &buffer, &len);
        if (status != STATUS_SUCCESS)
        {
            break;
        }
        if (((PW18IDX)buffer)->idx >= W18_SLOTS)
        {
            break;
        }
        sink = KernelSlots[((PW18IDX)buffer)->idx];
        break;

    case IOCTL_W18_C:
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(W18IDX), &buffer, &len);
        if (status != STATUS_SUCCESS)
        {
            break;
        }
        if (!W18IsValid(((PW18IDX)buffer)->idx))
        {
            break;
        }
        sink = KernelSlots[((PW18IDX)buffer)->idx];
        break;

    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS W18IdxInit(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(W18I_NT_NAME, L"\\Device\\W18Idx");
    DECLARE_CONST_UNICODE_STRING(W18I_DOS_NAME, L"\\DosDevices\\W18Idx");

    status = WdfDeviceInitAssignName(DeviceInit, &W18I_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &W18I_DOS_NAME);

    queueConfig.EvtIoDeviceControl = W18IdxHandler;
    return status;
}
