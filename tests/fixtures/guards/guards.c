#include "common.h"

static PVOID W22Map(WDFREQUEST Request);      /* 본문 없음 → 반환값 모델링 불가 */

/* 검증에서 드러난 분석기 결함 두 가지의 회귀 고정.
 *
 *  A: 거절 가드에 `포인터 == NULL` 과 길이 검사가 **같이** 있다.
 *     `NULL` 을 번역하지 못하면 가드 전체가 탈락해 길이 사실을 잃는다
 *     → 판정 보류(unknown). 기대: 길이 사실이 살아 **UNSAT**.
 *
 *  B: 포인터가 `NULL` 로 선언된 뒤 **모델링 불가 RHS 로 조건부 재대입**되고,
 *     그 포인터의 NULL 검사가 거절 가드다. 선언 초기값을 그 지점의 값으로 쓰면
 *     `Not(0 == 0)` = False 가 되어 K 가 불만족 → 의무가 **거짓 UNSAT**(false-safe).
 *     기대: 도달 정의가 모호하므로 그 사실을 쓰지 않고 길이 검사도 없으니 **SAT**.
 */
static void W22GuardHandler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen,
                            SIZE_T InputBufferLength, ULONG IoControlCode)
{
    PVOID buffer;
    SIZE_T len;
    NTSTATUS status;
    ULONG sink;
    PVOID dst = NULL;

    switch (IoControlCode)
    {
    case IOCTL_W22_A:
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(ULONG), &buffer, &len);
        if (status != STATUS_SUCCESS)
        {
            break;
        }
        dst = W22Map(Request);
        if (dst == NULL || len < sizeof(W22FIX))
        {
            break;
        }
        sink = ((PW22FIX)buffer)->count;
        break;

    case IOCTL_W22_B:
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(ULONG), &buffer, &len);
        if (status != STATUS_SUCCESS)
        {
            break;
        }
        if (OutLen)
        {
            dst = W22Map(Request);
        }
        if (dst == NULL)
        {
            break;
        }
        sink = ((PW22FIX)buffer)->count;      /* 길이 검사 없음 → SAT 이어야 한다 */
        break;

    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS W22GuardInit(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(W22_NT_NAME, L"\\Device\\W22Guard");
    DECLARE_CONST_UNICODE_STRING(W22_DOS_NAME, L"\\DosDevices\\W22Guard");

    status = WdfDeviceInitAssignName(DeviceInit, &W22_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &W22_DOS_NAME);

    queueConfig.EvtIoDeviceControl = W22GuardHandler;
    return status;
}
