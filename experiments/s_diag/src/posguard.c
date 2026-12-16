#include "common.h"

static int W18Ok(NTSTATUS s);   /* 본문 없음 → 번역 불가 결합항 */

/* 긍정 조건이 사용 지점을 감싸는 관용구(실제 드라이버에서 흔함).
 *  A: `if (번역불가 && len == sizeof(S)) { use }` → 결합항을 쪼개 길이를 얻어 안전(UNSAT)
 *  B: 조건이 길이를 제한하지 않음 → 짧은 버퍼 OOB(SAT) 유지 */
static void W18PosHandler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InputBufferLength,
                          ULONG IoControlCode)
{
    PVOID buffer;
    SIZE_T len;
    NTSTATUS status;
    ULONG sink;

    switch (IoControlCode)
    {
    case IOCTL_W18_A:
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(ULONG), &buffer, &len);
        if (W18Ok(status) && len == sizeof(W18FIX))
        {
            sink = ((PW18FIX)buffer)->count;
        }
        break;

    case IOCTL_W18_B:
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(ULONG), &buffer, &len);
        if (W18Ok(status))
        {
            sink = ((PW18FIX)buffer)->count;
        }
        break;

    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS W18PosInit(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(W18P_NT_NAME, L"\\Device\\W18Pos");
    DECLARE_CONST_UNICODE_STRING(W18P_DOS_NAME, L"\\DosDevices\\W18Pos");

    status = WdfDeviceInitAssignName(DeviceInit, &W18P_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &W18P_DOS_NAME);

    queueConfig.EvtIoDeviceControl = W18PosHandler;
    return status;
}
