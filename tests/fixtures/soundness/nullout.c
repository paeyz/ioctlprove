/* WDF retrieve 의 길이 출력 인자에 `NULL` 을 넘기는 흔한 표기.
   예전에는 `NULL` 이 **입력 길이 변수**로 등록되어, `NULL` 이 든 번역 불가 가드
   (`!NT_SUCCESS(W32Check(in->Tag, NULL))`)가 "길이 관련 가드 상실" 로 분류되고
   실제 OOB 의 SAT 이 unknown 으로 보류됐다(false-negative). 실측: ivshmem.

   NULL_BAD : 최소 길이 4, Data(오프셋 12) 읽기 → 실제 OOB → SAT
   NULL_OK  : 최소 길이 sizeof(W32_REQ)=16          → UNSAT */
#include "common.h"

static void W32NullHandler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen,
                           SIZE_T InLen, ULONG IoControlCode)
{
    PW32_REQ in;
    ULONG sink;
    NTSTATUS status;

    switch (IoControlCode)
    {
    case IOCTL_W32_NULL_BAD:
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(ULONG), (PVOID)&in, NULL);
        if (!NT_SUCCESS(status))
            break;
        if (!NT_SUCCESS(W32Check(in->Tag, NULL)))
            break;
        sink = in->Data;
        break;

    case IOCTL_W32_NULL_OK:
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(W32_REQ), (PVOID)&in, NULL);
        if (!NT_SUCCESS(status))
            break;
        if (!NT_SUCCESS(W32Check(in->Tag, NULL)))
            break;
        sink = in->Data;
        break;

    default:
        break;
    }
}

static NTSTATUS W32NullInit(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;
    DECLARE_CONST_UNICODE_STRING(W32_NT_NAME, L"\\Device\\W32Null");
    DECLARE_CONST_UNICODE_STRING(W32_DOS_NAME, L"\\DosDevices\\W32Null");
    status = WdfDeviceInitAssignName(DeviceInit, &W32_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &W32_DOS_NAME);
    queueConfig.EvtIoDeviceControl = W32NullHandler;
    return status;
}
