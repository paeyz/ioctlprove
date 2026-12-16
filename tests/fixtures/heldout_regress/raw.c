/* F3 — **타입 없는**(PVOID) 입력 버퍼를 커널 배열로 복사(HEVD `BufferOverflowStack` 구조).
   복사 의무 `Size <= sizeof(kbuf)` 에는 버퍼 타입이 필요 없는데, 예전엔 타입 해석 단계에서
   case 전체를 포기했다(미공개 평가셋 A: HEVD 범위 안 취약점 8개 중 0 탐지의 주원인).
   RAW_BAD : 길이 검사 없이 `RtlCopyMemory(kbuf, UserBuffer, Size)`        → SAT (실제 OOB 쓰기)
   RAW_OK  : `if (Size > sizeof(kbuf)) return` 후 같은 복사                → UNSAT */
#include "common.h"

static NTSTATUS W33CopyBad(PVOID UserBuffer, ULONG Size)
{
    UCHAR kbuf[16];
    RtlCopyMemory(kbuf, UserBuffer, Size);
    Consume(kbuf[0]);
    return STATUS_SUCCESS;
}

static NTSTATUS W33CopyOk(PVOID UserBuffer, ULONG Size)
{
    UCHAR kbuf[16];
    if (Size > sizeof(kbuf))
        return STATUS_INVALID_PARAMETER;
    RtlCopyMemory(kbuf, UserBuffer, Size);
    Consume(kbuf[0]);
    return STATUS_SUCCESS;
}

NTSTATUS W33RawDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    PVOID UserBuffer = IrpSp->Parameters.DeviceIoControl.Type3InputBuffer;
    ULONG Size = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    (void)DeviceObject;
    switch (IrpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_W33_RAW_BAD:
        return W33CopyBad(UserBuffer, Size);
    case IOCTL_W33_RAW_OK:
        return W33CopyOk(UserBuffer, Size);
    }
    return STATUS_INVALID_PARAMETER;
}

NTSTATUS W33RawInit(PDRIVER_OBJECT DriverObject)
{
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = W33RawDispatch;
    return STATUS_SUCCESS;
}
