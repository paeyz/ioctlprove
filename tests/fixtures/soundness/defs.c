/* **숨은 정의**: 매크로 인자 / `&` 출력 인자로 넘긴 변수는 거기서 값이 바뀔 수 있다.
   예전에는 이것을 정의로 보지 않아 **선언 초기값 NULL** 을 가드 지점의 값으로 썼다 →
   `!ctx` 가 `!0`(참)으로 번역 → K 가 "항상 reject" 로 모순 → 그 뒤 모든 의무가
   **공허한 UNSAT**(false-safe). 실측: 실제 드라이버의 `GET_IRP_BUFFER(Irp, eventStart)` 형태.

   MAC_BAD : 매크로로 ctx 설정, 길이 검사 4 뿐, Data(오프셋 12) 읽기 → 실제 OOB → SAT
   MAC_OK  : 같은 구조, 길이 검사 16                                  → UNSAT
   OUT_BAD : `&ctx` 출력 인자로 설정, 길이 검사 없음                   → 실제 OOB → SAT
   OUT_OK  : 같은 구조, 길이 검사 16                                   → UNSAT
   (각 case 끝의 할당+복사는 실제 드라이버처럼 ctx 를 **입력 복사 대상**으로 만들어 추적되게 한다.) */
#include "common.h"

static NTSTATUS W32DefsCtl(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    ULONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    PW32_REQ req = (PW32_REQ)Irp->AssociatedIrp.SystemBuffer;
    PVOID ctx = NULL;

    switch (IrpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_W32_MAC_BAD:
        W32_GET_CTX(Irp, ctx);
        if (inLen < sizeof(ULONG) || !ctx)
            return STATUS_INVALID_PARAMETER;
        Consume(req->Data);
        ctx = W32Alloc(sizeof(W32_REQ));
        RtlCopyMemory(ctx, Irp->AssociatedIrp.SystemBuffer, sizeof(ULONG));
        break;

    case IOCTL_W32_MAC_OK:
        W32_GET_CTX(Irp, ctx);
        if (inLen < sizeof(W32_REQ) || !ctx)
            return STATUS_INVALID_PARAMETER;
        Consume(req->Data);
        ctx = W32Alloc(sizeof(W32_REQ));
        RtlCopyMemory(ctx, Irp->AssociatedIrp.SystemBuffer, sizeof(ULONG));
        break;

    case IOCTL_W32_OUT_BAD:
        W32LookupOut(Irp, &ctx);
        if (!ctx)
            return STATUS_INVALID_PARAMETER;
        Consume(req->Data);
        ctx = W32Alloc(sizeof(W32_REQ));
        RtlCopyMemory(ctx, Irp->AssociatedIrp.SystemBuffer, sizeof(ULONG));
        break;

    case IOCTL_W32_OUT_OK:
        W32LookupOut(Irp, &ctx);
        if (!ctx)
            return STATUS_INVALID_PARAMETER;
        if (inLen < sizeof(W32_REQ))
            return STATUS_INVALID_PARAMETER;
        Consume(req->Data);
        ctx = W32Alloc(sizeof(W32_REQ));
        RtlCopyMemory(ctx, Irp->AssociatedIrp.SystemBuffer, sizeof(ULONG));
        break;
    }
    return STATUS_SUCCESS;
}

NTSTATUS W32DefsDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    (void)DeviceObject;
    switch (IrpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_W32_MAC_BAD:
    case IOCTL_W32_MAC_OK:
    case IOCTL_W32_OUT_BAD:
    case IOCTL_W32_OUT_OK:
        return W32DefsCtl(Irp, IrpSp);
    }
    return STATUS_INVALID_PARAMETER;
}

NTSTATUS W32DefsInit(PDRIVER_OBJECT DriverObject)
{
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = W32DefsDispatch;
    return STATUS_SUCCESS;
}
