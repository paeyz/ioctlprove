/* RequestorMode 게이트: **사용자 모드 요청이 도달할 수 없는** 접근만 제외한다.
   모든 case 의 Data(오프셋 12) 읽기는 길이 검사가 없는 실제 OOB 다(커널 호출자에게는).

   G_KERNEL   : `if (KernelMode != Irp->RequestorMode) return;`   → 사용자 도달 불가 → 제외(SAT 아님)
   G_USEREQ   : `if (UserMode == Irp->RequestorMode) return;`     → 사용자 도달 불가 → 제외
   G_USERONLY : `if (UserMode != Irp->RequestorMode) return;`     → **사용자만** 도달 → SAT 유지
   G_AND      : `if (UserMode == Irp->RequestorMode && g_Compat) return;` → 사용자 도달 가능 → SAT
   G_OTHER    : 다른 IRP(`Ctx->SavedIrp`)의 모드를 검사          → 이 요청과 무관 → SAT
   G_PREV     : `ExGetPreviousMode()` 검사 — 시스템 스레드에서는 사용자 IRP 도 KernelMode → SAT
   G_POS      : `if (KernelMode == Irp->RequestorMode) { 접근 }`  → 사용자 도달 불가 → 제외
   G_CALLER   : 디스패처가 같은 IRP 로 게이트 후 처리 함수 호출   → 사용자 도달 불가 → 제외
   G_SAFE     : 게이트 + 길이 검사 16                             → UNSAT 유지(안전 증명은 유효) */
#include "common.h"

static NTSTATUS W32GateCtl(PIRP Irp, PIO_STACK_LOCATION IrpSp, PW32_CTX Ctx)
{
    ULONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    PW32_REQ req = (PW32_REQ)Irp->AssociatedIrp.SystemBuffer;

    switch (IrpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_W32_G_KERNEL:
        if (KernelMode != Irp->RequestorMode)
            return STATUS_INVALID_PARAMETER;
        Consume(req->Data);
        break;

    case IOCTL_W32_G_USEREQ:
        if (UserMode == Irp->RequestorMode)
            return STATUS_INVALID_PARAMETER;
        Consume(req->Data);
        break;

    case IOCTL_W32_G_USERONLY:
        if (UserMode != Irp->RequestorMode)
            return STATUS_INVALID_PARAMETER;
        Consume(req->Data);
        break;

    case IOCTL_W32_G_AND:
        if (UserMode == Irp->RequestorMode && g_Compat)
            return STATUS_INVALID_PARAMETER;
        Consume(req->Data);
        break;

    case IOCTL_W32_G_OTHER:
        if (KernelMode != Ctx->SavedIrp->RequestorMode)
            return STATUS_INVALID_PARAMETER;
        Consume(req->Data);
        break;

    case IOCTL_W32_G_PREV:
        if (KernelMode != ExGetPreviousMode())
            return STATUS_INVALID_PARAMETER;
        Consume(req->Data);
        break;

    case IOCTL_W32_G_POS:
        if (KernelMode == Irp->RequestorMode)
        {
            Consume(req->Data);
        }
        break;

    case IOCTL_W32_G_SAFE:
        if (KernelMode != Irp->RequestorMode)
            return STATUS_INVALID_PARAMETER;
        if (inLen < sizeof(W32_REQ))
            return STATUS_INVALID_PARAMETER;
        Consume(req->Data);
        break;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS W32GateWorker(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    ULONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    PW32_REQ req = (PW32_REQ)Irp->AssociatedIrp.SystemBuffer;
    if (inLen == 0)
        return STATUS_INVALID_PARAMETER;
    Consume(req->Data);
    return STATUS_SUCCESS;
}

NTSTATUS W32GateDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    W32_CTX ctx;
    (void)DeviceObject;
    switch (IrpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_W32_G_CALLER:
        if (KernelMode != Irp->RequestorMode)
            return STATUS_INVALID_PARAMETER;
        return W32GateWorker(Irp, IrpSp);
    case IOCTL_W32_G_KERNEL:
    case IOCTL_W32_G_USEREQ:
    case IOCTL_W32_G_USERONLY:
    case IOCTL_W32_G_AND:
    case IOCTL_W32_G_OTHER:
    case IOCTL_W32_G_PREV:
    case IOCTL_W32_G_POS:
    case IOCTL_W32_G_SAFE:
        return W32GateCtl(Irp, IrpSp, &ctx);
    }
    return STATUS_INVALID_PARAMETER;
}

NTSTATUS W32GateInit(PDRIVER_OBJECT DriverObject)
{
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = W32GateDispatch;
    return STATUS_SUCCESS;
}
