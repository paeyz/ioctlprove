/* if/else **합류점** 뒤의 접근. 분기 조건은 IOCTL 코드가 아니라 **실행 시 값**(g_Compat)이라
   코드 결정 분기(`_prune_code_branches`)로는 풀리지 않는다 — 진짜 합류 추론이 필요하다.

   SHORT  : 두 분기 모두 길이를 **검사는 하지만 부족하다**(4, 8 < 16) → 실제 OOB 읽기 → SAT 이어야 한다.
            보류 규칙(`각 분기가 길이를 언급하는 reject 가드를 가지면 SAT 보류`)은
            여기서 실제 취약점을 unknown 으로 숨긴다(false-negative).
   ENOUGH : 두 분기 모두 길이 >= 16 을 보장 → UNSAT.
   OPAQUE : 한 분기는 불투명 검증 API, 다른 분기는 부족한 검사(4) → 다른 분기로 실제 OOB → SAT.
   EXITS  : 한 분기는 무조건 return(합류점에 오지 않음), 다른 분기가 >= 16 보장 → UNSAT. */
#include "common.h"

static NTSTATUS W31Short(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    ULONG len = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    PW31_REQ req = (PW31_REQ)Irp->AssociatedIrp.SystemBuffer;
    if (g_Compat)
    {
        if (len < 4)
            return STATUS_INVALID_PARAMETER;
    }
    else
    {
        if (len < 8)
            return STATUS_INVALID_PARAMETER;
    }
    Consume(req->Data);
    return STATUS_SUCCESS;
}

static NTSTATUS W31Enough(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    ULONG len = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    PW31_REQ req = (PW31_REQ)Irp->AssociatedIrp.SystemBuffer;
    if (g_Compat)
    {
        if (len < sizeof(W31_REQ))
            return STATUS_INVALID_PARAMETER;
    }
    else
    {
        if (sizeof(W31_REQ) != len)
            return STATUS_INVALID_PARAMETER;
    }
    Consume(req->Data);
    return STATUS_SUCCESS;
}

static NTSTATUS W31Opaque(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    ULONG len = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    PW31_REQ req = (PW31_REQ)Irp->AssociatedIrp.SystemBuffer;
    if (g_Compat)
    {
        if (!ExtValidateReq(req, len))
            return STATUS_INVALID_PARAMETER;
    }
    else
    {
        if (len < 4)
            return STATUS_INVALID_PARAMETER;
    }
    Consume(req->Data);
    return STATUS_SUCCESS;
}

static NTSTATUS W31Exits(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    ULONG len = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    PW31_REQ req = (PW31_REQ)Irp->AssociatedIrp.SystemBuffer;
    if (g_Compat)
    {
        if (len < 4)
            return STATUS_INVALID_PARAMETER;
        return STATUS_SUCCESS;
    }
    else
    {
        if (len < sizeof(W31_REQ))
            return STATUS_INVALID_PARAMETER;
    }
    Consume(req->Data);
    return STATUS_SUCCESS;
}

NTSTATUS W31Dispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    (void)DeviceObject;
    switch (IrpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_W31_SHORT:
        return W31Short(Irp, IrpSp);
    case IOCTL_W31_ENOUGH:
        return W31Enough(Irp, IrpSp);
    case IOCTL_W31_OPAQUE:
        return W31Opaque(Irp, IrpSp);
    case IOCTL_W31_EXITS:
        return W31Exits(Irp, IrpSp);
    }
    return STATUS_INVALID_PARAMETER;
}

NTSTATUS W31Init(PDRIVER_OBJECT DriverObject)
{
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = W31Dispatch;
    return STATUS_SUCCESS;
}
