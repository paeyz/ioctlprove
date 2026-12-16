/* F2 — **출력 길이 검사 헬퍼**(직접 비교형). 헬퍼가 참이면 `출력길이 >= Need` 다.
   METHOD_BUFFERED 의 공유 SystemBuffer 쓰기 경계는 max(입력, 출력) ≥ 출력.
   OUTH_OK  : `if (!W33OutFits(Irp, sizeof(W33_REC))) return;` 뒤 16바이트 구조체 쓰기 → UNSAT
   OUTH_BAD : `W33OutFits(Irp, sizeof(ULONG))` 뒤 같은 쓰기(D: 12..16)               → SAT */
#include "common.h"

static BOOLEAN W33OutFits(PIRP Irp, ULONG Need)
{
    PIO_STACK_LOCATION s = IoGetCurrentIrpStackLocation(Irp);
    if (s->Parameters.DeviceIoControl.OutputBufferLength < Need)
        return FALSE;
    return TRUE;
}

static NTSTATUS W33OutOk(PIRP Irp)
{
    PW33_REC r;
    if (!W33OutFits(Irp, sizeof(W33_REC)))
        return STATUS_INVALID_PARAMETER;
    r = (PW33_REC)Irp->AssociatedIrp.SystemBuffer;
    r->D = 1;
    return STATUS_SUCCESS;
}

static NTSTATUS W33OutBad(PIRP Irp)
{
    PW33_REC r;
    if (!W33OutFits(Irp, sizeof(ULONG)))
        return STATUS_INVALID_PARAMETER;
    r = (PW33_REC)Irp->AssociatedIrp.SystemBuffer;
    r->D = 1;
    return STATUS_SUCCESS;
}

NTSTATUS W33OutDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    (void)DeviceObject;
    switch (IrpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_W33_OUTH_OK_B:  return W33OutOk(Irp);
    case IOCTL_W33_OUTH_BAD_B: return W33OutBad(Irp);
    }
    return STATUS_INVALID_PARAMETER;
}

NTSTATUS W33OutInit(PDRIVER_OBJECT DriverObject)
{
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = W33OutDispatch;
    return STATUS_SUCCESS;
}
