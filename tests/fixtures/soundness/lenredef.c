/* **길이 변수 자체**가 재정의된다. 가드 `len < 16` 은 실제 입력 길이가 아니라 바뀐 값을
   검사하므로 입력 길이에 대한 사실이 아니다.

   LREDEF_BAD : len 이 매크로로 바뀐 뒤 검사 → 실제 길이는 미검사일 수 있음 → SAT 또는
                unknown 은 괜찮지만 **UNSAT 이면 안 된다**
   LREDEF_OK  : 길이 변수 고정, 검사 16 → UNSAT */
#include "common.h"

static NTSTATUS W32LenRedefCtl(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    PW32_REQ req = (PW32_REQ)Irp->AssociatedIrp.SystemBuffer;

    switch (IrpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_W32_LREDEF_BAD:
        {
            ULONG len = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
            W32_TWEAK(len);
            if (len < sizeof(W32_REQ))
                return STATUS_INVALID_PARAMETER;
            Consume(req->Data);
        }
        break;

    case IOCTL_W32_LREDEF_OK:
        {
            ULONG len2 = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
            if (len2 < sizeof(W32_REQ))
                return STATUS_INVALID_PARAMETER;
            Consume(req->Data);
        }
        break;
    }
    return STATUS_SUCCESS;
}

NTSTATUS W32LenRedefDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    (void)DeviceObject;
    switch (IrpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_W32_LREDEF_BAD:
    case IOCTL_W32_LREDEF_OK:
        return W32LenRedefCtl(Irp, IrpSp);
    }
    return STATUS_INVALID_PARAMETER;
}

NTSTATUS W32LenRedefInit(PDRIVER_OBJECT DriverObject)
{
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = W32LenRedefDispatch;
    return STATUS_SUCCESS;
}
