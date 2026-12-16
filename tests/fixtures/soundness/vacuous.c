/* **공허한 UNSAT**: 경로 사실끼리 모순이면(도달 불가 지점) K ∧ ¬S 는 S 와 무관하게 UNSAT
   이다. 그것은 "안전" 이 아니라 "모델상 도달 불가" 다 → unknown 으로 보고해야 한다.
   VAC_DEAD : inLen > 100 이면서 inLen < 50 인 지점(죽은 코드)의 접근 → UNSAT 이면 안 됨
   VAC_LIVE : 같은 모양이지만 도달 가능(inLen > 100 && inLen < 200), 길이 충분 → UNSAT */
#include "common.h"

static NTSTATUS W32VacCtl(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    ULONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    PW32_REQ req = (PW32_REQ)Irp->AssociatedIrp.SystemBuffer;

    switch (IrpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_W32_VAC_DEAD:
        if (inLen > 100)
        {
            if (inLen < 50)
            {
                Consume(req->Data);
            }
        }
        break;

    case IOCTL_W32_VAC_LIVE:
        if (inLen > 100)
        {
            if (inLen < 200)
            {
                Consume(req->Data);
            }
        }
        break;
    }
    return STATUS_SUCCESS;
}

NTSTATUS W32VacDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    (void)DeviceObject;
    switch (IrpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_W32_VAC_DEAD:
    case IOCTL_W32_VAC_LIVE:
        return W32VacCtl(Irp, IrpSp);
    }
    return STATUS_INVALID_PARAMETER;
}

NTSTATUS W32VacInit(PDRIVER_OBJECT DriverObject)
{
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = W32VacDispatch;
    return STATUS_SUCCESS;
}
