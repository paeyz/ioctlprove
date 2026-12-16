/* reject 가드의 **블록 스코프 지역 상수**. 같은 이름 `need` 를 case 마다 다른 값으로
   다시 선언한다(tap-windows6 관용구). 함수 단위로는 이름이 겹쳐 치환할 수 없지만, 가드
   위치에서 보이는 선언은 유일하다.
   RC_OK  : need = 16, `if (inLen < need) return;` 뒤 Data(12..16) 읽기 → UNSAT
   RC_BAD : need = 4,  같은 가드·같은 읽기                              → SAT (실제 OOB) */
#include "common.h"

static NTSTATUS W32RcCtl(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    ULONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    PW32_REQ req = (PW32_REQ)Irp->AssociatedIrp.SystemBuffer;

    switch (IrpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_W32_RC_OK:
        {
            const ULONG need = sizeof(W32_REQ);
            if (inLen < need)
                return STATUS_INVALID_PARAMETER;
            Consume(req->Data);
        }
        break;

    case IOCTL_W32_RC_BAD:
        {
            const ULONG need = sizeof(ULONG);
            if (inLen < need)
                return STATUS_INVALID_PARAMETER;
            Consume(req->Data);
        }
        break;
    }
    return STATUS_SUCCESS;
}

NTSTATUS W32RcDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    (void)DeviceObject;
    switch (IrpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_W32_RC_OK:
    case IOCTL_W32_RC_BAD:
        return W32RcCtl(Irp, IrpSp);
    }
    return STATUS_INVALID_PARAMETER;
}

NTSTATUS W32RcInit(PDRIVER_OBJECT DriverObject)
{
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = W32RcDispatch;
    return STATUS_SUCCESS;
}
