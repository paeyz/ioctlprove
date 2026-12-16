/* **값이 바뀔 수 있는 변수**를 상수/사실로 쓰면 안 된다.
   `ULONG need = sizeof(W32_REQ); W32_TWEAK(need);` — 매크로가 need 에 대입할 수 있다.
   예전에는 매크로 인자를 정의로 보지 않아 need 를 16 으로 치환했다 → 거짓 UNSAT.

   REDEF_BAD  : need 가 매크로로 바뀜 → 실제로는 검사가 부족할 수 있음 → UNSAT 이면 안 됨
   REDEF_OK   : need 고정(16)                                         → UNSAT
   JREDEF_BAD : 합류점 분기 가드가 같은 need 를 씀                     → UNSAT 이면 안 됨
   JREDEF_OK  : 합류점 분기 가드가 고정 상수                            → UNSAT */
#include "common.h"

static NTSTATUS W32RedefCtl(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    ULONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    PW32_REQ req = (PW32_REQ)Irp->AssociatedIrp.SystemBuffer;

    switch (IrpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_W32_REDEF_BAD:
        {
            ULONG need = sizeof(W32_REQ);
            W32_TWEAK(need);
            if (inLen < need)
                return STATUS_INVALID_PARAMETER;
            Consume(req->Data);
        }
        break;

    case IOCTL_W32_REDEF_OK:
        {
            ULONG need2 = sizeof(W32_REQ);
            if (inLen < need2)
                return STATUS_INVALID_PARAMETER;
            Consume(req->Data);
        }
        break;

    case IOCTL_W32_JREDEF_BAD:
        {
            ULONG need3 = sizeof(W32_REQ);
            W32_TWEAK(need3);
            if (g_Compat)
            {
                if (inLen < need3)
                    return STATUS_INVALID_PARAMETER;
            }
            else
            {
                if (inLen < need3)
                    return STATUS_INVALID_PARAMETER;
            }
            Consume(req->Data);
        }
        break;

    case IOCTL_W32_JREDEF_OK:
        {
            if (g_Compat)
            {
                if (inLen < sizeof(W32_REQ))
                    return STATUS_INVALID_PARAMETER;
            }
            else
            {
                if (sizeof(W32_REQ) != inLen)
                    return STATUS_INVALID_PARAMETER;
            }
            Consume(req->Data);
        }
        break;
    }
    return STATUS_SUCCESS;
}

NTSTATUS W32RedefDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    (void)DeviceObject;
    switch (IrpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_W32_REDEF_BAD:
    case IOCTL_W32_REDEF_OK:
    case IOCTL_W32_JREDEF_BAD:
    case IOCTL_W32_JREDEF_OK:
        return W32RedefCtl(Irp, IrpSp);
    }
    return STATUS_INVALID_PARAMETER;
}

NTSTATUS W32RedefInit(PDRIVER_OBJECT DriverObject)
{
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = W32RedefDispatch;
    return STATUS_SUCCESS;
}
