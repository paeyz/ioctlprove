/* 입력 버퍼 포인터를 **스스로 증가**시키며 읽는 루프(HEVD `IntegerOverflow` 구조).
   PINC_BAD : 길이 >= 4 만 검사, `for (i < g_Count) { *p; p++; }` — 루프 상한이 길이와 무관
              → 4바이트 넘어 읽음(실제 OOB). 오프셋 0 으로만 모델링하면 **거짓 UNSAT**.
   PINC_OK  : 같은 검사, 증가 없이 `*p` 한 번                                → UNSAT */
#include "common.h"

static NTSTATUS W33PincCtl(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    ULONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    PULONG p = (PULONG)Irp->AssociatedIrp.SystemBuffer;
    ULONG i;

    if (inLen < sizeof(ULONG))
        return STATUS_INVALID_PARAMETER;
    switch (IrpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_W33_PINC_BAD:
        for (i = 0; i < g_Count; i++)
        {
            Consume(*p);
            p++;
        }
        break;
    case IOCTL_W33_PINC_OK:
        Consume(*p);
        break;
    }
    return STATUS_SUCCESS;
}

NTSTATUS W33PincDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    (void)DeviceObject;
    return W33PincCtl(Irp, IrpSp);
}

NTSTATUS W33PincInit(PDRIVER_OBJECT DriverObject)
{
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = W33PincDispatch;
    return STATUS_SUCCESS;
}
