/* F1 — 전송 방식 미상의 출력 쓰기.
   UNK_OK  : `*(PULONG)SystemBuffer = 1;` 앞에 `OutputBufferLength >= sizeof(ULONG)` 검사.
             BUFFERED 면 안전, DIRECT/NEITHER 면 입력 길이 0 일 때 위반 → 방식을 모르면 판정 보류(unknown).
             예전엔 입력 길이로만 판정해 **SAT**(ImDisk 오탐 5곳의 원형).
   UNK_BAD : 16바이트 구조체 쓰기, 출력 길이 >= 4 만 검사 → 두 경계 모두에서 위반 → SAT. */
#include "common.h"

static NTSTATUS W33XferCtl(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    /* 입력 길이 **상한**만 검사(하한 보장 아님) — 디스패치 함수가 입력 길이를 참조하는 실제 구조. */
    if (IrpSp->Parameters.DeviceIoControl.InputBufferLength > 0x10000)
        return STATUS_INVALID_PARAMETER;
    switch (IrpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_W33_UNK_OK:
        if (IrpSp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(ULONG))
        {
            *(PULONG)Irp->AssociatedIrp.SystemBuffer = 1;
        }
        break;
    case IOCTL_W33_UNK_BAD:
        if (IrpSp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(ULONG))
        {
            PW33_REC r = (PW33_REC)Irp->AssociatedIrp.SystemBuffer;
            r->D = 1;
        }
        break;
    }
    return STATUS_SUCCESS;
}

NTSTATUS W33XferDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    (void)DeviceObject;
    return W33XferCtl(Irp, IrpSp);
}

NTSTATUS W33XferInit(PDRIVER_OBJECT DriverObject)
{
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = W33XferDispatch;
    return STATUS_SUCCESS;
}
