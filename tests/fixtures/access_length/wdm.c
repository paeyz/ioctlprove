/* 바깥 디스패처가 처리 함수로 넘기고, 처리 함수가 **같은 코드로 다시 switch** 한다
   (tap-windows6 `TapDeviceControl` 구조). 각 case 는 **자기 줄의 접근만** 의무가 되어야 한다.

   CAST_OK  : `((PULONG)(SystemBuffer))[1]` 값 읽기, 길이 >= 8 보장          → UNSAT
   CAST_BAD : `((ULONG *)(SystemBuffer))[1]` 읽기, 길이 >= 4 만 보장         → SAT (실제 OOB)
   TERN     : `0 < inLen ? *(PUCHAR)SystemBuffer : 0` — 삼항 조건이 가드       → UNSAT
   SIZE_A   : 블록 지역 상수 `size = 12`, `outLen >= size` 뒤 [8,12) 쓰기   → UNSAT
   SIZE_B   : **같은 이름** `size = 4` (다른 블록), 같은 쓰기                → SAT (실제 OOB)
   RW       : 출력 길이만 검사(>=16). 쓰기 [12,16) 는 max(입력,출력) 안      → UNSAT
              읽기 [0,4) 는 입력 길이가 경계인데 미검사                       → SAT
              (예전에는 같은 가드 집합이라 큰 쓰기에 **흡수**되어 사라졌다)
   OUTONLY  : 처리 함수가 **입력 길이를 전혀 안 읽고** 출력 길이만 검사(실제 드라이버의
              EVENT_START 류 구조). 쓰기 [12,16) 는 판정 가능(UNSAT), 읽기는 판정 안 함. */
#include "common.h"

static NTSTATUS W31Ctl(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    ULONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = IrpSp->Parameters.DeviceIoControl.OutputBufferLength;
    NTSTATUS st = STATUS_SUCCESS;

    switch (IrpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_W31_CAST_OK:
        if (inLen >= sizeof(ULONG) * 2)
        {
            ULONG v = ((PULONG) (Irp->AssociatedIrp.SystemBuffer))[1];
            Consume(v);
        }
        break;

    case IOCTL_W31_CAST_BAD:
        if (inLen >= sizeof(ULONG))
        {
            Consume(((ULONG *) (Irp->AssociatedIrp.SystemBuffer))[1]);
        }
        break;

    case IOCTL_W31_TERN:
        {
            ULONG f = 0 < inLen ? *(PUCHAR)Irp->AssociatedIrp.SystemBuffer : 0;
            Consume(f);
        }
        break;

    case IOCTL_W31_SIZE_A:
        {
            const ULONG size = sizeof(ULONG) * 3;
            if (outLen >= size)
            {
                ((PULONG) (Irp->AssociatedIrp.SystemBuffer))[2] = 7;
            }
        }
        break;

    case IOCTL_W31_SIZE_B:
        {
            const ULONG size = sizeof(ULONG) * 1;
            if (outLen >= size)
            {
                ((PULONG) (Irp->AssociatedIrp.SystemBuffer))[2] = 7;
            }
        }
        break;

    case IOCTL_W31_RW:
        if (outLen < sizeof(W31_REQ))
        {
            st = STATUS_INVALID_PARAMETER;
            break;
        }
        {
            PW31_REQ r = (PW31_REQ)Irp->AssociatedIrp.SystemBuffer;
            ULONG t = r->Tag;
            r->Data = t;
        }
        break;
    }
    return st;
}

static NTSTATUS W31OutOnly(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    ULONG outLen = IrpSp->Parameters.DeviceIoControl.OutputBufferLength;
    PW31_REQ r;
    if (outLen != sizeof(W31_REQ))
        return STATUS_INVALID_PARAMETER;
    r = (PW31_REQ)Irp->AssociatedIrp.SystemBuffer;
    Consume(r->Tag);
    r->Data = 1;
    return STATUS_SUCCESS;
}

NTSTATUS W31WdmDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    (void)DeviceObject;
    switch (IrpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_W31_CAST_OK:
    case IOCTL_W31_CAST_BAD:
    case IOCTL_W31_TERN:
    case IOCTL_W31_SIZE_A:
    case IOCTL_W31_SIZE_B:
    case IOCTL_W31_RW:
        return W31Ctl(Irp, IrpSp);
    case IOCTL_W31_OUTONLY:
        return W31OutOnly(Irp, IrpSp);
    }
    return STATUS_INVALID_PARAMETER;
}

NTSTATUS W31WdmInit(PDRIVER_OBJECT DriverObject)
{
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = W31WdmDispatch;
    return STATUS_SUCCESS;
}
