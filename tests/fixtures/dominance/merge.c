/* 코드 2개가 처리 함수 하나를 공유하고 **코드 값으로 if/else** 를 가른다.
   양쪽 분기가 각각 길이를 보장하지만, 합류점의 접근은 어느 한쪽 가드의 구조적 지배도
   받지 못한다. 이 case 의 코드 값을 알면 반대 분기는 **도달 불가**이므로, 택한 분기의
   최상위 reject 가드가 합류점을 지배한다 → 참답 UNSAT.
   길이 상수는 `FIELD_OFFSET(W28_HDR, Gen)` = 8 이고, 그 필드는 **투명 union 안**에 있다.
   실측: winfsp `fsctl.c:232` (SET/DELETE 합류점) + `FIELD_OFFSET` 미해석. */
#include "common.h"

static NTSTATUS W28Shared(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    ULONG Code = IrpSp->Parameters.FileSystemControl.FsControlCode;
    ULONG InputBufferLength = IrpSp->Parameters.FileSystemControl.InputBufferLength;
    W28_HDR *hdr = Irp->AssociatedIrp.SystemBuffer;

    if (IOCTL_W28_A == Code)
    {
        if (InputBufferLength < FIELD_OFFSET(W28_HDR, Gen))
            return STATUS_BUFFER_TOO_SMALL;
    }
    else
    {
        if (FIELD_OFFSET(W28_HDR, Gen) != InputBufferLength)
            return STATUS_INVALID_PARAMETER;
    }

    Consume(hdr->Tag);          /* 합류점 — 양쪽 모두 길이 >= 8 을 보장한다 */
    return STATUS_SUCCESS;
}

NTSTATUS W28Dispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    (void)DeviceObject;
    switch (IrpSp->Parameters.FileSystemControl.FsControlCode)
    {
    case IOCTL_W28_A:
        return W28Shared(Irp, IrpSp);
    case IOCTL_W28_B:
        return W28Shared(Irp, IrpSp);
    }
    return STATUS_INVALID_PARAMETER;
}

NTSTATUS W28Init(PDRIVER_OBJECT DriverObject)
{
    DriverObject->MajorFunction[IRP_MJ_FILE_SYSTEM_CONTROL] = W28Dispatch;
    return STATUS_SUCCESS;
}
