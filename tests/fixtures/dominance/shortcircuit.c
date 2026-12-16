/* 길이 검사를 **같은 조건식의 왼쪽**에 두고 버퍼를 오른쪽에서 읽는 관용구.
   C 의 단축평가로 오른쪽은 왼쪽이 참일 때만 평가되므로, 접근 지점에서 길이 검사는
   **이미 성립한 사실**이다. 이것을 모델링하지 않으면 그 검사가 통째로 탈락해
   근거 없는 SAT 이 된다(실측: winfsp `volume.c:762`). */
#include "common.h"

static NTSTATUS W28Sc(PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    ULONG InputBufferLength = IrpSp->Parameters.FileSystemControl.InputBufferLength;
    W28_HDR *hdr = Irp->AssociatedIrp.SystemBuffer;

    if (!(sizeof(ULONG) <= InputBufferLength && 1 == hdr->Tag))
        return STATUS_INVALID_PARAMETER;

    return STATUS_SUCCESS;
}

NTSTATUS W28ScDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    (void)DeviceObject;
    switch (IrpSp->Parameters.FileSystemControl.FsControlCode)
    {
    case IOCTL_W28_C:
        return W28Sc(Irp, IrpSp);
    }
    return STATUS_INVALID_PARAMETER;
}

NTSTATUS W28ScInit(PDRIVER_OBJECT DriverObject)
{
    DriverObject->MajorFunction[IRP_MJ_FILE_SYSTEM_CONTROL] = W28ScDispatch;
    return STATUS_SUCCESS;
}
