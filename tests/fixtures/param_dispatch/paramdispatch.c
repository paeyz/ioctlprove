/* 두 IOCTL 코드가 처리 함수 **하나**를 공유하고, 코드별 경로를 `switch` 가 아니라
   **상수 인자**로 가르는 구조. 실측: winfsp
   `FspFsvolFileSystemControlReparsePoint(…, BOOLEAN IsWrite)` — SET/DELETE 는 TRUE,
   GET 은 FALSE 로 호출된다.
   case 범위 기반 귀속은 함수 전체의 접근을 **모든 코드에 똑같이** 귀속하므로,
   `if (IsWrite)` 안에서만 일어나는 입력 버퍼 접근이 READ 에도 의무로 생겨 거짓 SAT 이
   된다. READ 는 `if (0 != InputBufferLength) return …;` 로 입력 길이가 0 이어야 하고
   입력 버퍼를 아예 건드리지 않는다(실측: winfsp 거짓 SAT 4건).
   도달하지 않는 접근은 **의무를 만들지 않는다** — K 에 `IsWrite == 0` 을 넣어 UNSAT 을
   만들면 '도달 불가'를 '안전'으로 보고하는 false-safe 가 된다. */
#include "common.h"

static NTSTATUS W27Shared(PIRP Irp, PIO_STACK_LOCATION IrpSp, BOOLEAN IsWrite)
{
    ULONG InputBufferLength = IrpSp->Parameters.FileSystemControl.InputBufferLength;
    W27_CFG *cfg = Irp->AssociatedIrp.SystemBuffer;

    if (IsWrite)
    {
        Consume(cfg->c);        /* WRITE 경로만 입력 버퍼를 읽는다 */
        return STATUS_SUCCESS;
    }
    else
    {
        if (0 != InputBufferLength)   /* READ 는 입력 길이가 0 이어야 한다 */
            return STATUS_INVALID_PARAMETER;
        return STATUS_SUCCESS;
    }
}

NTSTATUS W27Dispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    (void)DeviceObject;
    switch (IrpSp->Parameters.FileSystemControl.FsControlCode)
    {
    case IOCTL_W27_WRITE:
        return W27Shared(Irp, IrpSp, TRUE);
    case IOCTL_W27_READ:
        return W27Shared(Irp, IrpSp, FALSE);
    }
    return STATUS_INVALID_PARAMETER;
}

NTSTATUS W27Init(PDRIVER_OBJECT DriverObject)
{
    DriverObject->MajorFunction[IRP_MJ_FILE_SYSTEM_CONTROL] = W27Dispatch;
    return STATUS_SUCCESS;
}
