/* 버퍼 획득·길이 검사·탈출을 **함수형 매크로** 하나에 담는 관용구(실제 드라이버의 `GET_IRP_*` 구조).
   매크로는 헬퍼로 버퍼와 길이를 얻고(`W32InBuf`/`W32InLen` — 본문 구조로 인식),
   `if (!(B)) Exit else if (크기 비교) { B = NULL; Exit }` 로 검사한다.

   M_RET_OK  / BAD : 탈출 = return. 비교 크기 16 / 4, 읽기 Data(12..16)   → UNSAT / SAT
   M_NUL_OK  / BAD : 탈출 없음 → 결과를 B 의 NULL 로 넘기고 뒤에서 `if (!B) return`
                     (NULL 인코딩)                                         → UNSAT / SAT
   M_LV_OK   / BAD : `__try { … }` 안, 탈출 = `__leave`                    → UNSAT / SAT */
#include "common.h"

static ULONG W32InLen(PIRP Irp)
{
    PIO_STACK_LOCATION s = IoGetCurrentIrpStackLocation(Irp);
    return s->Parameters.DeviceIoControl.InputBufferLength;
}

static PVOID W32InBuf(PIRP Irp)
{
    PVOID b = Irp->AssociatedIrp.SystemBuffer;
    return b;
}

#define W32_CMP_FULL(B, L)   (sizeof(*(B)) > (L))
#define W32_CMP_SMALL(B, L)  (sizeof(ULONG) > (L))
#define W32_EXIT_RET(Irp)    return STATUS_INVALID_PARAMETER;
#define W32_EXIT_NONE(Irp)
#define W32_EXIT_LEAVE(Irp)  __leave;
#define W32_GET_EX(Irp, B, Cmp, Exit)         \
    {                                         \
        ULONG _len = W32InLen(Irp);           \
        (B) = W32InBuf(Irp);                  \
        if (!(B)) {                           \
            Exit(Irp)                         \
        } else if (Cmp((B), _len)) {          \
            (B) = NULL;                       \
            Exit(Irp)                         \
        }                                     \
    }

static NTSTATUS W32MRetOk(PIRP Irp)
{
    PW32_REQ r = NULL;
    W32_GET_EX(Irp, r, W32_CMP_FULL, W32_EXIT_RET);
    Consume(r->Data);
    return STATUS_SUCCESS;
}

static NTSTATUS W32MRetBad(PIRP Irp)
{
    PW32_REQ r = NULL;
    W32_GET_EX(Irp, r, W32_CMP_SMALL, W32_EXIT_RET);
    Consume(r->Data);
    return STATUS_SUCCESS;
}

static NTSTATUS W32MNulOk(PIRP Irp)
{
    PW32_REQ r = NULL;
    W32_GET_EX(Irp, r, W32_CMP_FULL, W32_EXIT_NONE);
    if (!r)
        return STATUS_INVALID_PARAMETER;
    Consume(r->Data);
    return STATUS_SUCCESS;
}

static NTSTATUS W32MNulBad(PIRP Irp)
{
    PW32_REQ r = NULL;
    W32_GET_EX(Irp, r, W32_CMP_SMALL, W32_EXIT_NONE);
    if (!r)
        return STATUS_INVALID_PARAMETER;
    Consume(r->Data);
    return STATUS_SUCCESS;
}

static NTSTATUS W32MLvOk(PIRP Irp)
{
    NTSTATUS st = STATUS_SUCCESS;
    PW32_REQ r = NULL;
    __try {
        W32_GET_EX(Irp, r, W32_CMP_FULL, W32_EXIT_LEAVE);
        Consume(r->Data);
    } __finally {
        st = STATUS_SUCCESS;
    }
    return st;
}

static NTSTATUS W32MLvBad(PIRP Irp)
{
    NTSTATUS st = STATUS_SUCCESS;
    PW32_REQ r = NULL;
    __try {
        W32_GET_EX(Irp, r, W32_CMP_SMALL, W32_EXIT_LEAVE);
        Consume(r->Data);
    } __finally {
        st = STATUS_SUCCESS;
    }
    return st;
}

NTSTATUS W32MacDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    (void)DeviceObject;
    switch (IrpSp->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_W32_M_RET_OK:  return W32MRetOk(Irp);
    case IOCTL_W32_M_RET_BAD: return W32MRetBad(Irp);
    case IOCTL_W32_M_NUL_OK:  return W32MNulOk(Irp);
    case IOCTL_W32_M_NUL_BAD: return W32MNulBad(Irp);
    case IOCTL_W32_M_LV_OK:   return W32MLvOk(Irp);
    case IOCTL_W32_M_LV_BAD:  return W32MLvBad(Irp);
    }
    return STATUS_INVALID_PARAMETER;
}

NTSTATUS W32MacInit(PDRIVER_OBJECT DriverObject)
{
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = W32MacDispatch;
    return STATUS_SUCCESS;
}
