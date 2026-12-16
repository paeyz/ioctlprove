/* 분기 합류(if/else join) 판정의 false-negative 검증용 공용 선언. */
#ifndef W31_COMMON_H
#define W31_COMMON_H

#define FILE_DEVICE_UNKNOWN 0x22
#define METHOD_BUFFERED 0
#define FILE_ANY_ACCESS 0
#define CTL_CODE(t, f, m, a) (((t) << 16) | ((a) << 14) | ((f) << 2) | (m))

#define IOCTL_W31_SHORT  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x901, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W31_ENOUGH CTL_CODE(FILE_DEVICE_UNKNOWN, 0x902, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W31_OPAQUE CTL_CODE(FILE_DEVICE_UNKNOWN, 0x903, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W31_EXITS  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x904, METHOD_BUFFERED, FILE_ANY_ACCESS)

/* wdm.c — 인라인 캐스트·삼항·지역 상수·재디스패치·읽기/쓰기 분리 */
#define IOCTL_W31_CAST_OK  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x910, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W31_CAST_BAD CTL_CODE(FILE_DEVICE_UNKNOWN, 0x911, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W31_TERN     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x912, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W31_SIZE_A   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x913, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W31_SIZE_B   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x914, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W31_RW       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x915, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W31_OUTONLY  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x916, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef unsigned long ULONG;
typedef unsigned char BOOLEAN;
typedef unsigned char UCHAR;
typedef ULONG *PULONG;
typedef UCHAR *PUCHAR;
typedef void *PVOID;
typedef long NTSTATUS;

#define STATUS_SUCCESS           ((NTSTATUS)0)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000D)

/* 16바이트. Data 는 오프셋 12 → 읽으려면 길이 >= 16 이어야 한다. */
typedef struct _W31_REQ
{
    ULONG Tag;
    ULONG Flags;
    ULONG Count;
    ULONG Data;
} W31_REQ, *PW31_REQ;

typedef struct _IO_STACK_LOCATION
{
    union
    {
        struct { ULONG OutputBufferLength; ULONG InputBufferLength; ULONG IoControlCode; } DeviceIoControl;
    } Parameters;
} IO_STACK_LOCATION, *PIO_STACK_LOCATION;

typedef struct _IRP { struct { PVOID SystemBuffer; } AssociatedIrp; } IRP, *PIRP;
typedef struct _DEVICE_OBJECT { int x; } DEVICE_OBJECT, *PDEVICE_OBJECT;
typedef struct _DRIVER_OBJECT { void *MajorFunction[28]; } DRIVER_OBJECT, *PDRIVER_OBJECT;
#define IRP_MJ_DEVICE_CONTROL 14

PIO_STACK_LOCATION IoGetCurrentIrpStackLocation(PIRP Irp);
void Consume(ULONG v);
BOOLEAN ExtValidateReq(PVOID buf, ULONG len);   /* 정의 없음 = 불투명 검증 API */
extern BOOLEAN g_Compat;

#endif
