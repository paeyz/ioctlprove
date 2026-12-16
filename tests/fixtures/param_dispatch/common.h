/* 정밀도 회귀 픽스처 — 공용 선언 (WDM/FSCTL 경로). */
#ifndef W27_COMMON_H
#define W27_COMMON_H

#define FILE_DEVICE_FILE_SYSTEM 0x09
#define METHOD_BUFFERED 0
#define FILE_ANY_ACCESS 0
#define CTL_CODE(t, f, m, a) (((t) << 16) | ((a) << 14) | ((f) << 2) | (m))

/* 문자 상수를 쓰는 IOCTL 정의 — cpp._char_literal 대상(실측: winfsp FSP_FSCTL_*). */
#define IOCTL_W27_WRITE CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 0x800 + 'W', METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W27_READ  CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 0x800 + 'R', METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W27_NEST  CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 0x800 + 'N', METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef unsigned long  ULONG;
typedef unsigned char  UCHAR;
typedef unsigned char  BOOLEAN;
typedef void          *PVOID;
typedef long           NTSTATUS;

#define TRUE  1
#define FALSE 0

#define STATUS_SUCCESS            ((NTSTATUS)0)
#define STATUS_INVALID_PARAMETER  ((NTSTATUS)0xC000000D)
#define STATUS_BUFFER_TOO_SMALL   ((NTSTATUS)0xC0000023)
#define NT_SUCCESS(s) ((s) >= 0)

typedef struct W27_CFG
{
    ULONG a;
    ULONG b;
    ULONG c;
} W27_CFG, *PW27_CFG;

/* IRP 스택의 `Parameters` 는 union 이고, 파일 시스템 드라이버는
   `FileSystemControl` arm 을 쓴다(`DeviceIoControl` 아님). */
typedef struct _IO_STACK_LOCATION
{
    union
    {
        struct { ULONG OutputBufferLength; ULONG InputBufferLength; ULONG IoControlCode; } DeviceIoControl;
        struct { ULONG OutputBufferLength; ULONG InputBufferLength; ULONG FsControlCode; } FileSystemControl;
    } Parameters;
} IO_STACK_LOCATION, *PIO_STACK_LOCATION;

typedef struct _IRP { struct { PVOID SystemBuffer; } AssociatedIrp; } IRP, *PIRP;
typedef struct _DEVICE_OBJECT { int x; } DEVICE_OBJECT, *PDEVICE_OBJECT;
typedef struct _DRIVER_OBJECT { void *MajorFunction[28]; } DRIVER_OBJECT, *PDRIVER_OBJECT;

#define IRP_MJ_FILE_SYSTEM_CONTROL 13

PIO_STACK_LOCATION IoGetCurrentIrpStackLocation(PIRP Irp);
void Consume(ULONG v);

#endif
