/* 일반화 개선 회귀 픽스처 — 공용 선언. */
#ifndef W26_COMMON_H
#define W26_COMMON_H

#define FILE_DEVICE_UNKNOWN 0x22
#define METHOD_BUFFERED 0
#define FILE_ANY_ACCESS 0
#define CTL_CODE(t, f, m, a) (((t) << 16) | ((a) << 14) | ((f) << 2) | (m))

#define IOCTL_W26_PTRDECL  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x900, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W26_CASTARG  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x901, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W26_LENPARAM CTL_CODE(FILE_DEVICE_UNKNOWN, 0x902, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W26_CFBROKEN CTL_CODE(FILE_DEVICE_UNKNOWN, 0x903, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W26_MACSTMT CTL_CODE(FILE_DEVICE_UNKNOWN, 0x904, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef unsigned long  ULONG;
typedef unsigned char  UCHAR;
typedef void          *PVOID;
typedef long           NTSTATUS;
typedef unsigned long long SIZE_T;

/* 프로젝트 정의 **스칼라 typedef** — structs._collect_scalar_typedefs 대상. */
typedef unsigned long W26ADDR;

#define STATUS_SUCCESS            ((NTSTATUS)0)
#define STATUS_INVALID_PARAMETER  ((NTSTATUS)0xC000000D)
#define STATUS_BUFFER_TOO_SMALL   ((NTSTATUS)0xC0000023)
#define NT_SUCCESS(s) ((s) >= 0)

/* 값 타입과 포인터 타입을 한 typedef 로 선언하는 흔한 형태. */
typedef struct W26_CFG
{
    ULONG a;
    ULONG b;
    ULONG c;
} W26_CFG, *PW26_CFG;

typedef struct _IRP { struct { PVOID SystemBuffer; } AssociatedIrp; } IRP, *PIRP;

#define IRP_MJ_DEVICE_CONTROL 14

typedef struct _WDF_IO_QUEUE_CONFIG { void *EvtIoDeviceControl; } WDF_IO_QUEUE_CONFIG;
typedef struct _DRIVER_OBJECT { void *MajorFunction[28]; } DRIVER_OBJECT, *PDRIVER_OBJECT;
typedef PVOID WDFQUEUE;
typedef PVOID WDFREQUEST;
typedef PVOID WDFDEVICE;

NTSTATUS WdfRequestRetrieveInputBuffer(PVOID Request, SIZE_T Min, PVOID Buf, SIZE_T *Len);
NTSTATUS WdfIoQueueCreate(WDFDEVICE d, WDF_IO_QUEUE_CONFIG *c, PVOID a, WDFQUEUE *q);
PIRP WdfRequestWdmGetIrp(WDFREQUEST Request);
void Consume(ULONG v);

#endif
