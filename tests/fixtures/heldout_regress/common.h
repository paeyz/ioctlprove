/* 미공개 평가셋에서 찾은 일반 결함의 회귀(실제 OOB / 정상 쌍). */
#ifndef W33_COMMON_H
#define W33_COMMON_H

/* 전송 방식을 **모르게** 하려고 IOCTL 값을 정의되지 않은 매크로로 만든다
   (ImDisk: WDK 의 CTL_CODE / FILE_DEVICE_* 가 프로젝트에 없어 값이 안 풀렸다). */
#define IOCTL_W33_UNK_OK    W33_UNDEFINED_CTL(0x901)
#define IOCTL_W33_UNK_BAD   W33_UNDEFINED_CTL(0x902)
#define IOCTL_W33_RAW_OK    W33_UNDEFINED_CTL(0x903)
#define IOCTL_W33_RAW_BAD   W33_UNDEFINED_CTL(0x904)
#define IOCTL_W33_OUTH_OK   W33_UNDEFINED_CTL(0x905)
#define IOCTL_W33_OUTH_BAD  W33_UNDEFINED_CTL(0x906)

#define FILE_DEVICE_UNKNOWN 0x22
#define METHOD_BUFFERED 0
#define FILE_ANY_ACCESS 0
#define CTL_CODE(t, f, m, a) (((t) << 16) | ((a) << 14) | ((f) << 2) | (m))
#define IOCTL_W33_OUTH_OK_B  CTL_CODE(FILE_DEVICE_UNKNOWN, 0xB05, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W33_OUTH_BAD_B CTL_CODE(FILE_DEVICE_UNKNOWN, 0xB06, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W33_PINC_BAD   CTL_CODE(FILE_DEVICE_UNKNOWN, 0xB07, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W33_PINC_OK    CTL_CODE(FILE_DEVICE_UNKNOWN, 0xB08, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef unsigned long ULONG;
typedef unsigned char UCHAR;
typedef unsigned char BOOLEAN;
typedef ULONG *PULONG;
typedef void *PVOID;
typedef long NTSTATUS;
#define TRUE 1
#define FALSE 0
#define STATUS_SUCCESS           ((NTSTATUS)0)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000D)

typedef struct _W33_REC { ULONG A; ULONG B; ULONG C; ULONG D; } W33_REC, *PW33_REC;   /* 16 */

typedef struct _IO_STACK_LOCATION {
    union {
        struct { ULONG OutputBufferLength; ULONG InputBufferLength; ULONG IoControlCode; PVOID Type3InputBuffer; } DeviceIoControl;
    } Parameters;
} IO_STACK_LOCATION, *PIO_STACK_LOCATION;
typedef struct _IRP { struct { PVOID SystemBuffer; } AssociatedIrp; } IRP, *PIRP;
typedef struct _DEVICE_OBJECT { int x; } DEVICE_OBJECT, *PDEVICE_OBJECT;
typedef struct _DRIVER_OBJECT { void *MajorFunction[28]; } DRIVER_OBJECT, *PDRIVER_OBJECT;
#define IRP_MJ_DEVICE_CONTROL 14
PIO_STACK_LOCATION IoGetCurrentIrpStackLocation(PIRP Irp);
void RtlCopyMemory(PVOID dst, const void *src, ULONG n);
void Consume(ULONG v);
extern ULONG g_Count;
#endif
