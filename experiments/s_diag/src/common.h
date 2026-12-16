#ifndef W18_COMMON_H
#define W18_COMMON_H

#define FILE_DEVICE_UNKNOWN 0x22
#define METHOD_BUFFERED 0
#define FILE_ANY_ACCESS 0
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))

#define IOCTL_W18_A CTL_CODE(FILE_DEVICE_UNKNOWN, 0x920, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W18_B CTL_CODE(FILE_DEVICE_UNKNOWN, 0x921, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W18_C CTL_CODE(FILE_DEVICE_UNKNOWN, 0x922, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define W18_SLOTS 16

typedef unsigned int UINT;
typedef unsigned long ULONG;
typedef unsigned long long SIZE_T;
typedef unsigned char UCHAR;
typedef unsigned short WCHAR;
typedef int NTSTATUS;
typedef void *PVOID;
typedef ULONG *PULONG;
typedef void *WDFREQUEST;
typedef void *WDFQUEUE;

#define STATUS_SUCCESS 0
#define STATUS_INVALID_PARAMETER 0xC000000D
#define STATUS_BUFFER_TOO_SMALL 0xC0000023

/* 고정 크기 구조체 */
typedef struct _W18FIX {
    ULONG mode;
    ULONG count;
} W18FIX, *PW18FIX;

/* 가변 길이 꼬리 배열 */
typedef struct _W18VAR {
    ULONG size;
    WCHAR tail[];
} W18VAR, *PW18VAR;

typedef struct _WDF_IO_QUEUE_CONFIG {
    void *EvtIoDeviceControl;
} WDF_IO_QUEUE_CONFIG;

typedef void *WDFDEVICE;
typedef void *PWDFDEVICE_INIT;
typedef struct _UNICODE_STRING {
    unsigned short Length;
    unsigned short MaximumLength;
    wchar_t *Buffer;
} UNICODE_STRING, *PCUNICODE_STRING;

/* WDM IRP 스택 (레이아웃만 필요) */
typedef struct _W18_DIC {
    ULONG OutputBufferLength;
    ULONG InputBufferLength;
    ULONG IoControlCode;
} W18_DIC;
typedef struct _W18_PARAMS { W18_DIC DeviceIoControl; } W18_PARAMS;
typedef struct _W18_IRPSP { W18_PARAMS Parameters; } W18_IRPSP, *PW18_IRPSP;
typedef struct _W18_ASSOC { PVOID SystemBuffer; } W18_ASSOC;
typedef struct _W18_IRP { W18_ASSOC AssociatedIrp; } W18_IRP, *PW18_IRP;
typedef void *PDEVICE_OBJECT;

NTSTATUS WdfRequestRetrieveInputBuffer(WDFREQUEST Request, SIZE_T MinLen, void *Buffer, SIZE_T *Len);
NTSTATUS WdfDeviceInitAssignName(PWDFDEVICE_INIT DeviceInit, PCUNICODE_STRING Name);
NTSTATUS WdfDeviceCreateSymbolicLink(WDFDEVICE Device, PCUNICODE_STRING Name);
PW18_IRPSP IoGetCurrentIrpStackLocation(PW18_IRP Irp);

#endif
