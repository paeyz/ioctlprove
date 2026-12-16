#ifndef W17_COMMON_H
#define W17_COMMON_H

#define FILE_DEVICE_UNKNOWN 0x22
#define METHOD_BUFFERED 0
#define FILE_ANY_ACCESS 0
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))

#define IOCTL_W17_A CTL_CODE(FILE_DEVICE_UNKNOWN, 0x910, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W17_B CTL_CODE(FILE_DEVICE_UNKNOWN, 0x911, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W17_C CTL_CODE(FILE_DEVICE_UNKNOWN, 0x912, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define W17_LIMIT 32

typedef unsigned int UINT;
typedef unsigned long ULONG;
typedef unsigned long long SIZE_T;
typedef int NTSTATUS;
typedef void *PVOID;
typedef void *WDFREQUEST;
typedef void *WDFQUEUE;

#define STATUS_SUCCESS 0
#define STATUS_INVALID_PARAMETER 0xC000000D

/* A 와 B 는 필드명이 전혀 겹치지 않는다(오귀속을 이름으로 숨길 수 없게). */
typedef struct _WA {
    UINT acount;
    UINT abuf[W17_LIMIT];
} WA, *PWA;

typedef struct _WB {
    ULONG bmode;
    ULONG bflag;
    ULONG bextra;
} WB, *PWB;

typedef struct _WOUT {
    ULONG ostate;
} WOUT, *PWOUT;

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

NTSTATUS WdfRequestRetrieveInputBuffer(WDFREQUEST Request, SIZE_T MinLen, void *Buffer, SIZE_T *Len);
NTSTATUS WdfRequestRetrieveOutputBuffer(WDFREQUEST Request, SIZE_T MinLen, void *Buffer, SIZE_T *Len);
NTSTATUS WdfDeviceInitAssignName(PWDFDEVICE_INIT DeviceInit, PCUNICODE_STRING Name);
NTSTATUS WdfDeviceCreateSymbolicLink(WDFDEVICE Device, PCUNICODE_STRING Name);

#endif
