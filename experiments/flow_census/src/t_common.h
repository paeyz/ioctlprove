#ifndef T_COMMON_H
#define T_COMMON_H

#define FILE_DEVICE_UNKNOWN 0x22
#define METHOD_BUFFERED 0
#define FILE_ANY_ACCESS 0
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
#define IOCTL_T CTL_CODE(FILE_DEVICE_UNKNOWN, 0x900, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define LIMIT 64
#define NSETS 3
#define SET_A 0
#define SET_B 1

typedef unsigned int UINT;
typedef unsigned long ULONG;
typedef unsigned long long ULONGLONG;
typedef unsigned long long SIZE_T;
typedef int NTSTATUS;
typedef void *WDFREQUEST;
typedef void *WDFQUEUE;

#define STATUS_SUCCESS 0
#define STATUS_INVALID_PARAMETER 0xC000000D

typedef struct _TSET {
    UINT count;
    ULONGLONG items[LIMIT];
} TSET;

typedef struct _TREQ {
    TSET Sets[NSETS];
    ULONGLONG Timeout;
} TREQ, *PTREQ;

typedef struct _TCTX {
    PTREQ inner;
    ULONG tag;
} TCTX;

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
NTSTATUS WdfDeviceInitAssignName(PWDFDEVICE_INIT DeviceInit, PCUNICODE_STRING Name);
NTSTATUS WdfDeviceCreateSymbolicLink(WDFDEVICE Device, PCUNICODE_STRING Name);

#endif
