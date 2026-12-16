#ifndef W22_COMMON_H
#define W22_COMMON_H

#define FILE_DEVICE_UNKNOWN 0x22
#define METHOD_BUFFERED 0
#define FILE_ANY_ACCESS 0
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))

#define IOCTL_W22_A CTL_CODE(FILE_DEVICE_UNKNOWN, 0x930, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W22_B CTL_CODE(FILE_DEVICE_UNKNOWN, 0x931, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef unsigned long ULONG;
typedef unsigned long long SIZE_T;
typedef int NTSTATUS;
typedef void *PVOID;
typedef void *WDFREQUEST;
typedef void *WDFQUEUE;
typedef void *WDFDEVICE;
typedef void *PWDFDEVICE_INIT;

#define NULL ((void *)0)
#define STATUS_SUCCESS 0
#define STATUS_INVALID_PARAMETER 0xC000000D

typedef struct _W22FIX {
    ULONG mode;
    ULONG count;
} W22FIX, *PW22FIX;

typedef struct _WDF_IO_QUEUE_CONFIG { void *EvtIoDeviceControl; } WDF_IO_QUEUE_CONFIG;
typedef struct _UNICODE_STRING {
    unsigned short Length;
    unsigned short MaximumLength;
    wchar_t *Buffer;
} UNICODE_STRING, *PCUNICODE_STRING;

NTSTATUS WdfRequestRetrieveInputBuffer(WDFREQUEST Request, SIZE_T MinLen, void *Buffer, SIZE_T *Len);
NTSTATUS WdfDeviceInitAssignName(PWDFDEVICE_INIT DeviceInit, PCUNICODE_STRING Name);
NTSTATUS WdfDeviceCreateSymbolicLink(WDFDEVICE Device, PCUNICODE_STRING Name);

#define DECLARE_CONST_UNICODE_STRING(_var, _str) \
    const UNICODE_STRING _var = { sizeof(_str) - sizeof(wchar_t), sizeof(_str), (wchar_t *)_str }

#endif /* W22_COMMON_H */
