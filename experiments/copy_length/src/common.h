#ifndef W19_COMMON_H
#define W19_COMMON_H

#define FILE_DEVICE_UNKNOWN 0x22
#define METHOD_BUFFERED 0
#define FILE_ANY_ACCESS 0
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))

#define IOCTL_W19_A CTL_CODE(FILE_DEVICE_UNKNOWN, 0x930, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W19_B CTL_CODE(FILE_DEVICE_UNKNOWN, 0x931, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W19_C CTL_CODE(FILE_DEVICE_UNKNOWN, 0x932, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define W19_DST 32
#define POOL_FLAG_PAGED 0x100

typedef unsigned int UINT;
typedef unsigned long ULONG;
typedef unsigned long long SIZE_T;
typedef unsigned char UCHAR;
typedef UCHAR *PUCHAR;
typedef int NTSTATUS;
typedef void *PVOID;
typedef void *WDFREQUEST;
typedef void *WDFQUEUE;
typedef void *WDFMEMORY;

#define STATUS_SUCCESS 0
#define STATUS_INVALID_PARAMETER 0xC000000D

typedef struct _W19REQ {
    ULONG len;
    UCHAR payload[W19_DST];
} W19REQ, *PW19REQ;

typedef struct _WDF_IO_QUEUE_CONFIG { void *EvtIoDeviceControl; } WDF_IO_QUEUE_CONFIG;
typedef void *WDFDEVICE;
typedef void *PWDFDEVICE_INIT;
typedef struct _UNICODE_STRING {
    unsigned short Length; unsigned short MaximumLength; wchar_t *Buffer;
} UNICODE_STRING, *PCUNICODE_STRING;

NTSTATUS WdfRequestRetrieveInputMemory(WDFREQUEST Request, WDFMEMORY *Memory);
PVOID WdfMemoryGetBuffer(WDFMEMORY Memory, SIZE_T *BufferSize);
NTSTATUS WdfDeviceInitAssignName(PWDFDEVICE_INIT DeviceInit, PCUNICODE_STRING Name);
NTSTATUS WdfDeviceCreateSymbolicLink(WDFDEVICE Device, PCUNICODE_STRING Name);
PVOID ExAllocatePool2(ULONG Flags, SIZE_T Size, ULONG Tag);
void RtlCopyMemory(PVOID Dst, const void *Src, SIZE_T Len);

#endif
