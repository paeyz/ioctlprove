#include "common.h"

static UCHAR KernelSink[W19_DST];

/* 메모리 객체 2단계 retrieve + 복사 길이 안전성.
 *  A: 길이 검사 없음            → 대상 OOB 쓰기(SAT)
 *  B: `req->len <= W19_DST` 검사 → 안전(UNSAT)
 *  C: 동적 버퍼(할당 크기 해석) + 검사 없음 → SAT */
static void W19Handler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InputBufferLength,
                       ULONG IoControlCode)
{
    WDFMEMORY mem;
    PVOID raw;
    SIZE_T size;
    NTSTATUS status;
    PW19REQ req;
    PUCHAR heap;

    status = WdfRequestRetrieveInputMemory(Request, &mem);
    if (status != STATUS_SUCCESS)
    {
        return;
    }
    raw = WdfMemoryGetBuffer(mem, &size);

    switch (IoControlCode)
    {
    case IOCTL_W19_A:
        req = (PW19REQ)raw;
        RtlCopyMemory(KernelSink, req->payload, req->len);
        break;

    case IOCTL_W19_B:
        /* 길이와 복사량을 모두 검사 → 전부 안전해야 한다 */
        if (size < sizeof(W19REQ))
        {
            break;
        }
        req = (PW19REQ)raw;
        if (req->len > W19_DST)
        {
            break;
        }
        RtlCopyMemory(KernelSink, req->payload, req->len);
        break;

    case IOCTL_W19_C:
        req = (PW19REQ)raw;
        heap = (PUCHAR)ExAllocatePool2(POOL_FLAG_PAGED, W19_DST, 'w19t');
        if (heap == NULL)
        {
            break;
        }
        RtlCopyMemory(heap, req->payload, req->len);
        break;

    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }
}

static NTSTATUS W19Init(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING(W19_NT_NAME, L"\\Device\\W19Copy");
    DECLARE_CONST_UNICODE_STRING(W19_DOS_NAME, L"\\DosDevices\\W19Copy");

    status = WdfDeviceInitAssignName(DeviceInit, &W19_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &W19_DOS_NAME);

    queueConfig.EvtIoDeviceControl = W19Handler;
    return status;
}
