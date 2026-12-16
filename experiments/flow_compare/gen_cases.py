#!/usr/bin/env python3
"""흐름 비교 실험용 최소 케이스 생성기."""
from pathlib import Path

OUT = Path(__file__).resolve().parent / "src"

HEADER = r"""#ifndef T_COMMON_H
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
"""

TMPL = r"""#include "t_common.h"

{extra}
static NTSTATUS {P}Process(WDFREQUEST Request, SIZE_T *pLength)
{{
    PTREQ pReq;
    SIZE_T len;
    NTSTATUS status;
    ULONG i;
    ULONGLONG sink[LIMIT];
{decls}
    status = WdfRequestRetrieveInputBuffer(Request, sizeof(*pReq), &pReq, &len);
    if (!NT_SUCCESS(status))
    {{
        return status;
    }}

{body}
    return STATUS_SUCCESS;
}}

static void {P}Handler(WDFQUEUE Queue, WDFREQUEST Request, SIZE_T OutLen, SIZE_T InLen, ULONG IoControlCode)
{{
    NTSTATUS status;
    SIZE_T Length = 0;

    switch (IoControlCode)
    {{
    case IOCTL_T:
        status = {P}Process(Request, &Length);
        break;
    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }}
}}

static NTSTATUS {P}Init(PWDFDEVICE_INIT DeviceInit, WDFDEVICE device)
{{
    WDF_IO_QUEUE_CONFIG queueConfig;
    NTSTATUS status;

    DECLARE_CONST_UNICODE_STRING({P}_NT_NAME, L"\\Device\\{P}Test");
    DECLARE_CONST_UNICODE_STRING({P}_DOS_NAME, L"\\DosDevices\\{P}Test");

    status = WdfDeviceInitAssignName(DeviceInit, &{P}_NT_NAME);
    status = WdfDeviceCreateSymbolicLink(device, &{P}_DOS_NAME);

    queueConfig.EvtIoDeviceControl = {P}Handler;
    return status;
}}
"""

CASES = {
    "t0_direct": dict(P="T0", extra="", decls="", body="""    if (pReq->Sets[SET_A].count > LIMIT)
    {
        return STATUS_INVALID_PARAMETER;
    }

    for (i = 0; i < pReq->Sets[SET_A].count; ++i)
    {
        sink[i] = pReq->Sets[SET_A].items[i];
    }
"""),

    "t1_retval": dict(P="T1", extra="""static UINT T1GetCount(PTREQ p, ULONG k)
{
    return p->Sets[k].count;
}

""", decls="    UINT n;\n", body="""    n = T1GetCount(pReq, SET_A);

    if (n > LIMIT)
    {
        return STATUS_INVALID_PARAMETER;
    }

    for (i = 0; i < n; ++i)
    {
        sink[i] = pReq->Sets[SET_A].items[i];
    }
"""),

    "t1fp_argsens": dict(P="T1FP", extra="""static UINT T1FPGetCount(PTREQ p, ULONG k)
{
    return p->Sets[k].count;
}

""", decls="    UINT n0;\n    UINT n1;\n", body="""    n0 = T1FPGetCount(pReq, SET_A);
    n1 = T1FPGetCount(pReq, SET_B);

    if (n0 > LIMIT)
    {
        return STATUS_INVALID_PARAMETER;
    }

    for (i = 0; i < n1; ++i)
    {
        sink[i] = pReq->Sets[SET_B].items[i];
    }
"""),

    "t2a_localalias": dict(P="T2A", extra="", decls="    PTREQ q;\n", body="""    q = pReq;

    if (q->Sets[SET_A].count > LIMIT)
    {
        return STATUS_INVALID_PARAMETER;
    }

    for (i = 0; i < q->Sets[SET_A].count; ++i)
    {
        sink[i] = q->Sets[SET_A].items[i];
    }
"""),

    "t2b_structfield": dict(P="T2B", extra="", decls="    TCTX ctx;\n", body="""    ctx.inner = pReq;
    ctx.tag = 1;

    if (ctx.inner->Sets[SET_A].count > LIMIT)
    {
        return STATUS_INVALID_PARAMETER;
    }

    for (i = 0; i < ctx.inner->Sets[SET_A].count; ++i)
    {
        sink[i] = ctx.inner->Sets[SET_A].items[i];
    }
"""),

    # T2C: 이중 간접
    "t2c_doubleptr": dict(P="T2C", extra="", decls="    PTREQ *pp;\n", body="""    pp = &pReq;

    if ((*pp)->Sets[SET_A].count > LIMIT)
    {
        return STATUS_INVALID_PARAMETER;
    }

    for (i = 0; i < (*pp)->Sets[SET_A].count; ++i)
    {
        sink[i] = (*pp)->Sets[SET_A].items[i];
    }
"""),

    "t2fp_otherobj": dict(P="T2FP", extra="""static TREQ gT2FPOther;

""", decls="    TCTX c1;\n    TCTX c2;\n", body="""    c1.inner = pReq;
    c2.inner = &gT2FPOther;

    if (c2.inner->Sets[SET_A].count > LIMIT)
    {
        return STATUS_INVALID_PARAMETER;
    }

    for (i = 0; i < c2.inner->Sets[SET_A].count; ++i)
    {
        sink[i] = c2.inner->Sets[SET_A].items[i];
    }
"""),

    "t3_interproc": dict(P="T3", extra="""static void T3Use(PTREQ p, ULONG k, ULONGLONG *out)
{
    ULONG i;

    for (i = 0; i < p->Sets[k].count; ++i)
    {
        out[i] = p->Sets[k].items[i];
    }
}

""", decls="", body="""    T3Use(pReq, SET_B, sink);
"""),

    "t3fp_othercaller": dict(P="T3FP", extra="""static TREQ gT3FPOther;

static void T3FPUse(PTREQ p, ULONG k, ULONGLONG *out)
{
    ULONG i;

    for (i = 0; i < p->Sets[k].count; ++i)
    {
        out[i] = p->Sets[k].items[i];
    }
}

""", decls="", body="""    T3FPUse(pReq, SET_A, sink);
    T3FPUse(&gT3FPOther, SET_B, sink);
"""),
}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "t_common.h").write_text(HEADER, encoding="utf-8")
    for name, c in CASES.items():
        (OUT / f"{name}.c").write_text(TMPL.format(**c), encoding="utf-8")
    print(f"생성: {OUT}  파일 {len(CASES)+1}개")
    for n in sorted(CASES):
        print("  ", n + ".c", "(P=" + CASES[n]["P"] + ")")


if __name__ == "__main__":
    main()
