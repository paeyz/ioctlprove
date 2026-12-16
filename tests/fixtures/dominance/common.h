/* 정밀도 회귀 픽스처 — 공용 선언 (WDM/FSCTL 경로).
   `FIELD_OFFSET` 은 **일부러 정의하지 않는다** — 실제로도 WDK 매크로라
   프로젝트 소스에 없고, 그래서 번역기가 호출 형태로 직접 해석해야 한다. */
#ifndef W28_COMMON_H
#define W28_COMMON_H

#define FILE_DEVICE_FILE_SYSTEM 0x09
#define METHOD_BUFFERED 0
#define FILE_ANY_ACCESS 0
#define CTL_CODE(t, f, m, a) (((t) << 16) | ((a) << 14) | ((f) << 2) | (m))

/* 문자 상수 포함 — cpp._char_literal 도 함께 고정한다. */
#define IOCTL_W28_A CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 0x800 + 'A', METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W28_B CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 0x800 + 'B', METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_W28_C CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 0x800 + 'C', METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef unsigned long      ULONG;
typedef unsigned short     USHORT;
typedef unsigned short     WCHAR;
typedef unsigned char      UCHAR;
typedef void              *PVOID;
typedef long               NTSTATUS;

#define STATUS_SUCCESS            ((NTSTATUS)0)
#define STATUS_INVALID_PARAMETER  ((NTSTATUS)0xC000000D)
#define STATUS_BUFFER_TOO_SMALL   ((NTSTATUS)0xC0000023)

/* **투명 멤버**(`DUMMYUNIONNAME`) 안의 필드를 `FIELD_OFFSET` 으로 지명하는 WDK 관용구.
   MSVC 는 이 이름을 빈 문자열로 정의해 union 을 익명으로 만든다. */
typedef struct W28_HDR
{
    ULONG  Tag;          /* 오프셋 0, 4바이트 */
    USHORT Len;          /* 오프셋 4 */
    USHORT Rsvd;         /* 오프셋 6 */
    union
    {
        struct { WCHAR Path[1]; } Sym;
        struct { UCHAR Data[1]; } Gen;   /* 오프셋 8 */
    } DUMMYUNIONNAME;
} W28_HDR, *PW28_HDR;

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
