/* 현재 분석기가 증명을 잃는 패턴의 최소 재현:
   입력 버퍼 안으로 들어가는 포인터 산술 + **불투명 호출의 반환값으로 누적되는 오프셋**. */
#include <stddef.h>
typedef unsigned long ULONG;
typedef unsigned char UCHAR;

ULONG NextRecordSize(UCHAR *p);          /* 불투명(extern) */
void  Consume(UCHAR *p, ULONG n);

void Pull(UCHAR *buffer, ULONG bufferLength)
{
    ULONG offset = 0;
    while (offset < bufferLength) {
        UCHAR *record = buffer + offset;        /* 포인터 산술 */
        ULONG sz = NextRecordSize(record);    /* 불투명 증가량 */
        Consume(record, sz);                    /* 여기서 OOB 여부가 결정된다 */
        offset += sz;                              /* 루프 반송 누적 */
    }
}
