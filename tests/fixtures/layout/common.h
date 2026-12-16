/* 타입/레이아웃 복구 회귀 픽스처.
 * 세 가지를 한 헤더에 담는다:
 *   1) C99 고정폭 typedef 를 프로젝트가 자체 정의하는 경우(tree-sitter 가 새 이름을
 *      primitive_type 으로 파싱해 typedef 수집이 놓쳤다 — virtio-fs `fuse.h` 실측)
 *   2) 멤버 앞 `__declspec(align(N))` (tree-sitter 가 필드 타입으로 오인 — winfsp 실측)
 *   3) 프로젝트에 정의가 없는 WDK 스칼라(= 추정 정보) */
#ifndef W30_COMMON_H
#define W30_COMMON_H

typedef unsigned int       uint32_t;
typedef unsigned long long uint64_t;

#define W30_ALIGNMENT        8
#define W30_DECLSPEC_ALIGN   __declspec(align(W30_ALIGNMENT))

/* 1) 자체 정의 고정폭 타입만으로 구성 — 레이아웃이 전부 해석돼야 한다. */
typedef struct _W30_FIXED {
    uint32_t Tag;        /* 0 */
    uint32_t Len;        /* 4 */
    uint64_t Cookie;     /* 8 */
} W30_FIXED, *PW30_FIXED;

/* 2) 정렬 지정자: Tail 은 1바이트 필드 뒤에서 8로 올림되어 **오프셋 8**이다.
 *    지정자를 지우고 정렬을 무시하면 오프셋 5가 되어 의무가 약해진다(false-safe). */
typedef struct _W30_ALIGNED {
    uint32_t Hdr;                            /* 0 */
    unsigned char Flag;                      /* 4 */
    W30_DECLSPEC_ALIGN unsigned char Tail[1];/* 8 (정렬 8로 올림) */
} W30_ALIGNED, *PW30_ALIGNED;

/* 3) ADDRESS_FAMILY 는 이 프로젝트에 정의가 없다(WDK 헤더에만 있음). */
typedef struct _W30_ASSUMED {
    ADDRESS_FAMILY Family;   /* WDK 표에서 2바이트로 추정 */
    uint32_t Count;
} W30_ASSUMED, *PW30_ASSUMED;

#endif
