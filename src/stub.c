#include "stub.h"

#include <string.h>

static void emit(uint8_t *out, size_t *at, const uint8_t *bytes, size_t len) {
    memcpy(out + *at, bytes, len);
    *at += len;
}

static void emit64(uint8_t *out, size_t *at, uint8_t first, uint8_t second,
                   uint64_t value) {
    out[(*at)++] = first;
    out[(*at)++] = second;
    for (int i = 0; i < 8; i++)
        out[(*at)++] = (uint8_t)(value >> (8 * i));
}

size_t stub_build(uint8_t *out, size_t cap, uintptr_t data) {
    size_t at = 0;

    /* save everything the command may clobber, flags included */
    static const uint8_t save[] = {
        0xf3, 0x0f, 0x1e, 0xfa, /* endbr64 */
        0x9c,                   /* pushfq */
        0x50, 0x51, 0x52, 0x53, /* push rax rcx rdx rbx */
        0x55, 0x56, 0x57,       /* push rbp rsi rdi */
        0x41, 0x50, 0x41, 0x51, /* push r8 r9 */
        0x41, 0x52, 0x41, 0x53, /* push r10 r11 */
    };
    emit(out, &at, save, sizeof save);

    emit64(out, &at, 0x48, 0xbb, data); /* mov rbx, data */

    /* claim the block with 1 -> 2 so only one caller runs the command */
    static const uint8_t claim[] = {
        0xb8, 1,    0,    0,    0,          /* mov eax, 1 */
        0xba, 2,    0,    0,    0,          /* mov edx, 2 */
        0xf0, 0x48, 0x0f, 0xb1, 0x53, 0x08, /* lock cmpxchg [rbx+8], rdx */
    };
    emit(out, &at, claim, sizeof claim);

    size_t jne = at;
    out[at++] = 0x75; /* jne skip */
    out[at++] = 0;

    static const uint8_t call[] = {
        0x48, 0x8b, 0x43, 0x10,             /* mov rax, [rbx+16] */
        0x48, 0x8b, 0x4b, 0x18,             /* mov rcx, [rbx+24] */
        0x48, 0x8b, 0x53, 0x20,             /* mov rdx, [rbx+32] */
        0x4c, 0x8b, 0x43, 0x28,             /* mov r8, [rbx+40] */
        0x4c, 0x8b, 0x4b, 0x30,             /* mov r9, [rbx+48] */
        0x48, 0x83, 0xec, 0x28,             /* sub rsp, 0x28 */
        0xff, 0xd0,                         /* call rax */
        0x48, 0x83, 0xc4, 0x28,             /* add rsp, 0x28 */
        0x48, 0x89, 0x03,                   /* mov [rbx], rax */
        0x48, 0xc7, 0x43, 0x08, 3, 0, 0, 0, /* mov qword [rbx+8], 3 */
    };
    emit(out, &at, call, sizeof call);

    out[jne + 1] = (uint8_t)(at - jne - 2);

    static const uint8_t restore[] = {
        0x41, 0x5b, 0x41, 0x5a, 0x41, 0x59, 0x41, 0x58, /* pop r11 r10 r9 r8 */
        0x5f, 0x5e, 0x5d, 0x5b, 0x5a, 0x59, 0x58, /* pop rdi rsi rbp rbx rdx rcx rax */
        0x9d,                                     /* popfq */
    };
    emit(out, &at, restore, sizeof restore);

    emit64(out, &at, 0x49, 0xbb, data); /* mov r11, data */
    static const uint8_t tail[] = {
        0x49, 0x8b, 0x43, 0x38, /* mov rax, [r11+56] */
        0xff, 0xe0,             /* jmp rax */
    };
    emit(out, &at, tail, sizeof tail);

    return at <= cap ? at : 0;
}
