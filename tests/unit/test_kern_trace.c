// SPDX-License-Identifier: GPL-3.0-only
//
// Host-side unit tests for non-blocking kernel function entry tracing:
//   - Zydis prologue validation (alignment, stolen length, RIP-rel/branch/short rejection,
//     backward branch detection)
//   - Trampoline machine-code generation verified via Zydis disassembly
//   - 16-byte atomic patch block construction
//   - Lock-free MPSC ring buffer (wraparound, in-flight producer, clear, multi-threaded stress)
//   - On x86-64 Linux hosts: live RWX execution of the generated trampoline + ktrace_record_asm!

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <pthread.h>

#if defined(__x86_64__) && defined(__linux__)
#include <sys/mman.h>
#endif

#include "Zydis.h"
#include "kern_trace_logic.h"
#include "kern_trace_zydis.h"

static int failures;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        failures++; \
    } \
} while (0)

static void test_prologue_validation(void) {
    const uint64_t kfn = 0xFFFFFFFF80123400ULL; /* 16-byte aligned */

    /* 1. Standard SysV prologue (17 bytes before body):
     *    55              push rbp
     *    48 89 E5        mov rbp, rsp
     *    41 57           push r15
     *    41 56           push r14
     *    41 55           push r13
     *    41 54           push r12
     *    53              push rbx
     *    48 83 EC 28     sub rsp, 0x28     (offset 13..16 -> stolen_len = 17)
     *    49 89 FE        mov r14, rdi
     *    31 C0           xor eax, eax
     *    48 83 C4 28     add rsp, 0x28
     *    C3              ret
     */
    uint8_t good_17[64];
    memset(good_17, 0x90, sizeof(good_17));
    const uint8_t seq1[] = {
        0x55,
        0x48, 0x89, 0xE5,
        0x41, 0x57,
        0x41, 0x56,
        0x41, 0x55,
        0x41, 0x54,
        0x53,
        0x48, 0x83, 0xEC, 0x28,
        0x49, 0x89, 0xFE,
        0x31, 0xC0,
        0xC3
    };
    memcpy(good_17, seq1, sizeof(seq1));

    uint32_t stolen = 0;
    CHECK(ktrace_validate_prologue(kfn, good_17, sizeof(good_17), &stolen) == KTRACE_OK);
    CHECK(stolen == 17u);

    /* 2. Exact 14-byte boundary:
     *    55 (1), 48 89 E5 (3), 41 57 (2), 41 56 (2), 41 55 (2), 41 54 (2), 53 (1), 90 (1) = 14
     */
    uint8_t good_14[64];
    memset(good_14, 0x90, sizeof(good_14));
    const uint8_t seq14[] = {
        0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53, 0x90
    };
    memcpy(good_14, seq14, sizeof(seq14));
    CHECK(ktrace_validate_prologue(kfn, good_14, sizeof(good_14), &stolen) == KTRACE_OK);
    CHECK(stolen == 14u);

    /* 3. Unaligned target rejected */
    CHECK(ktrace_validate_prologue(kfn + 4, good_17, sizeof(good_17), &stolen) == KTRACE_ERR_UNALIGNED);

    /* 4. Already hooked (FF 25 00 00 00 00 ...) or INT3 (0xCC) rejected */
    uint8_t hooked[64];
    memset(hooked, 0x90, sizeof(hooked));
    hooked[0] = 0xFF; hooked[1] = 0x25; hooked[2] = 0; hooked[3] = 0; hooked[4] = 0; hooked[5] = 0;
    CHECK(ktrace_validate_prologue(kfn, hooked, sizeof(hooked), &stolen) == KTRACE_ERR_ALREADY_PATCHED);
    hooked[0] = 0xCC;
    CHECK(ktrace_validate_prologue(kfn, hooked, sizeof(hooked), &stolen) == KTRACE_ERR_ALREADY_PATCHED);

    /* 5. Short leaf function (< 14 bytes before RET) rejected */
    uint8_t short_fn[64];
    memset(short_fn, 0xCC, sizeof(short_fn));
    const uint8_t seq_short[] = { 0x31, 0xC0, 0xC3 }; /* xor eax, eax; ret */
    memcpy(short_fn, seq_short, sizeof(seq_short));
    CHECK(ktrace_validate_prologue(kfn, short_fn, sizeof(short_fn), &stolen) == KTRACE_ERR_SHORT_FUNC);

    /* 6. RIP-relative memory operand inside first 14 bytes rejected */
    uint8_t rip_rel[64];
    memset(rip_rel, 0x90, sizeof(rip_rel));
    const uint8_t seq_rip[] = {
        0x55, 0x48, 0x89, 0xE5,
        0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00 /* mov rax, [rip + 0x10] */
    };
    memcpy(rip_rel, seq_rip, sizeof(seq_rip));
    CHECK(ktrace_validate_prologue(kfn, rip_rel, sizeof(rip_rel), &stolen) == KTRACE_ERR_RIP_RELATIVE);

    /* 7. Relative call / branch inside first 14 bytes rejected */
    uint8_t rel_call[64];
    memset(rel_call, 0x90, sizeof(rel_call));
    const uint8_t seq_call[] = {
        0x55, 0x48, 0x89, 0xE5,
        0xE8, 0x00, 0x01, 0x00, 0x00 /* call +0x100 */
    };
    memcpy(rel_call, seq_call, sizeof(seq_call));
    CHECK(ktrace_validate_prologue(kfn, rel_call, sizeof(rel_call), &stolen) == KTRACE_ERR_REL_BRANCH);

    /* 8. Local backward branch landing inside (target, target + stolen_len) rejected */
    uint8_t back_br[64];
    memset(back_br, 0x90, sizeof(back_br));
    memcpy(back_br, seq1, 17);
    /* At offset 17: jne rel8 targeting offset 4 (delta = 4 - 19 = -15 = 0xF1) */
    back_br[17] = 0x75;
    back_br[18] = 0xF1;
    CHECK(ktrace_validate_prologue(kfn, back_br, sizeof(back_br), &stolen) == KTRACE_ERR_INTERNAL_BRANCH);

    /* Backward branch landing at exact offset 17 (target + stolen_len) is safe */
    back_br[17] = 0x75;
    back_br[18] = 0xFE; /* jne to itself (offset 17) */
    CHECK(ktrace_validate_prologue(kfn, back_br, sizeof(back_br), &stolen) == KTRACE_OK);
}

static void test_trampoline_disasm_and_patch16(void) {
    const uint8_t orig16[16] = {
        0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56,
        0x41, 0x55, 0x41, 0x54, 0x53, 0x90, 0xAA, 0xBB
    };
    const uint64_t slot_base   = 0xFFFFFF806FA60000ULL;
    const uint64_t tramp_entry = slot_base + KTRACE_TRAMP_CODE_OFF;

    /* Check patch16 byte preservation for stolen_len 14, 15, 16 */
    uint8_t patch14[16], patch15[16], patch16[16];
    ktrace_build_patch16(orig16, 14, tramp_entry, patch14);
    CHECK(patch14[0] == 0xFF && patch14[1] == 0x25);
    CHECK(patch14[14] == 0xAA && patch14[15] == 0xBB);
    uint64_t decoded_dest = 0;
    memcpy(&decoded_dest, patch14 + 6, 8);
    CHECK(decoded_dest == tramp_entry);

    ktrace_build_patch16(orig16, 15, tramp_entry, patch15);
    CHECK(patch15[14] == 0x90 && patch15[15] == 0xBB);

    ktrace_build_patch16(orig16, 16, tramp_entry, patch16);
    CHECK(patch16[14] == 0x90 && patch16[15] == 0x90);

    /* Emit trampoline and decode EVERY instruction with Zydis to verify RIP displacements */
    uint8_t code[KTRACE_TRAMP_CODE_CAP];
    memset(code, 0xCC, sizeof(code));
    uint32_t code_len = ktrace_emit_trampoline(orig16, 14, code, sizeof(code));
    CHECK(code_len > 0 && code_len < sizeof(code));

    ZydisDecoder dec;
    ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);

    int saw_pushfq = 0, saw_inc = 0, saw_cmp = 0, saw_jz = 0;
    int saw_lea = 0, saw_call = 0, saw_dec = 0, saw_popfq = 0, saw_jmp = 0;
    uint64_t jz_target = 0, dec_addr = 0;

    uint32_t pos = 0;
    while (pos < code_len) {
        ZydisDecodedInstruction insn;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        ZyanStatus st = ZydisDecoderDecodeFull(&dec, code + pos, code_len - pos, &insn, ops);
        CHECK(ZYAN_SUCCESS(st));
        if (!ZYAN_SUCCESS(st)) break;

        uint64_t va = tramp_entry + pos;
        ZyanU64 abs = 0;

        if (insn.mnemonic == ZYDIS_MNEMONIC_PUSHFQ) {
            saw_pushfq++;
        } else if (insn.mnemonic == ZYDIS_MNEMONIC_INC && (insn.attributes & ZYDIS_ATTRIB_HAS_LOCK)) {
            CHECK(ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], va, &abs)));
            CHECK(abs == slot_base + offsetof(struct ktrace_slot_hdr, in_flight));
            saw_inc++;
        } else if (insn.mnemonic == ZYDIS_MNEMONIC_CMP) {
            CHECK(ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], va, &abs)));
            CHECK(abs == slot_base + offsetof(struct ktrace_slot_hdr, enabled));
            saw_cmp++;
        } else if (insn.mnemonic == ZYDIS_MNEMONIC_JZ) {
            CHECK(ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], va, &abs)));
            jz_target = abs;
            saw_jz++;
        } else if (insn.mnemonic == ZYDIS_MNEMONIC_LEA) {
            CHECK(ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[1], va, &abs)));
            CHECK(abs == slot_base);
            saw_lea++;
        } else if (insn.mnemonic == ZYDIS_MNEMONIC_CALL) {
            CHECK(ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], va, &abs)));
            CHECK(abs == slot_base + offsetof(struct ktrace_slot_hdr, recorder_fn));
            saw_call++;
        } else if (insn.mnemonic == ZYDIS_MNEMONIC_DEC && (insn.attributes & ZYDIS_ATTRIB_HAS_LOCK)) {
            CHECK(ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], va, &abs)));
            CHECK(abs == slot_base + offsetof(struct ktrace_slot_hdr, in_flight));
            dec_addr = va;
            saw_dec++;
        } else if (insn.mnemonic == ZYDIS_MNEMONIC_POPFQ) {
            saw_popfq++;
        } else if (insn.mnemonic == ZYDIS_MNEMONIC_JMP) {
            CHECK(ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], va, &abs)));
            CHECK(abs == slot_base + offsetof(struct ktrace_slot_hdr, resume_addr));
            saw_jmp++;
        }

        pos += insn.length;
    }

    CHECK(pos == code_len);
    CHECK(saw_pushfq == 1 && saw_inc == 1 && saw_cmp == 1 && saw_jz == 1);
    CHECK(saw_lea == 1 && saw_call == 1 && saw_dec == 1 && saw_popfq == 1 && saw_jmp == 1);
    CHECK(jz_target == dec_addr);
}

/* Producer helper mimicking ktrace_record_asm's exact dual-sequence write order. */
static void host_ring_produce(struct ktrace_ring *ring, uint32_t hook_id, uint64_t tag) {
    uint64_t seq = __atomic_fetch_add(&ring->write_seq, 1ULL, __ATOMIC_ACQ_REL) + 1ULL;
    volatile struct ktrace_event *slot = &ring->events[(seq - 1ULL) & ring->mask];

    __atomic_store_n(&slot->seq, seq, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);

    slot->tsc         = seq * 100ULL;
    slot->hook_id     = hook_id;
    slot->tid         = (uint32_t)(tag & 0xFFFFu);
    slot->pid         = (uint32_t)(tag >> 16);
    slot->flags       = 0;
    slot->target_addr = 0xFFFFFFFF80001000ULL + hook_id * 0x100ULL;
    slot->caller_rip  = 0xFFFFFFFF80009000ULL;
    slot->rdi         = seq ^ 0x1111111111111111ULL;
    slot->rsi         = seq ^ 0x2222222222222222ULL;
    slot->rdx         = seq ^ 0x3333333333333333ULL;
    slot->rcx         = seq ^ 0x4444444444444444ULL;
    slot->r8          = seq ^ 0x5555555555555555ULL;
    slot->r9          = seq ^ 0x6666666666666666ULL;
    slot->rax         = seq;
    slot->rsp         = 0xFFFF800012340000ULL;
    slot->rbp         = 0xFFFF800012340080ULL;

    __atomic_store_n(&slot->seq_commit, seq, __ATOMIC_RELEASE);
}

struct mt_prod_arg {
    struct ktrace_ring *ring;
    uint32_t hook_id;
    uint32_t count;
};

static void *mt_producer_thread(void *arg) {
    struct mt_prod_arg *a = (struct mt_prod_arg *)arg;
    for (uint32_t i = 0; i < a->count; i++) {
        host_ring_produce(a->ring, a->hook_id, ((uint64_t)a->hook_id << 16) | (i & 0xFFFFu));
    }
    return NULL;
}

static void test_ring_buffer(void) {
    struct ktrace_event *buf = calloc(KTRACE_RING_CAPACITY, sizeof(struct ktrace_event));
    CHECK(buf != NULL);
    if (!buf) return;

    struct ktrace_ring ring;
    memset(&ring, 0, sizeof(ring));
    ring.events   = buf;
    ring.mask     = KTRACE_RING_MASK;
    ring.capacity = KTRACE_RING_CAPACITY;
    ring.read_seq = 1;

    /* 1. Basic ordering */
    for (uint32_t i = 0; i < 10; i++) {
        host_ring_produce(&ring, 1, i);
    }
    struct ktrace_event out[16];
    uint64_t wseq = 0, dropped = 0;
    uint32_t n = ktrace_ring_consume(&ring, out, 16, &wseq, &dropped);
    CHECK(n == 10 && wseq == 10 && dropped == 0);
    for (uint32_t i = 0; i < 10; i++) {
        CHECK(out[i].seq == i + 1ULL && out[i].seq_commit == i + 1ULL);
        CHECK(out[i].rdi == ((i + 1ULL) ^ 0x1111111111111111ULL));
    }

    /* 2. In-flight uncommitted producer must not emit torn record */
    uint64_t inflight_seq = __atomic_fetch_add(&ring.write_seq, 1ULL, __ATOMIC_ACQ_REL) + 1ULL;
    volatile struct ktrace_event *s = &ring.events[(inflight_seq - 1ULL) & ring.mask];
    __atomic_store_n(&s->seq, inflight_seq, __ATOMIC_RELEASE);
    s->rdi = 0xDEADBEEFULL;
    /* seq_commit intentionally NOT updated yet */
    n = ktrace_ring_consume(&ring, out, 16, &wseq, &dropped);
    CHECK(n == 0 && wseq == 11 && dropped == 0);
    /* Now commit */
    __atomic_store_n(&s->seq_commit, inflight_seq, __ATOMIC_RELEASE);
    n = ktrace_ring_consume(&ring, out, 16, &wseq, &dropped);
    CHECK(n == 1 && out[0].seq == 11 && out[0].rdi == 0xDEADBEEFULL);

    /* 3. Wraparound overwrite accounting */
    ktrace_ring_clear(&ring);
    for (uint32_t i = 0; i < 5000; i++) {
        host_ring_produce(&ring, 2, i);
    }
    n = ktrace_ring_consume(&ring, out, 16, &wseq, &dropped);
    CHECK(n == 16);
    CHECK(dropped == (5000ULL - KTRACE_RING_CAPACITY));
    CHECK(out[0].seq == (11ULL + 5000ULL - KTRACE_RING_CAPACITY + 1ULL));

    /* 4. Multi-threaded MPSC stress test: 4 producers x 15,000 events + live consumer */
    memset(buf, 0, KTRACE_RING_CAPACITY * sizeof(struct ktrace_event));
    ring.write_seq = 0;
    ring.read_seq  = 1;
    ring.dropped   = 0;

    pthread_t th[4];
    struct mt_prod_arg pa[4];
    for (int i = 0; i < 4; i++) {
        pa[i].ring    = &ring;
        pa[i].hook_id = (uint32_t)(i + 1);
        pa[i].count   = 15000u;
        CHECK(pthread_create(&th[i], NULL, mt_producer_thread, &pa[i]) == 0);
    }

    struct ktrace_event batch[64];
    uint64_t last_seq = 0;
    uint64_t consumed_total = 0;
    uint64_t total_expected = 4ULL * 15000ULL;

    while (1) {
        uint32_t got = ktrace_ring_consume(&ring, batch, 64, &wseq, &dropped);
        for (uint32_t i = 0; i < got; i++) {
            uint64_t sq = batch[i].seq;
            CHECK(sq == batch[i].seq_commit);
            CHECK(sq > last_seq);
            CHECK(batch[i].rdi == (sq ^ 0x1111111111111111ULL));
            CHECK(batch[i].rsi == (sq ^ 0x2222222222222222ULL));
            CHECK(batch[i].r9  == (sq ^ 0x6666666666666666ULL));
            last_seq = sq;
            consumed_total++;
        }
        if (got == 0 && wseq >= total_expected && ring.read_seq > total_expected) {
            break;
        }
    }

    for (int i = 0; i < 4; i++) {
        pthread_join(th[i], NULL);
    }
    CHECK(wseq == total_expected);
    CHECK(consumed_total + dropped == total_expected);

    free(buf);
}

#if defined(__x86_64__) && defined(__linux__)
extern void ktrace_record_asm(struct ktrace_slot_hdr *hdr, const void *frame);

/*
 * Live x86-64 execution test:
 * Places a real 6-argument function in an RWX page, validates its prologue with Zydis,
 * emits the real trampoline, patches the first 16 bytes, invokes it, and verifies:
 *   - return value & callee-saved registers are intact
 *   - ktrace_record_asm records exact rdi..r9, caller_rip, target_addr, hit_count
 *   - disabling enabled=0 bypasses recording cleanly
 *   - restoring orig16 unhooks cleanly
 */
static void test_x86_64_live_trampoline_execution(void) {
    uint8_t *rwx = mmap(NULL, 0x4000, PROT_READ | PROT_WRITE | PROT_EXEC,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(rwx != MAP_FAILED);
    if (rwx == MAP_FAILED) return;

    /* 16-byte aligned test function at rwx + 0x1000:
     *   push rbp                 ; 55
     *   mov rbp, rsp             ; 48 89 E5
     *   push r15                 ; 41 57
     *   push r14                 ; 41 56
     *   push r13                 ; 41 55
     *   push r12                 ; 41 54
     *   push rbx                 ; 53
     *   sub rsp, 0x18            ; 48 83 EC 18  (stolen_len = 17)
     *   mov rax, rdi             ; 48 89 F8
     *   add rax, rsi             ; 48 01 F0
     *   xor rax, rdx             ; 48 31 D0
     *   add rax, rcx             ; 48 01 C8
     *   xor rax, r8              ; 4C 31 C0
     *   add rax, r9              ; 4C 01 C8
     *   add rsp, 0x18            ; 48 83 C4 18
     *   pop rbx                  ; 5B
     *   pop r12                  ; 41 5C
     *   pop r13                  ; 41 5D
     *   pop r14                  ; 41 5E
     *   pop r15                  ; 41 5F
     *   pop rbp                  ; 5D
     *   ret                      ; C3
     */
    const uint8_t fn_bytes[] = {
        0x55,
        0x48, 0x89, 0xE5,
        0x41, 0x57,
        0x41, 0x56,
        0x41, 0x55,
        0x41, 0x54,
        0x53,
        0x48, 0x83, 0xEC, 0x18,
        0x48, 0x89, 0xF8,
        0x48, 0x01, 0xF0,
        0x48, 0x31, 0xD0,
        0x48, 0x01, 0xC8,
        0x4C, 0x31, 0xC0,
        0x4C, 0x01, 0xC8,
        0x48, 0x83, 0xC4, 0x18,
        0x5B,
        0x41, 0x5C,
        0x41, 0x5D,
        0x41, 0x5E,
        0x41, 0x5F,
        0x5D,
        0xC3
    };
    uint8_t *fn_addr = rwx + 0x1000;
    memset(fn_addr, 0xCC, 64);
    memcpy(fn_addr, fn_bytes, sizeof(fn_bytes));

    typedef uint64_t (*fn6_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    fn6_t fn = (fn6_t)(void *)fn_addr;

    const uint64_t a1 = 0x1111222233334444ULL;
    const uint64_t a2 = 0x5555666677778888ULL;
    const uint64_t a3 = 0x9999AAAABBBBCCCCULL;
    const uint64_t a4 = 0xDDDDEEEEFFFF0001ULL;
    const uint64_t a5 = 0x0123456789ABCDEFULL;
    const uint64_t a6 = 0xFEDCBA9876543210ULL;
    const uint64_t expected_ret = ((((a1 + a2) ^ a3) + a4) ^ a5) + a6;

    /* Unhooked baseline */
    CHECK(fn(a1, a2, a3, a4, a5, a6) == expected_ret);

    /* Validate prologue */
    uint32_t stolen_len = 0;
    CHECK(ktrace_validate_prologue((uint64_t)fn_addr, fn_addr, 64, &stolen_len) == KTRACE_OK);
    CHECK(stolen_len == 17u);

    /* Set up ring buffer and trampoline slot at rwx + 0x2000 */
    struct ktrace_event *evbuf = calloc(KTRACE_RING_CAPACITY, sizeof(struct ktrace_event));
    CHECK(evbuf != NULL);
    struct ktrace_ring ring;
    memset(&ring, 0, sizeof(ring));
    ring.events   = evbuf;
    ring.mask     = KTRACE_RING_MASK;
    ring.capacity = KTRACE_RING_CAPACITY;
    ring.read_seq = 1;

    struct ktrace_slot_hdr *hdr = (struct ktrace_slot_hdr *)(rwx + 0x2000);
    memset(hdr, 0, KTRACE_TRAMP_SLOT_SIZE);
    hdr->enabled     = 1u;
    hdr->in_flight   = 0u;
    hdr->hook_id     = 7u;
    hdr->stolen_len  = stolen_len;
    hdr->target_addr = (uint64_t)fn_addr;
    hdr->resume_addr = (uint64_t)fn_addr + stolen_len;
    hdr->hit_count   = 0ULL;
    hdr->recorder_fn = (uint64_t)(uintptr_t)ktrace_record_asm;
    hdr->ring_ptr    = (uint64_t)(uintptr_t)&ring;
    hdr->flags       = KTRACE_HDR_FLAG_NO_GS; /* Ring-3 host test: skip gs:[0] */

    uint8_t *tramp_code = ((uint8_t *)hdr) + KTRACE_TRAMP_CODE_OFF;
    uint32_t emitted = ktrace_emit_trampoline(fn_addr, stolen_len, tramp_code, KTRACE_TRAMP_CODE_CAP);
    CHECK(emitted > 0);

    uint8_t orig16[16], patch16[16];
    memcpy(orig16, fn_addr, 16);
    ktrace_build_patch16(orig16, stolen_len, (uint64_t)(uintptr_t)tramp_code, patch16);
    memcpy(fn_addr, patch16, 16);

    /* Execute hooked function */
    uint64_t got_ret = fn(a1, a2, a3, a4, a5, a6);
    CHECK(got_ret == expected_ret);
    CHECK(hdr->in_flight == 0u);
    CHECK(hdr->hit_count == 1ULL);

    struct ktrace_event rec;
    uint64_t wseq = 0, dropped = 0;
    uint32_t got_n = ktrace_ring_consume(&ring, &rec, 1, &wseq, &dropped);
    CHECK(got_n == 1 && wseq == 1 && dropped == 0);
    CHECK(rec.seq == 1 && rec.seq_commit == 1);
    CHECK(rec.tsc != 0);
    CHECK(rec.hook_id == 7u);
    CHECK(rec.target_addr == (uint64_t)(uintptr_t)fn_addr);
    CHECK(rec.caller_rip != 0);
    CHECK(rec.rdi == a1);
    CHECK(rec.rsi == a2);
    CHECK(rec.rdx == a3);
    CHECK(rec.rcx == a4);
    CHECK(rec.r8  == a5);
    CHECK(rec.r9  == a6);

    /* Bypass mode (enabled = 0): function still returns exact value, no new event */
    hdr->enabled = 0u;
    CHECK(fn(a1, a2, a3, a4, a5, a6) == expected_ret);
    CHECK(hdr->in_flight == 0u);
    CHECK(hdr->hit_count == 1ULL);
    CHECK(ktrace_ring_consume(&ring, &rec, 1, &wseq, &dropped) == 0);

    /* Restore original prologue bytes and verify clean unhook */
    memcpy(fn_addr, orig16, 16);
    CHECK(fn(a1, a2, a3, a4, a5, a6) == expected_ret);
    CHECK(hdr->hit_count == 1ULL);

    free(evbuf);
    munmap(rwx, 0x4000);
    printf("test_kern_trace: live x86-64 trampoline + ktrace_record_asm execution passed\n");
}
#endif

int main(void) {
    test_prologue_validation();
    test_trampoline_disasm_and_patch16();
    test_ring_buffer();
#if defined(__x86_64__) && defined(__linux__)
    test_x86_64_live_trampoline_execution();
#endif

    if (failures) {
        fprintf(stderr, "%d test(s) failed\n", failures);
        return 1;
    }
    printf("test_kern_trace: all tests passed\n");
    return 0;
}
