// SPDX-License-Identifier: GPL-3.0-only
//
// Shared pure-C11 data structures, constants, and lock-free MPSC ring buffer
// logic for non-blocking kernel function entry tracing.
//
// Safe to include from both userland debugger, host unit tests, and kdebugger
// (no Zydis or PS4 SDK headers required).

#ifndef _KERN_TRACE_LOGIC_H
#define _KERN_TRACE_LOGIC_H

#include <stdint.h>

#define KTRACE_MAX_SLOTS        64u
#define KTRACE_TRAMP_SLOT_SIZE  256u
#define KTRACE_TRAMP_CODE_OFF   64u
#define KTRACE_TRAMP_CODE_CAP   (KTRACE_TRAMP_SLOT_SIZE - KTRACE_TRAMP_CODE_OFF)
#define KTRACE_TRAMP_POOL_SIZE  (KTRACE_MAX_SLOTS * KTRACE_TRAMP_SLOT_SIZE) /* 16 KiB */

#define KTRACE_RING_CAPACITY    4096u
#define KTRACE_RING_MASK        (KTRACE_RING_CAPACITY - 1u)
#define KTRACE_MAX_READ_BATCH   512u

#define KTRACE_PATCH_BYTES      14u
#define KTRACE_ATOMIC_BYTES     16u
#define KTRACE_MAX_STOLEN       32u
#define KTRACE_PROBE_READ_LEN   64u

/* Wait at least ~300ms (at ~1.6 GHz Jaguar) before reusing a retired RWX slot. */
#define KTRACE_RETIRE_GRACE_TSC 500000000ULL

enum ktrace_err {
    KTRACE_OK                  = 0,
    KTRACE_ERR_INVALID_ADDR    = 1,
    KTRACE_ERR_UNALIGNED       = 2,
    KTRACE_ERR_ALREADY_PATCHED = 3,
    KTRACE_ERR_DECODE_FAIL     = 4,
    KTRACE_ERR_SHORT_FUNC      = 5,
    KTRACE_ERR_RIP_RELATIVE    = 6,
    KTRACE_ERR_REL_BRANCH      = 7,
    KTRACE_ERR_STOLEN_OVERFLOW = 8,
    KTRACE_ERR_INTERNAL_BRANCH = 9,
    KTRACE_ERR_NO_SLOTS        = 10,
    KTRACE_ERR_DUPLICATE       = 11,
    KTRACE_ERR_PATCH_RACE      = 12,
    KTRACE_ERR_NO_MEM          = 13,
    KTRACE_ERR_NOT_FOUND       = 14,
    KTRACE_ERR_DENIED_ADDR     = 15,
};

enum ktrace_slot_state {
    KTRACE_SLOT_FREE    = 0,
    KTRACE_SLOT_ACTIVE  = 1,
    KTRACE_SLOT_RETIRED = 2,
};

/*
 * 128-byte trace event record (2 x 64-byte cache lines).
 * Offsets are hardcoded in kdebugger/source/ktrace_asm.s — keep in strict sync!
 */
struct ktrace_event {
    uint64_t seq;         /* +0x00: 1-based seq written FIRST by producer */
    uint64_t tsc;         /* +0x08: RDTSC timestamp */
    uint32_t hook_id;     /* +0x10: 1..KTRACE_MAX_SLOTS */
    uint32_t tid;         /* +0x14: curthread()->tid */
    uint32_t pid;         /* +0x18: curthread()->td_proc->pid */
    uint32_t flags;       /* +0x1C: reserved (0) */
    uint64_t target_addr; /* +0x20: hooked kernel function entry VA */
    uint64_t caller_rip;  /* +0x28: return address from [orig_rsp] */
    uint64_t rdi;         /* +0x30: arg1 */
    uint64_t rsi;         /* +0x38: arg2 */
    uint64_t rdx;         /* +0x40: arg3 */
    uint64_t rcx;         /* +0x48: arg4 */
    uint64_t r8;          /* +0x50: arg5 */
    uint64_t r9;          /* +0x58: arg6 */
    uint64_t rax;         /* +0x60: rax at entry */
    uint64_t rsp;         /* +0x68: original rsp at entry */
    uint64_t rbp;         /* +0x70: rbp at entry */
    uint64_t seq_commit;  /* +0x78: 1-based seq written LAST by producer */
};

_Static_assert(sizeof(struct ktrace_event) == 128, "ktrace_event must be 128 bytes");

/*
 * 64-byte per-slot header placed at offset 0x00 of each 256-byte RWX slot.
 * Kept on its own 64-byte cache line separate from code at +0x40 to avoid
 * self-modifying-code (SMC) pipeline flushes when updating in_flight/hit_count.
 * Offsets are referenced by trampoline machine code & ktrace_asm.s!
 */
#define KTRACE_HDR_FLAG_NO_GS   1ULL /* Host userland test only: skip gs:[0] read */

struct ktrace_slot_hdr {
    volatile uint32_t enabled;    /* +0x00: 1 = record, 0 = bypass to stolen insns */
    volatile uint32_t in_flight;  /* +0x04: threads currently inside trampoline */
    uint32_t hook_id;             /* +0x08: 1..KTRACE_MAX_SLOTS */
    uint32_t stolen_len;          /* +0x0C: 14..32 */
    uint64_t target_addr;         /* +0x10: hooked function entry VA */
    uint64_t resume_addr;         /* +0x18: target_addr + stolen_len */
    volatile uint64_t hit_count;  /* +0x20: total hits recorded */
    uint64_t recorder_fn;         /* +0x28: VA of ktrace_record_asm */
    uint64_t ring_ptr;            /* +0x30: VA of struct ktrace_ring */
    uint64_t flags;               /* +0x38: KTRACE_HDR_FLAG_* */
};

_Static_assert(sizeof(struct ktrace_slot_hdr) == 64, "ktrace_slot_hdr must be 64 bytes");

/*
 * Lock-free MPSC ring header.
 * Offsets +0x00, +0x08, +0x10 are accessed directly by ktrace_record_asm!
 */
struct ktrace_ring {
    volatile uint64_t write_seq;  /* +0x00: monotonically incremented via lock xadd */
    struct ktrace_event *events;  /* +0x08: pointer to array of capacity events */
    uint64_t mask;                /* +0x10: capacity - 1 (power-of-two mask) */
    uint64_t capacity;            /* +0x18: KTRACE_RING_CAPACITY */
    uint64_t read_seq;            /* +0x20: next 1-based seq to consume */
    uint64_t dropped;             /* +0x28: cumulative overwritten/dropped count */
};

/*
 * Lock-free ring consumer (single consumer, concurrent multi-core producers).
 * Uses the dual-sequence protocol (seq written FIRST, seq_commit written LAST)
 * to guarantee tear-free reads under x86-64 TSO / C11 acquire-release ordering.
 */
static inline uint32_t ktrace_ring_consume(struct ktrace_ring *ring,
                                           struct ktrace_event *out_events,
                                           uint32_t max_events,
                                           uint64_t *out_write_seq,
                                           uint64_t *out_dropped) {
    if (!ring || !ring->events || ring->capacity == 0) {
        if (out_write_seq) *out_write_seq = 0;
        if (out_dropped) *out_dropped = 0;
        return 0;
    }

    uint64_t wseq = __atomic_load_n(&ring->write_seq, __ATOMIC_ACQUIRE);
    if (ring->read_seq == 0) {
        ring->read_seq = 1;
    }

    if (wseq >= ring->capacity && ring->read_seq <= wseq - ring->capacity) {
        uint64_t oldest = wseq - ring->capacity + 1ULL;
        ring->dropped += (oldest - ring->read_seq);
        ring->read_seq = oldest;
    }

    uint32_t count = 0;
    uint32_t retries = 0;
    while (count < max_events && ring->read_seq <= wseq && retries < 16u) {
        uint64_t want = ring->read_seq;
        const volatile struct ktrace_event *slot =
            &ring->events[(want - 1ULL) & ring->mask];

        uint64_t s2 = __atomic_load_n(&slot->seq_commit, __ATOMIC_ACQUIRE);
        if (s2 < want) {
            /* Producer claimed seq via xadd but has not committed yet; stop here. */
            break;
        }
        if (s2 > want) {
            /* Slot was overwritten while we were reading; catch up. */
            wseq = __atomic_load_n(&ring->write_seq, __ATOMIC_ACQUIRE);
            uint64_t oldest = (wseq >= ring->capacity) ? (wseq - ring->capacity + 1ULL) : 1ULL;
            if (oldest <= want) {
                oldest = want + 1ULL;
            }
            ring->dropped += (oldest - ring->read_seq);
            ring->read_seq = oldest;
            retries++;
            continue;
        }

        /* Copy 128-byte record field-by-field (strict-aliasing & -fno-builtin safe). */
        struct ktrace_event tmp;
        tmp.seq         = slot->seq;
        tmp.tsc         = slot->tsc;
        tmp.hook_id     = slot->hook_id;
        tmp.tid         = slot->tid;
        tmp.pid         = slot->pid;
        tmp.flags       = slot->flags;
        tmp.target_addr = slot->target_addr;
        tmp.caller_rip  = slot->caller_rip;
        tmp.rdi         = slot->rdi;
        tmp.rsi         = slot->rsi;
        tmp.rdx         = slot->rdx;
        tmp.rcx         = slot->rcx;
        tmp.r8          = slot->r8;
        tmp.r9          = slot->r9;
        tmp.rax         = slot->rax;
        tmp.rsp         = slot->rsp;
        tmp.rbp         = slot->rbp;
        tmp.seq_commit  = slot->seq_commit;

        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint64_t s1 = __atomic_load_n(&slot->seq, __ATOMIC_ACQUIRE);
        if (s1 != want) {
            /* Producer began overwriting this slot during our copy. */
            wseq = __atomic_load_n(&ring->write_seq, __ATOMIC_ACQUIRE);
            uint64_t oldest = (wseq >= ring->capacity) ? (wseq - ring->capacity + 1ULL) : 1ULL;
            if (oldest <= want) {
                oldest = want + 1ULL;
            }
            ring->dropped += (oldest - ring->read_seq);
            ring->read_seq = oldest;
            retries++;
            continue;
        }

        if (out_events) {
            out_events[count] = tmp;
        }
        count++;
        ring->read_seq = want + 1ULL;
    }

    if (out_write_seq) *out_write_seq = wseq;
    if (out_dropped) *out_dropped = ring->dropped;
    return count;
}

static inline void ktrace_ring_clear(struct ktrace_ring *ring) {
    if (!ring) return;
    uint64_t wseq = __atomic_load_n(&ring->write_seq, __ATOMIC_ACQUIRE);
    ring->read_seq = wseq + 1ULL;
    ring->dropped = 0;
}

/*
 * Build the 16-byte aligned atomic replacement block for target_addr:
 *   [0..5]  = FF 25 00 00 00 00 (jmp qword ptr [rip+0])
 *   [6..13] = tramp_entry (uint64_t LE)
 *   [14]    = 0x90 if stolen_len >= 15 else orig16[14]
 *   [15]    = 0x90 if stolen_len >= 16 else orig16[15]
 */
static inline void ktrace_build_patch16(const uint8_t orig16[16],
                                        uint32_t stolen_len,
                                        uint64_t tramp_entry,
                                        uint8_t out_patch16[16]) {
    out_patch16[0] = 0xFF;
    out_patch16[1] = 0x25;
    out_patch16[2] = 0x00;
    out_patch16[3] = 0x00;
    out_patch16[4] = 0x00;
    out_patch16[5] = 0x00;
    for (uint32_t i = 0; i < 8u; i++) {
        out_patch16[6u + i] = (uint8_t)((tramp_entry >> (i * 8u)) & 0xFFu);
    }
    out_patch16[14] = (stolen_len >= 15u) ? 0x90u : orig16[14];
    out_patch16[15] = (stolen_len >= 16u) ? 0x90u : orig16[15];
}

/*
 * Emit position-independent x86-64 trampoline code into code_buf[0..KTRACE_TRAMP_CODE_CAP).
 * The code lives at slot_base + 0x40 and accesses struct ktrace_slot_hdr at slot_base + 0x00
 * via fixed negative RIP-relative displacements.
 *
 * Returns emitted code length in bytes, or 0 on error.
 */
static inline uint32_t ktrace_emit_trampoline(const uint8_t *stolen_bytes,
                                              uint32_t stolen_len,
                                              uint8_t *code_buf,
                                              uint32_t code_cap) {
    if (!stolen_bytes || !code_buf ||
        stolen_len < KTRACE_PATCH_BYTES || stolen_len > KTRACE_MAX_STOLEN) {
        return 0;
    }

    uint32_t pos = 0;

#define KTE_CHECK(n) do { if (pos + (n) > code_cap) return 0; } while (0)
#define KTE_U8(b)    do { KTE_CHECK(1u); code_buf[pos++] = (uint8_t)(b); } while (0)
#define KTE_I32(v)   do { \
        KTE_CHECK(4u); \
        uint32_t _u = (uint32_t)(int32_t)(v); \
        code_buf[pos++] = (uint8_t)(_u & 0xFFu); \
        code_buf[pos++] = (uint8_t)((_u >> 8) & 0xFFu); \
        code_buf[pos++] = (uint8_t)((_u >> 16) & 0xFFu); \
        code_buf[pos++] = (uint8_t)((_u >> 24) & 0xFFu); \
    } while (0)

    /* Helper: disp32 from end of current instruction (slot offset = 0x40 + next_pos)
     * to header field at slot offset hdr_off. */
#define KTE_DISP(hdr_off, next_pos) ((int32_t)(hdr_off) - (int32_t)(KTRACE_TRAMP_CODE_OFF + (next_pos)))

    /* pushfq */
    KTE_U8(0x9C);

    /* lock inc dword ptr [rip + disp32]  -> hdr.in_flight (+0x04), 7 bytes */
    KTE_U8(0xF0); KTE_U8(0xFF); KTE_U8(0x05);
    KTE_I32(KTE_DISP(0x04, pos + 4u));

    /* cmp dword ptr [rip + disp32], 0    -> hdr.enabled (+0x00), 7 bytes (imm8 follows disp32!) */
    KTE_U8(0x83); KTE_U8(0x3D);
    KTE_I32(KTE_DISP(0x00, pos + 5u));
    KTE_U8(0x00);

    /* je .L_bypass (rel8 patched below) */
    KTE_U8(0x74);
    uint32_t je_rel8_pos = pos;
    KTE_U8(0x00);

    /* Save caller-saved regs + rbp (10 pushes = 80 bytes; + rflags = 88 bytes = 0x58 to caller_rip) */
    KTE_U8(0x55);             /* push rbp */
    KTE_U8(0x50);             /* push rax */
    KTE_U8(0x41); KTE_U8(0x51); /* push r9 */
    KTE_U8(0x41); KTE_U8(0x50); /* push r8 */
    KTE_U8(0x51);             /* push rcx */
    KTE_U8(0x52);             /* push rdx */
    KTE_U8(0x56);             /* push rsi */
    KTE_U8(0x57);             /* push rdi */
    KTE_U8(0x41); KTE_U8(0x52); /* push r10 */
    KTE_U8(0x41); KTE_U8(0x53); /* push r11 */

    /* lea rdi, [rip + disp32]            -> &hdr (+0x00), 7 bytes */
    KTE_U8(0x48); KTE_U8(0x8D); KTE_U8(0x3D);
    KTE_I32(KTE_DISP(0x00, pos + 4u));

    /* mov rsi, rsp                       -> frame ptr, 3 bytes */
    KTE_U8(0x48); KTE_U8(0x89); KTE_U8(0xE6);

    /* call qword ptr [rip + disp32]      -> hdr.recorder_fn (+0x28), 6 bytes */
    KTE_U8(0xFF); KTE_U8(0x15);
    KTE_I32(KTE_DISP(0x28, pos + 4u));

    /* Restore saved regs in reverse order */
    KTE_U8(0x41); KTE_U8(0x5B); /* pop r11 */
    KTE_U8(0x41); KTE_U8(0x5A); /* pop r10 */
    KTE_U8(0x5F);             /* pop rdi */
    KTE_U8(0x5E);             /* pop rsi */
    KTE_U8(0x5A);             /* pop rdx */
    KTE_U8(0x59);             /* pop rcx */
    KTE_U8(0x41); KTE_U8(0x58); /* pop r8 */
    KTE_U8(0x41); KTE_U8(0x59); /* pop r9 */
    KTE_U8(0x58);             /* pop rax */
    KTE_U8(0x5D);             /* pop rbp */

    /* .L_bypass: patch je rel8 */
    uint32_t bypass_delta = pos - (je_rel8_pos + 1u);
    if (bypass_delta > 127u) {
        return 0;
    }
    code_buf[je_rel8_pos] = (uint8_t)bypass_delta;

    /* lock dec dword ptr [rip + disp32]  -> hdr.in_flight (+0x04), 7 bytes */
    KTE_U8(0xF0); KTE_U8(0xFF); KTE_U8(0x0D);
    KTE_I32(KTE_DISP(0x04, pos + 4u));

    /* popfq */
    KTE_U8(0x9D);

    /* Stolen prologue instructions */
    KTE_CHECK(stolen_len + 6u);
    for (uint32_t i = 0; i < stolen_len; i++) {
        code_buf[pos++] = stolen_bytes[i];
    }

    /* jmp qword ptr [rip + disp32]       -> hdr.resume_addr (+0x18), 6 bytes */
    KTE_U8(0xFF); KTE_U8(0x25);
    KTE_I32(KTE_DISP(0x18, pos + 4u));

#undef KTE_DISP
#undef KTE_I32
#undef KTE_U8
#undef KTE_CHECK

    return pos;
}

#endif
