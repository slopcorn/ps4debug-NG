// SPDX-License-Identifier: GPL-3.0-only
//
// Kernel-side non-blocking function entry tracer.
// Uses a fixed 16 KiB RWX trampoline pool (kmem_alloc), atomic 16-byte
// cmpxchg16b prologue patching, and a 512 KiB lock-free MPSC ring buffer.

#include "ktrace.h"

#define KTRACE_TEXT_WINDOW_SIZE 0x2000000ULL

extern void ktrace_record_asm(struct ktrace_slot_hdr *hdr, const void *frame);
extern int ktrace_atomic_patch16_asm(void *addr,
                                     const uint8_t *expected16,
                                     const uint8_t *desired16);
extern uint64_t ktrace_rdtsc_asm(void);

struct ktrace_slot_meta {
    uint32_t state;
    uint32_t stolen_len;
    uint64_t target_addr;
    uint64_t tramp_addr;
    uint64_t retire_tsc;
    uint8_t  orig16[KTRACE_ATOMIC_BYTES];
    uint8_t  patch16[KTRACE_ATOMIC_BYTES];
};

static volatile int g_mgmt_lock = 0;
static uint8_t *g_tramp_pool = NULL;
static struct ktrace_ring g_ring;
static struct ktrace_slot_meta g_slots[KTRACE_MAX_SLOTS];

static inline void ktrace_lock(void) {
    while (__atomic_test_and_set(&g_mgmt_lock, __ATOMIC_ACQUIRE)) {
        __asm__ volatile ("pause" ::: "memory");
    }
}

static inline void ktrace_unlock(void) {
    __atomic_clear(&g_mgmt_lock, __ATOMIC_RELEASE);
}

static inline void ktrace_copy_bytes(uint8_t *dst, const uint8_t *src, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) {
        dst[i] = src[i];
    }
}

static inline void ktrace_zero_bytes(uint8_t *dst, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) {
        dst[i] = 0;
    }
}

static inline struct ktrace_slot_hdr *ktrace_slot_hdr_at(uint32_t idx) {
    return (struct ktrace_slot_hdr *)(g_tramp_pool + ((uint64_t)idx * KTRACE_TRAMP_SLOT_SIZE));
}

/*
 * Lazily allocate the 16 KiB RWX trampoline pool and 512 KiB event ring buffer
 * without holding g_mgmt_lock (kmem_alloc / M_WAITOK may sleep).
 */
static int ktrace_ensure_init(void) {
    if (__atomic_load_n(&g_tramp_pool, __ATOMIC_ACQUIRE) &&
        __atomic_load_n(&g_ring.events, __ATOMIC_ACQUIRE)) {
        return 0;
    }

    uint8_t *new_pool = NULL;
    struct ktrace_event *new_events = NULL;

    if (!__atomic_load_n(&g_tramp_pool, __ATOMIC_ACQUIRE)) {
        if (!kernel_map || !*(struct vm_map **)kernel_map) {
            return 1;
        }
        new_pool = (uint8_t *)kmem_alloc(*(struct vm_map **)kernel_map, KTRACE_TRAMP_POOL_SIZE);
        if (!new_pool) {
            return 1;
        }
        ktrace_zero_bytes(new_pool, KTRACE_TRAMP_POOL_SIZE);
    }

    if (!__atomic_load_n(&g_ring.events, __ATOMIC_ACQUIRE)) {
        uint64_t ring_bytes = (uint64_t)KTRACE_RING_CAPACITY * sizeof(struct ktrace_event);
        new_events = (struct ktrace_event *)malloc(ring_bytes, M_TEMP, M_WAITOK | M_ZERO);
        if (!new_events) {
            return 1;
        }
    }

    struct ktrace_event *discard_events = NULL;

    ktrace_lock();
    if (!g_tramp_pool && new_pool) {
        __atomic_store_n(&g_tramp_pool, new_pool, __ATOMIC_RELEASE);
    }
    if (!g_ring.events && new_events) {
        g_ring.write_seq = 0;
        g_ring.mask      = KTRACE_RING_MASK;
        g_ring.capacity  = KTRACE_RING_CAPACITY;
        g_ring.read_seq  = 1;
        g_ring.dropped   = 0;
        __atomic_store_n(&g_ring.events, new_events, __ATOMIC_RELEASE);
    } else if (new_events) {
        discard_events = new_events;
    }
    ktrace_unlock();

    if (discard_events) {
        free(discard_events, M_TEMP);
    }

    return (g_tramp_pool && g_ring.events) ? 0 : 1;
}

static int ktrace_alloc_slot_locked(void) {
    /* Prefer never-used FREE slots first. */
    for (uint32_t i = 0; i < KTRACE_MAX_SLOTS; i++) {
        if (g_slots[i].state == KTRACE_SLOT_FREE) {
            return (int)i;
        }
    }

    /* Fall back to the oldest RETIRED slot past in_flight==0 and grace period. */
    uint64_t now = ktrace_rdtsc_asm();
    int best = -1;
    uint64_t best_age = 0;
    for (uint32_t i = 0; i < KTRACE_MAX_SLOTS; i++) {
        if (g_slots[i].state != KTRACE_SLOT_RETIRED) {
            continue;
        }
        struct ktrace_slot_hdr *hdr = ktrace_slot_hdr_at(i);
        if (__atomic_load_n(&hdr->in_flight, __ATOMIC_ACQUIRE) != 0) {
            continue;
        }
        uint64_t age = now - g_slots[i].retire_tsc;
        if (age < KTRACE_RETIRE_GRACE_TSC) {
            continue;
        }
        if (best < 0 || age > best_age) {
            best = (int)i;
            best_age = age;
        }
    }
    return best;
}

int sys_kern_trace_add_handle(struct sys_kern_trace_add_args *args, uint64_t trap_fatal_site) {
    if (!args) {
        return 1;
    }

    args->err_code   = KTRACE_OK;
    args->hook_id    = 0;
    args->tramp_addr = 0;

    uint64_t target = args->target_addr;
    uint32_t stolen_len = args->stolen_len;

    if ((target & 0xFULL) != 0) {
        args->err_code = KTRACE_ERR_UNALIGNED;
        return 1;
    }
    if (stolen_len < KTRACE_PATCH_BYTES || stolen_len > KTRACE_MAX_STOLEN) {
        args->err_code = KTRACE_ERR_STOLEN_OVERFLOW;
        return 1;
    }

    /* Copy userland orig_bytes onto kernel stack before acquiring spinlock. */
    uint8_t orig_copy[KTRACE_MAX_STOLEN];
    ktrace_copy_bytes(orig_copy, args->orig_bytes, stolen_len);

    uint64_t kbase = get_kbase();
    if (!kbase ||
        target < kbase + 0x1000ULL ||
        target + stolen_len > kbase + KTRACE_TEXT_WINDOW_SIZE) {
        args->err_code = KTRACE_ERR_INVALID_ADDR;
        return 1;
    }

    /* Deny hooking over active trap_fatal hook site. */
    if (trap_fatal_site &&
        !(target + stolen_len <= trap_fatal_site || target >= trap_fatal_site + 16ULL)) {
        args->err_code = KTRACE_ERR_DENIED_ADDR;
        return 1;
    }

    if (ktrace_ensure_init() != 0) {
        args->err_code = KTRACE_ERR_NO_MEM;
        return 1;
    }

    /* Deny hooking our own trampoline pool. */
    uint64_t pool_lo = (uint64_t)g_tramp_pool;
    uint64_t pool_hi = pool_lo + KTRACE_TRAMP_POOL_SIZE;
    if (target >= pool_lo && target < pool_hi) {
        args->err_code = KTRACE_ERR_DENIED_ADDR;
        return 1;
    }

    ktrace_lock();

    /* Reject duplicates or overlapping active hooks. */
    for (uint32_t i = 0; i < KTRACE_MAX_SLOTS; i++) {
        if (g_slots[i].state != KTRACE_SLOT_ACTIVE) {
            continue;
        }
        uint64_t s_lo = g_slots[i].target_addr;
        uint64_t s_hi = s_lo + g_slots[i].stolen_len;
        if (!(target + stolen_len <= s_lo || target >= s_hi)) {
            ktrace_unlock();
            args->err_code = KTRACE_ERR_DUPLICATE;
            return 1;
        }
    }

    int idx = ktrace_alloc_slot_locked();
    if (idx < 0) {
        ktrace_unlock();
        args->err_code = KTRACE_ERR_NO_SLOTS;
        return 1;
    }

    struct ktrace_slot_hdr *hdr = ktrace_slot_hdr_at((uint32_t)idx);
    uint8_t *code_buf = ((uint8_t *)hdr) + KTRACE_TRAMP_CODE_OFF;
    uint64_t tramp_entry = (uint64_t)code_buf;

    ktrace_zero_bytes((uint8_t *)hdr, KTRACE_TRAMP_SLOT_SIZE);

    hdr->enabled     = 1u;
    hdr->in_flight   = 0u;
    hdr->hook_id     = (uint32_t)idx + 1u;
    hdr->stolen_len  = stolen_len;
    hdr->target_addr = target;
    hdr->resume_addr = target + stolen_len;
    hdr->hit_count   = 0ULL;
    hdr->recorder_fn = (uint64_t)ktrace_record_asm;
    hdr->ring_ptr    = (uint64_t)&g_ring;
    hdr->flags       = 0ULL;

    uint32_t emitted = ktrace_emit_trampoline(orig_copy, stolen_len,
                                              code_buf, KTRACE_TRAMP_CODE_CAP);
    if (emitted == 0) {
        ktrace_unlock();
        args->err_code = KTRACE_ERR_DECODE_FAIL;
        return 1;
    }

    uint8_t patch16[KTRACE_ATOMIC_BYTES];
    ktrace_build_patch16(orig_copy, stolen_len, tramp_entry, patch16);

    /* Ensure trampoline header & code are globally visible before patching entry. */
    __atomic_thread_fence(__ATOMIC_SEQ_CST);

    if (!ktrace_atomic_patch16_asm((void *)target, orig_copy, patch16)) {
        hdr->enabled = 0u;
        ktrace_unlock();
        args->err_code = KTRACE_ERR_PATCH_RACE;
        return 1;
    }

    struct ktrace_slot_meta *meta = &g_slots[idx];
    meta->state       = KTRACE_SLOT_ACTIVE;
    meta->stolen_len  = stolen_len;
    meta->target_addr = target;
    meta->tramp_addr  = tramp_entry;
    meta->retire_tsc  = 0ULL;
    ktrace_copy_bytes(meta->orig16, orig_copy, KTRACE_ATOMIC_BYTES);
    ktrace_copy_bytes(meta->patch16, patch16, KTRACE_ATOMIC_BYTES);

    ktrace_unlock();

    args->hook_id    = (uint32_t)idx + 1u;
    args->tramp_addr = tramp_entry;
    args->err_code   = KTRACE_OK;
    return 0;
}

static int ktrace_uninstall_slot_locked(uint32_t idx) {
    struct ktrace_slot_meta *meta = &g_slots[idx];
    if (meta->state != KTRACE_SLOT_ACTIVE) {
        return 1;
    }

    struct ktrace_slot_hdr *hdr = ktrace_slot_hdr_at(idx);
    __atomic_store_n(&hdr->enabled, 0u, __ATOMIC_RELEASE);

    /* Atomically restore original 16 bytes at function entry. */
    int ok = ktrace_atomic_patch16_asm((void *)meta->target_addr, meta->patch16, meta->orig16);
    meta->state      = KTRACE_SLOT_RETIRED;
    meta->retire_tsc = ktrace_rdtsc_asm();

    /* Bounded drain wait for in-flight threads; slot stays RETIRED regardless. */
    for (uint32_t spins = 0; spins < 10000u; spins++) {
        if (__atomic_load_n(&hdr->in_flight, __ATOMIC_ACQUIRE) == 0) {
            break;
        }
        __asm__ volatile ("pause" ::: "memory");
    }

    return ok ? 0 : 1;
}

int sys_kern_trace_del_handle(struct sys_kern_trace_del_args *args) {
    if (!args) {
        return 1;
    }
    args->err_code = KTRACE_OK;

    if (!g_tramp_pool) {
        if (args->hook_id == 0) {
            return 0;
        }
        args->err_code = KTRACE_ERR_NOT_FOUND;
        return 1;
    }

    ktrace_lock();
    int r = 0;
    if (args->hook_id == 0) {
        for (uint32_t i = 0; i < KTRACE_MAX_SLOTS; i++) {
            if (g_slots[i].state == KTRACE_SLOT_ACTIVE) {
                (void)ktrace_uninstall_slot_locked(i);
            }
        }
    } else if (args->hook_id > KTRACE_MAX_SLOTS) {
        args->err_code = KTRACE_ERR_NOT_FOUND;
        r = 1;
    } else {
        uint32_t idx = args->hook_id - 1u;
        if (g_slots[idx].state != KTRACE_SLOT_ACTIVE) {
            args->err_code = KTRACE_ERR_NOT_FOUND;
            r = 1;
        } else if (ktrace_uninstall_slot_locked(idx) != 0) {
            args->err_code = KTRACE_ERR_PATCH_RACE;
            r = 1;
        }
    }
    ktrace_unlock();
    return r;
}

int sys_kern_trace_list_handle(struct sys_kern_trace_list_args *args) {
    if (!args) {
        return 1;
    }
    args->count = 0;
    if (!g_tramp_pool) {
        return 0;
    }

    struct kern_trace_slot_info *user_out = args->entries;
    uint32_t max_entries = args->max_entries;
    uint32_t total = 0;

    /* Snapshot into small stack chunks so we never touch userland under spinlock. */
    struct kern_trace_slot_info chunk[16];
    uint32_t cursor = 0;

    while (cursor < KTRACE_MAX_SLOTS) {
        uint32_t n = 0;
        ktrace_lock();
        while (cursor < KTRACE_MAX_SLOTS && n < 16u) {
            uint32_t i = cursor++;
            if (g_slots[i].state == KTRACE_SLOT_FREE) {
                continue;
            }
            if (user_out) {
                if (total + n >= max_entries) {
                    cursor = KTRACE_MAX_SLOTS;
                    break;
                }
                struct ktrace_slot_hdr *hdr = ktrace_slot_hdr_at(i);
                chunk[n].hook_id     = i + 1u;
                chunk[n].state       = g_slots[i].state;
                chunk[n].stolen_len  = g_slots[i].stolen_len;
                chunk[n].in_flight   = __atomic_load_n(&hdr->in_flight, __ATOMIC_ACQUIRE);
                chunk[n].target_addr = g_slots[i].target_addr;
                chunk[n].tramp_addr  = g_slots[i].tramp_addr;
                chunk[n].hit_count   = __atomic_load_n(&hdr->hit_count, __ATOMIC_ACQUIRE);
            }
            n++;
        }
        ktrace_unlock();

        if (user_out && n > 0) {
            for (uint32_t j = 0; j < n; j++) {
                user_out[total + j] = chunk[j];
            }
        }
        total += n;
    }

    args->count = total;
    return 0;
}

int sys_kern_trace_read_handle(struct sys_kern_trace_read_args *args) {
    if (!args) {
        return 1;
    }

    args->count         = 0;
    args->ring_capacity = KTRACE_RING_CAPACITY;
    args->write_seq     = 0;
    args->dropped       = 0;

    if (!g_ring.events) {
        return 0;
    }

    struct ktrace_event *user_out = args->events;
    uint32_t want = args->max_events;
    if (want > KTRACE_MAX_READ_BATCH) {
        want = KTRACE_MAX_READ_BATCH;
    }

    uint64_t wseq = 0;
    uint64_t dropped = 0;
    uint32_t total = 0;

    /* Copy in 8-event (1 KiB) stack batches so we never allocate or touch userland under lock. */
    struct ktrace_event batch[8];
    if (want == 0) {
        ktrace_lock();
        (void)ktrace_ring_consume(&g_ring, NULL, 0, &wseq, &dropped);
        ktrace_unlock();
    } else {
        while (total < want) {
            uint32_t step = want - total;
            if (step > 8u) {
                step = 8u;
            }
            ktrace_lock();
            uint32_t got = ktrace_ring_consume(&g_ring, batch, step, &wseq, &dropped);
            ktrace_unlock();

            if (got == 0) {
                break;
            }
            if (user_out) {
                for (uint32_t j = 0; j < got; j++) {
                    user_out[total + j] = batch[j];
                }
            }
            total += got;
            if (got < step) {
                break;
            }
        }
    }

    args->count     = total;
    args->write_seq = wseq;
    args->dropped   = dropped;
    return 0;
}

int sys_kern_trace_clear_handle(void) {
    if (!g_ring.events) {
        return 0;
    }
    ktrace_lock();
    ktrace_ring_clear(&g_ring);
    ktrace_unlock();
    return 0;
}
