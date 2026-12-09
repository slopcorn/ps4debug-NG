// SPDX-License-Identifier: GPL-3.0-only

#ifndef _KERN_PTWALK_LOGIC_H
#define _KERN_PTWALK_LOGIC_H

#include <stdint.h>

#define KPTW_PTE_PRESENT      0x1ULL
#define KPTW_PTE_PS           0x80ULL
#define KPTW_PHYS_MASK        0x000FFFFFFFFFF000ULL
#define KPTW_PHYS_BOUND       0x1000000000ULL
// PS4 has 8 GiB RAM (with PCI/MMIO hole below 4 GiB), so page-table pages frequently live above 4 GiB.
#define KPTW_SAFE_TABLE_BOUND 0x400000000ULL
#define KPTW_CANON_KERN       0x1FFFFULL

typedef uint64_t (*kptw_read64_fn)(void *ctx, uint64_t kaddr);

static inline int kptw_is_canonical_kern(uint64_t va) {
    return (va >> 47) == KPTW_CANON_KERN;
}

static inline int kptw_check_canonical_kern_range(uint64_t va, uint64_t len) {
    if (len == 0) {
        return kptw_is_canonical_kern(va) ? 0 : 1;
    }
    uint64_t last = va + (len - 1ULL);
    if (last < va) {
        return 1;
    }
    return (kptw_is_canonical_kern(va) && kptw_is_canonical_kern(last)) ? 0 : 1;
}

static inline int kptw_walk_leaf(kptw_read64_fn read64, void *ctx,
                                 uint64_t dmap, uint64_t cr3, uint64_t va,
                                 uint64_t *out_e, int *out_level) {
    uint64_t table = cr3 & KPTW_PHYS_MASK;
    for (int level = 0; level < 4; level++) {
        if (table >= KPTW_SAFE_TABLE_BOUND) {
            if (out_e) *out_e = 0;
            if (out_level) *out_level = level;
            return 1;
        }
        uint64_t idx = (va >> (39 - level * 9)) & 0x1FFULL;
        uint64_t e = read64(ctx, dmap + table + idx * 8ULL);
        if (!(e & KPTW_PTE_PRESENT)) {
            if (out_e) *out_e = e;
            if (out_level) *out_level = level;
            return 1;
        }
        if (level == 3) {
            if (out_e) *out_e = e;
            if (out_level) *out_level = 3;
            return 0;
        }
        if ((level == 1 || level == 2) && (e & KPTW_PTE_PS)) {
            if (out_e) *out_e = e;
            if (out_level) *out_level = level;
            return 0;
        }
        table = e & KPTW_PHYS_MASK;
    }
    if (out_e) *out_e = 0;
    if (out_level) *out_level = -1;
    return 1;
}

static inline int kptw_probe_va(kptw_read64_fn read64, void *ctx,
                                uint64_t dmap, uint64_t cr3, uint64_t va,
                                uint64_t *out_phys, int *out_level,
                                uint64_t *out_pagesize, uint64_t *out_pte) {
    if (!dmap || !cr3) {
        return 1;
    }
    uint64_t e = 0;
    int lvl = -1;
    if (kptw_walk_leaf(read64, ctx, dmap, cr3, va, &e, &lvl) != 0) {
        return 1;
    }
    if (!(e & KPTW_PTE_PRESENT)) {
        return 1;
    }

    uint64_t page_size = (lvl == 3) ? 0x1000ULL
                       : (lvl == 2) ? 0x200000ULL
                       : (lvl == 1) ? 0x40000000ULL : 0;
    if (!page_size) {
        return 1;
    }

    uint64_t page_mask = page_size - 1ULL;
    if (out_phys)     *out_phys     = ((e & KPTW_PHYS_MASK) & ~page_mask) + (va & page_mask);
    if (out_level)    *out_level    = lvl;
    if (out_pagesize) *out_pagesize = page_size;
    if (out_pte)      *out_pte      = e;
    return 0;
}

// Verify every page in [va, va + len) is canonical kernel space and mapped (PTE_PRESENT).
static inline int kptw_check_kern_range(kptw_read64_fn read64, void *ctx,
                                        uint64_t dmap, uint64_t cr3,
                                        uint64_t va, uint64_t len) {
    if (kptw_check_canonical_kern_range(va, len) != 0) {
        return 1;
    }
    if (len == 0) {
        return 0;
    }
    if (!dmap || !cr3) {
        return 1;
    }

    uint64_t cur = va;
    uint64_t rem = len;
    while (rem > 0) {
        uint64_t pagesize = 0;
        if (kptw_probe_va(read64, ctx, dmap, cr3, cur, NULL, NULL, &pagesize, NULL) != 0) {
            return 1;
        }
        uint64_t step = pagesize - (cur & (pagesize - 1ULL));
        if (step >= rem) {
            break;
        }
        cur += step;
        rem -= step;
    }
    return 0;
}

// Translate physical RAM range [phys, phys + len) to a DMAP KVA after checking DMAP PTEs.
static inline int kptw_phys_to_dmap_range(kptw_read64_fn read64, void *ctx,
                                          uint64_t dmap, uint64_t cr3,
                                          uint64_t phys, uint64_t len,
                                          uint64_t *out_kva) {
    if (!dmap || !cr3 || !kptw_is_canonical_kern(dmap)) {
        return 1;
    }
    if (phys >= KPTW_PHYS_BOUND) {
        return 1;
    }
    if (len > 0) {
        uint64_t last = phys + (len - 1ULL);
        if (last < phys || last >= KPTW_PHYS_BOUND) {
            return 1;
        }
    }

    uint64_t kva = dmap + phys;
    if (kva < dmap) {
        return 1;
    }
    if (kptw_check_kern_range(read64, ctx, dmap, cr3, kva, len) != 0) {
        return 1;
    }
    if (out_kva) {
        *out_kva = kva;
    }
    return 0;
}

#endif
