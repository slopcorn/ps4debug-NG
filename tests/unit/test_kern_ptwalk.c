// SPDX-License-Identifier: GPL-3.0-only
//
// Host-side tests for kernel page-table walk, safe range validation, and DMAP resolution.

#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include "kern_ptwalk_logic.h"

static int failures;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        failures++; \
    } \
} while (0)

#define FAKE_DMAP  0xFFFF880000000000ULL
#define FAKE_CR3   0x0000000000001000ULL
#define FAKE_MEMSZ 0x10000u

struct fake_pt_mem {
    uint8_t phys[FAKE_MEMSZ];
};

static void put64(struct fake_pt_mem *m, uint64_t pa, uint64_t val) {
    memcpy(m->phys + pa, &val, sizeof(val));
}

static uint64_t fake_read64(void *ctx, uint64_t kaddr) {
    struct fake_pt_mem *m = (struct fake_pt_mem *)ctx;
    if (kaddr < FAKE_DMAP) return 0;
    uint64_t pa = kaddr - FAKE_DMAP;
    if (pa + 8 > FAKE_MEMSZ) return 0;
    uint64_t v = 0;
    memcpy(&v, m->phys + pa, sizeof(v));
    return v;
}

struct high_pt_mem {
    uint64_t dmap;
    uint64_t cr3_phys;
    uint64_t pdpt_phys;
    uint64_t pd_phys;
    uint8_t pml4[0x1000];
    uint8_t pdpt[0x1000];
    uint8_t pd[0x1000];
};

static uint64_t high_read64(void *ctx, uint64_t kaddr) {
    struct high_pt_mem *m = (struct high_pt_mem *)ctx;
    if (kaddr < m->dmap) return 0;
    uint64_t pa = kaddr - m->dmap;
    const uint8_t *page = NULL;
    uint64_t off = pa & 0xFFFULL;
    uint64_t base = pa & ~0xFFFULL;
    if (base == m->cr3_phys)       page = m->pml4;
    else if (base == m->pdpt_phys) page = m->pdpt;
    else if (base == m->pd_phys)   page = m->pd;
    else return 0;
    if (off + 8 > 0x1000) return 0;
    uint64_t v = 0;
    memcpy(&v, page + off, sizeof(v));
    return v;
}

static void setup_tables(struct fake_pt_mem *m) {
    memset(m, 0, sizeof(*m));

    // PML4 at 0x1000
    //   Entry for 0xFFFFFFFF80000000 (pml4 idx 511) -> PDPT at 0x2000
    //   Entry for FAKE_DMAP 0xFFFF880000000000 (pml4 idx 272) -> PDPT at 0x5000
    put64(m, 0x1000 + 511 * 8, 0x2000 | KPTW_PTE_PRESENT);
    put64(m, 0x1000 + 272 * 8, 0x5000 | KPTW_PTE_PRESENT);

    // PDPT at 0x2000: idx 510 (0xFFFFFFFF80000000) -> PD at 0x3000
    put64(m, 0x2000 + 510 * 8, 0x3000 | KPTW_PTE_PRESENT);

    // PD at 0x3000:
    //   idx 0 -> PT at 0x4000 (4K pages for 0xFFFFFFFF80000000 .. +2M)
    //   idx 1 -> 2M large page at phys 0x00400000 (0xFFFFFFFF80200000 .. +2M)
    //   idx 2 -> UNMAPPED hole (0xFFFFFFFF80400000 .. +2M)
    put64(m, 0x3000 + 0 * 8, 0x4000 | KPTW_PTE_PRESENT);
    put64(m, 0x3000 + 1 * 8, 0x00400000ULL | KPTW_PTE_PRESENT | KPTW_PTE_PS);

    // PT at 0x4000: map 4K pages idx 0 and idx 1; leave idx 2 unmapped.
    put64(m, 0x4000 + 0 * 8, 0x00100000ULL | KPTW_PTE_PRESENT);
    put64(m, 0x4000 + 1 * 8, 0x00101000ULL | KPTW_PTE_PRESENT);

    // DMAP PDPT at 0x5000: map 1G huge page at idx 0 (phys 0 .. 1G), leave idx 1 unmapped.
    put64(m, 0x5000 + 0 * 8, 0x00000000ULL | KPTW_PTE_PRESENT | KPTW_PTE_PS);
}

int main(void) {
    struct fake_pt_mem mem;
    setup_tables(&mem);

    // Canonical kernel address checks
    CHECK(kptw_is_canonical_kern(0xFFFFFFFF80000000ULL));
    CHECK(kptw_is_canonical_kern(0xFFFF800000000000ULL));
    CHECK(!kptw_is_canonical_kern(0x00007FFFFFFFFFFFULL));
    CHECK(!kptw_is_canonical_kern(0x0000000000400000ULL));
    CHECK(kptw_check_canonical_kern_range(0xFFFFFFFFFFFFFFF0ULL, 0x20) != 0); // wrap-around

    // 4K page probe
    uint64_t phys = 0, pgsz = 0, pte = 0;
    int lvl = -1;
    CHECK(kptw_probe_va(fake_read64, &mem, FAKE_DMAP, FAKE_CR3,
                        0xFFFFFFFF80000123ULL, &phys, &lvl, &pgsz, &pte) == 0);
    CHECK(phys == 0x00100123ULL);
    CHECK(lvl == 3);
    CHECK(pgsz == 0x1000ULL);
    CHECK((pte & KPTW_PTE_PRESENT) != 0);

    // 2M large page probe
    CHECK(kptw_probe_va(fake_read64, &mem, FAKE_DMAP, FAKE_CR3,
                        0xFFFFFFFF80234567ULL, &phys, &lvl, &pgsz, &pte) == 0);
    CHECK(phys == 0x00434567ULL);
    CHECK(lvl == 2);
    CHECK(pgsz == 0x200000ULL);

    // 1G huge page probe (DMAP)
    CHECK(kptw_probe_va(fake_read64, &mem, FAKE_DMAP, FAKE_CR3,
                        FAKE_DMAP + 0x12345678ULL, &phys, &lvl, &pgsz, &pte) == 0);
    CHECK(phys == 0x12345678ULL);
    CHECK(lvl == 1);
    CHECK(pgsz == 0x40000000ULL);

    // Range validation across 2 mapped 4K pages succeeds
    CHECK(kptw_check_kern_range(fake_read64, &mem, FAKE_DMAP, FAKE_CR3,
                                0xFFFFFFFF80000800ULL, 0x1000) == 0);
    // Crossing into unmapped 3rd 4K page fails
    CHECK(kptw_check_kern_range(fake_read64, &mem, FAKE_DMAP, FAKE_CR3,
                                0xFFFFFFFF80000800ULL, 0x2000) != 0);
    // Entire 2M page succeeds
    CHECK(kptw_check_kern_range(fake_read64, &mem, FAKE_DMAP, FAKE_CR3,
                                0xFFFFFFFF80200000ULL, 0x200000) == 0);
    // 2M page + 1 byte into unmapped hole fails
    CHECK(kptw_check_kern_range(fake_read64, &mem, FAKE_DMAP, FAKE_CR3,
                                0xFFFFFFFF80200000ULL, 0x200001) != 0);

    // DMAP physical range resolution
    uint64_t kva = 0;
    CHECK(kptw_phys_to_dmap_range(fake_read64, &mem, FAKE_DMAP, FAKE_CR3,
                                  0x00100000ULL, 0x4000, &kva) == 0);
    CHECK(kva == FAKE_DMAP + 0x00100000ULL);

    // Physical address in unmapped DMAP region (>1G) rejected
    CHECK(kptw_phys_to_dmap_range(fake_read64, &mem, FAKE_DMAP, FAKE_CR3,
                                  0x40000000ULL, 0x1000, &kva) != 0);
    // Physical address overflow / above KPTW_PHYS_BOUND rejected
    CHECK(kptw_phys_to_dmap_range(fake_read64, &mem, FAKE_DMAP, FAKE_CR3,
                                  KPTW_PHYS_BOUND, 0x1000, &kva) != 0);
    CHECK(kptw_phys_to_dmap_range(fake_read64, &mem, FAKE_DMAP, FAKE_CR3,
                                  0xFFFFFFFFFFFFF000ULL, 0x2000, &kva) != 0);

    // Regression: PS4-style 4 GiB-aligned randomized DMAP (non-512 GiB aligned)
    // whose PDPT/PD page tables reside in high RAM above 4 GiB (> 0x100000000).
    {
        const uint64_t rand_dmap = 0xFFFFB8E800000000ULL;
        const uint64_t high_base = 0x0000000180000000ULL; // 6 GiB physical
        struct high_pt_mem hm;
        memset(&hm, 0, sizeof(hm));
        hm.dmap      = rand_dmap;
        hm.cr3_phys  = 0x0000000000001000ULL;
        hm.pdpt_phys = high_base + 0x2000ULL;
        hm.pd_phys   = high_base + 0x3000ULL;

        uint64_t target_phys = 0x0000000016584000ULL;
        uint64_t target_va = rand_dmap + target_phys;
        uint64_t pml4_i = (target_va >> 39) & 0x1FFULL;
        uint64_t pdpt_i = (target_va >> 30) & 0x1FFULL;
        uint64_t pd_i   = (target_va >> 21) & 0x1FFULL;
        CHECK(pdpt_i != 0); // confirm non-512 GiB aligned DMAP

        uint64_t pml4_e = hm.pdpt_phys | KPTW_PTE_PRESENT;
        uint64_t pdpt_e = hm.pd_phys   | KPTW_PTE_PRESENT;
        uint64_t pd_e   = (target_phys & ~0x1FFFFFULL) | KPTW_PTE_PRESENT | KPTW_PTE_PS;
        memcpy(hm.pml4 + pml4_i * 8, &pml4_e, 8);
        memcpy(hm.pdpt + pdpt_i * 8, &pdpt_e, 8);
        memcpy(hm.pd   + pd_i   * 8, &pd_e,   8);

        uint64_t high_kva = 0;
        CHECK(kptw_phys_to_dmap_range(high_read64, &hm, rand_dmap, hm.cr3_phys,
                                      target_phys, 16, &high_kva) == 0);
        CHECK(high_kva == rand_dmap + target_phys);

        // Table at/above KPTW_SAFE_TABLE_BOUND (16 GiB) must still be rejected.
        hm.pdpt_phys = KPTW_SAFE_TABLE_BOUND;
        pml4_e = hm.pdpt_phys | KPTW_PTE_PRESENT;
        memcpy(hm.pml4 + pml4_i * 8, &pml4_e, 8);
        CHECK(kptw_phys_to_dmap_range(high_read64, &hm, rand_dmap, hm.cr3_phys,
                                      target_phys, 16, &high_kva) != 0);
    }

    if (failures) {
        fprintf(stderr, "%d test(s) failed\n", failures);
        return 1;
    }
    printf("test_kern_ptwalk: all tests passed\n");
    return 0;
}
