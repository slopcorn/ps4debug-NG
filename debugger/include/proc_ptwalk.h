// SPDX-License-Identifier: GPL-3.0-only


#pragma once
#include <stdint.h>

int ptw_discover(void);

uint64_t proc_ptwalk_dmap_base(void);

int proc_ptwalk_leaf_addr(uint32_t pid, uint64_t va, uint64_t *out_pte_kaddr,
                          uint64_t *out_pte_val, int *out_level);

int proc_ptwalk_span_resolve(uint32_t pid, uint64_t span2m, int *out_huge,
                             uint64_t *out_phys_base, uint64_t *out_leaf_pt_kaddr,
                             uint64_t *out_pte);

int proc_ptwalk_probe(uint32_t pid, uint64_t va, uint64_t *out_phys,
                      int *out_level, uint64_t *out_pagesize, uint64_t *out_pte);

int kern_ptwalk_probe(uint64_t va, uint64_t *out_phys,
                      int *out_level, uint64_t *out_pagesize, uint64_t *out_pte);

// Returns: 0 = range mapped, 1 = unmapped/invalid, -1 = page-table discovery unavailable.
int kern_ptwalk_check_range(uint64_t va, uint64_t len);

// Resolves physical RAM [phys, phys + len) into a verified DMAP kernel address.
// Returns 0 on success, non-zero on error/unmapped.
int kern_ptwalk_phys_to_dmap(uint64_t phys, uint64_t len, uint64_t *out_kva);
