// SPDX-License-Identifier: GPL-3.0-only
//
// Host-side tests for shared Zydis disasm_util.h (RIP-relative + relative CALL/Jcc xrefs)
// and AOB scanning over kernel-like buffers.

#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include "Zydis.h"
#include "disasm_util.h"
#include "aob_scan.h"

static int failures;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        failures++; \
    } \
} while (0)

struct mem_src {
    uint64_t base;
    const uint8_t *buf;
    uint32_t len;
    uint32_t valid_len;
};

static int mem_read_cb(void *ctx, uint64_t addr, void *out, uint32_t len) {
    struct mem_src *s = (struct mem_src *)ctx;
    if (addr < s->base || addr - s->base + len > s->valid_len) {
        return 1;
    }
    memcpy(out, s->buf + (addr - s->base), len);
    return 0;
}

struct xref_rec {
    uint64_t insn_addr;
    uint64_t target;
};

struct xref_collect {
    struct xref_rec recs[16];
    uint32_t count;
};

static void collect_xrefs_cb(uint64_t addr,
                             const ZydisDecodedInstruction *insn,
                             const ZydisDecodedOperand *operands,
                             void *ctx_) {
    struct xref_collect *c = (struct xref_collect *)ctx_;
    uint64_t target = 0;
    if (disasm_resolve_xref_target(addr, insn, operands, 1, &target) && c->count < 16) {
        c->recs[c->count].insn_addr = addr;
        c->recs[c->count].target = target;
        c->count++;
    }
}

static void aob_fill_cb(void *ctx, uint64_t off, uint8_t *buf, uint32_t len) {
    struct mem_src *s = (struct mem_src *)ctx;
    if (off >= s->len) return;
    uint32_t avail = s->len - (uint32_t)off;
    uint32_t n = len < avail ? len : avail;
    memcpy(buf, s->buf + off, n);
}

int main(void) {
    // Hand-assembled x86-64 snippet at kbase 0xFFFFFFFF80001000:
    //   +0x00: 55                         push rbp
    //   +0x01: 48 89 E5                   mov rbp, rsp
    //   +0x04: 48 8D 05 34 12 00 00       lea rax, [rip + 0x1234]  -> target = 0xFFFFFFFF8000223F
    //   +0x0B: E8 F0 00 00 00             call +0xF0               -> target = 0xFFFFFFFF80001100
    //   +0x10: 75 0E                      jne +0x0E                -> target = 0xFFFFFFFF80001020
    //   +0x12: 5D                         pop rbp
    //   +0x13: C3                         ret
    static const uint8_t code[] = {
        0x55,
        0x48, 0x89, 0xE5,
        0x48, 0x8D, 0x05, 0x34, 0x12, 0x00, 0x00,
        0xE8, 0xF0, 0x00, 0x00, 0x00,
        0x75, 0x0E,
        0x5D,
        0xC3
    };

    uint64_t kaddr = 0xFFFFFFFF80001000ULL;
    struct mem_src src = { kaddr, code, (uint32_t)sizeof(code), (uint32_t)sizeof(code) };

    uint8_t chunk[64];
    struct xref_collect xc;
    memset(&xc, 0, sizeof(xc));

    uint64_t insn_count = disasm_iterate_buf(kaddr, sizeof(code), 100,
                                             chunk, sizeof(chunk),
                                             mem_read_cb, &src,
                                             collect_xrefs_cb, &xc);
    CHECK(insn_count == 7);
    CHECK(xc.count == 3);
    CHECK(xc.recs[0].insn_addr == kaddr + 0x04 && xc.recs[0].target == 0xFFFFFFFF8000223FULL);
    CHECK(xc.recs[1].insn_addr == kaddr + 0x0B && xc.recs[1].target == 0xFFFFFFFF80001100ULL);
    CHECK(xc.recs[2].insn_addr == kaddr + 0x10 && xc.recs[2].target == 0xFFFFFFFF80001020ULL);

    // Read failure stops iteration cleanly
    src.valid_len = 0;
    memset(&xc, 0, sizeof(xc));
    insn_count = disasm_iterate_buf(kaddr, sizeof(code), 100,
                                    chunk, sizeof(chunk),
                                    mem_read_cb, &src,
                                    collect_xrefs_cb, &xc);
    CHECK(insn_count == 0);
    CHECK(xc.count == 0);

    // AOB scan with wildcard across chunk boundary
    src.valid_len = (uint32_t)sizeof(code);
    static const uint8_t pat_bytes[] = { 0x48, 0x8D, 0x05, 0x00, 0x12, 0x00, 0x00 };
    static const uint8_t pat_mask[]  = { 1,    1,    1,    0,    1,    1,    1    };

    struct aob_pat pat = { pat_bytes, pat_mask, sizeof(pat_bytes), 1, 0x48 };
    uint32_t bidx[1] = { 0 }, widx[1] = { 0 };
    struct aob_dispatch disp;
    aob_build_dispatch(&pat, 1, &disp, bidx, widx);

    uint8_t readBuf[32];
    uint64_t addrs[2] = { 0, 0 };
    uint32_t counts[1] = { 0 };
    uint8_t done[1] = { 0 };
    uint32_t slot_off[1] = { 0 };

    struct aob_worker w;
    memset(&w, 0, sizeof(w));
    w.pats = &pat;
    w.pat_count = 1;
    w.disp = &disp;
    w.base_addr = kaddr;
    w.length = sizeof(code);
    w.max_plen = sizeof(pat_bytes);
    w.chunkSize = 8; // force boundary crossing right across offset 0x04..0x0A
    w.fill = aob_fill_cb;
    w.fill_ctx = &src;
    w.slot_off = slot_off;
    w.start = 0;
    w.end = sizeof(code);
    w.readBuf = readBuf;
    w.addrs = addrs;
    w.counts = counts;
    w.done = done;

    aob_scan_range(&w);

    const uint64_t *w_addrs[1] = { addrs };
    const uint32_t *w_counts[1] = { counts };
    uint64_t out = 0;
    aob_merge(&pat, 1, true, slot_off, 1, w_addrs, w_counts, &out);
    CHECK(out == kaddr + 0x04);

    if (failures) {
        fprintf(stderr, "%d test(s) failed\n", failures);
        return 1;
    }
    printf("test_kern_disasm_aob: all tests passed\n");
    return 0;
}
