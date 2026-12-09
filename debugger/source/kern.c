// SPDX-License-Identifier: GPL-3.0-only

#include "kern.h"
#include "kdbg.h"
#include "proc_ptwalk.h"
#include "kern_ptwalk_logic.h"
#include "kern_trace_logic.h"
#include "kern_trace_zydis.h"
#include "Zydis.h"
#include "disasm_util.h"
#include "aob_scan.h"

#define KERN_RW_CHUNK           0x10000u
#define KERN_AOB_MAX_PAT_LEN    0x1000u
#define KERN_AOB_CHUNK          0x8000u
#define KERN_PAGE_SIZE_4K       0x1000ULL

static int kern_range_safe(uint64_t addr, uint64_t len) {
    int rc = kern_ptwalk_check_range(addr, len);
    // rc == 0: verified mapped; rc == -1: canonical check passed, ptwalk discovery unavailable.
    return (rc == 0 || rc == -1);
}

static int kern_stream_read(int fd, uint64_t kaddr, uint32_t length) {
    if (length == 0) {
        net_send_int32(fd, CMD_SUCCESS);
        return 0;
    }

    uint32_t buf_len = (length < KERN_RW_CHUNK) ? length : KERN_RW_CHUNK;
    void *data = net_alloc_buffer(buf_len);
    if (!data) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 1;
    }

    net_send_int32(fd, CMD_SUCCESS);

    uint64_t cur = kaddr;
    uint32_t left = length;
    while (left > 0) {
        uint32_t n = (left > buf_len) ? buf_len : left;
        memset(data, 0, n);
        sys_kern_rw(cur, data, n, 0);
        if (net_send_all(fd, data, (int)n) <= 0) {
            free(data);
            return 1;
        }
        cur += n;
        left -= n;
    }

    free(data);
    return 0;
}

static int kern_stream_write(int fd, uint64_t kaddr, uint32_t length) {
    if (length == 0) {
        net_send_int32(fd, CMD_SUCCESS);
        net_send_int32(fd, CMD_SUCCESS);
        return 0;
    }

    uint32_t buf_len = (length < KERN_RW_CHUNK) ? length : KERN_RW_CHUNK;
    void *data = net_alloc_buffer(buf_len);
    if (!data) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 1;
    }

    net_send_int32(fd, CMD_SUCCESS);

    uint64_t cur = kaddr;
    uint32_t left = length;
    while (left > 0) {
        uint32_t n = (left > buf_len) ? buf_len : left;
        if (net_recv_all(fd, data, (int)n, 1) <= 0) {
            free(data);
            return 1;
        }
        sys_kern_rw(cur, data, n, 1);
        cur += n;
        left -= n;
    }

    net_send_int32(fd, CMD_SUCCESS);
    free(data);
    return 0;
}

int kern_base_handle(int fd, struct cmd_packet *packet) {
    (void)packet;
    uint64_t kbase = 0;
    sys_kern_base(&kbase);
    net_send_int32(fd, CMD_SUCCESS);
    net_send_all(fd, &kbase, 8);
    return 0;
}

int kern_read_handle(int fd, struct cmd_packet *packet) {
    struct cmd_kern_read_packet *rp = (struct cmd_kern_read_packet *)packet->data;
    if (!rp || packet->datalen < CMD_KERN_READ_PACKET_SIZE) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 0;
    }

    if (!kern_range_safe(rp->address, rp->length)) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }

    return kern_stream_read(fd, rp->address, rp->length);
}

int kern_write_handle(int fd, struct cmd_packet *packet) {
    struct cmd_kern_write_packet *wp = (struct cmd_kern_write_packet *)packet->data;
    if (!wp || packet->datalen < CMD_KERN_WRITE_PACKET_SIZE) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 0;
    }

    if (!kern_range_safe(wp->address, wp->length)) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }

    return kern_stream_write(fd, wp->address, wp->length);
}

int kern_vm_map_handle(int fd, struct cmd_packet *packet) {
    (void)packet;
    struct sys_kern_vm_map_args args;
    memset(&args, 0, sizeof(args));

    if (sys_kern_cmd(SYS_KERN_CMD_VM_MAP, &args)) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }

    if (args.num == 0) {
        uint32_t zero = 0;
        net_send_int32(fd, CMD_SUCCESS);
        net_send_all(fd, &zero, sizeof(zero));
        return 0;
    }

    if (args.num > 0x10000ULL) {
        args.num = 0x10000ULL;
    }

    uint32_t alloc_size = (uint32_t)(args.num * sizeof(struct kern_vm_map_entry));
    args.maps = (struct kern_vm_map_entry *)net_alloc_buffer(alloc_size);
    if (!args.maps) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 1;
    }

    if (sys_kern_cmd(SYS_KERN_CMD_VM_MAP, &args)) {
        free(args.maps);
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }

    uint32_t count = (uint32_t)args.num;
    uint32_t send_size = count * (uint32_t)sizeof(struct kern_vm_map_entry);

    net_send_int32(fd, CMD_SUCCESS);
    net_send_all(fd, &count, sizeof(count));
    if (send_size > 0) {
        net_send_all(fd, args.maps, (int)send_size);
    }

    free(args.maps);
    return 0;
}

int kern_rdmsr_handle(int fd, struct cmd_packet *packet) {
    struct cmd_kern_rdmsr_packet *rd = (struct cmd_kern_rdmsr_packet *)packet->data;
    if (!rd || packet->datalen < CMD_KERN_RDMSR_PACKET_SIZE) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 0;
    }

    struct sys_kern_rdmsr_args args;
    memset(&args, 0, sizeof(args));
    args.reg = rd->reg;

    if (sys_kern_cmd(SYS_KERN_CMD_RDMSR, &args)) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }

    net_send_int32(fd, CMD_SUCCESS);
    net_send_all(fd, &args.msr, sizeof(args.msr));
    return 0;
}

int kern_phys_read_handle(int fd, struct cmd_packet *packet) {
    struct cmd_kern_phys_read_packet *rp = (struct cmd_kern_phys_read_packet *)packet->data;
    if (!rp || packet->datalen < CMD_KERN_PHYS_READ_PACKET_SIZE) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 0;
    }

    uint64_t kva = 0;
    if (kern_ptwalk_phys_to_dmap(rp->address, rp->length, &kva) != 0) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }

    return kern_stream_read(fd, kva, rp->length);
}

int kern_phys_write_handle(int fd, struct cmd_packet *packet) {
    struct cmd_kern_phys_write_packet *wp = (struct cmd_kern_phys_write_packet *)packet->data;
    if (!wp || packet->datalen < CMD_KERN_PHYS_WRITE_PACKET_SIZE) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 0;
    }

    uint64_t kva = 0;
    if (kern_ptwalk_phys_to_dmap(wp->address, wp->length, &kva) != 0) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }

    return kern_stream_write(fd, kva, wp->length);
}

int kern_vtop_handle(int fd, struct cmd_packet *packet) {
    struct cmd_kern_vtop_packet *vp = (struct cmd_kern_vtop_packet *)packet->data;
    if (!vp || packet->datalen < CMD_KERN_VTOP_PACKET_SIZE) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 0;
    }

    uint64_t phys = 0, pagesize = 0, pte = 0;
    int r;
    if (vp->pid == 0) {
        r = kern_ptwalk_probe(vp->address, &phys, NULL, &pagesize, &pte);
    } else {
        r = proc_ptwalk_probe(vp->pid, vp->address, &phys, NULL, &pagesize, &pte);
    }

    if (r != 0) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }

    struct cmd_kern_vtop_response resp;
    resp.phys_address = phys;
    resp.page_size    = pagesize;
    resp.pte          = pte;

    net_send_int32(fd, CMD_SUCCESS);
    net_send_all(fd, &resp, CMD_KERN_VTOP_RESPONSE_SIZE);
    return 0;
}

static void kern_disasm_fill_entry(struct disasm_instr_entry *out,
                                   uint64_t addr,
                                   const ZydisDecodedInstruction *insn,
                                   const ZydisDecodedOperand *operands) {
    memset(out, 0, sizeof(*out));
    out->addr = addr;
    out->length = insn->length;
    out->mnemonic_lo = (uint8_t)(insn->mnemonic & 0xFF);

    switch (insn->meta.category) {
        case ZYDIS_CATEGORY_CALL:          out->kind |= 0x01; break;
        case ZYDIS_CATEGORY_RET:           out->kind |= 0x02; break;
        case ZYDIS_CATEGORY_UNCOND_BR:     out->kind |= 0x04; break;
        case ZYDIS_CATEGORY_COND_BR:       out->kind |= 0x08; break;
        default: break;
    }

    for (ZyanU8 i = 0; i < insn->operand_count_visible; i++) {
        const ZydisDecodedOperand *op = &operands[i];
        if (op->type != ZYDIS_OPERAND_TYPE_MEMORY) continue;

        out->kind |= 0x10;
        if (op->actions & ZYDIS_OPERAND_ACTION_MASK_READ)  out->kind |= 0x40;
        if (op->actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) out->kind |= 0x80;

        out->mem_base_reg  = (uint8_t)(op->mem.base  & 0xFF);
        out->mem_index_reg = (uint8_t)(op->mem.index & 0xFF);
        out->mem_scale     = op->mem.scale;
        out->mem_disp      = op->mem.disp.has_displacement ? op->mem.disp.value : 0;

        if (op->mem.base == ZYDIS_REGISTER_RIP) {
            out->kind |= 0x20;
            out->rip_rel_target = addr + insn->length + (uint64_t)op->mem.disp.value;
        }
        break;
    }

    if (out->rip_rel_target == 0) {
        uint64_t target = 0;
        if (disasm_resolve_xref_target(addr, insn, operands, 1, &target)) {
            out->rip_rel_target = target;
        }
    }
}

static int kern_disasm_read_cb(void *read_ctx, uint64_t addr, void *buf, uint32_t len) {
    (void)read_ctx;
    if (!kern_range_safe(addr, len)) {
        return 1;
    }
    sys_kern_rw(addr, buf, len, 0);
    return 0;
}

struct kern_disasm_ctx {
    int fd;
    uint8_t *out_buf;
    uint32_t out_cap;
    uint32_t out_used;
};

static void kern_disasm_emit_record(uint64_t addr,
                                    const ZydisDecodedInstruction *insn,
                                    const ZydisDecodedOperand *operands,
                                    void *ctx_) {
    struct kern_disasm_ctx *ctx = (struct kern_disasm_ctx *)ctx_;
    if (ctx->out_used + DISASM_INSTR_ENTRY_SIZE > ctx->out_cap) {
        net_send_all(ctx->fd, ctx->out_buf, (int)ctx->out_used);
        ctx->out_used = 0;
    }
    struct disasm_instr_entry *e = (struct disasm_instr_entry *)(ctx->out_buf + ctx->out_used);
    kern_disasm_fill_entry(e, addr, insn, operands);
    ctx->out_used += DISASM_INSTR_ENTRY_SIZE;
}

int kern_disasm_region_handle(int fd, struct cmd_packet *packet) {
    struct cmd_kern_disasm_packet *dp = (struct cmd_kern_disasm_packet *)packet->data;
    if (!dp || packet->datalen < CMD_KERN_DISASM_PACKET_SIZE) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 0;
    }
    if (dp->max_entries == 0 || dp->max_entries > 1000000 || !kern_range_safe(dp->address, dp->length)) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }

    uint8_t *chunk = (uint8_t *)net_alloc_buffer(DISASM_READ_CHUNK);
    if (!chunk) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 1;
    }

    struct kern_disasm_ctx ctx;
    ctx.fd = fd;
    ctx.out_cap = 0x10000;
    ctx.out_used = 0;
    ctx.out_buf = (uint8_t *)net_alloc_buffer(ctx.out_cap);
    if (!ctx.out_buf) {
        free(chunk);
        net_send_int32(fd, CMD_DATA_NULL);
        return 1;
    }

    net_send_int32(fd, CMD_SUCCESS);

    (void)disasm_iterate_buf(dp->address, dp->length, dp->max_entries,
                             chunk, DISASM_READ_CHUNK,
                             kern_disasm_read_cb, NULL,
                             kern_disasm_emit_record, &ctx);

    if (ctx.out_used > 0) {
        net_send_all(fd, ctx.out_buf, (int)ctx.out_used);
    }

    uint8_t sentinel[DISASM_INSTR_ENTRY_SIZE];
    memset(sentinel, 0xFF, sizeof(sentinel));
    net_send_all(fd, sentinel, sizeof(sentinel));

    free(ctx.out_buf);
    free(chunk);
    return 0;
}

struct kern_xrefs_ctx {
    int fd;
    uint64_t *buf;
    uint32_t cap;
    uint32_t used;
};

static void kern_xrefs_emit(uint64_t addr,
                            const ZydisDecodedInstruction *insn,
                            const ZydisDecodedOperand *operands,
                            void *ctx_) {
    struct kern_xrefs_ctx *ctx = (struct kern_xrefs_ctx *)ctx_;
    uint64_t target = 0;
    if (!disasm_resolve_xref_target(addr, insn, operands, 1, &target)) {
        return;
    }
    if (ctx->used + 1 > ctx->cap) {
        net_send_all(ctx->fd, ctx->buf, (int)(ctx->used * sizeof(uint64_t)));
        ctx->used = 0;
    }
    ctx->buf[ctx->used++] = target;
}

int kern_extract_code_xrefs_handle(int fd, struct cmd_packet *packet) {
    struct cmd_kern_disasm_packet *dp = (struct cmd_kern_disasm_packet *)packet->data;
    if (!dp || packet->datalen < CMD_KERN_DISASM_PACKET_SIZE) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 0;
    }
    if (!kern_range_safe(dp->address, dp->length)) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }

    uint8_t *chunk = (uint8_t *)net_alloc_buffer(DISASM_READ_CHUNK);
    if (!chunk) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 1;
    }

    struct kern_xrefs_ctx ctx;
    ctx.fd = fd;
    ctx.cap = 0x2000;
    ctx.used = 0;
    ctx.buf = (uint64_t *)net_alloc_buffer(ctx.cap * sizeof(uint64_t));
    if (!ctx.buf) {
        free(chunk);
        net_send_int32(fd, CMD_DATA_NULL);
        return 1;
    }

    net_send_int32(fd, CMD_SUCCESS);

    uint64_t max_instrs = dp->max_entries ? dp->max_entries : 10000000ULL;
    (void)disasm_iterate_buf(dp->address, dp->length, max_instrs,
                             chunk, DISASM_READ_CHUNK,
                             kern_disasm_read_cb, NULL,
                             kern_xrefs_emit, &ctx);

    if (ctx.used > 0) {
        net_send_all(fd, ctx.buf, (int)(ctx.used * sizeof(uint64_t)));
    }

    uint64_t sentinel = 0xFFFFFFFFFFFFFFFFULL;
    net_send_all(fd, &sentinel, sizeof(sentinel));

    free(ctx.buf);
    free(chunk);
    return 0;
}

struct kern_xrefs_to_ctx {
    int fd;
    uint64_t target;
    uint64_t *buf;
    uint32_t cap;
    uint32_t used;
};

static void kern_xrefs_to_emit(uint64_t addr,
                               const ZydisDecodedInstruction *insn,
                               const ZydisDecodedOperand *operands,
                               void *ctx_) {
    struct kern_xrefs_to_ctx *ctx = (struct kern_xrefs_to_ctx *)ctx_;
    uint64_t resolved = 0;
    if (!disasm_resolve_xref_target(addr, insn, operands, 1, &resolved)) {
        return;
    }
    if (resolved == ctx->target) {
        if (ctx->used + 1 > ctx->cap) {
            net_send_all(ctx->fd, ctx->buf, (int)(ctx->used * sizeof(uint64_t)));
            ctx->used = 0;
        }
        ctx->buf[ctx->used++] = addr;
    }
}

int kern_find_xrefs_to_handle(int fd, struct cmd_packet *packet) {
    struct cmd_kern_xrefs_to_packet *xp = (struct cmd_kern_xrefs_to_packet *)packet->data;
    if (!xp || packet->datalen < CMD_KERN_XREFS_TO_PACKET_SIZE) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 0;
    }
    if (!kern_range_safe(xp->scan_address, xp->scan_length)) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }

    uint8_t *chunk = (uint8_t *)net_alloc_buffer(DISASM_READ_CHUNK);
    if (!chunk) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 1;
    }

    struct kern_xrefs_to_ctx ctx;
    ctx.fd = fd;
    ctx.target = xp->target_address;
    ctx.cap = 0x2000;
    ctx.used = 0;
    ctx.buf = (uint64_t *)net_alloc_buffer(ctx.cap * sizeof(uint64_t));
    if (!ctx.buf) {
        free(chunk);
        net_send_int32(fd, CMD_DATA_NULL);
        return 1;
    }

    net_send_int32(fd, CMD_SUCCESS);

    (void)disasm_iterate_buf(xp->scan_address, xp->scan_length, 10000000ULL,
                             chunk, DISASM_READ_CHUNK,
                             kern_disasm_read_cb, NULL,
                             kern_xrefs_to_emit, &ctx);

    if (ctx.used > 0) {
        net_send_all(fd, ctx.buf, (int)(ctx.used * sizeof(uint64_t)));
    }

    uint64_t sentinel = 0xFFFFFFFFFFFFFFFFULL;
    net_send_all(fd, &sentinel, sizeof(sentinel));

    free(ctx.buf);
    free(chunk);
    return 0;
}

struct kern_aob_fill_ctx {
    uint64_t base;
};

static void kern_aob_fill_safe(void *ctx_, uint64_t off, uint8_t *buf, uint32_t len) {
    struct kern_aob_fill_ctx *f = (struct kern_aob_fill_ctx *)ctx_;
    uint64_t addr = f->base + off;

    // Fast path: entire chunk is mapped.
    if (kern_range_safe(addr, len)) {
        sys_kern_rw(addr, buf, len, 0);
        return;
    }

    // Slow path: skip unmapped holes 4 KiB page by page (caller already zeroed buf).
    uint32_t done = 0;
    while (done < len) {
        uint64_t cur = addr + done;
        uint32_t page_rem = (uint32_t)(KERN_PAGE_SIZE_4K - (cur & (KERN_PAGE_SIZE_4K - 1ULL)));
        uint32_t step = (len - done < page_rem) ? (len - done) : page_rem;
        if (kern_range_safe(cur, step)) {
            sys_kern_rw(cur, buf + done, step, 0);
        }
        done += step;
    }
}

int kern_scan_aob_handle(int fd, struct cmd_packet *packet) {
    struct cmd_kern_scan_aob_packet *sp = (struct cmd_kern_scan_aob_packet *)packet->data;
    if (!sp || packet->datalen < CMD_KERN_SCAN_AOB_PACKET_SIZE) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 0;
    }

    uint32_t plen = sp->pattern_length;
    if (plen == 0 || plen > KERN_AOB_MAX_PAT_LEN) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }
    if (kptw_check_canonical_kern_range(sp->address, sp->length) != 0) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }

    uint8_t *pattern = (uint8_t *)net_alloc_buffer(plen);
    if (!pattern) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 1;
    }
    uint8_t *mask = (uint8_t *)net_alloc_buffer(plen);
    if (!mask) {
        free(pattern);
        net_send_int32(fd, CMD_DATA_NULL);
        return 1;
    }

    net_send_int32(fd, CMD_SUCCESS);
    if (net_recv_all(fd, pattern, (int)plen, 1) <= 0 ||
        net_recv_all(fd, mask, (int)plen, 1) <= 0) {
        free(pattern);
        free(mask);
        return 1;
    }

    uint32_t chunkSize = KERN_AOB_CHUNK;
    uint8_t *readBuf = (uint8_t *)net_alloc_buffer(chunkSize + plen);
    if (!readBuf) {
        free(pattern);
        free(mask);
        net_send_int32(fd, CMD_DATA_NULL);
        return 1;
    }

    uint8_t target_count = sp->max_matches;
    bool stop_unique = (sp->stop_flag == 1);

    uint64_t match_addr = 0;
    if (target_count >= 1 && sp->length >= plen) {
        struct aob_pat pat;
        pat.pat = pattern;
        pat.msk = mask;
        pat.plen = plen;
        pat.target_count = target_count;
        pat.first_fixed = (mask[0] == 1) ? (int16_t)pattern[0] : -1;

        uint32_t bidx[1] = { 0 };
        uint32_t widx[1] = { 0 };
        struct aob_dispatch disp;
        aob_build_dispatch(&pat, 1, &disp, bidx, widx);

        uint32_t slot_cap = (uint32_t)target_count + 1u;
        uint64_t *addrs = (uint64_t *)net_alloc_buffer(slot_cap * sizeof(uint64_t));
        if (!addrs) {
            free(readBuf);
            free(pattern);
            free(mask);
            net_send_int32(fd, CMD_DATA_NULL);
            return 1;
        }
        memset(addrs, 0, slot_cap * sizeof(uint64_t));

        uint32_t slot_off[1] = { 0 };
        uint32_t counts[1] = { 0 };
        uint8_t done[1] = { 0 };
        struct kern_aob_fill_ctx fill_ctx = { sp->address };

        struct aob_worker w;
        memset(&w, 0, sizeof(w));
        w.pats = &pat;
        w.pat_count = 1;
        w.disp = &disp;
        w.base_addr = sp->address;
        w.length = sp->length;
        w.max_plen = plen;
        w.chunkSize = chunkSize;
        w.fill = kern_aob_fill_safe;
        w.fill_ctx = &fill_ctx;
        w.slot_off = slot_off;
        w.start = 0;
        w.end = sp->length;
        w.readBuf = readBuf;
        w.addrs = addrs;
        w.counts = counts;
        w.done = done;

        net_send_int32(fd, CMD_SUCCESS);
        aob_scan_range(&w);

        const uint64_t *w_addrs[1] = { addrs };
        const uint32_t *w_counts[1] = { counts };
        aob_merge(&pat, 1, stop_unique, slot_off, 1, w_addrs, w_counts, &match_addr);
        free(addrs);
    } else {
        net_send_int32(fd, CMD_SUCCESS);
    }

    net_send_all(fd, &match_addr, sizeof(match_addr));
    free(readBuf);
    free(pattern);
    free(mask);
    net_send_int32(fd, CMD_SUCCESS);
    return 0;
}

int kern_trap_fatal_hook_handle(int fd, struct cmd_packet *packet) {
    struct sys_kern_trap_fatal_args args;
    memset(&args, 0, sizeof(args));

    if (packet->data && packet->datalen >= CMD_KERN_TRAP_FATAL_PACKET_SIZE) {
        struct cmd_kern_trap_fatal_packet *tp = (struct cmd_kern_trap_fatal_packet *)packet->data;
        args.hook_addr = tp->hook_addr;
        args.flags = tp->flags;
    }

    if (sys_kern_cmd(SYS_KERN_CMD_HOOK_TRAP_FATAL, &args)) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }

    struct cmd_kern_trap_fatal_response resp;
    resp.installed    = args.installed;
    resp.active_addr  = args.active_addr;
    resp.handler_addr = args.handler_addr;

    net_send_int32(fd, CMD_SUCCESS);
    net_send_all(fd, &resp, CMD_KERN_TRAP_FATAL_RESPONSE_SIZE);
    return 0;
}

#define KERN_TRACE_TEXT_WINDOW 0x2000000ULL

int kern_trace_add_handle(int fd, struct cmd_packet *packet) {
    struct cmd_kern_trace_add_packet *tp = (struct cmd_kern_trace_add_packet *)packet->data;
    if (!tp || packet->datalen < CMD_KERN_TRACE_ADD_PACKET_SIZE) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 0;
    }

    uint64_t target = tp->target_addr;
    int dry_run = (tp->flags & CMD_KERN_TRACE_FLAG_DRY_RUN) != 0;

    struct cmd_kern_trace_add_response resp;
    memset(&resp, 0, sizeof(resp));

    uint64_t kbase = 0;
    sys_kern_base(&kbase);

    enum ktrace_err err = KTRACE_OK;
    uint32_t stolen_len = 0;
    uint8_t probe_buf[KTRACE_PROBE_READ_LEN];

    if ((target & 0xFULL) != 0) {
        err = KTRACE_ERR_UNALIGNED;
    } else if (!kbase ||
               target < kbase + 0x1000ULL ||
               target + KTRACE_PROBE_READ_LEN > kbase + KERN_TRACE_TEXT_WINDOW ||
               !kern_range_safe(target, KTRACE_PROBE_READ_LEN)) {
        err = KTRACE_ERR_INVALID_ADDR;
    } else {
        memset(probe_buf, 0, sizeof(probe_buf));
        sys_kern_rw(target, probe_buf, KTRACE_PROBE_READ_LEN, 0);
        err = ktrace_validate_prologue(target, probe_buf, KTRACE_PROBE_READ_LEN, &stolen_len);
    }

    if (dry_run) {
        resp.err_code   = (uint32_t)err;
        resp.stolen_len = stolen_len;
        net_send_int32(fd, CMD_SUCCESS);
        net_send_all(fd, &resp, CMD_KERN_TRACE_ADD_RESPONSE_SIZE);
        return 0;
    }

    if (err != KTRACE_OK) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }

    struct sys_kern_trace_add_args args;
    memset(&args, 0, sizeof(args));
    args.target_addr = target;
    args.stolen_len  = stolen_len;
    memcpy(args.orig_bytes, probe_buf, stolen_len);

    if (sys_kern_cmd(SYS_KERN_CMD_TRACE_ADD, &args) != 0) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }

    resp.err_code   = args.err_code;
    resp.hook_id    = args.hook_id;
    resp.stolen_len = stolen_len;
    resp.tramp_addr = args.tramp_addr;

    net_send_int32(fd, CMD_SUCCESS);
    net_send_all(fd, &resp, CMD_KERN_TRACE_ADD_RESPONSE_SIZE);
    return 0;
}

int kern_trace_del_handle(int fd, struct cmd_packet *packet) {
    struct sys_kern_trace_del_args args;
    memset(&args, 0, sizeof(args));

    if (packet->data && packet->datalen >= CMD_KERN_TRACE_DEL_PACKET_SIZE) {
        struct cmd_kern_trace_del_packet *dp = (struct cmd_kern_trace_del_packet *)packet->data;
        args.hook_id = dp->hook_id;
    }

    if (sys_kern_cmd(SYS_KERN_CMD_TRACE_DEL, &args) != 0) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }

    net_send_int32(fd, CMD_SUCCESS);
    return 0;
}

int kern_trace_list_handle(int fd, struct cmd_packet *packet) {
    (void)packet;

    uint32_t alloc_size = KTRACE_MAX_SLOTS * (uint32_t)sizeof(struct kern_trace_slot_info);
    struct kern_trace_slot_info *entries = (struct kern_trace_slot_info *)net_alloc_buffer(alloc_size);
    if (!entries) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 1;
    }

    struct sys_kern_trace_list_args args;
    memset(&args, 0, sizeof(args));
    args.entries     = entries;
    args.max_entries = KTRACE_MAX_SLOTS;

    if (sys_kern_cmd(SYS_KERN_CMD_TRACE_LIST, &args) != 0) {
        free(entries);
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }

    uint32_t count = args.count;
    if (count > KTRACE_MAX_SLOTS) {
        count = KTRACE_MAX_SLOTS;
    }

    net_send_int32(fd, CMD_SUCCESS);
    net_send_all(fd, &count, sizeof(count));
    if (count > 0) {
        net_send_all(fd, entries, (int)(count * sizeof(struct kern_trace_slot_info)));
    }

    free(entries);
    return 0;
}

int kern_trace_read_handle(int fd, struct cmd_packet *packet) {
    uint32_t max_events = 64u;
    if (packet->data && packet->datalen >= CMD_KERN_TRACE_READ_PACKET_SIZE) {
        struct cmd_kern_trace_read_packet *rp = (struct cmd_kern_trace_read_packet *)packet->data;
        max_events = rp->max_events;
    }
    if (max_events > KTRACE_MAX_READ_BATCH) {
        max_events = KTRACE_MAX_READ_BATCH;
    }

    struct ktrace_event *events = NULL;
    if (max_events > 0) {
        uint32_t bytes = max_events * (uint32_t)sizeof(struct ktrace_event);
        events = (struct ktrace_event *)net_alloc_buffer(bytes);
        if (!events) {
            net_send_int32(fd, CMD_DATA_NULL);
            return 1;
        }
    }

    struct sys_kern_trace_read_args args;
    memset(&args, 0, sizeof(args));
    args.events     = events;
    args.max_events = max_events;

    if (sys_kern_cmd(SYS_KERN_CMD_TRACE_READ, &args) != 0) {
        if (events) free(events);
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }

    struct cmd_kern_trace_read_hdr hdr;
    hdr.count         = args.count;
    hdr.ring_capacity = args.ring_capacity;
    hdr.write_seq     = args.write_seq;
    hdr.dropped       = args.dropped;

    net_send_int32(fd, CMD_SUCCESS);
    net_send_all(fd, &hdr, CMD_KERN_TRACE_READ_HDR_SIZE);
    if (args.count > 0 && events) {
        net_send_all(fd, events, (int)(args.count * sizeof(struct ktrace_event)));
    }

    if (events) free(events);
    return 0;
}

int kern_trace_clear_handle(int fd, struct cmd_packet *packet) {
    (void)packet;
    if (sys_kern_cmd(SYS_KERN_CMD_TRACE_CLEAR, NULL) != 0) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }
    net_send_int32(fd, CMD_SUCCESS);
    return 0;
}

int kern_handle(int fd, struct cmd_packet *packet) {
    switch (packet->cmd) {
        case CMD_KERN_BASE:               return kern_base_handle(fd, packet);
        case CMD_KERN_READ:               return kern_read_handle(fd, packet);
        case CMD_KERN_WRITE:              return kern_write_handle(fd, packet);
        case CMD_KERN_VM_MAP:             return kern_vm_map_handle(fd, packet);
        case CMD_KERN_RDMSR:              return kern_rdmsr_handle(fd, packet);
        case CMD_KERN_PHYS_READ:          return kern_phys_read_handle(fd, packet);
        case CMD_KERN_PHYS_WRITE:         return kern_phys_write_handle(fd, packet);
        case CMD_KERN_VTOP:               return kern_vtop_handle(fd, packet);
        case CMD_KERN_DISASM_REGION:      return kern_disasm_region_handle(fd, packet);
        case CMD_KERN_EXTRACT_CODE_XREFS: return kern_extract_code_xrefs_handle(fd, packet);
        case CMD_KERN_FIND_XREFS_TO:      return kern_find_xrefs_to_handle(fd, packet);
        case CMD_KERN_SCAN_AOB:           return kern_scan_aob_handle(fd, packet);
        case CMD_KERN_TRAP_FATAL_HOOK:    return kern_trap_fatal_hook_handle(fd, packet);
        case CMD_KERN_TRACE_ADD:          return kern_trace_add_handle(fd, packet);
        case CMD_KERN_TRACE_DEL:          return kern_trace_del_handle(fd, packet);
        case CMD_KERN_TRACE_LIST:         return kern_trace_list_handle(fd, packet);
        case CMD_KERN_TRACE_READ:         return kern_trace_read_handle(fd, packet);
        case CMD_KERN_TRACE_CLEAR:        return kern_trace_clear_handle(fd, packet);
    }
    return 1;
}
