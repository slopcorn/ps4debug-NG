// SPDX-License-Identifier: GPL-3.0-only

#ifndef _DISASM_UTIL_H
#define _DISASM_UTIL_H

#include <stdint.h>
#include "Zydis.h"

#define DISASM_READ_CHUNK 0x10000u

typedef int (*disasm_read_fn)(void *read_ctx, uint64_t addr, void *buf, uint32_t len);

typedef void (*disasm_emit_fn)(uint64_t addr,
                               const ZydisDecodedInstruction *insn,
                               const ZydisDecodedOperand *operands,
                               void *ctx);

// Resolve RIP-relative memory operands OR relative branch/call immediates (CALL/JMP/Jcc).
static inline int disasm_resolve_xref_target(uint64_t addr,
                                             const ZydisDecodedInstruction *insn,
                                             const ZydisDecodedOperand *operands,
                                             int include_rel_imm,
                                             uint64_t *out_target) {
    for (ZyanU8 i = 0; i < insn->operand_count_visible; i++) {
        const ZydisDecodedOperand *op = &operands[i];
        if (op->type == ZYDIS_OPERAND_TYPE_MEMORY) {
            if (op->mem.base == ZYDIS_REGISTER_RIP) {
                if (out_target) {
                    *out_target = addr + insn->length + (uint64_t)op->mem.disp.value;
                }
                return 1;
            }
            continue;
        }
        if (include_rel_imm && op->type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op->imm.is_relative) {
            ZyanU64 target = 0;
            if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(insn, op, addr, &target))) {
                if (out_target) {
                    *out_target = (uint64_t)target;
                }
                return 1;
            }
        }
    }
    return 0;
}

static inline uint64_t disasm_iterate_buf(uint64_t start, uint64_t length,
                                          uint64_t max_instrs,
                                          uint8_t *chunk, uint32_t chunk_cap,
                                          disasm_read_fn read_fn, void *read_ctx,
                                          disasm_emit_fn emit, void *ctx) {
    if (!chunk || chunk_cap < ZYDIS_MAX_INSTRUCTION_LENGTH || !read_fn || !emit) {
        return 0;
    }

    ZydisDecoder decoder;
    ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);

    ZydisDecodedInstruction insn;
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];

    uint64_t emitted = 0;
    uint64_t off = 0;

    while (off < length && emitted < max_instrs) {
        uint64_t remaining = length - off;
        uint32_t read_len = remaining > chunk_cap ? chunk_cap : (uint32_t)remaining;

        if (read_fn(read_ctx, start + off, chunk, read_len) != 0) {
            break;
        }

        uint32_t pos = 0;
        while (pos < read_len && emitted < max_instrs) {
            uint32_t avail = read_len - pos;
            ZyanStatus r = ZydisDecoderDecodeFull(&decoder,
                                                  chunk + pos, avail,
                                                  &insn, operands);
            if (!ZYAN_SUCCESS(r)) {
                pos++;
                continue;
            }
            emit(start + off + pos, &insn, operands, ctx);
            emitted++;
            pos += insn.length;

            if (pos + ZYDIS_MAX_INSTRUCTION_LENGTH > read_len && remaining > read_len) {
                break;
            }
        }
        off += (pos > 0 ? pos : 1);
    }

    return emitted;
}

#endif
