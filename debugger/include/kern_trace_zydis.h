// SPDX-License-Identifier: GPL-3.0-only
//
// Zydis-based prologue validator for non-blocking kernel function entry tracing.
// Kept separate from kern_trace_logic.h so kdebugger does not depend on Zydis.

#ifndef _KERN_TRACE_ZYDIS_H
#define _KERN_TRACE_ZYDIS_H

#include <stdint.h>
#include "Zydis.h"
#include "kern_trace_logic.h"

/*
 * Validate that the function entry at target_addr (whose initial bytes are in
 * code[0..code_len)) is safe to hook with a 16-byte atomic cmpxchg16b patch
 * and a relocated stolen-instruction trampoline:
 *
 *  1. target_addr must be 16-byte aligned.
 *  2. code must not already begin with an FF 25 [rip+0] jump or INT3 (0xCC).
 *  3. Decoding from offset 0 until stolen_len >= 14 must succeed cleanly,
 *     with stolen_len <= KTRACE_MAX_STOLEN (32).
 *  4. None of the stolen instructions may be a control-flow transfer
 *     (RET/CALL/JMP/Jcc/INT/SYSCALL/SYSRET/UD2/HLT), nor use RIP-relative
 *     addressing or relative immediates (since the trampoline lives in
 *     kmem_alloc > 500 GiB away).
 *  5. Scanning the remainder of code[stolen_len..code_len) must not reveal any
 *     local branch jumping back into (target_addr, target_addr + stolen_len).
 */
static inline enum ktrace_err ktrace_validate_prologue(uint64_t target_addr,
                                                       const uint8_t *code,
                                                       uint32_t code_len,
                                                       uint32_t *out_stolen_len) {
    if (out_stolen_len) {
        *out_stolen_len = 0;
    }
    if (!code || code_len < KTRACE_MAX_STOLEN) {
        return KTRACE_ERR_DECODE_FAIL;
    }
    if ((target_addr & 0xFULL) != 0) {
        return KTRACE_ERR_UNALIGNED;
    }
    if ((code[0] == 0xFF && code[1] == 0x25 &&
         code[2] == 0x00 && code[3] == 0x00 &&
         code[4] == 0x00 && code[5] == 0x00) ||
        code[0] == 0xCC) {
        return KTRACE_ERR_ALREADY_PATCHED;
    }

    ZydisDecoder decoder;
    ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);

    ZydisDecodedInstruction insn;
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];

    uint32_t off = 0;
    while (off < KTRACE_PATCH_BYTES) {
        ZyanStatus st = ZydisDecoderDecodeFull(&decoder,
                                               code + off, code_len - off,
                                               &insn, operands);
        if (!ZYAN_SUCCESS(st) || insn.length == 0) {
            return KTRACE_ERR_DECODE_FAIL;
        }

        switch (insn.meta.category) {
            case ZYDIS_CATEGORY_RET:
            case ZYDIS_CATEGORY_INTERRUPT:
            case ZYDIS_CATEGORY_SYSCALL:
            case ZYDIS_CATEGORY_SYSRET:
                return KTRACE_ERR_SHORT_FUNC;
            case ZYDIS_CATEGORY_CALL:
            case ZYDIS_CATEGORY_UNCOND_BR:
            case ZYDIS_CATEGORY_COND_BR:
                return KTRACE_ERR_REL_BRANCH;
            default:
                break;
        }

        if (insn.mnemonic == ZYDIS_MNEMONIC_INT3 ||
            insn.mnemonic == ZYDIS_MNEMONIC_UD2 ||
            insn.mnemonic == ZYDIS_MNEMONIC_HLT) {
            return KTRACE_ERR_SHORT_FUNC;
        }

        for (ZyanU8 i = 0; i < insn.operand_count; i++) {
            const ZydisDecodedOperand *op = &operands[i];
            if (op->type == ZYDIS_OPERAND_TYPE_MEMORY &&
                op->mem.base == ZYDIS_REGISTER_RIP) {
                return KTRACE_ERR_RIP_RELATIVE;
            }
            if (op->type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                op->imm.is_relative) {
                return KTRACE_ERR_REL_BRANCH;
            }
        }

        off += insn.length;
        if (off > KTRACE_MAX_STOLEN) {
            return KTRACE_ERR_STOLEN_OVERFLOW;
        }
    }

    uint32_t stolen_len = off;

    /* Scan the remaining bytes in the probe window for backward jumps into the stolen range. */
    uint32_t scan = stolen_len;
    while (scan < code_len) {
        ZyanStatus st = ZydisDecoderDecodeFull(&decoder,
                                               code + scan, code_len - scan,
                                               &insn, operands);
        if (!ZYAN_SUCCESS(st) || insn.length == 0) {
            break;
        }
        if (insn.mnemonic == ZYDIS_MNEMONIC_INT3 ||
            insn.mnemonic == ZYDIS_MNEMONIC_UD2) {
            break;
        }

        for (ZyanU8 i = 0; i < insn.operand_count_visible; i++) {
            const ZydisDecodedOperand *op = &operands[i];
            if (op->type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op->imm.is_relative) {
                ZyanU64 target = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, op,
                                                          target_addr + scan, &target))) {
                    if (target > target_addr && target < target_addr + stolen_len) {
                        return KTRACE_ERR_INTERNAL_BRANCH;
                    }
                }
            }
        }
        scan += insn.length;
    }

    if (out_stolen_len) {
        *out_stolen_len = stolen_len;
    }
    return KTRACE_OK;
}

#endif
