# SPDX-License-Identifier: GPL-3.0-only
#
# Pure assembly primitives for non-blocking kernel function entry tracing.
# No FPU/SSE instructions, no external calls, no locks, no stack allocations.

.intel_syntax noprefix
.text

# ---------------------------------------------------------------------------
# void ktrace_record_asm(struct ktrace_slot_hdr *hdr /* rdi */,
#                        const struct ktrace_saved_frame *frame /* rsi */)
#
# Callee-saved regs (rbx, rbp, r12-r15) are NOT modified.
# ---------------------------------------------------------------------------
.global ktrace_record_asm
.type ktrace_record_asm, @function
ktrace_record_asm:
    # r8 = hdr->ring_ptr (+0x30)
    mov r8, qword ptr [rdi + 0x30]
    test r8, r8
    jz .L_rec_ret

    # Check ring->events (+0x08) != NULL
    mov r11, qword ptr [r8 + 0x08]
    test r11, r11
    jz .L_rec_ret

    # Increment per-hook hit_count (+0x20)
    lock inc qword ptr [rdi + 0x20]

    # Atomically reserve 1-based monotonic sequence number from ring->write_seq (+0x00)
    mov rax, 1
    lock xadd qword ptr [r8], rax
    inc rax
    mov r9, rax

    # slot = ring->events + (((seq - 1) & ring->mask) * 128)
    lea r10, [r9 - 1]
    and r10, qword ptr [r8 + 0x10]
    shl r10, 7
    add r10, r11

    # Write slot->seq (+0x00) FIRST to invalidate any concurrent reader on wraparound
    mov qword ptr [r10 + 0x00], r9

    # Timestamp via RDTSC -> slot->tsc (+0x08)
    rdtsc
    shl rdx, 32
    or rax, rdx
    mov qword ptr [r10 + 0x08], rax

    # slot->hook_id (+0x10) and slot->target_addr (+0x20)
    mov eax, dword ptr [rdi + 0x08]
    mov dword ptr [r10 + 0x10], eax
    mov rax, qword ptr [rdi + 0x10]
    mov qword ptr [r10 + 0x20], rax

    # Read curthread()->tid (+0x88) and td_proc (+0x08)->pid (+0xB0)
    xor eax, eax
    xor ecx, ecx
    test byte ptr [rdi + 0x38], 1
    jnz .L_rec_no_td

    mov rdx, qword ptr gs:[0]
    mov r11, rdx
    shr r11, 48
    cmp r11, 0xFFFF
    jne .L_rec_no_td

    mov eax, dword ptr [rdx + 0x88]
    mov rdx, qword ptr [rdx + 0x08]
    mov r11, rdx
    shr r11, 48
    cmp r11, 0xFFFF
    jne .L_rec_no_td

    mov ecx, dword ptr [rdx + 0xB0]

.L_rec_no_td:
    mov dword ptr [r10 + 0x14], eax
    mov dword ptr [r10 + 0x18], ecx
    mov dword ptr [r10 + 0x1C], 0

    # Copy saved registers from frame (rsi) into event slot (r10)
    # frame layout:
    #   +0x00 r11, +0x08 r10, +0x10 rdi, +0x18 rsi, +0x20 rdx, +0x28 rcx,
    #   +0x30 r8,  +0x38 r9,  +0x40 rax, +0x48 rbp, +0x50 rflags, +0x58 caller_rip
    mov rax, qword ptr [rsi + 0x58]
    mov qword ptr [r10 + 0x28], rax    # caller_rip
    mov rax, qword ptr [rsi + 0x10]
    mov qword ptr [r10 + 0x30], rax    # rdi
    mov rax, qword ptr [rsi + 0x18]
    mov qword ptr [r10 + 0x38], rax    # rsi
    mov rax, qword ptr [rsi + 0x20]
    mov qword ptr [r10 + 0x40], rax    # rdx
    mov rax, qword ptr [rsi + 0x28]
    mov qword ptr [r10 + 0x48], rax    # rcx
    mov rax, qword ptr [rsi + 0x30]
    mov qword ptr [r10 + 0x50], rax    # r8
    mov rax, qword ptr [rsi + 0x38]
    mov qword ptr [r10 + 0x58], rax    # r9
    mov rax, qword ptr [rsi + 0x40]
    mov qword ptr [r10 + 0x60], rax    # rax
    lea rax, [rsi + 0x58]
    mov qword ptr [r10 + 0x68], rax    # orig_rsp
    mov rax, qword ptr [rsi + 0x48]
    mov qword ptr [r10 + 0x70], rax    # rbp

    # Commit sequence number LAST (+0x78). x86-64 TSO guarantees prior stores are visible first.
    mov qword ptr [r10 + 0x78], r9

.L_rec_ret:
    ret
.size ktrace_record_asm, . - ktrace_record_asm

# ---------------------------------------------------------------------------
# int ktrace_atomic_patch16_asm(void *addr /* rdi */,
#                               const uint8_t *expected16 /* rsi */,
#                               const uint8_t *desired16 /* rdx */)
#
# Atomically replaces 16-byte aligned [rdi] with desired16 if it matches
# expected16, while disabling local interrupts and CR0.WP, then restores
# CR0 and IF. Returns 1 on swap success, 0 on mismatch.
# ---------------------------------------------------------------------------
.global ktrace_atomic_patch16_asm
.type ktrace_atomic_patch16_asm, @function
ktrace_atomic_patch16_asm:
    push rbx
    push r12
    push r13

    mov r8, rdx
    mov rax, qword ptr [rsi]
    mov rdx, qword ptr [rsi + 8]
    mov rbx, qword ptr [r8]
    mov rcx, qword ptr [r8 + 8]

    pushfq
    pop r12
    cli

    mov r13, cr0
    mov r9, r13
    btr r9, 16
    mov cr0, r9

    lock cmpxchg16b oword ptr [rdi]
    sete r10b

    mov cr0, r13

    test r12, 0x200
    jz .L_p16_no_sti
    sti
.L_p16_no_sti:
    movzx eax, r10b
    pop r13
    pop r12
    pop rbx
    ret
.size ktrace_atomic_patch16_asm, . - ktrace_atomic_patch16_asm

# ---------------------------------------------------------------------------
# uint64_t ktrace_rdtsc_asm(void)
# ---------------------------------------------------------------------------
.global ktrace_rdtsc_asm
.type ktrace_rdtsc_asm, @function
ktrace_rdtsc_asm:
    rdtsc
    shl rdx, 32
    or rax, rdx
    ret
.size ktrace_rdtsc_asm, . - ktrace_rdtsc_asm

.section .note.GNU-stack,"",@progbits
