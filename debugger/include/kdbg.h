// SPDX-License-Identifier: GPL-3.0-only

#ifndef _KDEBUGGER_H
#define _KDEBUGGER_H

#include <ps4.h>
#include <stdarg.h>
#include "kern_trace_logic.h"

void prefault(void *address, size_t size);
void *net_alloc_buffer(size_t size);

struct proc_list_entry {
    char p_comm[32];
    int pid;
}  __attribute__((packed));
int sys_proc_list(struct proc_list_entry *procs, uint64_t *num);

int sys_proc_rw(uint64_t pid, uint64_t address, void *data, uint64_t length, uint64_t write);

#define SYS_PROC_ALLOC      1
#define SYS_PROC_FREE       2
#define SYS_PROC_PROTECT    3
#define SYS_PROC_VM_MAP     4
#define SYS_PROC_INSTALL    5
#define SYS_PROC_CALL       6
#define SYS_PROC_ELF        7
#define SYS_PROC_INFO       8
#define SYS_PROC_THRINFO    9
#define SYS_PROC_ALLOC_HINTED 10
#define SYS_PROC_ELF_RPC    11
struct sys_proc_alloc_args {
    uint64_t address;
    uint64_t length;
} __attribute__((packed));
struct sys_proc_free_args {
    uint64_t address;
    uint64_t length;
} __attribute__((packed));
struct sys_proc_protect_args {
    uint64_t address;
    uint64_t length;
    uint64_t prot;
} __attribute__((packed));
struct sys_proc_vm_map_args {
    struct proc_vm_map_entry *maps;
    uint64_t num;
} __attribute__((packed));
struct sys_proc_install_args {
    uint64_t stubentryaddr;
} __attribute__((packed));
struct sys_proc_call_args {
    uint32_t pid;
    uint64_t rpcstub;
    uint64_t rax;
    uint64_t rip;
    uint64_t rdi;
    uint64_t rsi;
    uint64_t rdx;
    uint64_t rcx;
    uint64_t r8;
    uint64_t r9;
} __attribute__((packed));
struct sys_proc_elf_args {
    void *elf;
} __attribute__((packed));
struct sys_proc_elf_rpc_args {
    void *elf;
    uint64_t entry;
} __attribute__((packed));
struct sys_proc_info_args {
    int pid;
    char name[40];
    char path[64];
    char titleid[16];
    char contentid[64];
} __attribute__((packed));
struct sys_proc_thrinfo_args {
    uint32_t lwpid;
    uint32_t priority;
    char name[32];
} __attribute__((packed));
int sys_proc_cmd(uint64_t pid, uint64_t cmd, void *data);

int sys_kern_base(uint64_t *kbase);

int sys_kern_rw(uint64_t address, void *data, uint64_t length, uint64_t write);

#define SYS_CONSOLE_CMD_REBOOT       1
#define SYS_CONSOLE_CMD_PRINT        2
#define SYS_CONSOLE_CMD_JAILBREAK    3

#define SYS_KERN_CMD_VM_MAP          0x100
#define SYS_KERN_CMD_RDMSR           0x101
#define SYS_KERN_CMD_HOOK_TRAP_FATAL 0x102
#define SYS_KERN_CMD_TRACE_ADD       0x103
#define SYS_KERN_CMD_TRACE_DEL       0x104
#define SYS_KERN_CMD_TRACE_LIST      0x105
#define SYS_KERN_CMD_TRACE_READ      0x106
#define SYS_KERN_CMD_TRACE_CLEAR     0x107

struct kern_vm_map_entry {
    char name[32];
    uint64_t start;
    uint64_t end;
    uint64_t offset;
    uint16_t prot;
} __attribute__((packed));

struct sys_kern_vm_map_args {
    struct kern_vm_map_entry *maps;
    uint64_t num;
} __attribute__((packed));

struct sys_kern_rdmsr_args {
    uint32_t reg;
    uint64_t msr;
} __attribute__((packed));

struct sys_kern_trap_fatal_args {
    uint64_t hook_addr;
    uint32_t flags;
    uint32_t installed;
    uint64_t active_addr;
    uint64_t handler_addr;
} __attribute__((packed));

struct sys_kern_trace_add_args {
    uint64_t target_addr;
    uint32_t stolen_len;
    uint32_t err_code;
    uint32_t hook_id;
    uint32_t reserved;
    uint64_t tramp_addr;
    uint8_t  orig_bytes[KTRACE_MAX_STOLEN];
} __attribute__((packed));

struct sys_kern_trace_del_args {
    uint32_t hook_id;
    uint32_t err_code;
} __attribute__((packed));

struct kern_trace_slot_info {
    uint32_t hook_id;
    uint32_t state;
    uint32_t stolen_len;
    uint32_t in_flight;
    uint64_t target_addr;
    uint64_t tramp_addr;
    uint64_t hit_count;
} __attribute__((packed));

struct sys_kern_trace_list_args {
    struct kern_trace_slot_info *entries;
    uint32_t max_entries;
    uint32_t count;
} __attribute__((packed));

struct sys_kern_trace_read_args {
    struct ktrace_event *events;
    uint32_t max_events;
    uint32_t count;
    uint32_t ring_capacity;
    uint32_t reserved;
    uint64_t write_seq;
    uint64_t dropped;
} __attribute__((packed));

int sys_console_cmd(uint64_t cmd, void *data);
int sys_kern_cmd(uint64_t cmd, void *data);

#define uprintf(fmt, ...) { char buffer[256]; snprintf(buffer, 256, fmt, ##__VA_ARGS__); sys_console_cmd(SYS_CONSOLE_CMD_PRINT, buffer); }

#endif
