// SPDX-License-Identifier: GPL-3.0-only
//
// Kernel-side non-blocking function entry tracer.

#ifndef _KTRACE_H
#define _KTRACE_H

#include <ksdk.h>
#include "../../debugger/include/kern_trace_logic.h"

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
    uint32_t hook_id; /* 0 = remove all active hooks */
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

int sys_kern_trace_add_handle(struct sys_kern_trace_add_args *args, uint64_t trap_fatal_site);
int sys_kern_trace_del_handle(struct sys_kern_trace_del_args *args);
int sys_kern_trace_list_handle(struct sys_kern_trace_list_args *args);
int sys_kern_trace_read_handle(struct sys_kern_trace_read_args *args);
int sys_kern_trace_clear_handle(void);

#endif
