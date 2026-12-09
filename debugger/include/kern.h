// SPDX-License-Identifier: GPL-3.0-only

#ifndef _KERN_H
#define _KERN_H

#include <ps4.h>
#include "protocol.h"
#include "net.h"

int kern_base_handle(int fd, struct cmd_packet *packet);
int kern_read_handle(int fd, struct cmd_packet *packet);
int kern_write_handle(int fd, struct cmd_packet *packet);
int kern_vm_map_handle(int fd, struct cmd_packet *packet);
int kern_rdmsr_handle(int fd, struct cmd_packet *packet);
int kern_phys_read_handle(int fd, struct cmd_packet *packet);
int kern_phys_write_handle(int fd, struct cmd_packet *packet);
int kern_vtop_handle(int fd, struct cmd_packet *packet);
int kern_disasm_region_handle(int fd, struct cmd_packet *packet);
int kern_extract_code_xrefs_handle(int fd, struct cmd_packet *packet);
int kern_find_xrefs_to_handle(int fd, struct cmd_packet *packet);
int kern_scan_aob_handle(int fd, struct cmd_packet *packet);
int kern_trap_fatal_hook_handle(int fd, struct cmd_packet *packet);
int kern_trace_add_handle(int fd, struct cmd_packet *packet);
int kern_trace_del_handle(int fd, struct cmd_packet *packet);
int kern_trace_list_handle(int fd, struct cmd_packet *packet);
int kern_trace_read_handle(int fd, struct cmd_packet *packet);
int kern_trace_clear_handle(int fd, struct cmd_packet *packet);

int kern_handle(int fd, struct cmd_packet *packet);

#endif
