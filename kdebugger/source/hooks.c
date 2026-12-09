// SPDX-License-Identifier: GPL-3.0-only

#include "hooks.h"
#include "ktrace.h"
#include "../../syscalls.h"

inline void write_jmp(uint64_t address, uint64_t destination) {

    *(uint8_t *)(address) = 0xFF;
    *(uint8_t *)(address + 1) = 0x25;
    *(uint8_t *)(address + 2) = 0x00;
    *(uint8_t *)(address + 3) = 0x00;
    *(uint8_t *)(address + 4) = 0x00;
    *(uint8_t *)(address + 5) = 0x00;
    *(uint64_t *)(address + 6) = destination;
}

int sys_proc_list(struct thread *td, struct sys_proc_list_args *uap) {
    struct proc *p;
    int num;
    int r;

    r = 0;

    if(!uap->num) {
        r = 1;
        goto finish;
    }

    if(!uap->procs) {

        num = 0;
        p = *allproc;
        do {
            num++;
        } while ((p = p->p_forw));

        *uap->num = num;
    } else {

        num = *uap->num;
        p = *allproc;
        for (int i = 0; i < num; i++) {
            memcpy(uap->procs[i].p_comm, p->p_comm, sizeof(uap->procs[i].p_comm));
            uap->procs[i].pid = p->pid;

            if (!(p = p->p_forw)) {
                break;
            }
        }
    }

finish:
    td->td_retval[0] = r;
    return r;
}

int sys_proc_rw(struct thread *td, struct sys_proc_rw_args *uap) {
    struct proc *p;
    uint64_t transferred;
    int r;

    r = 1;
    transferred = 0;

    p = proc_find_by_pid(uap->pid);
    if(p) {
        r = proc_rw_mem(p, (void *)uap->address, uap->length,
                        uap->data, &transferred, uap->write);
        if (!r && transferred != uap->length) {
            r = 1;
        }
    }

    td->td_retval[0] = r;
    return r;
}

int sys_proc_alloc_handle(struct proc *p, struct sys_proc_alloc_args *args) {
    uint64_t address;

    if(proc_allocate(p, (void **)&address, args->length)) {
        return 1;
    }

    args->address = address;

    return 0;
}

int sys_proc_alloc_hinted_handle(struct proc *p, struct sys_proc_alloc_args *args) {
    struct vmspace *vm;
    struct vm_map *map;
    uint64_t addr = 0;
    uint64_t alignedSize;
    int r;

    if(!args) {
        return 1;
    }

    alignedSize = (args->length + 0x3FFFull) & ~0x3FFFull;

    vm = p->p_vmspace;
    map = &vm->vm_map;

    vm_map_lock(map);

    r = vm_map_findspace(map, args->address, args->length, &addr);
    if(r) {
        vm_map_unlock(map);
        return r;
    }

    r = vm_map_insert(map, NULL, NULL, addr, addr + alignedSize, VM_PROT_ALL, VM_PROT_ALL, 0);

    vm_map_unlock(map);

    if(!r) {
        args->address = addr;
    }

    return r;
}

int sys_proc_free_handle(struct proc *p, struct sys_proc_free_args *args) {
    return proc_deallocate(p, (void *)args->address, args->length);
}

int sys_proc_protect_handle(struct proc *p, struct sys_proc_protect_args *args) {
    return proc_mprotect(p, (void *)args->address, args->length, args->prot);
}

int sys_proc_vm_map_handle(struct proc *p, struct sys_proc_vm_map_args *args) {
    struct vmspace *vm;
    struct vm_map *map;
    struct vm_map_entry *entry;

    vm = p->p_vmspace;
    map = &vm->vm_map;

    vm_map_lock_read(map);

    if(!args->maps) {
        args->num = map->nentries + 1;
    } else {
        memset(args->maps, 0, sizeof(*args->maps) * args->num);
        entry = map->header.next;

        for (int i = 1; i < args->num && entry != &map->header; i++) {
            args->maps[i].start = entry->start;
            args->maps[i].end = entry->end;
            args->maps[i].offset = entry->offset;
            args->maps[i].prot = entry->prot & (entry->prot >> 8);
            memcpy(args->maps[i].name, entry->name, sizeof(args->maps[i].name));

            if(!(entry = entry->next)) {
                break;
            }
        }
    }

    vm_map_unlock_read(map);

    return 0;
}

int sys_proc_install_handle(struct proc *p, struct sys_proc_install_args *args) {
    void *stubaddr;
    uint64_t stubsize = sizeof(rpcstub);
    stubsize += (PAGE_SIZE - (stubsize % PAGE_SIZE));

    if(proc_allocate(p, &stubaddr, stubsize)) {
        return 1;
    }

    if(proc_write_mem(p, stubaddr, sizeof(rpcstub), (void *)rpcstub, NULL)) {
        return 1;
    }

    uint64_t stubentryaddr = (uint64_t)stubaddr + *(uint64_t *)(rpcstub + 4);
    if(proc_create_thread(p, stubentryaddr)) {
        return 1;
    }

    args->stubentryaddr = (uint64_t)stubaddr;

    return 0;
}

int sys_proc_call_handle(struct proc *p, struct sys_proc_call_args *args) {

    uint64_t rpcstub = args->rpcstub;

    uint64_t regsize = offsetof(struct rpcstub_header, rpc_rax) - offsetof(struct rpcstub_header, rpc_rip);
    if (proc_write_mem(p, (void *)(rpcstub + offsetof(struct rpcstub_header, rpc_rip)), regsize, &args->rip, NULL)) {
        return 1;
    }

    uint8_t go = 1;
    if (proc_write_mem(p, (void *)(rpcstub + offsetof(struct rpcstub_header, rpc_go)), sizeof(go), &go, NULL)) {
        return 1;
    }

    uint8_t done = 0;
    while (!done) {
        if (proc_read_mem(p, (void *)(rpcstub + offsetof(struct rpcstub_header, rpc_done)), sizeof(done), &done, NULL)) {
            return 1;
        }
    }

    done = 0;
    if (proc_write_mem(p, (void *)(rpcstub + offsetof(struct rpcstub_header, rpc_done)), sizeof(done), &done, NULL)) {
        return 1;
    }

    uint64_t rax = 0;
    if (proc_read_mem(p, (void *)(rpcstub + offsetof(struct rpcstub_header, rpc_rax)), sizeof(rax), &rax, NULL)) {
        return 1;
    }

    args->rax = rax;

    return 0;
}

int sys_proc_elf_handle(struct proc *p, struct sys_proc_elf_args *args) {
    struct proc_vm_map_entry *entries;
    uint64_t num_entries;
    uint64_t entry;

    if(proc_load_elf(p, args->elf, NULL, &entry)) {
        return 1;
    }

    if(proc_get_vm_map(p, &entries, &num_entries)) {
        return 1;
    }

    for (int i = 0; i < num_entries; i++) {
        if (entries[i].prot != (PROT_READ | PROT_EXEC)) {
            continue;
        }

        if (!memcmp(entries[i].name, "executable", 10)) {
            proc_mprotect(p, (void *)entries[i].start, (uint64_t)(entries[i].end - entries[i].start), VM_PROT_ALL);
            break;
        }
    }

    if(proc_create_thread(p, entry)) {
        return 1;
    }

    return 0;
}

int sys_proc_elf_rpc_handle(struct proc *p, struct sys_proc_elf_rpc_args *args) {
    struct proc_vm_map_entry *entries;
    uint64_t num_entries;
    uint64_t entry;

    if (proc_load_elf(p, args->elf, NULL, &entry)) {
        return 1;
    }

    if (proc_get_vm_map(p, &entries, &num_entries)) {
        return 1;
    }

    for (int i = 0; i < num_entries; i++) {
        if (entries[i].prot != (PROT_READ | PROT_EXEC)) {
            continue;
        }
        if (!memcmp(entries[i].name, "executable", 10)) {
            proc_mprotect(p, (void *)entries[i].start,
                          (uint64_t)(entries[i].end - entries[i].start), VM_PROT_ALL);
            break;
        }
    }

    if (proc_create_thread(p, entry)) {
        return 1;
    }

    args->entry = entry;
    return 0;
}

int sys_proc_info_handle(struct proc *p, struct sys_proc_info_args *args) {

    const char *name_src, *path_src, *titleid_src, *contentid_src;
    uint16_t fw = cachedFirmware;
    if ((fw & 0xFFFD) == 0x1F9) {
        name_src      = (const char *)p + 0x44C;
        path_src      = (const char *)p + 0x46C;
        titleid_src   = (const char *)p + 0x390;
        contentid_src = (const char *)p + 0x3D4;
    } else if (fw > 0x29E) {
        name_src      = (const char *)p + 0x454;
        path_src      = (const char *)p + 0x474;
        titleid_src   = (const char *)p + 0x390;
        contentid_src = (const char *)p + 0x3D4;
    } else {
        name_src = path_src = titleid_src = contentid_src = (const char *)p;
    }
    args->pid = p->pid;
    memcpy(args->name, name_src, sizeof(args->name));
    memcpy(args->path, path_src, sizeof(args->path));
    memcpy(args->titleid, titleid_src, sizeof(args->titleid));
    memcpy(args->contentid, contentid_src, sizeof(args->contentid));
    return 0;
}

int sys_proc_thrinfo_handle(struct proc *p, struct sys_proc_thrinfo_args *args) {
    struct thread *thr;

    TAILQ_FOREACH(thr, &p->p_threads, td_plist) {
        if(thr->tid == args->lwpid) {
            args->priority = thr->td_priority;
            memcpy(args->name, thr->td_name, sizeof(args->name));
            break;
        }
    }

    if(thr && thr->tid == args->lwpid) {
        return 0;
    }

    return 1;
}

int sys_proc_cmd(struct thread *td, struct sys_proc_cmd_args *uap) {
    struct proc *p;
    int r;

    p = proc_find_by_pid(uap->pid);
    if(!p) {
        r = 1;
        goto finish;
    }

    switch(uap->cmd) {
        case SYS_PROC_ALLOC:
            r = sys_proc_alloc_handle(p, (struct sys_proc_alloc_args *)uap->data);
            break;
        case SYS_PROC_FREE:
            r = sys_proc_free_handle(p, (struct sys_proc_free_args *)uap->data);
            break;
        case SYS_PROC_PROTECT:
            r = sys_proc_protect_handle(p, (struct sys_proc_protect_args *)uap->data);
            break;
        case SYS_PROC_VM_MAP:
            r = sys_proc_vm_map_handle(p, (struct sys_proc_vm_map_args *)uap->data);
            break;
        case SYS_PROC_INSTALL:
            r = sys_proc_install_handle(p, (struct sys_proc_install_args *)uap->data);
            break;
        case SYS_PROC_CALL:
            r = sys_proc_call_handle(p, (struct sys_proc_call_args *)uap->data);
            break;
        case SYS_PROC_ELF:
            r = sys_proc_elf_handle(p, (struct sys_proc_elf_args *)uap->data);
            break;
        case SYS_PROC_INFO:
            r = sys_proc_info_handle(p, (struct sys_proc_info_args *)uap->data);
            break;
        case SYS_PROC_THRINFO:
            r = sys_proc_thrinfo_handle(p, (struct sys_proc_thrinfo_args *)uap->data);
            break;
        case SYS_PROC_ALLOC_HINTED:
            r = sys_proc_alloc_hinted_handle(p, (struct sys_proc_alloc_args *)uap->data);
            break;
        case SYS_PROC_ELF_RPC:
            r = sys_proc_elf_rpc_handle(p, (struct sys_proc_elf_rpc_args *)uap->data);
            break;
        default:
            r = 1;
            break;
    }

finish:
    td->td_retval[0] = r;
    return r;
}

int sys_kern_base(struct thread *td, struct sys_kern_base_args *uap) {
    *uap->kbase = get_kbase();
    td->td_retval[0] = 0;
    return 0;
}

int sys_kern_rw(struct thread *td, struct sys_kern_rw_args *uap) {
    if(uap->write) {
        cpu_disable_wp();
        memcpy((void *)uap->address, uap->data, uap->length);
        cpu_enable_wp();
    } else {
        memcpy(uap->data, (void *)uap->address, uap->length);
    }

    td->td_retval[0] = 0;
    return 0;
}

#define KERN_VM_MAP_MAX_ENTRIES 0x10000ULL
#define KERN_TEXT_WINDOW_SIZE   0x2000000ULL

static uint32_t g_trap_fatal_installed = 0;
static uint64_t g_trap_fatal_site      = 0;

static uint64_t trap_fatal_builtin_offset(uint16_t fw, uint64_t *prep_offset) {
    if (prep_offset) {
        *prep_offset = 0;
    }
    switch (fw) {
        case 505:
        case 507:
            if (prep_offset) {
                *prep_offset = 0x1718D8ULL;
            }
            return 0x1718DBULL;
        case 671:
        case 672:
            return 0x2ED33AULL;
        case 702:
            return 0x13A4AEULL;
        case 900:
            return 0x2DF76CULL;
        case 1100:
            return 0x3C60FCULL;
        case 1200:
        case 1202:
            return 0x14AAACULL;
        default:
            return 0;
    }
}

static int install_trap_fatal_hook_site(uint64_t kbase, uint64_t site, uint64_t prep_site) {
    if (!kbase || site < kbase + 0x1000ULL || site + 14ULL > kbase + KERN_TEXT_WINDOW_SIZE) {
        return 1;
    }
    if (prep_site && (prep_site < kbase + 0x1000ULL || prep_site + 3ULL > site)) {
        return 1;
    }
    if (g_trap_fatal_installed) {
        return (g_trap_fatal_site == site) ? 0 : 1;
    }

    const uint8_t *p = (const uint8_t *)site;
    if (p[0] == 0xFF && p[1] == 0x25 && p[2] == 0x00 && p[3] == 0x00 && p[4] == 0x00 && p[5] == 0x00) {
        uint64_t existing_dest = *(const uint64_t *)(site + 6);
        if (existing_dest == (uint64_t)hook_trap_fatal) {
            g_trap_fatal_installed = 1;
            g_trap_fatal_site = site;
            return 0;
        }
        return 1;
    }

    uint64_t cr0 = read_cr0();
    write_cr0(cr0 & ~X86_CR0_WP);
    if (prep_site) {
        // mov rdi, r12 (required on 5.05/5.07 so hook_trap_fatal receives trapframe* in rdi)
        memcpy((void *)prep_site, "\x4C\x89\xE7", 3);
    }
    write_jmp(site, (uint64_t)hook_trap_fatal);
    write_cr0(cr0);

    g_trap_fatal_installed = 1;
    g_trap_fatal_site = site;
    return 0;
}

static int sys_kern_vm_map_handle(struct sys_kern_vm_map_args *args) {
    if (!args || !kernel_map) {
        return 1;
    }

    struct vm_map *map = *(struct vm_map **)kernel_map;
    if (!map) {
        return 1;
    }

    if (!args->maps) {
        vm_map_lock_read(map);
        args->num = (map->nentries > 0) ? (uint64_t)map->nentries : 0;
        vm_map_unlock_read(map);
        return 0;
    }

    uint64_t want = args->num;
    if (want == 0) {
        return 0;
    }
    if (want > KERN_VM_MAP_MAX_ENTRIES) {
        want = KERN_VM_MAP_MAX_ENTRIES;
    }

    uint64_t bytes = want * sizeof(struct kern_vm_map_entry);
    struct kern_vm_map_entry *kbuf = (struct kern_vm_map_entry *)malloc(bytes, M_TEMP, M_WAITOK | M_ZERO);
    if (!kbuf) {
        return 1;
    }

    uint64_t count = 0;
    vm_map_lock_read(map);
    struct vm_map_entry *entry = map->header.next;
    while (count < want && entry && entry != &map->header) {
        kbuf[count].start  = entry->start;
        kbuf[count].end    = entry->end;
        kbuf[count].offset = entry->offset;
        kbuf[count].prot   = entry->prot & (entry->prot >> 8);
        memcpy(kbuf[count].name, entry->name, sizeof(kbuf[count].name));
        count++;
        entry = entry->next;
    }
    vm_map_unlock_read(map);

    if (count > 0) {
        memcpy(args->maps, kbuf, count * sizeof(struct kern_vm_map_entry));
    }
    args->num = count;
    free(kbuf, M_TEMP);
    return 0;
}

static int sys_kern_rdmsr_handle(struct sys_kern_rdmsr_args *args) {
    if (!args) {
        return 1;
    }
    args->msr = read_msr(args->reg);
    return 0;
}

static int sys_kern_trap_fatal_handle(struct sys_kern_trap_fatal_args *args) {
    if (!args) {
        return 1;
    }

    int r = 0;
    if (args->flags & 1u) {
        uint64_t kbase = get_kbase();
        if (args->hook_addr != 0) {
            r = install_trap_fatal_hook_site(kbase, args->hook_addr, 0);
        } else {
            uint64_t prep_off = 0;
            uint64_t site_off = trap_fatal_builtin_offset(cachedFirmware, &prep_off);
            if (!site_off) {
                r = 1;
            } else {
                r = install_trap_fatal_hook_site(kbase, kbase + site_off,
                                                 prep_off ? (kbase + prep_off) : 0);
            }
        }
    }

    args->installed    = g_trap_fatal_installed;
    args->active_addr  = g_trap_fatal_site;
    args->handler_addr = (uint64_t)hook_trap_fatal;
    return r;
}

int sys_console_cmd(struct thread *td, struct sys_console_cmd_args *uap) {
    int r = 0;
    switch(uap->cmd) {
        case SYS_CONSOLE_CMD_REBOOT:
            kern_reboot(0);
            break;
        case SYS_CONSOLE_CMD_PRINT:
            if(uap->data) {
                printf("[ps4debug-ng] %s\n", uap->data);
            }
            break;
        case SYS_CONSOLE_CMD_JAILBREAK: {
            struct ucred* cred;
            struct filedesc* fd;
            struct thread *curtd;

            curtd = curthread();
            fd = curtd->td_proc->p_fd;
            cred = curtd->td_proc->p_ucred;

            cred->cr_uid = 0;
            cred->cr_ruid = 0;
            cred->cr_rgid = 0;
            cred->cr_groups[0] = 0;
            cred->cr_prison = *prison0;
            fd->fd_rdir = fd->fd_jdir = *rootvnode;
            break;
        }
        case SYS_KERN_CMD_VM_MAP:
            r = sys_kern_vm_map_handle((struct sys_kern_vm_map_args *)uap->data);
            break;
        case SYS_KERN_CMD_RDMSR:
            r = sys_kern_rdmsr_handle((struct sys_kern_rdmsr_args *)uap->data);
            break;
        case SYS_KERN_CMD_HOOK_TRAP_FATAL:
            r = sys_kern_trap_fatal_handle((struct sys_kern_trap_fatal_args *)uap->data);
            break;
        case SYS_KERN_CMD_TRACE_ADD:
            r = sys_kern_trace_add_handle((struct sys_kern_trace_add_args *)uap->data, g_trap_fatal_site);
            break;
        case SYS_KERN_CMD_TRACE_DEL:
            r = sys_kern_trace_del_handle((struct sys_kern_trace_del_args *)uap->data);
            break;
        case SYS_KERN_CMD_TRACE_LIST:
            r = sys_kern_trace_list_handle((struct sys_kern_trace_list_args *)uap->data);
            break;
        case SYS_KERN_CMD_TRACE_READ:
            r = sys_kern_trace_read_handle((struct sys_kern_trace_read_args *)uap->data);
            break;
        case SYS_KERN_CMD_TRACE_CLEAR:
            r = sys_kern_trace_clear_handle();
            break;
        default:
            r = 1;
            break;
    }

    td->td_retval[0] = r;
    return r;
}

void hook_trap_fatal(struct trapframe *tf) {
    printf("#\n# [ps4debug-ng] fatal trap %u err=0x%llX cr2=0x%llX cs=0x%X rflags=0x%llX\n",
           tf->tf_trapno, tf->tf_err, tf->tf_addr, (unsigned)tf->tf_cs, tf->tf_rflags);

    printf("# registers:\n");
    const char regnames[15][8] = { "rdi", "rsi", "rdx", "rcx", "r8 ", "r9 ", "rax", "rbx", "rbp", "r10", "r11", "r12", "r13", "r14", "r15" };
    for(int i = 0; i < 15; i++) {
        uint64_t rv = *(uint64_t *)((uint64_t)tf + (sizeof(uint64_t) * i));
        printf("#    %s 0x%llX\n", regnames[i], rv);
    }
    printf("#    rip 0x%llX\n", tf->tf_rip);
    printf("#    rsp 0x%llX\n", tf->tf_rsp);

    uint64_t sp = 0;
    if ((tf->tf_rsp & 3) == 3) {
        sp = *(uint64_t *)(tf + 1);
    } else {
        sp = (uint64_t)(tf + 1);
    }

    uint64_t kernbase = get_kbase();
    printf("#\n# kernelbase: 0x%llX\n#\n", kernbase);
    uint64_t backlog = 256;
    printf("# backtrace (0x%llX):\n", sp);
    for (int i = 0; i < backlog; i++) {
        uint64_t sv = *(uint64_t *)((sp - (backlog * sizeof(uint64_t))) + (i * sizeof(uint64_t)));
        if (sv > kernbase && sv < kernbase + KERN_TEXT_WINDOW_SIZE) {
            printf("#    %i <kernbase> + 0x%llX\n", i, sv - kernbase);
        }
    }
    printf("#\n");

    kern_reboot(4);
}

void install_syscall(uint32_t n, void *func) {
    struct sysent *p = &sysents[n];
    memset(p, NULL, sizeof(struct sysent));
    p->sy_narg = 8;
    p->sy_call = func;
    p->sy_thrcnt = 1;
}

int install_hooks() {
    cpu_disable_wp();

    install_syscall(PS4DEBUG_SYS_PROC_LIST, sys_proc_list);
    install_syscall(PS4DEBUG_SYS_PROC_RW, sys_proc_rw);
    install_syscall(PS4DEBUG_SYS_PROC_CMD, sys_proc_cmd);

    install_syscall(PS4DEBUG_SYS_KERN_BASE, sys_kern_base);
    install_syscall(PS4DEBUG_SYS_KERN_RW, sys_kern_rw);

    install_syscall(PS4DEBUG_SYS_CONSOLE_CMD, sys_console_cmd);

    cpu_enable_wp();

    // Auto-install hook_trap_fatal only on firmware versions with verified offsets.
    uint64_t kbase = get_kbase();
    uint64_t prep_off = 0;
    uint64_t site_off = trap_fatal_builtin_offset(cachedFirmware, &prep_off);
    if (site_off) {
        (void)install_trap_fatal_hook_site(kbase, kbase + site_off,
                                           prep_off ? (kbase + prep_off) : 0);
    }

    return 0;
}
