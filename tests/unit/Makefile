# SPDX-License-Identifier: GPL-3.0-only
#
# Host-side unit tests (built with the host compiler, not the PS4 toolchain).
#
#   make -C tests/unit         - build and run all unit tests
#   make -C debugger test      - same, from the debugger directory

HOSTCC	?=	cc
ROOT	:=	$(abspath $(CURDIR)/../..)
INCS	:=	-iquote $(ROOT)/debugger/include -iquote $(ROOT)
CFLAGS	:=	-O2 -std=c11 -Wall -Wextra -Werror $(INCS)

TESTS	:=	test_debug_port test_capability test_attach_wait test_attach_session test_kern_ptwalk test_kern_disasm_aob test_kern_trace

.PHONY: all clean

all: $(TESTS)
	@for t in $(TESTS); do ./$$t || exit 1; done

test_debug_port: test_debug_port.c $(ROOT)/debugger/include/debug_port.h
	$(HOSTCC) $(CFLAGS) -o $@ $<

test_capability: test_capability.c $(ROOT)/debugger/include/capability.h $(ROOT)/version.h
	$(HOSTCC) $(CFLAGS) -DSERVER_C_PATH='"$(ROOT)/debugger/source/server.c"' -o $@ $<

test_attach_wait: test_attach_wait.c $(ROOT)/debugger/include/attach_wait.h
	$(HOSTCC) $(CFLAGS) -o $@ $<

test_kern_ptwalk: test_kern_ptwalk.c $(ROOT)/debugger/include/kern_ptwalk_logic.h
	$(HOSTCC) $(CFLAGS) -o $@ $<

ZYDIS_C := $(ROOT)/debugger/third_party/zydis/Zydis.c
ZYDIS_H := $(ROOT)/debugger/third_party/zydis/Zydis.h
zydis_host.o: $(ZYDIS_C) $(ZYDIS_H)
	$(HOSTCC) -O2 -std=c11 -I$(ROOT)/debugger/third_party/zydis -DZYAN_NO_LIBC -DNDEBUG -w -c -o $@ $(ZYDIS_C)

test_kern_disasm_aob: test_kern_disasm_aob.c $(ROOT)/debugger/include/disasm_util.h $(ROOT)/debugger/include/aob_scan.h zydis_host.o
	$(HOSTCC) $(CFLAGS) -I$(ROOT)/debugger/third_party/zydis -DZYAN_NO_LIBC -DNDEBUG -o $@ $< zydis_host.o

UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)
ifeq ($(UNAME_S)-$(UNAME_M),Linux-x86_64)
KTRACE_ASM_OBJ := ktrace_asm_host.o
ktrace_asm_host.o: $(ROOT)/kdebugger/source/ktrace_asm.s
	$(HOSTCC) -c -o $@ $<
else
KTRACE_ASM_OBJ :=
endif

test_kern_trace: test_kern_trace.c $(ROOT)/debugger/include/kern_trace_logic.h $(ROOT)/debugger/include/kern_trace_zydis.h zydis_host.o $(KTRACE_ASM_OBJ)
	$(HOSTCC) $(CFLAGS) -pthread -I$(ROOT)/debugger/third_party/zydis -DZYAN_NO_LIBC -DNDEBUG -o $@ $< zydis_host.o $(KTRACE_ASM_OBJ)

# Builds the real debug.c against the libPS4 headers, with a fake kernel.
# The -Wno-* flags only cover warnings that debug.c and the SDK headers
# already produce on the host.
SESSION_CFLAGS := -O1 -std=gnu11 -Wall -Wextra -Werror -I$(ROOT)/ps4-payload-sdk/libPS4/include \
	-iquote $(ROOT)/debugger/include -iquote $(ROOT) -Wno-unused-parameter \
	-Wno-ignored-qualifiers -Wno-builtin-declaration-mismatch -Wno-packed-not-aligned \
	-Wno-stringop-overread -Wno-array-bounds

test_attach_session: test_attach_session.c $(ROOT)/debugger/source/debug.c $(ROOT)/debugger/include/attach_wait.h
	$(HOSTCC) $(SESSION_CFLAGS) -o $@ $<

clean:
	rm -f $(TESTS) zydis_host.o ktrace_asm_host.o
