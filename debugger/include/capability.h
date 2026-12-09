// SPDX-License-Identifier: GPL-3.0-only

#ifndef _CAPABILITY_H
#define _CAPABILITY_H

// Capability level reported after the NUL in the CMD_BRANDING reply.
// It is independent of PS4DEBUG_NG_VERSION_STR; bump it only for new wire features.
//   1.0 - 0xBDAACC04 bulk write
//   1.1 - content-verified process writes, truthful terminal status
//   1.2 - CMD_DEBUG_ATTACH accepts an optional debug_port (see debug_port.h)
//   1.3 - extended kernel inspection, safe PTE-validated kern R/W, DMAP phys R/W,
//         VA->PA probe, kernel Zydis disasm/xrefs, kernel AOB scan, trap_fatal hook
//   1.4 - non-blocking kernel function entry tracing (CMD_KERN_TRACE_*)
#define PACKET_CAPABILITY_LEVEL "1.4"

// Minimum level at which clients may send the 12-byte CMD_DEBUG_ATTACH body.
#define CAPABILITY_DEBUG_ATTACH_PORT "1.2"

// Minimum level advertising the extended 0xBDCCxxxx kernel commands.
#define CAPABILITY_KERN_EXTENDED "1.3"

// Minimum level advertising non-blocking kernel function entry tracing (0xBDCC0030-0xBDCC0034).
#define CAPABILITY_KERN_TRACE "1.4"

#endif
