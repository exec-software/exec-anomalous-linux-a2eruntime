/* Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
 * SPDX-License-Identifier: MIT */
/* Only the Linux interpreter uses a separate constant pool in the task
 * arena. The signed delivery loader still uses guest.ld. */
ENTRY(_start)
SECTIONS {
    .text 0x400000 : { *(.text.entry) *(.text .text.*) }
    .rodata VM_RO_BASE : { *(.rodata .rodata.*) }
    .forbidden : { *(.data .data.* .bss .bss.* .got* .plt* .init* .fini* COMMON) }
    /DISCARD/ : { *(.comment .eh_frame* .note*) }
}
ASSERT(SIZEOF(.text) <= 0x8000, "Guest exceeds the ANEL executable window")
ASSERT(SIZEOF(.rodata) <= VM_RO_BYTES, "Interpreter constant pool overflow")
ASSERT(SIZEOF(.forbidden) == 0, "Guest needs unsupported state")
