/* Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
 * SPDX-License-Identifier: MIT */
ENTRY(_start)
SECTIONS {
    . = 0x400000;
    .text : { *(.text.entry) *(.text .text.*) *(.rodata .rodata.*) }
    .forbidden : { *(.data .data.* .bss .bss.* .got* .plt* .init* .fini* COMMON) }
    /DISCARD/ : { *(.comment .eh_frame* .note*) }
}
ASSERT(SIZEOF(.text) <= 0x8000, "Guest exceeds the ANEL executable window")
ASSERT(SIZEOF(.forbidden) == 0, "Guest needs unsupported state")
