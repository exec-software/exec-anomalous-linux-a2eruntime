/* Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
 * SPDX-License-Identifier: MIT */
ENTRY(_start)
SECTIONS {
    . = 0x400000;
    /* objcopy exports only .text. Include Dimension's large-model code
     * and literals in the same bounded ANEL window as ordinary code. */
    .text : {
        *(.text.entry)
        *(.text .text.* .ltext .ltext.*)
        *(.rodata .rodata.* .lrodata .lrodata.*)
    }
    .forbidden : {
        *(.data .data.* .bss .bss.* .ldata .ldata.* .lbss .lbss.*)
        *(.got* .plt* .init* .fini* COMMON)
    }
    /DISCARD/ : { *(.comment .eh_frame* .note*) }
}
ASSERT(SIZEOF(.text) <= 0x8000, "Guest exceeds the ANEL executable window")
ASSERT(load_program >= ADDR(.text) && load_program < ADDR(.text) + SIZEOF(.text),
       "Delivery routine is outside the ANEL executable window")
ASSERT(SIZEOF(.forbidden) == 0, "Guest needs unsupported state")
