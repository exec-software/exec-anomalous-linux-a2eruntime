/* Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
 * SPDX-License-Identifier: MIT
 * Enter with a fresh aligned stack. The signal handler consumes task_exit
 * and returns to the saved host context. There is no guest return address. */
.text
.globl enter_guest
.type enter_guest,@function
enter_guest:
    mov %rdi,%r11
    mov %rsi,%rsp
    mov %rdx,%rdi
    mov $256,%esi
    /* Linux keeps IF set in user mode. Clear arithmetic flags as at startup. */
    pushq $2
    popfq
    jmp *%r11
.section .note.GNU-stack,"",@progbits
