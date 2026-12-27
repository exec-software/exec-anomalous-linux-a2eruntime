/* Copyright (C) 2008 - 2026 Execute Software.  All rights reserved.
 * SPDX-License-Identifier: MIT */
.section .text.entry,"ax",@progbits
.globl _start, startup_gate, read_gate, exit_gate
_start:
    cld
    /* Preserve initial flags until the kernel accepts startup. */
    mov $0,%rax
startup_gate:
    int $0xf4
    test %rax,%rax
    jne .Lerror
    call load_program
    mov %eax,%edi
    jmp .Lexit
.Lerror:
    mov $1,%edi
.Lexit:
    mov $5,%eax
exit_gate:
    int $0xf4
    ud2
/* ANPG v1 uses the System V argument registers in the same order.
 * Return the count only after checking both status and sequence. */
.globl edition_read
edition_read:
    mov %rcx,%r9
    mov $2,%eax
read_gate:
    int $0xf4
    test %rax,%rax
    jne .Lrefused
    cmp %r9,%rcx
    jne .Lrefused
    mov %rdx,%rax
    ret
.Lrefused:
    mov $-1,%rax
    ret
.section .note.GNU-stack,"",@progbits
