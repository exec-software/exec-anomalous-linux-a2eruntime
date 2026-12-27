/* Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
 * SPDX-License-Identifier: MIT
 * ANPG operation 3 (ADR 0158). No handle or address travels with a read.
 * Return -1 on refusal or a malformed receipt. Linked into the VM only. */
.text
.globl monotonic_read, clock_gate
.type monotonic_read,@function
monotonic_read:
    mov %rdi,%r9
    mov %rdi,%rcx
    xor %edi,%edi
    xor %esi,%esi
    xor %edx,%edx
    xor %r8d,%r8d
    mov $3,%eax
clock_gate:
    int $0xf4
    test %rax,%rax
    jne .Lrefused
    cmp %r9,%rcx
    jne .Lrefused
    test %rdx,%rdx
    js .Lrefused
    mov %rdx,%rax
    ret
.Lrefused:
    mov $-1,%rax
    ret
.size monotonic_read,.-monotonic_read
.section .note.GNU-stack,"",@progbits
