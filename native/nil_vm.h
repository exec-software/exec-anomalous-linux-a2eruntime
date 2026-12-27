/* Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
 * SPDX-License-Identifier: MIT */
#ifndef A2E_NIL_VM_H
#define A2E_NIL_VM_H
#include <stdint.h>

/* Private completion record in the task's RW page, separate from the launch.
 * No guest-supplied pointer survives the boundary. */
enum { NIL_INT = 1, NIL_BOOL, NIL_TEXT, NIL_SOME, NIL_NONE };
typedef struct {
    uint32_t steps, calls, kind, length;
    int64_t number;
    uint8_t text[2048];
    uint32_t written, globals, patterns;
    uint8_t console[1024];
    /* Only code metadata is returned on refusal, never arguments or locals. */
    uint32_t line;
    char symbol[128], operation[65], target[96];
} NilResult;
#define NIL_RESULT ((NilResult *)(uintptr_t)0x800100)
_Static_assert(sizeof(NilResult) <= 4096-256, "completion record overflows RW page");

int nil_run(const uint8_t *data, uint64_t size, const uint8_t *desc);
#endif
