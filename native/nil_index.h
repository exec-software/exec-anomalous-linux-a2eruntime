/* Copyright (C) 2008 - 2026 Execute Software.  All rights reserved.
 * SPDX-License-Identifier: MIT */
#ifndef A2E_NIL_INDEX_H
#define A2E_NIL_INDEX_H

#include <stdint.h>

typedef struct { const uint8_t *p; uint32_t n; } Span;
typedef struct { Span name; uint32_t params, count; Span code, result; } Function;
typedef struct { Span op; uint32_t argc; Span args[5]; uint32_t line; } Instruction;

enum {
    NIL_MAX_FUNCTIONS = 20000,
    NIL_MAX_CONSTANTS = 40000,
    NIL_MAX_FRAME_OPS = 8192,
    /* The Lambda bridge dispatcher needs 9,459 decoded instructions. */
    NIL_LAMBDA_FRAME_OPS = 10240,
    NIL_FUNCTION_SLOTS = 32768,
    NIL_CONSTANT_SLOTS = 65536
};

/* The caller owns this arena storage and keeps the edition immutable while
 * any index, function, constant or decoded instruction refers to its bytes. */
typedef struct {
    Function functions[NIL_MAX_FUNCTIONS];
    struct { Span name, value; } constants[NIL_MAX_CONSTANTS];
    uint16_t function_slots[NIL_FUNCTION_SLOTS], constant_slots[NIL_CONSTANT_SLOTS];
    uint32_t function_count, constant_count, ready;
    uint32_t f64_result; /* 0 absent, 1 unique and valid, 2 incompatible */
} Index;

static inline int nil_span_is(Span s, const char *literal) {
    uint32_t i = 0;
    while (literal[i]) {
        if (i == s.n || s.p[i] != (uint8_t)literal[i]) return 0;
        ++i;
    }
    return i == s.n;
}

/* All operations return nonzero on success. Indexing checks framing and
 * uniqueness. The executor must check supported opcodes, arities and types. */
int nil_index(Index *db, Span edition);
int nil_function(const Index *db, Span name, Function *fn);
int nil_constant(const Index *db, Span name, Span *out);
int nil_decode(Function fn, Instruction *out, uint32_t capacity);

#endif
