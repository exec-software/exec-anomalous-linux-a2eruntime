/* Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
 * SPDX-License-Identifier: MIT */
#ifndef A2E_NIL_DATA_H
#define A2E_NIL_DATA_H
#include "nil_index.h"

/* Output is disjoint scratch storage owned by the caller. On success the
 * reply spans refer into its first *used bytes. Discard all spans on refusal. */
int nil_data_request(Span op, Span source, Span argument, int64_t index,
                     uint8_t *output, uint32_t capacity, uint32_t *used,
                     Span *items, uint32_t item_cap, uint32_t *count, _Bool message_envelope);
#endif
