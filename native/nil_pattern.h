/* Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
 * SPDX-License-Identifier: MIT */
#ifndef A2E_NIL_PATTERN_H
#define A2E_NIL_PATTERN_H

#include "nil_index.h"

#define NIL_PATTERN_SCRATCH (96u * 1024u)

/* Supply 16-byte aligned scratch. A completed validation returns 1 and
 * either an empty span or a diagnostic valid until scratch is reused.
 * Zero signals a runtime failure, never an invalid pattern. */
int nil_pattern_validate(Span source, void *scratch, Span *error);

#endif
