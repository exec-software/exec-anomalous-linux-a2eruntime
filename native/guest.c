/* Copyright (C) 2008 - 2026 Execute Software.  All rights reserved.
 * SPDX-License-Identifier: MIT
 * Freestanding ANPG task. The delivery image only needs the edition gate. */
#include <stdint.h>
#include <stddef.h>
#ifdef A2E_VM
#include "nil_vm.h"
#include "nil_probe.h"
#endif

typedef unsigned char byte;
typedef uint64_t word;
extern word edition_read(word handle, byte *dst, word len, word sequence, word offset);

static word number(const byte *p, unsigned n) {
    word result = 0;
    while (n) result = (result << 8) | p[--n];
    return result;
}

/* LZ4 raw block. Lengths grow by at most 255 per input byte. The caller
 * bounds input to 16 MiB, so length sums cannot overflow a 64-bit word. */
static int length(const byte *src, word size, word *at, word *count) {
    if (*count == 15) {
        byte more;
        do {
            if (*at >= size) return 0;
            more = src[(*at)++];
            *count += more;
        } while (more == 255);
    }
    return 1;
}

static int expand(const byte *src, word size, byte *dst, word capacity) {
    word i = 0, out = 0;
    while (i < size) {
        byte token = src[i++];
        word literals = token >> 4, match = token & 15;
        if (!length(src, size, &i, &literals) || literals > size - i ||
            literals > capacity - out) return 0;
        while (literals--) dst[out++] = src[i++];
        if (i == size) return out == capacity;
        if (size - i < 2) return 0;
        word back = number(src + i, 2);
        i += 2;
        if (!back || back > out || !length(src, size, &i, &match)) return 0;
        match += 4;
        if (match > capacity - out) return 0;
        /* Matches may overlap with their own output. */
        while (match--) {
            dst[out] = dst[out - back];
            ++out;
        }
    }
    return 0;
}

static int nil_sections(const byte *p, word size) {
    if (size < 16 || number(p, 4) != 0x004c494e) return 0;
    word version = number(p + 4, 4), flags = number(p + 8, 4);
    word count = number(p + 12, 4);
    /* Declaration annotations change record contents, not the v3 section map. */
    if (!((version == 3 && (flags == 0 || flags == 2) && count == 5) ||
          (version == 4 && flags == 2 && count == 6))) return 0;
    word end = 16 + 20 * count;
    if (end > size) return 0;
    unsigned seen = 0;
    for (word j = 0; j < count; ++j) {
        const byte *s = p + 16 + 20 * j;
        word tag = number(s, 4), n = number(s + 12, 8);
        if (!tag || tag > 7 || tag == 6 || (seen & (1u << tag)) ||
            number(s + 4, 8) != end || !n || n > size - end) return 0;
        seen |= 1u << tag;
        end += n;
    }
    return end == size && seen == (version == 3 ? 0x3e : 0xbe);
}

int load_program(const byte *d, word length) {
    if (length != 256 || number(d, 8) != 0x0100000147504e41ULL ||
        number(d + 8, 8) != 0x804000 || number(d + 16, 8) != 0x4000000 ||
#ifndef A2E_VM
        number(d + 48, 8) != 2 ||
#endif
        number(d + 40, 8) || !number(d + 24, 8)) return 2;
    word size = number(d + 32, 8);
    if (!size || size > 0x1000000) return 3;
    /* Image data holds two 80-byte records. The descriptor selects a role. */
    const byte *record = (const byte *)0x800000;
    byte role_length = d[64];
#ifdef A2E_VM
    if (role_length > 191) return 4;
    role_length = 0;
    while (role_length < d[64] && d[65 + role_length]) role_length++;
#endif
    if (role_length == 7 && number(d + 65, 7) == 0x706f746b736564ULL) record += 80;
    else if (role_length != 6 || number(d + 65, 6) != 0x726576726573ULL) return 4;
#ifdef A2E_VM
    int clock = PROBE_ACTIVE >= PROBE_LOOPBACK || (PROBE_ACTIVE == PROBE_TIMED && role_length == 7);
    if (number(d + 48, 8) != (clock ? 6u : 2u)) return 2;
#endif
    word expected = number(record + 8, 8);
    if (number(record, 8) != size || !expected || expected > 0x4000000 - size) return 5;
#ifdef A2E_VM
    if (expected + size > VM_RO_BASE - 0x804000) return 5;
#endif
    byte *arena = (byte *)number(d + 8, 8);
    word offset = 0, seq = 1;
    while (offset < size) {
        word n = size - offset > 4096 ? 4096 : size - offset;
        if (edition_read(number(d + 24, 8), arena + offset, n, seq++, offset) != n) return 6;
        offset += n;
    }
    if (!expand(arena, size, arena + size, expected)) return 7;
    if (!nil_sections(arena + size, expected)) return 8;
#ifdef A2E_VM
    return nil_run(arena + size, expected, d);
#else
    return 0;
#endif
}
