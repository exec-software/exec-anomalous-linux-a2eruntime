/* Copyright (C) 2008 - 2026 Execute Software.  All rights reserved.
 * SPDX-License-Identifier: MIT
 * Binary NIL v3/v4 framing, matching a2e/inspect_nil.py. This module
 * indexes bytes only. It neither resolves services nor dispatches opcodes. */
#include "nil_index.h"

_Static_assert(sizeof(Index) <= 3 * 1024 * 1024, "NIL index exceeds guest budget");
_Static_assert(NIL_MAX_FUNCTIONS <= UINT16_MAX && NIL_MAX_CONSTANTS <= UINT16_MAX,
               "NIL slot indices must fit in 16 bits");

enum {
    MAX_EDITION = 64 * 1024 * 1024,
    MAX_STRING = 16 * 1024 * 1024,
    MAX_NAME = 4096,
    MAX_MEMBERS = 65536,
    MAX_TYPES = 100000,
    MAX_RECORDS = 1000000,
    MAX_PROBES = 256
};

/* A cursor is always the unconsumed suffix of its section. No aligned
 * multi-byte accesses or pointer advances before the length check. */
static int number(Span *s, uint32_t limit, uint32_t *out) {
    if (s->n < 4) return 0;
    const uint8_t *p = s->p;
    uint32_t v = p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
    if (v > limit) return 0;
    s->p += 4;
    s->n -= 4;
    if (out) *out = v;
    return 1;
}

static int raw(Span *s, uint32_t limit, Span *out) {
    uint32_t n;
    if (!number(s, limit, &n) || n > s->n) return 0;
    out->p = s->p;
    out->n = n;
    s->p += n;
    s->n -= n;
    return 1;
}

/* Metadata excludes NUL and malformed UTF-8. Constant values use raw()
 * instead and may include arbitrary octets, including zero. */
static int text(Span *s, uint32_t limit, int allow_empty, Span *out) {
    Span v;
    if (!raw(s, limit, &v) || (!allow_empty && !v.n)) return 0;
    for (uint32_t i = 0; i < v.n;) {
        uint8_t b = v.p[i++];
        if (!b) return 0;
        if (b < 0x80) continue;
        if (b < 0xc2 || b > 0xf4) return 0;
        uint32_t tail = b < 0xe0 ? 1 : b < 0xf0 ? 2 : 3;
        if (tail > v.n - i) return 0;
        uint8_t next = v.p[i];
        if ((b == 0xe0 && next < 0xa0) || (b == 0xed && next >= 0xa0) ||
            (b == 0xf0 && next < 0x90) || (b == 0xf4 && next >= 0x90)) return 0;
        while (tail--) if ((v.p[i++] & 0xc0) != 0x80) return 0;
    }
    if (out) *out = v;
    return 1;
}

static int names(Span *s, uint32_t count) {
    for (uint32_t i = 0; i < count; ++i)
        if (!text(s, MAX_NAME, 0, 0)) return 0;
    return 1;
}

static int annotations(Span *s) {
    uint32_t count;
    if (!number(s, MAX_MEMBERS, &count)) return 0;
    for (uint32_t i = 0; i < count; ++i) {
        Span a;
        if (!text(s, MAX_STRING, 0, &a) || a.p[0] != '@') return 0;
    }
    return 1;
}

/* Match only the SDK's standard f64 Result ABI. Its canonicalizer strips
 * ASCII whitespace, maps ny::lang to nil::std and unifies text aliases.
 * Include equivalent spellings in the duplicate count. */
enum { RESULT_TYPE, F64_TYPE, TEXT_TYPE };
static int f64_type(Span type, int kind) {
    uint8_t compact[sizeof("nil::std::core::Result<f64,string>") - 1];
    uint32_t n = 0;
    for (uint32_t i = 0; i < type.n; ++i) {
        uint8_t b = type.p[i];
        if (b == ' ' || (uint8_t)(b - 9) <= 4) continue;
        if (n == sizeof compact) return 0;
        compact[n++] = b;
    }
    Span value = {compact, n};
    if (kind == RESULT_TYPE) {
        enum { PREFIX = sizeof("nil::std::core::Result<f64,") - 1 };
        if (n <= PREFIX || compact[n-1] != '>') return 0;
        Span prefix = {compact, PREFIX};
        if (!nil_span_is(prefix,"nil::std::core::Result<f64,") &&
            !nil_span_is(prefix,"ny::lang::core::Result<f64,")) return 0;
        value = (Span){compact + PREFIX, n - PREFIX - 1};
    }
    if (kind == F64_TYPE) return nil_span_is(value,"f64");
    return nil_span_is(value,"text") || nil_span_is(value,"String") ||
           nil_span_is(value,"string") || nil_span_is(value,"str");
}

static int types(Index *db, Span s, int annotated) {
    db->f64_result = 0;
    for (int is_enum = 0; is_enum <= 1; ++is_enum) {
        uint32_t count;
        if (!number(&s, MAX_TYPES, &count)) return 0;
        for (uint32_t i = 0; i < count; ++i) {
            uint32_t members;
            Span type;
            if (!text(&s, MAX_NAME, 0, &type) || !number(&s, MAX_MEMBERS, &members)) return 0;
            int target = is_enum && f64_type(type, RESULT_TYPE);
            int ok = 0, error = 0;
            for (uint32_t j = 0; j < members; ++j) {
                Span name, value;
                if (!text(&s, MAX_NAME, 0, &name) || !text(&s, MAX_NAME, is_enum, &value)) return 0;
                if (target) {
                    if (nil_span_is(name,"Ok") && f64_type(value, F64_TYPE)) ok = 1;
                    if (nil_span_is(name,"Error") && f64_type(value, TEXT_TYPE)) error = 1;
                }
            }
            if (target)
                db->f64_result = !db->f64_result && members == 2 && ok && error ? 1 : 2;
            if (annotated && !annotations(&s)) return 0;
        }
    }
    return !s.n;
}

static int classes(Span s, int annotated) {
    uint32_t count;
    if (!number(&s, MAX_TYPES, &count) || !count) return 0;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t bases, methods;
        if (!names(&s, 1) || !number(&s, 1, 0) || (annotated && !annotations(&s)) ||
            !number(&s, MAX_MEMBERS, &bases) || !names(&s, bases) ||
            !number(&s, MAX_MEMBERS, &methods)) return 0;
        for (uint32_t j = 0; j < methods; ++j) {
            uint32_t params;
            if (!names(&s, 1) || !text(&s, MAX_NAME, 1, 0) || !names(&s, 2) ||
                !number(&s, 3, 0) || !number(&s, MAX_MEMBERS, &params) ||
                !names(&s, params)) return 0;
        }
    }
    return !s.n;
}

/* Linear probing with one-based record IDs. Refuse pathological clusters,
 * and compare the full key even on a hash match. Zero means an empty slot. */
static int slot(const Index *db, Span name, int constant, uint32_t *position) {
    if (!name.p || !name.n || name.n > MAX_NAME) return 0;
    uint32_t hash = 2166136261u;
    for (uint32_t i = 0; i < name.n; ++i) hash = (hash ^ name.p[i]) * 16777619u;
    uint32_t mask = (constant ? NIL_CONSTANT_SLOTS : NIL_FUNCTION_SLOTS) - 1;
    for (uint32_t i = 0; i < MAX_PROBES; ++i) {
        uint32_t pos = (hash + i) & mask;
        uint16_t id = constant ? db->constant_slots[pos] : db->function_slots[pos];
        if (id) {
            Span key = constant ? db->constants[id - 1].name : db->functions[id - 1].name;
            if (key.n != name.n) continue;
            uint32_t j = 0;
            while (j < key.n && key.p[j] == name.p[j]) ++j;
            if (j != key.n) continue;
        }
        *position = pos;
        return 1;
    }
    return 0;
}

int nil_function(const Index *db, Span name, Function *fn) {
    uint32_t pos;
    if (!db || !db->ready || !fn || !slot(db, name, 0, &pos) || !db->function_slots[pos])
        return 0;
    *fn = db->functions[db->function_slots[pos] - 1];
    return 1;
}

int nil_constant(const Index *db, Span name, Span *out) {
    uint32_t pos;
    if (!db || !db->ready || !out || !slot(db, name, 1, &pos) || !db->constant_slots[pos])
        return 0;
    *out = db->constants[db->constant_slots[pos] - 1].value;
    return 1;
}

static int instruction(Span *s, Instruction *ins) {
    if (!text(s, 64, 0, &ins->op) || !number(s, 5, &ins->argc)) return 0;
    for (uint32_t i = 0; i < ins->argc; ++i)
        if (!text(s, MAX_NAME, 1, &ins->args[i])) return 0;
    return number(s, INT32_MAX, &ins->line);
}

int nil_decode(Function fn, Instruction *out, uint32_t capacity) {
    if (!fn.code.p || !out || fn.count > capacity || fn.count > NIL_LAMBDA_FRAME_OPS) return 0;
    for (uint32_t i = 0; i < fn.count; ++i) {
        if (!instruction(&fn.code, &out[i])) return 0;
        for (uint32_t j = out[i].argc; j < 5; ++j) out[i].args[j] = (Span){0};
    }
    return !fn.code.n;
}

static int functions(Index *db, Span s) {
    uint32_t budget = MAX_RECORDS;
    if (!number(&s, NIL_MAX_FUNCTIONS, &db->function_count)) return 0;
    for (uint32_t i = 0; i < db->function_count; ++i) {
        Function *fn = &db->functions[i];
        uint32_t pos;
        if (!text(&s, MAX_NAME, 0, &fn->name) ||
            !slot(db, fn->name, 0, &pos) || db->function_slots[pos] ||
            !number(&s, MAX_MEMBERS, &fn->params) || !names(&s, fn->params) ||
            !number(&s, 0, 0) || !text(&s, MAX_NAME, 1, &fn->result) ||
            !number(&s, 3, 0) || !number(&s, INT32_MAX, 0) || !annotations(&s) ||
            !number(&s, budget, &fn->count)) return 0;
        budget -= fn->count;
        /* A large unselected function is legal. Only a requested frame
         * needs to fit the instruction array supplied to nil_decode. */
        fn->code = s;
        Instruction scratch;
        for (uint32_t j = 0; j < fn->count; ++j)
            if (!instruction(&s, &scratch)) return 0;
        fn->code.n -= s.n;
        db->function_slots[pos] = (uint16_t)(i + 1);
    }
    return !s.n;
}

static int constants(Index *db, Span s) {
    if (!number(&s, NIL_MAX_CONSTANTS, &db->constant_count)) return 0;
    for (uint32_t i = 0; i < db->constant_count; ++i) {
        uint32_t pos;
        if (!text(&s, MAX_NAME, 0, &db->constants[i].name) ||
            !slot(db, db->constants[i].name, 1, &pos) || db->constant_slots[pos] ||
            !raw(&s, MAX_STRING, &db->constants[i].value)) return 0;
        db->constant_slots[pos] = (uint16_t)(i + 1);
    }
    return !s.n;
}

__attribute__((noinline)) int nil_index(Index *db, Span edition) {
    if (!db) return 0;
    db->ready = 0;
    Span table = edition, sections[8] = {0};
    uint32_t magic, version, flags, count;
    if (!edition.p || edition.n > MAX_EDITION ||
        !number(&table, UINT32_MAX, &magic) || magic != 0x004c494e ||
        !number(&table, 4, &version) || version < 3 ||
        !number(&table, 2, &flags) || flags == 1 ||
        !number(&table, 6, &count) || count != version + 2) return 0;

    /* Disjoint in-bounds sections with exact total coverage, in any order.
     * The high words of both 64-bit fields must be zero under MAX_EDITION. */
    uint32_t header = 16 + 20 * count, covered = header;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t tag, offset, size;
        if (!number(&table, 7, &tag) || !tag || tag == 6 || (tag == 7 && version != 4) ||
            sections[tag].n || !number(&table, edition.n, &offset) || offset < header ||
            !number(&table, 0, 0) || !number(&table, edition.n - offset, &size) ||
            !size || !number(&table, 0, 0)) return 0;
        const uint8_t *start = edition.p + offset;
        for (uint32_t j = 1; j <= 7; ++j) {
            Span other = sections[j];
            if (other.n && start < other.p + other.n && other.p < start + size) return 0;
        }
        sections[tag] = (Span){start, size};
        covered += size;
    }
    if (covered != edition.n || !types(db, sections[1], flags) ||
        (version == 4 && !classes(sections[7], flags))) return 0;
    uint32_t tests;
    if (!number(&sections[4], 0, 0) || sections[4].n || !names(&sections[5], 1) ||
        !number(&sections[5], MAX_TYPES, &tests) || !names(&sections[5], tests) ||
        sections[5].n) return 0;

    for (uint32_t i = 0; i < NIL_FUNCTION_SLOTS; ++i) db->function_slots[i] = 0;
    for (uint32_t i = 0; i < NIL_CONSTANT_SLOTS; ++i) db->constant_slots[i] = 0;
    if (!functions(db, sections[2]) || !constants(db, sections[3])) return 0;
    db->ready = 1;
    return 1;
}
