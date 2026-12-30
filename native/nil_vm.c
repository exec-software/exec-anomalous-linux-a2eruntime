/* Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
 * SPDX-License-Identifier: MIT
 *
 * A bounded, freestanding interpreter. Index, call frames and transient text
 * live in the untouched arena suffix. Values never own host pointers. There
 * is no ambient service dispatch or fallback to the Linux VM. */
#include "nil_vm.h"
#include "nil_index.h"
#include "nil_pattern.h"
#include "nil_data.h"
#include "nil_probe.h"
#include <stddef.h>

enum { DEPTH = 16, CODE = 16384, GLOBALS = 3072, STACK = 128, CONFIG = 4, REPLY = 128 };
/* Preserve decimal literals as spans until use. Only the exact integer
 * subset has arithmetic, comparison and conversion support. */
enum { DECIMAL_LITERAL = NIL_NONE + 1, RECORD, VARIANT, ARRAY, SNAPSHOT_BYTES };
/* A value fits in two machine words. Aggregates need a cell index and a
 * type span. Scalars use the same storage for their 64-bit number. */
typedef struct {
    uint8_t kind;
    uint16_t id;
    uint32_t length;
    union { int64_t num; const uint8_t *bytes; };
} Value;
_Static_assert(SNAPSHOT_BYTES <= UINT8_MAX && SESSION_CELLS <= UINT16_MAX && sizeof(Value) == 16, "guest value layout");

static Span span(Value v) { return (Span){v.bytes,v.length}; }
static Value named(uint8_t kind, uint16_t id, Span s) {
    return (Value){kind,id,s.n,{.bytes=s.p}};
}
typedef struct {
    uint32_t pc, count, base, used, returns_void;
    Span names[WIDE_LOCALS];
    Value locals[WIDE_LOCALS];
    Span name;
    Instruction *code;
} Frame;
typedef struct {
    uint32_t depth, sp, used;
    uint32_t argc, entry, requests, ticks, desktop, hex_draws, network_step, received, slot;
    int64_t listener, removal;
    uint32_t global_count, cells_used, cell_limit, send_state, turn, clients;
    /* Keep hot stack and text arena fields together for short x86 offsets. */
    uint8_t *strings;
    uint32_t text_limit, served, history_recovered;
    Value stack[STACK];
    Span current;
    Instruction *last;
    Span instance, config[CONFIG], argv[STACK];
    Index db;
    Frame frames[DEPTH];
    /* Split a single instruction pool between the active functions. */
    Instruction code[CODE];
    struct { Span name; Value value; } globals[GLOBALS];
    const uint8_t *setup_witness;
    Span setup_identity;
    Span reply[REPLY];
    int64_t peers[SESSION_CLIENTS + SURFACE_POSTS];
    _Alignas(16) uint8_t scratch[NIL_PATTERN_SCRATCH];
    /* Append the bounded text pool after the variable-size aggregate pool. */
    struct { Span name; Value value; uint32_t first, capacity; } cells[];
} Machine;

static int same(Span a, Span b) {
    if (a.n != b.n) return 0;
    for (uint32_t i = 0; i < a.n; i++) if (a.p[i] != b.p[i]) return 0;
    return 1;
}
#define IS nil_span_is
static Value integer(int64_t n) { return (Value){.kind=NIL_INT, .num=n}; }
static Value boolean(int n) { return (Value){.kind=NIL_BOOL, .num=!!n}; }
static Value string(Span s) { return named(NIL_TEXT,0,s); }
static int numeric(Value v) { return v.kind == NIL_INT || v.kind == NIL_BOOL; }
/* Only PUSH_CONST admits a hexadecimal prefix. Counts and ports remain
 * decimal. Accumulate with the sign so INT64_MIN is representable. */
static int parse_integer(Span s, int64_t *out, int literal) {
    if (!s.n) return 0;
    int negative = s.p[0] == '-';
    uint32_t i = negative || s.p[0] == '+';
    unsigned base = 10;
    if (literal && s.n >= i + 2 && s.p[i] == '0' && (s.p[i+1] | 32) == 'x') {
        base = 16;
        i += 2;
    } else if (s.n > 20 || s.p[0] == '+') return 0;
    if (i == s.n) return 0;
    int64_t n = 0;
    for (; i < s.n; ++i) {
        unsigned c = s.p[i], d = c - '0';
        if (d > 9) {
            c |= 32;
            if (base != 16 || c < 'a' || c > 'f') return 0;
            d = c - 'a' + 10;
        }
        if (__builtin_mul_overflow(n,base,&n) ||
            __builtin_add_overflow(n,negative ? -(int)d : (int)d,&n)) return 0;
    }
    *out = n;
    return 1;
}
static int decimal(Span s, int64_t *out) { return parse_integer(s,out,0); }
static int fractional(Span s) {
    if (!s.n || s.n > 32) return 0;
    uint32_t start = s.p[0] == '-', point = 0;
    for (uint32_t i = start; i < s.n; ++i) {
        if (s.p[i] == '.' && i > start && !point && i + 1 < s.n) point = i;
        else if (s.p[i] < '0' || s.p[i] > '9') return 0;
    }
    return point != 0;
}
static int push(Machine *m, Value v) {
    if (m->sp >= STACK) return 0;
    m->stack[m->sp++] = v;
    return 1;
}
static int push_integer(Machine *m, int64_t n) { return push(m, integer(n)); }
static int push_boolean(Machine *m, int n) { return push(m, boolean(n)); }
static int push_string(Machine *m, Span s) { return push(m, string(s)); }
static int enter(Machine *m, Span name, uint32_t argc) {
    Function fn;
    if (m->depth >= DEPTH || m->sp < argc || NIL_RESULT->calls >= PROBE_LIMITS->calls ||
        !nil_function(&m->db, name, &fn) || fn.params != argc || !fn.count || fn.count > CODE) return 0;
    Frame *f = &m->frames[m->depth];
    f->code = m->depth ? f[-1].code + f[-1].count : m->code;
    if (fn.count > (uint32_t)(m->code + CODE - f->code) ||
        !nil_decode(fn, f->code, PROBE_LIMITS->frame_ops)) return 0;
    f->name = fn.name;
    f->returns_void = IS(fn.result,"void");
    ++m->depth;
    f->pc = f->used = 0;
    f->count = fn.count;
    f->base = m->sp - argc;
    ++NIL_RESULT->calls;
    return 1;
}
static int payload_type(Value v, Span type);
static int global(Machine *m, Instruction *ins, uint32_t available) {
    Span name = ins->args[0];
    uint32_t i = 0;
    while (i < m->global_count && !same(m->globals[i].name, name)) ++i;
    int store = IS(ins->op,"STORE_GLOBAL");
    if (store ? (!available || i >= GLOBALS) : i == m->global_count) return 0;
    Value v = store ? m->stack[m->sp - 1] : m->globals[i].value;
    if (ins->argc == 2) {
        Span type = ins->args[1];
        if (!payload_type(v,type) || (IS(type,"i32") && (v.num < INT32_MIN || v.num > INT32_MAX))) return 0;
    }
    if (!store) return push(m, v);
    if (i == m->global_count) m->globals[m->global_count++].name = name;
    m->globals[i].value = v;
    --m->sp;
    return 1;
}
static int jump(Frame *f, Span target) {
    uint32_t dest = 0;
    for (uint32_t i = 0; i < f->count; ++i) {
        Instruction *ins = &f->code[i];
        if (IS(ins->op, "LABEL") && ins->argc == 1 && same(ins->args[0], target)) {
            if (dest) return 0;
            dest = i + 1;
        }
    }
    if (!dest || dest >= f->count) return 0;
    f->pc = dest;
    return 1;
}
#define OPCODES(X) \
    X(STR_CONCAT) X(CMP_EQ) X(CMP_NE) X(DIV) X(MOD) \
    X(BIT_AND) X(BIT_OR) X(MUL) X(SHL) X(SHR) \
    X(ADD) X(SUB) X(CMP_LT) X(CMP_GT) X(CMP_GE) \
    X(CMP_LE) X(RET) X(POP) X(LABEL) X(PUSH_CONST_STR) \
    X(PUSH_CONST) X(LOAD_GLOBAL) X(STORE_GLOBAL) X(LOAD_LOCAL) X(STORE_LOCAL) \
    X(NEW_ARRAY_LITERAL) X(NEW_STRUCT) X(SET_FIELD) X(GET_FIELD) X(SET_INDEX) \
    X(GET_INDEX) X(LEN) X(NEW_VARIANT) X(IS_VARIANT) X(UNWRAP_VARIANT) \
    X(NEG) X(JMP) X(JMP_IF) X(JMP_IF_NOT) X(CALL) \
    X(INTEROP_CALL) X(TIME_SLEEP) X(STRLEN) X(CAST) X(NOT) X(MATH_FLOOR) X(TIME_NOW) X(TO_STRING)
#define ENUM(name) OP_##name,
enum { OPCODES(ENUM) OP_UNKNOWN };
#undef ENUM
#define NAME(name) #name "\0"
static const char mnemonics[] __attribute__((aligned(1))) = OPCODES(NAME);
#undef NAME
#undef OPCODES

static uint32_t opcode(Span op) {
    const char *name = mnemonics;
    for (uint32_t i = 0; i < OP_UNKNOWN; ++i) {
        if (IS(op,name)) return i;
        while (*name++) {}
    }
    return OP_UNKNOWN;
}

/* Values retain their literal spans, including the existing non-integral
 * global constants. Arithmetic consumes only exact decimal integers. */
static int exact(Value *v) {
    Span t=span(*v);
    if (fractional(t)) {
        while (t.n && t.p[t.n-1]=='0') --t.n;
        if (!t.n || t.p[t.n-1]!='.') return 0;
        --t.n;
    }
    int64_t i;
    if (!decimal(t,&i) || i < -9007199254740992LL || i > 9007199254740992LL) return 0;
    *v=integer(i);
    return 1;
}
/* Every borrowed span that survives the current turn is copied once
 * into the private, append-only text pool. */
static int append_text(Machine *m, Span text) {
    if (text.n > m->text_limit - m->used) return 0;
    for (uint32_t i = 0; i < text.n; ++i) m->strings[m->used++] = text.p[i];
    return 1;
}
static int lower_hex(Span text) {
    for (uint32_t i = 0; i < text.n; ++i) {
        uint8_t c = text.p[i];
        if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f')) return 0;
    }
    return 1;
}
static int binary(Machine *m, Instruction *ins, uint32_t op, Value a, Value b) {
    if ((op == OP_STR_CONCAT) && !ins->argc) {
        Span joined = {m->strings + m->used, a.length + b.length};
        return a.kind == NIL_TEXT && b.kind == NIL_TEXT && append_text(m,span(a)) &&
               append_text(m,span(b)) && push_string(m, joined);
    }
    if (a.kind == DECIMAL_LITERAL && b.kind == DECIMAL_LITERAL) {
        if (!exact(&a) || !exact(&b)) return 0;
        if (op == OP_SUB && ins->argc==1 && IS(ins->args[0],"f64") && a.num==b.num)
            return push(m, named(DECIMAL_LITERAL,0,((Span){(const uint8_t*)"0",1})));
        if (ins->argc) return 0;
        if (op != OP_CMP_EQ && op != OP_CMP_NE) goto order;
    }
    if ((op == OP_CMP_EQ) || (op == OP_CMP_NE)) {
        int eq;
        if (a.kind == NIL_TEXT && b.kind == NIL_TEXT) eq = same(span(a), span(b));
        else if (numeric(a) && numeric(b)) eq = a.num == b.num;
        else return 0;
        return !ins->argc && push_boolean(m, eq != (op == OP_CMP_NE));
    }
    if (a.kind == NIL_TEXT && b.kind == NIL_TEXT && !ins->argc) {
        uint32_t i = 0;
        while (i < a.length && i < b.length && a.bytes[i] == b.bytes[i]) ++i;
        int64_t cmp = i < a.length && i < b.length ? (int)a.bytes[i] - b.bytes[i]
                                                  : (int64_t)a.length - b.length;
        a = integer(cmp);
        b = integer(0);
        goto order;
    }
    if (!numeric(a) || !numeric(b)) return 0;
    int narrow = ins->argc == 1 && IS(ins->args[0],"i32");
    int wide = ins->argc == 1 && IS(ins->args[0],"i64");
    if (narrow && (a.num < INT32_MIN || a.num > INT32_MAX || b.num < INT32_MIN || b.num > INT32_MAX)) return 0;
    if (((op == OP_DIV) || (op == OP_MOD)) && (narrow || wide)) {
        if (!b.num || (a.num == (narrow ? INT32_MIN : INT64_MIN) && b.num == -1)) return 0;
        return push_integer(m, (op == OP_DIV) ? a.num / b.num : a.num % b.num);
    }
    if (wide && a.kind == NIL_INT && b.kind == NIL_INT) {
        if (op == OP_BIT_AND) return push_integer(m, a.num & b.num);
        int64_t product;
        if (op == OP_MUL) return !__builtin_mul_overflow(a.num,b.num,&product) && push_integer(m,product);
    }
    if (narrow) {
        if (op == OP_BIT_AND) return push_integer(m,a.num & b.num);
        if (op == OP_BIT_OR) return push_integer(m,a.num | b.num);
        if (op == OP_MUL) {
            int64_t n = a.num * b.num;
            return n >= INT32_MIN && n <= INT32_MAX && push_integer(m,n);
        }
        if (a.num >= 0 && (uint64_t)b.num < 32) {
            if (op == OP_SHL) return (a.num << b.num) <= INT32_MAX && push_integer(m,a.num << b.num);
            if (op == OP_SHR) return push_integer(m,a.num >> b.num);
        }
    }
    if ((op == OP_ADD) || (op == OP_SUB)) {
        if (ins->argc && !wide && !narrow) return 0;
        int64_t n;
        if ((op == OP_ADD) ? __builtin_add_overflow(a.num, b.num, &n)
                          : __builtin_sub_overflow(a.num, b.num, &n)) return 0;
        if (narrow && (n < INT32_MIN || n > INT32_MAX)) return 0;
        return push_integer(m, n);
    }
    if (ins->argc) return 0;
order:
    if (op == OP_CMP_LT) return push_boolean(m, a.num < b.num);
    if (op == OP_CMP_GT) return push_boolean(m, a.num > b.num);
    if (op == OP_CMP_GE) return push_boolean(m, a.num >= b.num);
    if (op == OP_CMP_LE) return push_boolean(m, a.num <= b.num);
    return 0;
}

/* Array and record headers contain an element count. Elements are added in
 * declaration order. Only the record currently being constructed can grow. */
static int aggregate(Machine *m, int kind, Span type, uint32_t size) {
    if (size >= m->cell_limit - m->cells_used || size > m->sp) return 0;
    uint32_t id = m->cells_used++;
    m->cells[id].value = integer(size);
    m->cells[id].first = id + 1;
    m->cells[id].capacity = size;
    m->sp -= size;
    for (uint32_t i = 0; i < size; ++i)
        m->cells[m->cells_used++].value = m->stack[m->sp+i];
    return push(m, named(kind,id,type));
}
static int member(Machine *m, Span field_name, int store, uint32_t available) {
    if (available < 1u + store) return 0;
    Value v = m->stack[m->sp - 1 - store];
    if (v.kind != RECORD) return 0;
    uint32_t start = v.id + 1;
    uint32_t end = start + (uint32_t)m->cells[v.id].value.num;
    for (uint32_t i = start; i < end; ++i) {
        if (!same(m->cells[i].name, field_name)) continue;
        if (store) {
            /* The SDK's StructValue copies share StructData. Store back
             * through the same field so aliases observe revocation and
             * other in-place updates across calls. */
            Value old = m->cells[i].value, replacement = m->stack[m->sp-1];
            if (old.kind != replacement.kind ||
                ((old.kind == RECORD || old.kind == VARIANT || old.kind == ARRAY)
                 && !same(span(old), span(replacement)))) return 0;
            m->cells[i].value = replacement;
            --m->sp;
            return 1;
        }
        m->stack[m->sp-1] = m->cells[i].value;
        return 1;
    }
    if (!store || end != m->cells_used || end == m->cell_limit) return 0;
    m->cells[end].name = field_name;
    m->cells[end].value = m->stack[--m->sp];
    ++m->cells_used;
    ++m->cells[v.id].value.num;
    return 1;
}
static int variant(Machine *m, Span type, Span name, Value payload) {
    if (m->cells_used >= m->cell_limit) return 0;
    uint32_t id = m->cells_used++;
    m->cells[id].name = name;
    m->cells[id].value = payload;
    return push(m, named(VARIANT,id,type));
}
static int payload_type(Value v, Span type) {
    if (v.kind == NIL_INT && IS(type,"u8")) return (uint64_t)v.num <= 255;
    if (v.kind == ARRAY)
        return type.n > 7 && IS((Span){type.p,6},"array<") && type.p[type.n-1] == '>' &&
               same(span(v), (Span){type.p+6,type.n-7});
    static const struct { uint8_t kind; const char *type; } scalar[] = {
        {NIL_BOOL,"bool"}, {NIL_TEXT,"text"}, {NIL_INT,"i64"}, {NIL_INT,"i32"}, {DECIMAL_LITERAL,"f64"}
    };
    for (uint32_t i = 0; i < sizeof scalar / sizeof *scalar; ++i)
        if (v.kind == scalar[i].kind && IS(type,scalar[i].type)) return 1;
    return (v.kind == RECORD || v.kind == VARIANT) && same(type,span(v));
}
/* An array value aliases its header. Growth moves only the elements, so
 * all locals and records holding the same array observe the append. */
static int element(Value *item, Span type) {
    if (item->kind == NIL_INT && (uint64_t)item->num <= 1 && IS(type,"bool"))
        *item = boolean(item->num);
    return payload_type(*item,type);
}
static int array_push(Machine *m, Value v, Value item) {
    if (v.kind != ARRAY || !element(&item,span(v))) return 0;
    uint32_t id = v.id, size = (uint32_t)m->cells[id].value.num;
    uint32_t first = m->cells[id].first;
    if (size == m->cells[id].capacity) {
        uint32_t cap = size ? 2 * size : 4;
        if (cap > m->cell_limit - m->cells_used) return 0;
        uint32_t next = m->cells_used;
        m->cells_used += cap;
        for (uint32_t i = 0; i < size; ++i)
            m->cells[next + i].value = m->cells[first + i].value;
        m->cells[id].first = first = next;
        m->cells[id].capacity = cap;
    }
    m->cells[first + size].value = item;
    ++m->cells[id].value.num;
    return 1;
}
#define LITERAL(s) ((Span){(const uint8_t *)(s), sizeof(s)-1})
/* The SDK consumes a full signed base-10 text span. Keep syntax and
 * overflow errors distinct, including INT64_MIN and a leading plus sign. */
static int convert_integer(Machine *m, Span type, Span text) {
    int negative = text.n && text.p[0] == '-';
    uint32_t i = negative || (text.n && text.p[0] == '+');
    int64_t value = 0;
    Span error = {0};
    if (!text.n) error = LITERAL("convert.try_to_i64: value is empty");
    else if (i == text.n) error = LITERAL("convert.try_to_i64: value has no digits");
    for (; i < text.n; ++i) {
        int d = text.p[i] - '0';
        if (d < 0 || d > 9) {
            error = LITERAL("convert.try_to_i64: value contains a digit outside the requested base");
            break;
        }
        if (__builtin_mul_overflow(value,10,&value) ||
            __builtin_add_overflow(value,negative ? -d : d,&value)) {
            error = LITERAL("convert.try_to_i64: value is outside the i64 range");
            break;
        }
    }
    if (error.n) return variant(m, type, LITERAL("Result::Error"), string(error));
    return variant(m, type, LITERAL("Result::Ok"), integer(value));
}
static int request(Machine *m) {
    Value index = m->stack[--m->sp], arg = m->stack[--m->sp];
    Value source = m->stack[--m->sp], op = m->stack[--m->sp];
    if (index.kind != NIL_INT || arg.kind != NIL_TEXT || source.kind != NIL_TEXT || op.kind != NIL_TEXT)
        return 0;
    uint32_t used = 0, count = 0, left = m->text_limit - m->used;
    /* The larger asset text pool does not raise the NILData output budget. */
    if (left > (1u << 20)) left = 1u << 20;
    if (!nil_data_request(span(op), span(source), span(arg), index.num, m->strings + m->used,
                          left, &used, m->reply, REPLY, &count,
                          PROBE_LIVE == PROBE_HISTORY_EDIT || PROBE_LIVE == PROBE_CHECKPOINT ||
                          PROBE_LIVE == PROBE_HISTORY_REPLAY) ||
        used > left || count > REPLY) return 0;
    m->used += used;
    for (uint32_t i = 0; i < count; ++i)
        if (!push_string(m, m->reply[i])) return 0;
    return aggregate(m, ARRAY, LITERAL("text"), count);
}

/* Packed (name length, directory flag, size, modified_ms, name bytes)
 * records on the x86-64 channel. Names refer to a durable copy in the
 * guest arena, so subsequent replies cannot overwrite the array. */
static int directory_entries(Machine *m, Span data, int64_t count, Value *out) {
    typedef struct __attribute__((packed,may_alias)) {
        uint8_t length, directory;
        int64_t size, modified;
    } Entry;
    _Static_assert(sizeof(Entry) == 18, "directory entry wire layout");
    Span type = LITERAL("nil::std::io::RootedDirectoryEntry");
    if ((uint64_t)count > data.n / (sizeof(Entry)+1)) return 0;
    for (int64_t i = 0; i < count; ++i) {
        if (data.n < sizeof(Entry)) return 0;
        const Entry *entry = (const Entry *)data.p;
        uint32_t bytes = sizeof(Entry) + entry->length;
        if (!entry->length || bytes > data.n || entry->directory > 1 ||
            entry->size < 0 || (entry->directory && entry->size)) return 0;
        Span name = {data.p + sizeof(Entry),entry->length};
        Span kind = entry->directory ? LITERAL("directory") : LITERAL("file");
        if (!aggregate(m,RECORD,type,0) ||
            !push_string(m,name) || !member(m,LITERAL("name"),1,2) ||
            !push_string(m,kind) || !member(m,LITERAL("kind"),1,2) ||
            !push_integer(m,entry->size) || !member(m,LITERAL("size"),1,2) ||
            !push_integer(m,entry->modified) || !member(m,LITERAL("modified_ms"),1,2)) return 0;
        data.p += bytes;
        data.n -= bytes;
    }
    if (data.n || !aggregate(m,ARRAY,type,(uint32_t)count)) return 0;
    *out = m->stack[--m->sp];
    return 1;
}

/* One readiness set for the listener, then one for the accepted peer.
 * Only a successful reply advances the cursor. The host also checks the
 * interleaved profile operations, socket endpoints and exact HTTP bytes. */
enum { NO_TOKEN, LISTENER, PEER };
enum { NEW_TOKEN = 3, LISTENER_READY, PEER_READY, ADDRESS, RECEIVE_COUNT, RECEIVED_TEXT, SEND_COUNT };
typedef struct { uint8_t op, token, reply; } SocketStep;
static const SocketStep health_steps[] = {
    {PROBE_LISTEN, NO_TOKEN, NEW_TOKEN},
    {PROBE_BLOCKING, LISTENER, 0}, {PROBE_WATCH, LISTENER, 1},
    {PROBE_WAIT, NO_TOKEN, 1}, {PROBE_NEXT, NO_TOKEN, LISTENER_READY},
    {PROBE_ACCEPT, LISTENER, NEW_TOKEN}, {PROBE_BLOCKING, PEER, 0},
    {PROBE_DELAY, PEER, 1}, {PROBE_PEER, PEER, ADDRESS}, {PROBE_WATCH, PEER, 2},
    {PROBE_ACCEPT, LISTENER, 0}, {PROBE_NEXT, NO_TOKEN, 0},
    {PROBE_WAIT, NO_TOKEN, 1}, {PROBE_NEXT, NO_TOKEN, PEER_READY},
    {PROBE_RECV, PEER, RECEIVE_COUNT}, {PROBE_GOT, NO_TOKEN, RECEIVED_TEXT},
    {PROBE_NEXT, NO_TOKEN, 0}, {PROBE_SEND, PEER, SEND_COUNT},
    {PROBE_UNWATCH, PEER, 1}, {PROBE_NET_CLOSE, PEER, 1}
};

/* Keep the packet checks separate from file decoding. Inlining these
 * paths together exceeds the eight executable pages on GCC. */
static __attribute__((noinline)) int health_reply(Machine *m, const SocketStep *step, const ProbePage *page, const uint8_t *reply, uint32_t sent) {
    int64_t value = page->first, expected = step->reply;
    uint32_t n = page->length;
    switch (step->reply) {
    case NEW_TOKEN:
        /* The SDK encodes readable handles as 8 * token + 1. */
        if (n || value <= 0 || value > INT64_MAX / 8 || value == m->listener) return 0;
        if (step->op == PROBE_LISTEN) m->listener = value;
        else {
            /* A descriptor may be recycled. Its old token stays retired. */
            for (uint32_t i = 0; i < m->turn; ++i)
                if (value == m->peers[i]) return 0;
            m->peers[m->turn] = value;
        }
        return 1;
    case LISTENER_READY: expected = m->listener * 8 + 1; break;
    case PEER_READY: expected = m->peers[m->turn] * 8 + 1; break;
    case ADDRESS: {
        int64_t port;
        return !value && n > 10 && n <= 15 && IS(((Span){page->text,10}),"127.0.0.1:") &&
               decimal((Span){page->text+10,n-10},&port) && port > 0 && port <= 65535;
    }
    case RECEIVE_COUNT:
        if (n || value <= 0 || value > PROBE_NETWORK->receive_limit) return 0;
        m->received = (uint32_t)value;
        return 1;
    case RECEIVED_TEXT: {
        if (value || n != m->received) return 0;
        /* Only a live browser may reorder the assets. Pin the selection
         * here so later controller messages cannot switch the snapshot. */
        m->slot = PROBE_LIVE ? page->session.slot : m->turn;
        if (m->slot >= m->clients || (!m->turn && m->slot) ||
            (PROBE_LIVE >= PROBE_EDIT && PROBE_LIVE != PROBE_CHECKPOINT && m->slot != m->turn)) return 0;
        uint32_t bit = 1u << m->slot;
        if (m->served & bit) return 0;
        /* Each POST requires every preceding POST slot. Static files
         * remain independent. Only signed save slots can carry a body
         * that exceeds the read requests' limit. */
        if (bit & PROBE_NETWORK->post_mask) {
            if ((PROBE_NETWORK->post_mask & (bit - 1) & ~m->served) ||
                (n > 256 && !(bit & PROBE_NETWORK->long_posts)) ||
                n < 17 || !IS(((Span){reply,17}),"POST /api/bridge ")) return 0;
            m->send_state = PROBE_NETWORK->initial[m->slot - PROBE_BINDINGS->clients];
        } else if (n > 128 || (PROBE_LIVE >= PROBE_LAMBDA &&
                   (n < 5 || !IS(((Span){page->text,5}),"GET /")))) return 0;
        m->served |= bit;
        return 1;
    }
    case SEND_COUNT: expected = sent; break;
    }
    return !n && value == expected;
}

/* Interop calls may only exchange one bounded message at a time with the
 * controller that owns this task. It validates the operation, role, exact
 * resource and sequence separately before performing any action. */
static int bytes_text(Machine *m, Value v, Span *out);
static int bytes_array(Machine *m, const uint8_t *data, int64_t count, int64_t fill);
static int probe(Machine *m, const Span *a, uint32_t available) {
    int loopback = PROBE_ACTIVE >= PROBE_LOOPBACK;
    if (!PROBE_ACTIVE || !m->entry || m->requests >= PROBE_LIMITS->requests) return 0;
    uint32_t op, count = 1;
    if (!a) {
        if (!loopback || !m->desktop || !available) return 0;
        op = PROBE_SLEEP;
    } else if (IS(a[0],"std_time")) {
        if (PROBE_ACTIVE < PROBE_TIMED || m->desktop || !IS(a[1],"now")) return 0;
        op = PROBE_NOW;
        count = 0;
    } else {
        /* Keep the interop name, wire opcode, arity and minimum probe mode
         * together. Sleep and wall time use dedicated namespaces above. */
#define SERVICES(X) \
    X("file.exists", PROBE_EXISTS, 1, PROBE_BASIC, 0) \
    X("file.create_private_directory", PROBE_MKDIR, 1, PROBE_BASIC, 0) \
    X("file.is_private_directory", PROBE_PRIVATE, 1, PROBE_BASIC, 0) \
    X("file.acquire_file_lock", PROBE_LOCK, 2, PROBE_BASIC, 0) \
    X("webview.v1.configure", PROBE_CONFIGURE, 1, PROBE_BASIC, 1) \
    X("webview.v1.window", PROBE_WINDOW, 3, PROBE_BASIC, 1) \
    X("webview.v1.show", PROBE_SHOW, 1, PROBE_BASIC, 1) \
    X("webview.v1.close", PROBE_CLOSE, 1, PROBE_BASIC, 1) \
    X("webview.v1.poll", PROBE_POLL, 1, PROBE_TIMED, 1) \
    X("webview.v1.event_number", PROBE_NUMBER, 2, PROBE_TIMED, 1) \
    X("webview.v1.event_text", PROBE_TEXT, 2, PROBE_TIMED, 1) \
    X("webview.v1.release_event", PROBE_RELEASE, 1, PROBE_TIMED, 1) \
    X("webview.v1.set_minimum_window_size", PROBE_MINIMUM, 3, PROBE_TIMED, 1) \
    X("net.listen", PROBE_LISTEN, 3, PROBE_TIMED, 0) \
    X("webview.v1.navigate", PROBE_NAVIGATE, 2, PROBE_LOOPBACK, 1) \
    X("webview.v1.evaluate_function", PROBE_EVALUATE, 2, PROBE_LOOPBACK, 1) \
    X("net.set_blocking", PROBE_BLOCKING, 2, PROBE_LOOPBACK, 0) \
    X("net.watch", PROBE_WATCH, 2, PROBE_LOOPBACK, 0) \
    X("random.hex", PROBE_RANDOM, 1, PROBE_STARTUP, 0) \
    X("file.is_executable", PROBE_EXECUTABLE, 1, PROBE_STARTUP, 0) \
    X("file.inspect_rooted_directory", PROBE_ROOT, 1, PROBE_STARTUP, 0) \
    X("file.probe_verified_rooted_path", PROBE_PATH, 3, PROBE_STARTUP, 0) \
    X("file.create_verified_rooted_private_directory", PROBE_CHILD, 3, PROBE_STARTUP, 0) \
    X("file.list_verified_rooted_directory", PROBE_LIST, 4, PROBE_CATALOG, 0) \
    X("file.inspect_verified_rooted_directory", PROBE_INSPECT, 3, PROBE_CATALOG, 0) \
    X("file.read_owned_rooted_snapshot", PROBE_SNAPSHOT, 4, PROBE_CATALOG, 0) \
    X("random.bytes", PROBE_BYTES, 1, PROBE_CATALOG, 0) \
    X("checksum.sha256_hex", PROBE_DIGEST, 1, PROBE_CATALOG, 0) \
    X("file.write_bytes_durable", PROBE_WRITE, 3, PROBE_SETTINGS, 0) \
    X("file.is_private_regular_file", PROBE_REGULAR, 1, PROBE_SETTINGS, 0) \
    X("file.read_regular_bytes", PROBE_READ, 2, PROBE_SETTINGS, 0) \
    X("file.file_lock_is_held", PROBE_HELD, 1, PROBE_SETTINGS, 0) \
    X("regex.search", PROBE_SEARCH, 4, PROBE_RELAY_PATTERN, 0) \
    X("net.wait", PROBE_WAIT, 1, PROBE_MOVIE, 0) \
    X("net.next_ready", PROBE_NEXT, 0, PROBE_MOVIE, 0) \
    X("net.accept", PROBE_ACCEPT, 1, PROBE_HEALTH, 0) \
    X("net.set_no_delay", PROBE_DELAY, 2, PROBE_HEALTH, 0) \
    X("net.peer_address", PROBE_PEER, 1, PROBE_HEALTH, 0) \
    X("net.receive", PROBE_RECV, 2, PROBE_HEALTH, 0) \
    X("net.received", PROBE_GOT, 0, PROBE_HEALTH, 0) \
    X("net.send_some", PROBE_SEND, 3, PROBE_HEALTH, 0) \
    X("net.unwatch", PROBE_UNWATCH, 1, PROBE_HEALTH, 0) \
    X("net.close", PROBE_NET_CLOSE, 1, PROBE_HEALTH, 0) \
    X("file.read_rooted_snapshot", PROBE_INDEX_SNAPSHOT, 3, PROBE_INDEX, 0) \
    X("file.create_verified_rooted_file", PROBE_CREATE, 5, PROBE_SESSION, 0) \
    X("file.read_verified_rooted_snapshot_with_permissions", PROBE_RESTORE, 4, PROBE_SESSION, 0) \
    X("file.rooted_stage_removal_open", PROBE_REMOVE, 4, PROBE_SESSION, 0) \
    X("file.rooted_stage_unlink_file", PROBE_UNLINK, 1, PROBE_SESSION, 0) \
    X("file.read_versioned_rooted_snapshot", PROBE_VERSIONED, 4, PROBE_SESSION, 0) \
    X("file.replace_versioned_owned_rooted_file", PROBE_REPLACE, 7, PROBE_SESSION, 0)
#define SERVICE_NAME(name, op, count, mode, desktop) name "\0"
        static const char names[] __attribute__((aligned(1))) = SERVICES(SERVICE_NAME);
#undef SERVICE_NAME
#define SERVICE_INFO(name, op, count, mode, desktop) {op, count, mode, desktop},
        static const struct {
            uint8_t op, count:3, mode:4, desktop:1;
        } services[] __attribute__((aligned(1))) = {SERVICES(SERVICE_INFO)};
#undef SERVICE_INFO
#undef SERVICES
        const char *name = names;
        op = 0;
        for (uint32_t i = 0; i < sizeof services / sizeof *services; ++i) {
            if (IS(a[1],name)) {
                if (m->desktop != services[i].desktop || PROBE_ACTIVE < services[i].mode) return 0;
                op = services[i].op;
                count = services[i].count;
                break;
            }
            while (*name++) {}
        }
        if (!op || (op == PROBE_LISTEN && !m->config[0].n)) return 0;
    }
    if (count > available || (a && (a[2].n != 1 || a[2].p[0] != '0' + count))) return 0;
    enum { NUMBER, FLAG, SCALAR, TEXT, DIRECTORY, SEARCH, BYTES, LIST, SNAPSHOT, RESTORE, VERSIONED };
    static const uint8_t results[] = {
        [PROBE_MKDIR] = FLAG, [PROBE_PRIVATE] = FLAG, [PROBE_WRITE] = FLAG, [PROBE_REGULAR] = FLAG,
        [PROBE_HELD] = FLAG, [PROBE_CREATE] = FLAG, [PROBE_UNLINK] = FLAG,
        [PROBE_EXISTS] = SCALAR, [PROBE_EXECUTABLE] = SCALAR, [PROBE_NOW] = SCALAR,
        [PROBE_PEER] = TEXT, [PROBE_GOT] = TEXT, [PROBE_TEXT] = TEXT, [PROBE_RANDOM] = TEXT,
        [PROBE_PATH] = TEXT, [PROBE_BYTES] = TEXT, [PROBE_DIGEST] = TEXT,
        [PROBE_ROOT] = DIRECTORY, [PROBE_CHILD] = DIRECTORY, [PROBE_INSPECT] = DIRECTORY,
        [PROBE_SEARCH] = SEARCH, [PROBE_READ] = BYTES, [PROBE_LIST] = LIST,
        [PROBE_SNAPSHOT] = SNAPSHOT, [PROBE_INDEX_SNAPSHOT] = SNAPSHOT, [PROBE_RESTORE] = RESTORE,
        [PROBE_VERSIONED] = VERSIONED, [PROBE_REPLACE] = TEXT
    };
    static const char *const types[] = {
        [NUMBER] = "nil::std::core::Result<i64,text>", [FLAG] = "nil::std::core::Result<bool,text>",
        [SCALAR] = "i64", [TEXT] = "nil::std::core::Result<text,text>",
        [DIRECTORY] = "nil::std::core::Result<nil::std::io::RootedDirectory,text>",
        [SEARCH] = "array<i64>", [BYTES] = "nil::std::core::Result<array<u8>,text>",
        [LIST] = "nil::std::core::Result<array<nil::std::io::RootedDirectoryEntry>,text>",
        [SNAPSHOT] = "nil::std::core::Result<nil::std::io::FileSnapshot,text>",
        [RESTORE] = "nil::std::core::Result<nil::std::io::FileSnapshotWithPermissions,text>",
        [VERSIONED] = "nil::std::core::Result<nil::std::io::VersionedFileSnapshot,text>"
    };
    uint8_t type = results[op];
    if (a && !IS(a[3],types[type])) return 0;
    int flag = type == FLAG, scalar = type == SCALAR, text_result = type == TEXT, directory = type == DIRECTORY;
    Value *args = m->stack + (m->sp - count);
    Span text = {0};
    int64_t first = 0, second = 0, third = 0;
    const SocketStep *step = NULL;
    enum { SETUP_STEPS = 3, TOTAL_STEPS = sizeof health_steps / sizeof *health_steps };
    int asset = PROBE_ACTIVE >= PROBE_ASSET;
    int state_read = m->send_state == STATE_PENDING;
    if (op == PROBE_INDEX_SNAPSHOT) {
        if ((m->send_state && !state_read) || m->network_step != TOTAL_STEPS - 3) return 0;
        const uint8_t *name = PROBE_BINDINGS->names[m->slot];
        if (args[0].kind != NIL_TEXT || !IS(span(args[0]),state_read ? "/state" : "/renderer") ||
            args[1].kind != NIL_TEXT ||
            (asset ? (args[1].length > ASSET_NAME || name[args[1].length] ||
                      !same(span(args[1]), (Span){name,args[1].length})) :
                     !IS(span(args[1]),"index.html")) ||
            args[2].kind != NIL_INT || args[2].num != (state_read ? 32768 : 2097152)) return 0;
        text = span(args[1]);
        first = args[2].num;
    } else if (PROBE_ACTIVE >= PROBE_HEALTH &&
        ((op >= PROBE_WAIT && op <= PROBE_NET_CLOSE) || op == PROBE_LISTEN || op == PROBE_BLOCKING || op == PROBE_WATCH)) {
        if (m->network_step >= TOTAL_STEPS) return 0;
        step = &health_steps[m->network_step];
        if (op != step->op) return 0;
        if (step->token) {
            first = step->token == LISTENER ? m->listener : m->peers[m->turn];
            if (args[0].kind != NIL_INT || args[0].num != first) return 0;
        }
        if (op == PROBE_LISTEN) {
            if (args[0].kind != NIL_TEXT || !IS(span(args[0]),"127.0.0.1") ||
                !decimal(m->config[0],&first) || first <= 0 || first > 65535 ||
                args[1].kind != NIL_INT || args[1].num != first ||
                args[2].kind != NIL_INT || args[2].num != 512) return 0;
            text = span(args[0]);
            second = 512;
        } else if (op == PROBE_WAIT) {
            if (args[0].kind != NIL_INT || args[0].num != 100) return 0;
            first = 100;
        } else if (op == PROBE_SEND) {
            if (PROBE_ACTIVE >= PROBE_INDEX && m->send_state < SNAPSHOT_READY) return 0;
            if (args[1].kind != NIL_TEXT || !args[1].length ||
                args[2].kind != NIL_INT || args[2].num) return 0;
            text = span(args[1]);
        } else if (count == 2) {
            int flag_arg = op == PROBE_BLOCKING || op == PROBE_DELAY;
            second = op == PROBE_BLOCKING ? 0 : op == PROBE_RECV ? 65536 : 1;
            if (args[1].kind != (flag_arg ? NIL_BOOL : NIL_INT) || args[1].num != second) return 0;
        }
    } else if (op == PROBE_DIGEST) {
        if (!bytes_text(m,args[0],&text)) return 0;
    } else if (op == PROBE_UNLINK) {
        /* The editor must replace the settings before opening the old
         * blob. Only that one positive removal token can be consumed. */
        if (m->send_state != UNLINK_PENDING || args[0].kind != NIL_INT || args[0].num != m->removal) return 0;
        first = m->removal;
        m->send_state = POST_READY;
    } else if (op >= PROBE_CREATE || op == PROBE_WRITE || op == PROBE_SEARCH || (op >= PROBE_PATH && op <= PROBE_SNAPSHOT)) {
        /* Join the text fields by byte length. A search carries pattern
         * and input, followed separately by the signed offset and flag. */
        uint32_t start = m->used;
        int fields = op == PROBE_WRITE ? 1 : op == PROBE_SEARCH ? 2 : op == PROBE_REPLACE ? 5 : 3;
        if (op >= PROBE_CREATE && m->network_step != TOTAL_STEPS - 3) return 0;
        for (int i = 0; i < fields; ++i) {
            if (args[i].kind != NIL_TEXT || (op >= PROBE_CREATE && !args[i].length) ||
                !append_text(m,span(args[i]))) return 0;
        }
        first = args[0].length;
        if (op >= PROBE_VERSIONED) {
            if (!IS(span(args[0]),"/state") || !IS(span(args[2]),"setup.json") ||
                args[count-1].kind != NIL_INT || args[count-1].num != 32768) return 0;
            second = args[1].length;
            third = 32768;
            if (op == PROBE_REPLACE) {
                /* Bind the single replacement to this task's rooted read.
                 * The last two text arguments are the adjacent 64-byte
                 * digest and revision, copied into the private text pool. */
                if (m->send_state != REPLACE_PENDING || !same(span(args[1]),m->setup_identity) ||
                    args[3].length != 64 || args[4].length != 64 ||
                    !same((Span){m->strings+m->used-128,128},(Span){m->setup_witness,128}) ||
                    args[5].kind != ARRAY || !bytes_text(m,args[5],&text) || text.n - 1 >= STATE_BYTES) return 0;
                m->send_state = POST_READY;
            } else {
                if (m->send_state != VERSION_PENDING) return 0;
                m->setup_identity = span(args[1]);
            }
        } else if (op == PROBE_CREATE) {
            if (m->send_state != COMMIT_PENDING ||
                args[4].kind != NIL_BOOL || args[4].num || args[3].kind != ARRAY ||
                !bytes_text(m,args[3],&text) || text.n - 1 >= LAYOUT_BYTES) return 0;
            m->send_state = PROBE_LIVE == PROBE_EDIT ? STORE_PENDING : POST_READY;
            second = args[1].length;
            third = args[2].length;
        } else if (op == PROBE_WRITE) {
            if (args[2].kind != NIL_BOOL || !bytes_text(m,args[1],&text)) return 0;
            second = args[2].num;
            if (PROBE_LIVE >= PROBE_EDIT) {
                int history = PROBE_LIVE >= PROBE_HISTORY_SAVE;
                if (m->send_state != STORE_PENDING || second != (PROBE_LIVE != PROBE_HISTORY_SAVE) ||
                    m->network_step != TOTAL_STEPS - 3) return 0;
                if (PROBE_LIVE != PROBE_EDIT && (text.n - 1 >= STATE_BYTES ||
                    !IS(span(args[0]),history ? "/state/conversations.json" : "/state/user.json"))) return 0;
                m->send_state = PROBE_LIVE == PROBE_EDIT ? REMOVE_PENDING : POST_READY;
            }
        } else if (op == PROBE_SEARCH) {
            if (args[2].kind != NIL_INT || args[3].kind != NIL_BOOL) return 0;
            second = args[2].num;
            third = args[3].num;
        } else {
            second = args[1].length;
            if (count == 4) {
                if (args[3].kind != NIL_INT) return 0;
                third = args[3].num;
                if (op >= PROBE_RESTORE && (third != 921600 ||
                    m->send_state != (op == PROBE_RESTORE ? REOPEN_PENDING : REMOVE_PENDING))) return 0;
            }
        }
        text = (Span){m->strings+start,m->used-start};
    } else if (op == PROBE_WAIT) {
        if (m->network_step || args[0].kind != NIL_INT || args[0].num != 100) return 0;
        first = args[0].num;
    } else if (op == PROBE_NEXT) {
        if (m->network_step != 1) return 0;
    } else if (op == PROBE_BLOCKING || op == PROBE_WATCH) {
        if (args[0].kind != NIL_INT || args[1].kind != (op == PROBE_BLOCKING ? NIL_BOOL : NIL_INT)) return 0;
        first = args[0].num;
        second = args[1].num;
    } else if (op == PROBE_SHOW || op == PROBE_CLOSE || op == PROBE_BYTES || op == PROBE_HELD ||
               (op >= PROBE_NAVIGATE && op <= PROBE_RANDOM) ||
               (op >= PROBE_POLL && op <= PROBE_MINIMUM)) {
        if (args[0].kind != NIL_INT) return 0;
        first = args[0].num;
        /* The controller also checks the profile and lock phase. Keep the
         * sequence here in per-task storage, independent of the wire page. */
        if (op == PROBE_RANDOM) {
            if (m->hex_draws >= (PROBE_ACTIVE >= PROBE_RELAY ? 2u : 1u) ||
                first != (m->hex_draws ? 8 : 24)) return 0;
        }
        if (count == 2) {
            if (args[1].kind != NIL_TEXT) return 0;
            text = span(args[1]);
        } else if (count == 3) {
            if (args[1].kind != NIL_INT || args[2].kind != NIL_INT) return 0;
            second = args[1].num;
            third = args[2].num;
        }
    } else if (count) {
        if (args[0].kind != NIL_TEXT) return 0;
        text = span(args[0]);
        if (op == PROBE_LOCK || op == PROBE_READ) {
            if (args[1].kind != (op == PROBE_LOCK ? NIL_BOOL : NIL_INT)) return 0;
            first = args[1].num;
            if (op == PROBE_READ && (PROBE_LIVE >= PROBE_HISTORY_SAVE || PROBE_LIVE == PROBE_REOPEN)) {
                /* Recovery can read the saved record once before listen.
                 * Only the dedicated load slot can read it again. */
                if (IS(text,"/state/conversations.json")) {
                    if (first != 32505856) return 0;
                    if (!m->network_step) {
                        if (PROBE_LIVE == PROBE_HISTORY_SAVE || m->history_recovered) return 0;
                        m->history_recovered = 1;
                        m->send_state = HISTORY_PENDING;
                    } else if (m->send_state != HISTORY_PENDING || m->network_step != TOTAL_STEPS - 3 ||
                               (PROBE_LIVE == PROBE_CHECKPOINT && !m->history_recovered)) return 0;
                } else if (m->send_state == HISTORY_PENDING ||
                           (m->network_step == TOTAL_STEPS - 3 && PROBE_LIVE >= PROBE_HISTORY_SAVE)) return 0;
            }
        } else if (op == PROBE_WINDOW || op == PROBE_LISTEN) {
            if (args[1].kind != NIL_INT || args[2].kind != NIL_INT) return 0;
            first = args[1].num;
            second = args[2].num;
        }
    }
    ProbePage *page = PROBE_PAGE;
    int bulk_send = op == PROBE_SEND && PROBE_ACTIVE >= PROBE_INDEX;
    uint8_t *bulk = asset ? ASSET_DATA : page->bulk;
    int large = PROBE_ACTIVE == PROBE_ASSET || (asset && m->turn);
    uint32_t max_send = m->send_state == RESTORED ? LAYOUT_REQUEST :
                        m->send_state >= POST_READY ? sizeof page->text :
                        large ? ASSET_RESPONSE : sizeof page->bulk;
    uint32_t limit = bulk_send ? max_send : op == PROBE_CREATE ? LAYOUT_REQUEST :
                     op == PROBE_DIGEST && ((PROBE_LIVE >= PROBE_LAYOUT && PROBE_LIVE <= PROBE_EDIT) ||
                                            PROBE_LIVE == PROBE_CHECKPOINT) ?
                     LAYOUT_BYTES : sizeof page->text;
    uint8_t *payload = bulk_send || op == PROBE_CREATE || text.n > sizeof page->text ? bulk : page->text;
    if (text.n > limit ||
        __atomic_load_n(&page->state,__ATOMIC_ACQUIRE)) return 0;
    page->sequence = ++m->requests;
    page->operation = op;
    page->length = text.n;
    page->first = first;
    page->second = second;
    page->third = third;
    if (op == PROBE_BYTES) {
        page->journal_steps = NIL_RESULT->steps;
        page->journal_calls = NIL_RESULT->calls;
    }
    for (uint32_t i = 0; i < text.n; ++i) payload[i] = text.p[i];
    __atomic_store_n(&page->state,1,__ATOMIC_RELEASE);
    uint32_t state;
    do {
        __asm__ volatile("pause");
        state = __atomic_load_n(&page->state,__ATOMIC_ACQUIRE);
    } while (state == 1);
    uint32_t reply_limit = op == PROBE_INDEX_SNAPSHOT ? (state_read ? STATE_BYTES : large ? ASSET_BYTES : 2048) + 64 :
                           op == PROBE_VERSIONED ? STATE_BYTES + 128 :
                           op == PROBE_RESTORE ? LAYOUT_BYTES + 64 :
                           op == PROBE_GOT ? m->received : sizeof page->text;
    const uint8_t *reply = page->length > sizeof page->text ? bulk : page->text;
    if ((state != 2 && state != 3) || page->sequence != m->requests ||
        page->operation != op || page->length > reply_limit ||
        page->second || page->third != third || (state == 3 && page->first)) return 0;
    m->sp -= count;
    if (op == PROBE_SEARCH) {
        /* SDK array<i64>: one status, then (begin, length) pairs on
         * matches. An absent capture has two -1 words, never group zero. */
        uint32_t size = page->length, input_size = args[1].length;
        if (state != 2 || page->first || size % 16 != 8) return 0;
        /* Keep the caller's operands live even for 127-word replies.
         * Reserve the full contiguous array directly after its header. */
        if (!aggregate(m,ARRAY,LITERAL("i64"),0) || size/8 > m->cell_limit - m->cells_used) return 0;
        Value array = m->stack[m->sp-1];
        m->cells[array.id].capacity = size/8;
        m->cells_used += size/8;
        int64_t begin = 0;
        for (uint32_t pos = 0; pos < size; pos += 8) {
            int64_t word;
            __builtin_memcpy(&word,page->text+pos,sizeof word);
            if (!pos) {
                if ((uint64_t)word > 5 || (word == 1) != (size > 8)) return 0;
            } else if (pos % 16) begin = word;
            else if (!(pos > 16 && begin == -1 && word == -1) &&
                     ((uint64_t)begin > input_size || (uint64_t)word > input_size - (uint64_t)begin)) return 0;
            if (!array_push(m,array,integer(word))) return 0;
        }
        __atomic_store_n(&page->state,0,__ATOMIC_RELEASE);
        return 1;
    }
    Value result;
    if (step || op == PROBE_WAIT || op == PROBE_NEXT) {
        if (state != 2 || (step ? !health_reply(m,step,page,reply,text.n) : page->first || page->length)) return 0;
        /* Only a confirmed close rearms the next exchange. Setup is
         * never replayed and each static request needs its own read. */
        if (++m->network_step == TOTAL_STEPS && m->turn + 1 < m->clients) {
            ++m->turn;
            m->network_step = SETUP_STEPS;
            m->send_state = NEED_SNAPSHOT;
        }
    }
    if (op == PROBE_REMOVE) {
        m->removal = page->first;
        if (state != 2 || m->removal <= 0) return 0;
        m->send_state = UNLINK_PENDING;
    }
    /* A failed publication or retirement never advances the edit. */
    if (PROBE_LIVE >= PROBE_EDIT && (op == PROBE_CREATE || op == PROBE_WRITE || op == PROBE_UNLINK) &&
        (state != 2 || page->first != 1)) return 0;
    if (op == PROBE_LISTEN && state != 3 && (!loopback || page->first <= 0)) return 0;
    /* The fresh profile authorizes only an absent idle snapshot. */
    if (op == PROBE_SNAPSHOT && state != 3) return 0;
    if (op == PROBE_REPLACE || (state == 2 && (op == PROBE_RANDOM || op == PROBE_DIGEST))) {
        if (state != 2) return 0;
        if (page->first || page->length != (op == PROBE_RANDOM ? 2 * first : 64)) return 0;
        if (!lower_hex((Span){page->text,page->length})) return 0;
    }
    /* An entropy failure never authorizes a retry or the relay draw. */
    if (op == PROBE_RANDOM) m->hex_draws = state == 2 ? m->hex_draws + 1 : 2;
    if (op == PROBE_BYTES && state == 2 && (int64_t)page->length != first) return 0;
    if (op == PROBE_INDEX_SNAPSHOT || op == PROBE_RESTORE || op == PROBE_VERSIONED) {
        int restore = op == PROBE_RESTORE, versioned = op == PROBE_VERSIONED;
        int renderer = op == PROBE_INDEX_SNAPSHOT && !state_read;
        /* Snapshot data and digest must outlive reuse of the transfer slot.
         * Large read-only asset bytes occupy one private span, never one
         * aggregate cell per byte. Earlier profiles keep their u8 arrays. */
        uint32_t suffix = versioned ? 128 : 64, n = page->length - suffix;
        if (state != 2 || (renderer && page->first != 1700000000000LL) || page->length <= suffix) return 0;
        m->send_state = restore ? RESTORED : renderer ? SNAPSHOT_READY : versioned ? REPLACE_PENDING :
                        PROBE_LIVE == PROBE_SETUP_SAVE ? VERSION_PENDING : POST_READY;
        Value content;
        if (asset && renderer) {
            content = named(SNAPSHOT_BYTES,0,((Span){m->strings + m->used,n}));
            if (!append_text(m,(Span){bulk,n})) return 0;
        } else {
            if (!bytes_array(m,bulk,n,0)) return 0;
            content = m->stack[--m->sp];
        }
        Span digest = {m->strings + m->used,64};
        if (!append_text(m,(Span){bulk+n,suffix}) || !lower_hex((Span){digest.p,suffix})) return 0;
        Span record = restore ? LITERAL("nil::std::io::FileSnapshotWithPermissions") :
                      versioned ? LITERAL("nil::std::io::VersionedFileSnapshot") :
                                  LITERAL("nil::std::io::FileSnapshot");
        if (!aggregate(m,RECORD,record,0) ||
            !push(m,content) || !member(m,LITERAL("content"),1,2) ||
            !push_integer(m,page->first) || !member(m,LITERAL("modified_ms"),1,2) ||
            !push_string(m,digest) || !member(m,LITERAL("sha256"),1,2)) return 0;
        /* Only the descriptor-checked private layout (mode 0600) is
         * representable on the reopen channel. */
        if (restore && (!push_integer(m,0600) || !member(m,LITERAL("permissions"),1,2))) return 0;
        if (versioned) {
            m->setup_witness = digest.p;
            if (!push_string(m,(Span){digest.p+64,64}) || !member(m,LITERAL("revision"),1,2)) return 0;
        }
        result = m->stack[--m->sp];
    } else if (op == PROBE_READ && (state == 2 || m->send_state == HISTORY_PENDING)) {
        if (m->send_state == HISTORY_PENDING) {
            if (state != 2 || page->length - 1 >= STATE_BYTES) return 0;
            m->send_state = !m->network_step ? NEED_SNAPSHOT :
                            PROBE_LIVE == PROBE_HISTORY_EDIT && m->turn == 2 ? STORE_PENDING : POST_READY;
        }
        if (page->first || first < page->length || !bytes_array(m,page->text,page->length,0)) return 0;
        result = m->stack[--m->sp];
    } else if (state == 3 || text_result || directory || op == PROBE_LIST) {
        if (scalar || (state == 3 && !page->length)) return 0;
        result = string((Span){m->strings+m->used,page->length});
        if (!append_text(m,(Span){reply,page->length})) return 0;
    } else {
        if (page->length || ((flag || op == PROBE_EXISTS || op == PROBE_EXECUTABLE)
                && (uint64_t)page->first > 1)) return 0;
        result = flag ? boolean(page->first) : integer(page->first);
    }
    int64_t prefix = page->first;
    __atomic_store_n(&page->state,0,__ATOMIC_RELEASE);
    if (op == PROBE_SLEEP) return state == 2 && result.num == 0;
    if (scalar) return push(m, result);
    if (op == PROBE_LIST && state == 2 && !directory_entries(m,span(result),prefix,&result)) return 0;
    if (directory && state == 2) {
        if (prefix <= 0 || (uint64_t)prefix >= result.length) return 0;
        text = (Span){result.bytes,(uint32_t)prefix};
        result.bytes += text.n;
        result.length -= text.n;
        if (!aggregate(m,RECORD,LITERAL("nil::std::io::RootedDirectory"),0) ||
            !push_string(m, text) || !member(m,LITERAL("path"),1,2) ||
            !push(m,result) || !member(m,LITERAL("identity"),1,2)) return 0;
        result = m->stack[--m->sp];
    }
    return variant(m, a[3], state == 3 ? LITERAL("Result::Error") : LITERAL("Result::Ok"), result);
}

static int integer_text(Machine *m, Value *v) {
    if (v->kind != NIL_INT || m->text_limit - m->used < 20) return 0;
    uint64_t n = v->num < 0 ? 0 - (uint64_t)v->num : (uint64_t)v->num;
    uint8_t *end = m->strings + m->used + 20, *start = end;
    do { *--start = '0' + n % 10; n /= 10; } while (n);
    if (v->num < 0) *--start = '-';
    m->used += 20;
    *v = string((Span){start, (uint32_t)(end-start)});
    return 1;
}

static int bytes_array(Machine *m, const uint8_t *data, int64_t count, int64_t fill) {
    if ((uint64_t)count > m->cell_limit || (uint64_t)fill > 255 ||
        !aggregate(m,ARRAY,LITERAL("u8"),0) || count > m->cell_limit - m->cells_used) return 0;
    /* The size is known. Reserve once in the append-only cell pool. */
    m->cells[m->stack[m->sp-1].id].capacity = (uint32_t)count;
    m->cells_used += (uint32_t)count;
    for (int64_t i = 0; i < count; ++i)
        if (!array_push(m,m->stack[m->sp-1],integer(data ? data[i] : fill))) return 0;
    return 1;
}
static int bytes_text(Machine *m, Value v, Span *out) {
    if (v.kind == SNAPSHOT_BYTES) { *out = span(v); return 1; }
    if (v.kind != ARRAY || !IS(span(v),"u8")) return 0;
    uint32_t count = m->cells[v.id].value.num;
    if (count > m->text_limit - m->used) return 0;
    *out = (Span){m->strings+m->used,count};
    for (uint32_t i = 0; i < count; ++i)
        m->strings[m->used++] = (uint8_t)m->cells[m->cells[v.id].first+i].value.num;
    return 1;
}

/* Store each single-digit arity, name and return type together in
 * the read-only pool. Check the full name before using its byte length
 * to locate the return type. */
#define signature(a,name,count,result) matches_signature(a, #count name "\0" result)
static int matches_signature(const Span *a, const char *spec) {
    return a[2].n == 1 && a[2].p[0] == spec[0] && IS(a[1],spec+1) && IS(a[3],spec+2+a[1].n);
}

static int interop(Machine *m, Instruction *ins, uint32_t available) {
    Span *a = ins->args;
    if (ins->argc == 5 && IS(a[0],"intrinsic") && signature(a,"array.new_u8",2,"array<u8>") &&
        IS(a[4],"u8") && available >= 2) {
        Value fill = m->stack[--m->sp], size = m->stack[--m->sp];
        return fill.kind == NIL_INT && size.kind == NIL_INT && bytes_array(m,NULL,size.num,fill.num);
    }
    if (ins->argc == 4 && available && IS(a[0],"runtime")) {
        Value *top = &m->stack[m->sp-1];
        if (signature(a,"_char_code",1,"i64") && top->kind == NIL_TEXT) {
            *top = integer(top->length ? top->bytes[0] : 0);
            return 1;
        }
        if (signature(a,"_char_from_code",1,"text") && top->kind == NIL_INT &&
            top->num >= INT32_MIN && top->num <= INT32_MAX && m->used < m->text_limit) {
            m->strings[m->used] = (uint8_t)top->num;
            *top = string((Span){m->strings + m->used++,1});
            return 1;
        }
        return 0;
    }
    if (ins->argc != 4) return 0;
    if (IS(a[0],"std_time") && m->entry && PROBE_ACTIVE >= PROBE_TIMED &&
        IS(a[2],"0") && IS(a[3],"i64")) {
        if (IS(a[1],"now")) return probe(m, a, available);
        if (!m->desktop && PROBE_ACTIVE < PROBE_LOOPBACK) return 0;
        uint32_t limit = PROBE_LIMITS->clocks;
        if (!IS(a[1],"monotonic_milliseconds") || m->ticks >= limit) return 0;
        int64_t ms = monotonic_read(++m->ticks);
        return ms >= 0 && push_integer(m, ms);
    }
    if (IS(a[0],"std_sys") && m->entry) {
        if (signature(a,"arg_count",0,"i64"))
            return push_integer(m, m->argc);
        if (available && signature(a,"arg",1,"text")) {
            Value v = m->stack[--m->sp];
            if (v.kind != NIL_INT || v.num < 0 || v.num >= m->argc) return 0;
            return push_string(m, m->argv[v.num]);
        }
        return 0;
    }
    if (!IS(a[0],"intrinsic")) return 0;
    /* Decode the complete intrinsic signature once. Unmatched names
     * may still be controller services, checked separately by probe(). */
#define INTRINSICS(X) \
    X(NILDATA_REQUEST, "nildata.request", 4, "array<text>") \
    X(TEXT_TO_BYTES, "text.to_bytes", 1, "array<u8>") \
    X(TEXT_TO_BYTES_I64, "text.to_bytes", 1, "i64") \
    X(TEXT_FROM_BYTES, "text.from_bytes", 1, "i64") \
    X(CONVERT_I64_TO_TEXT, "convert.i64_to_text", 1, "i64") \
    X(REGEX_VALIDATE, "regex.validate", 1, "text") \
    X(CONVERT_TRY_TO_F64, "convert.try_to_f64", 1, "nil::std::core::Result<f64,text>") \
    X(CONVERT_TRY_TO_I64, "convert.try_to_i64", 1, "nil::std::core::Result<i64,text>") \
    X(PATH_IS_ABSOLUTE, "path.is_absolute", 1, "i64") \
    X(PATH_BASENAME, "path.basename", 1, "i64") \
    X(PATH_DIRNAME, "path.dirname", 1, "i64") \
    X(PATH_NORMALIZE, "path.normalize", 1, "i64") \
    X(PATH_ABSOLUTE, "path.absolute", 1, "i64") \
    X(CONVERT_I32_TO_CHAR, "convert.i32_to_char", 1, "i64") \
    X(TEXT_FROM_BYTE, "text.from_byte", 1, "i64") \
    X(TEXT_INDEX_OF_LITERAL_FROM, "text.index_of_literal_from", 3, "i64") \
    X(TEXT_BYTE_AT, "text.byte_at", 2, "i64") \
    X(ENVIRONMENT_GET, "environment.get", 1, "nil::std::core::Option<text>")
#define ID(key,name,arity,type) key,
    enum { INTRINSICS(ID) INTRINSIC_COUNT };
#undef ID
#define SPEC(key,name,arity,type) #arity name "\0" type,
    static const char *const signatures[] = { INTRINSICS(SPEC) };
#undef SPEC
#undef INTRINSICS
    unsigned intrinsic = 0;
    while (intrinsic < INTRINSIC_COUNT && !matches_signature(a,signatures[intrinsic])) ++intrinsic;
    if (available >= 4 && intrinsic == NILDATA_REQUEST)
        return request(m);
    if (available) {
        Value v = m->stack[m->sp-1];
        if (v.kind == NIL_TEXT && (intrinsic == TEXT_TO_BYTES || intrinsic == TEXT_TO_BYTES_I64)) {
            --m->sp;
            return bytes_array(m,v.bytes,v.length,0);
        }
        if (intrinsic == TEXT_FROM_BYTES) {
            Span bytes;
            --m->sp;
            return bytes_text(m,v,&bytes) && push_string(m,bytes);
        }
        if (intrinsic == CONVERT_I64_TO_TEXT)
            return integer_text(m, &m->stack[m->sp-1]);
        if (intrinsic == REGEX_VALIDATE && v.kind == NIL_TEXT) {
            Span error;
            if (!nil_pattern_validate(span(v), m->scratch, &error)) return 0;
            ++NIL_RESULT->patterns;
            Span result = {m->strings + m->used, error.n};
            if (!append_text(m,error)) return 0;
            m->stack[m->sp-1] = string(result);
            return 1;
        }
        /* Earlier probe profiles stop at conversion by contract. */
        if ((!PROBE_ACTIVE || PROBE_ACTIVE >= PROBE_MOVIE) &&
            m->db.f64_result == 1 && v.kind == NIL_TEXT &&
            intrinsic == CONVERT_TRY_TO_F64) {
            Value value = v;
            if (!exact(&v)) return 0;
            value.kind = DECIMAL_LITERAL;
            --m->sp;
            return variant(m,a[3],LITERAL("Result::Ok"),value);
        }
        if (intrinsic == CONVERT_TRY_TO_I64 && v.kind == NIL_TEXT) {
            --m->sp;
            return convert_integer(m, a[3], span(v));
        }
        if (intrinsic == PATH_IS_ABSOLUTE && v.kind == NIL_TEXT) {
            /* Match portable_path on Linux. This predicate performs no I/O. */
            m->stack[m->sp-1] = boolean(v.length && (v.bytes[0] == '/' || v.bytes[0] == 92));
            return 1;
        }
        int filename = intrinsic == PATH_BASENAME;
        if ((filename || intrinsic == PATH_DIRNAME) && v.kind == NIL_TEXT) {
            /* Match portable_path().filename()/parent_path() on Linux.
             * A trailing separator denotes an empty filename. Keep dots
             * literal and collapse repeated separators in the parent. */
            uint32_t cut = v.length;
            while (cut && v.bytes[cut-1] != '/' && v.bytes[cut-1] != '\\') --cut;
            if (filename) {
                m->stack[m->sp-1] = string((Span){v.bytes+cut,v.length-cut});
            } else {
                if (cut > m->text_limit - m->used) return 0;
                uint8_t *p = m->strings + m->used;
                uint32_t n = 0;
                for (uint32_t i = 0; i < cut; ++i) {
                    uint8_t c = v.bytes[i] == '\\' ? '/' : v.bytes[i];
                    if (c != '/' || !n || p[n-1] != '/') p[n++] = c;
                }
                if (n > 1) --n;
                m->used += n;
                m->stack[m->sp-1] = string((Span){p,n});
            }
            return 1;
        }
        int normalize = intrinsic == PATH_NORMALIZE;
        if ((normalize || intrinsic == PATH_ABSOLUTE) && v.kind == NIL_TEXT) {
            /* The Linux SDK folds both separators. Only normalize applies
             * lexically_normal(). Stay rooted and never consult host paths. */
            if (!v.length || (v.bytes[0] != '/' && v.bytes[0] != '\\') ||
                v.length > m->text_limit - m->used) return 0;
            uint8_t *p = m->strings + m->used;
            uint32_t n = 1;
            p[0] = '/';
            for (uint32_t i = 1; i < v.length; ++i) {
                uint32_t start = n;
                while (i < v.length && v.bytes[i] != '/' && v.bytes[i] != '\\') {
                    if (!v.bytes[i]) return 0;
                    p[n++] = v.bytes[i++];
                }
                if (normalize && n > start && p[start] == '.') {
                    if (n == start + 1) n = start;
                    else if (n == start + 2 && p[start+1] == '.') {
                        /* Each retained parent ends in '/'. Keep that final
                         * slash when the last input component is '..'. */
                        n = start;
                        if (n > 1) {
                            --n;
                            while (p[n-1] != '/') --n;
                        }
                    }
                }
                if (i < v.length && p[n-1] != '/') p[n++] = '/';
            }
            m->used += n;
            m->stack[m->sp-1] = string((Span){p,n});
            return 1;
        }
        if (intrinsic == CONVERT_I32_TO_CHAR && v.kind == NIL_INT) {
            if (v.num < 0 || v.num > 0x10ffff || (v.num >= 0xd800 && v.num <= 0xdfff)) return 0;
            uint32_t code = (uint32_t)v.num;
            unsigned n = code < 128 ? 1 : code < 2048 ? 2 : code < 65536 ? 3 : 4;
            if (n > m->text_limit - m->used) return 0;
            uint8_t *p = m->strings + m->used;
            for (unsigned i = n - 1; i; --i) {
                p[i] = 128 | (code & 63);
                code >>= 6;
            }
            p[0] = code | (n == 1 ? 0 : n == 2 ? 192 : n == 3 ? 224 : 240);
            m->used += n;
            m->stack[m->sp-1] = string((Span){p,n});
            return 1;
        }
        if (intrinsic == TEXT_FROM_BYTE && v.kind == NIL_INT) {
            Span result = {m->strings + m->used, 0};
            if (v.num >= 0 && v.num <= 255) {
                if (m->used == m->text_limit) return 0;
                m->strings[m->used++] = (uint8_t)v.num;
                result.n = 1;
            }
            m->stack[m->sp-1] = string(result);
            return 1;
        }
    }
    if (intrinsic == TEXT_INDEX_OF_LITERAL_FROM && available >= 3) {
        m->sp -= 3;
        Value *arg = m->stack + m->sp;
        if (arg[0].kind != NIL_TEXT || arg[1].kind != NIL_TEXT || arg[2].kind != NIL_INT) return 0;
        int64_t start = arg[2].num;
        if (start < 0) start = 0;
        if (start > arg[0].length) start = arg[0].length;
        /* The SDK searches bytes including NUL. Bound repetitive scans
         * to the size of one guest arena in byte comparisons. */
        uint32_t remaining = 64u << 20;
        for (; start + arg[1].length <= arg[0].length; ++start) {
            uint32_t i = 0;
            while (i < arg[1].length) {
                if (!remaining--) return 0;
                if (arg[0].bytes[start+i] != arg[1].bytes[i]) break;
                ++i;
            }
            if (i == arg[1].length) return push_integer(m,start);
        }
        return push_integer(m,-1);
    }
    if (intrinsic == TEXT_BYTE_AT && available >= 2) {
        Value index = m->stack[--m->sp], s = m->stack[--m->sp];
        if (s.kind != NIL_TEXT || index.kind != NIL_INT || index.num < 0 || index.num >= s.length) return 0;
        return push_integer(m, s.bytes[index.num]);
    }
    if (intrinsic == ENVIRONMENT_GET && available) {
        Value key = m->stack[--m->sp];
        if (key.kind != NIL_TEXT) return 0;
        /* Only the four descriptor entries are supplied by the launcher.
         * All other admitted names, even keys unknown to the loopback
         * server, are independent of the host process environment. */
        static const char *const config[CONFIG] = {
            "ANTIMATTER_PORT", "ANTIMATTER_RENDERER_DIR", "ANTIMATTER_STATE_DIR", "ANTIMATTER_FOLDER_EXCHANGE"
        };
        static const struct { const char *name; Span value; uint8_t mode; } server[] = {
            {"ANTIMATTER_KEYRING", LITERAL("off"), PROBE_ENGINE},
            {"PATH", LITERAL("/usr/bin:/bin"), PROBE_ENGINE},
            {"XDG_RUNTIME_DIR", LITERAL("/runtime"), PROBE_RELAY},
            {"HOME", LITERAL("/home"), PROBE_RELAY}
        };
        Span setting = {0};
        if (IS(span(key),"ANTIMATTER_INSTANCE")) setting = m->instance;
        else if (!m->entry) return 0;
        else {
            uint32_t i = 0;
            while (i < CONFIG && !IS(span(key),config[i])) ++i;
            if (i < CONFIG) setting = m->config[i];
            else if (PROBE_ACTIVE >= PROBE_LOOPBACK && !m->desktop) {
                for (i = 0; i < sizeof server / sizeof *server; ++i)
                    if (PROBE_ACTIVE >= server[i].mode && IS(span(key),server[i].name))
                        setting = server[i].value;
            } else if (!(PROBE_ACTIVE && IS(span(key),"ANTIMATTER_RELEASE_VERSION")) &&
                       !(PROBE_ACTIVE >= PROBE_TIMED && IS(span(key),"ANTIMATTER_READY_TOKEN"))) return 0;
        }
        Value option = string(setting);
        option.kind = setting.n ? NIL_SOME : NIL_NONE;
        return push(m, option);
    }
    return probe(m,a,available);
}

static int finish(Value value) {
    NilResult *out = NIL_RESULT;
    if (value.kind == NIL_TEXT) {
        if (value.length > sizeof out->text) return 0;
        for (uint32_t i = 0; i < value.length; i++) out->text[i] = value.bytes[i];
        out->length = value.length;
    } else if (numeric(value)) out->number = value.num;
    else return 0;
    out->kind = value.kind;
    return 1;
}

static __attribute__((noinline)) int interpret(Machine *m) {
    uint32_t fuel = PROBE_LIMITS->fuel;
    while (NIL_RESULT->steps < fuel) {
        ++NIL_RESULT->steps;
        Frame *f = &m->frames[m->depth - 1];
        if (f->pc >= f->count || m->sp < f->base) return 13;
        Instruction *ins = &f->code[f->pc++];
        m->current = f->name;
        m->last = ins;
        uint32_t op = opcode(ins->op);
        Span *a = ins->args;
        uint32_t n = ins->argc, available = m->sp - f->base;
        if ((op == OP_RET) && !n) {
            if (available != (f->returns_void ? 0u : 1u)) return 13;
            if (!--m->depth) {
                NIL_RESULT->globals = m->global_count;
                return !f->returns_void && finish(m->stack[0]) ? 0 : 14;
            }
        } else if ((op == OP_POP) && !n && available) {
            --m->sp;
        } else if ((op == OP_LABEL) && n == 1) {
            continue;
        } else if ((op == OP_PUSH_CONST_STR) && n == 1) {
            Span value;
            if (!nil_constant(&m->db, a[0], &value) || !push_string(m, value)) return 14;
        } else if ((op == OP_PUSH_CONST) && n == 1) {
            int64_t value;
            if (parse_integer(a[0], &value, 1)) {
                if (!push_integer(m, value)) return 14;
            } else if (!fractional(a[0]) ||
                       !push(m, named(DECIMAL_LITERAL,0,a[0]))) return 14;
        } else if ((n == 1 || n == 2) && ((op == OP_LOAD_GLOBAL) || (op == OP_STORE_GLOBAL))) {
            if (!global(m, ins, available)) return 14;
        } else if (n == 1 && ((op == OP_LOAD_LOCAL) || (op == OP_STORE_LOCAL))) {
            uint32_t i = 0;
            while (i < f->used && !same(f->names[i], a[0])) ++i;
            if (op == OP_STORE_LOCAL) {
                uint32_t limit = PROBE_LIMITS->locals;
                if (!available || i >= limit) return 13;
                if (i == f->used) f->names[f->used++] = a[0];
                f->locals[i] = m->stack[--m->sp];
            } else if (i == f->used || !push(m, f->locals[i])) return 13;
        } else if ((op == OP_NEW_ARRAY_LITERAL) && n == 2) {
            int64_t count;
            if (!decimal(a[0],&count) || count < 0 || count > available) return 13;
            for (uint32_t i = m->sp - count; i < m->sp; ++i)
                if (!element(&m->stack[i],a[1])) return 14;
            if (!aggregate(m, ARRAY, a[1], (uint32_t)count)) return 14;
        } else if ((op == OP_NEW_STRUCT) && n == 1) {
            if (!aggregate(m, RECORD, a[0], 0)) return 14;
        } else if (((op == OP_SET_FIELD) || (op == OP_GET_FIELD)) && n == 1) {
            if (!member(m, a[0], (op == OP_SET_FIELD), available)) return 14;
        } else if (!n && (op == OP_GET_INDEX || op == OP_SET_INDEX)) {
            uint32_t store = op == OP_SET_INDEX;
            if (available < 2 + store) return 16;
            m->sp -= 2 + store;
            Value *args = m->stack + m->sp;
            if (args[0].kind != ARRAY || args[1].kind != NIL_INT ||
                (uint64_t)args[1].num >= (uint64_t)m->cells[args[0].id].value.num) return 14;
            Value *item = &m->cells[m->cells[args[0].id].first + args[1].num].value;
            if (store) {
                if (!element(&args[2],span(args[0]))) return 14;
                *item = args[2];
            } else m->stack[m->sp++] = *item;
        } else if ((op == OP_LEN) && !n && available) {
            Value *v = &m->stack[m->sp-1];
            if (v->kind != ARRAY) return 14;
            *v = m->cells[v->id].value;
        } else if ((op == OP_NEW_VARIANT) && n == 2) {
            /* Inferred expressions may omit both type operands. Only
             * admit the actual core constructors and their exact arity. */
            Value payload = {0};
            if (IS(a[0],"Option::None")) {
                if (!IS(a[1],"0")) return 14;
            } else {
                if (!available || !IS(a[1],"1") || !(IS(a[0],"Option::Some") ||
                    IS(a[0],"Result::Ok") || IS(a[0],"Result::Error"))) return 14;
                payload = m->stack[--m->sp];
            }
            if (!variant(m,(Span){0},a[0],payload)) return 14;
        } else if ((op == OP_NEW_VARIANT) && n == 4 &&
                   IS(a[1],"0") && IS(a[3],"void")) {
            if (!variant(m,a[2],a[0],(Value){0})) return 14;
        } else if ((op == OP_NEW_VARIANT) && n == 4 && IS(a[1],"1") && available) {
            Value v = m->stack[--m->sp];
            if (!payload_type(v, a[3]) || !variant(m,a[2],a[0],v)) return 14;
        } else if (available && (n == 3 || n == 1) && m->stack[m->sp-1].kind == VARIANT &&
                   ((op == OP_IS_VARIANT) || (op == OP_UNWRAP_VARIANT))) {
            Value *v = &m->stack[m->sp-1];
            Value inner = m->cells[v->id].value;
            if (n == 3 && (!v->length || !same(span(*v),a[1]))) {
                /* Conditional expressions may infer either Option arm.
                 * Bind its constructor and any payload to the method's
                 * argument before even a negative variant test. */
                Span prefix = LITERAL("nil::std::core::Option<");
                if (v->length || a[1].n <= prefix.n + 1 || a[1].p[a[1].n-1] != '>' ||
                    !same((Span){a[1].p,prefix.n},prefix)) return 14;
                Span arg = {a[1].p + prefix.n, a[1].n - prefix.n - 1};
                if (!IS(m->cells[v->id].name,inner.kind ? "Option::Some" : "Option::None") ||
                    (inner.kind && !payload_type(inner,arg))) return 14;
                if (op == OP_IS_VARIANT && IS(a[0],"Option::None")) {
                    if (!IS(a[2],"void")) return 14;
                } else if (!same(a[2],arg) || (op == OP_IS_VARIANT && !IS(a[0],"Option::Some"))) return 14;
            }
            if (op == OP_IS_VARIANT) {
                int matches = same(m->cells[v->id].name,a[0]);
                if (matches && n == 3 && !(inner.kind ? payload_type(inner,a[2]) : IS(a[2],"void"))) return 14;
                *v = boolean(matches);
            } else if (IS(a[0],"1") && inner.kind && (n == 1 || payload_type(inner,a[2]))) *v = inner;
            else return 14;
        } else if ((op == OP_NEG) && available && n == 1) {
            Value *v = &m->stack[m->sp-1];
            if (v->kind != NIL_INT || v->num == INT64_MIN ||
                !(IS(a[0],"i64") || (IS(a[0],"i32") && v->num > INT32_MIN && v->num <= INT32_MAX))) return 14;
            v->num = -v->num;
        } else if (n == 1 && ((op == OP_JMP) || (op == OP_JMP_IF) || (op == OP_JMP_IF_NOT))) {
            int take = 1;
            if (!(op == OP_JMP)) {
                if (!available || !numeric(m->stack[m->sp-1])) return 13;
                take = (m->stack[--m->sp].num != 0) != (op == OP_JMP_IF_NOT);
            }
            if (take && !jump(f, a[0])) return 13;
        } else if ((op == OP_CALL) && n == 2) {
            int64_t count;
            if (!decimal(a[1], &count) || count < 0 || count > available) return 13;
            if (IS(a[0],"println") && count == 1 && m->entry) {
                Value v = m->stack[--m->sp];
                NilResult *out = NIL_RESULT;
                if (v.kind != NIL_TEXT || v.length >= sizeof out->console - out->written) return 14;
                for (uint32_t i = 0; i < v.length; ++i) out->console[out->written++] = v.bytes[i];
                out->console[out->written++] = 10;
            } else if (IS(a[0],"array__push") && count == 2) {
                m->sp -= 2;
                if (!array_push(m, m->stack[m->sp], m->stack[m->sp+1])) return 14;
            } else if (IS(a[0],"String__substr") && count == 3) {
                Value len = m->stack[--m->sp], pos = m->stack[--m->sp], s = m->stack[--m->sp];
                if (s.kind != NIL_TEXT || pos.kind != NIL_INT || len.kind != NIL_INT ||
                    pos.num < 0 || pos.num > s.length || len.num < 0 || len.num > s.length - pos.num) return 14;
                if (!push_string(m, (Span){s.bytes + pos.num, (uint32_t)len.num})) return 13;
            } else if (!enter(m, a[0], (uint32_t)count)) return 12;
        } else if (op == OP_INTEROP_CALL) {
            if (!interop(m, ins, available)) return 15;
        } else if (!n && op == OP_TIME_NOW) {
            /* probe() applies the same server, entry and timed-mode checks to
             * this instruction and to an explicit std_time.now call. */
            static const Span now[] = {LITERAL("std_time"), LITERAL("now"), LITERAL("0"), LITERAL("i64")};
            if (!probe(m, now, available)) return 16;
        } else if (!n && (op == OP_TIME_SLEEP)) {
            if (!probe(m, NULL, available)) return 16;
        } else if (available && op == OP_MATH_FLOOR && !n) {
            Value value = m->stack[m->sp-1];
            if (value.kind != DECIMAL_LITERAL || !exact(&value)) return 14;
        } else if (op == OP_TO_STRING && available && n == 1 && IS(a[0],"i64")) {
            if (!integer_text(m, &m->stack[m->sp-1])) return 14;
        } else if (available && (op == OP_STRLEN) && !n) {
            Value *v = &m->stack[m->sp-1];
            if (v->kind != NIL_TEXT) return 14;
            *v = integer(v->length);
        } else if (available && ((n == 1 && (op == OP_CAST)) || (!n && (op == OP_NOT)))) {
            Value *v = &m->stack[m->sp-1];
            if (n && IS(a[0],"f64") && v->kind == DECIMAL_LITERAL) continue;
            if (n && IS(a[0],"i64") && v->kind == DECIMAL_LITERAL && exact(v)) continue;
            if (n && IS(a[0],"text") && integer_text(m, v)) continue;
            if (!numeric(*v)) return 14;
            if (!n && (op == OP_NOT)) *v = boolean(!v->num);
            else if (n == 1 && IS(a[0],"bool") && (uint64_t)v->num <= 1) v->kind = NIL_BOOL;
            else if (n && v->kind == NIL_INT && IS(a[0],"u32")) v->num = (uint32_t)v->num;
            else if (n && v->kind == NIL_INT && IS(a[0],"u64")) continue;
            else if (n == 1 && (IS(a[0],"i64") ||
                     (IS(a[0],"u8") && (uint64_t)v->num <= 255) ||
                     (IS(a[0],"i32") && v->num >= INT32_MIN && v->num <= INT32_MAX))) *v = integer(v->num);
            else return 14;
        } else if (available && n == 3 && IS(a[1],"nil::std::core::Option<text>") &&
                   ((op == OP_IS_VARIANT) || (op == OP_UNWRAP_VARIANT))) {
            Value *v = &m->stack[m->sp-1];
            if (v->kind != NIL_SOME && v->kind != NIL_NONE) return 14;
            if (op == OP_IS_VARIANT) {
                int some = IS(a[0],"Option::Some") && IS(a[2],"text");
                if (!some && !(IS(a[0],"Option::None") && IS(a[2],"void"))) return 14;
                *v = boolean((v->kind == NIL_SOME) == some);
            } else if (v->kind == NIL_SOME && IS(a[0],"1") && IS(a[2],"text")) v->kind = NIL_TEXT;
            else return 14;
        } else if (available >= 2) {
            Value b = m->stack[--m->sp], a0 = m->stack[--m->sp];
            if (!binary(m, ins, op, a0, b)) return 16;
        } else return 16;
    }
    return 17;
}

/* Arguments after the role are NUL-separated instance, function and zero or
 * more text values. The descriptor is a per-launch copy of the signed base. */
static Span field(Span *input) {
    Span s = {input->p, 0};
    while (s.n < input->n && input->p[s.n]) s.n++;
    uint32_t used = s.n + (s.n < input->n);
    input->p += used;
    input->n -= used;
    return s;
}
static void diagnostic(char *out, uint32_t capacity, Span s) {
    uint32_t i = 0;
    for (; i < s.n && i + 1 < capacity; ++i) {
        uint8_t c = s.p[i];
        out[i] = c >= 33 && c <= 126 ? (char)c : '?';
    }
    out[i] = 0;
}
int nil_run(const uint8_t *data, uint64_t size, const uint8_t *desc) {
    uintptr_t base = ((uintptr_t)data + size + 15) & ~(uintptr_t)15;
    Machine *m = (Machine *)base;
    int session = PROBE_ACTIVE == PROBE_SESSION;
    uint32_t cells = PROBE_LIMITS->cells;
    int asset = PROBE_ACTIVE >= PROBE_ASSET;
    uint32_t limit = PROBE_LIMITS->text_bytes;
    _Static_assert(sizeof(Machine) + SESSION_CELLS * sizeof *m->cells + (9u << 20) <= ASSET_BASE - 0x804000,
                   "machine exceeds writable arena");
    if (size > UINT32_MAX || base > (asset ? ASSET_BASE : VM_RO_BASE) -
        sizeof(Machine) - cells * sizeof *m->cells - limit) return 9;
    m->clients = PROBE_NETWORK->clients;
    if (m->clients > SESSION_CLIENTS + SURFACE_POSTS) return 9;
    m->cell_limit = cells;
    m->text_limit = limit;
    m->strings = (uint8_t *)(m->cells + cells);
    if (!nil_index(&m->db, (Span){data, (uint32_t)size})) return 10;
    Span input = {desc + 65, desc[64]};
    m->desktop = IS(field(&input),"desktop");
    m->instance = field(&input);
    Span name = field(&input);
    if (!name.n) return 11;
    m->entry = IS(name,"main");
    if (m->entry) {
        for (uint32_t i = 0; i < CONFIG; ++i) {
            if (!input.n) return 11;
            m->config[i] = field(&input);
        }
        while (input.n) {
            if (m->argc == STACK) return 11;
            m->argv[m->argc++] = field(&input);
        }
    } else {
        while (input.n) if (!push_string(m, field(&input))) return 11;
    }
    if (!enter(m, name, m->sp)) return 12;
    int status = interpret(m);
    if (session) {
        /* Both pools are append-only, so these are also their peak sizes. */
        PROBE_PAGE->session.cells_used = m->cells_used;
        PROBE_PAGE->session.text_bytes = m->used;
    }
    if (status && m->last) {
        NilResult *out = NIL_RESULT;
        Instruction *ins = m->last;
        out->line = ins->line;
        diagnostic(out->symbol, sizeof out->symbol, m->current);
        diagnostic(out->operation, sizeof out->operation, ins->op);
        if (IS(ins->op,"INTEROP_CALL") && ins->argc >= 2)
            diagnostic(out->target, sizeof out->target, ins->args[1]);
        else if (IS(ins->op,"CALL") && ins->argc)
            diagnostic(out->target, sizeof out->target, ins->args[0]);
    }
    return status;
}
