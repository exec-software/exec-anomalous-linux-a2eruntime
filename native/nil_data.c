/* Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
 * SPDX-License-Identifier: MIT
 * Freestanding subset of nil::data::request for guest initialization.
 * Accept UTF-8 strings and member names with JSON escapes.
 * Refuse unsupported input, malformed documents and exhausted budgets. */
#include "nil_data.h"

enum { MAX_INPUT = 65536, MAX_NODES = 4096, MAX_DEPTH = 6, MAX_FIELDS = 16 };
typedef struct {
    Span input;
    uint8_t *out;
    uint32_t pos, capacity, nodes, max_depth;
    Span *items;
    const Span *member;
    const Span *assignment;
    const char *error;
    uint32_t item_cap, total, count, action;
    int64_t limit;
} Parser;

/* Decode once. The bounded_json subset is deliberately smaller than the
 * ordinary NILData surface. The SDK only exposes key without a budget prefix. */
enum Action {
    ARRAY_ITEMS, OPTIONAL_AT, FROM_JSON, OPTIONAL_GET, KIND, SET, SIZE, SET_FIELDS, ERASE, HAS, APPEND, TEXT,
    KEY, TO_JSON, GET, BOOLEAN, NUMBER, FLAG, INTEGER, STRING, NULL_VALUE, OBJECT, ARRAY
};
static const char *const actions[] = {
    [ARRAY_ITEMS]="array_items", [OPTIONAL_AT]="optional_at", [FROM_JSON]="from_json",
    [OPTIONAL_GET]="optional_get", [KIND]="kind", [SET]="set", [SIZE]="size",
    [SET_FIELDS]="set_fields", [ERASE]="erase_key", [KEY]="key", [TO_JSON]="to_json",
    [APPEND]="append", [HAS]="has", [GET]="get", [TEXT]="text",
    [BOOLEAN]="boolean", [NUMBER]="number", [FLAG]="flag", [INTEGER]="integer",
    [STRING]="string", [NULL_VALUE]="null", [OBJECT]="object", [ARRAY]="array"
};

static int peek(Parser *p) {
    return p->input.n ? p->input.p[0] : -1;
}
static int take(Parser *p, int c) {
    if (!p->input.n || p->input.p[0] != c) return 0;
    ++p->input.p;
    --p->input.n;
    return 1;
}
static void space(Parser *p) {
    while (take(p, ' ') || take(p, '\n') || take(p, '\t') || take(p, '\r')) {}
}
static int put(Parser *p, uint8_t c) {
    if (p->pos == p->capacity) return 0;
    p->out[p->pos++] = c;
    return 1;
}
static int literal(Parser *p, const char *s) {
    while (*s) if (!put(p, *s++)) return 0;
    return 1;
}
static int copy(Parser *p, int c) {
    return take(p, c) && put(p, (uint8_t)c);
}
/* Complete raw UTF-8 scalars only. Each row gives the next state for
 * one byte class. Unspecified transitions stay in the rejecting state.
 * The split continuation ranges exclude overlong, surrogate and >U+10FFFF
 * sequences, even in object members that the caller does not request. */
static int valid_text(Span text) {
    enum { BAD, START, ONE, TWO, THREE, E0, ED, F0, F4 };
    enum { ASCII, LO, MID, HI, LEAD2, LEAD3, LEAD4, LE0, LED, LF0, LF4, INVALID };
    static const uint8_t kind[256] = {
        [0] = INVALID,  /* NILData text cannot contain raw NUL. */
        [0x80 ... 0x8f] = LO, [0x90 ... 0x9f] = MID, [0xa0 ... 0xbf] = HI,
        [0xc0 ... 0xc1] = INVALID, [0xc2 ... 0xdf] = LEAD2,
        [0xe0] = LE0, [0xe1 ... 0xec] = LEAD3, [0xed] = LED, [0xee ... 0xef] = LEAD3,
        [0xf0] = LF0, [0xf1 ... 0xf3] = LEAD4, [0xf4] = LF4, [0xf5 ... 0xff] = INVALID,
    };
    static const uint8_t next[][INVALID + 1] = {
        [START] = {[ASCII]=START, [LEAD2]=ONE, [LEAD3]=TWO, [LEAD4]=THREE,
                   [LE0]=E0, [LED]=ED, [LF0]=F0, [LF4]=F4},
        [ONE] = {[LO]=START, [MID]=START, [HI]=START},
        [TWO] = {[LO]=ONE, [MID]=ONE, [HI]=ONE},
        [THREE] = {[LO]=TWO, [MID]=TWO, [HI]=TWO},
        [E0] = {[HI]=ONE}, [ED] = {[LO]=ONE, [MID]=ONE},
        [F0] = {[MID]=TWO, [HI]=TWO}, [F4] = {[LO]=TWO},
    };
    unsigned state = START;
    for (uint32_t i = 0; i < text.n; ++i)
        state = next[state][kind[text.p[i]]];
    return state == START;
}
static int quoted_byte(Parser *p, uint8_t c) {
    static const char hex[] = "0123456789abcdef";
    if (c < 32)
        return literal(p, "\\u00") && put(p, hex[c >> 4]) && put(p, hex[c & 15]);
    if ((c == '"' || c == '\\') && !put(p, '\\')) return 0;
    return put(p, c);
}
static int quote_text(Parser *p, Span text) {
    if (!put(p, '"')) return 0;
    for (uint32_t i = 0; i < text.n; ++i)
        if (!quoted_byte(p, text.p[i])) return 0;
    return put(p, '"');
}
/* Decode one UTF-16 code unit after the JSON escape prefix. */
static int hex4(Parser *p) {
    unsigned value = 0;
    for (unsigned i = 0; i < 4; ++i) {
        int c = peek(p);
        if (!take(p, c)) return -1;
        if (c >= '0' && c <= '9') c -= '0';
        else {
            c |= 32;
            if (c < 'a' || c > 'f') return -1;
            c -= 'a' - 10;
        }
        value = (value << 4) | c;
    }
    return (int)value;
}

/* Surrogates are legal only as a high/low pair in adjacent escapes.
 * The result is either a nonzero scalar or a refusal. */
static int scalar(Parser *p) {
    int c = hex4(p);
    if (c < 0xd800 || c > 0xdfff) return c;
    if (c >= 0xdc00 || !take(p, '\\') || !take(p, 'u')) return -1;
    int low = hex4(p);
    if (low < 0xdc00 || low > 0xdfff) return -1;
    return 0x10000 + ((c - 0xd800) << 10) + low - 0xdc00;
}

/* Multibyte UTF-8 needs no further JSON quoting in either output mode. */
static int multibyte(Parser *p, unsigned c) {
    unsigned shift = c < 0x800 ? 6 : c < 0x10000 ? 12 : 18;
    unsigned lead = shift == 6 ? 0xc0 : shift == 12 ? 0xe0 : 0xf0;
    if (!put(p, lead | (c >> shift))) return 0;
    do {
        shift -= 6;
        if (!put(p, 0x80 | ((c >> shift) & 63))) return 0;
    } while (shift);
    return 1;
}
/* A negative mode extracts the decoded text instead of re-encoding JSON. */
static int quoted(Parser *p, int key) {
    if (!take(p, '"') || (key >= 0 && !put(p, '"'))) return 0;
    while (peek(p) != '"') {
        int c = peek(p);
        if (c < 32 || !take(p, c)) return 0;
        if (c == '\\') {
            c = peek(p);
            if (!take(p, c)) return 0;
            if (c == 'u') {
                c = scalar(p);
                if (c <= 0) return 0;
                if (c >= 128) {
                    if (!multibyte(p, c)) return 0;
                    continue;
                }
            } else {
                static const uint8_t escape[256] = {
                    ['"']='"', ['/']='/', ['\\']='\\', ['b']='\b', ['f']='\f',
                    ['n']='\n', ['r']='\r', ['t']='\t',
                };
                if (!(c = escape[c])) return 0;
            }
        }
        if (!(key < 0 ? put(p, c) : quoted_byte(p, c))) return 0;
    }
    return take(p, '"') && (key < 0 || put(p, '"'));
}

static int digits(Parser *p) {
    uint32_t start = p->pos;
    while (peek(p) >= '0' && peek(p) <= '9')
        if (!copy(p, peek(p))) return 0;
    return p->pos > start;
}
static int number(Parser *p) {
    if (peek(p) == '-' && !copy(p, '-')) return 0;
    if (peek(p) == '0' ? !copy(p, '0') : !digits(p)) return 0;
    if (peek(p) == '.' && (!copy(p, '.') || !digits(p))) return 0;
    if (peek(p) == 'e' || peek(p) == 'E') {
        if (!copy(p, peek(p))) return 0;
        if ((peek(p) == '-' || peek(p) == '+') && !copy(p, peek(p))) return 0;
        if (!digits(p)) return 0;
    }
    return 1;
}

static int value(Parser *p, uint32_t depth);
static int array(Parser *p, uint32_t depth) {
    /* The top-level array_items reply contains separate encoded values and
     * the total length, even when the requested prefix is shorter. */
    int split = !depth && p->items;
    if (!take(p, '[') || (!split && !put(p, '['))) return 0;
    space(p);
    if (peek(p) != ']') {
        for (;;) {
            uint32_t start = p->pos;
            if (!value(p, depth + 1)) return 0;
            if (split) {
                /* Retain just the selected encoded value, still validating
                 * all following entries and the closing delimiter. */
                if (p->action == OPTIONAL_AT) {
                    if (p->total++ != p->limit) p->pos = start;
                } else if (p->total++ < p->limit) {
                    if (p->count >= p->item_cap) return 0;
                    p->items[p->count++] = (Span){p->out + start, p->pos - start};
                } else p->pos = start;
            } else if (!depth) ++p->total;
            space(p);
            if (!take(p, ',')) break;
            if (!split && !put(p, ',')) return 0;
        }
    }
    return take(p, ']') && (split || put(p, ']'));
}

typedef struct { uint32_t start, length; } Key;
/* Only consume canonical output of quoted_byte. A control byte is always
 * encoded as a six-byte lowercase escape, quotes and slashes as two. */
static int key_byte(const uint8_t *out, Key *key) {
    if (!key->length) return -1;
    int c = out[++key->start];
    --key->length;
    if (c != '\\') return c;
    c = out[++key->start];
    --key->length;
    if (c != 'u') return c;
    key->start += 4;
    key->length -= 4;
    c = out[key->start];
    return 16 * (out[key->start-1] - '0') + (c <= '9' ? c-'0' : c-'a'+10);
}
static int compare(const uint8_t *out, Key a, Key b) {
    while (a.length && b.length) {
        int diff = key_byte(out, &a) - key_byte(out, &b);
        if (diff) return diff;
    }
    return (int)a.length - (int)b.length;
}
static void reverse(uint8_t *out, uint32_t start, uint32_t end) {
    while (start < end) {
        uint8_t tmp = out[start];
        out[start++] = out[--end];
        out[end] = tmp;
    }
}
static void rotate(uint8_t *out, uint32_t at, uint32_t start, uint32_t end) {
    reverse(out, at, start);
    reverse(out, start, end);
    reverse(out, at, end);
}
static int object(Parser *p, uint32_t depth) {
    struct Field { Key key; int edited; } keys[MAX_FIELDS];
    uint32_t count = 0;
    if (!copy(p, '{')) return 0;
    int edited = 0;
    for (;;) {
        space(p);
        int pair = edited && p->action == SET;
        if (pair || peek(p) != '}') do {
            space(p);
            uint32_t start = p->pos;
            Key key = {start, 0};
            if (pair) {
                /* array_items validates the entire pair while retaining the
                 * two canonical values back-to-back in the same arena. */
                Span values[2];
                p->items = values;
                p->item_cap = 2;
                p->count = 0;
                p->limit = 2;
                p->assignment = 0;
                if (!value(p, 0)) return 0;
                p->items = 0;
                p->count = 2;
                if (p->total != 2 || values[0].p[0] != '"') {
                    p->error = p->total != 2 ? "set requires [key, value]" : "expected text member name";
                    return 1;
                }
                key.length = values[0].n - 2;
                uint32_t colon = start + values[0].n;
                if (p->capacity - p->pos < 2) return 0;
                for (uint32_t j = p->pos; j > colon; --j) p->out[j] = p->out[j-1];
                p->out[colon] = ':';
                ++p->pos;
            } else {
                if (!quoted(p, 1)) return 0;
                key.length = p->pos - start - 2;
                space(p);
                if (!copy(p, ':') || !value(p, depth + 1)) return 0;
            }
            if (!put(p, ',')) return 0;
            /* Keep complete members sorted in the output arena. A later
             * assignment may replace an original member once. Reject
             * duplicate decoded names within either input. */
            uint32_t i = 0;
            int order = -1;
            while (i < count && (order = compare(p->out, keys[i].key, key)) < 0) ++i;
            uint32_t at = i == count ? start : keys[i].key.start;
            int32_t delta = p->pos - start; /* Net shift of following members. */
            if (!order) {
                if (edited == keys[i].edited) return 0;
                uint32_t next = i+1 == count ? start : keys[i+1].key.start;
                for (uint32_t j = next; j < p->pos; ++j) p->out[at+j-next] = p->out[j];
                start -= next - at;
                p->pos -= next - at;
                delta -= (int32_t)(next - at);
            } else {
                if (count == MAX_FIELDS) return 0;
                for (uint32_t j = count++; j > i; --j) keys[j] = keys[j-1];
            }
            for (uint32_t j = i+1; j < count; ++j) keys[j].key.start += delta;
            key.start = at;
            rotate(p->out, at, start, p->pos);
            keys[i] = (struct Field){key, edited};
            space(p);
        } while (!pair && take(p, ','));
        if (!pair && !take(p, '}')) return 0;
        /* Parse the update into the same ordered fields, with a shared
         * node budget, only after validating the whole source document. */
        if (depth || edited || !p->assignment) break;
        space(p);
        if (p->input.n) return 0;
        p->input = *p->assignment;
        edited = 1;
        space(p);
        if (p->action == SET ? peek(p) != '[' : !take(p, '{')) {
            p->assignment = 0;
            if (!value(p, 0)) return 0;
            p->error = p->action == SET ? "expected [key, value] pair" : "expected object of replacement fields";
            return 1;
        }
        if (p->action == SET_FIELDS && ++p->nodes > MAX_NODES) return 0;
    }
    if (!depth) p->total = count;
    if (!depth && p->action == KEY) {
        /* Wait for all members, including nested values, to validate. Decode
         * into the already consumed prefix, always behind the read cursor. */
        if ((uint64_t)p->limit >= count) p->error = "object key index out of range";
        else {
            Key key = keys[p->limit].key;
            p->pos = 0;
            while (key.length) p->out[p->pos++] = key_byte(p->out, &key);
        }
        return 1;
    }
    if (!depth && p->member) {
        /* Select or remove only after validating the entire object. */
        for (uint32_t i = 0; i < count; ++i) {
            Key key = keys[i].key;
            uint32_t j = 0;
            while (j < p->member->n && key_byte(p->out, &key) == p->member->p[j]) ++j;
            if (j != p->member->n || key.length) continue;
            uint32_t end = i+1 < count ? keys[i+1].key.start : p->pos;
            if (p->action == ERASE) {
                uint32_t at = keys[i].key.start;
                for (uint32_t k = end; k < p->pos; ++k) p->out[at++] = p->out[k];
                p->pos = at;
                --count;
                break;
            }
            /* key_byte advanced past every encoded name byte. Skip
             * the closing quote and colon, then drop the final comma. */
            p->pos = 0;
            for (uint32_t k = key.start + 3; k < end-1; ++k) p->out[p->pos++] = p->out[k];
            return 1;
        }
        if (p->action != ERASE) { p->pos = 0; return 1; }
    }
    if (count) --p->pos; /* replace the last comma */
    return put(p, '}');
}

static int value(Parser *p, uint32_t depth) {
    if (depth > p->max_depth || ++p->nodes > MAX_NODES) return 0;
    space(p);
    const char *word;
    switch (peek(p)) {
        case '{': return object(p, depth);
        case '[': return array(p, depth);
        case '"': return quoted(p, 0);
        case 'f': word = "false"; break;
        case 't': word = "true"; break;
        case 'n': word = "null"; break;
        default: return number(p);
    }
    while (*word) if (!copy(p, *word++)) return 0;
    return 1;
}

static int decimal(const Parser *p) {
    for (uint32_t i = 0; i < p->pos; ++i)
        if (p->out[i] == '.' || p->out[i] == 'e' || p->out[i] == 'E') return 1;
    return 0;
}

static const char *kind(const Parser *p) {
    switch (p->out[0]) {
        case 'n': return "null";
        case 'f': case 't': return "boolean";
        case '"': return "text";
        case '[': return "array";
        case '{': return "object";
    }
    return decimal(p) ? "decimal" : "integer";
}

int nil_data_request(Span op, Span source, Span argument, int64_t index,
                     uint8_t *output, uint32_t capacity, uint32_t *used,
                     Span *items, uint32_t item_cap, uint32_t *count, _Bool message_envelope) {
    if (!used || !count || !output || !items || item_cap < 2 || !op.p ||
        (source.n && !source.p) || (argument.n && !argument.p) ||
        op.n > MAX_INPUT || source.n > MAX_INPUT || argument.n > MAX_INPUT || capacity > (1u << 20)) return 0;
    Parser p = {.input=source, .out=output, .capacity=capacity, .count=2, .item_cap=item_cap};
    /* Only the edit and checkpoint servers parse message fields inside
     * the bridge envelope, args, patch, threads and messages. */
    p.max_depth = MAX_DEPTH + message_envelope;
    items[0] = (Span){output, 0};
    /* The SDK's caller budget is an additional ceiling. It never changes
     * storage, node, nesting or input limits in this interpreter. */
    uint32_t budget = 1u << 20;
    const uint32_t prefix = sizeof("bounded_json:") - 1;
    const char *failure = 0;
    int bounded = op.n >= prefix && nil_span_is((Span){op.p, prefix}, "bounded_json:");
    if (bounded) {
        budget = 0;
        uint32_t i = prefix;
        while (i < op.n && op.p[i] >= '0' && op.p[i] <= '9') {
            budget = budget * 10 + op.p[i++] - '0';
            if (budget > (96u << 20)) return 0;
        }
        if (!budget || i >= op.n || op.p[i++] != ':') return 0;
        op.p += i;
        op.n -= i;
        if (source.n > budget) failure = "source exceeds the caller's JSON byte limit";
        else if (argument.n > budget) failure = "argument exceeds the caller's JSON byte limit";
    }
    unsigned action = 0;
    while (action < sizeof actions / sizeof *actions && !nil_span_is(op, actions[action])) ++action;
    if (action == sizeof actions / sizeof *actions || (bounded && action > TEXT) ||
        (index && action != ARRAY_ITEMS && action != OPTIONAL_AT && action != KEY)) return 0;
    p.action = action;
    p.limit = index;
    const char *constant = action == NULL_VALUE ? "null" : action == OBJECT ? "{}" : action == ARRAY ? "[]" : 0;
    if (failure) {
        if (!literal(&p, failure)) return 0;
        items[0].n = p.pos;
    } else if (!valid_text(source) || !valid_text(argument)) return 0;
    else if (constant) {
        if (source.n || argument.n || !literal(&p, constant)) return 0;
    } else if (action == FLAG) {
        if (source.n) return 0;
        p.input = argument;
        if (!value(&p, 0)) return 0;
        space(&p);
        if (p.input.n) return 0;
        if (!nil_span_is(argument, "true") && !nil_span_is(argument, "false")) {
            const char *why = p.out[0] == 't' || p.out[0] == 'f'
                ? "boolean constructor requires exactly true or false" : "expected true or false";
            p.pos = 0;
            if (!literal(&p, why)) return 0;
            items[0].n = p.pos;
        }
    } else if (action == INTEGER) {
        p.input = argument;
        if (source.n || !number(&p) || p.input.n || decimal(&p)) return 0;
    } else if (action == STRING) {
        if (source.n || !quote_text(&p, argument)) return 0;
    } else {
        int has = action == HAS, get = action == GET;
        int lookup = has || get || action == OPTIONAL_GET || action == ERASE;
        int text = action == TEXT, boolean = action == BOOLEAN, numeric = action == NUMBER;
        int shape = action == KIND;
        if (lookup) {
            /* Bound escaped missing-key diagnostics below the SDK's 4096-byte cutoff. */
            if (argument.n > 512) return 0;
            p.member = &argument;
        } else if (action == SET || action == SET_FIELDS) p.assignment = &argument;
        else if (action != APPEND && argument.n) return 0;
        space(&p);
        int first = peek(&p);
        int size = action == SIZE;
        if (action == OPTIONAL_AT || action == ARRAY_ITEMS) {
            if (action == ARRAY_ITEMS && (index < 0 || first != '[')) return 0;
            p.items = items;
        }
        if (!(text && first == '"' ? quoted(&p, -1) : value(&p, 0))) return 0;
        space(&p);
        if (p.input.n) return 0;
        if (action == APPEND && first == '[') {
            /* Replace the canonical closing bracket. Count the argument as a
             * child of this array under the same node and depth budgets. */
            --p.pos;
            p.input = argument;
            if ((p.total && !put(&p, ',')) || !value(&p, 1) || !put(&p, ']')) return 0;
            space(&p);
            if (p.input.n) return 0;
        }
        if (action == OPTIONAL_AT) p.items = 0;
        const char *error = (action == OPTIONAL_AT || action == APPEND) && first != '[' ? "expected array" :
                            action == OPTIONAL_AT && index < 0 ? "array index out of range" :
                            size && first != '[' && first != '{' ? "expected array or object" :
                            (lookup || p.assignment || action == KEY) && first != '{' ? "expected object" :
                            text && first != '"' ? "expected text" :
                            numeric && first != '-' && (first < '0' || first > '9') ? "expected number" :
                            boolean && first != 't' && first != 'f' ? "expected boolean" : p.error;
        if (error || (get && !p.pos)) {
            p.pos = 0;
            if (!literal(&p, error ? error : "missing object member ")) return 0;
            if (!error && !quote_text(&p, argument)) return 0;
            items[0].n = p.pos;
        } else if (size) {
            /* Reuse the array_items length encoder without publishing entries. */
            p.pos = 0;
            p.items = items;
        } else if (has || shape) {
            const char *answer = shape ? kind(&p) : p.pos ? "true" : "false";
            p.pos = 0;
            if (!literal(&p, answer)) return 0;
        }
    }
    if (!items[0].n && p.pos > budget) {
        const char *error = p.items ? "NILData array items exceed the caller's JSON byte limit" :
                            (action == KIND || action == HAS) ? "NILData result exceeds the caller's JSON byte limit" :
                            "JSON output exceeds the caller's JSON byte limit";
        p.items = 0;
        p.count = 2;
        p.pos = 0;
        if (!literal(&p, error)) return 0;
        items[0].n = p.pos;
    }
    uint32_t start = items[0].n;
    if (p.items) {
        start = p.pos;
        do {
            if (!put(&p, '0' + p.total % 10)) return 0;
            p.total /= 10;
        } while (p.total);
        reverse(output, start, p.pos);
    }
    items[1] = (Span){output + start, p.pos - start};
    *count = p.count;
    *used = p.pos;
    return 1;
}
