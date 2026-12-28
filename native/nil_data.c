/* Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
 * SPDX-License-Identifier: MIT
 * Freestanding subset of nil::data::request for guest initialization.
 * Accept ASCII strings and member names with simple JSON escapes.
 * Refuse unsupported input, malformed documents and exhausted budgets. */
#include "nil_data.h"

enum { MAX_INPUT = 65536, MAX_NODES = 4096, MAX_DEPTH = 6, MAX_FIELDS = 16 };
typedef struct {
    Span input;
    uint8_t *out;
    uint32_t pos, capacity, nodes;
    Span *items;
    const Span *member;
    const Span *assignment;
    const char *error;
    uint32_t item_cap, total, count, optional_at;
    int64_t limit;
} Parser;

static int equal(Span s, const char *literal) {
    uint32_t i = 0;
    while (literal[i]) {
        if (i == s.n || s.p[i] != (uint8_t)literal[i]) return 0;
        ++i;
    }
    return i == s.n;
}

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
static int quoted_byte(Parser *p, uint8_t c) {
    static const char hex[] = "0123456789abcdef";
    if (c >= 128 || !c) return 0;
    if (c < 32)
        return put(p, '\\') && put(p, 'u') && put(p, '0') && put(p, '0') &&
               put(p, hex[c >> 4]) && put(p, hex[c & 15]);
    if ((c == '"' || c == '\\') && !put(p, '\\')) return 0;
    return put(p, c);
}
static int hex_digit(Parser *p) {
    int c = peek(p);
    if (!take(p, c)) return -1;
    if (c >= '0' && c <= '9') return c - '0';
    c |= 32;
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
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
            switch (c) {
                case 'b': c = '\b'; break;
                case 'f': c = '\f'; break;
                case 'n': c = '\n'; break;
                case 'r': c = '\r'; break;
                case 't': c = '\t'; break;
                case 'u': { /* SDK re-encodes control bytes as \u00xx. */
                    if (!take(p, '0') || !take(p, '0')) return 0;
                    int high = hex_digit(p), low = hex_digit(p);
                    if (high < 0 || low < 0 || !(c = high * 16 + low)) return 0;
                    break;
                }
                case '"': case '/': case '\\': break;
                default: return 0;
            }
        }
        if (c >= 128 || !(key < 0 ? put(p, c) : quoted_byte(p, c))) return 0;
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
                if (p->optional_at) {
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
static int object(Parser *p, uint32_t depth) {
    Key keys[MAX_FIELDS];
    uint32_t count = 0;
    if (!copy(p, '{')) return 0;
    space(p);
    if (peek(p) != '}') do {
        space(p);
        uint32_t start = p->pos;
        if (count >= MAX_FIELDS || !quoted(p, 1)) return 0;
        Key key = {start, p->pos - start - 2};
        space(p);
        if (!copy(p, ':') || !value(p, depth + 1) || !put(p, ',')) return 0;
        /* Sort like the SDK's ordered map. Each complete member includes a
         * comma, so insertion is one in-place rotation without a second copy. */
        uint32_t i = count;
        while (i) {
            int order = compare(p->out, keys[i - 1], key);
            if (!order) return 0;
            if (order < 0) break;
            keys[i] = keys[i - 1];
            keys[i].start += p->pos - start;
            --i;
        }
        if (i != count) {
            key.start = keys[i].start;
            reverse(p->out, key.start, start);
            reverse(p->out, start, p->pos);
            reverse(p->out, key.start, p->pos);
        }
        keys[i] = key;
        ++count;
        space(p);
    } while (take(p, ','));
    if (!take(p, '}')) return 0;
    if (!depth) p->total = count;
    if (!depth && p->assignment) {
        /* Validate the entire pair in the same arena, after the source.
         * Keep both input and output within the guest's combined node cap. */
        Span pair[2];
        uint32_t start = p->pos;
        Parser q = {.input=*p->assignment, .out=p->out, .pos=start, .capacity=p->capacity,
                    .nodes=p->nodes, .items=pair, .item_cap=2, .limit=2};
        space(&q);
        int first = peek(&q);
        if (!value(&q, 0)) return 0;
        space(&q);
        if (q.input.n) return 0;
        p->error = first != '[' ? "expected [key, value] pair" :
                   q.total != 2 ? "set requires [key, value]" :
                   pair[0].p[0] != '"' ? "expected text member name" : 0;
        if (p->error) return 1;
        Key key = {start, pair[0].n - 2};
        uint32_t i = 0;
        while (i < count && compare(p->out, keys[i], key) < 0) ++i;
        uint32_t at = i == count ? start : keys[i].start;
        if (i < count && !compare(p->out, keys[i], key)) {
            uint32_t next = i+1 == count ? start : keys[i+1].start;
            for (uint32_t j = next; j < q.pos; ++j) p->out[at+j-next] = p->out[j];
            q.pos -= next - at;
            start -= next - at;
        } else if (count == MAX_FIELDS) return 0;
        /* array_items kept the two canonical encodings adjacent. Insert
         * the colon, then rotate the new member to its map position. */
        if (p->capacity - q.pos < 2) return 0;
        uint32_t colon = start + pair[0].n;
        for (uint32_t j = q.pos; j > colon; --j) p->out[j] = p->out[j-1];
        p->out[colon] = ':';
        p->out[q.pos+1] = ',';
        p->pos = q.pos + 2;
        reverse(p->out, at, start);
        reverse(p->out, start, p->pos);
        reverse(p->out, at, p->pos);
        ++count;
    }
    if (!depth && p->member) {
        /* Select only after validating and sorting the entire object. A missing
         * member returns zero bytes, distinct from the JSON literal null. */
        uint32_t end = p->pos;
        p->pos = 0;
        for (uint32_t i = 0; i < count; ++i) {
            uint32_t at = keys[i].start + 1, n = keys[i].length, j = 0;
            Key key = keys[i];
            while (j < p->member->n && key_byte(p->out, &key) == p->member->p[j]) ++j;
            if (j != p->member->n || key.length) continue;
            if (i+1 < count) end = keys[i+1].start;
            for (at += n+2; at < end-1; ++at) p->out[p->pos++] = p->out[at];
            break;
        }
        return 1;
    }
    if (count) --p->pos; /* replace the last comma */
    return put(p, '}');
}

static int value(Parser *p, uint32_t depth) {
    if (depth > MAX_DEPTH || ++p->nodes > MAX_NODES) return 0;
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
                     Span *items, uint32_t item_cap, uint32_t *count) {
    if (!used || !count || !output || !items || item_cap < 2 || !op.p ||
        (source.n && !source.p) || (argument.n && !argument.p) ||
        op.n > MAX_INPUT || source.n > MAX_INPUT || argument.n > MAX_INPUT || capacity > (1u << 20)) return 0;
    Parser p = {.input=source, .out=output, .capacity=capacity, .count=2, .item_cap=item_cap};
    items[0] = (Span){output, 0};
    /* The SDK's caller budget is an additional ceiling. It never changes
     * storage, node, nesting or input limits in this interpreter. */
    uint32_t budget = 1u << 20;
    const uint32_t prefix = sizeof("bounded_json:") - 1;
    const char *failure = 0;
    if (op.n >= prefix && equal((Span){op.p, prefix}, "bounded_json:")) {
        budget = 0;
        uint32_t i = prefix;
        while (i < op.n && op.p[i] >= '0' && op.p[i] <= '9') {
            budget = budget * 10 + op.p[i++] - '0';
            if (budget > (96u << 20)) return 0;
        }
        if (!budget || i >= op.n || op.p[i++] != ':') return 0;
        op.p += i;
        op.n -= i;
        if (!equal(op, "array_items") && !equal(op, "optional_at") && (index || !(equal(op, "from_json") ||
            equal(op, "optional_get") || equal(op, "kind") || equal(op, "set") || equal(op, "size")))) return 0;
        if (source.n > budget) failure = "source exceeds the caller's JSON byte limit";
        else if (argument.n > budget) failure = "argument exceeds the caller's JSON byte limit";
    }
    const char *constant = equal(op, "null") ? "null" : equal(op, "object") ? "{}" :
                           equal(op, "array") ? "[]" : 0;
    if (failure) {
        if (!literal(&p, failure)) return 0;
        items[0].n = p.pos;
    } else if (constant) {
        if (index || source.n || argument.n || !literal(&p, constant)) return 0;
    } else if (equal(op, "flag")) {
        if (index || source.n) return 0;
        p.input = argument;
        if (!value(&p, 0)) return 0;
        space(&p);
        if (p.input.n) return 0;
        if (!equal(argument, "true") && !equal(argument, "false")) {
            const char *why = p.out[0] == 't' || p.out[0] == 'f'
                ? "boolean constructor requires exactly true or false" : "expected true or false";
            p.pos = 0;
            if (!literal(&p, why)) return 0;
            items[0].n = p.pos;
        }
    } else if (equal(op, "integer")) {
        p.input = argument;
        if (index || source.n || !number(&p) || p.input.n || decimal(&p)) return 0;
    } else if (equal(op, "string")) {
        if (index || source.n || !put(&p, '"')) return 0;
        for (uint32_t i = 0; i < argument.n; ++i)
            if (!quoted_byte(&p, argument.p[i])) return 0;
        if (!put(&p, '"')) return 0;
    } else {
        int has = equal(op, "has"), get = equal(op, "get");
        int lookup = has || get || equal(op, "optional_get");
        int text = equal(op, "text"), boolean = equal(op, "boolean"), numeric = equal(op, "number");
        int shape = equal(op, "kind");
        if (lookup) {
            /* Bound escaped missing-key diagnostics below the SDK's 4096-byte cutoff. */
            if (argument.n > 512) return 0;
            for (uint32_t i = 0; i < argument.n; ++i)
                if (!argument.p[i] || argument.p[i] >= 127) return 0;
            p.member = &argument;
        } else if (equal(op, "set")) p.assignment = &argument;
        else if (argument.n) return 0;
        space(&p);
        int first = peek(&p);
        int size = equal(op, "size");
        p.optional_at = equal(op, "optional_at");
        if (p.optional_at || equal(op, "array_items")) {
            if (!p.optional_at && (index < 0 || first != '[')) return 0;
            p.items = items;
            p.limit = index;
        } else if (index || !(lookup || p.assignment || text || boolean || numeric || shape || size ||
                             equal(op, "from_json") || equal(op, "to_json"))) return 0;
        if (!(text && first == '"' ? quoted(&p, -1) : value(&p, 0))) return 0;
        space(&p);
        if (p.input.n) return 0;
        if (p.optional_at) p.items = 0;
        const char *error = p.optional_at && first != '[' ? "expected array" :
                            p.optional_at && index < 0 ? "array index out of range" :
                            size && first != '[' && first != '{' ? "expected array or object" :
                            (lookup || p.assignment) && first != '{' ? "expected object" :
                            text && first != '"' ? "expected text" :
                            numeric && first != '-' && (first < '0' || first > '9') ? "expected number" :
                            boolean && first != 't' && first != 'f' ? "expected boolean" : p.error;
        if (error || (get && !p.pos)) {
            p.pos = 0;
            if (!literal(&p, error ? error : "missing object member \"")) return 0;
            if (!error) {
                for (uint32_t i = 0; i < argument.n; ++i)
                    if (!quoted_byte(&p, argument.p[i])) return 0;
                if (!put(&p, '"')) return 0;
            }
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
                            equal(op, "kind") ? "NILData result exceeds the caller's JSON byte limit" :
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
