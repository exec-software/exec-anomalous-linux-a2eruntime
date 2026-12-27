/* Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
 * SPDX-License-Identifier: MIT
 *
 * NIL byte-pattern validation. See nilcompiler/src/pattern_engine.{hpp,cpp}.
 * Validation needs the syntax tree and the compiler's ordered budget checks,
 * but not byte sets, patch addresses or a matching engine. All tree links are
 * one-based, with zero denoting an absent link or a failed parse. */
#include "nil_pattern.h"

enum {
    MAX_BYTES = 4096, MAX_NODES = 4096, MAX_DEPTH = 32, MAX_CAPTURES = 64,
    MAX_REPEAT = 1000, UNLIMITED = UINT16_MAX, MAX_CODE = 16384,
    MAX_STEPS = 100000, MAX_LOOPS = 256
};
enum Kind { EMPTY, BYTE, ANCHOR, SEQUENCE, ALTERNATIVE, CAPTURE, LOOKAHEAD, REPEAT };

typedef struct { uint16_t kind, first, next, min, max; } Node;
typedef struct { uint16_t first, last; } List;
typedef struct { List sequence, alternatives; uint16_t kind; } Group;
typedef struct { uint16_t id, child, count, after; } Visit;
typedef struct {
    Span source;
    uint32_t pos, used, captures, length;
    uint8_t message[128];
    Span names[MAX_CAPTURES];
    Group groups[MAX_DEPTH + 1];
    Node nodes[MAX_NODES + 1];
    Visit visits[MAX_NODES];
} Pattern;
_Static_assert(sizeof(Pattern) <= NIL_PATTERN_SCRATCH, "NIL validation scratch overflow");

static void append(Pattern *p, const char *s) {
    while (*s && p->length < sizeof p->message) p->message[p->length++] = (uint8_t)*s++;
}

static int invalid(Pattern *p, const char *reason) {
    append(p, "pattern byte ");
    uint32_t divisor = 1;
    while (divisor <= p->pos / 10) divisor *= 10;
    do {
        p->message[p->length++] = (uint8_t)('0' + p->pos / divisor % 10);
        divisor /= 10;
    } while (divisor);
    append(p, ": ");
    append(p, reason);
    return 0;
}

static int limit(Pattern *p, const char *resource) {
    append(p, "pattern limit exceeded: ");
    append(p, resource);
    return 0;
}

/* NUL is rejected before parsing, so it can stand for end of input. */
static int peek(const Pattern *p) {
    return p->pos == p->source.n ? 0 : p->source.p[p->pos];
}

static int take(Pattern *p, int ch) {
    if (peek(p) != ch) return 0;
    ++p->pos;
    return 1;
}

static int digit(int ch) { return ch >= '0' && ch <= '9'; }
static int letter(int ch) { return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z'); }

static int hex(int ch) {
    if (digit(ch)) return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

/* Return the decoded literal byte, -1 for a set, or 0 on failure. */
static int escape(Pattern *p) {
    int ch = peek(p);
    if (!ch) return invalid(p, "unfinished escape");
    ++p->pos;
    if (digit(ch)) return invalid(p, "backreferences and octal escapes are not supported");
    switch (ch) {
    case 'd': case 'D': case 'w': case 'W': case 's': case 'S': return -1;
    case 'n': return '\n';
    case 'r': return '\r';
    case 't': return '\t';
    case 'f': return '\f';
    case 'v': return '\v';
    case 'x': {
        int high = hex(peek(p));
        int low = p->source.n - p->pos >= 2 ? hex(p->source.p[p->pos + 1]) : -1;
        if (high < 0 || low < 0)
            return invalid(p, "hexadecimal byte escapes require exactly two hex digits");
        p->pos += 2;
        if (!high && !low) return invalid(p, "NUL escapes are not supported");
        return high * 16 + low;
    }
    default:
        if (letter(ch)) return invalid(p, "unsupported escape in byte-pattern profile");
        return ch;
    }
}

static int class_item(Pattern *p) {
    int ch = peek(p);
    if (!ch) return invalid(p, "unfinished character class");
    ++p->pos;
    if (ch == '\\') return escape(p);
    if (ch == '[' && (peek(p) == ':' || peek(p) == '.' || peek(p) == '='))
        return invalid(p, "POSIX character-class extensions are not supported");
    return ch;
}

static int character_class(Pattern *p) {
    take(p, '^');
    int first = 1;
    while (peek(p) && (peek(p) != ']' || first)) {
        first = 0;
        int left = class_item(p);
        if (!left) return 0;
        if (peek(p) == '-' && p->pos + 1 < p->source.n && p->source.p[p->pos + 1] != ']') {
            ++p->pos;
            int right = class_item(p);
            if (!right) return 0;
            if (left < 0 || right < 0)
                return invalid(p, "character-class range endpoints must each be a single byte");
            if (left > right) return invalid(p, "descending character-class range");
        }
    }
    return take(p, ']') || invalid(p, "unfinished character class");
}

static int open_group(Pattern *p, uint32_t depth) {
    uint16_t kind = CAPTURE;
    Span name = {0};
    if (take(p, '?')) {
        if (take(p, ':')) kind = EMPTY; /* transparent group */
        else if (take(p, '=') || take(p, '!')) kind = LOOKAHEAD;
        else if (take(p, '<')) {
            if (peek(p) == '=' || peek(p) == '!') return invalid(p, "lookbehind is not supported");
            uint32_t start = p->pos;
            if (!letter(peek(p)) && peek(p) != '_')
                return invalid(p, "capture names must be ASCII identifiers");
            while (letter(peek(p)) || digit(peek(p)) || peek(p) == '_') ++p->pos;
            if (peek(p) != '>') return invalid(p, "expected closing angle bracket after capture name");
            name = (Span){p->source.p + start, p->pos - start};
            if (name.n > 64) return limit(p, "capture name bytes");
            for (uint32_t i = 0; i < p->captures; ++i) {
                Span prior = p->names[i];
                if (prior.n != name.n) continue;
                uint32_t j = 0;
                while (j < name.n && prior.p[j] == name.p[j]) ++j;
                if (j == name.n) return invalid(p, "duplicate capture name");
            }
            ++p->pos;
        } else return invalid(p, "unsupported group extension or flags");
    }
    if (kind == CAPTURE) {
        if (p->captures >= MAX_CAPTURES) return limit(p, "capture groups");
        p->names[p->captures++] = name;
    }
    if (depth > MAX_DEPTH) return limit(p, "group nesting");
    p->groups[depth] = (Group){.kind = kind};
    return 1;
}

static uint16_t node(Pattern *p, uint16_t kind, uint16_t first) {
    if (p->used >= MAX_NODES) return limit(p, "syntax nodes");
    p->nodes[++p->used] = (Node){.kind = kind, .first = first};
    return (uint16_t)p->used;
}

static void link_child(Pattern *p, List *list, uint16_t id) {
    if (list->last) p->nodes[list->last].next = id;
    else list->first = id;
    list->last = id;
}

static uint16_t compound(Pattern *p, List list, uint16_t kind) {
    if (!list.first) return node(p, EMPTY, 0);
    if (list.first == list.last) return list.first;
    return node(p, kind, list.first);
}

static int count(Pattern *p, uint16_t *out) {
    if (!digit(peek(p))) return invalid(p, "expected a decimal repetition count");
    uint32_t value = 0;
    while (digit(peek(p))) {
        value = value * 10 + (peek(p) - '0');
        if (value > MAX_REPEAT) return limit(p, "repetition count");
        ++p->pos;
    }
    *out = (uint16_t)value;
    return 1;
}

static uint16_t repetition(Pattern *p, uint16_t child) {
    uint16_t min = 0, max = UNLIMITED;
    if (take(p, '?')) max = 1;
    else if (take(p, '+')) min = 1;
    else if (take(p, '{')) {
        if (!count(p, &min)) return 0;
        max = min;
        if (take(p, ',')) {
            if (peek(p) == '}') max = UNLIMITED;
            else if (!count(p, &max)) return 0;
        }
        if (!take(p, '}')) return invalid(p, "expected closing brace after repetition count");
        if (max < min) return invalid(p, "maximum repetition count is smaller than minimum");
    } else if (!take(p, '*')) return child;
    if (p->nodes[child].kind == ANCHOR || p->nodes[child].kind == LOOKAHEAD)
        return invalid(p, "a zero-width assertion cannot be quantified directly");
    take(p, '?'); /* greedy and lazy repeats have identical compile costs */
    int ch = peek(p);
    if (ch == '*' || ch == '+' || ch == '?' || ch == '{')
        return invalid(p, "multiple or possessive quantifiers are not supported");
    uint16_t id = node(p, REPEAT, child);
    if (id) {
        p->nodes[id].min = min;
        p->nodes[id].max = max;
    }
    return id;
}

/* Each group accumulates a sequence and the completed alternatives. Closing
 * a group produces an atom in its parent, without consuming C stack space. */
static uint16_t parse(Pattern *p) {
    uint32_t depth = 0;
    p->groups[0] = (Group){0};
    for (;;) {
        int ch = peek(p);
        Group *g = &p->groups[depth];
        uint16_t id;
        if (!ch || ch == '|' || ch == ')') {
            id = compound(p, g->sequence, SEQUENCE);
            if (!id) return 0;
            link_child(p, &g->alternatives, id);
            if (take(p, '|')) {
                g->sequence = (List){0};
                continue;
            }
            id = compound(p, g->alternatives, ALTERNATIVE);
            if (!id) return 0;
            if (!depth) return ch ? invalid(p, "unmatched closing parenthesis") : id;
            if (!take(p, ')')) return invalid(p, "unfinished group");
            if (g->kind != EMPTY) id = node(p, g->kind, id);
            --depth;
        } else {
            ++p->pos;
            if (ch == '(') {
                if (!open_group(p, ++depth)) return 0;
                continue;
            }
            if (ch == '*' || ch == '+' || ch == '?' || ch == '{' || ch == '}')
                return invalid(p, "quantifier has no preceding expression or has unmatched braces");
            if ((ch == '[' && !character_class(p)) || (ch == '\\' && !escape(p))) return 0;
            id = node(p, ch == '^' || ch == '$' ? ANCHOR : BYTE, 0);
        }
        if (!id || !(id = repetition(p, id))) return 0;
        link_child(p, &p->groups[depth].sequence, id);
    }
}

/* Walk the same expanded tree in compiler order. A Visit resumes after its
 * child and charges trailing instructions before the next child is entered.
 * Counting in this order preserves which limit is reported first. */
static int compile(Pattern *p, uint16_t root) {
    uint32_t depth = 1, steps = 1, loops = 0, code = 1; /* save group zero */
    p->visits[0] = (Visit){.id = root, .child = p->nodes[root].first};
    while (depth) {
        Visit *v = &p->visits[depth - 1];
        const Node *n = &p->nodes[v->id];
        code += v->after;
        v->after = 0;
        if (code > MAX_CODE) return limit(p, "compiled instructions");
        uint16_t child = 0;
        switch (n->kind) {
        case EMPTY: break;
        case BYTE: case ANCHOR: ++code; break;
        case SEQUENCE: case ALTERNATIVE: case CAPTURE: case LOOKAHEAD:
            child = v->child;
            if (child) {
                v->child = p->nodes[child].next;
                if ((n->kind == ALTERNATIVE && v->child) ||
                    n->kind == CAPTURE || n->kind == LOOKAHEAD) {
                    ++code;        /* split, save or lookahead */
                    v->after = 1;  /* jump, save or accept */
                }
            }
            break;
        case REPEAT:
            if (v->count < n->min) child = n->first;
            else if (n->max == UNLIMITED && v->count == n->min) {
                if (++loops > MAX_LOOPS) return limit(p, "repetition loop slots");
                code += 2;         /* split and mark */
                v->after = 1;      /* progress */
                child = n->first;
            } else if (n->max != UNLIMITED && v->count < n->max) {
                ++code;            /* split before each optional instance */
                child = n->first;
            }
            ++v->count;
            break;
        }
        if (code > MAX_CODE) return limit(p, "compiled instructions");
        if (!child) {
            --depth;
            continue;
        }
        if (++steps > MAX_STEPS) return limit(p, "compile steps");
        /* Every descent follows an edge to a distinct descendant. */
        if (depth >= MAX_NODES) return 0;
        p->visits[depth++] = (Visit){.id = child, .child = p->nodes[child].first};
    }
    return code + 2 <= MAX_CODE || limit(p, "compiled instructions"); /* save and accept */
}

int nil_pattern_validate(Span source, void *scratch, Span *error) {
    if (!scratch || !error || (!source.p && source.n)) return 0;
    Pattern *p = scratch;
    p->source = source;
    p->pos = p->used = p->captures = p->length = 0;
    if (source.n > MAX_BYTES) limit(p, "pattern bytes");
    else {
        for (uint32_t i = 0; i < source.n; ++i) {
            if (!source.p[i]) {
                invalid(p, "NUL is not supported by the byte-pattern text profile");
                break;
            }
        }
        if (!p->length) {
            uint16_t root = parse(p);
            if ((!root || !compile(p, root)) && !p->length) return 0;
        }
    }
    *error = (Span){p->message, p->length};
    return 1;
}
