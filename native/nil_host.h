/* Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
 * SPDX-License-Identifier: MIT
 * Private host side of the call ABI. Only printable, bounded ANPG arguments
 * cross into the guest. Only named launch settings may cross the boundary. */
#include "nil_vm.h"

static void argument(byte *d, const char *value) {
    size_t n = strlen(value);
    /* Each appended field includes a terminator so a final empty argument
     * remains distinguishable from an absent argument. */
    if (n >= 191u - d[64]) refuse("ANPG argument budget exceeded");
    for (size_t i = 0; i < n; ++i)
        if ((unsigned char)value[i] < 32 || (unsigned char)value[i] > 126)
            refuse("ANPG requires printable ASCII arguments");
    memcpy(d + 65 + d[64], value, n + 1);
    d[64] += (byte)(n + 1);
}

static void launch_arguments(byte *d, int argc, char **argv) {
    if (!*argv[5] || strspn(argv[5], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
                        != strlen(argv[5])) refuse("invalid NIL function name");
    const char *instance = getenv("ANTIMATTER_INSTANCE");
    d[64]++;  /* retain the role's NUL delimiter */
    argument(d, instance ? instance : "");
    argument(d, argv[5]);
    if (!strcmp(argv[5], "main")) {
        const char *const keys[] = {"ANTIMATTER_PORT", "ANTIMATTER_RENDERER_DIR",
                                    "ANTIMATTER_STATE_DIR", "ANTIMATTER_FOLDER_EXCHANGE"};
        for (size_t i = 0; i < sizeof keys / sizeof *keys; ++i) {
            const char *value = getenv(keys[i]);
            argument(d, value ? value : "");
        }
    }
    for (int i = 6; i < argc; ++i) argument(d, argv[i]);
}

static void json_string(const uint8_t *data, uint32_t size) {
    putchar('"');
    for (uint32_t i = 0; i < size; ++i) {
        byte c = data[i];
        if (c == '"' || c == '\\') putchar('\\');
        if (c < 32) printf("\\u%04x", (unsigned)c);
        else putchar(c);
    }
    putchar('"');
}

static void print_result(const byte *record, const char *role, const char *symbol, int require_true) {
    const NilResult *result = NIL_RESULT;
    if (!result->calls || !result->steps || result->length > sizeof result->text ||
        result->written > sizeof result->console ||
        result->kind < NIL_INT || result->kind > NIL_TEXT) refuse("invalid guest result");
    char digest[65], line[768];
    for (int i = 0; i < 32; ++i) snprintf(digest + 2*i, 3, "%02x", record[48+i]);
    int len = snprintf(line, sizeof line,
        "{\"event\":\"nil.executed\",\"execution\":\"anpg-native-nil\","
        "\"role\":\"%s\",\"function\":\"%s\",\"sha256\":\"%s\","
        "\"steps\":%u,\"calls\":%u,\"reads\":%d", role, symbol, digest,
        result->steps, result->calls, calls);
    if (len < 0 || (size_t)len + 2 >= sizeof line) refuse("trace overflow");
    if (!strcmp(symbol, "main")) {
        int n = snprintf(line + len, sizeof line - len,
                         ",\"globals\":%u,\"patterns\":%u", result->globals, result->patterns);
        if (n < 0 || (size_t)n + 2 >= sizeof line - len) refuse("trace overflow");
        len += n;
    }
    if (!require_true) {
        printf("%s,\"value\":", line);
        if (result->kind == NIL_TEXT) json_string(result->text, result->length);
        else if (result->kind == NIL_BOOL) fputs(result->number ? "true" : "false", stdout);
        else printf("%" PRId64, result->number);
        if (!strcmp(symbol, "main")) {
            fputs(",\"stdout\":", stdout);
            json_string(result->console, result->written);
        }
        puts("}");
        if (fflush(stdout) == EOF) refuse("result publication failed");
    } else if (result->kind != NIL_BOOL || result->number != 1) {
        refuse("desktop rejected its launch address");
    }
    const char *trace = getenv("A2E_TRACE");
    if (trace && *trace) {
        line[len++] = '}';
        line[len++] = '\n';
        publish(trace, (const byte *)line, (size_t)len, 1);
    }
}
