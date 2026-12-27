/* Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
 * SPDX-License-Identifier: MIT
 * Linux x86-64 host for the two upstream program_launch_v1 test runs.
 * tests/upstream_program.py embeds only the pinned code and fixture bytes. */
#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>
#include "program_fixture.h"

enum { page = 4096, entry = 0x400000, descriptor = 0x801000, arena_size = 65536 };
enum { ok = 0, denied = 2, bad_address = 3, invalid = 4, unavailable = 6 };
enum { console = 1, edition = 2, clock_read = 3 };
#define STACK_TOP ((1ULL << 47) - 2 * page)
typedef unsigned char byte;
typedef uint64_t word;
extern _Noreturn void enter_guest(void *entry_point, void *top, void *desc);

static sigjmp_buf resume;
static byte signal_stack[65536] __attribute__((aligned(16)));
static volatile sig_atomic_t calls, completed[4], rejected[4], counts[4], forgery;
static volatile sig_atomic_t granted, denials;

static uintptr_t arena(void) {
    return granted ? 0x804000 : 0x818000;
}

static void map_window(uintptr_t base, size_t bytes) {
    void *start = (void *)(base - page);
    void *mapping = mmap(start, bytes + 2 * page, PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (mapping != start || mprotect((void *)base, bytes, PROT_READ | PROT_WRITE)) {
        fprintf(stderr, "ANPG window unavailable at %#lx\n", (unsigned long)base);
        exit(1);
    }
}

/* Whole-buffer UTF-8 validation before the first write. Only LF and TAB are
 * admitted within C0. Reject DEL and decoded C1, not UTF-8 continuation bytes. */
static int console_text(const byte *p, word size) {
    for (word i = 0; i < size;) {
        unsigned first = p[i++];
        if (first < 0x80) {
            if ((first < 0x20 && first != '\n' && first != '\t') || first == 0x7f) return 0;
            continue;
        }
        if (first < 0xc2 || first > 0xf4) return 0;
        unsigned rest = first < 0xe0 ? 1 : first < 0xf0 ? 2 : 3;
        if (rest > size - i ||
            (first == 0xc2 && p[i] < 0xa0) || (first == 0xe0 && p[i] < 0xa0) ||
            (first == 0xed && p[i] >= 0xa0) || (first == 0xf0 && p[i] < 0x90) ||
            (first == 0xf4 && p[i] >= 0x90)) return 0;
        while (rest--) if ((p[i++] & 0xc0) != 0x80) return 0;
    }
    return 1;
}

/* The single, non-reentrant guest has no concurrent writers. Host grants
 * stay independent of the writable descriptor, including during its forgery. */
static int dispatch(unsigned op, const greg_t *r, word *value) {
    word handle = r[REG_RDI], address = r[REG_RSI], size = r[REG_RDX];
    word sequence = r[REG_RCX], offset = r[REG_R8];
    if (!granted) {
        if (op == clock_read && (*(volatile byte *)(descriptor + 48) & 4)) ++forgery;
        return denied;
    }
    if ((op == console && handle != 0x62) || (op == edition && handle != 0x41))
        return denied;
    if (sequence != (word)completed[op] + 1) return invalid;
    if (op == clock_read) {
        if (handle || address || size || offset) return invalid;
        struct timespec t;
        if (clock_gettime(CLOCK_MONOTONIC, &t) || t.tv_sec < 0 ||
            t.tv_sec > (INT64_MAX - 999) / 1000) return unavailable;
        *value = (word)t.tv_sec * 1000 + (word)t.tv_nsec / 1000000;
        return ok;
    }
    if (!size || size > page || (op == edition && offset > UINT64_MAX - size))
        return invalid;
    if (address < arena() || address > arena() + arena_size - size) return bad_address;
    byte *p = (byte *)address;
    if (op == console) {
        if (!console_text(p, size)) return invalid;
        /* Never retry an uncertain or partially published operation. */
        if (write(STDOUT_FILENO, p, size) != (ssize_t)size) siglongjmp(resume, 3);
    } else {
        /* Validate the full requested extent above, then trim at EOF. An EOF
         * receipt still advances the edition sequence, with no memory writes. */
        word left = offset < sizeof(edition_bytes) ? sizeof(edition_bytes) - offset : 0;
        if (size > left) size = left;
        if (size) memcpy(p, edition_bytes + offset, size);
    }
    counts[op] += (sig_atomic_t)size;
    *value = size;
    return ok;
}

/* Only the original two INT instructions in the pinned RX extent may enter.
 * An ordinary page fault or a guest assertion (UD2) must fail the test. */
static void gate(int signal_number, siginfo_t *info, void *context) {
    greg_t *r = ((ucontext_t *)context)->uc_mcontext.gregs;
    word pc = r[REG_RIP], sp = r[REG_RSP], op = r[REG_RAX];
    if (signal_number != SIGSEGV || info->si_code != SI_KERNEL || r[REG_TRAPNO] != 13 ||
        (pc != entry + 8 && pc != entry + 0x3b) || sp > STACK_TOP ||
        sp < STACK_TOP - 2 * page || ++calls > 10000) siglongjmp(resume, 2);

    word value = 0, sequence = 0;
    int status = ok;
    if (calls == 1) {
        if (pc != entry + 8 || op || sp != STACK_TOP ||
            r[REG_RDI] != descriptor || r[REG_RSI] != 256 ||
            (r[REG_EFL] & 0xcd5)) siglongjmp(resume, 2);
    } else if (pc != entry + 0x3b || op == 0) {
        siglongjmp(resume, 2);
    } else if (op == 5) {
        siglongjmp(resume, r[REG_RDI] == 0 ? 1 : 2);
    } else if (op >= console && op <= clock_read) {
        status = dispatch((unsigned)op, r, &value);
        if (status == ok) sequence = ++completed[op];
        else {
            ++rejected[op];
            if (status == denied) ++denials;
        }
    } else {
        status = invalid;
    }
    r[REG_RAX] = status;
    r[REG_RCX] = sequence;
    r[REG_RDX] = value;
    r[REG_RIP] += 2;
}

int main(int argc, char **argv) {
    if (argc != 2 || (strcmp(argv[1], "granted") && strcmp(argv[1], "denied"))) return 2;
    granted = !strcmp(argv[1], "granted");
    map_window(entry, 2 * page);
    map_window(0x800000, 2 * page);
    map_window(arena(), arena_size);
    map_window(STACK_TOP - 2 * page, 2 * page);
    memcpy((void *)entry, client_rx, sizeof(client_rx));
    if (mprotect((void *)entry, 2 * page, PROT_READ | PROT_EXEC)) return 1;
    memcpy((void *)descriptor, granted ? granted_desc : denied_desc, 256);

    stack_t ss = {.ss_sp = signal_stack, .ss_size = sizeof signal_stack};
    struct sigaction action = {.sa_sigaction = gate, .sa_flags = SA_SIGINFO | SA_ONSTACK};
    sigemptyset(&action.sa_mask);
    if (sigaltstack(&ss, NULL) || sigaction(SIGSEGV, &action, NULL) ||
        sigaction(SIGILL, &action, NULL)) return 1;
    switch (sigsetjmp(resume, 1)) {
        case 0: enter_guest((void *)entry, (void *)STACK_TOP, (void *)descriptor);
        case 1: break;
        default:
            fprintf(stderr, "unexpected fault or failed guest operation at call %d\n", calls);
            return 1;
    }
    if (signal(SIGSEGV, SIG_DFL) == SIG_ERR || signal(SIGILL, SIG_DFL) == SIG_ERR) return 1;
    /* Read the six words written by the unmodified client at arena offset zero. */
    word proof[] = {arena_size, granted ? sizeof(edition_bytes) : 64, granted ? 7 : 0,
                    granted ? 12 : 0, granted, granted ? 0x41 : 0x9f};
    if (memcmp((void *)arena(), proof, sizeof proof)) {
        fputs("guest did not restate the launch grants\n", stderr);
        return 1;
    }
    fprintf(stderr, "{\"scenario\":\"%s\",\"calls\":%d,\"denials\":%d,\"console_writes\":%d,"
            "\"console_bytes\":%d,\"console_rejected\":%d,\"edition_reads\":%d,"
            "\"edition_read_bytes\":%d,\"edition_rejected\":%d,\"clock_reads\":%d,"
            "\"clock_rejected\":%d,\"forged_clock_denials\":%d}\n",
            argv[1], calls, denials, completed[console], counts[console], rejected[console],
            completed[edition], counts[edition], rejected[edition],
            completed[clock_read], rejected[clock_read], forgery);
    return 0;
}
