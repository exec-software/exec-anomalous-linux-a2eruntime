/* Copyright (C) 2008 - 2026 Execute Software.  All rights reserved.
 * SPDX-License-Identifier: MIT
 * Linux x86-64, one trusted ANEL guest per process. Never run arbitrary code.
 * The generated header pins all executable bytes and every allowed gate site.
 * The last 160 bytes are two application records, never executable. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <openssl/sha.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <ucontext.h>
#include <unistd.h>
#include "profile.h"

typedef unsigned char byte;
enum { page = 4096, code = 0x400000, state = 0x800000, descriptor = 0x801000,
       arena = 0x804000, capacity = 64 << 20, limit = 16 << 20, handle = 0x41 };
#define STACK_TOP ((1ULL << 47) - 8192)
static byte source[limit];
static byte signal_stack[65536] __attribute__((aligned(16)));
static sigjmp_buf resume;
static volatile sig_atomic_t started, supplied, calls, status;
static size_t retained;
extern _Noreturn void enter_guest(void *entry, void *stack, void *desc);

static _Noreturn void refuse(const char *reason) {
    fprintf(stderr, "a2e: %s\n", reason);
    exit(1);
}

static void read_exact(const char *path, byte *out, size_t n) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    struct stat info;
    if (fd < 0 || fstat(fd, &info) || !S_ISREG(info.st_mode) || info.st_size != (off_t)n)
        refuse("missing input, unsafe file type or unexpected size");
    while (n) {
        ssize_t got = read(fd, out, n);
        if (got < 0 && errno == EINTR) continue;
        if (got < 1) refuse("short input");
        out += got;
        n -= (size_t)got;
    }
    close(fd);
}

static void publish(const char *path, const byte *buf, size_t n, int append) {
    int flags = O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_CREAT;
    int fd = open(path, flags | (append ? O_APPEND : O_EXCL), 0600);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode)) refuse("unsafe output or open failed");
    while (n) {
        ssize_t done = write(fd, buf, n);
        if (done < 0 && errno == EINTR) continue;
        if (done < 1) {
            if (!append) unlink(path);
            refuse("write failed");
        }
        buf += done;
        n -= (size_t)done;
    }
    if (close(fd)) {
        if (!append) unlink(path);
        refuse("output close failed");
    }
}

#ifdef A2E_VM
#include "nil_host.h"
#include "nil_probe.h"
#include "nil_index.h"
#include <stdatomic.h>
#include <time.h>

/* Retain authority and receipts outside all guest mappings. A rewritten
 * descriptor or probe page cannot grant a read or advance its sequence. */
static volatile sig_atomic_t timed_probe, clock_granted, clock_count, clock_limit;
static _Atomic int64_t clock_samples[SESSION_SAMPLES];
_Static_assert(__atomic_always_lock_free(sizeof(int64_t), 0), "signal-safe clock samples");

static void clock_reply(greg_t *r) {
    enum { ok = 0, denied = 2, invalid = 4, unavailable = 6 };
    uint64_t seq = r[REG_RCX];
    int count = clock_count;
    int bad_args = r[REG_RDI] || r[REG_RSI] || r[REG_RDX] || r[REG_R8];
    r[REG_RCX] = r[REG_RDX] = 0;
    r[REG_RAX] = denied;
    if (!clock_granted || (size_t)supplied != retained) return;
    r[REG_RAX] = invalid;
    if (bad_args || count >= clock_limit || seq != (uint64_t)count + 1) return;

    r[REG_RAX] = unavailable;
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) || ts.tv_sec < 0 ||
        ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000) return;
    int64_t fraction = ts.tv_nsec / 1000000;
    if (ts.tv_sec > (INT64_MAX - fraction) / 1000) return;
    int64_t ms = ts.tv_sec * 1000 + fraction;
    if (count && ms < atomic_load_explicit(&clock_samples[count-1], memory_order_relaxed)) return;
    atomic_store_explicit(&clock_samples[count], ms, memory_order_relaxed);
    clock_count = count + 1;
    r[REG_RAX] = ok;
    r[REG_RCX] = seq;
    r[REG_RDX] = ms;
}
#endif

static void *reserve(uintptr_t base, size_t size) {
    void *p = mmap((void *)base, size, PROT_NONE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p != (void *)base) refuse("guest address window unavailable");
    return p;
}

static void protect(uintptr_t base, size_t size, int prot) {
    if (mprotect((void *)base, size, prot)) refuse("cannot protect guest pages");
}

static int matches(const byte *bytes, size_t n, const byte *want) {
    byte actual[32];
    return SHA256(bytes, n, actual) && !memcmp(actual, want, sizeof actual);
}

/* No libc I/O, allocation or locks on the signal path. Linux reports RIP on
 * the int instruction. A real memory fault must never become a successful call. */
static void gate(int sig, siginfo_t *info, void *context) {
    greg_t *r = ((ucontext_t *)context)->uc_mcontext.gregs;
    uintptr_t pc = r[REG_RIP], sp = r[REG_RSP];
    if (sig != SIGSEGV || info->si_code != SI_KERNEL || r[REG_TRAPNO] != 13 ||
        (pc != STARTUP_GATE && pc != READ_GATE && pc != EXIT_GATE
#ifdef A2E_VM
         && pc != CLOCK_GATE
#endif
        ) ||
        sp > STACK_TOP || sp < STACK_TOP - 8192 ||
        *(const byte *)pc != 0xcd || *(const byte *)(pc + 1) != 0xf4)
        siglongjmp(resume, 2);

    if (pc == EXIT_GATE && r[REG_RAX] == 5 && started) {
        status = (int)r[REG_RDI];
        siglongjmp(resume, 1);
    }
    if (pc == STARTUP_GATE && r[REG_RAX] == 0 && !started &&
        r[REG_RDI] == descriptor && r[REG_RSI] == 256 && sp == STACK_TOP &&
        (r[REG_EFL] & 0xcd5) == 0) {
        started = 1;
        r[REG_RAX] = r[REG_RCX] = r[REG_RDX] = 0;
    } else if (pc == READ_GATE && r[REG_RAX] == 2 && started) {
        uint64_t dest = r[REG_RSI], n = r[REG_RDX], off = r[REG_R8], seq = r[REG_RCX];
        /* Trusted policy is independent of the writable launch descriptor.
         * This loader only requests contiguous reads into the arena prefix. */
        if (r[REG_RDI] != handle || seq != (uint64_t)calls + 1 ||
            !n || n > page || off != (uint64_t)supplied || off > retained ||
            n > retained - off || dest != arena + off) siglongjmp(resume, 3);
        volatile byte *out = (volatile byte *)dest;
        for (size_t i = 0; i < n; ++i) out[i] = source[off + i];
        supplied += (int)n;
        ++calls;
        r[REG_RAX] = 0; /* rcx and rdx already carry the exact receipt */
#ifdef A2E_VM
    } else if (pc == CLOCK_GATE && r[REG_RAX] == 3 && started) {
        clock_reply(r);
#endif
    } else {
        siglongjmp(resume, 3);
    }
    r[REG_RIP] += 2;
}

static void deliver(void) {
    stack_t ss = {.ss_sp = signal_stack, .ss_size = sizeof signal_stack};
    struct sigaction action = {.sa_sigaction = gate, .sa_flags = SA_SIGINFO | SA_ONSTACK};
    sigemptyset(&action.sa_mask);
    if (sigaltstack(&ss, NULL) || sigaction(SIGSEGV, &action, NULL)) refuse("gate setup");
    switch (sigsetjmp(resume, 1)) {
        case 0: enter_guest((void *)code, (void *)STACK_TOP, (void *)descriptor);
        case 1: break;
        case 2: refuse("unexpected guest fault");
        default: refuse("gate rejected");
    }
    if (signal(SIGSEGV, SIG_DFL) == SIG_ERR) refuse("gate teardown");
#ifdef A2E_VM
    /* A later unavailable service can stop execution after committed reads.
     * Publish those receipts before reporting the guest's terminal status. */
    clock_granted = 0;
    if (timed_probe) {
        for (int i = 0; i < clock_count; ++i) {
            int64_t ms = atomic_load_explicit(&clock_samples[i], memory_order_relaxed);
            if (i < CLOCK_SAMPLES) PROBE_PAGE->clocks[i] = ms;
            else if (clock_limit == SESSION_SAMPLES)
                ((int64_t *)ASSET_DATA)[i - CLOCK_SAMPLES] = ms;
            else PROBE_PAGE->more_clocks[i - CLOCK_SAMPLES] = ms;
        }
        __atomic_store_n(&PROBE_PAGE->clock_count, (uint32_t)clock_count, __ATOMIC_RELEASE);
    }
    if (status >= 9 && status <= 17) {
        static const char *reasons[] = {
            "insufficient interpreter arena", "invalid NIL index", "invalid arguments",
            "function, arity or frame limit", "invalid stack or branch", "invalid value or limit",
            "unavailable interop", "unsupported operation or operands", "instruction limit"
        };
        const NilResult *out = NIL_RESULT;
        fprintf(stderr, "a2e: %s (guest status %d)", reasons[status - 9], status);
        if (out->symbol[0])
            fprintf(stderr, " at %.127s line %u, %.64s%s%.95s, %u steps, %u calls",
                    out->symbol, out->line, out->operation, out->target[0] ? " " : "",
                    out->target, out->steps, out->calls);
        fputc('\n', stderr);
        exit(1);
    }
#endif
    if (status || !started || (size_t)supplied != retained) {
        fprintf(stderr, "a2e: incomplete ANPG delivery (guest status %d)\n", status);
        exit(1);
    }
}

int main(int argc, char **argv) {
#ifdef A2E_VM
    int probe_fd = -1;
    int fallback = argc > 2 && !strcmp(argv[1], "--fallback-probe-fd");
    int live = fallback || (argc > 2 && !strcmp(argv[1], "--checkpoint-probe-fd")) ? PROBE_CHECKPOINT :
               argc > 2 && !strcmp(argv[1], "--history-replay-probe-fd") ? PROBE_HISTORY_REPLAY :
               argc > 2 && !strcmp(argv[1], "--history-edit-probe-fd") ? PROBE_HISTORY_EDIT :
               argc > 2 && !strcmp(argv[1], "--history-save-probe-fd") ? PROBE_HISTORY_SAVE :
               argc > 2 && !strcmp(argv[1], "--history-read-probe-fd") ? PROBE_HISTORY_READ :
               argc > 2 && !strcmp(argv[1], "--setup-save-probe-fd") ? PROBE_SETUP_SAVE :
               argc > 2 && !strcmp(argv[1], "--setup-read-probe-fd") ? PROBE_SETUP_READ :
               argc > 2 && !strcmp(argv[1], "--layout-edit-probe-fd") ? PROBE_EDIT :
               argc > 2 && !strcmp(argv[1], "--layout-reopen-probe-fd") ? PROBE_REOPEN :
               argc > 2 && !strcmp(argv[1], "--layout-probe-fd") ? PROBE_LAYOUT :
               argc > 2 && !strcmp(argv[1], "--lambda-probe-fd") ? PROBE_LAMBDA :
               argc > 2 && !strcmp(argv[1], "--live-probe-fd");
    int session = live || (argc > 2 && !strcmp(argv[1], "--session-probe-fd"));
    int asset = session || (argc > 2 && !strcmp(argv[1], "--asset-probe-fd"));
    int index_probe = argc > 2 && !strcmp(argv[1], "--index-probe-fd");
    int repeat = argc > 2 && !strcmp(argv[1], "--repeat-probe-fd");
    int wide_health = asset || index_probe || repeat || (argc > 2 && !strcmp(argv[1], "--wide-health-probe-fd"));
    int wide_movie = argc > 2 && !strcmp(argv[1], "--wide-movie-probe-fd");
    int health = wide_health || (argc > 2 && !strcmp(argv[1], "--health-probe-fd"));
    int movie = wide_movie || health || (argc > 2 && !strcmp(argv[1], "--movie-probe-fd"));
    int engine = movie || (argc > 2 && !strcmp(argv[1], "--engine-probe-fd"));
    int pattern = engine || (argc > 2 && !strcmp(argv[1], "--relay-pattern-probe-fd"));
    int relay = pattern || (argc > 2 && !strcmp(argv[1], "--relay-probe-fd"));
    int settings = relay || (argc > 2 && !strcmp(argv[1], "--settings-probe-fd"));
    int catalog = settings || (argc > 2 && !strcmp(argv[1], "--catalog-probe-fd"));
    int startup = catalog || (argc > 2 && !strcmp(argv[1], "--startup-probe-fd"));
    int loopback = startup || (argc > 2 && !strcmp(argv[1], "--loopback-probe-fd"));
    if (argc > 2 && (loopback || !strcmp(argv[1], "--probe-fd") || !strcmp(argv[1], "--timed-probe-fd"))) {
        timed_probe = loopback || !strcmp(argv[1], "--timed-probe-fd");
        char *end;
        long raw = strtol(argv[2], &end, 10);
        if (*end || raw < 3 || raw > INT32_MAX) refuse("invalid controller descriptor");
        probe_fd = (int)raw;
        argv += 2;
        argc -= 2;
    }
    int require_true = argc > 1 && !strcmp(argv[1], "--require-true");
    if (require_true) { argv++; argc--; }
    if (argc < 6 || (strcmp(argv[2], "server") && strcmp(argv[2], "desktop")))
        refuse("usage: a2e-nil IMAGE ROLE PACKED-EDITION DESCRIPTOR FUNCTION [ARGS...]");
    if (startup && strcmp(argv[2], "server")) refuse("startup requires server role");
#else
    if (argc != 6 || (strcmp(argv[2], "server") && strcmp(argv[2], "desktop")))
        refuse("usage: a2e IMAGE server|desktop PACKED-EDITION DESCRIPTOR NEW-OUTPUT");
#endif
    static byte image[IMAGE_SIZE];
    read_exact(argv[1], image, sizeof image);
    if (!matches(image, DATA_OFFSET, loader_hash)) refuse("image identity mismatch");
    const byte *record = image + DATA_OFFSET + (strcmp(argv[2], "server") ? 80 : 0);
    size_t length;
    memcpy(&retained, record, 8);
    memcpy(&length, record + 8, 8);
    if (!retained || retained > limit || !length || length > capacity - retained)
        refuse("size outside launch profile");
#ifdef A2E_VM
    _Static_assert(VM_RO_BASE + VM_RO_BYTES == arena + capacity && VM_RO_BASE % page == 0 &&
                   VM_RO_BYTES % page == 0 && sizeof program_ro <= VM_RO_BYTES,
                   "interpreter constants outside the arena");
    if (retained + length > VM_RO_BASE - arena) refuse("edition overlaps interpreter constants");
    if (asset && retained + length > ASSET_BASE - arena) refuse("edition overlaps asset transfer");
#endif
    read_exact(argv[3], source, retained);
    if (!matches(source, retained, record + 16)) refuse("packed edition identity mismatch");

    reserve(code - page, CODE_SIZE + 2 * page);
    protect(code, CODE_SIZE, PROT_READ | PROT_WRITE);
#ifdef A2E_VM
    memcpy((void *)code, program_rx, CODE_SIZE);
#else
    memcpy((void *)code, image + page, CODE_SIZE);
#endif
    protect(code, CODE_SIZE, PROT_READ | PROT_EXEC);
    reserve(state - page, capacity + 6 * page);
    protect(state, 2 * page, PROT_READ | PROT_WRITE);
    memcpy((void *)state, image + DATA_OFFSET, 160);
    protect(arena, capacity, PROT_READ | PROT_WRITE);
#ifdef A2E_VM
    /* Protect the non-executable constant pages before entering the guest. */
    memcpy((void *)VM_RO_BASE, program_ro, sizeof program_ro);
    protect(VM_RO_BASE, VM_RO_BYTES, PROT_READ);
#endif
    reserve(STACK_TOP - 3 * page, 4 * page);
    protect(STACK_TOP - 2 * page, 2 * page, PROT_READ | PROT_WRITE);

    uint64_t launch[32] = {0x0100000147504e41ULL, arena, capacity, handle, retained, 0, 2};
#ifdef A2E_VM
    if (loopback || (timed_probe && !strcmp(argv[2], "desktop"))) launch[6] |= 4;
#endif
    byte *d = (byte *)launch;
    d[64] = (byte)strlen(argv[2]);
    memcpy(d + 65, argv[2], d[64]);
    read_exact(argv[4], (byte *)descriptor, 256);
    if (memcmp((void *)descriptor, d, 256)) refuse("invalid ANPG descriptor or policy mismatch");
#ifdef A2E_VM
    launch_arguments((byte *)descriptor, argc, argv);
    if (probe_fd >= 0) {
        struct stat info;
        int seals = fcntl(probe_fd, F_GET_SEALS);
        int fixed = F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
        if (require_true || strcmp(argv[5], "main") || seals < 0 || (seals & fixed) != fixed ||
            fstat(probe_fd, &info) || info.st_size != (off_t)(page + (asset ? ASSET_MAPPING : 0)) ||
            mmap(PROBE_PAGE, page, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED,
                 probe_fd, 0) != PROBE_PAGE || PROBE_PAGE->state ||
            (timed_probe && PROBE_PAGE->clock_count)) refuse("bad Linux probe channel");
        if (asset) {
            /* Validate the private copy used by the guest. Only the live
             * selector is read from the control page on each request. */
            memcpy(PROBE_BINDINGS, &PROBE_PAGE->session.bindings, sizeof *PROBE_BINDINGS);
            unsigned clients = session ? PROBE_BINDINGS->clients : 1;
            if (session && (clients < 2 || clients > SESSION_CLIENTS ||
                            (live >= PROBE_EDIT && live != PROBE_CHECKPOINT && clients != 2) ||
                            memcmp(PROBE_BINDINGS->names[0], "index.html", 11))) refuse("bad renderer session");
            const char *previous = NULL;
            for (unsigned i = session ? 1 : 0; i < clients; ++i) {
                const char *name = (const char *)PROBE_BINDINGS->names[i];
                size_t n = strnlen(name, ASSET_NAME + 1);
                if (n <= 7 || n > ASSET_NAME || memcmp(name, "assets/", 7) ||
                    memchr(name + 7, '/', n - 7) || memchr(name, '\\', n) || strstr(name, "..") ||
                    (previous && strcmp(previous, name) >= 0)) refuse("bad asset transfer");
                previous = name;
            }
            if (mmap(ASSET_DATA, ASSET_MAPPING, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED,
                     probe_fd, page) != ASSET_DATA) refuse("bad asset transfer");
        }
        close(probe_fd);
        clock_granted = (launch[6] & 4) != 0;
        PROBE_ACTIVE = session ? PROBE_SESSION : asset ? PROBE_ASSET :
                       index_probe ? PROBE_INDEX : repeat ? PROBE_REPEAT : health ? PROBE_HEALTH : movie ? PROBE_MOVIE :
                       engine ? PROBE_ENGINE : pattern ? PROBE_RELAY_PATTERN :
                       relay ? PROBE_RELAY : settings ? PROBE_SETTINGS :
                       catalog ? PROBE_CATALOG : startup ? PROBE_STARTUP :
                       loopback ? PROBE_LOOPBACK : timed_probe ? PROBE_TIMED : PROBE_BASIC;
        PROBE_WIDE_LOCALS = wide_health || wide_movie;
        PROBE_LIVE = live;
        unsigned gets = session ? PROBE_BINDINGS->clients : repeat ? 2 : 1;
        unsigned posts = live == PROBE_EDIT ? EDIT_POSTS :
                         live == PROBE_LAYOUT || live == PROBE_CHECKPOINT ? SURFACE_POSTS :
                         live == PROBE_HISTORY_READ ? 1 : live >= PROBE_LAMBDA ? 2 : 0;
        unsigned post_mask = ((1u << posts) - 1u) << gets;
        *PROBE_NETWORK = (ProbeNetwork){
            .clients = gets + posts, .post_mask = post_mask,
            .history_replace_slot = fallback ? gets + 2 : live == PROBE_HISTORY_EDIT ? gets : UINT8_MAX,
            .receive_limit = posts > 2 ? LAYOUT_REQUEST : posts ? 256 : 128,
            .long_posts = post_mask & (3u << (gets + 2)),
            .initial = {POST_READY, live >= PROBE_REOPEN ? REOPEN_PENDING : POST_READY, COMMIT_PENDING, POST_READY},
        };
        if (live == PROBE_CHECKPOINT) {
            /* The last POST must reread the saved history. Only fallback
             * must then publish the browser's choice before its receipt. */
            PROBE_NETWORK->initial[2] = HISTORY_PENDING;
            PROBE_NETWORK->receive_limit = sizeof PROBE_PAGE->text;
        } else if (live == PROBE_HISTORY_EDIT || live == PROBE_HISTORY_REPLAY) {
            /* Both calls read the current record. Only an edit may replace
             * it. Replay pairs a delayed save with a short read-only load. */
            PROBE_NETWORK->initial[0] = PROBE_NETWORK->initial[1] = HISTORY_PENDING;
            PROBE_NETWORK->long_posts = live == PROBE_HISTORY_REPLAY ? 1u << gets : post_mask;
            PROBE_NETWORK->receive_limit = sizeof PROBE_PAGE->text;
        } else if (live == PROBE_HISTORY_SAVE) {
            /* Fresh load needs no snapshot. Its following save alone can
             * submit a larger bridge request and create conversations.json. */
            PROBE_NETWORK->initial[1] = STORE_PENDING;
            PROBE_NETWORK->long_posts = 1u << (gets + 1);
            PROBE_NETWORK->receive_limit = sizeof PROBE_PAGE->text;
        } else if (live == PROBE_HISTORY_READ) {
            PROBE_NETWORK->initial[0] = HISTORY_PENDING;
        } else if (live == PROBE_SETUP_SAVE || live == PROBE_SETUP_READ) {
            PROBE_NETWORK->initial[0] = live == PROBE_SETUP_SAVE ? STORE_PENDING : STATE_PENDING;
            PROBE_NETWORK->initial[1] = STATE_PENDING;
            memcpy(PROBE_BINDINGS->names[2], "user.json", sizeof "user.json");
            memcpy(PROBE_BINDINGS->names[3], "setup.json", sizeof "setup.json");
        }
        clock_limit = probe_clock_limit(PROBE_ACTIVE);
        alarm(35); /* A disconnected controller cannot strand the guest. */
    }
    *PROBE_LIMITS = (ProbeLimits){
        .calls = session ? 51200 : repeat || asset || index_probe ? 10240 : movie ? 8192 : 4096,
        .fuel = session ? 3276800 : repeat || asset || index_probe ? 327680 : 250000,
        .locals = PROBE_WIDE_LOCALS ? WIDE_LOCALS : movie ? 256 : 192,
        .frame_ops = live >= PROBE_LAMBDA ? NIL_LAMBDA_FRAME_OPS : NIL_MAX_FRAME_OPS,
        .cells = session ? SESSION_CELLS : asset || index_probe ? 10240 : 8192,
        .text_bytes = session ? 9u << 20 : asset ? 6u << 20 : 1u << 20,
        .clocks = clock_limit,
        .requests = session ? 1024 : loopback ? 256 : 32,
    };
#endif
    deliver();
    byte *edition = (byte *)arena + retained;
    if (!matches(edition, length, record + 48)) refuse("delivered edition identity mismatch");
#ifdef A2E_VM
    print_result(record, argv[2], argv[5], require_true);
#else
    publish(argv[5], edition, length, 0);
    const char *trace = getenv("A2E_TRACE");
    if (trace && *trace) {
        char hex[65], line[384];
        for (int i = 0; i < 32; ++i) snprintf(hex + 2*i, 3, "%02x", record[48+i]);
        int n = snprintf(line, sizeof line,
            "{\"event\":\"anpg.delivered\",\"role\":\"%s\",\"reads\":%d,"
            "\"packed_bytes\":%zu,\"bytes\":%zu,\"sha256\":\"%s\","
            "\"execution\":\"linux-hosted-nil\"}\n", argv[2], calls, retained, length, hex);
        if (n < 0 || (size_t)n >= sizeof line) refuse("trace overflow");
        publish(trace, (const byte *)line, (size_t)n, 1);
    }
#endif
    return 0;
}
