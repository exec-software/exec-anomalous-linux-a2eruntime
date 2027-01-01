/* Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
 * SPDX-License-Identifier: MIT
 * Private A2E debug channel between the trusted interpreter and the Linux
 * supervisor. No additional ANPG operation or guest-visible host pointer.
 * The page exists only during an explicitly selected service probe. */
#ifndef A2E_NIL_PROBE_H
#define A2E_NIL_PROBE_H
#include <stdint.h>
#define PROBE_ACTIVE (*(uint32_t *)(uintptr_t)0x8000a0)
/* Private host flags next to the mode, outside both signed launch records. */
#define PROBE_WIDE_LOCALS (*(uint32_t *)(uintptr_t)0x8000a4)
enum { PROBE_LAMBDA = 2, PROBE_LAYOUT, PROBE_REOPEN, PROBE_EDIT, PROBE_SETUP_SAVE, PROBE_SETUP_READ,
       PROBE_HISTORY_SAVE, PROBE_HISTORY_READ, PROBE_HISTORY_EDIT, PROBE_CHECKPOINT,
       PROBE_HISTORY_REPLAY };
enum { SURFACE_POSTS = 3, EDIT_POSTS = 4, LAYOUT_BYTES = 3072, LAYOUT_REQUEST = 4096, STATE_BYTES = 768 };
#define PROBE_LIVE (*(uint32_t *)(uintptr_t)0x8000a8)
/* Private socket limits and initial state for each POST, set at launch.
 * Only a completed exchange can grant a send. A stale commit gets no
 * write capability even though it carries a full layout. */
enum { NEED_SNAPSHOT, COMMIT_PENDING, REOPEN_PENDING, STORE_PENDING, REMOVE_PENDING, UNLINK_PENDING,
       HISTORY_PENDING, STATE_PENDING, VERSION_PENDING, REPLACE_PENDING, SNAPSHOT_READY, POST_READY, RESTORED };
typedef struct {
    /* After the history read only this pinned POST may replace the file.
     * UINT8_MAX disables replacement. Asset order does not affect slots. */
    uint8_t clients, history_replace_slot;
    uint32_t post_mask, receive_limit, long_posts;
    uint8_t initial[EDIT_POSTS];
} ProbeNetwork;
#define PROBE_NETWORK ((ProbeNetwork *)(uintptr_t)0x8000ac)
/* The host computes the profile limits once, including for a direct call.
 * Nothing in the shared controller page can change these bounds. */
enum { WIDE_LOCALS = 288, SESSION_CELLS = 32768 };
typedef struct {
    uint32_t calls, fuel, locals, frame_ops, cells, text_bytes, clocks, requests;
} ProbeLimits;
#define PROBE_LIMITS ((ProbeLimits *)(uintptr_t)0x8000c0)
_Static_assert(0x8000ac + sizeof(ProbeNetwork) <= 0x8000c0 &&
               0x8000c0 + sizeof(ProbeLimits) <= 0x800100, "private limits overlap NIL result");
#define PROBE_PAGE ((ProbePage *)(uintptr_t)0x802000)
enum { PROBE_EXISTS = 1, PROBE_MKDIR, PROBE_PRIVATE, PROBE_LOCK,
       PROBE_CONFIGURE, PROBE_WINDOW, PROBE_SHOW, PROBE_CLOSE,
       PROBE_NOW, PROBE_POLL, PROBE_NUMBER, PROBE_TEXT, PROBE_RELEASE, PROBE_MINIMUM,
       PROBE_LISTEN, PROBE_BLOCKING, PROBE_WATCH, PROBE_NAVIGATE, PROBE_EVALUATE, PROBE_SLEEP,
       PROBE_RANDOM, PROBE_EXECUTABLE, PROBE_ROOT, PROBE_PATH, PROBE_CHILD,
       PROBE_LIST, PROBE_INSPECT, PROBE_SNAPSHOT, PROBE_BYTES, PROBE_DIGEST,
       PROBE_WRITE, PROBE_REGULAR, PROBE_READ, PROBE_HELD, PROBE_SEARCH, PROBE_WAIT, PROBE_NEXT,
       PROBE_ACCEPT, PROBE_DELAY, PROBE_PEER, PROBE_RECV, PROBE_GOT, PROBE_SEND, PROBE_UNWATCH, PROBE_NET_CLOSE,
       PROBE_INDEX_SNAPSHOT, PROBE_CREATE, PROBE_RESTORE, PROBE_REMOVE, PROBE_UNLINK,
       PROBE_VERSIONED, PROBE_REPLACE };
enum { CLOCK_SAMPLES = 16, MOVIE_SAMPLES = 96, HEALTH_SAMPLES = 128, REPEAT_SAMPLES = 192, SESSION_SAMPLES = 1920 };
enum { PROBE_BASIC = 1, PROBE_TIMED, PROBE_LOOPBACK, PROBE_STARTUP, PROBE_CATALOG, PROBE_SETTINGS,
       PROBE_RELAY, PROBE_RELAY_PATTERN, PROBE_ENGINE, PROBE_MOVIE, PROBE_HEALTH, PROBE_REPEAT, PROBE_INDEX, PROBE_ASSET,
       PROBE_SESSION };
/* Asset and session probes map a fixed-size transfer area immediately below the
 * interpreter constants. No change to the ordinary task or control page. */
enum { ASSET_BYTES = 2u << 20, ASSET_RESPONSE = ASSET_BYTES + 1024,
       ASSET_MAPPING = ASSET_BYTES + 4096, ASSET_NAME = 68, SESSION_CLIENTS = 20 };
#define ASSET_BASE (VM_RO_BASE - ASSET_MAPPING)
#define ASSET_DATA ((uint8_t *)(uintptr_t)ASSET_BASE)
static inline uint32_t probe_clock_limit(uint32_t mode) {
    if (mode == PROBE_SESSION) return SESSION_SAMPLES;
    if (mode == PROBE_REPEAT || mode == PROBE_INDEX || mode == PROBE_ASSET) return REPEAT_SAMPLES;
    return mode == PROBE_HEALTH ? HEALTH_SAMPLES : mode == PROBE_MOVIE ? MOVIE_SAMPLES : CLOCK_SAMPLES;
}
/* Retain the validated table in the private page after the 256-byte ANPG
 * descriptor. Subsequent controller replies cannot retarget a slot. */
typedef struct {
    uint8_t names[SESSION_CLIENTS][ASSET_NAME + 1];
    uint8_t clients;
} ProbeBindings;
#define PROBE_BINDINGS ((ProbeBindings *)(uintptr_t)0x801100)
_Static_assert(sizeof(ProbeBindings) <= 4096 - 256, "probe names exceed private page");
typedef struct {
    uint32_t state, sequence, operation, length;
    int64_t first, second;
    uint8_t text[1024];
    uint32_t clock_count, reserved;
    int64_t clocks[CLOCK_SAMPLES];
    int64_t third;
    uint32_t journal_steps, journal_calls;
    /* Append the extension after the original request and journal fields. */
    /* host.c retains samples privately while the guest runs, then copies
     * them here only after the guest exits. No live request can overlap. */
    union {
        int64_t more_clocks[REPEAT_SAMPLES - CLOCK_SAMPLES];
        uint8_t bulk[2816];
        /* Session clock overflow goes in the retired transfer mapping. */
        struct {
            ProbeBindings bindings;
            uint32_t cells_used, text_bytes;
            uint8_t slot; /* Live mode only, sampled on net.received. */
        } session;
    };
} ProbePage;
_Static_assert(__builtin_offsetof(ProbePage,more_clocks) == 1208 && sizeof(ProbePage) <= 4096,
               "probe wire geometry");
_Static_assert(__builtin_offsetof(ProbePage,session.bindings.clients) == 2588 &&
               __builtin_offsetof(ProbePage,session.cells_used) == 2592 &&
               __builtin_offsetof(ProbePage,session.slot) == 2600 && SESSION_CLIENTS + SURFACE_POSTS <= 32 &&
               2 + EDIT_POSTS <= SESSION_CLIENTS + SURFACE_POSTS,
               "session wire geometry");
_Static_assert((SESSION_SAMPLES - CLOCK_SAMPLES) * sizeof(int64_t) <= ASSET_MAPPING,
               "session clock storage");
int64_t monotonic_read(uint64_t sequence);
#endif
