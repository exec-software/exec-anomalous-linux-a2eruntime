# ADR 0004 — Exercise the first Linux services during signed startup

This records the v1 policy. See [ADR 0005](0005-timed-startup.md) for
the v2 clock descriptor, occupied-port case and Ready event delivery.

## Decision

Keep the signed ANPG v1 descriptor at `edition_read`. The kernel has no
application filesystem or WebView grant for this profile. Let a developer
explicitly select a disposable Linux environment with `a2e probe`. Execute
the signed edition's own `main` in the freestanding interpreter, including
its error handling. Keep the reference ELF, ordinary `exec` and hosted
`run` behavior unchanged.

## Admission and task lifetime

The signed report can include an `a2e.linux.probe.v1` policy. The verifier
requires the exact per-role operations and a positive, integer site count
in the edition's signed intrinsic inventory for every listed operation.
An image without a policy remains usable for ordinary execution. A build
without matching WebView SDK sources can request only server probes.
The signed policy alone starts no helper and confers no ANPG authority.

The CLI verifies the retained application, selects one role and one fixed
scenario, and creates a new private directory and size-sealed memory file.
The interpreter and supervisor exchange at most 16 sequential requests
over a single page. Each request has an ordinal, operation number, two
integers and at most 1,024 bytes of text. The interpreter checks the compiled
signature and argument types. The supervisor checks the sequence, role,
arguments and resource before dispatch. It publishes the response state
last. The guest receives values and typed errors. The channel belongs to
the Linux runtime, outside the application ABI. The raw host binary is an
internal component, with the CLI as the trusted image verifier.

A controller deadline and a separate host alarm bound the operation.
Closing a task releases the descriptors and removes its temporary files.
This is a compatibility test for trusted local builds. It provides no
sandbox for arbitrary native code.

## Server

The supervisor resolves only `/state` and `/state/.server.lock` beneath its
own open directory. It uses descriptor-relative operations, refuses symlinks,
checks owner, mode, link count and identity, and holds an actual nonblocking
exclusive lock for the task. The SDK's `file.exists` tests for regular
files. It returns zero for an existing directory. The signed program then
tries to create the directory, checks its privacy and decides how to retry
the lock. The comparison verifies each reply, including failed attempts.

| Fixture | Observed signed program behavior |
| --- | --- |
| shared | Rejects a mode-0755 state directory, matches Linux output and exit 3 |
| busy | Encounters an existing exclusive lock, retries, matches Linux output and exit 3 |
| fresh | Creates private state and acquires its lock, stops at `std_time.now` |
| private | Reuses private state and acquires its lock, stops at `std_time.now` |

## Desktop

The packaged adapter uses the matching NIL SDK's WebView context. The
controller verifies both the adapter and provider against signed hashes,
then executes and loads them from write-sealed files. The only provider
selector is a virtual name. The only permitted window has the application
title and measures 1200 × 800. A successful creation waits for the actual
ready event. Show and close accept only this task's live window. The
adapter closes any remaining window when the request stream ends. X11 and
headless helpers get short, private runtime directories so WebKit socket
names fit even in deep workspaces. Wayland retains the display's runtime
directory for its existing connection.

The desktop passes the application's own loopback URL check. With no
display it reports the SDK's GTK initialization error and exits 1, as on
Linux. With a private X display the signed code configures the provider,
creates a hidden window, initializes its host objects, and enters
`antimatter__desktop__run_window`. It stops at
`std_time.monotonic_milliseconds` before requesting presentation. The
controller supplies no navigation, network, clipboard or general file API.

## Evidence and next step

A `linux.probe` JSON result records archive and edition hashes, ordered
service replies, instruction and call counts, and either the program's
return and stdout or its first unavailable interop and location. The CLI
exits 0 for a returned program, even when the program reports a nonzero
value. An unavailable interop exits 1 with a blocked result. Admission or
controller errors exit 1 with a diagnostic and no completed result.

Djinn's paired comparison records these cases under `linux_probes` and the
unassisted stops separately under `native_functions.entry_probes`. Preserve
the distinction between wall time and monotonic elapsed time when binding
clocks. The full edit, save and reopen workflow still runs hosted.
