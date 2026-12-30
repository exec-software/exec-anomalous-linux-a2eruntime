# ADR 0014 — Follow media defaults through one idle server turn

## Problem

The v8 engine probe reaches the default audio duration and stops at
`convert.try_to_f64`. Continuing also requires NILData updates, more
than 4096 calls, additional locals and more monotonic samples. A real
Linux server polls its watched listener repeatedly. An unrestricted
loop would make the comparison indeterminate.

## Decision

Sign `movie` and `movie-reopen` under `a2e.linux.probe.v9`. Require the
same engine policy and pinned SDK pattern helper as v8. Use v7 when
the helper is unavailable. Ordinary application admission still grants
only `edition_read`. The probes reuse the signed server descriptor with
`edition_read` and `clock_read`. Preserve all earlier probe boundaries.

In the freestanding VM, check for one compatible standard
`Result<f64,text>` declaration before conversion. Support the exact
integer-valued decimal subset within ±2^53. This covers comparison,
floor, subtraction of equal values and the casts used by the defaults.
Only 0 and 1 convert from integers to booleans. An inferred empty Option
can be tested against a compatible typed tag and has no payload to
unwrap. NILData can now construct flags, count direct members, return
a bounded array prefix and update an object in canonical key order.

Keep the interpreter's executable region at 32 KiB. Link constants
separately and protect the last 8 KiB of the existing 64 MiB arena as
read-only, without execute permission. Check retained input, decoded
edition and VM storage against the reduced writable span. The delivery
loader and its signed image layout are unchanged.

Only the new probe mode raises the limits to 8192 calls, 256 locals
per frame and 96 monotonic samples. The first 16 samples retain their
wire offsets. The stack depth stays at 16 and execution at 250000
instructions. In one run the first launch used 6276 calls and the
restart used 6006. Both needed 75 monotonic samples.

After the engine steps, check the three missing movie preferences and
the remaining profile paths in order. Keep the same private root,
directory identities and locks. Route `TIME_NOW` to the wall clock
operation. Allow one 100 ms poll on the existing nonblocking loopback
listener. Require a timeout and return zero once from `net.next_ready`.
Unexpected readiness fails the fixture. After six more wall clock
samples the guest requests another wait and stops before a second poll.

## Tradeoffs

This exercises a real Linux wait with no client. Accept, request parsing,
HTTP replies, nonempty profiles and general floating-point arithmetic
remain unqualified. Unsupported numeric operations stop execution.
The paired WebView still uses the verified server on the Linux NIL VM.
Moving the constants costs two writable pages in interpreter mode.

## Verification

Run `python3 -B -m unittest discover -s tests -v` and
`tests/check_entry_descriptor.sh "$ANOMALOUS_ROOT" "$PAIR/anomalous"`.
Expect service mask 6 for the movie server. Build and compare a clean
Next pair using `.execute/djinn.an build both` and
`.execute/djinn.an build compare`. Repeat the probes with the daily ELF
editions. Check the ordered movie and profile receipts, the two empty
results and the blocked second `net.wait` at line 369 on both launches.
The Linux trace must show two timeouts on the same listener. Restart
must read the 176-byte store without rewriting it. Inspect a v8 image
and verify it refuses both new scenarios before dispatch.
