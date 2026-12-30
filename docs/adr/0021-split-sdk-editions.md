# ADR 0021 — Load annotated desktop editions from the split NIL SDK

## Problem

The split application SDK emits a v3 desktop with annotation flag 2 and
a v4 server with the same flag. The delivery guest rejected the desktop
before the native index could read it. The new compiler also retains
storage types on array globals and uses a wall-clock instruction where
older editions called the library directly. The standalone WebView
adapter picked up an unused dependency on an embedded UI runtime.

## Decision

Accept only flags 0 and 2 for the five-section v3 layout. Keep flag 2
mandatory for the six-section v4 layout with classes. Check unique
section tags, nonempty contiguous extents and complete coverage at
delivery. The native index checks annotation counts, syntax and encoding
before running the entry point. Neither stage rewrites the edition.

Check the optional storage type on both global loads and stores using
the VM's value type check, including the array element type and the
i32 range. Permit checked signed hexadecimal constants on PUSH_CONST
only. Interpret u32 casts as low 32 bits and u64 casts as preserving the
integer bits. Accept both the older i64 and the typed array<u8> return
signature of text.to_bytes.

Keep the literal interop inventory. If the server lacks a direct
`std_time.now` call, require a signed integer TIME_NOW count between
1 and 1,000,000 for that operation. The independent verifier applies
the same bound. A zero-operand instruction uses the existing server
clock handler and its entry, mode and lock checks. No other operation
or role can use this substitution. Surface VM errors before demanding
completion evidence from an interrupted settings migration.

Build the standalone WebView adapter with function sections and discard
unused functions at link time. Require resolution of every retained
symbol. Continue to require the SDK matching the Linux interpreter.

## Tradeoffs

Supporting both compiler encodings adds a small amount of guest code
within the eight-page executable limit. The signed inventory establishes
which operations occur in the edition. The probe protocol determines
which can run. The SDK's text implementation still affects whether a
request fits the budget. Keep the existing v11 limits of 250,000 steps,
8,192 calls and 128 clock samples for health probes.

## Verification

Run `python3 -B -m unittest discover -s tests -v`. Tests cover both v3
layouts, malformed annotations and extents, type mismatches, overflow,
incorrect clock counts and a missing symbol on a reachable WebView path.

Follow [Repackage or debug an existing pair](../../readme.md#repackage-or-debug-an-existing-pair)
with the split SDK and a matching Linux bundle. Verify both role digests
and run the native entry checks. In the bundle, run
`./a2e probe antimatter-next.re server health-reopen`. Require a complete
HTTP 200 response and the expected stop at the third wait on both
launches. Reject an earlier failure even if it returns the same exit
code. Compare against the Linux release with the application checker.
