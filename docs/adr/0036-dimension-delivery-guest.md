# ADR 0036 — Compile the ANPG delivery guest with Dimension

## Problem

The A2E packager uses one C compiler for the delivery guest, the Linux
host and an interpreter linked with whole-program optimization. Anomalous
Dimension can compile the [C delivery program](../../native/guest.c)
independently. Its large code model places instructions in `.ltext`.
The packager extracts only `.text`, so the old linker script could omit
the routine called by the assembly entry.

## Decision

Set `A2E_DIMENSION` to a trusted executable path to select `dimension cc`
for the delivery guest. Resolve the path before entering the temporary
build directory. Use the driver's freestanding target flags and retain
the C11 dialect, size optimization and warning policy. Propagate compiler
errors. Keep `CC` for the Linux host, the guest interpreter and its LTO
link. With the variable unset, `CC` still builds every C unit.

The [delivery linker script](../../native/guest.ld) collects large-model
code and literals into the same eight-page window as ordinary code.
Check that `load_program` falls inside the extracted bytes and reject
writable large-model sections. The original entry, edition-read and exit
gates, descriptor, limits and signed delivery format remain in force.

## Tradeoffs

This adds a second compiler to the optional build. The resulting guest
image can differ in size and identity, so package it with its matching
host and regenerate the signed bundle. The Linux interpreter still
requires the original C toolchain. A successful A2E run demonstrates
ANPG execution on Linux. Native OS admission requires separate evidence.

## Verification

Run `python3 -B -m unittest discover -s tests -v` with the variable unset,
then repeat with [Dimension selected](../../readme.md#compile-the-c-delivery-guest-with-dimension).
The guest tests check two NIL versions, multiple edition reads, malformed
LZ4 data, an output overrun and an invalid section directory. Also check
that a failing selected compiler stops the build, that code and literals
reach the extracted bytes and that writable sections fail the link.

For a real server and desktop, follow the [paired build](../../readme.md#repackage-or-debug-an-existing-pair).
Run the upstream profile, delivery, Reliquary and native-call checks.
Require byte-for-byte delivery of both editions and no published output
on rejected deliveries.

Run [profile verification](../../tests/verify_profile.sh) and the
[GDB entry check](../../tests/check_entry_descriptor.sh) with the same
signed bundle against both Anomalous source layouts. Each takes the OS
root and bundle directory as arguments. The checks compile the codecs
from `crates/elf-adapter` and `crates/native-runtime` as needed, falling
back to the older `anomalous-` directory names when the source is absent.
The Rust crate names are unchanged. Require both edition digests, the
ANEL rejection checks and the live ANPG descriptor round trips to pass.
