<!-- Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
SPDX-License-Identifier: MIT -->

# Run the upstream native program client on Linux

This compatibility test runs the same x86-64 instructions that Anomalous
loads for its `native_program_test`. The upstream Rust client receives its
launch descriptor, interprets a small greeting from the supplied NIL edition,
and checks the results of its own successful and refused calls. It runs in a
Linux process without QEMU or a hosted NIL interpreter.

## Reproduce the check

Use Linux x86-64 with `MAP_FIXED_NOREPLACE`, a C11 compiler, Python 3.10+
and a trusted Anomalous checkout. Set `ANOMALOUS_ROOT` to that checkout.
Build the upstream image once using its pinned toolchain. If the two input
files below already exist, only the second command is needed.

```sh
make -C "$ANOMALOUS_ROOT" native-program-image
python3 tests/upstream_program.py "$ANOMALOUS_ROOT"
```

The script runs the two scenarios in separate processes. It checks the exact
console bytes and prints them on standard output. Each line ends with LF.

```text
Native console: ready — ✓
Native console: reply checked
Hello from NIL
```

Standard error carries one JSON record per scenario. The checks follow
`tools/xtask/src/native_program_smoke.rs` in Anomalous. Each run includes
one startup and one terminal exit.

| Observation | Granted | No grants |
| --- | ---: | ---: |
| Gate calls | 49 | 10 |
| Console writes / bytes | 3 / 75 | 0 / 0 |
| Edition reads / bytes | 7 / 8,203 | 0 / 0 |
| Monotonic clock samples | 2 | 0 |
| Refused console / edition / clock requests | 14 / 14 / 7 | 2 / 3 / 3 |
| Requests refused specifically for lack of authority | 6 | 8 |

The last row is a subset of refused requests. The client also tests bad
addresses, replayed sequences, malformed text and lengths, and nonzero
reserved arguments. The reads overlap and include two successful zero-byte
reads at and beyond EOF. In the second process the client temporarily edits
its copy of the descriptor to grant itself the clock. The host observes the
attempt and denies it using the original binding.

## Scope and trust

The test checks sizes and SHA-256 before compiling the verified bytes into
a temporary executable. It accepts no alternate code hashes or grant sets.

| File under the Anomalous checkout | Bytes | SHA-256 |
| --- | ---: | --- |
| `build/native-program/client_rx.bin` | 7,991 | `55fb26521582d2f93cdaac65ac0efa6a712c07c8673896337f6ae6ff2c8b1d1e` |
| `build/native-program-edition.bin` | 8,195 | `6ffdd32956877fb1a334f0793e71290a5e9765d505c6cd812bbd02101441eac2` |

The upstream image builder extracts the RX segment from
`vessels/anomalous-native-program-client`. A2E maps that segment unchanged at
`0x400000`, installs the 256-byte ANPG v1 descriptor at `0x801000`, and
provides a fresh 64 KiB arena and an 8 KiB stack with guard pages. Each run
checks the six launch values the client wrote back into its arena.

The host accepts Linux protection faults only at the two known `int 0xf4`
sites. It implements operations 0, 1, 2, 3 and 5 for startup, console,
edition reads, monotonic time and exit. Linux retains its interrupt flag and
supplies its own monotonic clock. The test cannot qualify kernel privilege
transitions, interrupt timing, task isolation or arbitrary applications.
The client recognizes one NIL greeting. It does not run the full
Antimatter Next interpreter. Treat the checkout and build tools as trusted.
