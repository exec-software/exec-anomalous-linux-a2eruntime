# ADR 0017 — Sign a larger local-variable limit for the Particle server

## Problem

The Particle-enabled public Antimatter server exceeded the 256 named
locals per frame in the v10 event-loop probes. The VM reported status
13 at `STORE_LOCAL` in `main` after `pump` returned on line 7796.
Both the idle and HTTP comparisons stopped before completing their
expected service sequences. Existing signed images specify their limit.

## Decision

Add `--wide-locals` to packaging. Require the matching SDK pattern
adapter and sign `a2e.linux.probe.v11`. Only `movie` and `health`,
including their restarts, get a 288-slot limit. Admission and the
independent verifier check both values and reject mixed budgets. The
default packaging path retains v10 with the adapter and v7 without it.

Select separate launch switches for these two v11 probes. The host
records the width flag next to its internal probe mode. Preserve modes
10 and 11, the ANPG descriptor, its service mask and all socket checks.
An ordinary call or earlier scenario cannot select the larger budget.

## Tradeoffs

The VM reserves another 32 pairs of 16-byte name and value records
per frame. At depth 16 this consumes 16 KiB of the existing arena.
The limit remains finite. Earlier movie and health modes still stop
at 256 slots and other modes retain 192. The HTTP probe still permits
one private client, two waits and one fixed request per launch.

## Verification

Run `python3 -B -m unittest discover -s tests -v`. Verify the last
allowed slot and the first refused slot at each limit, then check
v10 and v11 admission with valid and inconsistent signed limits.
Run `tests/check_entry_descriptor.sh "$ANOMALOUS_ROOT" "$pair/anomalous"`
against a v11 pair. Confirm both new switches keep service mask 6 and
only the new switches set the width flag. In the application, run
Djinn's paired build and comparison. Check 77 idle and 113 HTTP clock
samples per Particle launch and the response bytes against Linux.
