# ADR 0019 — Serve two sequential health requests from one guest listener

## Problem

[The first health probe](0016-signed-health-exchange.md) ended after a
single connection. Reopening a settings store in a second process did
not test whether the first server could clear its ready set, discard
the old peer and accept another connection. A second exchange on the
Particle server also exceeds the previous instruction, function call
and clock budgets.

## Decision

Opt in with `--repeat-health`. This signs `a2e.linux.probe.v12`, including
the unchanged v11 scenarios and a new server-only `repeat` policy. Only
`repeat` and `repeat-reopen` activate native probe mode 12. Ordinary image
grants remain `edition_read`. The listener descriptor still selects service
mask 6 for edition and clock reads.

The guest performs listener setup once. The native controller accepts a
17-operation exchange twice in order, checks new peer tokens and blocks
the fifth wait. The Linux adapter creates a private client for each turn,
checks each endpoint and sends the same fixed request. It requires one
complete response, an unwatch, a close, client EOF and an empty poll set
before the second client can connect. Linux may reuse a file descriptor.
The second guest peer must have a different handle.

| Resource per guest | v11 health | v12 repeat |
| --- | ---: | ---: |
| Clients | 1 | 2 |
| Readable waits | 2 | 4 |
| Instructions | 250,000 | 327,680 |
| Function calls | 8,192 | 10,240 |
| Clock samples | 128 | 192 |
| Locals per frame | 288 | 288 |

The clock extension fits in the existing 4096-byte controller page
without moving earlier fields. Both modes retain the 256 service request
ceiling and the 128-byte request and 1024-byte response limits.

## Tradeoffs

The additional work is bounded and requires a newly signed image. Existing
packaging choices retain v7, v10 or v11. An old verifier rejects v12.
Use the separate repeat checker until application tooling supports it.
The fixture covers neither HTTP keep-alive nor concurrent clients. The
guest runs the actual server code while Linux supplies the socket operations.
Full desktop sessions still use the Linux NIL interpreter.

## Verification

Run `python3 -B -m unittest discover -s tests -v`. Follow
[Compare two requests per server launch](../../readme.md#compare-two-requests-per-server-launch).
Run `tests/check_entry_descriptor.sh "$ANOMALOUS_ROOT" "$PAIR/anomalous"`
and `python3 -B tests/check_reliquary.py "$PAIR/anomalous"`. Check that
v11 still refuses both new scenarios, even with the same signer.

For the Antimatter server at `459dd06`, the fresh and reopened launches
recorded 165 and 154 service replies respectively, with 185 clock samples
each. Both gave two 330-byte HTTP 200 responses, including the 15-byte
body `antimatter-next`. The Linux control waits for the listener through
procfs so readiness consumes no HTTP request. It verifies the same port
and request bytes, reads both replies through EOF and checks that the
saved settings still match after restart.
