# ADR 0016 — Admit one HTTP exchange in the signed server probe

## Problem

[The private experiment](0015-private-healthz-experiment.md) proved
that Antimatter could answer a client. It used a separate test signer
and controller. The normal launcher needs an explicit contract for the
new socket operations, the two ready events and the limits on guest work.
Earlier signed images must retain their original behavior.

## Decision

Issue `a2e.linux.probe.v10` when packaging with the pinned SDK pattern
adapter. Verify the server's typed call sites, exact policy and adapter
digest at admission. Keep the ordinary `edition_read` grant. The selected
startup descriptor has service mask 6 for edition reads and clock access.
Only `server health` and `server health-reopen` select native mode 11.
An image without the matching pattern adapter still uses v7.

Reuse the disposable startup, settings and profile checks. Require both
locks and the same verified state throughout the exchange. The VM checks
the socket calls in order and implements the SDK's integer `BIT_AND` for
readiness flags. The Linux controller owns one private loopback reservation.
It reports only the expected readable token, encoded as `handle * 8 + 1`,
then zero when the guest drains the result. Never pass Linux descriptors
to the guest as socket handles.

1. Connect one client for the first 100 ms wait. Match both endpoints of
   the accepted peer, set nonblocking mode and TCP_NODELAY, watch the
   peer and require an empty accept queue.
2. On the second wait send a fixed `GET /healthz` with the chosen Host
   port and `Connection: close`. Check the actual received bytes against
   that request. The SDK requests 65536 bytes. Read at most 128.
3. Send the guest's response once, with a 1024-byte ceiling. Read it at
   the client and verify the status, content length and default body.
   Record wire and body digests. Require unwatch, close, client EOF and
   no pending events. Release both endpoints on errors too.
4. Stop at the third wait. A blocked receipt requires the completed
   exchange and verified settings. Restart reopens the existing store
   with fresh handles in a new guest.

## Tradeoffs

The signed fixture permits 128 clock samples, 8192 function calls and
256 locals. Both reference builds use 110 samples. This single-client
test deliberately rejects partial writes, different request bytes,
unexpected peers and further waits. It does not support a persistent
HTTP service, general network access or renderer traffic. The paired
desktop still uses the verified server on the Linux NIL interpreter.

## Verification

Run `python3 -B -m unittest discover -s tests -v`. Package both editions
with Djinn and run `tests/check_entry_descriptor.sh "$ANOMALOUS_ROOT" "$pair/anomalous"`
with `pair` set to the paired build directory. Run `server health` and `server health-reopen`
via `a2e probe` and use the application's comparison against Linux.
Check both first launch and restart for two ready waits, 20 socket
replies including setup, a byte-identical HTTP 200 response and EOF.
The default response is 330 bytes including headers. Expect exit 1
at `nil__std__net__wait` line 369. Confirm v9 refuses the new scenarios
and still reports one idle timeout in `movie` and `movie-reopen`.
