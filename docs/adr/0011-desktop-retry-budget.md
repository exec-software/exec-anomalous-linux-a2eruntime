# ADR 0011 — Reproduce desktop readiness limits from a paired receipt

## Problem

Under load, a paired desktop stopped in `TIME_SLEEP` after 24,296 steps
and 778 calls. Repeating the live run succeeded with the same image.
The provider, Linux server and guest all run asynchronously. Repeating
wall-clock delays alone makes the failure difficult to reproduce.

## Decision

Keep the existing 256-request and 16-clock limits. Exercise the signed
desktop with the real freestanding interpreter, service page and Linux
controller. Use a completed paired receipt from the same signed image
for the initial provider replies. Vary only the pending and ready script
events and advance their identifiers. Verify each service request and
the final clock count. This is a test fixture with simulated WebView
replies. It opens no display and starts no HTTP server.

## Tradeoffs

The test distinguishes exhaustion from a broken sleep operation but
cannot measure why a live renderer was slow. It depends on the current
snapshot fields and provider handle sequence. An intentional change to
either or to the service limits requires revisiting the expectations.
Keep the live paired comparison as an independent test.

## Verification

After a successful GUI comparison, run the following from A2E.

```sh
python3 -B tests/check_desktop_budget.py /path/to/antimatter/artifacts/current
```

| Pending checks before ready | Service replies | Clock reads | Outcome |
| --- | ---: | ---: | --- |
| 2 | 81 | 5 | Closed |
| 12 | 241 | 15 | Closed |
| 13 | 256 | 16 | Next request is window close |
| 14 | 256 | 16 | Next request is sleep |

In both exhausted cases the last completed request releases an event.
The failed sleep at request 257 reproduces the live instruction and
call counts on the tested existing Linux edition.
