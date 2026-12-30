# ADR 0020 — Serve the signed renderer index from the guest server

## Problem

A health response proves that Antimatter can handle a connection. It
doesn't exercise the setup decision, a rooted renderer read or the
generation of HTTP headers for a real file. The reference index alone
is 1,577 bytes, larger than the 1,024-byte health response limit.

## Decision

Opt in with `--renderer-index`. The signed `a2e.linux.probe.v13` policy
retains the [two-client health probe](0019-repeat-health.md) and adds
two server scenarios, `index` and `index-reopen`. Only these scenarios
enable the extra read. Ordinary grants stay at `edition_read`. The
listener still uses the descriptor for edition and clock reads.

Before startup, call `antimatter__setup__default_setup` from the signed
server using the ordinary descriptor. Seed its result with one trailing
newline in a private, mode 0600 setup file. Check file identity, times
and content across restart. The application must find that file under
the same verified state directory when it decides which page to serve.

Accept one private client and a fixed `GET /`. After receiving the request
and before sending, allow one `file.read_rooted_snapshot` with exactly
`/renderer`, `index.html` and the application's 2 MiB read limit. Supply
only the admitted renderer member, bounded to 1–2,048 bytes. Return its
bytes, digest and a fixed modification time of 1,700,000,000,000 ms.
Apply that time to a disposable Linux copy so both servers compute the
same Last-Modified header. Use checked i64 multiplication for the time
conversion. Require two readable waits, a complete HTTP 200 response,
an unwatch, close and client EOF. Refuse the third wait.

The controller uses 2,816 bytes of the existing 4 KiB page for the
snapshot reply and the complete HTTP send at different times. The host
keeps clock samples privately until guest exit and only then reuses
this space for the extended clock receipt. Earlier modes keep their
original limits. Index mode reserves the snapshot byte array once and
allows 10,240 aggregate cells. It shares the repeat probe's limits of
327,680 instructions, 10,240 calls, 192 clocks and 288 locals per frame.

## Tradeoffs

The bounded transfer fits the existing descriptor and controller page.
Larger files and multipart sends need separate work. Seeding setup tests
the configured route without granting a new guest write. It leaves
first-run setup creation, dependent assets and a complete guest-only
desktop session untested. The application comparator must understand
the new schema before using it as a default.

## Verification

Run `python3 -B -m unittest discover -s tests -v` and follow
[Compare the renderer index](../../readme.md#compare-the-renderer-index).
Run the same checker without the flag to verify two health requests.
Run `tests/check_entry_descriptor.sh "$ANOMALOUS_ROOT" "$PAIR/anomalous"`
and `python3 -B tests/check_reliquary.py "$PAIR/anomalous"`. Earlier
profiles must reject the new scenarios.

With Antimatter at `459dd06`, the fresh and restarted guest returned
2,035-byte responses. All headers and the 1,577-byte body matched the
Linux interpreter on both launches. The guest used 113 clock samples
per launch and preserved the migrated 176-byte settings store.
