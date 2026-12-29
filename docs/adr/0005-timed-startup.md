# ADR 0005 — Continue signed startup through both clocks

## Decision

Keep the ordinary ANPG v1 launch descriptors at service mask 2. Sign a
separate desktop descriptor for the timed Linux probe. Its only change
is the upstream clock-read bit. The application's default grant, entry
ELF and the original ANPG codec stay unchanged. The new policy is
`a2e.linux.probe.v2` inside the experimental A2E1 report.

A2E verifies the exact operation list and checks each request against a
positive site count in its own namespace. An intrinsic called `time.now`
cannot satisfy a `std_time.now` requirement. Older signed v1 policies use
their original operations and reach their old clock barriers. A policy
without a matching WebView adapter has no desktop operations or additional
descriptor.

## Which time source runs

| Call | Implementation | Scope |
| --- | --- | --- |
| Server `std_time.now` | Linux wall time in milliseconds since the Unix epoch | After the disposable state lock is held |
| Desktop `std_time.monotonic_milliseconds` | ANPG operation 3 at a pinned `int 0xf4` site, backed by Linux CLOCK_MONOTONIC | Timed desktop probe only |

The server can observe backwards wall time. It receives no ANPG clock
grant. The Linux wall-time provider follows the distinction in upstream
ADR 0161. The desktop uses the program gate from upstream ADR 0158. It
may sample up to 16 times per task. Each request has a separate, one-based
sequence. The handle, address, size and offset must be zero. The host
retains the authorization independently of the guest's descriptor and
checks that all edition bytes were delivered. Only successful samples
advance the sequence. Receipts contain committed samples even if a later
instruction stops the program.

The verifier reconstructs the optional `desktop_anpg` hex value from the
checked 256-byte desktop base and requires exact equality. Only a probe
can select it. The internal host also checks the role, timed switch,
descriptor and channel. Ordinary `inspect` reports the base policy. The
verified projection's `a2e.json` includes the signed probe policy, and
each timed probe's `anpg` result reports its effective grant and samples.

## Program behavior

The server checks that the disposable state has no conversation snapshot,
initializes empty recovery state, and requests `net.listen`. Fresh and
private scenarios stop there. The separate `occupied` scenario reserves a
random IPv4 loopback port without listening. The program receives that
port in its launch settings. Only its exact loopback address, port and
backlog of 512 are accepted. The second bind must actually fail with
EADDRINUSE. Any other result fails the test. A2E passes the error through
the program's own result handling. The unchanged Linux program runs with
the same port reserved again and must match stdout, stderr and exit 4.
Neither test accepts a connection.

The desktop creates a hidden 1200 × 800 window on a private display.
The adapter retains the real SDK Ready snapshot. The program polls it,
reads eight numeric and four text fields, releases it and sets its minimum
window size to 640 × 480. Hitting `webview.v1.navigate` stops the task
before any page loads. The controller accepts at most 32 desktop exchanges
and closes the provider on EOF. Display tests use a separate profile
with the Mesa disk shader cache disabled.

## Verification and next boundary

Run the paired Djinn comparison from the app repository. Its seven
`linux_probes` cover four returned diagnostics and three blocked launches.
The five original diagnostic exits and two unassisted stops remain under
`native_functions`. The comparison bounds each observed clock with the
same Linux time source. Clock samples and ephemeral ports vary across runs.

Use `tests/check_entry_descriptor.sh "$ANOMALOUS_ROOT" "$A2E_BUNDLE"`
to capture live pages before guest entry and round-trip them through
the upstream Rust decoder. The expected masks are 2, 2, 2 and 6 for
ordinary server, ordinary desktop, timed server and timed desktop.
The synthetic gate tests also exercise denial, receipt order and limits.

Successful listening, HTTP delivery and page navigation remain separate
work. The full graphical comparison still starts the Linux NIL interpreter.
The timed probes do not. These tests leave the kernel and Covenant policy
unchanged.
