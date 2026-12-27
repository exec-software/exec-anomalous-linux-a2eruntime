# ADR 0007 — Exercise the listener and finish desktop smoke

## Scope

Antimatter's signed desktop can run its own smoke entry point through
exit on Linux without the Linux NIL interpreter. Two explicit scenarios
use the signed `a2e.linux.probe.v3` policy. The ordinary ANPG v1 descriptors
still carry only `edition_read`. Old v1 and v2 images retain their limits.
The production kernel and its service policy are unchanged.

| Invocation | ANPG grants | Linux services |
| --- | --- | --- |
| Ordinary call or entry | Edition read | No probe controller |
| Server state and occupied fixtures | Edition read | Private state, wall time, reserved-port collision |
| Server listener | Edition and clock read | Private state, wall time, nonblocking loopback listener |
| Desktop window | Edition and clock read | WebView through Ready and minimum size |
| Desktop smoke | Edition and clock read | WebView, signed renderer and a restricted setup endpoint |
| Setup function during smoke | Edition read | No service channel |

The verifier reconstructs both optional clock descriptors from their
base pages and requires exact equality. The host independently checks the
activation switch, role and descriptor. The additional listener descriptor
applies only to `server listener`. Wall time remains a Linux service after
the state lock. ANPG clock samples retain their sequence and 16-read limit.

## Listener

Each new scenario creates a user and network namespace before opening any
listener. It maps the caller's uid and gid and brings up only `lo`. Failure
stops the launch. The server receives a fresh loopback port reserved with
bind. Its own `net.listen` must specify this exact address, port and backlog
512. The controller calls listen once, checks SO_ACCEPTCONN and returns a
task-local handle. It permits only the nonblocking transition and one
readable watch on that handle. It never accepts a peer.

The guest sees only its launch settings. Missing environment names return
None. After update-service initialization reads the clock, the controller
checks for absent update settings under the locked state directory. The
guest handles the empty settings and stops at the unprovided `random.hex`.
The reference check observes the packaged Linux interpreter's nonblocking
socket inode in its own namespace on the same port, then terminates it.
This checks listening, without claiming a working guest HTTP loop.

## Desktop

The CLI retains the admitted spans in memory. It calls the signed server's
`antimatter__setup__default_setup` in a separate ordinary guest and verifies
the function, execution mode and raw edition digest. A temporary Linux HTTP
controller serves the main document, exact signed assets and this fresh
setup result. Only a same-origin POST for `setup:get` with no arguments
can call the bridge. Other requests receive a refusal. Filesystem paths,
general RPC dispatch and redirects are unavailable. A receipt records
delivered file hashes, setup replies, refused requests and transfer size.

The native desktop receives the controller's precise ephemeral URL.
After Ready, the provider navigates and hands back the real operation and
event snapshot. The guest reads and releases each snapshot. The controller
checks the operation, window and final URL before show. It authorizes
only the application page-check body pinned in the compiled policy. This
script checks the title, mounted surface, renderer bridge and setup value.
The guest can retry after a completed script and a 25 ms sleep. A changed
script needs a reviewed policy update. The controller bounds exchanges at
256, retains the clock limit and tears down the window, sockets, profile
and children when the task ends.

## Evidence

Use the app's Djinn comparison with GUI checks enabled. It inspects all
nine probe scenarios and compares the smoke output, setup JSON and exit
with a separate Linux release server and desktop. It verifies every
delivered asset, each snapshot field, operation correlation, clock samples
and final window close. The number of page checks can vary with rendering.
Run `tests/check_entry_descriptor.sh` against the kernel and bundle to
round-trip the six ordinary, timed and loopback launch pages through the
upstream Rust codec. Their server/desktop masks are 2/2, 2/6 and 6/6.

Run `python3 -B tests/check_renderer_bridge.py /path/to/pair` to compare
the four relevant read-only startup requests independently. For a relocated
pair, pass `--next /path/to/exec-anomalous-reliquary-antimatter` as well. The setup response
matches the Linux release. The restricted controller returns HTTP 403 for
`surface:get`, `surface:open-layout` and `user:get`. The first refusal selects
the renderer's classic fallback. Linux returns `lambda` for a new profile.
The desktop smoke predicate checks a mounted surface and the setup response,
so it can succeed with either interface. The application's
`tests/a2e_windows.py --guest-smoke --capture /tmp/antimatter-guest.png`
records this difference without delaying the guest's exit.

This is a trusted-local Linux test. User and network namespaces isolate
loopback, while GTK, WebKit, the X server and the Linux controller are
host components. Use a disposable Xvfb and D-Bus session. The full editor,
workspace save and restart still run through the hosted launcher.
