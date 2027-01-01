# A2E on Linux

**A2E (Anomalous ABI Execution Environment)** runs Anomalous ABI code in a Linux process for cross-debugging. The first
target is **Antimatter Next**. One renderer build and two compiled Matrix
programs feed two launch paths.

| Stage | Linux reference | A2E comparison |
| --- | --- | --- |
| Load server and desktop | Read the packaged NIL files | Run a freestanding x86-64 ELF using ANPG startup, edition reads and exit |
| Prepare programs | Already uncompressed | Expand the LZ4 blocks in the guest arena, check the NIL directory and verify SHA-256 |
| Check the desktop address | In the Linux application | Execute the signed desktop predicate in ANPG before hosted startup |
| Load the renderer in the v16 test | Linux server provides the comparison responses | Both guest entry points run in A2E with a Linux WebView and a setup-only bridge |
| Select Lambda in the v18 test | A fresh server handles both desktop reads | The guest server dispatches both POSTs and the controller provides setup and profile defaults |
| Save and restart in the v19 test | Two launches share a disposable profile | The first guest stores one layout and the second reopens it under new locks |
| Edit and restart in the v20 test | The server accepts a rename and returns null for a stale save | The guest retires the old file and a new WebView loads version 2 |
| Complete setup in the v21 test | A name-only edit and setup completion survive restart | The guest saves both private files. A second server reads them and the reopened WebView skips the wizard |
| Restore a conversation in the v22 test | The server saves one pinned thread and reads it after restart | A new guest server reads the same bytes and the reopened WebView shows A2E notebook |
| Edit a conversation in the v23 test | A stale save returns the accepted message without rewriting the file | The guest replaces the original once and reopens the same revision 2 message |
| Checkpoint from the WebView in the v24 test | An unchanged save returns a compact receipt and keeps revision 2 | The reopened WebView submits the save and receives the guest server’s receipt on the same connection |
| Restore a draft in the v25 test | An unsent draft advances the store to revision 3 and leaves the thread at revision 2 | The reopened WebView loads the draft and checkpoints it without another write |
| Clear the draft in the v26 test | Clearing twice advances the store once, to revision 4 | The guest keeps the note at thread revision 2 and the reopened WebView shows an empty composer |
| Replay a stale draft in the v27 diagnostic | An old save restores the deleted draft at revision 5 | The guest reproduces the application bug and the reopened WebView shows the old text |
| Keep the draft cleared in the v28 test | The corrected build ignores the same old save | The guest reads the cleared store twice and reopens at revision 4 without another write |
| Keep a message bookmark in the v29 test | Two delayed saves leave the bookmark and unsent draft intact | The guest publishes revision 4 once and the reopened WebView returns the same saved state |
| Remove a message bookmark in the v30 test | Two delayed saves leave the bookmark removed and the draft intact | The guest verifies the pinned revision 4 file first, then reopens at revision 5 with only the thread pinned |
| Replace an unsent draft in the v31 test | Two delayed saves preserve the newer text at revision 4 | A fresh edit advances the store once to revision 5 and the WebView reopens with that text |
| Reopen a multiline UTF-8 draft in the v32 test | The saved text retains both accent forms, Japanese text, an emoji and a literal backslash | The guest reads the same 364 bytes on restart and verifies the WebView’s revision 5 checkpoint |
| Decode JSON Unicode escapes in the v33 test | An ASCII-only client sends the v32 draft using Unicode escapes and a surrogate pair | A2E restores the same UTF-8 document and verifies the browser’s original 400-byte checkpoint |
| Rename the thread in the v34 test | A title change advances the store to 6 and the thread to 3 | The guest returns the UTF-8 title and the reopened WebView saves the same draft and note without rewriting the file |
| Replay a delayed save in the v35 test | After the rename, a client sends the exact old title and revisions | A read-only guest returns the current title and revisions, then the next server and the WebView reopen the same file |
| Reopen two chats in the v36 test | After selecting a second chat, four delayed saves try older selections or thread lists | Linux and A2E keep the second chat active, the same order and both notes through restart |
| Reopen a selected empty chat in the v37 test | The second chat has no messages when the WebView first saves it | The first save keeps both chats at revision 7 and leaves the first chat’s draft untouched |
| Restore a null selection in the v38 test | A current save creates two populated chats with no active ID. The WebView chooses the first stored chat on restart | Four older saves preserve the null selection. One browser save advances the store to 8, then a fresh server reads the same selection |
| Switch chats without reordering them in the v39 test | A current selection-only edit selects the second stored row. A delayed save still names the first | The guest reopens the saved second row, restores its draft and accepts the WebView save without another write |
| Run the complete hosted application | Linux NIL interpreter and WebView | Same Linux NIL interpreter and WebView |

A2E can execute individual Matrix functions from either edition without
the Linux NIL interpreter. The complete application still uses that interpreter
for both entry points and Linux for filesystem, network, processes and display.
Direct `main` calls complete both global initializers and run argument and
configuration checks. Configured launches reach `file.exists` on the server
and `webview.v1.configure` on the desktop. The optional Linux probes
exercise those calls in isolation. The guest server opens a nonblocking
listener, reads its private download catalog, initializes the event journal
and migrates a disposable Dimension settings store. A second guest can
reopen it without rewriting it. Both can initialize the Lambda relay and
validate Goetic's default endpoint. With the Linux test's keyring setting
they also discover optional engines and tools. The v9 server probes
validate the default media preferences and complete one idle turn of
the event loop on a private Linux listener. They stop at the next wait.
The v10 and v11 health probes exercise one readable connection on first launch
and restart. The guest server parses `GET /healthz`, generates the full
HTTP response and closes the client. It stops at its third wait.
The opt-in v12 repeat probe also serves a second client on that same
listener before stopping at the fifth wait. The opt-in v13 probe serves
the signed renderer index on first launch and restart. The v14 probe
checks individual JavaScript and CSS dependencies named by that page.
The v15 session serves the page and those dependencies from a single
guest server, then repeats the sequence after restart. The v16 live
probe connects the guest desktop's WebView to the guest server. It
includes CSS-linked TrueType fonts and uses the browser's request order.
With a compatible application build, v17 also loads the first page of
the setup wizard using the server edition's own empty profile.
The v18 probe selects Lambda and opens its fresh layout through the
running guest server. V18 refuses the first automatic layout save.
V19 lets the guest publish the initial desk and restore it after restart.
V20 exercises a subsequent edit and a conflicting save on a separate
guest server between two WebView launches.
V21 uses the same first launch to test a different change. A scripted
client saves the name Ada and marks setup complete. A new guest server
reads both files for the next WebView.
The guest desktop runs its own
`main` through navigation, setup, window close and exit 0. It can use a
setup-only controller or the real server edition on the verified Linux
NIL interpreter. The latter exercises Lambda and the first-run wizard.
See [the loader design](docs/adr/0002-antimatter-next.md),
[the signed Reliquary experiment](docs/adr/0003-reliquary.md),
[native calls and limits](docs/adr/0004-native-nil-calls.md),
[Linux service probes](docs/adr/0005-linux-service-probes.md),
[timed startup](docs/adr/0006-timed-startup.md),
[loopback and desktop smoke](docs/adr/0007-loopback-smoke.md),
[paired desktop and server startup](docs/adr/0008-paired-desktop.md),
[verified catalogs](docs/adr/0009-verified-catalog.md),
[settings migration and restart](docs/adr/0010-durable-settings.md),
[relay startup and SDK pattern matching](docs/adr/0012-relay-startup.md),
[engine discovery with the keyring disabled](docs/adr/0013-engine-startup.md),
[the first idle wait](docs/adr/0014-movie-idle-turn.md),
[the signed health exchange](docs/adr/0016-signed-health-exchange.md),
[the Particle server's local limit](docs/adr/0017-particle-server-locals.md),
[two sequential HTTP exchanges](docs/adr/0019-repeat-health.md),
[the signed renderer index](docs/adr/0020-signed-renderer-index.md),
[its direct dependencies](docs/adr/0022-signed-renderer-assets.md),
[one persistent renderer session](docs/adr/0023-renderer-session.md),
[live WebView requests](docs/adr/0024-live-renderer.md),
[the first-run profile](docs/adr/0025-first-run-profile.md),
[the Lambda desktop](docs/adr/0026-lambda-desktop.md),
[layout persistence](docs/adr/0027-lambda-persistence.md),
[versioned layout edits](docs/adr/0028-lambda-edit.md),
[setup completion](docs/adr/0029-setup-completion.md),
[conversation restart](docs/adr/0030-conversation-restart.md),
[conversation edits](docs/adr/0031-conversation-edit.md),
[renderer checkpoints](docs/adr/0032-renderer-checkpoint.md),
[unsent drafts](docs/adr/0033-conversation-draft.md),
[clearing a draft](docs/adr/0034-clear-draft.md),
[replaying a stale draft](docs/adr/0035-stale-draft.md)
[preserving a clear](docs/adr/0036-preserve-clear.md)
and [layout delivery before a checkpoint](docs/adr/0037-layout-delivery.md).

A second [direct compatibility test](docs/native-program.md) executes the
upstream Anomalous program client on Linux. Its original machine code
exercises console, random-access edition reads, a monotonic clock and
refused operations. This test needs neither QEMU nor the Linux NIL VM.

[Support Execute Software on Ko-fi](https://ko-fi.com/execsoftware)

## Debugging workflow

Run the Anomalous program in a Linux process and stop at the failing
request with GDB. Compare the wire format with the upstream ABI, trace
the Linux calls behind the request and replay the same case on Anomalous
to check the kernel's behavior and authorization decisions.

## Build and compare

For the standalone A2E sources, follow the [Djinn package guide](docs/djinn.md).
The offline suite runs without a NIL Framework checkout. The application
comparison uses two SDK settings.

* `DJINN_SDK` selects the build tool's SDK. For a new
  [NIL Framework](https://github.com/exec-software/exec-nilf) source checkout,
  use `git clone --recurse-submodules https://github.com/exec-software/exec-nilf.git`.
  Build the compiler under `build/bin` and point `DJINN_SDK` at the checkout.
* `NIL_SDK` selects the application's CMake build directory. Keep its matching
  source tree available. A2E reads `CMAKE_HOME_DIRECTORY` from the build cache
  and compiles the adapters from `nilcompiler/src`. The interpreter must match
  the one in the Linux reference. For example, the framework at `7666887`
  builds Djinn with qualified imports but lacks versioned file operations
  and the WebView adapter's `Context::set_minimum_window_size`.

To check a freshly built framework before building the application, run
`python3 -B tests/check_nilf.py --sdk /path/to/exec-nilf/build` from this
checkout. It compiles small Ny and Matrix programs and compares both
binary editions with the SDK interpreter through the ANPG guest. This
requires the compiler and interpreter, skips the standard library and
uses temporary, unsigned fixtures. It does not qualify the desktop SDK.

On x86-64 Linux put this checkout, `exec-anomalous` and
[Antimatter Next](https://github.com/exec-software/exec-anomalous-reliquary-antimatter)
in the same parent directory. Use the companion comparison with
`a2e.linux.probe.v11` support for the Particle server. Follow the application's
Linux SDK, WebView and renderer setup first. From the application checkout run

```sh
./setup.sh
.execute/djinn.an inspect
.execute/djinn.an build both
.execute/djinn.an build compare
```

The current pair is under `artifacts/current`. Run `linux/antimatter` and
`anomalous/antimatter` from there. Keep each directory intact. The A2E
launcher defaults to a separate profile called `a2e` on port 47156. The
reference defaults to the ordinary profile on port 47155. Use a fresh named
instance for the reference if you already have it running. The automated
comparison uses disposable homes, profiles, ports and workspaces.

The report in `comparison.json` records the admitted Reliquary and verification
key fingerprints, byte identities, ANPG deliveries, native function results,
entry barriers, service replies, workspace recovery and both WebView smoke
results. A matching result only
covers the exercised paths. The signed service inventory
counts encoded calls. It neither grants access nor proves a call was reached.

## Repackage or debug an existing pair

Set `NIL_SDK` to the CMake build that produced the bundled interpreter.
The [split SDK compatibility checks](docs/adr/0021-split-sdk-editions.md)
cover the annotated v3 desktop, the v4 server and the server's TIME_NOW
instruction. Older unannotated v3 editions remain supported.

From this repository, substitute the absolute paths of a trusted Linux
bundle built with the updated launcher, a new destination and Anomalous.

```sh
python3 -m a2e.package "$LINUX_BUNDLE" "$A2E_BUNDLE" --wide-locals
tests/verify_profile.sh "$ANOMALOUS_ROOT" "$A2E_BUNDLE"
python3 tests/check_delivery.py "$A2E_BUNDLE"
python3 tests/check_reliquary.py "$A2E_BUNDLE"
python3 tests/check_native.py "$A2E_BUNDLE"
"$A2E_BUNDLE/a2e" inspect "$A2E_BUNDLE/antimatter-next.re"
A2E_TRACE="$PWD/delivery.jsonl" "$A2E_BUNDLE/antimatter" --serve
```

### Compile the C delivery guest with Dimension

To run the [ANPG delivery program](native/guest.c) through Anomalous
Dimension, set `A2E_DIMENSION` to its trusted `dimension` executable.
Use a checkout with the `cc` command, Clang 18 or later and a NIL SDK
containing `nilcc`. Set `NILCC` to that driver if the application's
`NIL_SDK` selects an older SDK. The guest tests use small local editions
and require no Antimatter checkout.

```sh
export A2E_DIMENSION=/path/to/exec-anomalous-dimension/dimension
export NILCC=/path/to/nil-sdk/bin/nilcc
python3 -B -m unittest discover -s tests -p test_guest.py -v
```

Leave the variables set to use the same compiler for the paired build
or the repackaging commands above. A2E invokes `dimension cc` for the
freestanding C11 loader. The Linux host and LTO guest interpreter keep
using `CC`. Unset `A2E_DIMENSION` to restore the default compiler for
all three. A failed Dimension build stops packaging.

The tests execute Anomalous ABI code on Linux. Kernel admission remains
separate. See [ADR 0040](docs/adr/0040-dimension-delivery-guest.md).

## Compare two requests per server launch

Use a separate empty directory for `PAIR`. Set `NIL_SDK` to the CMake build
that produced the Linux release. This optional v12 check uses the same
compiled server edition as the Linux reference. The standard Djinn pair
continues to use v11.

```sh
PAIR=$(mktemp -d)
cp -a "$LINUX_BUNDLE" "$PAIR/linux"
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --repeat-health
python3 -B tests/check_repeat.py "$PAIR" > "$PAIR/repeat.json"
```

The checker runs the guest and Linux interpreter in separate private
network namespaces. Both receive two `GET /healthz` requests on distinct
connections to the same port. The second request starts after the first
client observes EOF. Both processes then restart with their respective
settings stores. Look for `matches_linux` and four HTTP 200 responses.
The checker verifies the request bytes, complete response digests, peer
handles, close order and the saved settings across launches.

To inspect the guest alone, use `./a2e probe antimatter-next.re server repeat`
or `repeat-reopen` in the new bundle. Exit 1 with a complete receipt blocked
at the fifth `net.wait` is expected. The comparison command above returns
zero only after validating both launches. The test grants no additional
ANPG services and accepts no outside clients.

## Compare the renderer index

Use a fresh pair and the SDK that built the Linux release. The v13
checker exercises one `GET /` on each launch. It compares all response
bytes through EOF, the signed HTML body, the rooted snapshot and the
settings migration. Both sides use a disposable profile seeded with
the signed server's default setup and a fixed index modification time.

```sh
PAIR=$(mktemp -d)
cp -a "$LINUX_BUNDLE" "$PAIR/linux"
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --renderer-index
python3 -B tests/check_repeat.py --renderer-index "$PAIR" > "$PAIR/index.json"
python3 -B tests/check_repeat.py "$PAIR" > "$PAIR/repeat.json"
```

Look for `matches_linux` in both reports. In the bundle, the standalone
`./a2e probe antimatter-next.re server index-reopen` returns 1 with a
receipt blocked at the third `net.wait`. The checker requires that exact
stop on each launch. Only the signed index is available to this read.
A page over 2,048 bytes or a complete reply over 2,816 bytes fails the
check. Use the following comparison to exercise direct dependencies.
Both tests start with an existing setup file.

## Compare renderer dependencies

Use the SDK that built the reference ELF. The opt-in v14 package
includes the v13 index and v12 health probes. It also binds an explicit
list of the JavaScript modules and stylesheets named in the signed HTML.

```sh
PAIR=$(mktemp -d)
cp -a "$LINUX_BUNDLE" "$PAIR/linux"
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --renderer-assets
python3 -B tests/check_repeat.py --renderer-assets "$PAIR" > "$PAIR/assets.json"
python3 -B tests/check_repeat.py --renderer-index "$PAIR" > "$PAIR/index.json"
python3 -B tests/check_repeat.py "$PAIR" > "$PAIR/repeat.json"
```

Look for `matches_linux` in each report. The asset checker compares one
complete response per file on first launch and again after restart. It
uses up to four independent pairs at once. Check a single dependency
with the relative name from the `assets` object in the report.

```sh
MEMBER=$(python3 -c 'import json,sys; print(next(iter(json.load(open(sys.argv[1]))["assets"])))' "$PAIR/assets.json")
python3 -B tests/check_repeat.py --asset "$MEMBER" "$PAIR"
```

To inspect only the guest, run `./a2e probe antimatter-next.re server
asset-reopen "$MEMBER"` from the bundle. A complete receipt stops at
the third wait with exit 1. The comparison returns zero on success.
Each process receives one fixed request, a private setup file and a
single signed member. This test does not load a browser session or
follow dependencies imported by a module.

## Compare a renderer session

With the SDK that built the Linux reference, opt in to v15 to exercise
one server per launch. Each session serves the index followed by its
directly linked modules and stylesheets in sorted order. Up to 19 assets
and 4 MiB of total body content are allowed. The v14, index and health
comparisons remain available on this image.

```sh
PAIR=$(mktemp -d)
cp -a "$LINUX_BUNDLE" "$PAIR/linux"
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --renderer-session
python3 -B tests/check_repeat.py --renderer-session "$PAIR" > "$PAIR/session.json"
```

A successful comparison exits zero with `matches_linux` set to true.
Check the complete response digests, EOF, settings migration, clock
samples, `cells_used` and `text_bytes` on both launches. The guest-only
command `./a2e probe antimatter-next.re server session-reopen` exits 1
at the first `net.wait` after the final close. The comparison requires
this stop along with every expected exchange.

To test page loading, replay the guest's response bodies in a new
guest desktop on a private display. Run this from the runtime checkout.

```sh
env -u WAYLAND_DISPLAY dbus-run-session -- xvfb-run -a \
  python3 -B tests/check_session_desktop.py "$PAIR/anomalous"
```

The WebView check requires every captured file, a successful setup read,
page readiness and exit 0. It reports requested signed files outside the
capture in `requested_uncaptured_members`. The server has already exited
when the desktop starts. The setup-only controller supplies headers and
the setup response. This test does not exercise live browser connections
to the guest server or the full application bridge.

## Compare a live guest desktop and server

Use a fresh output directory and the application SDK that built the Linux
reference. The v16 comparison needs Python 3.12+, user and network
namespaces, the WebView provider's Linux dependencies, Xvfb, xauth and
D-Bus. Set `X11_TEST_BIN` if the X11 tools are outside the system path.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --live-renderer
python3 -B tests/check_live.py "$PAIR" > "$PAIR/live.json"
```

The checker stages the guest without the Linux NIL interpreter, hosted
launcher or loose renderer files. It runs `./a2e probe antimatter-next.re
desktop live` on a private display. WebView requests the page, scripts,
styles and font from one guest server. The controller forwards a bounded
GET per file and sends the guest's complete HTTP reply on the requesting
socket. A separate Linux server then receives the same GETs in the observed
order. The check compares all response bytes including headers, the setup
decision and the migrated settings store. The guest server stops at the
first wait after the final close.

A successful comparison means the guest desktop observed `ready` and
exited 0. In v16 the controller answers only `setup:get` with the guest's fresh
default. The first-run wizard still shows a settings error because
`user:get` is unavailable. Event streaming, other bridge calls and saving
a workspace remain outside this probe. Use the hosted comparison for the
complete application workflow.

## Compare the first-run wizard

Use a matching pair of editions whose server exposes the pure function
`antimatter__preferences__default_profile`. Select a fresh output
directory. These commands require the same SDK and test environment as
the live comparison.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --first-run-profile
python3 -B tests/check_live.py --first-run-profile "$PAIR" > "$PAIR/first-run.json"
```

Packaging checks the signed function before publishing the v17 bundle.
With an earlier application, use `--live-renderer` for v16 instead.
The v17 test requires WebView to read both `setup:get` and `user:get`.
It compares the delivered JSON bytes with two real Linux bridge replies
from an initially empty state directory. The A2E controller still seeds
setup and answers these reads from the guest defaults. Both tests check
that no user file appears. The first wizard page can now display the
empty fields. Saving, existing profiles and the surrounding workspace
are outside this check.

## Compare the Lambda desktop

Use the same compatible application as the first-run comparison and a
fresh output directory. This opts into v18.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --lambda-desktop
python3 -B tests/check_live.py --lambda-desktop "$PAIR" > "$PAIR/lambda.json"
```

The desktop and server both run in A2E without the Linux NIL interpreter.
WebView asks the server for the signed static files, selects the desktop
with `surface:get` and opens it with `surface:open-layout`.
The two reads may interleave with the static files. The checker replays
that order on a separate Linux server and compares the complete HTTP
responses. It also checks the original lock and missing files, both
first-run defaults and the settings store. On the reference build this
covers 19 files and two JSON responses.

The setup wizard now opens over Lambda. Expect a save notice when Lambda
tries to persist its initial layout. The probe still refuses writes to
the layout, event streams and other bridge channels. Use the separate
hosted workflow to test saving and reopening a workspace.

## Compare the first layout save and restart

Use a fresh directory and the same application inputs as the Lambda
desktop test. Signing v19 enables a second launch in `desktop live`.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --lambda-layout
python3 -B tests/check_live.py --lambda-layout "$PAIR" > "$PAIR/layout.json"
```

The first guest accepts a single `surface:commit-layout` after the two
desktop reads. Both roles exit. A new guest server and desktop reopen
the same disposable profile, read back version 1 and leave the files
unchanged. The checker replays the submitted desk on two Linux launches
and compares the complete HTTP exchanges. On the reference application
that means 22 responses and then 21, with no layout save error.

Inspect `guest.live_server.layout` and `guest.reopen.live_server.layout`
for the matching file digest, version, mode and modification time.
The generated desk ID can differ between runs. Both guest launches
work without the Linux NIL interpreter. The profile lasts only for this
test. For a change to an existing desk, use the v20 comparison below.

## Compare a layout edit and a stale save

Start with the same Linux build in a fresh pair directory. Use the
application edition that includes the first-run profile accessor.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --lambda-edit
python3 -B tests/check_live.py --lambda-edit "$PAIR" > "$PAIR/edit.json"
```

1. The WebView creates its first desk. Both guest processes exit.
2. A new guest server opens the same private profile. A scripted
   loopback client reads version 1 and renames the active view from
   ‘Desk’ to ‘Plan’. The guest returns version 2. A second submission
   named ‘Old!’ still expects version 1. The guest returns JSON null
   and leaves the saved files alone.
3. After that server exits, a new guest desktop and server load ‘Plan’
   at version 2. The test checks the complete layout, including the
   original generated ID, timestamp and nested lattice.

The reference run compares 22, 6 and 21 full HTTP responses with three
Linux server processes. Inspect `guest.edit.services` for the two POSTs
and the retirement of the old file. Compare `guest.edit.layout` with
`guest.reopen.live_server.layout` and the corresponding settings records.
The rename uses the application bridge. The test does not automate
pointer input, complete setup or open an existing user profile.

## Compare setup completion and restart

Use a new pair directory with the Linux application that exports the
first-run profile accessor. Choose this comparison or the v20 edit
when packaging. Each starts from the v19 desktop.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --setup-completion
python3 -B tests/check_live.py --setup-completion "$PAIR" > "$PAIR/completion.json"
```

1. The first WebView opens the setup wizard and creates a Lambda desk.
2. A scripted loopback client calls `user:set` with just the name Ada,
   then `setup:complete`. The running guest writes the profile and
   replaces the initial setup file. Both files must be private.
3. A new guest server reacquires the locks and answers `user:get` and
   `setup:get` from disk. Both replies must match the save responses.
4. A new WebView receives those two verified replies through the
   controller. It reopens the original desk without the wizard.

The reference build made 22, 4, 4 and 21 requests to four guest servers.
Linux matched 47 complete responses byte for byte. For the four profile
and setup responses, the checker first validates each timestamp against
its own clock, file and restart. It then substitutes only `updatedAt` or
`completedAt` before comparing the complete HTTP bytes.

Inspect `guest.setup_save.preferences`, `guest.setup_read.preferences`
and `guest.reopen.live_server.preferences` for the same two file records.
The test exercises the application channels directly. It does not click
through the wizard, modify the assistant or open the everyday profile.
Other WebView calls outside the signed scenario still receive refusals.

## Compare a pinned conversation after restart

Use a fresh pair directory and the same Linux build as the setup test.
The v22 option includes setup completion and keeps the original desk.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --conversation-restart
python3 -B tests/check_live.py --conversation-restart "$PAIR" > "$PAIR/conversation.json"
```

After the guest saves and reads Ada’s profile, a scripted client loads
an empty conversation list and saves **A2E notebook**. A new server
reads the pinned thread from disk. The reopened WebView requests that
verified response through the controller. Allow ten extra seconds for
the renderer to finish its desktop registration wait and load the list.

Compare `guest.history_save.history`, `guest.history_read.history` and
`guest.reopen.live_server.history`. Each should describe the same
205-byte private file at revision 1. Check that
`guest.reopen.renderer.history_requests` is 1. On the reference build,
all three conversation responses matched Linux byte for byte. Across
six launches, 54 of 58 responses matched exactly. The other four passed
the setup timestamp checks described above.

The thread is pinned and has no messages. The test permits one scripted
save and one read by the reopened WebView. Renderer autosaves, sending
messages and opening a personal conversation store remain outside this
[comparison](docs/adr/0030-conversation-restart.md).

## Compare a saved message and a stale edit

Use a fresh pair directory with the same application as the v22 test.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --conversation-edit
python3 -B tests/check_live.py --conversation-edit "$PAIR" > "$PAIR/message.json"
```

The v23 test saves **A2E notebook**, then starts another guest server.
A scripted client submits two different messages against the same
original revision. Both requests return HTTP 200. The first saves
“Keep this note after restart.” The second must return the accepted
message without publishing its stale alternative.

Compare `guest.history_save.history` (205 bytes, revision 1) with
`guest.history_edit.history` (276 bytes, revision 2). The edit server
must issue only one durable write. The later `guest.history_read`
and `guest.reopen.live_server` records must preserve the new file.
The reopened WebView gets the checked response through the same
one-read bridge as v22. No prompt is sent to a model.

The [comparison](docs/adr/0031-conversation-edit.md) covers seven
server launches and 62 HTTP responses. The four setup timestamp checks
remain the only normalization. All conversation responses must match
Linux exactly.

## Compare a WebView autosave

Use a fresh pair with the same application as v23.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --renderer-checkpoint
python3 -B tests/check_live.py --renderer-checkpoint "$PAIR" > "$PAIR/checkpoint.json"
```

After the v23 steps, the reopened WebView sends its own
`conversations:save` with the stored message and the `"receipt"` argument.
The guest server must reread the unchanged file and return revision 2 and
the metadata for **A2E notebook**. The independent Linux run compares
the HTTP bytes and checks for even a redundant file replacement.

Look for `guest.reopen.renderer.checkpoint_requests` equal to 1 and the
`conversations:save` reply digest under `bridge_sha256`. The final server
handles 22 requests in the reference build, including the autosave. The
[full comparison](docs/adr/0032-renderer-checkpoint.md) covers 63 exchanges.
Only the first exact autosave is admitted. Duplicates and changed content
remain blocked. This test uses disposable profiles and sends no model prompt.

## Restore an unsent draft

Use the same Linux application in a new pair directory.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --conversation-draft
python3 -B tests/check_live.py --conversation-draft "$PAIR" > "$PAIR/draft.json"
```

The disposable profile has no model configured, so Antimatter disables
typing. A scripted client calls the application’s `conversations:save`
with **Keep this draft.** and an empty attachment list. The server saves
the draft, returns a compact receipt and handles a full load. A separate
server reads the file again. The reopened WebView displays the draft and
sends its own unchanged save to the guest.

In `guest.history_draft.history.value`, check that `revision` is 3,
`threads[0].revision` is 2 and `drafts["desk-1"].text` contains the draft.
The 329-byte file must survive both later launches unchanged. The
[comparison](docs/adr/0033-conversation-draft.md) covers 67 HTTP exchanges
per side across eight server launches. It sends no message to a model.

## Clear a draft and retry

Use the same Linux build in a fresh pair directory. Run v25 separately
to compare the composer with and without the stored draft.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --clear-draft
python3 -B tests/check_live.py --clear-draft "$PAIR" > "$PAIR/clear.json"
```

After saving and loading **Keep this draft.**, the client clears the draft
and repeats the same request. Both replies report store revision 4 and
thread revision 2. Only the first attempt may replace the file. The next
server reads it again and the reopened WebView sends its own save at
revision 4. Look for `guest.history_clear.history.value.drafts` equal to
`{}` and the original message in `threads[0].messages`.

The [nine-launch comparison](docs/adr/0034-clear-draft.md) covers 71
HTTP exchanges on each side. The clear and retry use the application
API on a disposable profile. The WebView supplies the final checkpoint.

## Reproduce a stale draft save

The v27 diagnostic reproduces a bug in the reference Antimatter build.
Use a fresh pair directory with the same Linux application as v26.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --stale-draft
python3 -B tests/check_live.py --stale-draft "$PAIR" > "$PAIR/stale.json"
```

The test clears the draft twice as in v26. A scripted client then replays
the exact revision 3 save previously captured from the v25 WebView.
Look at `guest.history_clear.history.value` and
`guest.history_stale.history.value`. The empty draft map at revision 4
now contains **Keep this draft.** at revision 5. The note stays at thread
revision 2. Another server reads the file and the reopened WebView sends
its own revision 5 checkpoint without changing the file.

When both `matches_linux` and `stale_draft_restored` are true, the two
paths reproduced the same unwanted behavior. A build that preserves the
clear will fail this diagnostic. Keep v26 as the control. The
[comparison](docs/adr/0035-stale-draft.md) uses ten server launches and
75 HTTP exchanges per side, with no model or personal data.

## Verify that the draft stays cleared

Use a fresh pair directory with the corrected Antimatter build. Keep the
older build and its v27 report for comparison.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --preserve-clear
python3 -B tests/check_live.py --preserve-clear "$PAIR" > "$PAIR/preserved.json"
```

Both tests send the same delayed revision 3 request after clearing the
draft. The [v28 check](docs/adr/0036-preserve-clear.md) requires
`matches_linux=true` and `stale_draft_restored=false`. Compare the
`history` records under `guest.history_clear`, `guest.history_stale`,
`guest.history_read` and `guest.reopen.live_server`. All four must show
the same 276-byte file, empty draft map, store revision 4 and thread
revision 2. The delayed save, independent read and WebView checkpoint
have no permission to rewrite the conversation. A refused operation or
an error reply fails the comparison.

The [NILData and WebView checks](docs/adr/0038-array-append-and-checkpoint.md)
also cover appending a message bookmark and carrying an exact save up to
the signed 1,024-byte limit. The v28 profile continues to require the
original cleared draft and empty message pin list.

## Verify that a message bookmark survives delayed saves

Use a fresh pair with an Antimatter build that preserves newer message
bookmarks when an old checkpoint arrives. The two editions and renderer
must come from the same Linux package.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --message-bookmark
python3 -B tests/check_live.py --message-bookmark "$PAIR" > "$PAIR/bookmark.json"
```

The [v29 comparison](docs/adr/0039-message-bookmark.md) follows v25
through the draft save. A scripted client bookmarks the saved note,
then submits the old revision 3 save with an empty bookmark list. A new
server receives the same delayed save and returns the full conversation.
A separate server reads it again. The reopened Linux WebView supplies
the final save to the guest.

Require both `matches_linux` and `message_bookmark_preserved` to be
`true`. The conversation file must stay at 476 bytes and revision 4
from `history_bookmark` through `history_stale`, `history_read` and
the reopened WebView. Check the message bookmark in `pinned`, the
thread pin in `threads[0].pinnedAt`, the original note at thread
revision 2 and the unsent text in `drafts`. The compact receipts
alone cannot establish that the bookmark survived.

## Verify that a removed message bookmark stays removed

Use a fresh pair with the same Linux application as the v29 test.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --remove-bookmark
python3 -B tests/check_live.py --remove-bookmark "$PAIR" > "$PAIR/unpin.json"
```

The [v30 comparison](docs/adr/0041-remove-message-bookmark.md) reads
the pinned conversation at revision 4 before removing the bookmark.
It then sends the previous WebView’s pinned save to the same server
and to a new server. The reopened WebView supplies the last save.

Require both `matches_linux` and `message_bookmark_removed` to be
`true`. The 476-byte pinned conversation must become a 329-byte file
exactly once, at `history_unpin`. It must stay at revision 5 through
both late saves, the independent read and the final checkpoint. Check
that `pinned` is empty and the thread pin, note and draft remain intact.
The 99-byte receipts alone omit the bookmark list.

## Verify that a newer draft survives delayed saves

Use a fresh pair with an Antimatter build that preserves newer drafts.
Use the same Linux input for packaging and comparison.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --draft-revisions
python3 -B tests/check_live.py --draft-revisions "$PAIR" > "$PAIR/draft-revisions.json"
```

The [v31 comparison](docs/adr/0042-draft-revisions.md) saves
`This is a newer unsent message.` over the original draft. It submits
the exact v25 WebView save twice, once immediately and once on a new
server. Both must leave the 344-byte file at revision 4. A client using
revision 4 can then save `Fresh edit after restart.` The reopened
WebView must send that text back at revision 5 without another write.

Require both `matches_linux` and `draft_revisions_preserved` to be
`true`. Compare the 338-byte document and the final WebView request.
The affected application can also reach revision 5 by restoring the
old text. Its 99-byte receipt alone cannot distinguish the two results.

## Verify a multiline UTF-8 draft

Use the same application as v31 in a fresh pair. Keep the Linux
release in `$PAIR/linux` and leave `$PAIR/anomalous` absent.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --multiline-draft
python3 -B tests/check_live.py --multiline-draft "$PAIR" > "$PAIR/multiline-draft.json"
```

Require `matches_linux`, `draft_revisions_preserved` and
`multiline_draft_preserved` to be `true`. The [v32 comparison](docs/adr/0043-multiline-draft.md)
keeps both delayed saves and replaces the draft once with two lines.
The scripted edit and the reopened WebView checkpoint are each 400
bytes. They carry different base revisions. Check the 364-byte store
and 385-byte full load as well. The SDK writes the line feed as
`\u000a`, while the browser sends `\n`. Both must preserve the
literal backslash in `C:\notes` and both Unicode accent forms.
This profile requires the original raw UTF-8 edit on the wire.

## Verify JSON Unicode escapes

Use a fresh pair with the same Linux input as v32.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --unicode-escapes
python3 -B tests/check_live.py --unicode-escapes "$PAIR" > "$PAIR/unicode-escapes.json"
```

The [v33 client](docs/adr/0044-unicode-escapes.md) sends the same draft
using JSON Unicode escapes, including `\ud83d\udcdd` for 📝. Require
`unicode_escapes_preserved` and the three v32 checks above to be
`true`. The fresh request grows to 422 bytes. The saved file, full load
and raw UTF-8 WebView checkpoint must still match v32 byte for byte.
The guest refuses malformed pairs and U+0000. Neither signed profile
accepts the other profile’s fresh request.

## Verify a thread rename

Use a fresh pair with the same Linux input as v33.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --thread-rename
python3 -B tests/check_live.py --thread-rename "$PAIR" > "$PAIR/thread-rename.json"
```

The [v34 client](docs/adr/0045-thread-rename.md) finishes the v33 draft
edit and opens a new server to rename `A2E notebook` to `Café 東京 📝`.
Require `thread_renamed`, `unicode_escapes_preserved`,
`multiline_draft_preserved` and `draft_revisions_preserved` to be true.
The rename and reopened WebView checkpoint each carry 405 bytes.
The first uses store revision 5 and thread revision 2. The second
must use revisions 6 and 3 and leave the 369-byte document untouched.
The title change is scripted. The Linux WebView generates the checkpoint.

## Verify a delayed save after the rename

Use a fresh pair with the same Linux input as v34.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --stale-rename
python3 -B tests/check_live.py --stale-rename "$PAIR" > "$PAIR/stale-rename.json"
```

The [v35 client](docs/adr/0046-stale-rename.md) sends the old 400-byte
WebView checkpoint on a new server after the rename. It still names
`A2E notebook` at store revision 5 and thread revision 2. Require
`stale_rename_preserved` and all four v34 checks above to be true.
The guest must return the existing 104-byte receipt for `Café 東京 📝`
at revisions 6 and 3. It may read the private file but cannot replace
it. The load, independent restart and reopened WebView must all agree
on the same 369-byte document.

## Verify selection and order after delayed saves

Use a fresh pair built from an Antimatter edition that preserves the
current selection and row order when merging older store revisions.
The two editions and the renderer must come from the same Linux build.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --stale-selection
python3 -B tests/check_live.py --stale-selection "$PAIR" > "$PAIR/stale-selection.json"
```

The [v36 comparison](docs/adr/0047-stale-selection.md) keeps the v35
rename and delayed save. It then creates and selects `Second notebook`
with one saved note. Look for `matches_linux`, `stale_rename_preserved`
and `stale_selection_preserved` in the report. All must be true.

Each delayed save runs on its own read-only server. The 159-byte receipt
lists `desk-2` before `desk-1` at store revision 7. The full load must also
show `desk-2` active and the original draft on `desk-1`. An independent
reader and the reopened WebView verify the same 520-byte file. An older
application can try to replace it on the first replay. The guest then
stops at `file.write_bytes_durable`. Keep the replay read-only.

## Reopen a selected empty chat

Use a fresh pair with the renderer that restores the saved active chat
before its first automatic save. [Antimatter #16](https://github.com/exec-software/exec-anomalous-reliquary-antimatter/pull/16)
contains the renderer change. Use one Linux build for both editions and
all renderer assets.

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --empty-selection
python3 -B tests/check_live.py --empty-selection "$PAIR" > "$PAIR/empty-selection.json"
```

The [v37 comparison](docs/adr/0048-empty-selection.md) repeats the v36
sequence with an empty `Second notebook`. Require `matches_linux`,
`stale_selection_preserved` and `empty_selection_preserved` to be true.
The 159-byte receipt is identical to v36. Check the 485-byte load for
`desk-2` first, active and empty. The pin, note and unsent draft belong
to `desk-1`. The selection, four delayed saves, independent read and
reopened WebView must agree on the same 464-byte file at revision 7.

A renderer that omits the empty chat sends 405 bytes on its first save
instead of the signed 500. A2E refuses that request and fails the run
even if the browser retries. A final screenshot alone can miss the
earlier deletion.

## Restore a null selection

Use the same Antimatter build as the v37 test in a fresh pair. Run
the [v38 comparison](docs/adr/0049-selection-fallback.md) with

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --selection-fallback
python3 -B tests/check_live.py --selection-fallback "$PAIR" > "$PAIR/selection-fallback.json"
```

Both chats contain a note. A current save explicitly sets
`activeThreadId` to `null`. The four delayed saves include one that
omits the field. All four must leave the same 516-byte file at
revision 7. The WebView reads that state and selects `desk-2`, the
first stored chat. Its save advances the store to 8 while keeping the
thread revisions at 1 and 3. A fresh server must then load those same
520 bytes without rewriting them.

Require `matches_linux`, `stale_selection_preserved` and
`selection_fallback_applied`. Compare `history_read`,
`reopen.live_server` and `history_fallback_read` in the guest report.
The last server runs after the WebView closes. The reference run has
19 launches and 110 HTTP exchanges per side.

## Switch chats without changing the order

Use the same Linux application as v38 in a fresh pair. Run the
[v39 comparison](docs/adr/0050-selection-switch.md) with

```sh
python3 -B -m a2e.package "$PAIR/linux" "$PAIR/anomalous" --selection-switch
python3 -B tests/check_live.py --selection-switch "$PAIR" > "$PAIR/selection-switch.json"
```

Compare `history_selection_only` and `history_switch`. Both request
`desk-1` without sending a thread list. Only the request based on
revision 7 can change the selection. The store advances once to 8,
with `desk-2` still first. Then `history_switch_replay` submits the
older browser save for `desk-2`. A fresh server and the WebView
must both recover `desk-1` with the original multiline draft.

Require `matches_linux`, `stale_selection_preserved` and
`selection_switch_preserved`. Check the 520-byte document and the
541-byte load. The 159-byte receipt matches v38 even though a
different chat is active. Expect 20 server launches and 115 HTTP
exchanges on each path.

## Execute a function without the Linux VM

From the A2E bundle, call the original signed function by its compiled name.
For a smaller test installation, preserve just `a2e`, `bin/a2e-nil`,
`libexec/reliquary.pub` and the A2E license alongside the signed application.
The host needs Python with cryptography and the OpenSSL runtime. Full desktop
launch still requires the complete bundle.

The first command returns a JSON value of `true`. The second returns
`Antimatter — test`. The third returns a JSON receipt for the actual
server entry point. With no configured state or renderer directory, its
application return value is 2.

```sh
./a2e call antimatter-next.re desktop antimatter__about_host__trusted_desktop_address http://127.0.0.1:47156/
ANTIMATTER_INSTANCE=test ./a2e call antimatter-next.re desktop antimatter__desktop__main_window_title
./a2e call antimatter-next.re server main
```

## Run the signed entry point without the Linux VM

`exec` invokes `main` directly. It writes the program's captured output and
returns the program's exit code. In a clean environment these commands
exercise the real diagnostic paths. Each should print a message and exit 2.

```sh
./a2e exec antimatter-next.re desktop
./a2e exec antimatter-next.re desktop /test/provider http://127.0.0.1:47156/ --invalid
ANTIMATTER_PORT=0 ./a2e exec antimatter-next.re server
```

For a configured launch, try the following. The guest exits with an A2E
diagnostic and status 1 on its first unsupported service. It never starts a
hosted interpreter as a fallback.

```sh
./a2e exec antimatter-next.re desktop /test/provider http://127.0.0.1:47156/ --smoke
ANTIMATTER_RENDERER_DIR=/test/renderer ANTIMATTER_STATE_DIR=/test/state ./a2e exec antimatter-next.re server
```

## Exercise Linux services in a disposable task

Use the Djinn pair for the full test. For manual packaging, export
`NIL_SDK` pointing to the matching CMake build with SDK sources available.
Without the sources the packager can only enable the state probes.

```sh
./a2e probe antimatter-next.re server shared
./a2e probe antimatter-next.re server busy
./a2e probe antimatter-next.re server occupied
./a2e probe antimatter-next.re server fresh
./a2e probe antimatter-next.re server private
./a2e probe antimatter-next.re server listener
./a2e probe antimatter-next.re server startup
./a2e probe antimatter-next.re server catalog
./a2e probe antimatter-next.re server catalog-seeded
./a2e probe antimatter-next.re server settings
./a2e probe antimatter-next.re server settings-reopen
./a2e probe antimatter-next.re server relay
./a2e probe antimatter-next.re server relay-reopen
./a2e probe antimatter-next.re server engine
./a2e probe antimatter-next.re server engine-reopen
./a2e probe antimatter-next.re server movie
./a2e probe antimatter-next.re server movie-reopen
./a2e probe antimatter-next.re server health
./a2e probe antimatter-next.re server health-reopen
env -u DISPLAY -u WAYLAND_DISPLAY ./a2e probe antimatter-next.re desktop window
env -u WAYLAND_DISPLAY dbus-run-session -- xvfb-run -a ./a2e probe antimatter-next.re desktop window
env -u WAYLAND_DISPLAY dbus-run-session -- xvfb-run -a ./a2e probe antimatter-next.re desktop smoke
env -u WAYLAND_DISPLAY dbus-run-session -- xvfb-run -a ./a2e probe antimatter-next.re desktop paired
```

For returned programs, read the application exit code in `value`. The shared
directory, busy lock, occupied loopback port and headless desktop match
Linux exits 3, 3, 4 and 1. Fresh and private state stop at `net.listen`.
The hidden window scenario stops at `webview.v1.navigate`. The listener
scenario registers a readable socket in a private network namespace and
stops at `random.hex` before accepting a peer. The startup scenario proceeds
to the first verified directory listing. Both v5 catalog scenarios continue
through that listing, acquire the settings lock and stop before the first
durable write. Compare the empty and two-entry results in `services` and
the work done in `before_journal`.

The v6 `settings` probe creates a 70-byte empty store and replaces it
with the 176-byte migration under the settings lock. `settings-reopen`
runs this sequence in `first_launch`, then starts a second guest in the
same disposable profile. Check `settings` in both receipts for the same
verified digest. The restart reads the migrated file once and never writes.
Both reach a later `random.hex` request after the journal and settings
work.

The v7 `relay` and `relay-reopen` probes grant that eight-byte request
once per server. They check a private runtime directory, look for the
compiler in an empty home, and check the model and Goetic preferences.
With the matching SDK sources, the signed pattern helper returns three
results and both launches stop at `keyring.lookup_begin`. Expect 70 and
59 service replies respectively. Without the helper the guest stops at
`regex.search`. No host keyring is opened. Each blocked probe produces a
`blocked` JSON result and CLI exit 1.

The v8 `engine` and `engine-reopen` fixtures use the same keyring-off
setting and tool search path as the disposable Linux reference. They
require the signed pattern helper. Both check for Beholdd, handle its
missing manifest, look for Git and gh, and check media preferences.
With both tools in `/usr/bin`, expect 82 and 71 replies. Each missing
tool there adds a fallback lookup in `/bin`. Both probes stop at
`convert.try_to_f64` while checking the default audio duration.
The Linux control requires `strace` and an absent system Beholdd.

The v9 `movie` and `movie-reopen` fixtures continue through the audio
duration, three movie binding files and the remaining profile checks.
The signed scenario allows one real 100 ms poll of the watched listener.
Look for a successful `net.wait` and `net.next_ready`, both returning
zero, followed by six clock reads. The second `net.wait` is blocked
at line 369. Exit 1 is expected. With Git and gh in `/usr/bin` the two
receipts have 107 and 96 service replies and 75 monotonic samples each.
The guest never accepts a client or handles an HTTP request here.

The v10 `health` and `health-reopen` fixtures give the listener one
private client. Two 100 ms waits report one readable socket each, first
the listener and then its peer. Look for `net.received` with the fixed
HTTP request and `net.send_some` with status 200 and the SHA-256 of the
actual response. The client reads 330 bytes, including the 15-byte body
`antimatter-next`, and observes EOF. With Git and gh in `/usr/bin` the
receipts have 132 and 121 service replies and 110 monotonic samples each.
The third `net.wait` reaches the signed limit at line 369. The probe
exits 1 with a blocked receipt. The restart includes `first_launch`.
These fixtures do not expose a server to other applications.

The Particle-enabled application requests `--wide-locals` when building
the pair. This selects v11 and requires the matching SDK pattern adapter.
The signed per-frame limit rises from 256 to 288 only for the movie and
health scenarios. The Particle loop adds one clock read per turn, for
77 and 113 samples respectively. The number of service replies stays
the same. Omit the flag for earlier editions. With the SDK adapter,
the default remains v10. Without it, the default is v7.

The desktop smoke fixture returns
0 after WebKit loads the actual main page and checks `setup:get` in another
private namespace. Look for `renderer`, `setup` and the ordered `services`.
Only `desktop paired` starts a Linux NIL interpreter during a probe. It
runs the verified server in a disposable profile. Check `paired_server`
for its identity, four first-run replies, readiness and cleanup. The
desktop itself runs in the freestanding guest in both scenarios.
If a busy desktop stops at `TIME_SLEEP` or window close, use the
[desktop retry check](docs/adr/0011-desktop-retry-budget.md) with a
completed paired receipt to reproduce the service limit without Xvfb.

## Run a hosted Reliquary session

The application input is **antimatter-next.re**. The `a2e` CLI and platform
providers live beside it. From a trusted A2E runtime directory, select
a compatible image by path.

```sh
./a2e inspect /path/to/antimatter-next.re
./a2e run /path/to/antimatter-next.re
./a2e run /path/to/antimatter-next.re --serve
./a2e unpack /path/to/antimatter-next.re /path/to/new-directory
```

`inspect` and `unpack` return the same verified identity with `executed: false`.
The receipt distinguishes the whole Reliquary (`sha256`), the nested entry
(`entry`, `image_sha256`), the signer (`signature`, `key_sha256`) and the
two edition hashes (`roles`). It also records `profile`, `application`,
`architecture`, `abi`, `grants`, `execution` and the expected Linux binary
digests in `runtime`. Inspection verifies signed requirements. Launch checks
the installed binaries independently. The latter command exposes the
signed report as `a2e.json`, an ANEL-compatible ELF named `antimatter-next.an`,
the two ANPG descriptors, packed editions and renderer. The launcher verifies
a retained snapshot independently on each run. It creates a temporary
application directory, uses the runtime's own launch script and removes the
directory after normal shutdown. Set `A2E_TRACE` to a JSON-lines file to
observe each admission and each edition delivered to the hosted VM.

This local **A2E1** wire experiment uses ANPROG version 2. Its 64-byte
Ed25519 signature covers the header, manifest and every payload byte.
The existing unsigned Anomalous textual NIL profiles have different admission
rules. The mainline Anomalous kernel and Covenant have not qualified A2E1.

By default the packager creates an owner-only development key once under
`build/signing/development.key` in this repository. Keep that file out of all
releases. A missing development key creates a new signing identity. For an
existing identity, set `A2E_SIGNING_KEY` or use `--key` with an owner-only
raw 32-byte Ed25519 private key. A missing explicit key is an error. The
installed verifier reads its 32-byte public key from
`libexec/reliquary.pub` outside the artifact. Establish trust in the runtime
and this key separately before using images from elsewhere. The development
key makes no claim about publisher identity.

The delivery host implements three specific `int 0xf4` sites via a Linux
signal frame. The guest interpreter adds a fourth for the monotonic clock.
For GDB, allow those traps with `handle SIGSEGV nostop noprint pass` only
while debugging this loader. Use a breakpoint on `gate` to inspect requests.
The host fails on unexpected faults, changed inputs and unavailable mappings.
It pins the executable region independently of the two application records. Run only trusted local builds.
**A2E is not a sandbox.**

## Dependencies and checks

Use Python 3.11+ with the `cryptography` package for Ed25519, GNU binutils, a C11 compiler with `-Oz` and `-flto` support, OpenSSL development files,
the LZ4 runtime and Linux with `MAP_FIXED_NOREPLACE`. The desktop probe also
needs a C++17 compiler at build time, the matching NIL SDK sources, Linux
memory file sealing and the same GTK4 and WebKitGTK runtime as the ELF.
Loopback scenarios from v3 onward require Python 3.12+ with `os.unshare`
and permission to create user and network namespaces. The Linux listener
comparison also uses util-linux `unshare`, `ip` and readable procfs.
The extended server comparison needs `strace`. Independent profile
verification needs Rust with edition 2024 and the Anomalous source tree.
It compiles the upstream ELF and program-descriptor libraries directly into
a temporary directory. The application comparison also uses Xvfb, D-Bus
and the usual Linux WebView dependencies.

Run `python3 -m unittest discover -s tests -v` for offline checks, including the x86-64 guest on Linux. See
[CONTRIBUTING.md](CONTRIBUTING.md) and [seed.md](seed.md) for validation
and the next native milestones.

## Explore the existing ABI

The operating system repository already contains the
[wire types](https://github.com/exec-software/exec-anomalous/tree/main/crates/abi)
and the [ELF adapter](https://github.com/exec-software/exec-anomalous/tree/main/crates/elf-adapter).
On an x86-64 Linux development host with Git and rustup, run their library
tests without booting a guest.

```sh
git clone https://github.com/exec-software/exec-anomalous.git
cd exec-anomalous
cargo test -p anomalous-abi -p anomalous-elf-adapter --lib
```

These tests cover the upstream data structures and executable format.
The [repository layout decision](https://github.com/exec-software/exec-anomalous/blob/main/docs/adr/0172-adopt-the-gigarepo-layout-and-the-grimoire-term.md)
explains the planned `linux/a2eruntime/` location in the Anomalous tree.

## Contributing

Read the [contribution guide](CONTRIBUTING.md) before proposing a loader or
ABI change. Include the specific program behavior you want to debug and the
result you expect on Anomalous. Use the
[Anomalous security process](https://github.com/exec-software/exec-anomalous/blob/main/SECURITY.md)
to report vulnerabilities privately.

Developed by Execute Software and [contributors](CONTRIBUTORS.md).
Released under the [MIT License](LICENSE).
