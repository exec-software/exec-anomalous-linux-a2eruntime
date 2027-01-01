# Seed — a2eruntime (2026-12-22)

Handoff document: read this first, then `readme.md`. The full project
picture (gigarepo architecture, why repositories are shaped this way) lives
in the main Anomalous repository's `seed.md` and
[ADR 0172](https://github.com/exec-software/exec-anomalous/blob/a3f892917de7b71e723a6cf69db43d7a6cb33d54/docs/adr/0172-adopt-the-gigarepo-layout-and-the-grimoire-term.md).

## What this repository is

**A2E** — a Wine-like runtime for running Anomalous ABI programs on Linux.
Owner's framing: *"We need a framework that allows running Anomalous ABI
programs on Linux. This will be fundamental to cross-debugging going
forward, so it will be a critical part."*

The Wine analogy is exact in shape: Wine implements the Windows API on Linux
so Windows binaries run without Windows; A2E implements the Anomalous ABI
surface on Linux so Anomalous binaries run, trace, and debug without booting
Anomalous.

## Why it matters

Every Anomalous experiment today that involves a program's runtime behavior
costs a boot (VirtualBox/QEMU). Cross-debugging collapses that loop: run the
program as a plain Linux process, attach gdb/strace/perf, iterate in
seconds, then confirm on the real OS path. The owner has called this
critical to the project going forward.

## First target chosen on 2026-12-25

Use Antimatter Next as a live differential test. The daily Linux ELF
distribution supplies the reference. Its server and desktop are compiled
NIL editions. [ADR 0002](docs/adr/0002-antimatter-next.md) records the
experimental ANPG loader and the exact boundary of hosted execution.
[readme.md](readme.md) gives the commands. [ADR 0003](docs/adr/0003-reliquary.md) describes the signed experimental
`antimatter-next.re` and its separate A2E verifier. The direct
[upstream client check](docs/native-program.md) compares Linux execution with
the booted kernel's program gate receipts. The packaging and loader are in
this repository. The app drives the end-to-end comparison with Djinn.
The [standalone source package](docs/djinn.md) uses a pinned external kit.

[ADR 0004](docs/adr/0004-native-nil-calls.md) covers direct calls in the
guest interpreter. The desktop address decision is enforced on hosted
startup. Both direct `main` probes finish global initialization. Five
diagnostic launches match Linux stdout, stderr and exit codes. With normal
arguments, the first missing effects are server `file.exists` and desktop
`webview.v1.configure`. The current A2E1 manifest grants only edition reads.
[ADR 0005](docs/adr/0005-linux-service-probes.md) adds a separate, explicit
Linux test controller. The server can acquire a disposable state lock and
the desktop can create a real hidden WebView. Three additional diagnostic
exits match the release. [ADR 0006](docs/adr/0006-timed-startup.md)
adds server wall time, an optional signed desktop clock descriptor,
the real WebView Ready event and a fourth diagnostic match on an occupied
port. [ADR 0007](docs/adr/0007-loopback-smoke.md) adds a real nonblocking
listener and a separate desktop smoke through setup and exit 0.
[ADR 0008](docs/adr/0008-paired-desktop.md) adds a guest desktop with the
signed server on Linux. Its four first-run replies and Lambda setup screen
can be compared directly with mainline. [ADR 0009](docs/adr/0009-verified-catalog.md)
compares empty and populated catalogs, restores fresh preferences and
checks the initial Dimension store checksum under a private settings lock.
[ADR 0010](docs/adr/0010-durable-settings.md) compares creation, migration
and a second process reopening the same settings store with Linux.
[ADR 0012](docs/adr/0012-relay-startup.md) covers the relay draw,
private runtime, compiler candidates and Goetic pattern checks. Both
guests stop at `keyring.lookup_begin`. The disposable Linux control uses
`ANTIMATTER_KEYRING=off`. [ADR 0013](docs/adr/0013-engine-startup.md)
binds that setting and the control's tool search path to a separate
server test. Both launches check Beholdd, Git, gh and media preferences.
[ADR 0014](docs/adr/0014-movie-idle-turn.md) covers the exact numeric
subset, NILData updates and the signed `movie` and `movie-reopen` probes.
Both launches finish the default profile checks, wait on the private
listener for 100 ms, observe no ready handles and reach the next wait.
The one-wait policy stops them there. A separate
[HTTP experiment](docs/adr/0015-private-healthz-experiment.md) completes
one private connection and compares the entire health response with the
Linux ELF. [ADR 0016](docs/adr/0016-signed-health-exchange.md) adds
the signed v10 `health` and `health-reopen` probes. Each answers one
fixed HTTP request and stops at the third wait.
[ADR 0017](docs/adr/0017-particle-server-locals.md) covers the v11
local-variable budget needed to finish the same probes with Particle.
[ADR 0019](docs/adr/0019-repeat-health.md) covers the opt-in v12
`repeat` and `repeat-reopen` probes. One guest listener accepts two
successive clients across four waits. On first launch and restart,
the complete HTTP responses matched the paired Linux interpreter.
[ADR 0020](docs/adr/0020-signed-renderer-index.md) covers the v13
`index` and `index-reopen` probes. With a private setup file seeded by
the signed server, the complete response to `GET /` matched Linux on
both launches. [ADR 0022](docs/adr/0022-signed-renderer-assets.md) adds
the v14 `asset` and `asset-reopen` probes. Each direct script and
stylesheet gets its own comparison with Linux.
[ADR 0023](docs/adr/0023-renderer-session.md) covers the v15
`session` and `session-reopen` probes. One guest listener serves the
index and all its direct dependencies with one setup decision per
launch. The desktop also reaches ready when the setup controller replays
those captured bodies.
[ADR 0024](docs/adr/0024-live-renderer.md) covers v16 `desktop live`.
The WebView requests all 19 signed static files, including the CSS font,
from one running guest server. Both roles run without the Linux NIL
interpreter. All complete HTTP responses matched the Linux reference.
The v16 setup-only controller still refuses `user:get`.
[ADR 0025](docs/adr/0025-first-run-profile.md) adds the v17 opt-in for
a server edition with a callable empty profile. Both first-run reads
matched fresh Linux, and the About you form loaded. The surrounding
desktop still takes its fallback path in v17.
[ADR 0026](docs/adr/0026-lambda-desktop.md) adds the v18 Lambda desktop.
The running guest handles both surface reads. All 21 complete HTTP
responses matched a fresh Linux server. The automatic layout save still
produces a refusal in v18.
[ADR 0027](docs/adr/0027-lambda-persistence.md) covers v19. The first
guest publishes the generated desk and its Dimension settings reference.
A new server and WebView reopen version 1 without replacing either file.
All 43 HTTP responses matched the same two launches on Linux.
[ADR 0028](docs/adr/0028-lambda-edit.md) covers v20. A scripted client
renames that desk and submits a stale alternative. The server retires
the obsolete file after publishing version 2. A new guest WebView
loads the accepted edit. All 49 HTTP responses matched Linux.
[ADR 0029](docs/adr/0029-setup-completion.md) covers v21. The guest
saves Ada, marks setup complete and reads both records under new locks.
The reopened WebView receives those responses and skips the wizard.
Of 51 responses, 47 matched Linux exactly and four matched after
checking and normalizing the two application timestamps.
[ADR 0030](docs/adr/0030-conversation-restart.md) covers v22. The guest
publishes a pinned conversation, reopens it under the server lock and
serves the same bytes after restart. The reopened WebView requests the
saved list and displays A2E notebook. Linux matched 54 of 58 responses
exactly and the remaining four passed the setup timestamp checks.
[ADR 0031](docs/adr/0031-conversation-edit.md) covers v23. The guest
saves a message to the original thread. A stale edit returns the same
accepted message without a second write. The reopened WebView reads
revision 2. Linux matched 58 of 62 responses exactly and the remaining
four passed the setup timestamp checks.
[ADR 0032](docs/adr/0032-renderer-checkpoint.md) covers v24. The reopened
WebView sends one unchanged autosave to the guest. The application reads
revision 2 and responds with a compact receipt without rewriting the file.
Linux matched 59 of 63 replies exactly. The same four timestamp checks
passed.
[ADR 0033](docs/adr/0033-conversation-draft.md) covers v25. A scripted
client saves an unsent draft using the application API. The reopened
WebView displays it and sends an unchanged checkpoint. The store reaches
revision 3 while the thread stays at revision 2. Linux matched 63 of 67
responses exactly and the four setup and profile timestamp checks passed.
[ADR 0034](docs/adr/0034-clear-draft.md) covers v26. A scripted client
clears the saved draft and retries the same request. The store reaches
revision 4 exactly once. The original note remains at thread revision 2
and the reopened WebView checkpoints the cleared state. Linux matched 67
of 71 responses exactly and four passed the existing timestamp checks.
[ADR 0035](docs/adr/0035-stale-draft.md) covers the v27 diagnostic.
A delayed revision 3 save restores the cleared draft at revision 5 on
both paths. Both preserve the note at thread revision 2. Linux matched
71 of 75 responses exactly and four passed the existing timestamp checks.
The flag `stale_draft_restored` records an application bug.

[ADR 0036](docs/adr/0036-preserve-clear.md) covers the corrected v28
comparison. The identical old request now receives the revision 4 receipt.
The same private file survives the delayed save, load, independent read
and WebView checkpoint. A2E removes write access for the replay. A
successful comparison requires the application to complete both calls.

[ADR 0039](docs/adr/0039-message-bookmark.md) covers the signed v29
comparison. A delayed draft checkpoint can also discard a newer message
bookmark. The corrected server retains the bookmark and unsent draft
through two delayed saves, a full load, an independent read and the
reopened WebView. The v28 empty-draft control stays available.

[ADR 0041](docs/adr/0041-remove-message-bookmark.md) covers the reverse
case in v30. After reading back a pinned message, remove its bookmark.
Replay the older pinned checkpoint on two servers. The corrected server
keeps the same 329-byte revision 5 document through the reopened
WebView’s save. The guest refuses a second write on the affected build.

[ADR 0042](docs/adr/0042-draft-revisions.md) brings the newer-text and
fresh-edit experiments together in v31. Both delayed saves leave the
newer draft at revision 4. A fresh edit advances the store once to
revision 5. The reopened WebView submits the fresh text unchanged.
The affected build instead attempts a second write in `history_newer`.

[ADR 0043](docs/adr/0043-multiline-draft.md) adds v32. The original
guest stopped in NILData on the fresh edit. The corrected guest
preserves raw UTF-8, the literal path and the line feed through the
364-byte store, independent load and 400-byte WebView checkpoint.
The eight-page executable limit and host grants are unchanged.

[ADR 0044](docs/adr/0044-unicode-escapes.md) covers the same draft
sent as ASCII JSON in v33. The guest decodes escaped keys and values,
including valid surrogate pairs. The 422-byte request yields the
same document, full load and browser checkpoint as v32. Keep the
24-byte executable headroom in mind when changing the interpreter.

[ADR 0045](docs/adr/0045-thread-rename.md) adds the v34 thread rename.
The 104-byte receipt carries the new title, store revision 6 and thread
revision 3. The draft, pin, note and selection survive an independent
read and the reopened WebView checkpoint.

[ADR 0046](docs/adr/0046-stale-rename.md) adds v35. The original
400-byte checkpoint from before the rename runs on a read-only
server. It returns the current title and revisions without replacing
the saved file. An independent reader and the reopened WebView must
still see the renamed thread and its draft.

[ADR 0047](docs/adr/0047-stale-selection.md) adds v36. One save selects
a second chat with a note, then four delayed clients exercise selection
and ordering independently. Both paths keep the same 520-byte document
at revision 7, including the inactive draft. Keep the original v35
application as a negative control for this comparison.

[ADR 0048](docs/adr/0048-empty-selection.md) adds v37. The second chat
stays active and empty after the four delayed saves. The reopened WebView
must keep both rows on its first checkpoint. The affected renderer
deleted the empty row at revision 8. It could leave it missing or add
it back in second place at revision 9. The corrected renderer keeps
the same 464-byte document at revision 7.

[ADR 0049](docs/adr/0049-selection-fallback.md) adds v38. A current
save records an explicit null selection. Four delayed saves preserve
it at revision 7, including one that omits the field. The WebView
then chooses the first stored chat. Only its checkpoint can replace
the file during reopen. An independent server reads revision 8
after the desktop closes.

[ADR 0050](docs/adr/0050-selection-switch.md) adds v39. A selection-only
save based on revision 7 activates the second stored row at revision 8.
The old browser save, a new reader and the reopened WebView preserve
the order and restore the selected chat’s own multiline draft.

Next, follow a second real browser save in the same guest session.
After the v38 fallback advances the store, the browser must use the
new revision on its next save. Check that a second save without edits
leaves both the file and its metadata unchanged.
Preserve v27 on the affected build and v28 as the empty-draft control.
The model-free profile disables typing.
Keep model requests, event streaming and personal profiles separate.
Retain the smoke test, mixed run and hosted workflow.

[ADR 0040](docs/adr/0040-dimension-delivery-guest.md) adds an optional
Dimension build of the C delivery guest. The host and interpreter still
use the Linux toolchain.

## What remains

1. Preserve the reference workflow and the observed input identities. Exercise
   both paths when changing any application, interpreter or ABI dependency.
2. Qualify the native NIL interpreter for both the v4 service and v3 desktop,
   including the actual edition sizes. The compressed representation is a
   local loading convention. A canonical native deployment needs explicit
   manifest admission, resource accounting and task-bound service grants.
3. Move real effects behind those grants in measured steps. Start with
   workspace read and write, network and process calls, then the WebView
   and input path. Report unsupported operations as failures.
4. Repeat the edit, save, shutdown and reopen test in a booted guest before
   calling the application native. The hosted result alone cannot qualify it.

The intended gigarepo location is `linux/a2eruntime/`. The checkout can run
independently. Parent wiring is separate from the application experiment.

## Related

- Main repo seed: `seed.md` in
  [exec-anomalous](https://github.com/exec-software/exec-anomalous).
- ABI definition: `crates/anomalous-abi` in the main repo.
- ELF adapter: `crates/anomalous-elf-adapter` in the main repo.
- Sibling extracted codices: `grimoire/effigy` (Effigy codec spec),
  `grimoire/matrix` (Archon Matrix codex).
