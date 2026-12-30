# ADR 0039 — Preserve a message bookmark across delayed saves

## Problem

A conversation has two independent kinds of pin. A thread carries
`pinnedAt`. The store keeps message bookmarks in its `pinned` array.
After the [draft fix](0036-preserve-clear.md), replaying an older
revision 3 checkpoint could still erase a newer bookmark at revision 4.
The application advanced the store to revision 5 and left the draft
and thread unchanged. The deletion survived a restart.

The compact save receipt names the store and thread revisions but
omits the bookmarks. A test that compares only that receipt cannot
establish what the next desktop will load.

## Decision

Add a separate signed v29 profile selected by `--message-bookmark`.
Use the same two editions as the paired Linux reference. Follow the
[v25 draft sequence](0033-conversation-draft.md) to store revision 3
and thread revision 2. Branch before the clear. Require all of the
following turns on both paths.

| Turn | Observable outcome |
| --- | --- |
| Save the bookmark | Add the six-field bookmark to the saved note, keeping the draft. Publish the 476-byte revision 4 file once. |
| Replay immediately | Send the old 369-byte revision 3 save with no bookmarks to the same server. Read the published file and return the same 99-byte receipt. |
| Replay after restart | Run a read-only guest server. Send the same old save, then load the full conversation. Both calls must succeed. |
| Read independently | Load the same conversation in a separate process. |
| Reopen the desktop | The WebView must load history and the restored layout, then submit one unchanged revision 4 checkpoint. |

The signed profile binds the exact message, thread, bookmark fields,
two different requests on the first server and the later replay.
The scripted addition and the final WebView save are both 516 bytes.
Their revisions and bookmark field order differ. Check their individual
digests and keep the [existing browser limit](0038-array-append-and-checkpoint.md).

Reuse the two-save edit mode and the read-only replay mode. Keep the
existing network order, service masks, 768-byte conversation limit and
instruction budgets. The initial edit can replace the file only on
its first save. The controller checks the file generation before
each later turn. The Linux comparison checks identity, contents and
timestamps across the same boundaries. A blocked write or an error
reply fails the comparison.

Check the HTTP stop before collecting completion evidence. The affected
application tries a second durable write on the delayed save. The guest
refuses it. Previously the incomplete session hid that operation behind
an engine startup error. Report the phase, operation, function and line
without including any message or file contents. Success still requires
both a completed listener and a stop at `net.wait`.

## Tradeoffs

This profile isolates the bookmark conflict and preserves the older
clear and draft controls. Each new checkpoint shape needs exact fixtures
for the signed policy, guest, independent checker and Linux control.
The client scripts the initial edit and both delayed saves. The real
WebView performs the final checkpoint. This leaves a current unpin
followed by a delayed attempt to restore it as a separate comparison.

## Verification

Run the [paired comparison](../../readme.md#verify-that-a-message-bookmark-survives-delayed-saves),
the upstream ANPG descriptor check and the offline suite. Verify ten
launches per side, 75 HTTP exchanges and the same four timestamp checks
as v28. Check the complete stored document and successful compact
replies. Repeat on the affected application and require the comparison
to fail when the old request tries to overwrite the new bookmark.

Exercise changed message IDs, delayed request hashes, swapped save
bodies, an extra clear phase, a writable replay and a substituted file
with identical bytes. Verify that the v27 and v28 profiles cannot be
used to claim the v29 outcome.
