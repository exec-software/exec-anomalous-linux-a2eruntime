# ADR 0033 — Restore an unsent draft and keep the thread revision

## Problem

The [v24 checkpoint](0032-renderer-checkpoint.md) proved that the renderer
could submit an unchanged conversation. Its draft list was empty. A draft
belongs to the store and can change without editing a message. Comparing
only the thread revision or the compact receipt would miss a lost draft.

On a fresh Linux profile the composer displays saved drafts but disables
typing until an inference source is configured. The application accepts
a draft through its normal conversation API without contacting a model.

## Decision

Add an opt-in v25 policy selected by `--conversation-draft`. Retain the
setup, thread creation, accepted edit and stale save. Insert one server
launch before the independent history read. Run it with the existing
four-client, eight-wait edit descriptor. Keep the operation list, ANPG
service mask, interpreter and per-launch limits unchanged.

1. Sign the draft text, empty attachments, request digest, base and thread
   revisions, receipt mode, request order and limits. After the index and
   script, the scripted client submits a 369-byte `conversations:save` at
   store revision 2. Validate the locked read of the accepted note and
   permit exactly one replacement of the private conversation file. The
   guest application writes the 329-byte snapshot at mode 0600.
2. Require a 99-byte receipt reporting store revision 3 and thread
   revision 2. Require a full 350-byte `conversations:load` reply on the
   same server. Only the next, independent server can seed the renderer
   read-back. Check contents and file identity through both restarts.
3. The reopened WebView receives the stored draft and sends its own
   checkpoint. Its body also measures 369 bytes. It uses revision 3,
   the loaded thread’s field order and the composer’s draft field order.
   Bind this second digest separately. Require the actual browser request
   after layout and conversation delivery. The guest rereads the file and
   answers on the original connection without write permission.
4. Reproduce both saves in the independent Linux reference. Compare the
   full HTTP replies and verify the file, permissions, identity and times
   through the final checkpoint. Reject an extra save or a changed draft.

## Tradeoffs

The scripted first save exercises the production application’s persistence
path while keeping the disposable profile free of inference credentials.
It does not test keyboard entry, arbitrary edits, attachments or generation.
The second request comes from the real WebView. Exact body checks make
renderer serialization changes visible. The extra launch costs one more
server startup per side. Both runs use Linux.

## Verification

Run the [paired draft comparison](../../readme.md#restore-an-unsent-draft),
the upstream ANPG descriptor checks and
`python3 -B -m unittest discover -s tests -v`. Replay a signed v24 package
with `--renderer-checkpoint` and check that `--conversation-draft` refuses it.
The socket and state tests cover swapped saves, changed draft contents,
repeated publication, competing requests and incorrect receipts.

The reference build covers eight server launches and 67 exchanges per
side. 63 responses match byte for byte. The four setup and profile replies
pass the existing timestamp checks. The transcript retains the accepted
note and the composer shows **Keep this draft.** after restart.
