# ADR 0035 — Reproduce a delayed save restoring a cleared draft

## Problem

The [clear and retry](0034-clear-draft.md) sends the same empty draft map
twice. An older window can still hold the text that the user removed.
The application reconciles thread edits and drafts separately. A compact
receipt reports revision numbers without showing which text survived.
The reference Linux build accepts the older save and brings the draft back.

## Decision

Add an opt-in `--stale-draft` diagnostic for the affected build. Keep
v26 as a separate control. Report `stale_draft_restored` alongside
`matches_linux` so a successful comparison identifies the application bug.

1. Keep the v26 sequence through the clear and retry. Verify that the
   store has revision 4 with no drafts and the note has revision 2.
2. Start another four-client server. After the index and one member,
   replay the 369-byte revision 3 save captured from the
   [v25 WebView](0033-conversation-draft.md), then load the conversation.
   Bind the request digest, base revision 3, current revision 4, thread
   revision 2 and call order in the signed policy. Reuse the edit
   descriptor, operation set, application locks and per-launch limits.
3. Require one file replacement and a 99-byte receipt at store revision
   5 and thread revision 2. The full load must contain the original
   unsent text, unchanged message, pin and selection. Verify the 329-byte
   file at mode 0600 and its identity through the independent read.
4. Reopen the WebView. Its own save carries revision 5 and has the same
   length as the delayed request. Pin the two digests separately. Require
   the same receipt and no further replacement.

## Tradeoffs

A scripted client reproduces the save order deterministically. It does
not require two windows or a timing race. The model-free WebView disables
typing. Only the last checkpoint comes from the live WebView in this run.
Both sides use disposable profiles on Linux.

A corrected application should preserve the clear. This diagnostic will
then fail on the changed outcome. Keep the affected build available for
comparison and verify the corrected behavior separately, including the
case where newer text has replaced the old draft.

## Verification

Run the [paired diagnostic](../../readme.md#reproduce-a-stale-draft-save),
the upstream ANPG descriptor checks and
`python3 -B -m unittest discover -s tests -v`. Run the previous v26
image with its own option and verify that the v27 option refuses it.
Exercise changed revisions, interchanged body digests, out-of-order
requests, an incorrect receipt and a second attempted replacement.

The reference comparison covers ten launches and 75 exchanges per side.
71 responses match byte for byte. Four pass the existing setup and profile
timestamp checks. Verify both result flags and inspect the full draft map
before and after the delayed save, after the independent read and after
the WebView checkpoint.
