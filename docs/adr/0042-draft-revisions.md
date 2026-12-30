# ADR 0042 — Preserve newer draft text and accept the next edit

## Problem

The [empty-draft control](0036-preserve-clear.md) shows that a late
WebView save cannot resurrect cleared text. It cannot show whether
the server preserves a newer, nonempty draft or accepts an edit
based on the latest revision. Ignoring every draft save could pass
the stale-save part of the test.

The affected application replaces the newer text with the old draft
at store revision 5. The fixed application also reaches revision 5,
but only after a fresh edit. Both outcomes have the same 99-byte
receipt, since it omits the composer text.

## Decision

Select a separate signed v31 profile with `--draft-revisions`.
Run the [v25 sequence](0033-conversation-draft.md) through the
revision 3 draft, then exercise the following steps on the signed
guest and the Linux control.

| Phase | Required result |
| --- | --- |
| `history_newer` | Send the 384-byte edit based on revision 3. Save `This is a newer unsent message.` once. Submit the old 369-byte v25 WebView request to the same server. Both requests return the revision 4 receipt. |
| `history_stale` | Repeat the old request on a read-only server. Return the same receipt and load the full 344-byte revision 4 document. |
| `history_fresh` | Send the 378-byte edit based on revision 4. Save `Fresh edit after restart.` once and load the full 338-byte revision 5 document. |
| `history_read` | Read the same document in a new process. |
| Reopened WebView | Verify the renderer's 378-byte checkpoint based on revision 5. It must leave the saved file unchanged. |

The two 378-byte requests have different base revisions. Bind their
digests separately and check each response against the expected
document or receipt. Keep the note, thread pin and thread revision 2
throughout. Verify file identity and timestamps across the delayed
saves and reads, including the final checkpoint.

## Tradeoffs

Use existing guest edit, read-only replay and checkpoint modes. Each
edit permits one replacement on its first POST. The separate replay
has no write grant. No new service, instruction budget or file limit
is needed. Separate launches add startup cost and make recovery part
of the test.

A scripted client supplies the edits and the delayed saves. The
reopened Linux WebView supplies the final checkpoint. The profile
does not simulate typing or submit a model request. Keep the original
[v27 diagnostic](0035-stale-draft.md) available for affected builds.

## Verification

Run the [paired comparison](../../readme.md#verify-that-a-newer-draft-survives-delayed-saves),
the offline suite and the upstream entry descriptor checks.
With the reference renderer, expect 11 launches per side and 79
matching HTTP exchanges. Check setup and profile timestamps separately.
Require the old application to fail at its attempted second durable
write in `history_newer`. Verify independently on Linux that this
attempt would restore `Keep this draft.` at revision 5.

Reject a substituted checkpoint, a writable replay, an unchanged
revision after the fresh edit, a second publication and a document
with different draft text at the expected revision.
