# ADR 0040 — Keep a removed message bookmark out of later saves

## Problem

An Antimatter WebView can save a snapshot after another client has
removed a bookmark from a message. The affected application accepted
that old bookmark, advanced the store to revision 6 and showed the
bookmark again after restart. The pinned thread, note and unsent
draft appeared unchanged.

[The v29 test](0039-message-bookmark.md) checks the opposite sequence.
Reusing its entire setup would make the affected application fail
before reaching the removal. Checking only the final file would also
be ambiguous. The [v27 draft regression](0035-stale-draft.md) ends
with exactly the same revision 5 document as a successful removal.

## Decision

Use a separate signed v30 profile selected by `--remove-bookmark`.
Run the same server and desktop editions on A2E and the Linux control.
Follow the [draft sequence](0033-conversation-draft.md) to revision 3.
Require both the intermediate state and the exact requests below.

| Phase | Check |
| --- | --- |
| `history_bookmark` | Add the message bookmark and load the full 476-byte document at revision 4. |
| `history_unpin` | Remove the bookmark with a 369-byte request based on revision 4. Replace the document once. Send the delayed 516-byte pinned checkpoint on the same server. |
| `history_stale` | Send the same checkpoint to a new read-only guest server, then load the full conversation. |
| `history_read` | Confirm the same 329-byte document from a separate process. |
| Reopened WebView | Require the renderer to send its unchanged revision 5 save. Verify that it causes no replacement. |

Use the pinned WebView checkpoint from v29 for both delayed saves.
The initial bookmark edit is also 516 bytes, but its base revision and
field order differ. Sign and check the two bodies independently. Require
the same 99-byte revision 5 receipt for the removal, both delayed saves
and the last checkpoint. Each load must retain the thread pin, note,
thread revision 2 and draft. Check the file generation as well as the
bytes across every read-only step.

## Tradeoffs

The extra server launch separates the bookmark write from its removal
and exercises the full pinned read. It costs four HTTP exchanges per
side. Reuse the existing two-request edit and read-only replay modes,
the 768-byte document limit and the existing instruction budgets.
The scripted client supplies the edits and late requests. Linux supplies
the WebView that performs the last save. The profile covers one message
bookmark, leaving unrelated edits and multiple bookmarks for separate
comparisons.

## Verification

Run the [paired v30 test](../../readme.md#verify-that-a-removed-message-bookmark-stays-removed),
the offline suite and the upstream descriptor checks. Expect eleven
launches per side and 79 matching exchanges. Verify the setup and
profile timestamps independently. Repeat with the affected application
and require the guest to refuse its second durable write in
`history_unpin`.

Reject a missing pinned read, an initial edit substituted for a delayed
checkpoint, a writable replay, a changed message or draft, and an
identical file substituted before readback. A valid signature on a
changed policy or the matching final state from v27 cannot qualify
as a v30 result.
