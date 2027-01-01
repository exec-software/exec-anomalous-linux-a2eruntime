# ADR 0050 — Restore a saved selection that differs from the first row

## Problem

In [v36](0047-stale-selection.md) the selected chat is the first
stored row. In [v38](0049-selection-fallback.md) there is no saved
selection and the renderer chooses that same row. Both cases can
pass even if the renderer ignores an explicit selection. The compact
save receipt omits the active ID and the draft.

## Decision

Add the opt-in `a2e.linux.probe.v39` profile with `--selection-switch`.
Keep the v36 two-chat sequence, including all four delayed requests.
Send the same 92-byte selection-only edit twice. Only the base revision
differs. Both requests select `desk-1`, the second stored row. The
sidebar groups pinned chats first, so verify the stored order separately.

| Request | Expected outcome |
| --- | --- |
| Delayed selection at revision 5 | Keep `desk-2` selected at revision 7 |
| Current selection at revision 7 | Replace the file once and select `desk-1` at revision 8 |
| Original v36 browser save at revision 7 | Return the revision 8 receipt without restoring `desk-2` |
| Independent read and reopened WebView | Keep both notes, the pin, the row order and thread revisions 1 and 3 |
| First browser save after reopening | Accept the active draft in the renderer’s original field order and leave the file unchanged |

The first browser save includes the selected draft with `text` before
`attachments`. The earlier browser request carries the same draft
with the opposite field order. Bind both 556-byte bodies separately.
Refuse a mismatching first save even if a later retry would match.

Use the existing edit grant for the current selection and the read-only
replay grant for the old checkpoint. Keep the WebView checkpoint
read-only. The ANPG descriptor, service mask and execution budgets
remain unchanged.

## Tradeoffs

Two more servers than v36 separate the current edit from the old
browser request. The selection edit is scripted. Linux supplies the
WebView, which issues the final request. This test covers restoration
and persistence. It does not simulate a pointer click or run a model.

## Verification

Run the [paired commands](../../readme.md#switch-chats-without-changing-the-order)
and the offline, delivery and upstream entry checks. Expect 20 server
launches and 115 exchanges per side. Compare the full 520-byte file
and 541-byte load with v38. Only the active ID differs and both
159-byte receipts are identical. Verify rejection of the wrong base
revision, swapped requests, a reordered file, a second replacement
or a v38 checkpoint substituted for v39.
