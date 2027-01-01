# ADR 0048 — Check the first save of a selected empty chat

## Problem

The [v36 test](0047-stale-selection.md) puts a message in each chat.
An earlier Antimatter renderer treated an empty selected chat like an
unused placeholder on startup. Its first automatic save removed
`desk-2`, selected `desk-1` and advanced the store from 7 to 8. One
Linux run kept the deletion through restart. Another reintroduced the
chat in second place at revision 9. Checking only the final row count
would miss that history.

## Decision

Opt into `a2e.linux.probe.v37` with `--empty-selection`. Retain the
v36 launch order, delays, descriptors, limits and grants. Create the
same second chat with an empty message list. Keep it first in storage
and active, with the note, pin and multiline draft on the first chat.
Only the selection may publish a new file in this part of the test.

| Evidence | v36 bytes | v37 bytes |
| --- | ---: | ---: |
| Create and select | 556 | 500 |
| Delayed save with both rows in the current order | 448 | 392 |
| Stored document | 520 | 464 |
| Full load | 541 | 485 |
| Compact receipt | 159 | 159 |
| Reopened WebView checkpoint | 556 | 500 |

The compact receipt carries IDs, titles and revisions. It cannot tell
the two cases apart. Bind the three changed request digests in the
signed policy. Verify the stored bytes, full load and file identity
through each delayed request, an independent read and the final
checkpoint. The two 500-byte requests have different contents. The
browser has the new revisions and keeps the inactive draft in stored
key order.

Once layout and history have been delivered, a well-framed save with
the wrong body must fail v37 even if a valid retry follows. Refuse it
before guest delivery. Record the first mismatch by size without
retaining the request body. Leave the existing origin, framing, size
and single-delivery checks in place. Earlier profiles keep their
existing refusal and retry behavior.

## Tradeoffs

A separate profile keeps v36 useful as the populated control and
requires its own Linux fixtures and signed checks. The delayed saves
are scripted. The final checkpoint comes from a Linux WebView using
the signed renderer and guest server. The test covers an active empty
chat. It does not define how to prune inactive placeholders or choose
a fallback when the saved selection is null.

## Verification

Run the [paired comparison](../../readme.md#reopen-a-selected-empty-chat),
the offline suite and the upstream profile and entry checks. The
reference run has 18 launches and 107 HTTP exchanges per side. Require
a single revision 7 publication followed by read-only replays. Reject
v36 and v37 policy substitutions in both directions, including any
one of the three changed digests.

With the earlier renderer the guest must refuse the 405-byte save
that dropped the active chat. With the corrected renderer, require
the first 500-byte checkpoint and the unchanged revision 7 document.
Verify that a refused save followed by a correct retry cannot pass.
