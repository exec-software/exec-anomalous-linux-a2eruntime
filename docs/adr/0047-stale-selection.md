# ADR 0047 — Preserve the selected chat and thread order on delayed saves

## Problem

The [v35 check](0046-stale-rename.md) has one saved chat. A delayed
checkpoint can preserve its title, note and draft while still moving
that chat ahead of newer rows or making it active again. The compact
receipt lists the rows in order but omits the active ID. A comparison
of receipts alone would miss a selection change. The original Linux
application and the hosted build both exhibited this behavior.

## Decision

Use `--stale-selection` on both the packager and checker to opt into
`a2e.linux.probe.v36`. Finish the v35 sequence through the delayed
rename. Start a new server for each request below. The first request
creates and selects `desk-2` ahead of `desk-1`. Both chats have a saved
note. Only the first request may replace the store.

| Request | Base revision | Bytes | What it exercises |
| --- | ---: | ---: | --- |
| Select the second chat | 6 | 556 | Commit revision 7, with thread revisions 1 and 3 |
| Original browser checkpoint | 5 | 400 | Old first row, title and selection together |
| Same checkpoint with the active ID omitted | 5 | 374 | Old row order without a selection request |
| Select the first chat without sending rows | 5 | 92 | Selection alone |
| Select the first chat with both rows in current order | 5 | 448 | Selection with unchanged current content |

Bind the five request digests, per-launch limits and replacement
permissions in the signed policy. Use the existing edit descriptor for
the first request and the read-only replay descriptor for the next four.
Each server returns the same 159-byte receipt and 541-byte full load.
Check the active ID, both rows, the pin, the multiline draft and the
file identity. Repeat the load on a fresh server before reopening the
WebView. Its 556-byte checkpoint orders the inactive draft fields as
stored. It differs from the initial save even though their lengths match.

## Tradeoffs

Five more processes on each path isolate the individual delayed saves.
The requests are scripted and the final checkpoint comes from a real
Linux WebView. Keeping one message in each thread separates server
merge behavior from the renderer's cleanup of empty rows. This profile
does not test an empty active thread, a null selection, simultaneous
edits or model requests. It adds no host operations or larger limits.

## Verification

Run the [paired test](../../readme.md#verify-selection-and-order-after-delayed-saves),
the offline suite and the upstream descriptor round trip. The reference
renderer exercises 107 exchanges across 18 launches per side. The
previous application attempts a durable write on the first delayed
save after selection. Require the guest to stop there. With a compatible
application, require revision 7 and the same 520-byte file through all
four replays, the independent load and the WebView checkpoint.

Reject crossed v35 and v36 policies, altered requests, reordered rows,
a changed active ID, missing reads and extra writes. Recheck v35 with
its original policy and application.
