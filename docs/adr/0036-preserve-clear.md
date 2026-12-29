# ADR 0036 — Verify that a delayed save leaves the cleared draft alone

## Problem

The [v27 diagnostic](0035-stale-draft.md) reproduces an Antimatter
regression. The old save restores the user's deleted draft. A candidate
fix leaves the store at revision 4. Accepting either outcome under one
policy would make a regression look like a successful comparison. A
matching receipt alone could also hide an unnecessary file replacement.

## Decision

Add a separate v28 profile selected by `--preserve-clear`. Replay the
same 369-byte revision 3 WebView request against the same revision 4
clear. Require `allow_replace` to be the boolean `false` in the signed
replay policy. The final checkpoint uses the [v26](0034-clear-draft.md)
request and receipt. The checker refuses an image signed for the opposite
outcome in either direction.

Use a dedicated read-only history replay mode for this server. The client
loads the index and one asset, then submits the delayed save and loads
the full conversation. Both POSTs require a private snapshot read. Only
the first can exceed 256 bytes. Keep the existing depth limit for a
message-bearing save. The guest never enters the write state after either
read. The Linux controller removes durable write from the allowed calls
and the state grant rejects publication. Launch arguments, service mask
and execution budgets stay unchanged.

The application must complete both calls. A blocked write fails the test.
Check the 99-byte revision 4 receipt, the empty draft map and the unchanged
note at thread revision 2. Verify file identity, mode, size, timestamps and
contents across the delayed save, full load, independent read and reopened
WebView checkpoint. Require `stale_draft_restored=false` on a matching run.

## Tradeoffs

A separate mode adds a small guest dispatch path and preserves the older
write-capable experiment. It also prevents the controller from accepting a
rewrite that happens to contain the expected bytes. A scripted client
controls the order of the edits. The live WebView supplies the final save.
Both sides run on Linux with disposable profiles. This test covers an
empty draft after clearing. A conflict with newer text needs its own
fixture and a subsequent fresh edit.

## Verification

Run the [corrected comparison](../../readme.md#verify-that-the-draft-stays-cleared)
on the candidate, the v27 control on the affected application, the upstream
ANPG descriptor checks and `python3 -B -m unittest discover -s tests -v`.
Test a missing or non-boolean replacement flag, a revision 5 checkpoint,
a long second POST, skipped reads, attempted writes and altered replies.

Compare ten launches and 75 exchanges per side. The reference run matches
71 responses byte for byte. The other four use the existing setup and
profile timestamp checks. The cleared 276-byte file must survive the
remaining launches unchanged. The final WebView sends a 316-byte save at
revision 4 and receives the same compact receipt as the delayed save.
