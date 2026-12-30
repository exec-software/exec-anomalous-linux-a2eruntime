# ADR 0046 — Replay the checkpoint from before a thread rename

## Problem

The [v34 comparison](0045-thread-rename.md) verifies a rename followed
by a checkpoint based on the latest document. A delayed client can still
hold the previous title and both previous revisions. A correct reply
alone cannot show whether the application briefly replaced the file or
lost the draft before restoring it.

## Decision

Select `--stale-rename` on the packager and paired checker to sign and
require `a2e.linux.probe.v35`. Keep the v34 rename intact. Add a separate
`history_rename_replay` launch between the rename and the independent
reader. Fetch the index and the same script, post the exact v33 browser
checkpoint, then load the document.

| Turn | Request bytes | Store / thread sent | Store / thread returned | Replacements |
| --- | ---: | --- | --- | ---: |
| Rename | 405 | 5 / 2 | 6 / 3 | 1 |
| Delayed checkpoint | 400 | 5 / 2 | 6 / 3 | 0 |
| Reopened WebView checkpoint | 405 | 6 / 3 | 6 / 3 | 0 |

The delayed request contains `A2E notebook`. Require the same 104-byte
receipt for `Café 東京 📝` on all three turns. The replay must read the
369-byte published document during recovery and before each response.
Match the 390-byte load against the independent reader. Retain the
selection, note, thread pin, multiline draft and file identity through
the final checkpoint.

## Tradeoffs

One extra server per side isolates the delayed writer from the process
that accepted the rename. Reuse the existing four-client read-only
history replay mode and withhold the write operation. An attempted
replacement stops the guest even if the bytes would be identical.
The Linux control observes the real application on a disposable profile.
The replay is scripted and the last checkpoint comes from a Linux WebView.
This single-thread case does not establish how stale selection or ordering
should work with multiple threads.

## Verification

Run the [paired check](../../readme.md#verify-a-delayed-save-after-the-rename),
the offline tests and the upstream descriptor round trip. The reference
renderer produces 87 exchanges over 13 launches per side. Verify that the
rename and replay use their respective edit and replay descriptors.
Reject a changed request, a stale reply, a skipped read, an extra write
or a substituted file. Cross the v34 and v35 selectors and confirm that
each refuses the other profile. Repeat v34 with its original policy.
