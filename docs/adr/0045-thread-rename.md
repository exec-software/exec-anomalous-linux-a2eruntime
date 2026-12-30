# ADR 0045 — Verify a UTF-8 thread rename after a draft edit

## Problem

The [v33 draft](0044-unicode-escapes.md) advances the store while
the thread stays at revision 2. Its compact receipt has an ASCII
title. We also need to verify that the guest can change the title,
report a new thread revision and preserve the unsent draft.

## Decision

Opt in with `--thread-rename` on the packager and the paired checker.
Bind the extra `history_rename` launch to `a2e.linux.probe.v34`.
Keep the v33 escaped edit and both delayed saves. After the fresh
draft reaches store revision 5, reopen the same private state under
new locks. Use the existing four-client history edit session to fetch
the index and script, save once in receipt mode and load once.

Change only the title of `desk-1` from `A2E notebook` to `Café 東京 📝`.
Preserve the selected thread, creation time, thread pin, note, empty
message bookmarks and exact multiline draft. Require one replacement
of the private file, an independent read and a browser checkpoint.

| Evidence | Bytes | Store | Thread |
| --- | ---: | ---: | ---: |
| Scripted save request | 405 | 5 | 2 |
| Compact reply to either save | 104 | 6 | 3 |
| Private document | 369 | 6 | 3 |
| Full load from either reader | 390 | 6 | 3 |
| Reopened WebView request | 405 | 6 | 3 |

Bind separate request digests even though the two lengths match.
Check the raw UTF-8 receipt and the exact stored bytes. The checkpoint
must leave the last publication unchanged.

## Tradeoffs

The extra server costs one launch on each side. It makes the
transition from a draft edit to a thread edit observable without
altering v33 or extending the guest ABI. Existing limits, host grants
and guest code stay fixed. The scripted rename tests the application
bridge. The Linux WebView supplies the final save. Typing and rename
gestures remain outside this test.

## Verification

Run the [v34 paired comparison](../../readme.md#verify-a-thread-rename),
the offline suite and the upstream descriptor checks. Expect 83 HTTP
exchanges across 12 launches per side with the reference renderer.
Check both revision numbers, the retained draft, the new title and
the final file identity. Reject a v33 checkpoint, a changed title,
an extra replacement or a different wire encoding. Replay v33 under
its original policy and refuse a rename inserted into that policy.
