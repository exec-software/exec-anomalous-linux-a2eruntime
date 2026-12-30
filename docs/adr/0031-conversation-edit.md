# ADR 0031 — Keep the accepted message across a stale save and restart

## Problem

The [v22 comparison](0030-conversation-restart.md) creates a pinned
thread with no messages. It exercises creation and read-back but cannot
show whether the application reconciles concurrent edits. On Linux,
Antimatter replies with HTTP 200 to both an accepted save and a stale
one. Checking only the status or the final sidebar title would miss an
overwritten message or a redundant publication.

## Decision

Add an opt-in v23 policy, `--conversation-edit`. Preserve the v22 setup,
desk and revision 1 publication. Insert one new guest server between
the initial conversation save and the read-back. Run the same seven
launches against the matching Linux build. Use a single disposable
profile on each side.

The new server recovers the private 205-byte snapshot under the server
lock before listening. After loading the index and first signed asset,
a scripted loopback client makes two `conversations:save` requests.
Both start from store revision 1 and thread revision 1. Each includes
one user message in the existing pinned thread. Omit the active
selection, pins and drafts from both patches so the application must
preserve them.

1. The first request stores “Keep this note after restart.” The guest
   must inspect and read revision 1, then replace the file exactly once
   with the expected 276 bytes. Both revisions advance to 2.
2. The second request proposes “Replace this with a stale note.” The
   guest must read revision 2. The reply must contain the accepted note
   and match the first response byte for byte. No write is permitted.
3. A fresh server must read the accepted generation under new locks.
   The final WebView requests the verified `conversations:load` reply
   through the controller. The file and both reply digests must agree
   with the accepted snapshot.

The two POST slots have separate read and write transitions in the
interpreter and the controller. Check both application locks, the
private file and its generation before replacement. Stage and flush the
bytes, recheck the original descriptor and visible name, atomically
replace the file and flush its parent. Retain the new generation through
the stale call and both later launches. The independent Linux replay
also checks file identity, permissions, contents and timestamps around
the stale call. Keep the signed operation list, ANPG mask, per-launch
execution budgets and transfer ceilings from v22.

## Interpreter and WebView changes

The bridge object, arguments, patch, threads, thread, messages and
message place each scalar message field at JSON depth seven. Select
that depth only in the private history edit mode. All other NILData
requests retain depth six. Keep the input, output, member and node
limits. A compiler stack-usage report on the reference GCC build
measured a 320-byte frame for the recursive value parser.

Matrix chooses an inferred `Option.Some` holding the previous thread
or `Option.None`. Check the inferred constructor and its payload
against the typed Option method before testing or unwrapping it. Reject
a different payload, an empty type, a mismatched Result constructor
and an unwrap of None. Share the array index checks for loads and
stores and group frequently accessed VM fields together. The reference
build occupies 32,692 of the existing 32,768 executable bytes.

An HTTP refusal sometimes lost its response body when a rejected
Origin header arrived before the request body. Finish the reply with a
write-side shutdown and discard at most one bounded trailing read. No
refused request reaches the application. Test this with a real socket.

## Tradeoffs

The extra server isolates the two competing writes without raising any
execution budget. The test exercises an application storage edit on a
disposable thread. It does not submit a prompt to a model, grant the
renderer write access, or test arbitrary simultaneous writers. The
scripted saves run sequentially with the same base revision. A normal
desktop can also create an incidental blank chat during the wizard.
The comparison makes no assumption about that extra row.

## Verification

Run the [paired edit test](../../readme.md#compare-a-saved-message-and-a-stale-edit),
`python3 -B -m unittest discover -s tests -v` and the upstream ANPG
descriptor checks. Verify the older v22 image separately with
`--conversation-restart` and check that `--conversation-edit` refuses it.

The reference edit, stale save and load replies are each 604 HTTP
bytes. The accepted file has mode 0600 and SHA-256
`5fc159b3c629afbab11a3b1cffeeaccec473d56c28eddcbea5de7b242f3bf7db`.
Of 62 responses, 58 must match byte for byte. Only the four profile
and setup responses use the verified timestamp substitutions from v21.
