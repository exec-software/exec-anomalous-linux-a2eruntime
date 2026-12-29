# ADR 0032 — Let the reopened WebView checkpoint an unchanged conversation

## Problem

The [v23 test](0031-conversation-edit.md) saves a message through a scripted
client. The reopened WebView can load it but gets a refusal when it tries
to save its own snapshot. Replaying the scripted edit would miss the
renderer’s second argument, `"receipt"`. That argument selects a separate
Matrix branch which returns thread metadata without the transcript.

On a disposable Linux profile, Antimatter accepted the renderer’s 316-byte
request at revision 2 and returned a 99-byte body. Sending it again gave the
same result. Neither request replaced the file or changed its timestamps.
The renderer can schedule multiple saves during startup.

## Decision

Add an opt-in v24 policy selected by `--renderer-checkpoint`. Keep the v23
setup, message edit, stale request and independent read-back. Permit exactly
one additional POST during the final WebView launch. Give that server one
more client and two more waits. Keep the original instruction, call, clock,
transfer and service limits, operation list and ANPG mask.

1. Bind the request and reply body digests, mode, revision, count and size
   limits in the signed policy. Check the request against the exact bytes
   for the previously verified revision. Require a same-origin request on
   the reopened listener, delivery of the stored conversation and completion
   of the layout read. Reserve the slot under the renderer lock. Refuse
   duplicates, reordered JSON, different drafts, extra fields and stale edits.
2. Forward the **actual** request body with the canonical loopback headers
   to the same guest server that served the renderer. The host starts its
   private checkpoint mode with three ordered POST slots. Only the last
   permits the longer conversation request. Static assets can still arrive
   between or after those calls.
3. Require recovery under the server lock and a separate inspection and
   read of the private conversation under both application locks. Reuse the
   seven-level parser needed for the message in v23. The final server
   has no write operation. Require identical file evidence and revision 2.
4. Before sending bytes to the original WebView socket, check the guest’s
   HTTP status, content type, length and exact body. Record the guest
   response digest at delivery. The expected body is never served as a
   substitute. The independent Linux reference replays the request on
   the same port, checks the raw response and verifies both locks, file
   identity, contents, permissions, modification time and change time.

## Tradeoffs

One slot covers an actual renderer autosave without depending on how many
times the WebView schedules it. Subsequent saves still get HTTP 403. The
comparison is deliberately sensitive to changes in the renderer’s wire
format. It covers an unchanged snapshot, so it cannot establish persistence
of a new draft, arbitrary renderer edits, message generation or concurrent
writers. It uses a disposable profile on Linux. It does not boot Anomalous.

The reference x86-64 build uses 32,724 of the existing 32,768 executable
bytes. Future interpreter work has little space left in this region.

## Verification

Run the [paired renderer checkpoint](../../readme.md#compare-a-webview-autosave),
the upstream ANPG descriptor checks and
`python3 -B -m unittest discover -s tests -v`. Replay v23 separately and
verify the v24 option refuses it. The socket tests race duplicate requests,
alter the checkpoint and check that a wrong guest receipt never reaches the
browser.

The reference comparison covers seven launches and 63 guest HTTP exchanges.
59 responses must match byte for byte, including the 405-byte HTTP checkpoint
response. Four profile and setup replies retain their verified timestamp
substitutions. The renderer’s receipt contains the revision, thread ID,
thread revision and title. The 276-byte conversation stays at revision 2.
