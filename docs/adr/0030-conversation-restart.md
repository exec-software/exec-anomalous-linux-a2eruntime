# ADR 0030 — Restore a pinned conversation after setup

## Problem

The [setup comparison](0029-setup-completion.md) proves that a profile
survives a restart. An empty row in the sidebar gives no evidence that
the application saved or loaded a conversation. The renderer can create
a blank row locally and can discard an empty thread when it restores
the list. The server also reads existing conversation data during
startup, before it opens a listening socket.

## Decision

Add a separate signed v22 policy, `--conversation-restart`. Preserve
the first three v21 launches. Run two more guest servers on the same
disposable profile before reopening the desktop. Require each short
server to serve the index and first signed asset before any POST.

1. The first extra server must answer `conversations:load` with the
   empty revision-zero snapshot. A scripted loopback client then
   submits `conversations:save` with one pinned thread, `desk-1`,
   titled **A2E notebook**. The pin keeps a thread with no messages
   visible. The guest assigns revision 1 to the snapshot and the thread.
2. Validate the actual publication before acknowledging the save.
   Permit one no-replace durable write of the expected compact JSON to
   the private profile. Check both application locks, stage the data
   exclusively, flush the data and directory and retain the published
   file's generation. Require the HTTP result to match those bytes.
3. On both subsequent launches, allow the application's interrupted-turn
   recovery to inspect and read that same private file once under the
   server lock before listen. Check the parent, lock and file generation
   at each step. Only the short read server can read the file again for
   `conversations:load`, with both locks held. The guest requests the
   SDK limit of 32,505,856 bytes. The controller and guest transfer at
   most 768 bytes. The signed HTTP request and response ceilings are
   1,024 bytes each for conversation calls.
4. Hand the verified load response body to the reopened desktop.
   Permit one same-origin read by the real WebView. Bind its digest to
   the reply, require the same on-disk record and refuse renderer writes.
   The smoke desktop does not register a normal window. After the ready
   script completes, pump the existing provider for ten seconds so the
   renderer can finish its eight-second registration wait and request
   history. Keep the signed script, desktop operations, ANPG service mask
   and execution budgets unchanged.

The independent checker replays all six server launches on the matching
Linux ELF. It verifies lock ownership, private file bytes and identity,
HTTP request order and full response bytes. Only the four v21 responses
that contain validated profile or setup timestamps need normalization.
All three conversation exchanges must match exactly.

## Interpreter choices

The Matrix save path uses NILData `has`, `text`, `erase_key` and
`set_fields`. Validate complete objects, keep decoded keys sorted,
reject duplicate names in each input and let an update replace an
original member once. Share the parser's existing node and depth limits
and its 16-field limit. Preserve the supported ASCII key subset.

Implement the observed `i64` form of `TO_STRING` and the SDK byte
semantics of `text.index_of_literal_from`, including clamped offsets
and embedded zero bytes. Refuse searches beyond 64 Mi byte comparisons
per call. Decode intrinsic signatures from a table and disable four
additional GCC optimization passes that increase this build's linked
size. The measured interpreter occupies 32,745 of 32,768 executable
bytes. Keep the eight-page ceiling and separate read-only pool. A
different toolchain can exceed that ceiling and fail the build.

## Tradeoffs

The scripted save tests the application handler, its storage operations
and the subsequent renderer read. It does not exercise typing, sending
messages, renderer autosave, editing an existing thread or importing a
real profile. The initial desktop and later scripted servers share the
same guest state. The controller forwards the checked response from the
short read server, so the final WebView can only read one snapshot.
The extra processes isolate each budget and the wait adds ten seconds
to this comparison. The test makes no claim about incidental blank rows
in a normal desktop session.

## Verification

Run `python3 -B -m unittest discover -s tests -v`, the upstream entry
descriptor round trips and the
[paired conversation comparison](../../readme.md#compare-a-pinned-conversation-after-restart).
Recheck a separately signed v21 bundle with `--setup-completion` and
confirm the v22 checker refuses it. Tests cover changed policies, wrong
slots, reordered reads, duplicate or concurrent bridge requests, file
replacement, missing recovery, altered JSON and mismatched receipts.

The split SDK reference produced 58 HTTP responses, 54 byte-identical
and four timestamp-checked. The private 205-byte conversation file had
SHA-256 `8e7d9913d132f9c7f1366261cf2a9abe15f69652dd8415bceb5a0e3ba95bcf1d`.
Both guest WebViews reached ready and exited with zero. All six guest
servers stopped at the next listener wait.
