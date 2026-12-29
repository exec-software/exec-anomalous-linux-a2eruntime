# ADR 0034 — Clear a saved draft once and verify the retry after restart

## Problem

The [v25 test](0033-conversation-draft.md) leaves an unsent draft visible
after restart. It cannot tell us whether the application can remove that
draft without changing the transcript. A second submission could also
replace the same file twice while returning an identical compact receipt.

A separate socket test exposed a timing issue. A WebView can read the
last byte of the conversation and send its checkpoint before the delivery
worker records the read. In that interval the controller refused a valid
save. Delaying the worker after the send reproduced the failure.

## Decision

Add an opt-in v26 comparison selected by `--clear-draft`. Keep the existing
v25 draft save and full load. Insert a new four-client server launch before
the independent history read. Reuse the edit descriptor, operation list,
service mask, lock checks and per-launch limits.

1. After the index and one asset, the scripted client sends the full
   revision 3 snapshot with an empty `drafts` object and the `"receipt"`
   argument. The policy pins both calls, the exact body digest, base and
   thread revisions, mode, member and limits. Only the first call can
   replace the private conversation file. The guest writes 276 bytes
   at mode 0600. The store reaches revision 4. The note, selection,
   pin and thread revision 2 stay unchanged.
2. Retry the identical 316-byte request on the same server. The guest
   must inspect and read the new generation under the application locks.
   Require the same 99-byte receipt and deny another write. Check the
   recorded file identity, timestamps, permissions and contents.
3. A new server must load the full cleared state. The reopened WebView
   displays the note with an empty composer. Its unchanged checkpoint
   uses store revision 4. This request is also 316 bytes, so bind its
   digest separately. The final server has no write permission.
4. Serialize the bounded history body send and the completed-read count
   under the same lock used for checkpoint admission. An immediate save
   can then observe a completed delivery. A failed send leaves the count
   at zero. Reserving a history read alone never enables the checkpoint.

## Tradeoffs

The extra server separates draft creation from removal and lets both
attempts share one application process. The handoff to the WebView still
requires an independent read. The lock can delay other requests for one
small history body, subject to the existing socket timeout. Other guest
responses keep their original transfer path.

The retry has the same contents as the accepted clear. It does not test
a conflicting stale draft. A scripted client performs the edits because
the model-free desktop disables typing. The last save comes from the
WebView. Both sides run on Linux with disposable profiles.

## Verification

Run the [paired clear and retry](../../readme.md#clear-a-draft-and-retry),
the upstream ANPG descriptor checks and
`python3 -B -m unittest discover -s tests -v`. Replay v25 separately and
check that the v26 option refuses it. The tests exercise an incorrect
second receipt, a second publication, a changed thread, restored draft
content in the final save, failed delivery and concurrent checkpoints.

The reference build handles nine launches and 71 HTTP exchanges per side.
67 responses match byte for byte. Four pass the existing profile and setup
timestamp checks. Both clear attempts and the WebView save return the
same compact receipt. Verify that only the first replaces the file.
