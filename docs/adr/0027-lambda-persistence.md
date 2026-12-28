# ADR 0027 — Save the first Lambda layout and reopen it in a new guest

## Problem

The [v18 Lambda desktop](0026-lambda-desktop.md) opens over the right
surface, then shows a save error. WebView sends a version-zero
`surface:commit-layout` with a generated view ID and timestamp. A fixed
fixture would miss this request. The reference application publishes a
private JSON file before it replaces the settings store with a reference
to that file. We need to exercise both publications, then prove that a
new application process can restore the same layout.

## Decision

Opt into v19 with `--lambda-layout`. Keep the `desktop live` entry point.
Run two desktop and server pairs in sequence in one private network
namespace. Each role gets a fresh process and ANPG descriptor. Close
both processes, the sockets and the profile locks between launches.

On the first launch, require one commit after the existing surface and
layout reads. Accept one string field named `antimatter.lambda.views`
and integer version zero. Strip unrelated browser headers and reconstruct
the same-origin POST. Limit the canonical request to 4,096 bytes and
the compact JSON object to 3,072 bytes. The original static inventory
and both earlier POST limits still apply.

The application reads the two arguments with NILData's bounded
`optional_at`. Extend the guest's existing array parser to retain just
the selected encoded item, validating the entire array. Preserve the SDK
distinction between JSON null, an absent element and a negative index.
Keep the existing parser, instruction, allocation and call budgets.
Compute the profile limits once in the private native host mapping.
Reuse the existing asset transfer area for longer messages. No increase
to the eight-page executable window or change to ANPG is needed.

Under both existing locks, check the guest's blob digest, scoped name
and missing-file result against the browser input. Allow one
`file.create_verified_rooted_file` under the pinned Dimension directory.
Publish through a flushed private staging file without replacing a name.
Check the guest's full two-row ADKS1 encoding, its checksum and the old
store before allowing the existing durable replacement operation.
Require the committed version-one response and verify both files before
handoff. A failed store publication can leave an unreferenced blob in
the disposable directory. It cannot qualify as a successful save.

On restart, reopen by name and verify the recorded generations. Read
the store under newly acquired locks. Permit only the versioned layout
snapshot through `file.read_verified_rooted_snapshot_with_permissions`.
Check the application's 900 KiB read argument and enforce the smaller
signed blob bound. Verify mode 0600 and return the actual file bytes,
digest and modification time. The guest must produce the full version-one
reply within 4,096 bytes. The controller compares it with the first
submission before releasing the response to WebView. The second server
can neither commit a layout nor republish the store.

## Tradeoffs

This exercises the real initial layout with a generated ID. The fixture
supports one small, fresh desk and one restart. It does not grant arbitrary
storage, later edits, deletion, conflict retries, additional layout fields
or access to an existing user profile. The temporary profile is removed
after the comparison. Setup and user reads retain the v17 controller.
Other bridge requests can still be refused.

## Verification

Run the offline suite and the [save and reopen comparison](../../readme.md#compare-the-first-layout-save-and-restart).
Use the matching split SDK and both signed application editions. The
independent checker replays each browser's order and port on Linux,
including the exact submitted layout. It derives the expected file
name and store independently, checks all HTTP bytes and verifies stable
files across the Linux restart. Compare the guest's locked operations,
settings, directory identity, snapshot, response and process results.
Do not require equal IDs, timestamps or asset order across separate runs.

On the reference pair, 22 exchanges on first launch and 21 on restart
matched Linux. The application stored 1,832 bytes of layout data and
replaced the 176-byte migration store with a 332-byte store. Both
WebViews loaded without the v18 layout-save notice. The launch descriptor
checks cover both new native modes and the earlier activation flags.
