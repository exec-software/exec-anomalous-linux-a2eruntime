# ADR 0028 — Edit a saved Lambda desk and reject a stale save

## Problem

The [first layout comparison](0027-lambda-persistence.md) ends with a
read of version 1. It cannot tell us whether the guest updates an
existing setting, removes the previous file in the right order, or
prevents a delayed writer from overwriting a newer layout. The server
already implements all three decisions in Antimatter's
`surface_preferences.matrix`.

## Decision

Sign the opt-in v20 contract with `--lambda-edit`. Keep the first
WebView launch and its generated desk. Between desktop launches, run
a new server on the same disposable profile. Give it six loopback
requests in order. Fetch the index and the first signed asset, read
the surface and layout, then submit two different names based on
version 1. Change only the sole active view's outer name. Preserve its
generated ID, timestamp, nested lattice and all other bytes. Require
the guest's responses to contain version 2 for ‘Plan’ and JSON null
for ‘Old!’. Reopen the profile in a third server and a second WebView.
Require the entire accepted layout in the response.

The controller supplies the two client requests. The guest runs the
application's normal HTTP parser, dispatch, settings store, conflict
check and cleanup. The client checks the responses on the sockets.
Replaying the exact browser order, edit requests and ports against
three separate Linux servers lets the checker compare every HTTP byte.

Use the existing descriptor and both private locks. The edit worker
pins the original file and store, creates the new blob without replacing
a name, and accepts only the corresponding version-two ADKS1 store.
Advance the recorded file generations only for expected publications.
The content reference still begins with `v1.` because its encoding is
independent of the setting version.

After durable store replacement, admit `file.rooted_stage_removal_open`
only for the preceding blob in the verified directory with the SDK's
900 KiB argument. Retain the signed 3,072-byte actual layout limit.
Return a one-use token. On `file.rooted_stage_unlink_file`, verify both
locks, the previous file, the new blob and the settings publication.
Remove the previous name relative to the directory descriptor and
flush that directory. A failed replacement cannot retire the previous
reference. A failed cleanup prevents handoff to the final desktop.
The stale request can check the held lock and read the in-memory
version. It has no publication or removal step.

## Tradeoffs

A separate server keeps the full WebView session within its existing
execution and memory limits, and tests reacquisition of both locks.
It also makes this a sequential stale-write test. It does not simulate
two simultaneous windows or a pointer gesture. It covers one canonical
fresh desk in an isolated profile. A failed save can leave an
unreferenced file in that temporary directory. No cleanup is available
for arbitrary paths or an existing user's data.

The native host computes the initial state of each POST in the existing
private network record. The interpreter reuses decoded integer type
checks to keep the executable within eight pages. The ANPG grants
and the earlier signed contracts remain unchanged.

## Verification

Run `python3 -B -m unittest discover -s tests -v` and the
[paired edit comparison](../../readme.md#compare-a-layout-edit-and-a-stale-save).
Run the entry descriptor check against the upstream Anomalous codecs.
The suite exercises wrong versions and handles, interrupted settings
replacement, substitution of the prior file, and attempted changes on
the stale turn. The independent checker derives the expected files,
checks the lock and digest sequence, and verifies that neither the
conflict nor the last restart changed the accepted files.

On the reference split SDK build, all 22 initial, 6 edit and 21 restart
responses matched Linux. The saved layout was 1,832 bytes and the
settings store was 332 bytes. Each run generates its own desk identity.
