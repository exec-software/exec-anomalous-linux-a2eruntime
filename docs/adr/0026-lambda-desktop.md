# ADR 0026 — Select the Lambda desktop through the guest server

## Problem

The [first-run profile](0025-first-run-profile.md) lets the setup form
load, but WebView falls back to the classic desktop. A fresh Linux start
selects Lambda through two same-origin requests. The first chooses the
surface and the second opens the initial layout. Replaying constants in
the controller would skip the application's HTTP parser, bridge dispatch
and locked settings reads.

## Decision

Opt in with `--lambda-desktop`. The signed v18 live policy adds exactly
two guest POSTs to `/api/bridge`. Accept `surface:get` followed by
`surface:open-layout`, each once, with an empty argument list. Keep
the existing setup and user reads on the v17 controller. Require the
index before either POST and let WebView interleave the remaining files.
Pass only canonical requests with the actual listener port to the guest.
Limit the guest POST request to 256 bytes and the complete reply to
1,024 bytes. Check status, JSON content type, framing and the expected
fresh body before sending the guest's bytes to the requesting browser.
The expected bodies are used only for validation.

Keep the signed static table at up to 20 entries including the index.
Derive two separate one-use slots after those entries in the private
host configuration. A static turn still needs a snapshot before sending.
A POST must have the bridge method and path and cannot take a snapshot.
Both turn types require the normal accept, receive, send and close
sequence. The Linux controller binds each POST to its exact settings lock
query and absent file check. Recheck that `user.json`,
`desktop-surface.json` and `lambda-layout.json` are absent under the
pinned state directory at completion. The existing startup migration
is unchanged. No additional write operation is allowed.

The application dispatcher contains 9,459 instructions. Allow at most
10,240 decoded instructions per frame in the Lambda server mode only.
Keep 8,192 everywhere else, the shared 16,384-instruction pool, the
execution budgets and the ANPG grants. The shared pool still bounds
nested calls. There is no new ANPG field or host service.

## Tradeoffs

The result covers a fresh desktop with no saved layout. Antimatter
returns `"lambda"` and a version-zero layout with empty values.
The renderer may immediately call `surface:commit-layout`. That write
is refused and can produce a visible save error. Event streaming, window
state, existing profiles and user edits remain outside this probe.
Desktop readiness alone does not prove any of these operations worked.

## Verification

Run the offline suite and the [Lambda comparison](../../readme.md#compare-the-lambda-desktop).
Check a v16 and a v17 pair with their own contracts and confirm that
neither satisfies `--lambda-desktop`. Check the upstream launch descriptors,
both per-frame boundaries and the aggregate decoder bound.

The independent comparison runs the guest without the Linux NIL
interpreter, then uses a fresh Linux server on the same port to replay
the observed order. Compare all response bytes, including headers,
both controller defaults and the migrated store. Require both absence
checks with the original lock token, the expected final wait and a
clean desktop exit. On the reviewed application the guest served 19
files and two POSTs in 42 waits. The two JSON replies were 335 and 352
bytes including headers. Capture the actual windows separately to check
the selected desktop and any visible refusals.
