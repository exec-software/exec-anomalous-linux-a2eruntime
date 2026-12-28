# ADR 0023 — Serve the renderer from one guest process

## Problem

[Individual asset requests](0022-signed-renderer-assets.md) restart the
server for each dependency. They miss failures that occur when the same
server accepts a new client, reuses its cached setup decision and retains
earlier allocations. The Linux reference can serve the whole page without
restarting.

## Decision

The opt-in v15 policy signs two server scenarios, `session` and
`session-reopen`. A session requests the index and then every direct JS
and CSS reference in the sorted v14 inventory. Admission reconstructs
that inventory from the signed HTML. The launcher projects exactly those
members. Each response must fit its existing index or asset limit. The
combined body limit is 4 MiB across 2–20 clients, including the index.
The other probes keep their original limits and descriptors.

One server accepts distinct connections on a single listener. The guest
checks the next filename against a fixed table in the private controller
page. It requires one snapshot per turn. Only a successful close after
the controller has observed EOF can advance the cursor. The last close
leaves the socket sequence exhausted, so the next wait stops the probe.
No extra application arguments, ANPG calls or host grants are needed.

The first request tests for the seeded setup file. Further requests
within this process use the application's cached decision. The controller
still checks the setup file and profile under lock. On restart it requires
the same member order, setup bytes and migrated settings store.

| Per-server resource | v15 session limit |
| --- | ---: |
| Instructions | 3,276,800 |
| Calls | 51,200 |
| Controller requests | 1,024 |
| Monotonic samples | 1,920 |
| Aggregate cells | 32,768 |
| Text pool | 9 MiB |

The text and aggregate pools grow monotonically. Report their final usage
and check both limits. Keep the existing 64 MiB arena and the shared
asset mapping. The host records clock samples privately and publishes
samples after the first 16 in that mapping once the guest has exited.
This leaves the live filename slots and memory counters intact.

## Tradeoffs

The split SDK needed about 1.25 million instructions on the reference
page. The previous SDK stopped after 11 responses at the initial
1,638,400-instruction limit and needed about 2.61 million to finish.
The larger ceiling applies only to this session. A larger edition can
still fail the arena check. There is no unbounded server loop or garbage
collection. The session uses a fixed order and one client at a time.

The separate WebView check captures the verified response bodies in
memory. After the server exits, the signed guest desktop requests those
bodies from the setup-only controller. The controller supplies its own
HTTP headers and answers only `setup:get`. It never fills a missing
resource from the bundle. This isolates page loading from browser
concurrency, dynamic dependencies and the remaining bridge operations.

## Verification

Run the offline suite and follow [Compare a renderer session](../../readme.md#compare-a-renderer-session).
Run the upstream descriptor check and the independent Reliquary verifier
as well. Test truncated or reordered sequences, missing per-turn reads,
stale peers, excessive budgets and a changed setup file.

Both SDK builds matched Linux for 18 complete responses on first launch
and 18 on restart. Each pass carried 3,784,261 body bytes and 3,792,600
bytes including headers. The guest desktop reached ready and exited 0
with all 18 captured bodies on both builds, with the Linux NIL interpreter
absent. WebView also requested a CSS-linked TrueType font outside the
session. The controller refused that request. Direct WebView connections
to the guest server, bridge traffic and workspace persistence remain open.
