# ADR 0024 — Connect the guest WebView to the guest server

## Problem

The [v15 desktop replay](0023-renderer-session.md) starts after its
server exits. It supplies controller-generated HTTP headers and cannot
test what happens when WebView loads several modules at once. It also
omits a TrueType font requested through the page's CSS. The Linux
reference serves all of these requests from one process.

## Decision

Opt in with `--live-renderer`. The v16 policy retains the earlier tests
and adds one fresh `desktop live` run. Verify the script and stylesheet
inventory against the signed HTML. Add only literal hashed TrueType
references in those stylesheets. Reconstruct the list on admission and
check the signed limits, including the index, 20 clients and 4 MiB total
body bytes. The launcher projects only this inventory and the two guest
editions. Both roles share one private loopback namespace. Each has its
own ANPG descriptor and controller channel.

Start the server first. Once it waits on the watched listener, start
WebView on that address. Parse one bounded HTTP request per connection.
Require the index first, then queue each signed resource at most once.
The controller can accept concurrent sockets while the guest processes
one client at a time. Give the guest a canonical GET with the requested
path, original listener port and connection close. Omit browser headers
such as cookies. Validate the guest response before sending it on the
original browser socket. Record the complete response digest, body
digest and order of delivery. Never substitute a bundled body on failure.

The host copies the sorted filename table and count into private memory
before launch. At `net.received` the interpreter binds one unused slot to
the turn. The state grant checks the same single-use inventory and the
pinned setup file. The guest still has to request the matching snapshot
and close the current peer before the next turn. After every signed file
has been served, the server stops at the next `net.wait`. The v15 fixed
order, session budgets, 64 MiB arena and ANPG grants stay unchanged.

## Tradeoffs

This checks live static HTTP, including the application's own response
headers. It exercises neither arbitrary browser headers nor parallel
dispatch inside the guest. The SDK sees a serialized sequence of
ready peers. A missing dependency, skipped font or duplicate delivery
cannot count as a complete run. Other requests are refused and counted.

The controller allows only a same-origin `setup:get` with no arguments.
It obtains the default from the signed server edition and checks it
against the setup bytes seeded in the disposable profile. This route
does not exercise the server's bridge dispatcher. The desktop's page
check reports `ready` after reading setup. The first-run About you form
also needs `user:get` and displays a settings error without it. Full
workspace and event handling still require the hosted workflow.

## Verification

Run the offline suite, the [live comparison](../../readme.md#compare-a-live-guest-desktop-and-server)
and the upstream descriptor checks. The comparison relocates a minimal
guest bundle onto a private display, verifies overlapping guest clocks,
checks every desktop event through close and repeats the observed GETs
against one fresh Linux server. Compare complete responses, signed
snapshot identities and the migrated store. Test early cancellation,
stale or repeated slots, incomplete delivery, unexpected paths, changed
replies, altered counters and the older session order.

Both the prior and split SDK pairs matched Linux on 19 complete replies
with 3,878,553 body bytes and 3,887,335 bytes including headers. Each
WebView loaded the 94,292-byte font, read setup and exited 0. On the
reviewed split SDK run the controller handled three setup reads and
refused 17 other requests, including the event stream.
