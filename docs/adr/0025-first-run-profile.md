# ADR 0025 — Read the fresh user profile during live desktop startup

## Problem

The [v16 desktop probe](0024-live-renderer.md) answers `setup:get` and
WebView reports `ready`. The first wizard page also requests `user:get`.
When that request is refused, the application shows a settings error
instead of the three editable fields. The earlier server's profile
default is a global constant. Calling the normal profile reader would
require initialized globals and state access.

## Decision

Use `--first-run-profile` to opt into v17. Require a server edition
that exposes `antimatter__preferences__default_profile` as a pure,
zero-argument function. The compatible application also uses this
function for the missing-file fallback. Before publishing the bundle,
invoke the function on the signed, admitted image. Require exactly the
empty name, pronouns and about fields and an integer zero timestamp.
A missing function or malformed result fails packaging.

Retain the same `desktop live` entry point, static inventory and budgets.
The signed live policy allows two same-origin JSON reads with no
arguments. At launch invoke both defaults on the same signed server
edition using only its ordinary edition-read descriptor. The controller
wraps the results in the expected bridge envelopes. It records completed
reads, byte counts and body digests. Require a successful delivery of
each result. Reject extra arguments, duplicate fields, other commands
and attempts to publish data.

The guest server still receives its disposable setup file. The state
grant checks for the absence of `user.json` when preparing that fixture,
during the renderer sequence and before reporting completion under lock.
Any existing directory entry, including a dangling symlink, invalidates
the result. No user profile is read or written. V16 retains its original
setup-only contract.

## Tradeoffs

This covers the application's actual defaults and the first-run form.
The controller still routes both reads. It does not run the guest
bridge dispatcher, initialize a new setup file through guest code,
support existing profiles or enable edits. The surrounding desktop can
show its fallback layout because surface, workspace and event requests
remain unavailable. The application's own readiness check still tests
only setup. A captured frame provides additional evidence of the form.

## Verification

Run the offline suite, the [first-run comparison](../../readme.md#compare-the-first-run-wizard),
the independent Reliquary check and the upstream descriptor round trips.
The two pure calls use service mask 2. An unrecognized probe version
must fail the descriptor test instead of skipping its probe captures.
Check a v16 image without the accessor and confirm a v17 package request
leaves the destination absent.

The comparison stages the minimal guest, checks both defaults with
independent direct calls, and starts the Linux control with neither
setup nor user state. It verifies all static replies and compares both
actual guest-controller body hashes with Linux POST replies. It also
checks the final setup content and absence of a user file.

On the tested pair, WebView requested setup three times and the profile
twice. The 414-byte setup and 71-byte profile replies matched Linux.
All 19 static responses still matched, and 15 other requests were refused.
The three form fields appeared on both private displays. In two
1200 × 800 captures, the 648 × 537 rectangle at (276, 132) inside the
dialog matched pixel for pixel. This observation is specific to the
tested display and fonts. The backgrounds differed.
