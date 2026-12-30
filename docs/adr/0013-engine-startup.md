# ADR 0013 — Run engine discovery with the Linux test environment

## Problem

The v7 relay guest reaches a keyring lookup because Antimatter defaults
to automatic discovery. The Linux control explicitly disables the keyring.
The guest also lacks the control's tool search path. This leaves two
different startup branches after the Goetic URL checks.

## Decision

Sign the additional `engine` and `engine-reopen` server fixtures under
`a2e.linux.probe.v8`. Require v7 relay support and the signed SDK matcher.
Keep issuing v7 without a matcher when its SDK sources are unavailable.
Keep older scenarios and their stopping points. The ordinary grant is
still edition read. The engine fixture uses the signed listener
descriptor and its existing clock grant.

Only the new server mode supplies `ANTIMATTER_KEYRING=off` and
`PATH=/usr/bin:/bin`. Both are constants. No keyring API, process launch
or host environment lookup is added. The freestanding interpreter now
implements the SDK's lexical basename and dirname operations, including
both separator styles and trailing separators.

After three relay searches, verify the second digest of the guest state
root and authorize the engine lookups in application order. Require the
disposable state and home directories, both exclusive locks, migrated
settings and the same runtime directory throughout. Reject any unexpected
vendor tree or preference file. Require both system Beholdd candidates
to be absent. The manifest request must have the exact guest path and
65536-byte limit. The missing vendor directory proves the file absent.
Return the SDK's no-follow open error and omit any byte count or content
digest for this failed read. Inspect Git and gh metadata at fixed paths.
Only a miss permits the corresponding fallback candidate in `/bin`.

## Tradeoffs

This comparison depends on the host's installed command-line tools.
It exercises the clean profile with no Beholdd installation. An installed
engine needs a separate fixture. File inspection stays within the
disposable directories and the explicit system candidates. The profile
cannot authorize arbitrary reads. The same restrictions apply on restart,
where the settings store is read exactly once and never published again.

The production guest still retains decimal literals without implementing
general floating-point conversion. The first blocked call converts the
default audio profile's 30-second duration. Linux proceeds to poll its
listener. The paired desktop still uses a Linux-hosted server.

## Follow-up experiments

On both signed server editions the conversion input was `30`. A separate
interpreter accepting only exact integer-valued decimals reached NILData
`set` in `restore_audio_generation_history`. Adding bounded object updates
to that experiment reached the 4096-call ceiling during movie setup. With
8192 calls available in a diagnostic build, both editions requested
`file.exists` on `/state/movie-generator-binding.json`. The controller
refused the request before any filesystem operation.

Keep these experiments outside v8. The first numeric prototype accepts
malformed Result declarations and exposes a boolean cast difference for
integers other than zero and one. The combined prototype also leaves just
six executable bytes free. Check the SDK's Result layout, mixed numeric
semantics and interpreter size before enabling conversions. Any additional
movie settings lookup needs its own signed fixture and Linux trace.

A separate prototype checked the Result declaration at dispatch and
required zero or one for boolean casts. It agreed with Linux on all 19
schema fixtures. Of 100 numeric cases, 53 returned the same value and
five were refused by both runtimes. Linux returned values in the other
42 cases. That prototype reached NILData on each signed edition and
used 32669 executable bytes without the object update. Its size and
coverage are separate from the movie experiment.

## Verification

Run `python3 -B -m unittest discover -s tests -v`. Build an isolated
Next pair using `.execute/djinn.an build both`, then run
`.execute/djinn.an build compare`. Check both `matches_linux_engine`
fields and the independently observed no-follow open. Run
`python3 -B tests/check_oracle.py --sdk "$NIL_SDK" --linux "$PAIR/linux" --bundle "$PAIR/anomalous"`
to compare path operations on the actual signed edition. The upstream
descriptor check must report engine service mask 6. An older image must
refuse both fixtures before launching a guest. A v8 image must still stop
at the keyring call when the original relay fixture is selected.
