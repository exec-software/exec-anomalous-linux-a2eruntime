# ADR 0011 — Compare relay startup and Goetic pattern searches

## Problem

The settings tests end at Lambda's eight-byte `random.hex` call. They
cannot show whether Antimatter can discover its runtime directory or
validate an endpoint. Using the caller's home directory would also make
the comparison depend on installed tools and preferences.

## Decision

Add `relay` and `relay-reopen` to the signed `a2e.linux.probe.v7` policy.
Keep A2E1, the ordinary edition-read grant, and the existing listener
descriptor with its clock grant. Keep the v6 settings scenarios and
their stop intact. The packager binds the optional search operation to
the SHA-256 digest of a helper built from the matching NIL SDK's
`pattern_engine.cpp`. An image without that operation stops at the first
search. Earlier policies cannot select either relay fixture.

Only the new server modes see virtual `HOME=/home` and
`XDG_RUNTIME_DIR=/runtime`. Both map to held private directories in
the disposable profile. Their identities and metadata join the one-use
restart witness. The VM normalizes rooted paths lexically. Relative
paths cannot fall back to the controller's working directory.

After the 24-byte startup draw and the 16-byte journal draw, require the
migrated store, live locks, final lock queries and a watched listener.
Permit one eight-byte draw. Check the runtime twice, both compiler
candidates and the missing model location, hash the literal guest state
root, then check for missing Goetic preferences. Resolve these checks
relative to held directories. Refuse substitutions and unexpected order.
Record byte counts only for entropy.

Execute the verified helper from a sealed memory file. Each search takes
one packet with four little-endian signed 64-bit fields for the two text
lengths, start and full-match flag, then at most 1024 bytes of text.
The reply is a status and zero or more start/length pairs. The controller
and guest check bounds, including the absent-capture pair `(-1, -1)`.
Copy the result into an owned NIL array before reusing the page. The
receipt omits the text. Limit the fixture to three searches.

## Tradeoffs

The helper needs a C++17 toolchain to build and a process per request.
It preserves SDK byte offsets and diagnostics without linking the SDK
into the freestanding guest. The Linux supervisor remains trusted.
Signing its selected adapter does not isolate arbitrary native code.
This fixture covers an empty profile, one endpoint and an orderly restart.
The guest uses the application's default keyring setting and stops before
the first lookup. Linux disables the keyring and reaches listener polling.
The shared observations end before that divergence. The guest has no
keyring service or HTTP loop in this test.

## Verification

Run `python3 -B -m unittest discover -s tests -v`. In an isolated Next
checkout run `.execute/djinn.an build both` and
`.execute/djinn.an build compare` with the matching SDK. Run
`python3 -B tests/check_patterns.py --sdk "$NIL_SDK" --linux "$PAIR/linux"`
in A2E, with `PAIR` pointing at that build. Compare rooted paths and
the other direct calls with
`python3 -B tests/check_oracle.py --sdk "$NIL_SDK" --linux "$PAIR/linux" --bundle "$PAIR/anomalous"`.
Check
`tests/check_entry_descriptor.sh "$ANOMALOUS_ROOT" "$PAIR/anomalous"`
against the upstream ANPG implementation.

Expect 70 replies on first launch and 59 on restart with the helper.
Check the three vectors `[0]`, `[1, 0, 21, 16, 5]` and `[1, 0, 4]`,
six monotonic samples and the blocked lookup. The restarted guest reads
the same 176 bytes once and publishes nothing. A changed helper must
fail before guest execution.
