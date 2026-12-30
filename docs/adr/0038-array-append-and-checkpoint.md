# ADR 0038 — Append a NILData item and carry its exact WebView checkpoint

## Problem

After saving an unsent draft, a message bookmark adds a six-field object
to the conversation's `pinned` array. The Antimatter application calls
the standard library's bounded JSON `append` to construct that list. In
a separate signed experiment the guest stopped at `nildata.request` with
status 15. Both Linux launchers were able to save the same bookmark.

Implementing append exposed a second discrepancy. The reopened WebView
sent a 516-byte save. The signed checkpoint contract allows 1,024 bytes,
but the browser reader applied its ordinary 512-byte bridge limit before
checking the expected save.

## Decision

Implement `append` and `bounded_json:<bytes>:append` in the freestanding
NILData subset. Parse the source completely and require an array. Replace
its canonical closing bracket with a separator if needed, one parsed
child and the final bracket. Appending an array adds one nested array.
Both inputs share the node counter and output arena. The new item starts
at depth one. Keep the SDK's wrong-shape reply, existing caller budget
diagnostics and guest refusals for unsupported or malformed input.

On the GCC VM build disable inlining of small functions. On the reference
compiler this reduces executable code from 32,889 to 32,744 bytes. Keep
the eight executable pages, two read-only pages and existing linker
checks. The delivery loader and Linux host keep their compiler settings.

Pass the expected checkpoint bytes from the verified conversation
read-back into the browser reader. For a permitted save, the reader
may receive up to the length of that expected request, capped at 1,024
bytes. It only forwards the exact bytes on the save channel. Keep the
ordinary 512-byte limit for other calls and the separate initial layout
limit. The live listener still checks the complete body, prior deliveries
and one-use reservation under its lock.

## Tradeoffs

This keeps append inside the existing ASCII JSON subset. Re-encoding
large arrays costs a traversal per call and the executable margin depends
on the compiler. The reader and listener each compare a short request.
This makes the accepted wire format explicit at both stages.

The [v28 comparison](0036-preserve-clear.md) still tests a cleared draft.
It has no authority to add a message pin. The bookmark experiment used
its own signed fixture and application candidate. No new public profile,
file access or guest service is introduced here.

## Verification

Run the following checks and the full offline suite.

```sh
PYTHONPATH=tests python3 -B -m unittest test_nil_data test_probe_renderer test_probe_live \
  test_catalog_gate.CatalogGateTests.test_interpreter_fits_separate_executable_and_read_only_regions
```

Check both append variants with nested values, reordered keys, escapes,
wrong shapes, trailing input, exact buffer sizes and shared depth and
node limits. Verify that a split request of 516 or 1,024 bytes is accepted
only for its exact checkpoint. An altered request, a missing history,
an ordinary oversized bridge call or a 1,025-byte save must fail.

Repeat the [standard v28 comparison](../../readme.md#verify-that-the-draft-stays-cleared).
For the separate bookmark experiment, compare the revision 3 save with
and without a pin. After the initial publication the delayed request,
read-only replay, new process and WebView checkpoint must retain the same
476-byte file, store revision 4 and thread revision 2.
