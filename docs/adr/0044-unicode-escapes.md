# ADR 0044 — Decode Unicode escapes in the guest JSON reader

## Problem

The [v32 guest](0043-multiline-draft.md) accepts a multiline UTF-8
draft. An ASCII-only JSON encoder can represent the same text with
Unicode escapes. That request reached `history_fresh` on Linux but
stopped at `nildata.request` on A2E. A browser checkpoint containing
raw UTF-8 cannot exercise this input path.

## Decision

Decode each four-digit JSON escape as one UTF-16 code unit in the
freestanding NILData reader. Accept upper- and lowercase hex digits.
A high surrogate must be followed immediately by another escape
containing a low surrogate. Combine the pair into a single scalar.
Reject lone, reversed or interrupted surrogates and malformed hex.
Keep the existing refusal of U+0000.

Emit the shortest UTF-8 encoding of each non-ASCII scalar in both
decoded text and canonical JSON. Route ASCII through the existing
quote and control handling. Continue validating literal UTF-8. Do
not normalize the text. Decode member names before comparing them,
including for duplicate detection, lookup and field replacement.
Apply the caller's input limit to the original bytes and bound every
output byte separately.

Add an opt-in signed `--unicode-escapes` profile. Keep the v32
application, draft, limits and grants. Only the schema and the fresh
request digest differ in the signed policy. The v33 client supplies
this exact JSON string as the edited text.

```json
"Caf\u00e9 \u6771\u4eac \ud83d\udcdd\nSave \"cafe\u0301\" in C:\\notes"
```

| Boundary | v32 bytes | v33 bytes | Expected result |
| --- | ---: | ---: | --- |
| Scripted edit at revision 4 | 400 | 422 | Save once and advance to revision 5 |
| Saved document | 364 | 364 | Preserve the original 43 UTF-8 bytes of text |
| Full load | 385 | 385 | Match the store on the editing server and an independent reader |
| Reopened WebView save | 400 | 400 | Submit raw UTF-8 at revision 5 without another write |

Both profiles still require two delayed saves to leave the preceding
344-byte revision 4 document unchanged. Keep the note and thread pin
at thread revision 2. The browser must supply its own checkpoint.

## Tradeoffs

The first decoder build exceeded the eight-page executable window
by 137 bytes. Move fixed byte-pattern escapes and scalar payload type
names to read-only lookup tables. Keep character classes, numeric
escapes, aliases, arrays and structured types on their existing paths.
The reference build now uses 32,744 of 32,768 executable bytes and
7,697 of 8,192 read-only bytes. Verify the linked sizes on each
toolchain. Neither memory window grows.

NILData accepts multiple JSON spellings. The signed test deliberately
binds a single spelling on each side of the restart. A semantically
equivalent substitution must fail the comparison. The edit is
scripted and the renderer is a Linux WebView.

## Verification

Run the [v33 paired comparison](../../readme.md#verify-json-unicode-escapes),
the offline suite and the upstream descriptor checks. Confirm 79 HTTP
exchanges over 11 launches per side on the reference application.
Substitute the v32 guest binary in a disposable copy of the same v33
deployment to reproduce the original stop. Recheck the v32 recording
with its original schema and refuse crossed request digests.

Exercise mixed raw and escaped input, every UTF-8 width, paired
surrogate boundaries, escaped member aliases, duplicate keys,
truncation, invalid sequences in skipped fields and insufficient
output capacity. Compare the supported scalar range with the SDK
and check fixed escape and scalar type dispatch against v32.
