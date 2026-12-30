# ADR 0043 — Preserve multiline UTF-8 drafts across a restart

## Problem

The [v31 comparison](0042-draft-revisions.md) uses plain ASCII. A draft
containing an accent, Japanese text and an emoji worked in Antimatter's
Linux release. The signed guest stopped in `nildata.request` at
`history_fresh` because the freestanding JSON reader rejected high
bytes. The save receipt omits the text, so a matching receipt alone
would also miss normalization, escaping or truncation.

## Decision

Keep v31 intact. Sign `--multiline-draft` as a separate v32 profile.
Retain both delayed saves, the read-only replay at revision 4, the note
and thread revision 2. Change only the fresh text and the two request
digests that depend on it. The following block shows the literal text.
There is one line feed and no trailing newline.

```text
Café 東京 📝
Save "café" in C:\notes
```

The first accent is U+00E9. The second is U+0065 followed by U+0301.
Preserve all 43 UTF-8 bytes, including the backslash before `notes`.

| Boundary | Expected bytes | Required behavior |
| --- | ---: | --- |
| Fresh save | 400 | Accept the revision 4 request once. |
| Stored document | 364 | Advance to revision 5. Encode the line feed as `\u000a`. |
| Full load | 385 | Return the same document on the editing server and an independent reader. |
| WebView checkpoint | 400 | Accept the revision 5 browser request without replacing the file. |

Sign the two 400-byte bodies separately. The browser uses `\n` for
the line feed. Match whole escape pairs when encoding the expected
NILData document so the literal backslash survives. Verify the file,
receipt and full load independently of the signed request digests.

Validate complete UTF-8 scalars across the guest input and argument
before using any bytes, including skipped members. Compare decoded
member names bytewise. Preserve raw UTF-8 without normalization and
emit lowercase escapes for control characters. Refuse raw NUL,
overlong forms, surrogate values, incomplete sequences and values
above U+10FFFF. Keep the existing nonzero ASCII subset of `\uXXXX`.
Non-ASCII Unicode escapes, including surrogate pairs, remain unsupported.

## Tradeoffs

A linear pre-pass checks each bounded input. Byte classes and transitions
in read-only memory keep the guest within eight executable and two
read-only pages. The reference build used 32,668 and 7,377 bytes
respectively. Keep existing limits, the one-replacement rule and the
same host grants. The scripted client supplies the edits. A real Linux
WebView supplies the final checkpoint. This exercises the guest server
and the renderer without typing or sending a model request.

## Verification

Run the [paired v32 check](../../readme.md#verify-a-multiline-utf-8-draft),
the upstream entry checks and the offline suite. Compare 11 launches
and 79 HTTP exchanges per side with the reference renderer. Verify
the two code point sequences, path, note, thread pin and revisions.
Reject a normalized draft, swapped checkpoint, malformed sequence,
truncated file, second publication or a v31/v32 policy substitution.

For the regression control, use the same signed v32 deployment in a
disposable copy and substitute only the previous `bin/a2e-nil`.
Expect the old guest to stop at `history_fresh` in `nildata.request`.
The corrected guest must finish the sequence without the Linux NIL
interpreter in the test directory.
