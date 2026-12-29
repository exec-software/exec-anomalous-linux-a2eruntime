# ADR 0029 — Reopen the Lambda desktop after completing setup

## Problem

The [layout comparison](0027-lambda-persistence.md) always starts with
an empty profile. Even a successful layout edit cannot show whether the
application can save a name, finish setup and reopen without the wizard.
The two actions use different file APIs. Replaying the default functions
on the last desktop would hide a failed save or a stale read.

## Decision

Use a separate opt-in v21 policy, `--setup-completion`. Keep v19's first
WebView and desk creation. After both roles exit, run two short guest
servers in sequence, each with new descriptors and locks on the same
disposable profile. Both must serve the index and the first signed
asset. A loopback client then submits two application bridge requests.

* On the save server, `user:set` supplies only the name Ada. The guest
  must preserve empty pronouns and about, sample its wall clock and
  publish the compact JSON through `file.write_bytes_durable`.
  `setup:complete` must retain the initial assistant, set the completion
  time and clear `showOnStartup`. Its encoded file ends in a newline.
* On the read server, `user:get` and `setup:get` must read both private
  files. Validate the complete HTTP responses on the original sockets
  against the files. Hand the received bodies to the controller for
  the last WebView. Require both reads there and the same layout and
  settings across all four launches.

Keep the initial setup function result as independent seed evidence.
Never seed the two saved results. Pin each file's generation and bytes,
check both locks and revalidate the parent and visible names before
publication. Use an exclusive stage, flush the data and publish the
user file without replacement. For setup, implement the SDK's
`file.read_versioned_rooted_snapshot` and
`file.replace_versioned_owned_rooted_file` for this one existing file.
Use the SDK metadata revision from `workspace_path_revision`, including
parent identity and child timestamps. Require the same root, digest and
revision, then replace the checked file and flush its directory. Refuse
an interrupted handoff. A later server has no write or retirement step.

The signed policy fixes both request sequences, the name, one asset,
four clients and eight waits per short server. Keep the SDK read argument
at 32 KiB. Cap actual record bytes at 768, POST requests at 256 bytes
and their complete responses at 1,024 bytes. The interpreter also checks
the slot, name, length and preceding snapshot witness before replacement.
The ordinary descriptor and ANPG grants remain unchanged.

The two Matrix handlers enumerate object fields. Implement NILData
`key` for the supported unbounded request form using the parser's sorted
object keys and the SDK's index and type errors. Preserve the existing
ASCII key restrictions. Dispatch through one operation table to keep the
freestanding code compact. Disable two GCC optimization passes that
increase the linked VM size on the reference compiler. Keep the existing
eight executable pages and separate read-only pool.

## Tradeoffs

These requests exercise the real application handlers and storage.
They do not simulate clicking through four wizard screens, changing the
assistant, or running an unrestricted desktop. Separate servers test
persistence and keep each launch inside its existing execution budget.
The two saves are independent. Failure can leave a partial disposable
profile, which cannot be handed to another launch. No existing user
profile is exposed.

The Linux and guest processes sample different clocks. Require each
guest timestamp to equal its service result and each Linux timestamp
to fall within its request interval. Check the encoded bytes, digest,
permissions, saved replies and subsequent reads within each run.
Translate only the validated timestamp in each affected Linux body,
then compare the complete response including headers.

## Verification

Run `python3 -B -m unittest discover -s tests -v`, the upstream entry
descriptor checks and the [paired comparison](../../readme.md#compare-setup-completion-and-restart).
Repeat the [v20 edit](../../readme.md#compare-a-layout-edit-and-a-stale-save)
with its own signed image. Tests cover wrong roots, changed generations,
stale revisions, a partial save, an oversized record, reversed channels,
incorrect HTTP replies and a mismatch at the final bridge.

The reference split SDK produced 65 bytes for the user file and 404
bytes for setup. Of 51 responses, 47 matched exactly and four matched
after translating only the profile or setup timestamp. Both WebViews
reached ready. Each server stopped at the next listener wait.
