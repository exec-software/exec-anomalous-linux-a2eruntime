# ADR 0001 — Package A2E Runtime sources with Djinn

Status — Proposed

## Context

Reviewers need a repeatable selection of the Linux ABI requirements and design
notes while the runtime is under development. Copying an entire worktree can
include files that do not belong in a distributable archive.

## Decision

Use the Execute project driver and an explicit selection in
`djinn.anomalous-linux-a2eruntime.nildata`. Keep the existing project structure
and native tooling. Verify the external kit revision before invoking it.

## Tradeoffs

The kit can be shared across checkouts. Offline development requires a
preloaded copy. Adding a new source directory may require a manifest update.
A reproducible source archive alone gives no runtime compatibility guarantee.

## Verification

Follow the [Djinn guide](../djinn.md) in a fresh checkout. Run the package
command twice and compare the archive hashes. Check the member list and
confirm that changing a selected file without staging it fails packaging.

Keep implementation milestones and ABI evidence separate from this design
bundle.
