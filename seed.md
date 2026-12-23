# Seed — a2eruntime (2026-12-22)

Handoff document: read this first, then `README.md`. The full project
picture (gigarepo architecture, why repositories are shaped this way) lives
in the main Anomalous repository's `seed.md` and
[ADR 0101](https://github.com/exec-software/exec-anomalous/blob/main/docs/adr/0101-adopt-the-gigarepo-layout-and-the-grimoire-term.md).

## What this repository is

**A2E** — a Wine-like runtime for running Anomalous ABI programs on Linux.
Owner's framing: *"We need a framework that allows running Anomalous ABI
programs on Linux. This will be fundamental to cross-debugging going
forward, so it will be a critical part."*

The Wine analogy is exact in shape: Wine implements the Windows API on Linux
so Windows binaries run without Windows; A2E implements the Anomalous ABI
surface on Linux so Anomalous binaries run, trace, and debug without booting
Anomalous.

## Why it matters

Every Anomalous experiment today that involves a program's runtime behavior
costs a boot (VirtualBox/QEMU). Cross-debugging collapses that loop: run the
program as a plain Linux process, attach gdb/strace/perf, iterate in
seconds, then confirm on the real OS path. The owner has called this
critical to the project going forward.

## Design intent (open — do not treat as decided)

- **Which ABI surface first.** Candidates, in increasing depth:
  the control-plane wire layout (`crates/anomalous-abi`, control ABI `0.1`
  seen in boot logs), the rite gate contract, vessel/supervision IPC, and
  eventually syscall-shaped kernel services. Start where cross-debugging
  pays off first — probably control-plane + program entry.
- **Translation strategy.** Like Wine: a loader that maps Anomalous
  artifacts (ELF-shaped, see `crates/anomalous-elf-adapter`), plus a
  shim layer translating ABI calls to Linux. What is emulated vs. what is
  faked (fake success vs. real behavior) is the central correctness
  question — Anomalous doctrine requires structured, attributable,
  recoverable failures, so the shim must not silently invent capability.
- **Relationship to existing host tooling.** Anomalous already has
  host-side proof harnesses and `tools/xtask`; A2E is a runtime
  *implementation* of the ABI, not a test harness. Keep the boundary clear.
- **Category.** Named `exec-anomalous-linux-a2eruntime`, so the gigarepo
  layout says it clones at `linux/a2eruntime/` when wired in. It is NOT yet
  a submodule of Anomalous — wire it in when there is code to build.

## Status and next step

Seed only: README, contributors, license, this document. Next step is an
owner session choosing the first ABI surface and drafting the loader/shim
architecture as an ADR-grade note in this repository before code.

## Related

- Main repo seed: `seed.md` in
  [exec-anomalous](https://github.com/exec-software/exec-anomalous).
- ABI definition: `crates/anomalous-abi` in the main repo.
- ELF adapter: `crates/anomalous-elf-adapter` in the main repo.
- Sibling extracted codices: `grimoire/effigy` (Effigy codec spec),
  `grimoire/matrix` (Archon Matrix codex).
