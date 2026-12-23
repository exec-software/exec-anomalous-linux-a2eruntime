# a2eruntime

**A2E** (working name: *Anomalous ABI execution environment*) is a Wine-like
framework for running Anomalous ABI programs on Linux.

Wine implements the Windows API on top of Linux so Windows programs run
without Windows. A2E does the same for Anomalous: it implements the Anomalous
ABI surface — the control-plane wire layout, rites, and the host-side
contracts programs are built against — on top of a Linux process, so binaries
built for Anomalous can run, be traced, and be debugged on a normal Linux
development host without booting the operating system.

## Why

Cross-debugging. Anomalous programs are hard to iterate on when every experiment
requires a full boot under VirtualBox or QEMU. A2E makes the development loop:

- run an Anomalous ABI program as an ordinary Linux process;
- attach ordinary Linux debuggers and tracing tools to it;
- reproduce ABI and control-plane bugs quickly, then confirm fixes on real
  Anomalous hardware/VM paths.

This is a critical part of the system going forward: the faster the
cross-debugging loop, the faster everything else in Anomalous moves.

## Status

Seed stage — no implementation yet. Read [seed.md](seed.md) for the full
picture, goals, and open design questions.

## Repository

Part of the Anomalous gigarepo
([ADR 0101](https://github.com/exec-software/exec-anomalous/blob/main/docs/adr/0101-adopt-the-gigarepo-layout-and-the-grimoire-term.md)):
named `exec-anomalous-linux-a2eruntime`, so when it is wired in it clones at
`linux/a2eruntime/` inside Anomalous. MIT licensed. Public repository.

## Contributors

See [CONTRIBUTORS.md](CONTRIBUTORS.md). Execute Software is a family-owned
and operated company.
