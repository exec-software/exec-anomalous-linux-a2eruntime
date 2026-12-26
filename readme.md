# A2E Runtime

A2E is the proposed Linux execution environment for programs built against
the [Anomalous](https://github.com/exec-software/exec-anomalous) application
binary interface (ABI). The goal is to reproduce a program failure in
a Linux debugger, then verify the fix in an Anomalous virtual machine.

**Design status.** This repository contains the [runtime design brief](seed.md)
and contribution guidance. A loader, Linux implementation of the ABI, and
runnable binaries are still to come. There is no A2E build or test target yet.

[Support Execute Software on Ko-fi](https://ko-fi.com/execsoftware)

## The debugging workflow

Consider a program that sends a request to a service and receives an unexpected
response. The proposed runtime would let a developer do three things.

1. Load the Anomalous program as a Linux process and stop at the failing request
   with GDB.
2. Compare the request’s wire format with the ABI definition and trace the
   Linux operations used to handle it.
3. Replay the same case on Anomalous to check the kernel’s response and
   authorization decision.

The first design decision is which operations to support at program startup.
The [design brief](seed.md) also covers how a loader could map executable
segments and how the runtime should report operations it cannot implement.

## Explore the existing ABI

The operating system repository already contains the
[wire types](https://github.com/exec-software/exec-anomalous/tree/main/crates/anomalous-abi)
and the [ELF adapter](https://github.com/exec-software/exec-anomalous/tree/main/crates/anomalous-elf-adapter).
On an x86-64 Linux development host with Git and rustup, run their library
tests without booting a guest.

```sh
git clone https://github.com/exec-software/exec-anomalous.git
cd exec-anomalous
cargo test -p anomalous-abi -p anomalous-elf-adapter --lib
```

These tests cover the upstream data structures and executable format. A2E
will need its own tests for translating operations and reporting failures.
The [repository layout decision](https://github.com/exec-software/exec-anomalous/blob/main/docs/adr/0172-adopt-the-gigarepo-layout-and-the-grimoire-term.md)
explains the planned `linux/a2eruntime/` location in the Anomalous tree.

## Contributing

Read the [contribution guide](CONTRIBUTING.md) before proposing a loader or
ABI change. Include the specific program behavior you want to debug and the
result you expect on Anomalous. Use the
[Anomalous security process](https://github.com/exec-software/exec-anomalous/blob/main/SECURITY.md)
to report vulnerabilities privately.

Developed by Execute Software and [contributors](CONTRIBUTORS.md).
Released under the [MIT License](LICENSE).
