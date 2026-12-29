# ADR 0001 — Run the Antimatter Next editions through ANPG on Linux

2026-12-25 • Experimental A2E profile for local cross-debugging

## Target

Compare the same build of Antimatter Next on two paths. The reference is its
Linux distribution. The second path loads the application through the
Anomalous program ABI, then uses the Linux NIL VM and WebView for services
outside the current native interpreter. Keep that handoff visible in every
report. Neither a passing ABI test nor a working hosted desktop qualifies
native application execution on Anomalous.

Anomalous [ADR 0131](https://github.com/exec-software/exec-anomalous/blob/a3f892917de7b71e723a6cf69db43d7a6cb33d54/docs/adr/0131-prioritize-native-antimatter-next.md)
selects the interpreter route for the actual service, desktop and renderer.
Its program gate is `int 0xf4`. The Ny vessel's `int 0xf3` mailbox and
the semantic control envelope do not deliver these programs.

## Design

* Compile both Matrix entry points and the renderer once. Build an independent
  deployment from their bytes. Keep each original edition's digest and derive
  its static service inventory. Counts describe encoded calls, never grants.
* Emit an x86-64 sectionless deployment ELF with a read-only executable
  segment at `0x400000` and writable data at `0x800000`. Validate the image
  with the Anomalous ELF adapter. Bind two separately delivered, compressed
  editions to the image. The server already exceeds the 16 MiB ANPG source
  cap. Use one LZ4 block per role, a 64 MiB arena and 4 KiB reads. Reject
  overflows and unsupported layouts. This packaging is local to A2E.
* A fresh Linux process runs the pinned freestanding loader at its linked
  address. The host provides a canonical ANPG v1 descriptor, a guarded stack
  and one read handle. Accept only the built-in gate sites and bounded
  transfers from the retained input. The guest checks read receipts, expands
  the edition in its own arena and validates the NIL section directory before
  terminal exit. Verify the resulting byte count and digest before publication.
* The platform code needs x86 register entry, signal context access and
  freestanding byte buffers. Keep those in assembly and C. The Matrix build
  tool drives packaging. Python provides offline inspection and test tooling.
  Do not add a new guest service or widen a kernel grant to run the comparison.

## Limits and acceptance

The Linux signal frame cannot reproduce kernel privilege transitions. A2E
handles only its own known loader, uses Linux process isolation and runs
trusted local builds. It is **not a sandbox**. The read grant covers delivery
only. The hosted VM and WebView retain normal user privileges. The Anomalous
semantic manifest and interpreter admission gates still apply to native
deployment. No unsupported service receives a fabricated success.

Run the same renderer, workspace read, edit, save, shutdown and reopen on both
paths. Require matching bytes and observed ABI deliveries. Reject malformed
images, missing or changed editions and incomplete deliveries before the VM
starts. A later native interpreter must repeat the comparison in the guest.
