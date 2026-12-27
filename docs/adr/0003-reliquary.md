# ADR 0003 — An experimental signed Antimatter Reliquary

2026-12-25 · Local A2E experiment

The reference is the unmodified Linux package from the same Matrix and renderer
compilation. The A2E application input is one `antimatter-next.re`. A2E supplies
the Linux host separately. The application image includes the actual Anomalous
loader ELF, both ANPG descriptors, both LZ4 editions and presentation assets.
Anomalous ADRs 0006 and 0061 name the format and suffix. ADR 0102 and the flow
profiles implement small unsigned textual editions. Those profiles cannot carry
the full app. Do not change their interpretation, claim kernel admission or
treat an ELF renamed to .re as a Reliquary.

## Wire experiment

A2E uses an explicitly experimental ANPROG version 2 and the four literal
profile bytes A2E1. The 64-byte little-endian header contains the eight bytes
`ANPROG\r\n`, u16 version and header size, the four profile bytes, then six
u64 words. The words specify manifest offset and length, payload offset and
length, total size including signature and a reserved zero. The manifest
starts at 64. The payload follows it immediately. The final 64 bytes are
an Ed25519 signature of all preceding bytes. There are no gaps or trailing data.

The manifest is canonical ASCII JSON with sorted object keys, no whitespace,
JSON escaping and no non-finite numbers. It identifies the application,
architecture, entry, launch policy, signer fingerprint, required Linux runtime
identities, NIL inventories and renderer set. Each sorted chunk names a regular
file, its byte length and SHA-256. Chunks concatenate in order. There are no
links or executable installation scripts. The profile budgets 128 MiB for
the image, 2 MiB for the manifest and 4096 chunks. These are local resource
limits. This implementation is independent of any future stabilized encoding.

## Trust and execution

Use an external, pinned raw Ed25519 public key. The default local development
private key stays outside releases in an ignored mode-0700 directory with
mode 0600 on the key. A development signature is not a distribution identity.
The runtime installation and public key must already be trusted. Replacing
both an archive and its verifier defeats any in-archive trust claim.

Read the image once, verify the signature before parsing its manifest, validate
lengths, canonical structure, hashes, role bindings, descriptors and guest
policy, then project into private storage. The only guest grant is a read
handle for the selected edition. The signed service inventory is diagnostic
and cannot authorize services. The adapter also checks the guest's executable
bytes against its own compiled identity. The hosted VM still has ordinary
Linux access. No effect here qualifies native Matrix execution or Covenant
installation. The paired comparison requires a signature admission per
launch and verifies delivered bytes against the Linux package.
