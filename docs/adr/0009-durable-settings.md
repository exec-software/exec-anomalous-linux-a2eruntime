# ADR 0009 — Compare Dimension settings across two server processes

## Problem

The v5 catalog fixtures stop at the first durable write. A matching
checksum at that point cannot tell us whether the server can publish,
migrate and later read settings through A2E. A hosted restart exercises
the Linux interpreter for both launches.

## Decision

Keep the A2E1 Reliquary, the signed application code, ANPG v1 and the
existing listener descriptor. Sign two additional server fixtures in
`a2e.linux.probe.v6`. Ordinary execution keeps only `edition_read`.
The Linux controller provides the file operations in a disposable profile
and private loopback namespace. The two catalog probes still stop before
the first write. A v5 image cannot select either new fixture.

The packager and independent verifier require server call sites for
`file.write_bytes_durable`, `file.is_private_regular_file`,
`file.read_regular_bytes` and `file.file_lock_is_held`. Scope is limited
to the guest path `/state/dimension-settings/settings.bin`, the read
limit of 262144, the two expected digests and a read-only restart. The
controller accepts no caller-supplied host path. The guest builds the
store and passes its own bytes, including the trailing checksum. Receipts
record lengths and digests. They omit the payload and entropy.

## First launch

Run `a2e probe antimatter-next.re server settings`. The guest completes
the empty catalog sequence and acquires both exclusive locks.

1. Encode the empty ADKS1 store, append the lowercase SHA-256 checksum
   and publish 70 bytes without replacing an existing name.
2. Inspect the private file, read the store and verify its checksum.
   Encode the default profile's `migration / legacy-profile` row.
3. Read the initial generation again and check its digest before replacing
   it with the 176-byte migrated snapshot. The controller verifies the
   published bytes and trailing checksum while both locks remain held.

Every publication uses a mode-0600 staging file under the held mode-0700
directory. The controller flushes the file, checks its identity and bytes,
links the initial generation or renames the replacement, removes any
remaining staging link, then flushes the directory. A failed flush after
publication reports uncertain durability. The visible file can already
have changed. Lock checks use the original file descriptions and Linux
fdinfo. The six guest lock queries must use the settings handle.

## Restart

Run `a2e probe antimatter-next.re server settings-reopen`. This command
creates its own first launch and includes the result in `first_launch`.
The controller releases both locks, reaps the guest and closes the listener
and service channel. A one-use record of device, inode, ownership, mode,
link count, size and modification and change times binds the restart to
the original directories, locks and store. Access times can change.

A new guest runs the same verified server edition. It opens the existing
locks and listener with fresh handles, inspects the same download catalog,
reads the migrated snapshot once, checks the checksum and asks about the
lock five times. Restart permits no creation or replacement. The profile
is removed at the end of the command.

## Tradeoffs

Fixing the guest path, order and bytes makes a failed comparison easy
to reproduce and keeps the probe away from real user state. A different
profile or store encoding will require another explicit fixture. The
second process tests reopening after an orderly teardown. It provides
no evidence about crash recovery or a power failure. The Linux
controller depends on local filesystem semantics and procfs.

## Verification

Run `python3 -B -m unittest discover -s tests -v` in A2E. In an isolated
Antimatter Next checkout run `.execute/djinn.an build both` and
`.execute/djinn.an build compare`. Inspect the two settings rows in
`linux_probes.server.scenarios` in the comparison report. Require
`matches_linux_settings` on both rows and on the nested first launch.
An older signed catalog image must still admit for inspection and refuse
both settings requests before starting a guest.

The Next comparison watches the packaged Linux interpreter with inotify.
It requires creation, two reads and replacement. The observer holds the
first descriptor until after replacement so its own read cannot satisfy
the check. If the initial inode was already replaced when opened, the
report records `initial_verified: false`. The final file, checksum,
permissions and live lock are always verified. On restart the Linux
process must read the original migrated file and leave both inodes intact.

For the tested editions the first launch has 59 replies and the restart
has 48. Both return CLI status 1 with a blocked receipt at
`nil__std__security__random_hex`, line 49. The server already completed
the 24-byte startup draw and 16-byte journal draw. Lambda relay creation
requests a further eight bytes. No client has been accepted. The paired
desktop still uses the Linux NIL interpreter for the server.

The interpreter fits the existing 32 KiB executable window. The tested
x86-64 build used 30,976 bytes. Its service table checks the role, probe
mode, arity and result type before forwarding a request. The private page
and signed ANPG grants retain their previous sizes.
