# ADR 0008 — Compare the server's download catalog and first settings lock

## Decision

Sign two extra server scenarios in `a2e.linux.probe.v5`. Run the actual
server entry in the freestanding interpreter. Compare it with the same
edition in Antimatter's Linux package using disposable profiles and separate
loopback namespaces. The Reliquary format stays A2E1. Both scenarios select
the existing listener descriptor with edition and clock reads. The private
Linux controller serves the remaining calls. Ordinary execution keeps just
the edition read. The v4 startup scenario still stops before listing.

## Fixtures and limits

Run `a2e probe antimatter-next.re server catalog` for an empty directory.
Use `catalog-seeded` to add a directory named `archive` and a four-byte
file named `marker.txt`. Both entries have mtime 1700000000123 ms. These
fixtures use a newly created private state tree. No caller path is accepted.

The controller holds the state and download directory descriptors. It
checks their identities and modes before and after the single listing,
filters entries with the SDK's file and directory rules and sorts by name.
The caller must request the catalog root with the matching identity, empty
relative path and limit 4096. The wire reply has a separate 1024-byte cap.
Overflow fails the probe. Each little-endian record contains a byte count,
a directory flag, signed 64-bit size and modification time, then the UTF-8
name. The interpreter copies the bytes and builds the SDK's
`Result<array<RootedDirectoryEntry>,text>`. Later requests reuse the page.

The empty profile allows only the declared missing Pensieve and preference
paths. The idle snapshot request must use limit 4096 and the actual file
must be missing. The journal gets a single 16-byte OS draw after these
checks. The server does its own byte conversion and encoding. Receipts
record counts for both entropy requests and omit their contents.

The controller opens a separate private Dimension settings directory and
takes an exclusive lock on a new, mode-0600, singly linked `settings.lock`.
It authorizes one SHA-256 request for the six bytes of the empty store
(`ADKS1` and a zero byte) while the locks are live. The next call,
`file.write_bytes_durable`, has no grant. Both commands emit a blocked
receipt and return 1. Neither guest publishes settings or accepts clients.

## Evidence

The Next comparison observes directory access using inotify before the
test itself enumerates Linux's directory. It compares entry metadata,
checks the interpreter's lock in procfs and verifies the Linux migration
row and trailing checksum in the 176-byte settings file. Linux can finish
that migration. The guest reaches only the initial checksum.

For the current editions both guest traces have 41 replies and five clock
samples. At `before_journal` the seeded run has 83 additional instructions
and two additional calls. Later totals vary with journal ID encoding.
The 32 KiB executable window remains fixed. Building the interpreter uses
link-time optimization. Its compact values, byte arrays, typed array
results and checked integer operations are covered by native VM tests.

[ADR 0009](0009-durable-settings.md) compares the first durable write,
migration and restart in two additional fixtures.
