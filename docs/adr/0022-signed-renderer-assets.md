# ADR 0022 — Compare signed renderer dependencies with Linux

## Problem

The [index comparison](0020-signed-renderer-index.md) serves HTML but
cannot deliver most of the files it names. The reference page links 14
JavaScript modules and three stylesheets. Its largest module is 1,601,892
bytes. A conventional VM array consumes a 40-byte cell for each byte,
so that representation alone would nearly fill the 64 MiB task arena.
The v13 snapshot and response limits are 2,048 and 2,816 bytes.

## Decision

Opt in with `--renderer-assets` to sign `a2e.linux.probe.v14`. Reconstruct
the exact sorted set of direct module, module preload and stylesheet
references from the admitted HTML. Require 1–32 distinct names, a single
`assets/` component, an eight-character build suffix and the matching
JS or CSS extension. A name may use at most 68 ASCII bytes so that the
entire request fits in 128 bytes. Each file must be present in the signed
renderer and contain 1 byte to 2 MiB. The package verifier checks the
extracted references independently.

Each `asset` or `asset-reopen` probe selects one member from this set.
The launcher projects only that member for the controller. It passes
no extra argument to the server. The guest receives a real HTTP request
and must ask for the exact relative name under `/renderer` after the
setup decision. A second read, a mismatched name or a read outside
that point in the exchange fails. The controller rechecks the selected
member on restart. No guest name becomes a host path.

The ordinary ANPG grant remains `edition_read`. The separate listener
uses the same edition and clock grants as v13. Asset mode alone adds
a size-sealed transfer area after the controller page in the memory
file. Map it immediately below the interpreter constants in the existing
arena. Check the edition and VM allocations against that boundary before
use. The snapshot and response share the transfer area at different
times. Copy the snapshot to a private read-only byte span before reuse.
The application converts it to text and constructs its HTTP response
in the guest. The controller drains the private client between bounded
nonblocking writes and checks the complete response and EOF.

| Asset resource | Limit |
| --- | ---: |
| Snapshot body | 2,097,152 bytes |
| Complete response | 2,098,176 bytes |
| Transfer mapping | 2,101,248 bytes |
| VM text storage | 6 MiB |
| NILData output per request | 1 MiB |
| Aggregate cells | 10,240 |
| Instructions, calls and clock samples | 327,680 / 10,240 / 192 |

Keep the executable window at eight pages. On GCC, disable three
optimization passes for the freestanding interpreter that enlarge its
machine code on the reference build. The linker and packager still
enforce the size limit. The Linux host and delivery guest use their
existing compiler flags.

## Tradeoffs

A packed snapshot supports the read-only conversion used by the renderer.
It cannot be mutated as an ordinary byte array. The extra mapping and
text allowance apply only to the selected asset. Code size remains
compiler-dependent. Each comparison uses a separate guest and Linux
listener, disposable profiles and a fixed modification time. This proves
individual responses. Serving an entire browser session from one guest,
following dynamic imports and handling concurrent clients remain open.

## Verification

Run `python3 -B -m unittest discover -s tests -v` and follow
[Compare renderer dependencies](../../readme.md#compare-renderer-dependencies).
Check the complete HTTP response digest, MIME type, ETag, Last-Modified,
body, EOF and settings store on each launch. Use
`tests/check_entry_descriptor.sh "$ANOMALOUS_ROOT" "$PAIR/anomalous"`
and `python3 -B tests/check_reliquary.py "$PAIR/anomalous"` to check the
live descriptor, signed inventory and refusal paths. Run the index and
two-client health comparisons against the same image. An earlier profile
must refuse both new scenarios.

The split-SDK test build served 17 direct dependencies on first launch
and restart. All 34 full responses matched Linux. Each pass covered
3,782,684 bytes of file content. The largest reply was 1,602,359 bytes
with headers. The highest guest totals were 220,266 instructions and
7,686 calls. The same image also matched both index requests and four
health requests.
