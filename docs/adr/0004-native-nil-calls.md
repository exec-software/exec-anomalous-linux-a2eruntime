# ADR 0004 — Execute selected Antimatter functions in ANPG

2026-12-25 · Local Linux experiment, signed A2E1 profile

## Decision

Run real functions from each signed binary edition in a freestanding guest.
Keep the daily Linux release as the reference. Its original interpreter can
also serve as an independent oracle for individual calls. One application
build supplies the bytes to all three paths.

The hosted desktop launch now depends on the desktop program's own
`antimatter__about_host__trusted_desktop_address` function. A2E passes the
same loopback URL to the guest and the WebView launcher. Only a boolean true
allows the launcher to start either hosted process. A failed call aborts
startup. Server-only mode has no WebView URL to check.

## Execution path

1. The installed verifier checks a retained signed Reliquary as in
   [ADR 0003](0003-reliquary.md). For a direct call it projects just the
   pinned ELF, the requested compressed edition and its descriptor into a
   private temporary directory. It never starts a Linux NIL interpreter.
2. The A2E host checks the loader identity and the selected role's compressed
   bytes and base descriptor. It installs the interpreter's own trusted RX
   segment at the ANEL entry address. This code comes from the runtime.
   Neither the archive nor a function argument can supply replacement code.
3. A per-invocation copy of the 256-byte ANPG v1 descriptor carries the role,
   instance name, function symbol and text arguments in its existing 191-byte
   argument area. For `main`, four settings precede the application arguments,
   in order `ANTIMATTER_PORT`, `ANTIMATTER_RENDERER_DIR`,
   `ANTIMATTER_STATE_DIR` and `ANTIMATTER_FOLDER_EXCHANGE`. Each field ends
   in a NUL. Empty settings represent absence. Argument bytes must be printable
   ASCII. No additional grant or gate is installed.
4. The guest reads and expands the edition through ANPG, walks the NIL v3 or
   v4 sections and indexes every function and constant. It decodes only
   selected frames. A fixed result slot in the writable task page returns a
   scalar or bounded text and counters. The host checks the expanded digest
   before reporting a successful result. The CLI checks the selected role,
   symbol and digest against the signed manifest.
5. With `A2E_TRACE`, admission describes the overall hosted application
   profile. A separate `nil.executed` event identifies the guest call,
   its edition, instruction count, call count and ANPG reads. Arguments
   and returned data stay out of this event. The direct CLI prints the
   value and Reliquary digest to stdout for `call`. For `exec`, the CLI invokes
   `main`, emits its captured UTF-8 stdout and returns its exit status. Both
   modes use the same admission and interpreter. Captured `println` output
   crosses in the completion record after success, without a console grant.
   Failed calls publish no captured bytes or success event.

The guest uses C with a small assembly entry because the pinned machine
code must fit the 32 KiB RX window and work without a Linux allocator,
dynamic linker or libc. This remains a trusted local execution environment.

## Supported work and limits

In addition to scalar operations, the guest supports bounded array creation
and append, record construction and field replacement, empty options and nested single-payload
variants, strict void returns, text conversions and argument access.
Copies of a record share field storage as in the SDK. In-place updates
remain visible to callers. Fractional constants survive initialization as decimal
literals. Floating-point arithmetic and conversion are unavailable. The
guest reads only its launch block. Absolute portable paths can be formatted
without a current directory or filesystem. Relative paths are refused.

The pattern validator checks the byte syntax and compilation budgets of
the release SDK with a reusable 96 KiB scratch area. It does not match
patterns. The NILData subset handles `string`, `from_json`, `to_json`, `array_items`,
empty object, array and null constructors, member lookup and extraction
of text, numbers and booleans. It bounds ASCII input to 64 KiB, nesting
to six levels, values to 4,096 and members per object to 16. It sorts keys,
requires unescaped keys and rejects duplicate keys or unsupported escapes.
The plain `exec` and `call` paths expose no process, file, network or WebView
services. [ADR 0005](0005-linux-service-probes.md) describes the explicit
Linux supervisor used for isolated startup comparisons.

The 64 MiB arena holds the compressed edition, expanded bytes and interpreter
storage. Limits include 20,000 functions, 40,000 constants, 16 active frames,
8,192 instructions per frame, 16,384 instructions across active frames,
3,072 globals, 192 locals per frame, 128 operands, 8,192 aggregate cells,
1 MiB of temporary text, 2,048 result bytes, 1,024 captured console bytes,
4,096 calls and 250,000 executed instructions. Exhaustion
fails the call. A refusal reports the last function, source line, operation
and requested call target when available. It never retries in the hosted VM.

## Evidence and next boundary

Run `python3 tests/check_native.py "$A2E_BUNDLE"` to isolate the verifier,
public key and guest host without a launcher or Linux NIL binaries. Exercise
good and bad calls, changed signature, refused environment access and the
boolean-only desktop gate. For the independent Linux comparison, use the
original SDK Ninja build directory, its headers and link libraries.

```sh
python3 tests/check_patterns.py --sdk "$NIL_SDK" --linux "$LINUX_BUNDLE"
python3 tests/check_oracle.py --sdk "$NIL_SDK" --linux "$LINUX_BUNDLE" --bundle "$A2E_BUNDLE"
```

With GDB and the upstream Rust toolchain, run
`tests/check_entry_descriptor.sh "$ANOMALOUS_ROOT" "$A2E_BUNDLE"` to
capture the 256-byte live launch pages at `enter_guest`. The upstream
descriptor decoder must reproduce both pages exactly, including the
arguments, arena, read handle and unchanged grant.

The oracle checks that the SDK interpreter matches the packaged one before
running the same functions against both original editions. Djinn's paired
test also uses real workspace revisions and desktop inputs. File edits in
that check are handled by the Linux application.

Djinn compares the Linux packaged interpreter with `a2e exec` for desktop
usage, an invalid desktop option, missing server configuration and two bad
port settings. Each case must match byte-for-byte output on both streams,
exit 2 and emit the signed guest identity and positive initialization counts.
The configured probes must fail at the first ungranted operation. Today these
are `file.exists` and `webview.v1.configure`. The paired report separates
these blocked launches from both the diagnostic exits and the hosted workflow.
