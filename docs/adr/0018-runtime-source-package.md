# ADR 0018 — Package A2E sources independently of the NIL SDK

## Context

The initial Djinn manifest selected only the readme alongside package metadata.
It predates the Linux implementation. NIL Framework now pins its compiler
and standard library as separate repositories. A fresh checkout can have
the expected directories without the source files needed by the adapters.

## Decision

Keep the pinned Execute project driver from [ADR 0001](0001-djinn-source-package.md).
Select the indexed A2E Python and native code, scripts, tests and supporting
documentation. Leave NIL source units, compiled applications and signing
material with the builder. Use a recursive framework checkout for Djinn
and the matching application SDK for the Linux reference and adapters.

## Tradeoffs

Reviewers can run the offline suite from the archive. New top-level source
directories require a manifest update. The live comparison still requires
an application-capable SDK and the upstream Anomalous verifier.

## Verification

Follow the [package guide](../djinn.md) in two clean checkouts of the same
commit. Compare archive hashes and indexed contents. Change a selected
source without staging it and confirm that packaging fails. Run the suite
in an extracted copy, then follow [Build and compare](../../readme.md#build-and-compare)
to verify the paired Linux and A2E paths.
