<!-- Copyright (C) 2008 - 2026 Execute Software.  All rights reserved.
SPDX-License-Identifier: MIT -->

# Contributing to a2eruntime

A2E is a Wine-like runtime for running Anomalous ABI programs on Linux.
See seed.md for the current state and next work.

## Workflow

1. Keep changes focused; add a reproducer for behavioral or security fixes.
2. Keep generated artifacts under ignored build directories. Do not commit
   credentials, local machine configuration, or workstation-specific paths.
3. Update this repository's documentation when behavior changes.
4. Run the checks below and `git diff --check` before submitting a change.

Run the offline checks with `python3 -m unittest discover -s tests -v`.
For changes to the loader or packaging, follow [the paired build](readme.md),
including both the upstream profile check and the live delivery rejection
tests. Include signed invalid payloads as well as corrupted signatures.
Run the desktop comparison when changing application startup. Record
any skipped checks and keep the distinction between guest and host explicit.

## Issues and pull requests

Use the [issue tracker](https://github.com/exec-software/exec-anomalous-linux-a2eruntime/issues) for
non-sensitive bug reports and proposals. Include the commit or tag, platform,
a minimal reproducer, expected behavior, and actual behavior. Report
vulnerabilities through the Anomalous security process
([SECURITY.md](https://github.com/exec-software/exec-anomalous/blob/main/SECURITY.md)).

Describe the problem, resulting behavior, relevant validation, and remaining
limitations in each pull request. Preserve unrelated changes. Release
maintainers manage repository versioning and distribution separately.

## Licensing

Contributions are MIT licensed under this repository's LICENSE. See
[CONTRIBUTORS.md](CONTRIBUTORS.md) for attribution.
