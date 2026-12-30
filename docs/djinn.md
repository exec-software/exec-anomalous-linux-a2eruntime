# Package A2E Runtime with Djinn

The source package contains the Python loader and packager, native code,
tests, build scripts and documentation. It excludes the NIL SDK, Antimatter
artifacts, development keys and the external Execute kit.

Use Git, Python 3.9 or later and an x86-64 Linux host. From the project root,
fetch the [pinned Execute kit](https://github.com/exec-software/exec/tree/9b098a2906b07c1103a6d83a22af14e8c53c7604)
once into the user cache. For offline use, set `DJINN_KIT` to the absolute path
of a clean checkout at that revision and skip setup.

```sh
sh scripts/djinn.sh setup
sh scripts/djinn.sh inspect
sh scripts/djinn.sh check
sh scripts/djinn.sh package
```

The launcher verifies the kit before each action. Inspection and validation
scan the checkout. Packaging compares selected files with the Git index,
so stage intentional changes to those files first. Review the selection in
[`djinn.anomalous-linux-a2eruntime.nildata`](../djinn.anomalous-linux-a2eruntime.nildata). No application code runs during these steps.

Find the local archive at
`.execute/djinn-void/packages/anomalous-linux-a2eruntime-v1-rc.1.tar.gz`.
Its top directory is `anomalous-linux-a2eruntime-v1-rc.1/`. The command does not publish a release.

## Check an extracted package

Use the [runtime prerequisites](../readme.md#dependencies-and-checks) for
these checks. Extract into an empty directory and run the offline suite.

```sh
out=$(mktemp -d)
tar -xzf .execute/djinn-void/packages/anomalous-linux-a2eruntime-v1-rc.1.tar.gz -C "$out"
(cd "$out/anomalous-linux-a2eruntime-v1-rc.1" && python3 -B -m unittest discover -s tests -v)
```

Generating another archive requires a Git checkout. Running the offline
tests from the unpacked sources does not. For the application SDK and
live comparison, see [Build and compare](../readme.md#build-and-compare).
See [ADR 0018](adr/0018-runtime-source-package.md) for the package scope.
