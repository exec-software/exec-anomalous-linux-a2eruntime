# Package A2E Runtime with Djinn

The package contains the Linux ABI requirements and design notes while the
runtime is under development.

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

## Before distribution

Keep implementation milestones and ABI evidence separate from this design
bundle.

See the [packaging decision](adr/0001-djinn-source-package.md).
