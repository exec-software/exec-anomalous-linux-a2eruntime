# ADR 0008 — Compare the guest desktop with the real server

## Decision

Use two independent v4 scenarios. Each runs a signed Antimatter entry point
in its own private loopback namespace on Linux. The daily profile and its
server are outside both runs. The A2E1 format, ordinary ANPG v1 descriptors
and upstream kernel remain unchanged. Only the explicit probes select the
existing edition-and-clock descriptors. The verifier reconstructs the
entire policy, checks the declared interop sites and rejects wider grants.
Older images retain their original probe limits.

## Guest desktop, hosted server

`desktop paired` requires the full runtime. The normal delivery loader
expands the server edition from the same admitted image with edition-read
authority. A2E verifies the resulting bytes and Linux interpreter against
their signed hashes, seals both in memory and projects the signed renderer
under a new private home. The child has no inherited tool path, keyring
or desktop session. The supervisor verifies an ephemeral readiness token
and the exact index bytes before requesting four fresh-profile values.

| Read | Comparison |
| --- | --- |
| `setup:get` | First-run settings and wizard visibility |
| `surface:get` | Selected surface, currently Lambda |
| `surface:open-layout` | Initial layout before the desktop persists generated IDs |
| `user:get` | Initial user information |

The signed desktop runs its real smoke entry point, navigates to that
server, polls WebKit through its own page check and closes. The supervisor
compares the four responses with an independent Linux profile before either
desktop mounts. These are supervisor observations. The WebView connects
directly to the full application HTTP service. This trusted comparison
does not restrict the server to those four routes. A successful receipt
requires termination, reaping and removal of the server profile.

For an explicit screenshot, `A2E_CAPTURE_FRAME=1` lets the WebView helper
pump pending paints for a bounded interval at close. The application script
and its replies are unchanged. Pixel differences include live content.
Keep `desktop smoke` as the independent test without a Linux interpreter.
Its setup-only endpoint still leaves the renderer in the classic fallback.

## Guest server

`server listener` still stops at `random.hex`. The new `server startup`
permits one 24-byte OS entropy draw after the lock and read watch. Only
the length enters the receipt. Git discovery tests effective execute access
to the two SDK default candidates without launching a process. The guest
then receives the virtual root path and the pinned directory's decimal
device and inode in a real NIL `RootedDirectory` result.

Only `model-downloads` directly under that root is eligible. The controller
checks the lock, root and supplied identity, observes actual absence, stages
a mode-0700 directory, syncs it, publishes without replacement and syncs the
parent. It verifies the published inode before returning the child record.
The Linux reference independently reaches a private catalog and a nonblocking
listener. The guest stops at the first verified listing, before accepting a
client. The hosted server in the desktop comparison never supplies a service
reply to the guest server.

## Verification

Run the offline suite, the upstream descriptor round trip and Djinn
`build both` followed by `build compare`. The full GUI comparison requires
both new scenarios. With only the verifier, freestanding runtime, provider
and probe helpers, exercise all server scenarios and the standalone
desktop checks separately. Keep the mixed result distinct from a full
guest edit, save and reopen test.
