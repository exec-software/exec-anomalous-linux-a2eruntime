# ADR 0015 — Test one HTTP exchange on private loopback

## Problem

An idle timeout establishes that the server can wait. It leaves open
whether the signed server can accept a client, parse an HTTP request,
generate a response and clean up its connection on the freestanding VM.
The v9 policy explicitly allows only a timeout with zero ready sockets.

## Decision

Use a separate test build, ephemeral signer and policy named
`a2e.linux.probe.healthz-exchange-test` for this experiment. Keep both
server and desktop edition hashes identical to their respective v9
images. The ordinary v9 runtime and probe policy stay unchanged.

Start the guest on private loopback with a disposable profile. Connect
one client to the guest's own listener and deliver the packed readable
handle. Check the accepted peer against both endpoints of this connection.
Use the actual nonblocking socket, enable TCP_NODELAY, verify the peer
address and watch it for input. Confirm a second accept would block
and drain the first readiness set.

In the second wait send a single HTTP/1.1 `GET /healthz` with a Host
header for the selected port and `Connection: close`. The test VM
supports the SDK's 64-bit integer `BIT_AND` for readiness flags. The
controller accepts the 65536-byte receive request but takes at most
128 bytes and checks them against the exact request sent. Pass those
bytes to the server. Transfer the guest's response to the client in
one write of at most 1024 bytes. Check the received bytes, remove the
peer watch, close the connection and require EOF. Preserve the listener
until the guest requests its third wait. Allow 128 clock samples for
this experiment. Both observed builds used 110.

## Tradeoffs

The fixture runs without the Linux NIL interpreter. Linux supplies
socket operations and the controller drives one predetermined exchange.
The test does not qualify arbitrary clients, partial transfers,
concurrent requests, renderer traffic or a persistent server. The
response uses the default test body with no launcher token. Keep this
code in the isolated experiment until those constraints and denial
tests have a reviewed runtime contract.

## Verification

Run `python3 -B run.py` from the extracted `a2e-healthz` directory
on x86-64 Linux with Python 3.12+, cryptography and private network
namespaces available. Compare the first launch and restart for both
images against the recorded Linux evidence. Each raw response is 330
bytes including headers. Expect status 200, a 15-byte body, a clean
close and a blocked third wait at line 369. The raw SHA-256 must match
the Linux control. Check that neither test image is accepted by the
v9 installation and vice versa.
