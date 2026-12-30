# ADR 0037 — Admit a checkpoint after the complete layout response

## Problem

A run of the extracted [v28 package](0036-preserve-clear.md) intermittently
failed a checkpoint test. A browser could read the entire restored layout,
load the conversation and submit its unchanged save before the guest
closed the layout socket. The live controller still required the layout
to appear in the list of closed requests. It could return 403 for a valid
save, even when both the layout and history had reached the browser.

Holding the layout socket open after the send reproduced the problem.
Two simultaneous valid saves both received 403. An invalid guest receipt
could also go untested because the request never reached the guest.

## Decision

Record successful transmission of the restored layout separately from
socket closure. On a reopened renderer with a signed checkpoint, hold
the existing admission lock while sending the validated layout response
and marking it sent. A partial transfer, timeout or cancellation leaves
the flag unset. Keep the [history delivery check](0034-clear-draft.md),
exact request body and one-use reservation.

A valid save may now queue while the guest unwatches and closes the layout
peer. The guest still completes the previous turn before accepting another
peer. Socket closure still records the delivery order and byte counts. A
failed session cannot produce a successful receipt.

## Tradeoffs

The lock can briefly delay other renderer requests. Only the restored
layout for a checkpoint holds the lock during transmission. Its complete
response is bounded to 4,096 bytes with the existing three-second deadline.
Static assets and other bridge replies keep their prior transfer path.
This changes neither the signed policy nor the guest service grants.

## Verification

Run `PYTHONPATH=tests python3 -B -m unittest test_probe_live` and the full
offline suite. The regression test holds the layout turn open until a save
enters the queue. Check that one of two concurrent saves receives 200, the
other receives 403 and a wrong guest receipt never reaches the browser.
Simulate a send that stops one byte short and verify that the checkpoint
remains disabled. Repeat the [paired v28 comparison](../../readme.md#verify-that-the-draft-stays-cleared)
from a freshly extracted kit, checking the unchanged file and revision 4
WebView receipt.
