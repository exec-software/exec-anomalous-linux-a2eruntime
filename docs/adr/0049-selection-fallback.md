# ADR 0049 — Restore the first chat when the saved selection is null

## Problem

The [populated selection test](0047-stale-selection.md) saves a valid
active chat. The WebView sends exactly the same 556-byte request when
it opens two populated chats with an explicit null selection. The
server must do different work. In the first case the file already
matches. In the second the browser has just selected the first row.

An earlier or missing write can produce the same visible selection.
A screenshot or a digest of the browser request cannot distinguish
those outcomes.

## Decision

Opt into `a2e.linux.probe.v38` with `--selection-fallback`. Create the
null selection through the application's own save operation. Retain
both populated chats, the pin, the multiline draft and the four delayed
requests from v36. Require an explicit null in the signed selection
rules. One delayed request omits the active ID entirely.

| Stage | Required evidence |
| --- | --- |
| Create the second chat | The 552-byte save advances the store from 6 to 7 with no selection |
| Four delayed saves and an independent read | The same 516-byte file and 537-byte load keep the selection null |
| Render the reopened desk | The WebView receives the revision 7 load before its first save |
| Save the fallback | The first 556-byte save selects `desk-2`, replaces the file once and receives a 159-byte receipt at revision 8 |
| Read after the desktop exits | A new read-only server recovers the same 520-byte file and returns the 541-byte load |

Bind the initial null, checkpoint permission, selected ID, outgoing
revision and receipt digest in the signed policy. Keep the first
mismatching save fatal even if the browser retries. The controller
verifies the exact prior file, the guest's replacement bytes and the
resulting file identity. It preserves both thread revisions, order,
messages, the inactive draft and all other workspace files.

Use a private replacement slot in the Linux probe's network state.
The fallback mode assigns it to the last bridge POST. The guest must
recover and reread the conversation file, then complete one durable
replacement before sending its reply. The ordinary checkpoint has no
replacement slot. The existing history edit still uses its first POST.
The ANPG descriptor, kernel services and execution limits stay the same.

## Tradeoffs

The final server adds a launch and three HTTP exchanges. It checks the
persisted file after both desktop and server have released their locks.
This makes a transient choice distinguishable from a recovered selection.
The extra permission applies only to this signed test case. The probe
does not provide general write access to a live profile. Linux supplies
the WebView, and the earlier edits are scripted.

## Verification

Run the [paired comparison](../../readme.md#restore-a-null-selection),
the offline suite and the upstream entry and profile checks. Expect 19
server launches and 110 exchanges on each path. Verify that selecting
the second stored row, omitting the checkpoint write, repeating it,
substituting a revision 7 receipt or omitting the final reader all fail.
Run the populated and empty controls with the original read-only
checkpoint. Their stores must remain at revision 7.
