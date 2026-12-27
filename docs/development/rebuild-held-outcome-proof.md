# Rebuild held-operation outcomes: evidence still needed

C³ displays the recorded kind and ID of a held Rebuild operation to the panel administrator. These details do not authorize release or replay and do not change the existing recovery rules.

| Operation | Evidence still needed before classification and release |
| --- | --- |
| Node binary update | Bind the original operation ID to the exact target set and prove the file, version, and running process on each target. A current file or process alone does not prove that the original request completed on the full set. Node inspection must be read-only. |
| MAIN reattestation | Join the original binding to the persisted receipt and confirm the exact record written by that operation. |
| Node Setup | Identify the original writer and prove the terminal outcome of every affected phase. |
| Setup wizard | Prove each affected member's outcome and the `finalizing` phase separately. |
| Database restore | Identify the exact archive, attest the child process results, and prove the affected collection images. |
| One-sided removal of an unreachable link | A write to the reachable node falls outside the MongoDB transaction. The held operation's kind is shown, but Mongo-only Resolve does not classify or release it. |
| Mongo-only draft Save and Cancel, node DELETE, and panel-only removal of an unreachable link | Resolve uses the exact transaction fence below. |

Current status and lock age do not prove an outcome. An unproved outcome must leave the exact held lock in place. Do not infer release from the absence of a row after a lost acknowledgement, retry the operation, or compensate for an unknown outcome.

## Mongo-only transaction proof and audit check

The `committed` marker in the exact Apply lock row proves COMMIT. The same MongoDB transaction writes the marker, the business records, and any companion audit. Removing a `pending` row fences the original writer: its business transaction must modify the same row and cannot commit after the resolver removes it. Resolve makes one exact majority deletion attempt. If the acknowledgement is missing, it returns `not-proved` and does not retry the deletion or the operation. Only a panel session with same-origin and CSRF checks may Resolve; API keys cannot.

For panel-only link removal, Resolve reads and checks the matching audit before sending the lock deletion. The stock writer inserts into `c3_rebuild_unreachable_removal_audit` and does not create a TTL index. Backup rotation removes backup objects, not audit rows. Restore preserves an existing TTL index from the archive; MongoDB can then expire its audit rows without taking the Apply lock. If the audit is missing or changed at the check, Resolve returns `not-proved` with `check: audit` and does not send the lock deletion. If the audit expires after the check, the exact, transactionally written `committed` marker still proves the business outcome. Expiry can prevent Resolve from clearing an already committed lock, but it cannot turn an uncommitted operation into a committed one.

## Deferred DIRECT hook

The reader and exact inverse for `95-celerity-account-ingress.conf` are deferred to the common writer work in item 14. The shared writer must attest the exact MAIN bytes and generation after a client write, along with the associated guard and NET. A fingerprint that omits VLESS `settings.clients` cannot replace that evidence or demonstrate boot and Apply with the exact older release. This release does not read, install, or remove a new DIRECT hook format.
