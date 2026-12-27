# Rebuild held-operation outcomes: evidence still needed

C³ displays the recorded kind and ID of a held Rebuild operation to the panel administrator. These details do not authorize release or replay and do not change the existing recovery rules.

| Operation | Evidence still needed before classification and release |
| --- | --- |
| Node binary update | Bind the original operation ID to the exact target set and prove the file, version, and running process on each target. A current file or process alone does not prove that the original request completed on the full set. Node inspection must be read-only. |
| MAIN reattestation | Join the original binding to the persisted receipt and confirm the exact record written by that operation. |
| Node Setup | Identify the original writer and prove the terminal outcome of every affected phase. |
| Setup wizard | Prove each affected member's outcome and the `finalizing` phase separately. |
| Database restore | Identify the exact archive, attest the child process results, and prove the affected collection images. |
| Mongo-only draft Save and Cancel, node DELETE, and panel-only removal of an unreachable link | Mongo-only Resolve is not included in 1.6.103. See the transaction proof and restore limitation below. |

Current status and lock age do not prove an outcome. An unproved outcome must leave the exact held lock in place. Do not infer release from the absence of a row after a lost acknowledgement, retry the operation, or compensate for an unknown outcome.

## Mongo-only transaction proof and audit check

The proposed proof of COMMIT is the `committed` marker in the exact lock row, written in the same transaction as the business records and any companion audit. Before deleting the lock once, Resolve must verify the matching audit for panel-only link removal. A missing or changed audit at that read gives `not-proved` and leaves the lock in place. An audit change after that read neither undoes the transaction nor invalidates a matching `committed` marker. This is the boundary for the deferred design, not behavior enabled in this release.

The stock writer only inserts into `c3_rebuild_unreachable_removal_audit`; it does not install a TTL index. Local and S3 backup rotation deletes backup objects, not audit rows. Panel restore holds the same Apply singleton while it runs, so it cannot replace the audit during a different held operation. However, restore accepts the audit collection's index metadata and passes it to `mongorestore`. A restored TTL index on the audit's `at` field can delete an audit later while a different operation holds Apply, because MongoDB's TTL monitor does not take that lock. Mongo-only Resolve remains excluded until audit retention is covered across restore as well as ordinary writes.

## Deferred DIRECT hook

The reader and exact inverse for `95-celerity-account-ingress.conf` are deferred to the common writer work in item 14. The shared writer must attest the exact MAIN bytes and generation after a client write, along with the associated guard and NET. A fingerprint that omits VLESS `settings.clients` cannot replace that evidence or demonstrate boot and Apply with the exact older release. This release does not read, install, or remove a new DIRECT hook format.
