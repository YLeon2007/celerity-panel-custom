# Rebuild held-operation outcomes: evidence still needed

C³ 1.6.102 displays the kind and ID of an annotated held Rebuild operation to the panel administrator. The new label does not authorize release or replay and does not change the existing recovery rules. This note records deferred work for 1.6.103; it is not an implementation contract.

| Operation | Evidence still needed before classification and release |
| --- | --- |
| Node binary update | Bind the original operation ID to the exact target set and prove the file, version, and running process on each target. A current file or process alone does not prove that the original request completed on the full set. Node inspection must be read-only. |
| MAIN reattestation | Join the original binding to the persisted receipt and confirm the exact record written by that operation. |
| Node Setup | Identify the original writer and prove the terminal outcome of every affected phase. |
| Setup wizard | Prove each affected member's outcome and the `finalizing` phase separately. |
| Database restore | Identify the exact archive, attest the child process results, and prove the affected collection images. |
| Mongo-only draft Save and Cancel, node DELETE, and panel-only removal of an unreachable link | The same-row transaction fence was exercised locally, but removal also needs an audit proof that remains valid through the exact lock delete. Changing the audit after Resolve read it and before the delete produced an incorrect `committed` outcome. No Mongo-only Resolve is included in 1.6.102. |

Current status and lock age do not prove an outcome. An unproved outcome must leave the exact held lock in place. Do not infer release from the absence of a row after a lost acknowledgement, retry the operation, or compensate for an unknown outcome.

## Deferred DIRECT hook

The reader and exact inverse for `95-celerity-account-ingress.conf` are deferred to the common writer work in item 14. The shared writer must attest the exact MAIN bytes and generation after a client write, along with the associated guard and NET. A fingerprint that omits VLESS `settings.clients` cannot replace that evidence or demonstrate boot and Apply with the exact older release. This release does not read, install, or remove a new DIRECT hook format.
