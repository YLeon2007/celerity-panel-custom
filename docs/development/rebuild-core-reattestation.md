# Applied snapshot reattestation after a core-only update

Call `withCoreUpdateSnapshotScope({nodeId, retain, Link, Node}, work)` from the original, non-stale Rebuild Apply owner. Enter **before** acquiring a selected-node lease or touching the binary. The service derives and holds the applied component's original queues; the updater can borrow those leases and add its own, more conservative preservation roster without taking another Apply lock. `Link` and `Node` must share that owner's Mongo connection. The callback must remain awaited through dispatch, readback and settlement.

Inside `work`, after the updater has positively acknowledged the supported binary-only change and its selected-node readback, call its one-shot `reattestAfterCoreUpdate({nodeId, previousCore, currentCore, selectedIdentity})`. The core pairs are exact `{version, digest}` values: `digest` is lowercase SHA-256 of `/usr/local/bin/xray`, not a banner, release archive, desired settings or card telemetry. `selectedIdentity` is the original attested updater's `{machineId, sshHostKeySha256}`, not request data. Never invoke the hook after unknown host update, an automatic rollback, or a Setup operation. In particular, handle its `REBUILD_CORE_SNAPSHOT_UNKNOWN` as stop/no replay, not an ordinary review result followed by another row's dispatch.

The observer opens identity-bound, read-only SSH channels. It takes an opening census and sample before the update, then two whole-component closing samples, each bracketed by the version and digest of the same open binary FD and MAIN/BRIDGE generation pins. It never uploads, rewrites, reformats or restarts a profile. Only the exact selected binary may change. The applied rows and previous snapshot must agree; expressly pending never-applied links do not expand the cohort. A legacy snapshot without binary digests can only use a complete fresh pre-update sample joined to its existing applied/profile evidence and any recorded numeric core hints. This does not prove which binary ran before that sample. A previous complete binary witness, when present, must match exactly. The current stock REALITY compatibility gate uses the settled options and observes both endpoints; it does not adapt an incompatible fingerprint.

Publication updates only the snapshot generation and core hints/identities, using the exact original document including its version/generation in a single native Mongo transaction. Rebuild writers are excluded by the original owner; the census is checked again inside the transaction and after a one-shot majority commit. The snapshot readback outside the transaction is primary/majority. If the commit result or handback is uncertain, the original non-stale owner stays retained; no automatic rerun or resettlement follows it. This is not a fence against arbitrary out-of-band host or Mongo writers.

`readCoreSnapshotStatus({nodeId, Node})` is a read-only card advisory and exposes only one of these error codes, or `undefined`. Ordinary short-scope and reserve Preview consume the same generation-bound reason. A verified successor is taken through the existing stock Preview guards and adds fresh identity checks; it is not Apply consent.

| Code | Meaning |
| --- | --- |
| `REBUILD_CORE_SNAPSHOT_UNSUPPORTED` | No supported snapshot proof, or an incompatible core/profile option. |
| `REBUILD_CORE_SNAPSHOT_MISMATCH` | The original applied inventory, identity, binary or exact profile bytes did not match. |
| `REBUILD_CORE_SNAPSHOT_UNKNOWN` | Snapshot settlement was not acknowledged under the original owner. Do not retry blindly. |

## Explicit snapshot recheck

An authenticated panel session can submit the CSRF-protected recheck from the affected node's card. The server accepts only the original `MISMATCH` or `UNSUPPORTED` marker for that node and the current snapshot generation. `UNKNOWN` does not permit a recheck. The card's GET is advisory and does not connect to any node.

The service holds the Rebuild owner and the component's node queues. It opens fresh read-only SSH channels for each of two complete passes, checks the core version and digest, and compares the exact MAIN and BRIDGE bytes and their file generations. Both passes must agree with each other and the applied profile evidence. Already recorded peer core identities must still match. The action never updates Xray, writes profiles or restarts services. A connection failure is reported separately from an observed mismatch.

Only after those checks does a single Mongo transaction replace the snapshot's generation and core hints and delete the exact original marker. Neither change is acknowledged until primary-majority readback confirms both. A lost commit reply still returns `UNKNOWN` and retains the component writer fence, even if the transaction committed. The service does not replay the transaction or restore a deleted marker after an uncertain commit.
