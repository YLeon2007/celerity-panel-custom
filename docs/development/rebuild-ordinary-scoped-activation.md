# Ordinary scoped activation: integration contract

This is an internal planner and one-shot runner, not a mounted Apply route or a
stock SSH adapter. The ordinary coordinator still owns request classification,
confirmation, composition, and DB publication. Keep `C3_REBUILD_CHAIN_APPLY`
absent (empty and `0` are not equivalent). Do not route unknown requests, or
requests for which the proof/adapter is unavailable, to the broad pair writer.

## Plan input

Call `planOrdinaryScopedActivation` in `rebuildOrdinaryScopedApply.js` with:

- `portalId`, `receiverId`, `inboundTag`, `ruleTag`: the **existing, selected**
  extra portal inbound, its exact composer rule, and the receiving relay for
  the new dedicated channel. This helper does not infer operation type from
  the request, profile diff, tag prefix, or absence of the serial flag.
- `admissionSha256`: digest of the exact authorized confirmation, applied
  preimages, graph, profile provenance and host bindings used by the caller.
  Compute this inside the trusted coordinator; never accept a posted digest.
- `nodes: [{id, role, direct?}]`: full admitted cohort (including observational
  peers), lowercase ObjectId strings, roles `portal|relay|bridge`. `direct`
  is the exact native authority digest for a relay with an installed DIRECT
  path, not a hash of a JS card or of an optimistic network status. Only omit
  it when the original state/binding proof establishes no installed DIRECT.
- `before`, `prepared`, `switched`, `after`: each is an array of exact
  `{nodeId, profile: 'main'|'bridge', bytes: Buffer}` for both files of every
  node. `before` is observed on disk and joined to the applied graph, not a
  reserialization or pre-drain candidate. Carry untouched bytes unchanged
  through all images. JSON images use the stock codec (with optional
  whitespace/key order); duplicate members and lossy normalization are
  refused. Complete the join with the native installed service generations.
- `ownership: [{id, inbounds, outbounds, rules}]`: explicit composer-derived
  private transit tags. Verify ownership, full references, transport/listener
  tuples and precedence on the confirmed graph before supplying the images.
  Do not include shared/default routing, primary clients or unrelated extras.
- `prepareOrder` and `retireOrder`: exact node orders for their changed MAIN
  images as derived from that graph. Prepare adds the receiving relay channel
  before the single portal switch. The old channels exist through `switched`;
  only `after` removes obsolete channels, never newly introduced ones.

`undefined` means the narrow planner cannot admit the evidence; it is not
permission to use a different writer. A successful plan is an opaque,
request-local frozen object and is consumed once. It describes exact MAIN
transitions; no BRIDGE or unchanged-SHA profile is replaced. This lane does
not add or drop subscribers and does not edit `cc-agent` config. The separate
ordinary membership successor can admit a semantically equal existing agent
JSON (object key order/formatting only); it still returns the original raw SHA
and native generation/metadata and exact inverse bytes remain mandatory.

## Runner and proof adapter

Call `activateOrdinaryScoped({plan, journal, artifacts, adapter, verify, retain,
settleBusiness, verifyBusiness})` inside the *original*, non-stale-unlockable
`makeLocks().run(..., {allowStaleUnlock:false})` with `withNodes` around the
whole cohort. Pass its original callbacks and wait through the outer lock's
handback before reporting a result. Establish the adapter's availability
**before** considering an operation admitted. Use the provisioned 0700 local
journal and authenticated artifact store with their existing fsync, trusted
pathname/UID and key assumptions. The durable global fence carries the full
cohort, including read-only peers; no other panel writer may enter it.

`adapter.protocol = 'ordinary-scoped-exact-v1'` marks the internal contract:

- `verifyScope(identity) -> true`: reprove the exact accepted DB/confirmation,
  binding, same original connections and remote effect exclusion. Read-only;
  no new generation, credential fallback, reconnection, or assumption that
  panel node locks exclude local agents or independent native writers.
- `readProfile(nodeId, profile) -> {sha256,generation}`: fresh independent
  on-host exact raw hash and stable generation identity (canonical string
  encoding of the admitted native generation). `readDirect(nodeId) -> sha256`:
  fresh native authority digest binding the admitted host and exact installed
  DIRECT receipt/network. Both must refuse missing/partial evidence. DIRECT
  is checked across the entire cohort at preflight and again before the first
  effect. `verifyScope` must enforce continued authority thereafter.
- `dispatch(ctx, submit)`: once, on the held client, return **the receipt from**
  `await submit(async ({before, desired, expected, journalHead}) => nativeReply)`.
  `ctx` is `{identity, phase, nodeId, stepId, direction}`; `identity` is
  `{scope,operationId,fenceId,planDigest}`. `submit` follows sealed exact images
  and an fsynced/reopened intent, live lease checks, and the original journal
  identity check. The inner native action must itself enforce exact preimage
  bytes and generation at final host CAS under native exclusion, verify
  current binding/authority at handoff, leave BRIDGE and agent config intact,
  and join stop/restart, reconciliation and native health. No effect outside
  the callback, detached commands, blind file copy, automatic retry or hidden
  recovery. If a drain changes the planned preimage, cannot reproduce managed
  users exactly, or cannot prove no effects, return unknown (not a refusal).
- `verifyNative(ctx, nativeReply) -> {outcome,pin,evidence}`: consume the typed
  reply only from that exact callback. `pin` is the observed MAIN pin and
  `evidence` is a bounded, nonempty Buffer binding the operation, step,
  direction, exact operands and native result. `applied` requires joined
  runtime and exact successor generation. `refused` requires a native,
  operation-bound certificate of **no effect**, including no pending native
  job; a matching readback is additionally checked but cannot prove refusal
  on its own. Refusal permits inverse only for the fsynced ACK prefix, in
  reverse order. Any failed or uncertain inverse stops immediately. Do not
  classify generic SSH errors, nonzero exits, EOF, lease loss or incomplete
  runtime/health evidence as refused.
- `provePath(phase, identity, pins) -> Buffer`: validated, bounded, nonempty
  proof of the exact route under the same boundary and MAIN+BRIDGE generation
  pins. `prepared` proves the published receiving/suffix path and preservation
  of the current route before cutover. `cutover` proves the actual selected
  portal-to-new-receiver route before retirement and that old channels are no
  longer needed. `final` proves the complete target; `restored` proves the
  complete old path after compensation or a first-step refusal. A failed
  proof retains the fence, even when writes are byte-correct. Independent
  runtime, managed-user and link proof are required, not just digests.
- `close() -> true`: join/confirm disposal and absence of outstanding effect
  authority, once. Close success cannot turn unknown into a known result.

`settleBusiness(terminal, check) -> true` runs only for `applied` and must
confirm the exact authorized ordinary business CAS (draft/applied routing,
link health/profile pins as appropriate, and any required user/runtime
settlement). `terminal` carries `{identity,status,head,mainPins}`; use the
independently read terminal hashes, not candidate digests. `check` is the
awaited proof gate before dispatching settlement; after the business CAS,
`verifyBusiness(terminal) -> true` must independently confirm the exact new
DB state, or the unchanged DB state for `refused`/`rolled-back`. This reader
must remain usable after writer close and outside the node callback. No
settlement replay on missing commit or release ACK. Native journal status
`applied` alone does not prove business publication or lock handback.

Returned dispositions have `retryAllowed:false`: `not-dispatched` for a
clean pre-promotion preflight refusal, `refused` for certified first-handoff
no effect, `rolled-back` for a certified refusal followed by exact inverse,
`applied` for successful settlement. `REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN`
(after possible effects) means preserve evidence and fence. The outer lock
may instead report `REBUILD_LOCK_RELEASE_UNCONFIRMED`; an absent row after a
lost delete reply is not a successful handback. V4 journal files are readable
for inspection, but neither a legacy release ticket nor cold resume/retry is
authorized. The telemetry-only exception uses a strict marker, age, absence
of a live local owner and one exact majority delete; it never clears a v4
fence or an unmarked/mixed generation, or replays that telemetry sample. It
relies on the stock single-panel writer model and only covers CAS-bound
health metadata, not topology, Xray state or general DB mutation.

## Shipped primitives and bounded gap

`rebuildOrdinaryMembershipApply.js` and `rebuildMembershipReceiver.py`
provide the stopped-agent/native capture and exact config lifecycle for
single-node membership. `rebuildOrdinaryLifecycle.js` can independently
observe MAIN/BRIDGE pins. `rebuildTransport.js` exposes pair staging and
publication and a pinned `openMainWindow`; `rebuildTransitMainWindow.py`
implements exact CAS inside the native MAIN window. DIRECT host observation
and serial MAIN have useful native binding/proof pieces. The serial authority
provider in `rebuildMainAuthority.js` explicitly requires `=1`; reusing it
by broadening that flag is not this integration.

At the assigned baseline, none of these interfaces provides the whole
ordinary multi-node adapter above. In particular, `rebuildTransitMainWire.py`
explicitly does **not** grant no-effect/replay authority from a refusal or a
missing ACK. The generic pair dispatch and stopped-agent SSH failures do
not certify no effect either. A bounded prerequisite is a held native scoped
writer that covers exact agent drain/MAIN CAS and restoration, exports a
separately verified operation/step-bound no-effect result, and supplies the
phase-specific path and terminal runtime proofs. The coordinator must also
produce exact transitional images and prove native phase/scope integration.
No stock adapter, request classifier, production rollout or live dataplane
qualification is supplied by this patch. The local runtime test uses real
file journal/artifact/lock code with disposable profile files and modeled
native receipts, Mongo predicates and business settlement.
