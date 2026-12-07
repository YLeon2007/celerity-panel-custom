# Ordinary scoped activation: integration contract

This is an internal planner and one-shot runner, not a mounted Apply route or a
stock SSH adapter. The ordinary coordinator still owns request classification,
confirmation, composition, and DB publication. Keep `C3_REBUILD_CHAIN_APPLY`
absent (empty and `0` are not equivalent). Do not route unknown requests, or
requests for which the proof/adapter is unavailable, to the broad pair writer.

## Plan input

The trusted caller classifies and confirms an edit to `relayExitNodeId` on one
existing portal extra inbound. Feed the confirmation digest, applied graph,
complete cohort, stock composition and native opening observations to
`deriveOrdinaryScopedStageImages`. Call
`planOrdinaryScopedActivation(images.plannerInput)` with the exact object it
returns in the same process. The planner verifies all copied stage bytes
against the producer's private digests. A reconstructed object, injected tag
list or modified image is refused. The complete input and phase rules are in
[the stage-image contract](rebuild-ordinary-scoped-stage-images.md).

The opaque plan is frozen and consumed once. It covers MAIN changes for
inherit → relay, relay → relay and relay → inherit, with receiver and suffix
preparation before the selected portal cutover and source-first retirement.
An installed route may need zero prepare writes. The prepared and cutover
proofs are required even for a single-step plan. Only changed MAIN files are
replaced. An unadmitted plan returns `undefined` and must stop the operation.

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
  encoding of the admitted native generation). The runner compares both
  fields with `cas.before` across the whole cohort before promotion. Further
  checks use the last independently verified and journaled pins.
- `readDirect(nodeId) -> sha256`: fresh native authority digest binding the
  admitted host and exact installed DIRECT receipt/network. The runner checks
  every installed DIRECT in the full cohort, including read-only peers, at
  preflight, before entering the first `dispatch` and at its submission.
  Both readers must refuse missing or partial evidence. `verifyScope` must
  establish any admitted DIRECT absence and enforce continued authority.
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
  proof under the same boundary and MAIN+BRIDGE generation pins. Bind the
  adapter to the matching `cutover` and phase images at construction. For
  `prepared`, prove preservation of the current route and readiness of the
  new receiver/suffix before switch. A new forward portal dialer is installed
  at cutover. A reverse dialer can wait for its dormant portal listener during
  prepare, and the prepared proof must establish that the connection is ready
  by that barrier. With zero prepare writes, prove the already installed
  fallback or its stock fail-closed behavior. For `cutover`, prove the actual
  selected route or fail-closed behavior and that retirement is safe for all
  consumers, including preserved policy. `final` proves the complete target.
  `restored` proves the complete old path after compensation or first-step
  refusal. Every proof requires independent runtime, managed-user and link
  evidence as applicable. A failed proof retains the fence.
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
requires preserving evidence and the fence. That includes an unconfirmed
promotion or a failed mandatory proof after promotion. The outer lock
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

The offline tests join the stock composer and planner with the real journal,
artifact and lock code on disposable profile files. Runtime and Mongo proofs
are supplied by local fixtures.

### Held native guarded STOP

The trusted Python receiver bootstrap may add an exact `scopedStop` object
with `scope`, `operationId`, `fenceId` (lowercase hyphenated UUID strings),
`planDigest` (64 lowercase hex), and `nodeId` (24 lowercase hex). A DIRECT
grant must name the same node. This selects a separate held-only grammar
and is mutually exclusive with `agentConfig` rollover. Bootstrap authority
comes from the original authenticated caller and peer. The host inherits
that scope and verifies the local flock, boot and loaded agent authority.

1. ACK `{"action":"hold"}` and use the original channel throughout. Send
   `{"action":"read","stepId":"step-1","direction":"forward"}`. Step IDs are
   `step-1` through `step-128` and directions are `forward` or `rollback`.
   Each `(stepId,direction)` is consumed on read, including discard/refusal.
2. The usual read `{ok:true,value:{data,metadata,generation,xray}}` adds
   `agent` (`[MainPID,InvocationID]` like `xray`) and
   `bridge:{sha256,metadata,generation,invocationId}`. Metadata is
   `[mode,uid,gid]`, generation is `[dev,ino,ctime_ns]` as decimal strings,
   and PID is a JSON integer. BRIDGE's invocation is the observed active
   loaded manager generation or `null` when absent from the active roster
   with the job queue idle. That observation alone does not prove BRIDGE
   listener ownership. Both files must be present. Hash the decoded MAIN
   `data` and compare both raw hashes and generations with the original
   independent pins. Check the admitted runtime generations as available.
3. Send `{"action":"stop","beforeSha256":"<lowercase hex>"}`. Compute
   `beforeSha256` over UTF-8 compact JSON (no spaces or LF) of the array
   below. Use the independently pinned operands and their checked held
   observations. Echoing a fresh read without those comparisons can adopt
   a different generation.

   ```text
   ["rebuild-main-stop-before-v1",
    [rawMainSha256, main.metadata, main.generation, xray],
    [rawBridgeSha256, bridge.metadata, bridge.generation, bridge.invocationId],
    agent]
   ```

4. A STOP ACK is exactly `{"ok":true,"value":null}`. The existing capture,
   publication and verify frames follow. Scoped capture requires the same
   exact MAIN preimage after the joined drain, the original BRIDGE pin, and
   exact managed client arrays in the target. It returns the authorized
   target bytes verbatim. The stock agent can flush MAIN independently of
   the flock, including on shutdown. The native STOP rereads exact files
   after manager preflight, then capture checks them again after depletion.
   A change after possible STOP, a manager fault, or a missing ACK leaves
   the outcome unknown. The sequential observations cannot exclude an
   independent administrator, scheduler, or writer at the syscall boundary.
5. The only typed no-effect frame is
   `{"ok":false,"reason":"REBUILD_MAIN_STOP_NO_EFFECT","bindingSha256":"<lowercase hex>"}`.
   `bindingSha256` is SHA-256 of compact UTF-8 JSON of
   `["rebuild-main-stop-no-effect-v1",scope,operationId,fenceId,planDigest,nodeId,stepId,direction,beforeSha256]`
   in that exact order. It is an authenticated channel receipt for the
   submitted operands, not a MAC or proof that independent files are still
   unchanged. It is emitted only for an affirmative operand mismatch before
   the fixed STOP child could be entered, after clean step disposal and
   rejoining the original live operation hold with an idle manager. Generic
   errors, EOF, `discard-read`, and release cannot substitute for the frame.
   Keep that hold for any separately authorized inverse of the acknowledged
   prefix. Independently recheck the required pins and path. `release` ACK,
   input EOF and clean process exit together join the operation's disposal.

The Python capability and bundle are available offline. The ordinary
multi-node adapter still owns original channel admission and per-frame
authority, phase-specific path/terminal proof, and business settlement.
