# Pure rebuild profile contract

`src/modules/relay-l2tp/services/rebuildTopologyComposer.js` exports the synchronous
`composeRebuildProfiles({ nodes, links, usersByNode, affectedNodeIds, panelTls, dialerVersions })`.
The historical `dialerVersions` option is a `Map` of numeric Xray triplets keyed by node ID. REALITY composition requires entries for both endpoints; production callers probe them directly and offline fixtures supply both explicitly.
It uses the normal Xray client generator and the topology hop primitives, not the
strict frozen-deployment planner. It performs no environment, certificate-file,
database, service or network I/O; it does not grant authority to apply a profile.

## Inputs

- `nodes`: hydrated plain/lean Xray descriptors (`id` or `_id`, `type: 'xray'`,
  `role` or `cascadeRole`, `ip`, `port`, `xray`, and any deny ACLs). Preserve the
  actual `xray` settings, including `extraInbounds`, and listener ports. Edges go
  from a portal/relay to a relay/bridge; only bridge nodes terminate the cascade.
- `links`: explicitly admitted **desired** descriptors (`id`/`_id`, `source` and
  `target` or persisted `portalNode` and `bridgeNode`), with real `tunnelUuid`,
  `tunnelPort`, and tunnel settings. String and BSON ObjectId keys work; populated
  endpoint references may contain `id`/`_id`. Reverse is the default; mixed
  forward/reverse is per edge. `active: false` and `lifecycle.state: 'deleting'`
  links are skipped. `status` and `autoDeploy` are **not** admission: pass pending
  links only when explicitly selected for rebuild, not via an all-active query.
- `affectedNodeIds`: exact array of IDs to emit, or omit to select all provided
  nodes. Every desired edge incident to an affected node must have **both** ends
  in scope. The caller supplies the full relevant link inventory and includes
  old endpoints that were detached by the edit. Disjoint components not in scope
  are not emitted. Input array order does not affect graph decisions or output.
- `usersByNode`: a `Map` or object keyed by node ID. Values are already resolved,
  enabled/assigned Xray users with `xrayUuid` and `userId`; a missing key means
  no users. Enrollment, assignment/group resolution and subscription filtering
  remain the caller's responsibility. Users are placed only in real VLESS MAIN
  inbounds, never in tunnel listeners. The normal transport, REALITY/TLS,
  fallback handshake, flow and API generation still applies.
- `panelTls`: if needed, pass the already resolved `{ serverName, certificate,
  key }` (PEM line arrays), obtained outside the pure function. Required for
  `tlsSource: 'panel'` client listeners or tunnel TLS when `tlsServerName` matches
  the supplied panel name. Supply the actual panel name when using TLS tunnels
  so the generator can distinguish panel TLS from remote cert-file TLS. Manual
  node TLS comes from the descriptor; ACME/self-signed modes emit node-local
  cert paths. Treat inputs and output configurations as sensitive.

## Routing semantics

Smaller `CascadeLink.priority` wins (the existing persisted default is `100`).
Each portal/relay applies domain/IP geo rules before its default rule. Geo ties
are ordered by link ID; assign distinct priorities to overlapping geo policies
when priority must decide the winner. Geo-enabled edges need at least one
nonempty selector; they cannot become defaults. Dead geo edges block matching
traffic when there is another usable exit. A default uses the existing
`selectActivePath` duplicate-priority refusal for eligible non-geo successors;
structurally dead successors cannot win. An upstream hop to a geo-only relay can
carry geo traffic, but the relay blocks its own unmatched traffic. No live
health probes, balancing, or automatic failover are performed. `IPOnDemand` is
used for emitted geo IP rules; fully closed nodes omit geo rules and do not
resolve destinations for geo selection. Domain-based policies downstream of a
reverse hop require preserving sniffed hostnames in the actual destination, so
where needed upstream client/forward-hop sniffing uses `routeOnly: false`.

Blackhole is the first outbound. No classic direct/proxy ACL is carried into a
managed profile; only rejects are retained. The only explicit freedom is on a
connected bridge's internal transit, not its MAIN clients. Reverse control
rules are scoped to their link tags before payload policy. Invalid topology,
partial scope and collisions throw; no partial profile array is returned.

## Return value and L2TP handoff

The exact result is `Array<{nodeId: string, profile: 'main' | 'bridge', config:
object}>`: one MAIN and one BRIDGE per affected node. The order is deterministic
but is **not** a deployment order.

| Node | `main` | `bridge` |
| --- | --- | --- |
| Portal / relay | Client/API listeners, all its graph artifacts and routing | Inert cleanup config |
| Connected bridge | Client/API listeners; client traffic blocked | Internal tunnels and explicit transit egress |
| Detached node | Client/API listeners; client traffic blocked | Inert cleanup config |

An inert BRIDGE contains blackhole only and no listeners, reverse blocks or
forward/dialer outbounds. The caller should replace/remove old owned fragments
on **both** profiles, without starting an unnecessary sidecar. In particular,
a relay previously running its graph in BRIDGE requires an owned listener
handoff before starting replacements in MAIN. Physical co-location, port claims
outside these two profiles, compatibility with the installed Xray binary, and
atomicity/rollback of service application are not decided here.

For installed follow-relay states, the composer calls `attachLocalFollowRelay` in **MAIN**. The stable loopback SOCKS joins the subscriber deny rules and then the same geo/default rules as ordinary clients, including `block` without an exit. It does not join API/control routes or become a user-management inbound. Sniffing happens on the listener making the decision. The composer emits the existing transparent ingress in the candidate; it does not install PPP, change firewall rules or restart services.

### Per-account exit projection

`composeRebuildProfilesWithAccountExits` accepts the same profile inputs plus
`accountExitsByRelay` (a Map or record of `{ ipAddress, exit }` rows by relay),
`resolveAccountExit(compiledGraph, relayId, exit, { chainApply })`, and optional
`occupiedPortsByNode` (a Map or record of reserved port arrays by node). An
explicit `exit` is `{ nodeId, relayGeo }`; omit it or pass `null` to inherit
the existing relay policy. Only installed follow-relay nodes can have explicit
assignments. Multi-hop choices still require `chainApply: true`.

The result is `{ profiles, accountPortMapByRelay }`. Only the map contains the
explicit IPv4 source-to-port rows, sorted by address within each relay. A single
effective policy uses `relay-l2tp-x-<exitId>` whether the selection is geo or
no-geo. Selections on the same path with identical ordered terminal geo links
share that listener (e.g. when the terminal relay has no geo links). When both
policies are selected and differ, the base listener serves `relayGeo: true` and
`relay-l2tp-x-<exitId>-no-geo` serves `false`. Both retain the private/control
plane guards and subscriber deny rules. Inherited traffic keeps the original
listener and policy.

With the graph and port reservations fixed, changing account assignments without
changing the set of effective policies leaves profile bytes unchanged. Base
ports keep their original hash and probe order; `-no-geo` listeners allocate
after all base ports. Adding or removing base listeners or changing reservations
can move ports under collision. When a no-geo-only exit gains a distinct geo
policy, its no-geo accounts move off the base port. That is a profile-and-map
change, not a map-only change: the old map must not target the repurposed base
port. The composer returns a matching map and profiles but does not install
either.

## Serial MAIN: fence refusal diagnostics

A new v3 cutover can record an allowlisted `fencePredicate` on a fence stop.
The same ID appears in the C3DIAG `rebuild.main_fence.refused` event and can
appear in the Apply refusal or retained-lock inspection. An `-unavailable`
ID means the check did not produce a usable observation, not that its input
was observed to be false. An absent ID is not a diagnosis: historical
journals are read as written and are never backfilled.

The ID does not authorize Apply, retry, or lock release. The first fence
still stops before capture or intent, and `not-dispatched` does not imply
that the panel lock was handed back.

## Serial MAIN: last withdrawal step left UNKNOWN

`agent-reconcile` is saved before its action. A tail with the withdrawal's
last intent at this checkpoint, no last ACK, and no `finish` is not an applied
withdrawal, even when MAIN matches `publication-forward-desired` byte for
byte and client traffic works. Reconcile precedes the fenced `/sync`, final
native `verify` (including the DIRECT receipt where present), and step ACK.

For a same-origin authenticated panel session, `GET /api/cascade/rebuild/lock`
can report the retained phase/checkpoint. It does not contact nodes or
complete the operation. `POST /api/cascade/rebuild/release-cutover` is only
for a proven `not-dispatched` operation, not this tail. The serial provider
has no fresh-process observation/recovery authority. Do not repeat Apply or
`/sync`, restart services to induce a clean result, or edit the lock, journal,
MAIN, DIRECT receipt or Mongo publication by hand. Preserve the journal and
encrypted artifacts and leave the lock in place.

The narrow completion path requires a dedicated recovery action, not a
normal Apply. It must claim the exact retained lock and journal head without
releasing either, prove the previous writer drained and hold fresh native
writer exclusion. Reopen the exact plan, ACK prefix and pending publication
artifacts. Under that exclusion reprove all peers, including the confirmed
MAIN and runtime generations, the final node's exact MAIN, loaded runtime and
complete managed-user inventory, and the applicable DIRECT lineage and
network state. A stale DIRECT receipt needs a separately fenced native repair;
it cannot be skipped for a Mongo-only completion. Require the original typed
Mongo preimages (or an independently authenticated equivalent); the original
invocation held them in memory, and a fresh read unbound to that invocation is
not their replacement. On proof, bind a **new recovery receipt** to this lock
and journal head, make one exact publication CAS with majority readback, then
use owner-checked handback. Never manufacture the old ACK or `finish`. If a
required proof is missing, remain UNKNOWN.

For new attempts, panel-only warnings `rebuild.node_user_sync.refused` and
`rebuild.main_fence.refused` name the failing boundary using fixed `stage`
and/or `checkId` labels. They neither expose the evidence nor change retry,
public errors, or recovery eligibility. They cannot diagnose an earlier run
that did not emit them.
