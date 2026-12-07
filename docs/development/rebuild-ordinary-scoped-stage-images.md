# Ordinary per-inbound relay selector: exact stage images

`deriveOrdinaryScopedStageImages` in `src/services/rebuildOrdinaryScopedStageImages.js`
is a synchronous, private input builder, not a route classifier, transport or
activation capability. `undefined` is a refusal, never permission to use a
broader writer. The ordinary flag must be absent, not `0` or an empty string.

## Inputs and outputs

Use it only for a classified, confirmed edit of `relayExitNodeId` on **one
existing** portal extra inbound: inherit → relay, relay → another relay exit,
or relay → inherit. `previousExtras` is the ordered, independently verified
applied descriptor roster; `composition.nodes` carries the actual draft and
original extra-publication receipt. Stable ID, index, tag, client settings and
all other selectors must match. Conversion to/from an explicit direct-link
selector is not this operation.

Pass trusted `portalId`, `inboundTag`, `admissionSha256` as in the
[activation contract](rebuild-ordinary-scoped-activation.md), its full node
cohort (`nodes`, including DIRECT authority where installed), the complete
private settled link rows (`links`), and the ordinary stock `composition`
inputs with the corresponding `prepareLinks` working rows. No concurrent
physical/link-policy edits, removed edges or account-scope options. Absence of
DIRECT for any relay must be established by the caller, not inferred from the
absence of a config fragment. `followRelayStates` must reflect that admitted
inventory. If available, pass the verified external port reservations in
`composition.occupiedPortsByNode`; that does not replace native port checks.

For every `nodeId` and both `profile` values:

| Input | Record contents (in addition to slot identity) |
| --- | --- |
| `before` | independently admitted raw `sha256` and native `generation` |
| `current` | freshly observed `bytes` (`Buffer`), `sha256` and `generation` |
| `target` | verified stock candidate `bytes` (`Buffer`), no claimed generation |

The builder requires actual raw SHA and generation agreement and independently
recomposes both estates. It compares complete configs (both ends' actual tunnel
settings, default outbound, ordered rules, subscribers, MAIN and BRIDGE). The
strict JSON codec accepts whitespace and key order, not duplicate keys or
lossy encodings. Unchanged files always retain the current raw bytes. Changed
terminal files use the exact accepted target bytes. The composed predecessor
also has to agree with the full extra-publication receipt; the selected
publication successor is checked so `routeOnly` changes cannot silently leave
an old managed-inbound digest behind.

The result is `{plannerInput, cas, cutover}`. `plannerInput` contains the four
private byte rosters, exact derived ownership and orders, with an admission
hash binding the supplied confirmation digest, physical inventory, selector
and publication inputs, before generations and all actual stage hashes. Do not
log or expose the byte rosters. `cas.before` repeats the verified whole-cohort
opening pins; `cas.after` is the expected terminal SHA roster, **not** a set
of new generations. Publication digests likewise do not execute a DB CAS.
`cutover` identifies the two stock **default** route outbounds and whether the
selected inlet's `routeOnly` changed; it is not a claim about first-match
traffic, including traffic denied by ACL or sent via Geo. A composed
fail-closed default is `outboundTag: 'block'` with `receiverId: null`.

## Stage ownership

1. **Prepare:** downstream relay MAINs first in payload-graph order (reverse
   topological), retaining old channels and all old client routes. On a new
   native reverse first hop, add the new **dormant portal listener** at the
   end of prepare so the relay dialer can join before switching the rule.
   On a forward first hop, the new portal dialer is added with the switch.
   Reusing an already present wire never invents a prepare write.
2. **Switch:** only the selected portal changes. Use the exact override at its
   composer position after shared Geo and before shared default; on withdrawal
   use the exact stock absence of that rule. A selected subscriber's exact
   `sniffing.routeOnly` change, if present, happens here, not before the switch.
3. **Cleanup:** source first in payload-graph order, removing only obsolete
   derived wires and their private rules. A retained wire is not retired just
   because the selected inlet stopped using it; a sibling or legacy policy
   may still own it. Check tag/virtual-tag references and MAIN/BRIDGE bind
   conflicts for the union, not just the two individually valid endpoints.

Ownership comes from `buildTransitChannels`' exact per-side artifact and
policy sets, not scanning for a prefix. A dedicated ingress can own several
rules (domain, IP and default); all remain in stock order. A change to legacy
`rebuildExit` (including carrier creation/removal or a conversion of legacy,
primary or shared policy) is a **separate operation** and is refused, not
encoded as extra-inbound ownership. Foreign changes, including changes to
shared-rule predicates, `domainStrategy`, sniffing of a retained unselected
inlet, or BRIDGE, similarly fail closed. No new non-TCP derived wire capability
is added; reuse of an unchanged stock transport remains possible when the
composer and its applied evidence support it.

## Remaining ordinary integration

The existing `planOrdinaryScopedActivation` accepts the narrow forward case
with fresh receiver inbounds and no selected inlet edit. In particular:

- An explicit **relay → inherit** operation has an exact empty prepare order
  and no `next` override. V1 requires the receiver in `prepareOrder` and a
  present singleton `next` override with a changed outbound. A successor must
  allow an empty prepare image when both path preimages are already present,
  authorize exact removal of this one positioned rule, and validate the actual
  inherited fallback against the compiler proof (including a fallback over the
  same wire, a direct bridge, or stock `block` with no receiver). Only retire
  old channels after that cutover proof. This is a new
  confirmed operation, not compensation by replaying the V1 ACK prefix.
- Reverse channels may use a virtual receiver ingress from the dialer, not a
  static inbound in relay MAIN. Validate the exact virtual ingress and both
  endpoints, and permit the exact dormant reverse portal listener as the final
  prepare step. V1's relay rule scope only recognizes physical inbounds and it
  disallows a portal prepare step. Do not put a fake inbound in the image.
- Admit a selected `routeOnly` transition only as an exact field-only change
  of the existing inlet at cutover; no client roster or agent config edit.
  Settle the corresponding extra-publication receipt using the original CAS.
- Join `cas.before` to the initial comparison under the same held native
  boundary, not merely to whichever generation V1 first observes with the
  right SHA. Carry forward only newly independently verified generations. Keep
  DB confirmation, complete inventory, original writer exclusion, native CAS
  and agent drain, no-effect receipts, phase-specific traffic/runtime proofs,
  and business settlement in their existing authority layers.

The helper is not mounted. It does not enable the serial flag, provide the
missing native adapter or qualify restart or live Xray traffic.
