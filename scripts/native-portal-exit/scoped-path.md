# Scoped route observations on serving Xray generations

`planOrdinaryScopedPathObservations(stageImages, { fallbackIP, geoIPs })` accepts the private `plannerInput` issued by `deriveOrdinaryScopedStageImages`. It checks the exact bytes of all four estates and derives the same activation plan digest as the ordinary planner. The fallback IPv4 address and the per-selector IPv4 witnesses are inputs to `TestRoute` only. Select a fallback outside the policy's GeoIP, control-plane and private ranges. The serving router must confirm the expected results. A missing witness, an ambiguous sampled case or an unexpected result fails the observation.

`createOrdinaryScopedPathObserver({ plan, deadline, verify, readHost, testMain })` returns `observePath(phase, identity, pins)`. The deadline is an absolute `performance.now()` value from the existing operation. The original caller authenticates the host, holds writer exclusion and supplies its acknowledged MAIN and BRIDGE file pins. `readHost` independently samples those files, the serving Xray process tuples and the exact owned listener roster. It must check explicit absence of retired ports. `testMain` brackets the read-only API calls with its own checks of the same MAIN generation and exclusive loopback socket. Both callbacks must echo their request binding. The observer performs separate opening and closing observations on every host and rejects reuse after failure or terminal completion.

| Phase | Serving observations |
| --- | --- |
| `prepared` | The old portal fallback remains active. Check the new suffix at its own relay ingress contexts, along with the configured carrier and its listener. |
| `cutover` | Check the selected portal fallback and downstream relay route choices on the switched estate. Both carrier inventories are still installed at this point. |
| `final` | Repeat selected route checks and verify retirement through the live MAIN outbound and ordered rule inventories and absence of scoped listener ports. |
| `restored` | Check the original route choices, handler and listener inventories, accepting newly restored MAIN file/process generations from the caller. |

The returned `serving-router-observations` object records the phase, host tuples, hashes of exact sampled route results, ordered rule and configured outbound projections, and the named VLESS email census. Literal nonmatch, GeoIP-hit and private-block contexts distinguish policy precedence when the tags differ. The primary inbound and the existing follow-relay PPP handoff, protective rules and shared relay ingress receive separate samples. There is no change to the generated PPP policy or listener configuration. The named-user census covers exact email, UUID, flow and level in the runtime email index. The observation depends on authenticating the host callbacks and the concrete serving API in every phase.

## Coverage and Apply gate

The existing held receiver only accepts one bootstrap route set over its managed VLESS ingress tags. It cannot request phase-specific arbitrary relay ingress contexts or read a BRIDGE router. Stock BRIDGE profiles expose no routing API. Domain cases on resolving routers can invoke DNS and are recorded as gaps. `ListRule` supplies ordered rule and action tags. Its replies omit predicates, which are sampled through separate `TestRoute` calls. The fixture verifies Xray listeners, process generations and the MAIN API. Active PPP sessions, the kernel TPROXY policy, cc-agent/systemd continuity, reverse-worker traffic, BRIDGE dispatch and the subscriber-to-origin payload are outside this evidence.

`createOrdinaryScopedPathNative({ transports, touched, verify })` supplies the two product callbacks. `touched` is the set of hosts with original held MAIN windows. The host checks that the receiver holding the stock directory flock belongs to the same SSH connection, samples the owner before and after the read, and keeps that owner pinned across callbacks. The transport must support `observeMain(command, { stdin })` with bounded binary stdin on its original connection. The helper binaries are staged alongside the existing MAIN proof. Each host runs the scoped helper from a sealed memfd. The outbound inventory permits only dynamically registered reverse tags derived from the exact pinned MAIN image. Reverse worker readiness requires its own evidence.

Ordinary Apply has no existing authority for an end-to-end probe credential, a verified origin or a packet observation on every hop. `transit-proof.cjs` builds a separate lab pair. That pair and the observations here cannot satisfy the adapter's `proveRoute` cleanup gate. A production caller must retain the scoped activation refusal until it can supply the independent path proof. This branch adds the observation API and an offline executable fixture. It adds no writer or remote dispatch.

## Offline replay

From the repository root, use already-present Node dependencies, Go modules and the pinned Xray 26.11.9 binary. `work` is an existing private directory under the scratch root. `nodebin`, `xray` and `deps` are absolute paths.

```sh
env GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOWORK=off GOENV=off CGO_ENABLED=0 \
  go -C cc-agent build -mod=readonly -p=2 -trimpath -o "$work/scoped-path-rpc" \
  ../scripts/native-portal-exit/scoped-path-rpc.go

env -u C3_REBUILD_CHAIN_APPLY NODE_ENV=production NODE_PATH="$deps" \
  C3_CUTOVER_PARENT_NETNS="$(readlink /proc/self/ns/net)" \
  unshare -Urn --fork --kill-child=SIGKILL /bin/sh -ec '
    /usr/sbin/ip link set lo up
    umask 077
    exec /usr/bin/timeout -k 3 60 "$@"
  ' fixture "$nodebin" scripts/native-portal-exit/scoped-path.cjs "$xray" "$work/scoped-path-rpc" "$work"
```

The fixture starts exact composer stage bytes with synthetic loopback card addresses, distinct PPP ports and private GeoIP assets. It checks the four states on their serving child processes, retains unchanged BRIDGE children throughout, and requires the original child exit receipts. A separate request labels a known GeoIP hit as a fallback and must fail on the serving router. The fixture operates in a namespace with only loopback and no default routes.
