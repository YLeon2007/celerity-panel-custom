# Native two-image membership window (unmounted)

`src/services/rebuildMembership{Plan,Journal,Window}.py` are host-only primitives.
Add/Drop remains Preview-only on the panel. There is no new receiver, SSH framing,
installer, production command adapter, JS topology/subscription change, or
business receipt settlement. `run_membership_window` disables effects unless
its trusted in-process caller opts in explicitly.

## Local contract

* Accept the exact source and candidate bytes of both MAIN and agent config,
  the exact currently observed file identities and metadata, one selected VLESS
  tag, a sorted independently authorized tuple of named email/UUID accounts,
  finite read-only route expectations, and a single absolute monotonic deadline.
  The caller validates binary provenance and holds the original DIRECT directory
  flock plus a **separate** continuing writer fence, including agent HTTP writers,
  host/manager writers, and direct Xray API writers. The directory flock alone
  does not exclude them. The fixture models external authority and manager
  job/cgroup state; it does not stand in for a physical host ownership seal.
* Admit one addition or subtraction only. Removing that one tag from the two
  plans must leave the same ordered roster and complete type-exact retained
  configurations (excluding managed client arrays). This proof slice is
  limited to one base plus at most one extra, fixed loopback Xray API, explicit
  roster, plain loopback-only agent management, and IPv4 loopback TCP VLESS
  (TCP/WS, stock Vision/no-flow selection), except for the fixture-only portal
  slice below. Do not use this primitive for a deployed host, bridge, scoped
  transit, DIRECT/PPP, anonymous accounts or a general routing edit. The proof is about the named VLESS
  email index and selected `TestRoute` contexts, not arbitrary hot mutations,
  the UUID validator, or subscriber HTTPS/egress.
* Pin the stock executable/argv, config visible in the process root, original
  agent config ctime before birth, same netns, PID-owned sockets, authenticated
  agent `/health`, invocation, and pidfds. Confirm that the loaded agent config
  endpoint matches the actual Xray API bind. Use the unchanged agent shutdown
  window, then require the original pidfd dead and the agent port absent. The
  stock agent may replace MAIN to flush a previously admitted delta; unchanged
  protected fields, exact metadata, exact named HandlerService membership and
  the persisted user store must join before any image replacement. Seed the
  new handler with those accounts at its configured flow; retain exact current
  client rows on unchanged tags. Do not clear or modify `users.json`.
* Stage both files in their respective directories, fsync each stage, and fence
  each individual rename by a durable pending checkpoint, generation CAS,
  parent-directory fsync and post-image readback. The Xray restart, agent start
  and stock startup-reconciliation witness are separate checkpoints. Runtime
  proof and file pins are rechecked with both services in their new generations.
  Native syntax invokes Xray with only file-backed log sinks neutralized;
  the exact unprojected candidate is booted and proved separately.
* The slot is a private `0700` directory under a trusted `0700` parent, with
  unencrypted `0600` artifact files. Originals, templates, drained and desired
  MAIN bytes are kept and hash/inode/metadata verified; the store is pinned but
  not copied. Plan, receipt and artifacts are private; they contain or describe
  sensitive host bytes. `observe(slot)` only classifies the local durable
  journal. `VERIFIED` is a host-side proof, not a panel/outer ACK or permission
  to release a hold. A missing/partial/malformed state or artifact produces
  UNKNOWN; matching live bytes never manufacture the missing ACK. If the
  local terminal ACK is already durable but its delivery fails, the caller
  still sees UNKNOWN even though the cold local projection can be VERIFIED. A second
  invocation at the same slot refuses, including after `VERIFIED`. The trusted
  owner must block alternate slots while the original operation is unresolved.
  No cleanup/replay/inverse is called on an uncertain outcome.

A separately authorized reverse operation consumes the forward slot's retained
preimages, a fresh exact MAIN observation and current process pins joined to
the previous verified ACK, plus the newly authorized named-user snapshot. It
uses a new slot only after verified forward settlement. It can restore the
original agent config bytes without dropping users admitted between operations;
then MAIN carries the new authorized users, not stale original client bytes.
The library does not construct or automatically submit that inverse.

## Offline portal slice (not admitted for installation)

The fixture uses the pinned tree's real topology composer and `buildAgentConfig`.
The only permitted plan delta is one TCP subscriber entry, the matching agent
roster entry, and its ordered addition/removal from the existing subscriber ACL,
GeoIP/domain and default selector scopes. The router strategy, ordered selectors
and actions, reverse connector rows (including their tunnel identities), and all
other retained config are compared type-exactly. An independent literal-IP
`TestRoute` table checks the ACL reject, GeoIP branch and fallback as applicable.
The domain predicate is preserved in configuration, not exercised through DNS.

In this slice MAIN uses wildcard TCP subscriber and native reverse listeners,
plus the unchanged IPv4 loopback API bind. For each admitted wildcard port,
the observer requires one PID-owned `tcp6` wildcard listener in procfs and
proves it is IPv4-reachable; a second table sample must agree. This is not an
IPv6-only or an arbitrary wildcard fallback. The writer checks the reverse
listeners but does not attest reverse workers, subscriber data-plane traffic,
or remote peer connectivity.

The unchanged agent is rendered as wildcard HTTPS with the stock `/etc/cc-agent`
cert/key paths and `/var/lib/cc-agent` store. Health uses an independently
supplied SHA-256 pin of the TLS peer leaf in DER format, verified on the same
TLS connection **before** sending the bearer. This is not trust on first use.
Wrong pin and foreign occupied port refuse before stop or journal creation.
Stock config with TLS disabled, non-stock config/optional blocks, non-supported
TCP overrides, REALITY and encrypted reverse listeners are not admitted in
this slice. Effects for this slice additionally require the private fixture
adapter; no production receiver, flag, or agent change was added.

### Historical portal boundary

The hash-checked `testb-baseline-diag-57c170b1-traced/nodes-before/p.tar`
contains only MAIN and BRIDGE config images. Both members were compared with
`allProfiles.p` in the pinned `0515-stats-stage/restore-done.json`. It shows
fixed IPv4-loopback API, `IPIfNonMatch`, wildcard TCP subscriber and reverse
listeners, **REALITY** on the subscriber and **non-`none` VLESS decryption**
on the reverse connector. The latter two are explicit refusals, not replaced
with synthetic credentials to qualify the archive. The archive does not
establish the agent's installed config/loaded roster, listener/HTTPS mode or
certificate pin, binary/argv, PID/InvocationID/cgroup and socket ownership,
named RPC/store census, geodata/runtime route authority, or the continuing
writer fence. Static setup/update source defaults agent TLS on unless explicitly
disabled; the archived agent source selects HTTP or HTTPS at startup. Neither
establishes the historical portal's installed state. No LIVE TEST or PROD was
contacted.

## Reproduction

Build the unchanged `scripts/native-xray-main-proof/proof.go` with the pinned
local Go module closure (e.g. `scripts/build-rebuild-main-proof.sh` using an
already available toolchain and `GOPROXY=off`). Run:

```sh
bash scripts/native-portal-exit/verify-membership-window.sh \
  /absolute/new-evidence-dir /cached/cc-agent-1.6.1 26.3.27 \
  /cached/xray /local/build/rebuild-main-proof-linux-amd64
```

Repeat with `26.11.9` and its pinned ELF. The runner verifies the cached agent
and core SHA-256 pins, creates fresh `lo`-only user, network, mount and PID
scopes, and records each sandbox exit plus source and binary checksums. There
is no host systemd bus. Tests use actual stock agent HTTP `/sync`, two real
Xray restarts per confirmed roundtrip, exact native HandlerService readback, and
modeled manager jobs that join owned processes. After-effect fault rows lose
local ACKs and verify the durable pending phase from a fresh Python process,
the visible two-file state, and no replay. The separate Python host tests also
kill a child with SIGKILL after a real fsynced file replacement.

For the portal slice, set `C3_MEMBERSHIP_NODE_MODULES` to a cached offline
dependency directory and append the following row arguments to that command:
`portal-roundtrip portal-ip-if-nonmatch portal-pin portal-conflict portal-terminal-reply-loss`.
The first two exercise actual composed `IPOnDemand` and `IPIfNonMatch` images.
The last retains UNKNOWN for the caller even after a durable local terminal ACK.
The synthetic composer output and the logs are private evidence; no historical
profile bytes are fed to the native children.
