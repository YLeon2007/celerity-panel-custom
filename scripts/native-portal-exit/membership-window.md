# Native two-image membership window (unmounted)

`src/services/rebuildMembership{Plan,Journal,Window}.py` are host-only primitives.
Add/Drop remains Preview-only on the panel. The [private transport probe](#private-disabled-transport)
is not mounted and cannot invoke host effects. There is no installer,
production command adapter, JS topology/subscription change, or business
receipt settlement. `run_membership_window` disables effects unless its
trusted in-process caller opts in explicitly.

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

## Private disabled transport

**Activation blocker: execution-spanning external writer exclusion is unproved.**
`HostMainFlock` excludes cooperating DIRECT writers on `/etc/systemd/system`.
The existing receiver's `_Authority.check()` pins the old config, managed set,
boot and executable metadata; `verify_manager_scope()` observes units/jobs but
does not lock systemd. `DirectReceipt` needs its own `verify_writers` callback;
it does not implement this exclusion. The panel's promoted Apply reservation
does not exclude independent cc-agent HTTP callers, HandlerService callers or
host/manager writers. A health probe, clean jobs census, fixed-roster guard,
another sampled read or another flock cannot substitute for that fence. The
ordinary MAIN receiver also pins an unchanged agent config and fixed roster.

`rebuildMembershipTransport.js` borrows the original one-shot, pinned DIRECT
exec; its trusted caller would need to have authenticated both the host key and
machine ID already. It does not dial or accept a command/path. The same stock
held loader carries `MAIN XZ || proof ELF || four pinned membership sources`
over raw stdin before the plan. The extension and proof are length/SHA-256
checked before use; neither is sourced from plan fields. The independently
accepted proof SHA must match the exact bytes sent; Xray and cc-agent digest
fields are limited to the binaries named in the native rehearsal below. This
probe does **not** measure or execute those installed binaries. Any enabled
successor must independently join the approved ELF bytes to the actual held
executables and keep those pins through every effect and terminal witness.

Canonical compact ASCII JSON arrays, once per LF, no pipelining:

1. `['prepare', operationId, plan]` → `['prepared', operationId, digest, nonce, 'disabled']`.
   `digest` is SHA-256 of the exact prepare frame including LF; IDs/nonce are
   nonzero lowercase 32-hex. The plan tuple is `[tag, before, targets, processes,
   binaryDigests, users, routes]`. `before` is two `[base64, metadata, generation]`
   images (MAIN then agent); `targets` is two base64 templates in that order.
   A process pin is `[pid, invocation, startTicks, [exeGeneration, exeMetadata],
   [netDev, netInode]]`, Xray then agent. Metadata is `[mode, uid, gid]` and
   generation is `[dev, inode, ctimeNs]`. All integers are canonical unsigned
   decimal **strings** (including nanoseconds and 64-bit inode numbers).
   Digests are ordered Xray, agent, proof. Accounts are sorted unique
   `[email, uuid]`, max 5,000. Route vectors are before/after, each max 32
   `[inboundTag, network, port, outboundTag, literalIPv4]` contexts, covering the
   respective exact roster. Python uses the actual `MembershipPlan` and stock
   runtime route encoder to validate the delta and shape; this never consults
   the host or interprets embedded config values as invocation arguments.
2. `['close', operationId, digest, nonce]` → `['disabled', operationId, digest, nonce]`.
   The transport checks the binding on both replies. This is the only receipt
   type; there is no APPLY verb, simulation switch or `VERIFIED` receipt.
3. After the receipt, intentional input EOF, an explicit nonsignalled SSH
   exit-status `0` from the exec'd Python, clean stdout/stderr EOF and channel
   close, and a continuing owner/connection check are all required. The
   receipt alone, close code alone, or abort is not completion. Any other
   outcome is `REBUILD_MEMBERSHIP_OUTCOME_UNKNOWN`; no replay, alternate exec,
   state adoption, compensating action or handback is provided. The owner
   must retain durable unresolved intent; process-local one-shot state is not
   a cross-process replay fence.

Before any future APPLY handoff the original owner must acknowledge durable
promotion of the exact plan/operation binding and recheck it before the first
host effect; the receiver must also hold the independent host fence under the
original DIRECT flock through teardown. Neither promotion nor host effects is
necessary or attempted by the disabled probe.

One prepare frame is capped at 24 MiB, controls/replies at 512 bytes, including
LF. Individual caps are 8 MiB per MAIN and 64 KiB per agent config. The argv is
independently capped at 16 KiB including NUL (below Linux's 32-page single-arg
limit, 128 KiB with 4 KiB pages); even two maximum MAIN images stay in stdin.
The 32 MiB proof-max command measured 3,314 bytes including NUL. Run the exact
assembled loader and Python through real pipes, with SSH events adapted locally:

```sh
unshare -Urn -- node --test src/services/tests/rebuildMembershipTransport.test.js
```

This exercises the wire but does not use any SSH connection, install/run a
proof binary, launch a service, touch a journal, or establish real writer
exclusion. The test ELF header is a synthetic transport pin, not native proof.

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
