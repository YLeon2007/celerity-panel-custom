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
  (TCP/WS, stock Vision/no-flow selection). Do not use it for a deployed agent
  TLS/wildcard layout, bridge, reverse/scoped transit, DIRECT/PPP, anonymous
  accounts or a general routing edit. The v1 proof is about the named VLESS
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
