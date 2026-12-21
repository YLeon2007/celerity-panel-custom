# Five-role TEST B: whole-portal reserve

`test-b-five-5dysmixh` on `38b46e36` is a **HOLD before product dispatch**. All five VMs booted with pinned SSH. Mongo replica initiation and the majority seed passed; the panel did not pass `/health` within its 90-second phase. All original guests acknowledged poweroff, the creator returned 78, and the scope is gone. No Add, PPP, carrier fault, Remove, or A/B was credited. Preserve that attempt and do not dispatch it again without approval.

## Source and isolation

The harness came from `eb0f48ff`, on top of `origin/main` at v1.6.76 (`4bb8f7fa`). The Mongo bootstrap script retains the independently bounded one-shot `replSetInitiate` and majority seed check. The application dependencies are checked against the exact archive's lockfile and the retained content pin. The 1.6.77 version change does not change the dependency set.

The creator holds the same nonblocking dispatch flock through staging and reaping. The controller validates the lock's live owner and inode, the stop marker, watchdog, source and donor digests, and namespaces. The launcher pins the current PID and start time of `c3-kernel-watch.service` and refuses if that process changes. Limits: 5 CPUs, 9 GiB memory high / 10 GiB max for the whole scope, zero swap, 512 host tasks for P and 256 per other guest, plus 64 for the supervisor (1,600 in the parent scope). The host controller verifies each QEMU PID is in its own delegated cgroup before exec; the sandbox has no cgroup mount. Guest memory is 3 GiB for P (MongoDB, Redis and Node) and 1 GiB each for R1, R2, A and B. P has two vCPUs and each other role has one. When the launcher has read/write access to `/dev/kvm`, QEMU uses `-accel kvm -cpu host`. Only the QEMU sandbox gets a read/write device bind at `/dev/kvm`. Otherwise it uses multithreaded TCG for P and single-threaded TCG for the others, with no device bind. `/sys`, `/home`, `/run` and `/dev/net/tun` are forbidden in both modes. Five QEMU children use read-only role seeds and disposable QCOW2 overlays. One AF_UNIX datagram peer per guest supplies the P/R1/R2/A/B private fabric (`10.77.57.2–6/24`); there is no host IP endpoint, TAP, bridge, proxy, default route or guest IPv6. No host devices, home, NSS or service credentials enter the guests. `timing.json`, `vm/inputs.json` and the success receipt record `accel`.

- `vm/simultaneous.json` joins original QEMU PID/QMP peer, seed/overlay, serial challenge, DMI and guest boot ID. `vm/runtime-substrate.json` repeats the inventory from P over pinned OpenSSH. `vm/P.console` records guest `MemTotal`, the kernel `oom_kill` counter and counts of matching `dmesg` lines at shutdown.
- The product exercise admits the eight retained Debian L2TP packages and the stock cc-agent 1.5.1 kit. R1 alone installs the three additional Debian trixie packages `nftables`, `libnftables1` and `libjansson4`, pinned in `vm_prepare.py` and `r1_ppp_provision.py`. Store their signed-index-verified `.deb` files in `RELAY_DONOR/nftables/`. P's LAC still installs only the original eight packages. `SHA256SUMS` for the kit is pinned by `offlineAgentKit.js`. No package download from a guest is needed. An independent lease holds the P-side fixture LAC and observes the R1 `xl2tpd`/`pppd`, PPP interface and kernel session after stock installation. Seeded packages, open `/dev/ppp` or a stock Install ACK are not active PPP evidence.
- Only P receives the exact candidate panel ZIP, Node, MongoDB 8.0.16 and Redis. Both stores and the panel HTTP client are on P loopback. Bootstrap seeds only a disposable admin and deployment settings. Credentials, cookies, CSRF, subscriber credentials and IPsec material never go in evidence.

## Distinct readiness and product modes

```sh
/usr/bin/python3 -BsE scripts/test-b-five/launcher.py test-b "$commit" "$tree" --backend vm --exercise simple-fork
```

The command is the authorized product exercise, not a preflight. Omitting `--exercise simple-fork` runs a diagnostic readiness check and does not issue product calls. Both modes verify original source, exact Git commit/tree and contained donor inputs. Do not use the OCI backend as an independent-kernel TEST B.

The P worker records nonce-bound phases, requires `/health`, Redis, the rendered version, authenticated Rebuild mode and CSRF, and a separate primary-majority empty opening census. The health phase retains a fixed refusal category. On HEALTH refusal the original worker exports up to 200 lines and 64 KiB each from P's `state/panel.log` and `state/bootstrap.log` before cleanup. The creator validates nonce, order and digest and stores `vm/panel.log` and `vm/bootstrap.log` with mode 0600. Freshly generated login, encryption and session secrets are redacted; stdin, cookies and HTTP payloads are not collected. Only the diagnostic worker raises the startup log level to `info`. The VM launcher resolves `TCG_SLOWDOWN` once before entering isolation (always 1 under KVM; default 8 with an optional integer 1–8 under TCG), and passes the same value to the controller, seed, guest and standalone SSH helpers. It stretches harness HTTP, SSH, database observations, phase and cleanup deadlines. The overall VM budget is at most three hours, including watchdog/disposal reserves. The HEALTH cap starts after the original panel launch (90 seconds at 1, 720 at 8). Poll cadence, installed controller probes and `FAILURES`/`PERIOD`/`API_TIMEOUT`, `returnDelaySec`, and stock manager probe budgets stay unchanged. Native switch and stock manager timing observations carry only bounded numeric and state fields in the receipt; a TCG timing HOLD is not a product acceptance pass. For a HEALTH timeout, `vm/health-ps.log` retains the live worker and service threads before TERM, without command arguments or environment. In the product exercise the original worker keeps the authenticated session for stock Setup, primary-chain Apply, active L2TP, reserve Preview/Confirm and withdrawal. The runner is single-use and does not retry ambiguous writes. `vm_fork_entry.py` supplies the exact production API, PPP and traffic witnesses; no archive-only fork Preparation, group lease, root controller or idle-residue step is required.

`Fabric.cut_carrier` cuts only the enrolled IPv4/TCP carrier tuple in both physical directions and at most once per pair: P–R1, R1–A or R1–B. IPsec UDP, SSH, ARP, all R2 connections and other ports remain outside fault scope. Releasing the exact cut or reaching its deadline ends the drops. The original observer attributes fresh subscriber HTTPS to both native relay hops and the expected exit, verifies both probes before starting the return interval, and requires active PPP throughout Add, cuts and Remove. Drop counts alone do not prove traffic or failover. A valid PASS also requires stock Remove, protected R1 invariants, original panel and five guest waits, media disposal and the creator scope absent. A forced exit zero is not native powerdown evidence.

After stock Setup and before any cascade link is created, the original P session previews the unlinked R2 card and confirms it with the exact `expectedPreview`. The existing stock pair writer must create the empty BRIDGE and may only apply the stock detached MAIN normalization. A separate pinned R2 observer verifies BRIDGE absent before Preview, the exact file bytes after Apply, and `xray-bridge.service` inactive and not installed at both reads. The independent primary-majority roster must be unchanged and still unlinked. Both operation IDs and the boot-bound profile digests are retained as `r2-card-preparation`, referenced by `r2PreparationSha256` in the activation case. No config bytes, tickets, seeded BRIDGE, or sidecar activation are involved.

The exercise leaves `vm/activation-progress.jsonl` and the typed native receipts in `vm/native-evidence/`. Original waits and data-plane evidence remain separate. Never promote readiness, a synthetic fixture, or the HOLD receipt into full A/B admission.

The P-only LAC unit accepts `SuccessExitStatus=1` because the pinned Debian xl2tpd exits 1 in its SIGTERM cleanup handler (`xl2tpd.c:302–344`). To pass cleanup it must be running with the exact owned invocation and MainPID before `stop`, and be inactive/dead with `Result=success`, no MainPID, no job and no cgroup afterward. An unloaded transient unit is not proof on its own. Require both the matching daemon's SIGTERM journal marker and PID 1's successful stop job in that stop window. The `vm/fork-ppp-lac-stop.json` receipt contains the checked states and monotonic timestamps, plus bounded process and sanitized journal snapshots immediately after `systemctl stop` and again on an unverified stop, before stopping the sibling unit. The xl2tpd journal is scoped to the original invocation and the pppd journal to the pppd tag. An absent cgroup after stop does not identify the last process. Early exits, wrong processes and missing witnesses remain HOLDs. Only the fixture LAC uses `lcp-max-terminate 1` and `lcp-restart 1`; the stop deadlines and success predicates are unchanged.

Add and Remove each have one 154 s base deadline: 24 s for the draft's three HTTP requests, 30 s for Preview HTTP, 8 s for its journal, the unchanged 84 s Apply reserve (60 s HTTP and three 8 s reads), and 8 s of headroom. The book rechecks the full Apply reserve after Preview and its journal, before sending Apply. The `reserve-change-timing` rows in `vm/activation-progress.jsonl` report the P guest's monotonic draft and Preview HTTP durations in milliseconds, the configured budget, and completion of the timed block. The Preview row carries its operation ID and does not include journal verification. A late Preview reply cannot authorize Apply.

`vm/panel-http-errors.jsonl` preserves only the bounded public error projection, including `error.code`, `error.check` and a redacted `message` when the panel sends one. The stock L2TP Install error DTO does not send a message.

On a P-side LAC start failure or an IPsec association timeout, `vm/fork-ppp-start-unit.json` holds the local unit/status and bounded journals. On the first PPP failure, `vm/fork-ppp-unit.json` holds boot-bound P and R1 snapshots before either LAC unit is stopped: VPN/pppd/kernel journals, PPP links and addresses, control paths, UDP/1701 sockets, XFRM counters (`nokeys`), `ip l2tp show session` and `/proc/net/pppol2tp`. The observer's invalid-sample HOLD records the pending checkpoint, exception type, final frame and up to 200 characters of allowlisted parser text. Other text is redacted. `failure.json` keeps the first fault under `primary` and later unwind faults under `cleanup`, with the unit's before/after state, Job and stop command exit where readable. Unknown cleanup still means HOLD.

The active PPP fabric check excludes rows whose `dev` or `ifname` is exactly `ppp0` and removes only lifetime countdown fields from the compared rows. The IPv4 peer/local route check stays exact, and IPv6 route and rule order remains significant. A fabric HOLD exports the exact compared rows added or removed per view, or the before/after order, to `vm/fork-ppp-fabric.json`.

The traffic observer's stricter `SIMPLE_FORK_TRAFFIC_PRIVATE_ROUTE` HOLD retains the guest role, address family, violation count, up to 12 offending route projections, and matching policy rules when readable. Missing optional route fields are `null`; `blockedBy` preserves the disallowed field names. The check still rejects default routes and every original forbidden route attribute.

Xray 26.11.9 opens the access writer on demand and closes it on a minute tick that saw no writes (`common/log/logger.go`, release commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`). A MAIN mark uses a read-only loopback HTTP/2 PING and requires a fresh access row matching that connection and the stock API route. A and B have no bridge API listener: two pinned subscriber HTTPS probes on distinct fresh origin ports prove their writes, using the normal exact route and origin PID checks. These probes precede the subscriber observation window; their rows do not count as measured traffic. Every join requires the same device/inode, process start tick and systemd invocation. Inactive R2 still returns an empty window. `SIMPLE_FORK_TRAFFIC_LOG_PROBE` retains the affected role and a bounded missing-proof reason, not log lines or credentials.

At the original 25-second IPsec HOLD, `vm/fork-ppp-ike.json` joins boot-bound parallel observations from P and R1: `ipsec statusall`, the two IPsec units' journal tails, the live nft ruleset with any existing counters, `ip xfrm state list nokeys`, XFRM policy, relevant UDP sockets, and kernel `DENIED`. P can extract the pinned `nft` reader without installing its package or loading rules. `vm/fork-ppp-ike-fabric.json` binds the same receipt digest to the Ethernet fabric's forwarded/undelivered UDP 500/4500 counts for both directions. No packet bytes or XFRM keys are retained.

The fixture creates exclusive root-owned 0600 P-guest files under `/etc/ipsec.d` and `/etc/strongswan.d` without modifying the stock files or AppArmor policy. `c3-testb-lac-ipsec.service` reports readiness only when `ipsec statusall` confirms the charon daemon and the fixture connection. Its supervisor exits nonzero on premature starter exit, even when starter returns zero. Verified shutdown removes the fixture's own inodes; a failed run leaves disposal to the original VM owner. No PSK enters argv, environment, seed media, or evidence.

The generated boot oneshot only queues `c3-testb-seed.service` and then exits without powering the guest off. The transient `Type=exec` service owns the original serial exchange through POWEROFF, with no retained start job or added ordering. Immediately before Install, P records a nonce-bound `r1-unit-snapshot` via pinned SSH: the live seed service, closed status fields for both VPN services, refusal locations from the unmodified read-only native check, and the exact empty queue result. A failed or nonempty `systemctl list-jobs --no-legend --plain` is retained and blocks Install at the fixture boundary.

The `fork-ppp-r1-baseline-main` event joins the confirmed Apply ID, both panel-published R1 MAIN pins (one per reverse leg) and the exact R1 MAIN file SHA-256. Each read is bracketed in Unix nanoseconds on P's clock. The comparison is recorded before it can reject a byte mismatch and before PPP admission.

## Auto Setup SSH identity (VM-only exercise)

After separate authorization, invoke the launcher from the **final candidate checkout** with its exact commit and tree:

```sh
export TMPDIR=/home/leon/.hermes/cache/scratch
commit=$(git rev-parse --verify HEAD)
tree=$(git rev-parse --verify "$commit^{tree}")
/usr/bin/python3 -BsE scripts/test-b-five/launcher.py test-b "$commit" "$tree" --backend vm --exercise setup-identity
```

The launcher takes the original dispatch flock itself. The same kernel watcher, stop marker, disposable VM inputs, panel dependency pins, Xray, offline cc-agent kit, scope limits, and cleanup gates apply. No relay/LAC packages, PPP, or cascade writes are used. Use `--exercise-pins` only for an explicitly approved harness-only overlay; prefer a candidate containing the committed harness.

The mounted UI API is exercised only after the original authenticated panel and majority gates. B is saved without Auto Setup; R1 proves no-consent/stale-tag refusal, TOFU, and a repeat without pin rotation; R2 refuses R1's fingerprint before accepting its own, independently read fingerprint. Read back each card from the UI and directly from the primary with majority read concern, including the exact terminal Setup journal. The host joins guest-serial observations of SSH connection/authentication outcomes, machine identity, and stock Xray/cc-agent state. Those counters are **not** packet-level evidence of absent USERAUTH; the exact ordering is a separate offline product test (`src/services/tests/nodeSetupIdentity.test.js`).

`vm/activation-progress.jsonl`, `vm/setup-identity-witness.json`, and `vm/setup-identity-case.json` hold the joined exercise projections, without raw auth material or SSH logs. Native PASS additionally requires `vm/waits.json`, `vm-joined.json`, `creator-wait.json`, `host-after.json`, and outer `result.json`. Offline tests do not produce that PASS.

## Clean onboarding wizard (VM-only exercise)

Run only after separate live authorization, from the final checkout that includes the wizard server, shared guarded Setup executor, shipped progress EJS/JS, and this harness:

```sh
export TMPDIR=/home/leon/.hermes/cache/scratch
commit=$(git rev-parse --verify HEAD)
tree=$(git rev-parse --verify "$commit^{tree}")
/usr/bin/python3 -BsE scripts/test-b-five/launcher.py test-b "$commit" "$tree" --backend vm --exercise onboarding-wizard
```

This starts one finite five-VM set using the **same** source archive, donor pins, private Ethernet, dispatch lock, watcher/stop gate and original shutdown join as `setup-identity`. Do not run concurrently with any other TEST B. P bootstraps just the fixture admin, not a completed deployment or business records. It logs in through the stock panel, obtains its session CSRF and independently reads the empty primary-majority business census. R1 is the only Setup target; the other guests remain substrate. No cascade, PPP, external cover server, DNS or Internet is needed.

P checks the actual rendered form controls, posts the URL-encoded stock Setup form and reads the staged inactive Xray card. The boot-bound R1 witness checks unchanged SSH connection/auth counts, config and services through staging and the explicit no-consent request. P then approves the independently observed R1 fingerprint. The real progress shell and status are read on the same admitted task while its node is running, with no replay; this is **HTTP F5 semantics**, not a browser interaction result. P verifies the terminal publication and anonymous status refusal, fetches the exact issued subscription via the fixture panel's loopback connector without the admin cookie, and uses that one VLESS entry in a pinned Xray client. The native HTTPS proof checks a fresh challenge and the fixture TLS leaf through R1. Independent majority reads join the actor, one group, one business user and one card with the R1 HandlerService account digest and Setup host identity. Byte-identical Setup and form replays are distinct, terminal-only controls: both must leave the settled roster, task, and R1 witnesses unchanged. A lost acknowledgement does not authorize replay.

The case and witness files are `vm/onboarding-wizard-case.json` and `vm/onboarding-wizard-witness.json`, joined to `vm/activation-progress.jsonl`. The case contains only bounded status/ID/digest fields, not credentials, subscription bytes, SSH/journal text or headers. The same panel and five guest waits, seed/overlay disposal, original creator exit and empty scope are required before outer `result.json` can report PASS. Offline coverage of the wire and modeled scenario/receipt join does not qualify the native VM path:

```sh
env -i PATH=/usr/bin:/bin LANG=C.UTF-8 TMPDIR="$TMPDIR" \
  unshare --user --map-current-user --net -- /usr/bin/python3 -B -m unittest \
  discover -s scripts/test-b-five -p test_vm_onboarding_wizard.py -v
```

## Offline regression

The reverse observer uses the baseline Mongo links, then reads the same TEST primary after settled Add and Remove. It joins `tunnelPort` to the applied port, physical listener/dialer and exact link-derived tags. The simple fork has one VLESS reverse client per link; Add introduces one listener on P MAIN and two on R2 MAIN, with dialers on R2 MAIN and the A/B BRIDGE profiles. `SIMPLE_FORK_TRAFFIC_REVERSE_INBOUND` retains role, profile, port, client count, bounded tags and the failed check; non-stock tag strings and client UUIDs are not retained.

```sh
TMPDIR=/home/leon/.hermes/cache/scratch /usr/bin/unshare --user --map-current-user --net -- \
  /usr/bin/python3 -B -m unittest discover -s scripts/test-b-five -v
```

This does not boot QEMU by default. The suites cover seed verification, strict SSH and serial framing, finite cuts and restores, original waits, stock Node/Mongo/Redis HTTP, and the isolated operation book. A separate native Xray fixture exercises the single balancer and three transport failures. None of these supplies a five-VM PPP or product PASS.
