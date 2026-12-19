# Five-role TEST B: whole-portal reserve

`test-b-five-5dysmixh` on `38b46e36` is a **HOLD before product dispatch**. All five VMs booted with pinned SSH. Mongo replica initiation and the majority seed passed; the panel did not pass `/health` within its 90-second phase. All original guests acknowledged poweroff, the creator returned 78, and the scope is gone. No Add, PPP, carrier fault, Remove, or A/B was credited. Preserve that attempt and do not dispatch it again without approval.

## Source and isolation

The harness came from `eb0f48ff`, on top of `origin/main` at v1.6.76 (`4bb8f7fa`). The Mongo bootstrap script retains the independently bounded one-shot `replSetInitiate` and majority seed check. The application dependencies are checked against the exact archive's lockfile and the retained content pin. The 1.6.77 version change does not change the dependency set.

The creator holds the same nonblocking dispatch flock through staging and reaping. The controller validates the lock's live owner and inode, the stop marker, watchdog, source and donor digests, and namespaces. Limits: 5 CPUs, 9 GiB memory high / 10 GiB max for the whole scope, zero swap, 512 host tasks for P and 256 per other guest, plus 64 for the supervisor (1,600 in the parent scope). The host controller verifies each QEMU PID is in its own delegated cgroup before exec; the sandbox has no cgroup mount. Guest memory is 3 GiB for P (MongoDB, Redis and Node) and 1 GiB each for R1, R2, A and B. Without KVM, P has two vCPUs with multithreaded TCG; each other role has one vCPU with single-threaded TCG. Five QEMU/TCG children use read-only role seeds and disposable QCOW2 overlays. One AF_UNIX datagram peer per guest supplies the P/R1/R2/A/B private fabric (`10.77.57.2–6/24`); there is no host IP endpoint, TAP, bridge, proxy, default route or guest IPv6. No host devices, home, NSS or service credentials enter the guests.

- `vm/simultaneous.json` joins original QEMU PID/QMP peer, seed/overlay, serial challenge, DMI and guest boot ID. `vm/runtime-substrate.json` repeats the inventory from P over pinned OpenSSH. `vm/P.console` records guest `MemTotal`, the kernel `oom_kill` counter and counts of matching `dmesg` lines at shutdown.
- The product exercise admits the exact eight retained Debian L2TP packages and the stock cc-agent 1.5.1 kit. `SHA256SUMS` for the kit is pinned by `offlineAgentKit.js`. No installer or package download from a guest is needed. An independent lease holds the P-side fixture LAC and observes the R1 `xl2tpd`/`pppd`, PPP interface and kernel session after stock installation. Seeded packages, open `/dev/ppp` or a stock Install ACK are not active PPP evidence.
- Only P receives the exact candidate panel ZIP, Node, MongoDB 8.0.16 and Redis. Both stores and the panel HTTP client are on P loopback. Bootstrap seeds only a disposable admin and deployment settings. Credentials, cookies, CSRF, subscriber credentials and IPsec material never go in evidence.

## Distinct readiness and product modes

```sh
/usr/bin/python3 -IB scripts/test-b-five/launcher.py test-b "$commit" "$tree" --backend vm --exercise simple-fork
```

The command is the authorized product exercise, not a preflight. Omitting `--exercise simple-fork` runs a diagnostic readiness check and does not issue product calls. Both modes verify original source, exact Git commit/tree and contained donor inputs. Do not use the OCI backend as an independent-kernel TEST B.

The P worker records nonce-bound phases, requires `/health`, Redis, the rendered version, authenticated Rebuild mode and CSRF, and a separate primary-majority empty opening census. The health phase retains a fixed refusal category. On HEALTH refusal the original worker exports up to 200 lines and 64 KiB each from P's `state/panel.log` and `state/bootstrap.log` before cleanup. The creator validates nonce, order and digest and stores `vm/panel.log` and `vm/bootstrap.log` with mode 0600. Freshly generated login, encryption and session secrets are redacted; stdin, cookies and HTTP payloads are not collected. Only the diagnostic worker raises the startup log level to `info`. The VM launcher resolves `TCG_SLOWDOWN` once before entering isolation (1 with `/dev/kvm`, 8 without; explicit integers 1–8 override it), and passes the same value to the controller, seed, guest and standalone SSH helpers. It stretches harness HTTP, SSH, database observations, phase and cleanup deadlines. The overall VM budget is at most three hours, including watchdog/disposal reserves. The HEALTH cap starts after the original panel launch (90 seconds at 1, 720 at 8). Poll cadence, installed controller probes and `FAILURES`/`PERIOD`/`API_TIMEOUT`, `returnDelaySec`, and stock manager probe budgets stay unchanged. Native switch and stock manager timing observations carry only bounded numeric and state fields in the receipt; a TCG timing HOLD is not a product acceptance pass. For a HEALTH timeout, `vm/health-ps.log` retains the live worker and service threads before TERM, without command arguments or environment. In the product exercise the original worker keeps the authenticated session for stock Setup, primary-chain Apply, active L2TP, reserve Preview/Confirm and withdrawal. The runner is single-use and does not retry ambiguous writes. `vm_fork_entry.py` supplies the exact production API, PPP and traffic witnesses; no archive-only fork Preparation, group lease, root controller or idle-residue step is required.

`Fabric.cut_carrier` cuts only the enrolled IPv4/TCP carrier tuple in both physical directions and at most once per pair: P–R1, R1–A or R1–B. IPsec UDP, SSH, ARP, all R2 connections and other ports remain outside fault scope. Releasing the exact cut or reaching its deadline ends the drops. The original observer attributes fresh subscriber HTTPS to both native relay hops and the expected exit, verifies both probes before starting the return interval, and requires active PPP throughout Add, cuts and Remove. Drop counts alone do not prove traffic or failover. A valid PASS also requires stock Remove, protected R1 invariants, original panel and five guest waits, media disposal and the creator scope absent. A forced exit zero is not native powerdown evidence.

The exercise leaves `vm/activation-progress.jsonl` and the typed native receipts in `vm/native-evidence/`. Original waits and data-plane evidence remain separate. Never promote readiness, a synthetic fixture, or the HOLD receipt into full A/B admission.

## Offline regression

```sh
TMPDIR=/home/leon/.hermes/cache/scratch /usr/bin/unshare --user --map-current-user --net -- \
  /usr/bin/python3 -B -m unittest discover -s scripts/test-b-five -v
```

This does not boot QEMU by default. The suites cover seed verification, strict SSH and serial framing, finite cuts and restores, original waits, stock Node/Mongo/Redis HTTP, and the isolated operation book. A separate native Xray fixture exercises the single balancer and three transport failures. None of these supplies a five-VM PPP or product PASS.
