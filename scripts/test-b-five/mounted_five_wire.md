# Ordinary five-node: mounted HTTP framing matrix

Fixture for the exact archive `7d617c902c495bba1bfa4f0b33ceccf244d45080`. `mounted_five_wire.cjs` mounts the real Express route registrations, signed-cookie session/auth and CSRF checks, exact `index.js` compression and 5xx JSON sanitizer slices, real EJS and subscription renderer. It neither evaluates the whole `index.js` nor imports or runs any VM launcher. The historical `02-five-ordinary/cause/frame.cjs` is a reference only; its synthetic `/json`, passed-through guards and generic `compression()` are not evidence in this matrix.

`mounted_five_wire.py` runs the actual `vm_panel._http_request` over private TCP (`wizard=True, complete=True`, `fixed=True` in strict modes) and captures the original HTTP headers without altering input or framing. All requests use the Python connector's automatic `Accept-Encoding: identity`. In `stock`, the reader accepts complete chunked replies so their DTOs can be inspected. In `fixed-red`, exit zero means the exact archived chunked roster was refused before even calling body `read`; that is an expected RED, not fixed acceptance. `fixed` requires every measured reply to pass the strict reader and its DTO check.

## Reproduce in a unique, private scratch copy

Run only one arm at a time. The app copy must have `node_modules` resolving to `/home/leon/c3-1677-fork-simple/node_modules`. Do not use live panel or DB paths. The out directory must not exist. This is the recorded command, with `MODE` and `RECEIPT` set per arm:

```sh
umask 077
D=/home/leon/.hermes/cache/scratch/c3-five-wire-ROn2wokx
NODE=/home/leon/.hermes/node/bin/node
MODE=fixed-red
RECEIPT=rerun-fixed-red
unshare --user --map-root-user --net sh -ec '
  ip link set lo up
  home=$1; outer=$2; node=$3; mode=$4; out=$5; shift 5
  exec env -i PATH=/usr/sbin:/usr/bin HOME="$home" FIVE_OUTER_NET="$outer" \
    /usr/bin/python3 -B "$home/archive/scripts/test-b-five/mounted_five_wire.py" \
      --node "$node" --mode "$mode" --out "$home/$out" "$@"
' sh "$D" "$(readlink /proc/self/ns/net)" "$NODE" "$MODE" "$RECEIPT"
```

For a separate candidate scratch copy, add `--app /absolute/scratch/path/to/app --reader /absolute/scratch/path/to/reader-scripts` after the final `$RECEIPT` in the outer invocation; the default reader comes from the chosen app's `scripts/test-b-five`. Use `--mode fixed` to require every reply to pass the strict reader with its original framing. `--continuation` and `--managed-controls` are auxiliary and are not five-ordinary acceptance. Real `run_ordinary()` forbids continuation. The Node fixture is a standalone ephemeral listener when given `FIVE_APP` (defaults to its app root), `FIVE_STATE` (private dir), and `FIVE_OUTER_NET`; its one-line private stdout handshake contains the fixture cookie and CSRF. Keep stdout piped to the driver, never include it in evidence; close stdin to terminate the listener.

## Coverage and limits

- `simple_fork_baseline.py`: opening inventory; all five node create/read/pin cycles; all five Setup POST/readbacks; chain Save/readback; Preview and terminal journal; Apply, status and terminal journal; reserve opening; applied-profile snapshot. The normal path gets one terminal journal poll per operation here. The fixture doesn't certify the number of polls in a live run.
- `vm_fork_entry.py` subscriber: group create, assign and card readback, subscriber create. `vm_fork_ppp.py`: admission probe/verify/confirm, Install, account create, PSK. `vm_five_relay.py`: census 0/1/0, account Disable, actual stock node-removal preview HTML, Remove with the exact ticket extracted by the real `_five_remove_ticket` function. `vm_five_client.py`: real anonymous `format=raw` response, joined to the assigned UUID at the URI boundary, not to a live MAIN.
- Startup mode and CSRF are sampled after a seeded signed session. Pre-exercise `/api/health`, `/panel/login`, `/api/login` (bad/good) and anonymous mode are outside this matrix; real login/initial DB readiness are not established. No SSH, Mongo/Redis durability, native Setup/Apply/profile settlement, xray/PID/443 pin, DIRECT, CHAP, PPP or traffic checks were performed. The wire replies are real; synthetic business results (including modeled identity, report, and snapshot DTOs) are marked in every JSONL row. The real transaction/journal code sees process-local doubles, not a replica set. No claim of real L2TP effects or production/TEST B verdict.
- The four census samples include a separate modeled unavailable (`null`) control, not another ordinary lifecycle census. A modeled admission unknown confirms only that the mounted stock 503 sanitizer emitted `{"error":"Internal Server Error"}`; the actual grant/unknown persistence is unavailable. In RED, later cases remain independently sampled after refusal. The fixture explicitly flags supplied downstream prerequisites instead of claiming the native caller could proceed.

## Recorded evidence

Each named directory under `D` contains `run.json` (argv, namespace, hashes), `server.log` (middleware slices, model counts and zero external attempts), `wire.jsonl` (method, redacted path, request header names/body keys, response status and framing headers, bounded payload bytes/hash/keys, DTO and parser verdict), and `summary.json`.

| Receipt | Cases | Matched DTO checks | Refused before read | Wait |
| --- | ---: | ---: | ---: | ---: |
| `stock-final` | 71 | 71 | 0 | 0 |
| `fixed-red-final` | 71 | 63 | 8 | 0 (expected RED verified) |
| `stock-continuation-final` (`--continuation --managed-controls`) | 77 | 77 | 0 | 0 |
| `fixed-on-base-final` | 71 | 63 | 8 | 1 (strict gate refused base) |

Of the default 71 cases, 67 are ordinary, two are bootstrap reads and two are modeled negative controls. All eight refused replies were HTTP 200, `Transfer-Encoding: chunked`, without `Content-Length` or `Content-Encoding`: admission probe/verify/confirm, PSK reveal, census 0/1/0, and the separate unavailable census. All other 63 replies had one exact `Content-Length`, including Install, account create/Disable, actual removal preview HTML, Remove and anonymous raw subscription. No fixed product candidate was applied or tested in these receipts.

## Retained ordinary replay (pinned PPP parser tree)

Use a disposable clone of `9c9713a3e43f8c82aa2bc5491f2471621b871274` / tree
`933794754fdda25faa999160858ed0be2da26211` with only these fixture changes. Use
the existing dependency symlink, set `NODE_PATH=/home/leon/c3-1677-fork-simple/node_modules`
in the scrubbed environment, and add the following arguments to the invocation
above (adjust `archive` in the script path to your clone's name):

```sh
--retained /home/leon/c3-14-writer-design/ab-archive/170-testb/03-five-ordinary-retry
```

Use `MODE=fixed` to exercise the exact ordinary reader or `MODE=stock` for comparison. Run separately with
`/home/leon/c3-tools/node-v20.20.2/bin/node` and `/home/leon/.hermes/node/bin/node`
in fresh output directories/namespaces. `--retained` excludes historical `fixed-red`,
continuation and managed modes. The Python and Node halves both verify private
loopback-only networking. No real runtime effects are permitted; the Node
fixture rejects and counts outbound connects and application subprocesses.

| Stage | Executed stock behavior | Retained/model boundary |
| --- | --- | --- |
| Host census → mounted reply | `session_sample`, `ipsec_status_inventory`, majority-shaped census reader/guards, CHAP projection and HTTP response | The active R1 argv tail, IPCP endpoint/interface, `/proc/net/pppol2tp` and two directional XFRM rows are retained. The parser checks that IPCP differs from the argv slot. Process ownership, cgroup, pidfds, ioctl, stamps, pool and idle snapshots are modeled. A pre-dial zero event and P-side LAC stop receipt do not provide raw idle R1 inputs or a post-stop R1 zero. `statusall` is explicitly synthetic; XFRM directions are not an IKE status census. Reply: `0 → 1 → 0`, plus separate unavailable `null`. |
| Setup / Main and Geo | Stock role dispatcher and MAIN generator; bridge seed literal; stock chain draft, link-key preparation, compiler, composer and profile-diff code exercised inside mounted Preview/Apply. Check subscriber on P MAIN, P→R1 and ordered R1 Geo→A/Default→B rules. | Setup host/health, actual profile application, transaction/journal backing, Applied/profile snapshot and persistence are modeled. No native MAIN file, PID, listener, sidecar or Main/Geo HTTPS observation. Ordinary does not run reserve Add/Delete or a cut. |
| Account create / disable; Preview / Remove | Stock account planner, exact CHAP check/sync boundary, busy Preview with no ticket, idle Preview EJS and exact extracted ticket, stock Remove planner with fresh census, reservation and settlement, reused ticket refused | Mocked Install/grant/PSK and account store. Synthetic transport ACKs and transaction-shaped model, with checked account reprojection removal and retained logical directory. No actual daemon restart, CHAP write, session termination or installed-host removal. |
| Panel wire | Original `index.js` Helmet, compression, CORS, delete-precheck no-store, subscription-limiter registration and sanitizer. Check headers, exact-absence delete precheck, census method/session/CSRF/origin/body bounds, anonymous raw subscription joined by subscriber UUID to P's composed MAIN, and both 429s. | The raw subscription traverses the real renderer over modeled business rows, not a live login. Subscription limit is set to two in this process through stock settings; shared L2TP limit stays at 10. HEAD gets 405/`Allow: POST` and the stock complete reader rejects the HEAD frame before reading a body (not a DTO check). |

`host.json` records only boolean provenance, small counts and input/source
digests, including the LAC stop which is independent of relay idle. Only that
safe count projection crosses to the Node process. Do not include the private
startup handshake, archived argv/journal/XFRM text, passwords, cookies, tickets,
raw subscription URI or produced MAIN bytes in evidence. The previous ordinary
framing matrix remains a separate regression; the retained arm adds the real
delete-precheck response to the original eight chunked replies.
