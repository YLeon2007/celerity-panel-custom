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
