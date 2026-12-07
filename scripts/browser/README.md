# Offline extra inbound relay coverage

Run on Linux with Node 22, Firefox ESR, `bwrap`, `ip`, a private `TMPDIR`, and
existing dependencies from the lockfile (no install or fetch):

```sh
bash scripts/browser/run-extra-inbound-relay.sh /path/to/offline/node_modules
```

The two processes run in distinct, route-free, loopback-only namespaces, with
`NODE_ENV=production` and `C3_REBUILD_CHAIN_APPLY` absent. There are no live
nodes, DBs, service sockets, or remote requests.

- **Mounted HTTP (pathname Unix socket):** real auth/CSRF stack, Rebuild router,
  service and composer with synthetic session, inventory, lock and host reads.
  POST Preview returns the full roster. A separate POST Apply with the same
  selector and token returns 409 `REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE`;
  the operation lookup says `not-dispatched` and effect sentinels stay untouched.
- **Firefox ESR (loopback HTTP):** real EJS, CSS and stock Preview JS. The native
  selectors and Save submit an ordered URL-encoded form, follow the actual 302
  and reopen the card from fixture storage. The Classic form omits the selector;
  checks distinguish row-ID preservation from backfilling absent fields. The
  relay Preview control is activated via `.click()` in the DOM, not a trusted
  pointer. Its request receives the mounted Preview's raw response bytes from
  a private file. Check the exact en/ru/zh-CN path, visible refusal warning,
  hidden Apply, and zero Firefox Apply requests. The browser never calls the
  mounted writer, and successful card Save is not a Mongo persistence test.
- **N=0:** compare the ordered serialized MAIN/BRIDGE roster byte-for-byte with
  the real composer from local Git snapshot `bd130c6a7f175ff01e4cb56fbb7bbd600ffe99f3`,
  with an existing direct selector and the relay field absent or explicit null.
  This is a pure composition comparison, not release A/B or activation.
