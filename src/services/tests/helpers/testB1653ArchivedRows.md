# Archived TEST B Rebuild fixtures

`testB1653ArchivedRows.json` comes from the retained `forward-1815-capture.YzxZ3TuD` capture of TEST B database `c3_rebuild_pp16`. Capture candidate `7eb44c6390c9633730b1d8661d6b5768c508d2e2` and replay candidate `853aae7b4a32770ffc3bed0165efc686e2532be8` are distinct. The earlier restore receipt records 34 collections, 1,060 documents, and matching raw BSON multisets. The new extractor read six BSON files and ten observed profile files. All 16 file hashes matched the capture's `SHA256SUMS`, whose SHA-256 is `1e1e82168b9c12dacc7515dc1b0d5ef74c1930f1d64fa82fdf60f5392b166915`.

- `db` contains an allowlist projection of raw `hynodes`, `cascadelinks`, `relayl2tpstates`, `c3_rebuild_locks`, `rebuild_operations` and `c3_rebuild_main_publications`. It retains all six cards, six links and two states. The lock collection was empty. The two operation fixtures select one advisory `apply/succeeded` row and one independently keyed MAIN publication row from source counts of 45 and 37. The archive catalog lacks both native recovery collections.
- IDs and topology tag suffixes use consistent aliases. Geo literals are anonymized while preserving array membership and equality. The extractor keeps projected leaf absence, explicit nulls, and paired draft markers. It validates the unredacted publication against the corresponding observed MAIN inbound in memory before projecting port, tag, transport, security, and flow. Secret leaves, endpoints and receipt digests are omitted.
- `observed` contains the allowlisted MAIN and BRIDGE profile structure for the five cards in the portal component. `audit` contains derived counts and aliases. Captured runtime data and derived metadata live outside `db`.
- The tests exercise the stock graph and pin helpers, observed physical carrier detection, membership difference and veto helpers, and the stock CSRF-protected Resolve handler and service. An inventory cut and candidate listener removal are explicitly synthetic and live only inside test functions. Resolve returns `unknown/evidence-missing` for both archived identifiers. Its journal GET returns 404. The optional real replica-set case repeats those checks with majority reads and verifies that the seeded rows are unchanged and native recovery collections remain absent. The captured empty writer-lock state limits this Resolve test to refusal coverage.
- The later `activation-detail-fe3e49af/run.O4GUkm7J` and `native-readiness-live-cycle/run.sAzUIcPt` HTTP receipts independently recorded Add and Drop with `clientChangesConfirmable:true` and Forward with `allowed:true`. Those receipts describe separate capture times and are outside the fixture input.

## Reproduce

From the repository root, use the retained dependencies and byte-compare freshly generated output with the checked-in projection.

```sh
EVIDENCE=/home/leon/c3-1653-ab-evidence
NODE=/home/leon/.hermes/node/bin/node
export NODE_PATH="$EVIDENCE/activation-detail-fe3e49af/package/runtime/app/node_modules"
unshare -Urn "$NODE" src/services/tests/helpers/projectTestB1653Archive.cjs \
    "$EVIDENCE/forward-1815-capture.YzxZ3TuD" | cmp - src/services/tests/helpers/testB1653ArchivedRows.json
unshare -Urn "$NODE" --test src/routes/tests/rebuildTestB1653Archived.test.js
```

The Mongo case takes a local `C3_MONGOD` executable and starts the repository's disposable replica-set fixture. Run it in a private network namespace whose only active interface is loopback.

```sh
(
    TMPDIR=$(mktemp -d /home/leon/.hermes/cache/scratch/tb53.XXXXXX) || exit
    trap 'rmdir "$TMPDIR"' EXIT
    export TMPDIR C3_MONGOD=/home/leon/c3-rebuild-pp16-20261118/tools/mongod-7.0.24
    unshare -Urn sh -c 'ip link set lo up && exec "$@"' sh \
        "$NODE" --test src/routes/tests/rebuildTestB1653Archived.test.js
)
```
