# Test fixtures

`rebuildRelayDirectHost-chap-epoch.py.gz` is frozen test data, not a runtime
module. It contains the exact historical `src/services/rebuildRelayDirectHost.py`
from `a406947` (Git blob `6b604ba42e0c385731faa269c409b57f48d3f370`). The
`chap-epoch` test needs the old helper's actual CHAP implementation to verify
that it can write before fencing and is refused afterward. Do not update this
fixture to match the current helper or import it from application code.

The test checks the decompressed length (173197 bytes) and SHA-256
(`687c355fe82a73c388c50aff66ba6435f34e48d2281f6a707de30ddf799cc7d0`)
before decoding it as UTF-8. Git is only needed to reproduce the fixture from a
local checkout that already contains the historical blob:

```bash
set -o pipefail
git --no-lazy-fetch --no-replace-objects cat-file blob 6b604ba42e0c385731faa269c409b57f48d3f370 \
  | gzip -n -9 > tests/fixtures/rebuildRelayDirectHost-chap-epoch.py.gz
```

`gzip -n` stores neither a timestamp nor an original filename.

`rebuildRelayHistoricalPinnedNet.json.gz` contains the exact NET and nft
outputs for synthetic service fixtures. The producer is the stock DIRECT host
renderer from `380021f65f74ff2d3ac0c6528761849dd90c03fa` (`ffe81547^`), blob
`aece30ddb476ea166dd488072cb1c6a498a56c07`. Its pinned NET embeds the
startup comments as executable source bytes. The expanded JSON has SHA-256
`fdae8183647c02846157f4c36f1b6cbaa47e70504757a7284742e8c25e2dc911`.
Reproduce from a checkout with the historical blob already available locally:

```bash
set -o pipefail
git --no-lazy-fetch --no-replace-objects cat-file blob aece30ddb476ea166dd488072cb1c6a498a56c07 \
  | unshare -Urn -- env -i LC_ALL=C /usr/bin/python3 -IB tests/fixtures/render-historical-pinned-net.py \
  | gzip -n -9 > tests/fixtures/rebuildRelayHistoricalPinnedNet.json.gz
```
