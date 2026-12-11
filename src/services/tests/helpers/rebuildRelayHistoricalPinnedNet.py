"""Exact old renderer output, with optional relocation of fixture paths."""
import gzip
import hashlib
import json
from pathlib import Path

FIXTURE = Path(__file__).resolve().parents[4] / 'tests/fixtures/rebuildRelayHistoricalPinnedNet.json.gz'


def historical_pinned_net(case, *, nft_file=None, network_run=None):
    data = gzip.decompress(FIXTURE.read_bytes())
    assert hashlib.sha256(data).hexdigest() == 'fdae8183647c02846157f4c36f1b6cbaa47e70504757a7284742e8c25e2dc911'
    image = json.loads(data)[case]
    net, nft = image['net'].encode(), image['nft'].encode()
    if nft_file is not None:
        stock_path = b'/etc/celerity-rebuild-l2tp/ingress.nft'
        assert net.count(stock_path) == 1
        net = net.replace(stock_path, nft_file.encode())
    if network_run is not None:
        witness = b'/run/celerity-rebuild-l2tp-network-'
        assert net.count(witness) == 1
        net = net.replace(witness, network_run.encode() + b'/celerity-rebuild-l2tp-network-')
    return net, nft
