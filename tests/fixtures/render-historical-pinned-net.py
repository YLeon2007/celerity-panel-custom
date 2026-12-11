"""Render synthetic NET fixture bytes from an exact local historical Git blob."""
import hashlib
import json
import sys
from typing import Any

BLOB_SHA256 = '6a539d33da0d284301a278e1aa1667ae4d46ca48983148f5e15dc50533b2b378'

source = sys.stdin.buffer.read()
assert hashlib.sha256(source).hexdigest() == BLOB_SHA256
host: dict[str, Any] = {'__name__': 'historical_net_renderer'}
exec(compile(source, '<380021f6:rebuildRelayDirectHost.py>', 'exec'), host)

net = dict(clientCidr='10.255.1.0/24', tproxyPort=12345, fwmark=77, routeTable=177)
runtime = dict(clientCidr='10.60.0.0/24', tproxyPort=12456, fwmark=805, routeTable=210)


def render(network, letter, sidecar=False):
    token = letter * 32
    nft = host['managed_nft_bytes'](network, token)
    unit = host['network_unit'](network, sidecar, backup_id=token, nft_sha256=host['digest'](nft))
    start = host['network_unit_start']()
    assert start.hex().encode() in unit
    assert b'# Handles and library version are not an identity across a kernel boot.' in start
    assert b'# iproute2 omits the table on main-table routes;' in start
    assert b'# Never repair a partial policy on start.' in start
    return {'nft': nft.decode(), 'net': unit.decode()}


json.dump({'runtime': render(runtime, 'a'), 'native': render(net, 'b'),
           'preview': render(net, 'd'), 'previewSidecar': render(net, 'd', True)},
          sys.stdout, sort_keys=True, separators=(',', ':'))
sys.stdout.write('\n')
