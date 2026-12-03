#!/usr/bin/env python3
"""Project the actual pinned DIRECT renderer for the Node-only Preview runtime."""
import argparse
import json
import re
import runpy
from pathlib import Path


SERVICES = Path(__file__).resolve().parents[1] / 'src/services'
OUT = SERVICES / 'rebuildRelayNetworkPreviewBase.json'


def project(host):
    # Distinct, valid sentinels; run the release generator, not a copy of it.
    network = dict(clientCidr='10.213.42.0/24', tproxyPort=54321, fwmark=1987654321, routeTable=1987654322)
    token = '0123456789abcdef0123456789abcdef'
    nft = host['managed_nft_bytes'](network, token)
    source_sha = host['digest'](nft)
    render = host['network_unit']
    net = render(network, False, backup_id=token, nft_sha256=source_sha).decode()
    start = host['network_unit_start']()
    sidecar = ' ' + host['B']
    no_sidecar = f'After={host["X"]} nftables.service\n'
    assert net.count(no_sidecar) == 1 and net.count(start.hex()) == 1
    assert net.replace(no_sidecar, f'After={host["X"]}{sidecar} nftables.service\n') == render(
        network, True, backup_id=token, nft_sha256=source_sha).decode()
    substitutions = {token: 'backupId', source_sha: 'nftSha256',
                     **{str(value): key for key, value in network.items()}}
    patterns = re.compile('|'.join(map(re.escape, sorted(substitutions, key=len, reverse=True))))

    def template(text):
        return patterns.sub(lambda match: '@' + substitutions[match[0]] + '@', text)

    net = net.replace(no_sidecar, f'After={host["X"]}@sidecar@ nftables.service\n').replace(start.hex(), '@startHex@')
    return dict(nft=template(nft.decode()), net=template(net), start=start.decode(), sidecar=sidecar)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    options = parser.parse_args()
    body = json.dumps(project(runpy.run_path(str(SERVICES / 'rebuildRelayDirectHost.py'))), indent=2) + '\n'
    if options.check:
        if OUT.read_bytes() != body.encode():
            raise SystemExit('stale Rebuild L2TP network Preview base')
    else:
        OUT.write_bytes(body.encode())


if __name__ == '__main__':
    main()
