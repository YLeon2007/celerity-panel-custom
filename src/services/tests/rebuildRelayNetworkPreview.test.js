'use strict';

const { spawnSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { existsSync, readlinkSync } = require('node:fs');
const { join } = require('node:path');
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { renderNetworkCandidate } = require('../rebuildRelayNetworkPreview');

const network = { clientCidr: '10.255.1.0/24', tproxyPort: 12345, fwmark: 77, routeTable: 177 };
const backupId = 'd'.repeat(32);
const input = { network, backupId, sidecar: false };
const mixed = [{ ipAddress: '10.255.1.21', port: 12347 }, { ipAddress: '10.255.1.4', port: 12346 }];
const serviceDir = join(__dirname, '..');
const sha = text => createHash('sha256').update(text).digest('hex');
const exec = (cmd, args, opts = {}) => {
    const r = spawnSync(cmd, args, { encoding: 'utf8', timeout: 10000, ...opts });
    assert.equal(r.status, 0, r.stderr || r.error?.message);
    return r.stdout;
};

// Golden digests from the deployed v1.6.49 renderer, using the synthetic input above.
const pinnedStart = 'b9e77186a8ddb513151712468ede843eed8504226ae23043f1c0e4da629a4d0a';
const pinnedNft = '2e7c2817719e02031b0c4acc3b2add9ff830e98e525ce32de76f35362ede4c02';
const pinnedUnits = [
    'c0dc25d255f9605da0d4fddf65401027a6885e0731e8ddbe259d07afd7020420',
    '12f4ed0d0f058d0902a4895db64d516d88c244e1d51c02e27d63246c512832ef',
];
const accountUnits = [
    'c93fb1d0f8386a5a02c5c4dd81fd003457a83f689e7faf47c7baf67a3c2b0e28',
    'b82b4c2a78b3b40d5fee482d5d4764b6f3ca571ebc09daf6520eedb49eb730ba',
];

test('matches the deployed v1.6.49 pinned NET and rejects foreign unit and manifest drift', () => {
    const stock = String.raw`
import json, runpy, sys
h = runpy.run_path(sys.argv[1])
d, token, sidecar, account = json.loads(sys.argv[2])
nft = h['managed_nft_bytes'](d, token)
nft_sha = h['digest'](nft)
start = h['network_unit_start']()
net = h['network_unit'](d, sidecar, backup_id=token, nft_sha256=nft_sha)
for kind, data in [('requires', h['network_unit'](d, sidecar, legacy=True)),
                   ('wants', h['network_unit'](d, sidecar)), ('pinned', net)]:
    assert h['network_kind'](h['entry'](data, 0o644), d, sidecar, token, nft_sha) == kind
    assert h['network_kind']({'data': h['digest'](data), 'mode': 0o644, 'gid': 0},
                             d, sidecar, token, nft_sha, manifest=True) == kind
def refuses(record, expected_nft_sha, reason, *, manifest=False):
    try:
        h['network_kind'](record, d, sidecar, token, expected_nft_sha, manifest=manifest)
    except h['Refusal'] as exc:
        assert str(exc) == reason
    else:
        raise AssertionError('foreign NET evidence admitted')
changed = start + b'# foreign comment\n'
foreign = net.replace(start.hex().encode(), changed.hex().encode())
assert foreign != net
refuses(h['entry'](foreign, 0o644), nft_sha, 'ROLLBACK_DRIFT')
refuses({'data': h['digest'](foreign), 'mode': 0o644, 'gid': 0}, nft_sha, 'ROLLBACK_DRIFT', manifest=True)
refuses(h['entry'](net, 0o600), nft_sha, 'ROLLBACK_DRIFT')
refuses(h['entry'](net, 0o644), '0' * 64, 'CANDIDATE_INVALID')
assert h['cleanup_nft'](nft, classic=False)
assert not h['cleanup_nft'](account['nft'].encode(), classic=False)
for old_sha, reason in [(nft_sha, 'ROLLBACK_DRIFT'), (account['nftSha256'], 'CANDIDATE_INVALID')]:
    refuses(h['entry'](account['net'].encode(), 0o644), old_sha, reason)
installed_account = h['account_map_unit'](d, sidecar, token, [12346, 12347])
print(json.dumps({'nft': nft.decode(), 'net': net.decode(), 'startSha': h['digest'](start),
                  'accountSha': h['digest'](installed_account)}))
`;
    for (const sidecar of [false, true]) {
        const account = renderNetworkCandidate({ ...input, sidecar, accountMap: mixed });
        const before = JSON.parse(exec('/usr/bin/python3', ['-IB', '-c', stock,
            join(serviceDir, 'rebuildRelayDirectHost.py'), JSON.stringify([network, backupId, sidecar, account])]));
        assert.equal(before.startSha, pinnedStart);
        assert.equal(sha(before.nft), pinnedNft);
        assert.equal(sha(before.net), pinnedUnits[Number(sidecar)]);
        assert.equal(before.accountSha, accountUnits[Number(sidecar)]);
        for (const override of [{}, { accountMap: [] }]) {
            const after = renderNetworkCandidate({ ...input, sidecar, ...override });
            assert.equal(after.nft, before.nft);
            assert.equal(after.net, before.net);
            assert.equal(after.nftSha256, sha(before.nft));
            assert.equal(after.netSha256, sha(before.net));
            assert.equal(after.accountMapCount, 0);
        }
    }
});

test('DIRECT recognizes both exact pinned NET formats without changing Preview output', () => {
    const probe = String.raw`
import json, re, runpy, sys
from pathlib import Path
host = Path(sys.argv[1])
h = runpy.run_path(str(host))
old = runpy.run_path(str(host.parent / 'tests/helpers/rebuildRelayHistoricalPinnedNet.py'))['historical_pinned_net']
d, token, sidecar, candidate = json.loads(sys.argv[2])
net, nft = old('previewSidecar' if sidecar else 'preview')
current = candidate['net'].encode()
assert net != current and nft == candidate['nft'].encode()
def classify(data, mode, gid, pin, manifest):
    record = h['entry'](data, mode, gid)
    if manifest:
        record['data'] = h['digest'](data)
    return h['network_kind'](record, d, sidecar, token, pin, manifest=manifest)
def refuse(data, mode, gid, pin, manifest, code):
    try:
        classify(data, mode, gid, pin, manifest)
    except h['Refusal'] as exc:
        assert str(exc) == code, (exc, code)
    else:
        raise AssertionError('unexpected NET admitted')
hex_source, = re.findall(rb"bytes.fromhex\('([0-9a-f]+)'\)", net)
source = bytes.fromhex(hex_source.decode())
line = b'    # Handles and library version are not an identity across a kernel boot.\n'
assert source.count(line) == 1
hybrid = net.replace(hex_source, source.replace(line, b'').hex().encode())
assert hybrid != net and hybrid != current
for manifest in (False, True):
    for version, data in [('current', current), ('historical', net)]:
        try:
            assert classify(data, 0o644, 0, candidate['nftSha256'], manifest) == 'pinned'
        except h['Refusal'] as exc:
            raise AssertionError(f'{version} pinned NET (manifest={manifest}): {exc}') from exc
        refuse(data, 0o600, 0, candidate['nftSha256'], manifest, 'ROLLBACK_DRIFT')
        refuse(data, 0o644, 1, candidate['nftSha256'], manifest, 'ROLLBACK_DRIFT')
        refuse(data, 0o644, 0, '0' * 64, manifest, 'CANDIDATE_INVALID')
    refuse(hybrid, 0o644, 0, candidate['nftSha256'], manifest, 'ROLLBACK_DRIFT')
    refuse(net + b'\n', 0o644, 0, candidate['nftSha256'], manifest, 'ROLLBACK_DRIFT')
`;
    for (const sidecar of [false, true]) {
        const candidate = renderNetworkCandidate({ ...input, sidecar });
        assert.equal(candidate.netSha256, pinnedUnits[Number(sidecar)]);
        exec('/usr/bin/python3', ['-IB', '-c', probe, join(serviceDir, 'rebuildRelayDirectHost.py'),
            JSON.stringify([network, backupId, sidecar, candidate])]);
    }
});

test('mixed account map is deterministic, scoped, pinned, and keeps the default fallback', () => {
    const { nft, net, nftSha256, netSha256, accountMapCount } = renderNetworkCandidate({ ...input, accountMap: mixed });
    assert.deepEqual(renderNetworkCandidate({ ...input, accountMap: [...mixed].reverse() }), { nft, net, nftSha256, netSha256, accountMapCount });
    assert.equal(accountMapCount, mixed.length);
    assert.equal(nftSha256, sha(nft));
    assert.equal(netSha256, sha(net));
    assert.match(net, new RegExp(` ${backupId} ${nftSha256} /etc/celerity-rebuild-l2tp/ingress\\.nft celerity_rebuild_l2tp 10\\.255\\.1\\.0/24 77 177 10077 12345 `));
    assert.match(nft, /elements = \{ 10\.255\.1\.4 : 12346, 10\.255\.1\.21 : 12347 \}/);
    const rules = nft.split('\n').filter(line => line.includes('ip saddr') && line.includes('meta l4proto'));
    const scope = '        iifname "ppp*" ip saddr 10.255.1.0/24 meta l4proto { tcp, udp } ';
    assert.deepEqual(rules, [scope + 'fib saddr . iif oif exists tproxy ip to :ip saddr map @acct meta mark set 77 accept',
        scope + 'ip saddr @acct drop',
        scope + 'tproxy ip to :12345 meta mark set 77 accept']);
    assert.match(nft, /th dport \{ 12345, 12346, 12347 \} drop/);
    const stock = renderNetworkCandidate(input).nft;
    assert.equal(nft.slice(nft.indexOf('        udp dport 1701')), stock.slice(stock.indexOf('        udp dport 1701')));
});

test('rejects malformed, duplicate, out-of-scope or over-limit input', () => {
    const row = { ipAddress: '10.255.1.4', port: 12346 };
    const invalid = /^(?:Error: )?REBUILD_L2TP_NETWORK_CANDIDATE_INVALID$/;
    const rejected = props => assert.throws(() => renderNetworkCandidate({ ...input, ...props }), invalid);
    for (const accountMap of [null, {}, '', 0, [null], [row, row], [row, { ...row, port: 12347 }],
        [row, ,], [{ ...row, login: 'not-consumed' }], Array(2049).fill(row)]) rejected({ accountMap });
    for (const ipAddress of ['10.255.1.04', '10.255.1.256', ' 10.255.1.4', '10.255.1.4\n', '10.255.1.4/32',
        '10.255.1.4; flush ruleset', '::ffff:10.255.1.4', '10.255.2.4', '10.255.1.0', '10.255.1.255', 123]) {
        rejected({ accountMap: [{ ...row, ipAddress }] });
    }
    for (const port of [false, '12346', 12346.1, 0, 1023, 1701, 4500, 65536, Infinity]) {
        rejected({ accountMap: [{ ...row, port }] });
    }
    for (const n of [{ ...network, clientCidr: '10.255.1.1/24' }, { ...network, fwmark: '77' },
        { ...network, routeTable: 253 }, { ...network, tproxyPort: 4500 }, { ...network, accountMap: mixed }]) {
        rejected({ network: n });
    }
    rejected({ backupId: `${backupId}\n` });
    rejected({ sidecar: 'false' });
});

test('native nft verifies the generated bytes and startup observer in a nested private namespace', t => {
    const unshare = '/usr/bin/unshare';
    const opts = ['--user', '--map-root-user', '--net', '--'];
    if (process.platform !== 'linux' || ![unshare, '/usr/sbin/ip', '/usr/sbin/nft', '/usr/bin/python3',
        '/sys/module/nf_tables', '/sys/module/nft_tproxy'].every(existsSync)) {
        t.skip('requires Linux with nftables/TPROXY loaded and local namespace tools');
        return;
    }
    const available = spawnSync(unshare, [...opts, unshare, ...opts, '/usr/bin/true'], { encoding: 'utf8', timeout: 3000 });
    if (available.status !== 0 && /Operation not permitted|Permission denied/.test(available.stderr ?? '')) {
        t.skip('nested unprivileged user/network namespaces unavailable');
        return;
    }
    assert.equal(available.status, 0, available.stderr || available.error?.message);
    const fixture = join(__dirname, 'helpers/rebuildRelayNetworkPreviewNative.py');
    const max = Array.from({ length: 2048 }, (_, i) => ({ ipAddress: `10.255.${(i + 2) >> 8}.${(i + 2) % 256}`, port: 20000 + i }));
    for (const accountMap of [[], [mixed[0]], mixed,
        [mixed[0], { ...mixed[1], port: mixed[0].port }], [{ ...mixed[0], port: network.tproxyPort }], max]) {
        const routing = accountMap === max ? { ...network, clientCidr: '10.255.0.0/16' } : network;
        const candidate = renderNetworkCandidate({ ...input, network: routing, accountMap });
        const packetProbe = accountMap === mixed && existsSync('/sys/module/veth');
        exec(unshare, [...opts, '/bin/sh', '-ec',
            'exec "$1" --user --map-root-user --net -- /usr/bin/python3 -IB "$2" "$3" "$4" "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/user)"',
            'sh', unshare, fixture, readlinkSync('/proc/self/ns/net'), readlinkSync('/proc/self/ns/user')],
        { input: JSON.stringify({ candidate, network: routing, accountMap, packetProbe }) });
    }
});
