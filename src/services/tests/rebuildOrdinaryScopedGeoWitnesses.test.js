'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { chmodSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join, dirname } = require('node:path');
const { test } = require('node:test');
const { stockFixture, EAST, THIRD, P, S } = require('./helpers/stockOrdinaryScoped');
const { deriveOrdinaryScopedStageImages } = require('../rebuildOrdinaryScopedStageImages');
const { planOrdinaryScopedPathObservations } = require('../rebuildOrdinaryScopedPathProof');
const { prepareOrdinaryScopedGeoWitnesses } = require('../rebuildOrdinaryScopedGeoWitnesses');
const { geoReplyChecks } = require('../rebuildOrdinaryScopedGeoReplyChecks');
const { nativeDetailForError, projectNativeDetail } = require('../rebuildOrdinaryScopedNativeDiagnostics');

const REFUSED = { code: 'REBUILD_ORDINARY_SCOPED_GEO_UNPROVED' };
const DEFAULT = '/usr/local/share/xray';
const EXEC = '/usr/local/bin';
const PRIVATE = [['127.0.0.0', 8], ['192.0.2.0', 24]];
function varint(n) {
    const bytes = [];
    while (n > 127) { bytes.push((n & 127) + 128); n >>>= 7; }
    return Buffer.from([...bytes, n]);
}
const field = (tag, bytes) => Buffer.concat([Buffer.from([tag]), varint(bytes.length), bytes]);
function group(name, rows) {
    return field(10, Buffer.concat([field(10, Buffer.from(name)), ...rows.map(([ip, prefix]) => field(18,
        Buffer.concat([field(10, Buffer.from(ip.split('.').map(Number))), Buffer.from([16]), varint(prefix)])))]));
}

function fixture(t, edit) {
    const input = stockFixture(EAST, THIRD, { first: 'reverse', middle: 'forward', edit(composition) {
        composition.links[8].geoRouting.geoip = ['ru', '203.0.113.13/28', '203.0.113.99'];
        edit?.(composition);
    } });
    const images = deriveOrdinaryScopedStageImages(input);
    assert(images);
    const root = mkdtempSync(join(tmpdir(), 'scoped-geo-'));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const hosts = new Map();
    const transports = new Map();
    const calls = [];
    const replies = [];
    function asset(node, path, groups) {
        const filename = join(root, node, path, 'geoip.dat');
        mkdirSync(dirname(filename), { recursive: true });
        for (let dir = dirname(filename); dir !== join(root, node); dir = dirname(dir)) chmodSync(dir, 0o755);
        writeFileSync(filename, Buffer.isBuffer(groups) ? groups : Buffer.concat(Object.entries(groups).map(([name, rows]) => group(name, rows))));
        chmodSync(filename, 0o644);
    }
    for (const { id: node } of images.plannerInput.nodes) {
        const host = { env: {}, connected: true };
        hosts.set(node, host);
        asset(node, DEFAULT, { PRIVATE, RU: [['198.51.100.0', 24]] });
        transports.set(node, { verifyMainConnection: async () => host.connected,
            async observeMain(command, ...extra) {
                assert.deepEqual(extra, []);
                calls.push(node);
                const result = spawnSync('/usr/bin/python3', ['-I', '-B', join(__dirname, 'helpers/rebuildOrdinaryScopedGeoFixture.py'),
                    join(root, node), JSON.stringify(host.env), host.mode ?? '', JSON.stringify(host.owners ?? {})],
                    { input: command, encoding: 'utf8', timeout: 10000 });
                assert.ifError(result.error);
                assert(Buffer.byteLength(result.stdout) <= 65536);
                const reply = { code: result.status, stdout: result.stdout, stderr: result.stderr };
                replies.push({ node, ...reply });
                return reply;
            } });
    }
    return { images, transports, hosts, calls, replies, asset, root, verify: async () => true };
}

test('selects shared RU and literal network witnesses and an unshadowed fallback', async t => {
    const f = fixture(t);
    f.hosts.get(P).env = { 'XRAY_LOCATION_ASSET': '/other', 'xray.location.asset': '/live' };
    f.asset(P, '/other', { PRIVATE, RU: [['100.64.0.0', 10]] });
    f.asset(P, '/live', { PRIVATE, RU: [['198.51.100.64', 26]] });
    f.asset(S, EXEC, { PRIVATE, RU: [['198.51.100.96', 27]] });
    f.asset(S, '/usr/share/xray', { PRIVATE, RU: [['100.64.0.0', 10]] });
    const first = await prepareOrdinaryScopedGeoWitnesses(f);
    assert.deepEqual(first, { fallbackIP: '198.51.100.1', geoIPs: {
        '203.0.113.13/28': '203.0.113.0', '203.0.113.99': '203.0.113.99', 'geoip:ru': '198.51.100.96',
    } });
    assert(Object.isFrozen(first) && Object.isFrozen(first.geoIPs));
    assert.deepEqual(await prepareOrdinaryScopedGeoWitnesses(f), first);
    const plan = planOrdinaryScopedPathObservations(f.images.plannerInput, first);
    assert.equal(plan.cutover.activeExit, THIRD);
    assert(f.calls.includes(P) && f.calls.includes(S));
});

test('refuses inconsistent, missing, malformed, and replaced chosen assets', async t => {
    for (const fault of [
        f => f.asset(S, EXEC, { PRIVATE, RU: [['100.64.0.0', 10]] }),
        f => f.asset(S, EXEC, { PRIVATE }),
        f => f.asset(S, EXEC, Buffer.from([10, 32, 10])),
        f => f.asset(P, EXEC, { PRIVATE: [['10.0.0.0', 8]], RU: [['198.51.100.0', 24]] }),
        f => { f.hosts.get(P).mode = 'replaced'; },
    ]) {
        const f = fixture(t);
        fault(f);
        await assert.rejects(prepareOrdinaryScopedGeoWitnesses(f), REFUSED);
    }
});

test('the shipped observer reports fixed predicates for native, asset, and projection refusals', async t => {
    for (const [check, node, fault] of [
        ['geo-unit-exec', P, f => { f.hosts.get(P).mode = 'unit-error'; }],
        ['geo-asset-file-mode', P, f => chmodSync(join(f.root, P, DEFAULT, 'geoip.dat'), 0o664)],
        ['geo-asset-dir-ctime', P, f => {
            f.hosts.get(P).mode = 'stale-directory';
            f.hosts.get(P).env = { XRAY_LOCATION_ASSET: '/standalone' };
            f.asset(P, '/standalone', { PRIVATE, RU: [['198.51.100.0', 24]] });
        }],
        ['geo-asset-fallback-ctime', P, f => {
            f.hosts.get(P).mode = 'stale-fallback';
            f.hosts.get(P).env = { XRAY_LOCATION_ASSET: '/missing' };
        }],
        ['geo-project-country', S, f => f.asset(S, EXEC, { PRIVATE })],
        ['geo-project-field-length', P, f => f.asset(P, EXEC, Buffer.from([10, 32, 10]))],
    ]) {
        const f = fixture(t);
        fault(f);
        let detail;
        await assert.rejects(prepareOrdinaryScopedGeoWitnesses(f), error => {
            assert.equal(error.code, REFUSED.code);
            detail = nativeDetailForError(error);
            return true;
        });
        assert.deepEqual(f.replies.at(-1), { node, code: 70, stdout: `${check}\n`, stderr: '' });
        assert.deepEqual(detail, { code: `GEO_REPLY:${check}`, nodeId: node });
    }
});

test('the Geo diagnostic vocabulary matches the shipped observer and central projection', () => {
    const source = readFileSync(join(__dirname, '../rebuildOrdinaryScopedGeoWitnesses.py'), 'utf8');
    const checks = [...new Set(Array.from(source.matchAll(/'(geo-[a-z-]+)'/g), match => match[1]))];
    assert.deepEqual([...geoReplyChecks, 'geo-asset-owner'].sort(), checks.sort());
    for (const check of geoReplyChecks) {
        const detail = { code: `GEO_REPLY:${check}`, nodeId: P };
        assert.deepEqual(projectNativeDetail(detail), detail);
    }
    assert.equal(projectNativeDetail({ code: 'GEO_REPLY:geo-asset-owner', nodeId: P }), undefined);
});

test('remote replies must match the exact allowlisted line and refusal status', async t => {
    const f = fixture(t);
    const check = 'geo-asset-dir-ctime';
    for (const [code, stdout, stderr] of [
        [70, '', ''],
        [70, `${check}`, ''],
        [70, `${check}\r\n`, ''],
        [70, `${check}\nprivate\n`, ''],
        [70, Buffer.from(`${check}\n`), ''],
        [70, 'geo-private\n', ''],
        [70, `${check}\n`, 'private'],
        ['70', `${check}\n`, ''],
        [71, `${check}\n`, ''],
        [0, `${check}\n`, ''],
    ]) {
        f.transports.get(P).observeMain = async () => ({ code, stdout, stderr });
        await assert.rejects(prepareOrdinaryScopedGeoWitnesses(f), error => {
            assert.equal(error.code, REFUSED.code);
            assert.deepEqual(nativeDetailForError(error), { code: code === 0 ? 'GEO_PAGE' : 'GEO_REPLY', nodeId: P });
            return true;
        });
    }
});

test('accepts the official xray:xray GeoIP layout and rejects other ownership or writable permissions', async t => {
    const f = fixture(t);
    const host = f.hosts.get(P);
    const stockResult = await prepareOrdinaryScopedGeoWitnesses(f);
    const file = `${DEFAULT}/geoip.dat`;
    host.owners = { [DEFAULT]: [988, 987], [file]: [988, 987] };
    assert.deepEqual(await prepareOrdinaryScopedGeoWitnesses(f), stockResult);

    host.owners[file] = [988, 986];
    await assert.rejects(prepareOrdinaryScopedGeoWitnesses(f), error => {
        assert.equal(error.code, REFUSED.code);
        assert.deepEqual(nativeDetailForError(error), { code: 'GEO_ASSET_OWNER', nodeId: P });
        return true;
    });
    assert.deepEqual(f.replies.at(-1), { node: P, code: 70, stdout: 'geo-asset-owner\n', stderr: '' });
    host.owners[file] = [988, 987];
    chmodSync(join(f.root, P, file), 0o664);
    await assert.rejects(prepareOrdinaryScopedGeoWitnesses(f), REFUSED);
    chmodSync(join(f.root, P, file), 0o644);
    chmodSync(join(f.root, P, DEFAULT), 0o775);
    await assert.rejects(prepareOrdinaryScopedGeoWitnesses(f), REFUSED);
    chmodSync(join(f.root, P, DEFAULT), 0o755);
    host.owners[DEFAULT] = [989, 987];
    await assert.rejects(prepareOrdinaryScopedGeoWitnesses(f), REFUSED);

    host.env = { XRAY_LOCATION_ASSET: '/custom' };
    f.asset(P, '/custom', { PRIVATE, RU: [['198.51.100.0', 24]] });
    host.owners = { '/custom': [988, 987], '/custom/geoip.dat': [988, 987] };
    await assert.rejects(prepareOrdinaryScopedGeoWitnesses(f), REFUSED);
});

test('avoids overlapping earlier selectors and refuses a completely shadowed Geo branch', async t => {
    const edit = ({ nodes }) => nodes.find(node => node._id === P).aclRules.push('reject(geoip:cn)');
    const f = fixture(t, edit);
    const CN = [['198.51.100.0', 25]];
    f.asset(P, DEFAULT, { PRIVATE, RU: [['198.51.100.0', 24]], CN });
    const result = await prepareOrdinaryScopedGeoWitnesses(f);
    assert.equal(result.geoIPs['geoip:ru'], '198.51.100.128');
    f.asset(P, DEFAULT, { PRIVATE, RU: [['198.51.100.0', 25]], CN });
    await assert.rejects(prepareOrdinaryScopedGeoWitnesses(f), REFUSED);
});

test('assembles a GeoIP projection across stock observer replies', async t => {
    const f = fixture(t);
    let seed = 2957;
    const ranges = Array.from({ length: 20000 }, () => {
        seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
        return [[100, seed >>> 16 & 255, seed >>> 8 & 255, seed & 255].join('.'), 32];
    });
    f.asset(P, DEFAULT, { PRIVATE, RU: [['198.51.100.0', 24], ...ranges] });
    const result = await prepareOrdinaryScopedGeoWitnesses(f);
    assert.equal(result.geoIPs['geoip:ru'], '198.51.100.0');
    assert(f.calls.filter(node => node === P).length > 2);
});

test('fails closed on unissued or mutated images and authority loss', async t => {
    const f = fixture(t);
    await assert.rejects(prepareOrdinaryScopedGeoWitnesses({ ...f, images: { plannerInput: { ...f.images.plannerInput } } }), REFUSED);
    await assert.rejects(prepareOrdinaryScopedGeoWitnesses({ ...f, verify: async () => false }), REFUSED);
    assert.deepEqual(f.calls, []);
    let checks = 0;
    await assert.rejects(prepareOrdinaryScopedGeoWitnesses({ ...f, verify: async () => ++checks < 3 }), REFUSED);
    assert.equal(f.calls.length, 1);
    f.images.plannerInput.after[0].bytes[1] = 0;
    await assert.rejects(prepareOrdinaryScopedGeoWitnesses(f), REFUSED);
    assert.equal(f.calls.length, 1);
});
