'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const fs = require('node:fs/promises');
const generator = require('../configGenerator');

const portal = { ip: '192.0.2.10', name: 'Fixture' };
const link = n => ({ _id: String(n).repeat(24), portalNode: portal, tunnelPort: 40000 + n,
    tunnelUuid: `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`,
    tunnelProtocol: 'vless', tunnelTransport: 'tcp', tunnelSecurity: 'none' });
for (const single of [true, false]) test(`classic reverse gateway private guard before freedom, single=${single}`, () => {
    const config = JSON.parse(single ? generator.generateBridgeConfig(link(1), portal)
        : generator.generateCombinedBridgeConfig([link(1), link(2)]));
    const { rules } = config.routing;
    const guard = rules.findIndex(rule => rule.ip?.includes('geoip:private') && rule.outboundTag === 'blackhole');
    assert.ok(guard >= 0 && guard < rules.findIndex(rule => rule.outboundTag === 'freedom'));
    assert.deepEqual(config.outbounds.find(row => row.tag === 'freedom').settings.finalRules,
        [{ action: 'block', ip: ['geoip:private'] }, { action: 'allow' }]);
    assert.equal(rules.filter(row => row.domain).length, single ? 1 : 2);
});

test('standalone forward gateway blocks private destinations before delivery', () => {
    const config = JSON.parse(generator.generateForwardHopConfig([link(1), link(2)]));
    assert.deepEqual(config.routing.rules[0].ip, ['geoip:private']);
    assert.equal(config.routing.rules[0].outboundTag, 'blackhole');
});

test('subscriber ACL for port and BitTorrent keeps the API and links outside its scope', () => {
    const node = { name: 'Fixture', type: 'xray', port: 443, xray: { transport: 'tcp', security: 'none',
        inboundTag: 'main', extraInbounds: [{ inboundTag: 'extra', port: 8443, transport: 'tcp', security: 'none' }] },
        aclRules: ['reject(port:25,6000-6010)', 'reject(protocol:bittorrent)', 'reject(example.net)'] };
    const config = JSON.parse(generator.generateXrayConfig(node, []));
    const [port, proto, domain] = config.routing.rules;
    assert.equal(port.port, '25,6000-6010');
    assert.deepEqual(proto.protocol, ['bittorrent']);
    for (const rule of [port, proto]) {
        assert.equal(rule.outboundTag, 'block');
        assert.deepEqual(rule.inboundTag, ['main', 'extra']);
    }
    assert.deepEqual(domain.domain, ['full:example.net']);
    for (const invalid of ['0', '65536', '25,', '500-100', 'abc']) {
        assert.throws(() => generator.generateXrayConfig({ ...node, aclRules: [`reject(port:${invalid})`] }, []), /Invalid ACL port/);
    }
});

test('spool removes acknowledged batches through one disposable pathname and preserves queued bytes', async t => {
    const dir = await fs.mkdtemp(join(tmpdir(), 'spool-'));
    t.after(() => fs.rm(dir, { recursive: true, force: true }));
    const { removeSpoolFile } = require('../accessLogs/spoolService');
    const names = Array.from({ length: 12 }, (_, n) => join(dir, `${n}.ndjson.gz`));
    await Promise.all(names.map(name => fs.writeFile(name, 'data')));
    const seen = new Set(), unlink = fs.unlink;
    t.mock.method(fs, 'unlink', path => { seen.add(path); return unlink(path); });
    await Promise.all(names.slice(1).map(removeSpoolFile));
    await removeSpoolFile(names[1]);
    assert.deepEqual(await fs.readdir(dir), ['0.ndjson.gz']);
    assert.equal(await fs.readFile(names[0], 'utf8'), 'data');
    assert.deepEqual([...seen], [join(dir, '.discarded')]);
});

test('direct SSH ends the pending handshake on close, end, synchronous failure and deadline', async t => {
    const { Client } = require('ssh2');
    const pool = require('../sshPoolService');
    const NodeSSH = require('../nodeSSH');
    t.mock.method(require('../cryptoService'), 'decryptSafe', () => 'fixture');
    const saved = pool.config.connectTimeout;
    pool.config.connectTimeout = 20;
    t.after(() => { pool.config.connectTimeout = saved; pool.closeAll(); });
    let event, closed = 0;
    t.mock.method(Client.prototype, 'connect', function () {
        this._sock = { destroy() { closed++; } };
        if (event === 'throw') throw new Error('fixture refusal');
        if (event) process.nextTick(() => this.emit(event));
        return this;
    });
    const ssh = new NodeSSH({ _id: '1'.repeat(24), ip: '192.0.2.5', ssh: { username: 'fixture', password: 'fixture' } });
    for (event of ['end', 'close', 'throw', null]) {
        const previous = closed;
        let timer;
        try {
            await assert.rejects(Promise.race([ssh._openDirectClient(), new Promise((_, reject) => {
                timer = setTimeout(() => reject(new Error('unbounded wait')), 400);
            })]), /before ready|timed out|fixture refusal/);
            assert.equal(closed, previous + 1);
        } finally { clearTimeout(timer); }
    }
});
