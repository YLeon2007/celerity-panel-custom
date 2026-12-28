'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const [P, G] = ['1', '2'].map(x => x.repeat(24));
const ready = { code: 0, stdout: '', stderr: '' };
const listener = { ...ready, stdout: `${'a'.repeat(64)}\n` };
const selection = { sourceId: P, targetId: G, mode: 'forward' };

function fixture() {
    // Use actual parser, DB projections and dispatch policy; only I/O is modeled.
    const { createWizardIpv6AddressProbe } = require('../rebuildWizardIpv6AddressProbe');
    const rows = new Map([P, G].map((id, i) => [id, {
        _id: id, type: 'xray', active: true, cascadeRole: i ? 'bridge' : 'portal',
        ip: `192.0.2.${i + 1}`, ipv6: `2600:1000::${i + 1}`, machineId: String(i + 1).repeat(32),
        sshHostKeySha256: String(i + 3).repeat(64), ssh: { port: 22, username: 'fixture', password: 'fixture-only' },
    }]));
    const reads = [], calls = [];
    const Node = { collection: { async findOne({ _id }, options) {
        reads.push(options);
        const row = rows.get(String(_id));
        return row && structuredClone(Object.fromEntries(Object.keys(options.projection).filter(k => Object.hasOwn(row, k)).map(k => [k, row[k]])));
    } } };
    let live = true;
    let reply = stage => stage === 'dial' ? ready : listener;
    const check = createWizardIpv6AddressProbe({ Node, SSH: class {
        constructor(node, pins) { this.id = String(node._id); this.pins = pins; }
        async execObserverOnce(command, options) {
            assert.equal(options.allow(), true);
            const [, stage, machine, address] = / (peer|dial) ([0-9a-f]{32}) ([0-9a-f:]+)$/.exec(command);
            calls.push({ id: this.id, stage, machine, address, pins: this.pins, opts: [options.timeout, options.maxOutputBytes] });
            return reply(stage, calls.length);
        }
    } });
    return { rows, reads, calls, setReply(fn) { reply = fn; }, revoke() { live = false; },
        run(input = selection) { return check(input, { live: () => live }); } };
}

test('forward and reverse use the saved actual dialer and only the proved fixed SSH port', async () => {
    for (const mode of ['forward', 'reverse']) {
        const f = fixture(), forward = mode === 'forward';
        assert.equal(await f.run({ ...selection, mode }), 'address-reachable');
        const ids = forward ? [G, P, G] : [P, G, P];
        assert.deepEqual(f.calls.map(call => [call.stage, call.id]), [['peer', ids[0]], ['dial', ids[1]], ['peer', ids[2]]]);
        for (const call of f.calls) {
            const row = f.rows.get(call.id);
            assert.equal(call.machine, row.machineId);
            assert.equal(call.address, f.rows.get(ids[0]).ipv6);
            assert.deepEqual(call.pins, { expectedEndpoint: { ip: row.ip, port: 22, username: 'fixture' }, expectedHostKeySha256: row.sshHostKeySha256 });
            assert.deepEqual(call.opts, [5000, 128]);
        }
        assert.ok(f.reads.length > 0 && f.reads.every(o => o.readPreference === 'primary' && o.readConcern.level === 'majority' && o.timeoutMS === 1500));
    }
});

test('refuses inputs and saved records that cannot vouch for the fixed target', async () => {
    for (const change of [{ host: '::1' }, { port: 22 }, { targetId: P }, { targetId: [G] }, { mode: 'Reverse' }]) {
        const f = fixture();
        assert.equal(await f.run({ ...selection, ...change }), 'not-checked');
        assert.deepEqual(f.reads, []);
    }
    for (const change of [row => { row.ipv6 = 'fe80::1'; }, row => { row.ipv6 = '2001:db8::1'; },
        row => { row.ipv6 = '2600:1000:0::2'; }, row => { row.ssh.port = 2222; }, row => { delete row.machineId; },
        row => { row.machineId = '1'.repeat(32); }, row => { row.ssh.hostKeySha256 = 'f'.repeat(64); },
        row => { row.active = false; }, row => { row.ssh.password = {}; }]) {
        const f = fixture(); change(f.rows.get(G));
        assert.equal(await f.run(), 'not-checked');
        assert.deepEqual(f.calls, []);
    }
});

test('no TCP before confirmed peer, or success after unknown TCP, changed listener, card or revoked scope', async () => {
    const cases = [
        [() => ({ ...listener, stdout: '' }), ['peer']],
        [() => ({ ...listener, code: 5 }), ['peer']],
        [(f, stage) => stage === 'dial' ? { ...ready, code: null } : listener, ['peer', 'dial']],
        [(f, stage, i) => i === 3 ? { ...listener, stdout: `${'b'.repeat(64)}\n` } : stage === 'dial' ? ready : listener, ['peer', 'dial', 'peer']],
        [(f, stage) => { f.rows.get(G).ipv6 = '2600:1000::3'; return listener; }, ['peer']],
        [(f, stage) => { f.revoke(); return listener; }, ['peer']],
        [(f, stage) => { if (stage === 'dial') f.revoke(); return stage === 'dial' ? ready : listener; }, ['peer', 'dial']],
    ];
    for (const [change, stages] of cases) {
        const f = fixture(); f.setReply((...args) => change(f, ...args));
        assert.equal(await f.run(), 'not-checked');
        assert.deepEqual(f.calls.map(call => call.stage), stages);
    }
});
