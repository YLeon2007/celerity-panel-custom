'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { readReserveProfilePins, prepareRelayReserveActivation } = require('../rebuildRelayReserveActivation');
const { mainDriftWriterFixture } = require('./helpers/mainDriftWriterFixture');

const direct = 'a'.repeat(24), portal = 'b'.repeat(24), linkId = 'c'.repeat(24);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const before = Buffer.from(JSON.stringify({ routing: { rules: [{ outboundTag: 'block' }] } }));
const after = Buffer.from(JSON.stringify({ routing: { rules: [{ outboundTag: 'reserve' }] } }));
const side = Buffer.from('{}');
const directAuthority = 'd'.repeat(64);

async function fixture(t, fault) {
    const actions = [];
    const drift = mainDriftWriterFixture(t, { loseMarkAck: fault === 'mark', beforeMark(id) {
        assert.equal(id, direct);
        actions.push('mark');
    } });
    const step = { nodeId: direct, profile: 'main', beforeSha256: sha(before), afterSha256: sha(after) };
    const priorController = { version: 1, apiPort: 1090, groups: [{ groupId: linkId, balancerTag: 'paths', returnDelaySec: 10,
        paths: [{ pathId: 'ipv4', family: 4, tag: 'route4', priority: 0, probePort: 1091 },
            { pathId: 'ipv6', family: 6, tag: 'route6', priority: 1, probePort: 1092 }] }] };
    let controller = { bootId: '11111111-1111-1111-1111-111111111111', config: priorController,
        generation: 'a'.repeat(32), running: true, enabled: true, release: require('../../../package.json').version };
    const plan = { direction: 'remove', linkId, simple: true, directNodeId: direct, startup: [step], profiles: [step],
        controller: { nodeId: portal, prior: priorController, desired: null }, changedProfileBytes: () => ({ before, after }), binding: 'fixture' };
    const roles = new Map([[direct, 'reserve']]);
    let published = false;
    const transports = new Map([[direct, {
        async verifyMainConnection() { return true; },
        async observeMain() {
            return { code: 0, stdout: JSON.stringify([[sha(published ? after : before), ['1', '2', published ? '4' : '3']],
                [sha(side), ['1', '2', '6']]]) + '\n', stderr: '' };
        },
        async readOrdinaryScopedProfile(profile) {
            if (profile === 'bridge') return side;
            actions.push('MAIN readback');
            return fault === 'readback' ? before : after;
        },
        async readOrdinaryScopedDirectAuthority() { return directAuthority; },
        async checkActivation({ readOnly }) {
            assert.equal(readOnly, true);
            return (published ? 'f' : 'e').repeat(64);
        },
        async stagePair() { actions.push('stage'); },
        async prepareActivation() { actions.push('prepare'); },
        async putPair(pair) {
            actions.push('publish');
            assert.equal(JSON.stringify(pair[0].config), after.toString());
            published = true;
        },
    }], [portal, {
        pathController({ onDispatch }) {
            return {
                async inspect() { return controller; },
                async apply({ action }) {
                    onDispatch();
                    const before = controller;
                    controller = { ...controller, config: null, running: false, enabled: false, release: null, generation: 'b'.repeat(32) };
                    return { action, before, after: controller };
                },
            };
        },
    }]]);
    const lane = await prepareRelayReserveActivation({ plan, pins: await readReserveProfilePins(transports, roles), roles,
        transports, directAuthority, verify: async () => true, recheck: async () => {}, retain() { actions.push('retain'); },
        async settle(_pins, onCommit, finalCheck) {
            await finalCheck();
            onCommit();
        },
    });
    return { lane, actions, events: drift.events, rows: drift.rows };
}

for (const fault of ['none', 'mark', 'readback']) {
    test(`DIRECT reserve MAIN drift: ${fault}`, async t => {
        const { lane, actions, events, rows } = await fixture(t, fault);
        assert.deepEqual(actions, []);
        if (fault === 'mark') {
            await assert.rejects(lane.activate(), { code: 'C3_MAIN_DRIFT_MARK_UNCONFIRMED' });
            assert.deepEqual(actions, ['stage', 'mark']);
        } else if (fault === 'readback') {
            await assert.rejects(lane.activate(), { code: 'REBUILD_MAIN_CUTOVER_UNRESOLVED' });
            assert.deepEqual(actions, ['stage', 'mark', 'prepare', 'publish', 'MAIN readback', 'retain']);
        } else {
            assert.deepEqual(await lane.activate(), { status: 'applied' });
            assert.deepEqual(actions, ['stage', 'mark', 'prepare', 'publish', 'MAIN readback']);
        }
        const marks = events.filter(event => event.kind === 'mark');
        assert.deepEqual(marks.map(({ id, source }) => [id, source]), [[direct, 'reserve']]);
        assert.match(marks[0].operationId, /^[0-9a-f-]{36}$/);
        const proofs = events.filter(event => event.kind === 'confirm');
        assert.deepEqual(proofs.map(({ id, basis }) => [id, basis]), fault === 'none' ? [[direct, 'readback']] : []);
        assert.equal(rows.get(direct).expected !== undefined, fault === 'none');
    });
}
