'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const token = 'fixture-agent-token';
const metadata = [0o640, 0, 0];
const fixtures = ['1'.repeat(24), '2'.repeat(24)];
const image = sequence => Buffer.from(JSON.stringify({ inbounds: [{ tag: 'vless-in', protocol: 'vless' }],
    routing: { rules: [{ type: 'field', inboundTag: ['vless-in'], outboundTag: 'direct' }] }, sequence }) + '\n');

function fixture({ stopped = false, secondOpenFails = false, badClose = false, health = true, tamper } = {}) {
    const nodes = fixtures.map(_id => ({ _id, xray: { agentToken: token }, machineId: 'a'.repeat(32) }));
    const events = [], transports = new Map(), bindings = new Map();
    const work = []; let owned = true, authorized = true;
    for (const [i, id] of fixtures.entries()) {
        const expected = image(2 + i), target = image(i);
        const stepId = `test-${i}`;
        work.push({ kind: 'restore', stepId, nodeId: id, expected: { bytes: expected, metadata }, target: { bytes: target, metadata } });
        let bytes = expected, generation = ['1', '2', '3'], xray = [12, 'a'.repeat(32)], ready = !stopped, agentPid = 13;
        const file = () => ({ data: bytes.toString('base64'), metadata, generation });
        const snapshot = () => ({ ...file(), xray });
        transports.set(id, {
            async verifyMainConnection() { return true; },
            async observeMain(command) {
                assert(command.endsWith(' 62080 main-recovery'));
                return { code: 0, stderr: '', stdout: JSON.stringify({ main: sha(bytes), metadata, generation, xray,
                    agent: ready ? [agentPid, agentPid.toString(16).repeat(32), agentPid] : null,
                    ...(ready ? {} : { agentStoppedEpoch: ['', '210'] }),
                    agentConfig: ['1', '4', '1'], agentConfigPin: { sha256: 'f'.repeat(64), metadata, generation: ['1', '4', '1'] },
                    token: sha(token), tls: true, flows: [['vless-in', '']], xrayLoadedMain: true }) };
            },
            async readOrdinaryScopedProfile(profile, digest) {
                assert.equal(profile, 'main'); assert.equal(digest, sha(bytes)); return bytes;
            },
            async openMainWindow(options) {
                events.push([id, 'open']);
                if (i === 1 && secondOpenFails) throw Error('fixture failure');
                assert.deepEqual(options.bootstrap, { machineId: 'a'.repeat(32), managed: ['vless-in'], direct: null,
                    routes: [{ inboundTag: 'vless-in', network: 'tcp', targetPort: 443, outboundTag: 'direct', targetIP: '127.0.0.1' }],
                    rollbackOnly: true, rollbackSteps: [{ stepId, currentSha256: sha(expected), targetSha256: sha(target) }] });
                assert.equal(options.attestExit, true);
                return {
                    async request(frame) {
                        assert.equal(await options.verifyOwner(), true);
                        assert.equal(await options.verifyBeforeFrame(), true);
                        events.push([id, frame.action]);
                        let value = null;
                        switch (frame.action) {
                        case 'read': value = snapshot(); break;
                        case 'stop': ready = false; break;
                        case 'capture': value = { before: file(), desired: frame.target }; break;
                        case 'publish': bytes = target; generation = ['1', '9', '4']; value = file(); break;
                        case 'restart': xray = [19, 'c'.repeat(32)]; value = snapshot(); break;
                        case 'start': ready = true; agentPid++; break;
                        case 'reconcile': case 'verify': value = snapshot(); break;
                        }
                        return { ok: true, value: tamper ? tamper(frame.action, value) : value };
                    },
                    async finish() { events.push([id, 'finish']); if (badClose) throw Error('fixture close failure'); },
                    async abortAndDrain() { events.push([id, 'abort']); },
                };
            },
        });
    }
    const { createMainRecoveryBridge } = require('../rebuildMainRecoveryBridge');
    const bridge = createMainRecoveryBridge({ stepNodes: Object.fromEntries(work.map(row => [row.stepId, row.nodeId])),
        nodes, transports, bindings, verify: () => owned, verifyAuthority: () => authorized,
        closeTransports(actual) { assert.equal(actual, transports); events.push(['all', 'close']); },
        agentHealthy(card) { events.push([card._id, 'health']); return health; } });
    return { bridge, work, events, setOwner: value => { owned = value; }, setAuthority: value => { authorized = value; } };
}

const phases = ['read', 'stop', 'capture', 'publish', 'restart', 'start', 'reconcile', 'verify'];
const actions = events => events.filter(([, name]) => name !== 'health');

test('joins stopped observation, opens every native hold before the first inverse, and closes naturally', async () => {
    const { bridge, work, events } = fixture({ stopped: true });
    const before = await Promise.all(fixtures.map(id => bridge.observe(id)));
    assert(before.every(result => result.agent === 'stopped' && result.canStart === false && result.loaded === true));
    assert.deepEqual(events, []);
    const opened = await bridge.open(work, () => true);
    for (const [i, step] of work.entries()) {
        assert.equal(await opened.apply(step, before[i].snapshot, before[i].agent), true);
        const after = await bridge.observe(step.nodeId);
        assert.equal(after.agent, 'ready');
        assert.equal(after.snapshot.data, step.target.bytes.toString('base64'));
    }
    assert.equal(await bridge.close(), true);
    assert.equal(await bridge.close(), true);
    assert.deepEqual(actions(events), [...fixtures.flatMap(id => [[id, 'open'], [id, 'hold']]),
        ...fixtures.flatMap(id => phases.map(phase => [id, phase])),
        ...fixtures.flatMap(id => [[id, 'release'], [id, 'finish']]), ['all', 'close']]);
});

test('refuses unsafe inverse handoff on a same-byte generation change in the held read', async () => {
    const { bridge, work, events } = fixture({ tamper: (action, value) => action === 'read' ? { ...value, generation: ['1', '8', '3'] } : value });
    const [step] = work, previous = await bridge.observe(step.nodeId);
    const window = await bridge.open([step], () => true);
    await assert.rejects(window.apply(step, previous.snapshot, previous.agent));
    assert.equal(await bridge.close(), true);
    assert.deepEqual(actions(events), [[step.nodeId, 'open'], [step.nodeId, 'hold'], [step.nodeId, 'read'], [step.nodeId, 'abort'], ['all', 'close']]);
});

test('joins a partially opened group and a failed native EOF before closing transports', async () => {
    const failed = fixture({ secondOpenFails: true });
    const peers = await Promise.all(fixtures.map(id => failed.bridge.observe(id)));
    await assert.rejects(failed.bridge.open(failed.work, () => true));
    assert.equal(await failed.bridge.close(), true);
    assert.deepEqual(actions(failed.events), [[fixtures[0], 'open'], [fixtures[0], 'hold'], [fixtures[1], 'open'], [fixtures[0], 'abort'], ['all', 'close']]);
    const unjoined = fixture({ badClose: true });
    const [step] = unjoined.work;
    const { apply } = await (async () => {
        await unjoined.bridge.observe(step.nodeId);
        return unjoined.bridge.open([step], () => true);
    })();
    assert.equal(await apply(step, peers[0].snapshot, peers[0].agent), true);
    assert.notEqual(await unjoined.bridge.close(), true);
    assert.deepEqual(actions(unjoined.events).slice(-4), [[step.nodeId, 'release'], [step.nodeId, 'finish'], [step.nodeId, 'abort'], ['all', 'close']]);
});

test('requires live health and both authority checks, and refuses start-only work before opening', async () => {
    const unhealthy = fixture({ health: false });
    await assert.rejects(unhealthy.bridge.observe(fixtures[0]));
    assert.equal(await unhealthy.bridge.close(), true);
    const f = fixture({ stopped: true });
    const [step] = f.work;
    await f.bridge.observe(step.nodeId);
    await assert.rejects(f.bridge.open([{ ...step, kind: 'start' }], () => true));
    assert.deepEqual(f.events, []);
    assert.equal(await f.bridge.close(), true);
    for (const set of ['setOwner', 'setAuthority']) {
        const drift = fixture();
        const prior = await drift.bridge.observe(step.nodeId), held = await drift.bridge.open([step], () => true);
        drift[set](false);
        await assert.rejects(held.apply(step, prior.snapshot, prior.agent));
        assert.equal(await drift.bridge.close(), true);
        assert.deepEqual(actions(drift.events), [[step.nodeId, 'open'], [step.nodeId, 'hold'], [step.nodeId, 'abort'], ['all', 'close']]);
    }
});
