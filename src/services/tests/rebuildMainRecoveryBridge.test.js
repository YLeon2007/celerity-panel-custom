'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const token = 'fixture-agent-token';
const metadata = [0o640, 0, 0];
const fixtures = ['1'.repeat(24), '2'.repeat(24)];
const bridgeOnly = '3'.repeat(24);
const image = sequence => Buffer.from(JSON.stringify({ inbounds: [{ tag: 'vless-in', protocol: 'vless' }],
    routing: { rules: [{ type: 'field', inboundTag: ['vless-in'], outboundTag: 'direct' }] }, sequence }) + '\n');

function fixture({ stopped = false, startOnly = false, direct = false, secondOpenFails = false, badClose = false,
    health = true, tamper, agentless = false } = {}) {
    const nodes = fixtures.map(_id => ({ _id, xray: { agentToken: token }, machineId: 'a'.repeat(32) }));
    const events = [], transports = new Map(), bindings = new Map(), directStates = new Map();
    const work = []; let owned = true, authorized = true;
    for (const [i, id] of fixtures.entries()) {
        const expected = image(2 + i), target = startOnly ? expected : image(i);
        const stepId = `test-${i}`;
        const network = { clientCidr: '192.0.2.0/24', tproxyPort: 12345, fwmark: 123, routeTable: 123 };
        const grant = direct && i === 0 ? { nodeId: id, backupId: 'b'.repeat(32), network } : null;
        const preimageGeneration = ['1', '1', '2'];
        if (grant) {
            directStates.set(id, { node: id, backupId: grant.backupId, rebuildMachineId: nodes[i].machineId, ...network });
            bindings.set(id, { binding: { machineId: nodes[i].machineId } });
        }
        work.push({ kind: startOnly ? 'start' : 'restore', stepId: startOnly ? `initial-${id}` : stepId, nodeId: id,
            expected: { bytes: expected, metadata }, target: { bytes: target, metadata },
            ...(grant && !startOnly && { preimageGeneration }) });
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
            async readOrdinaryScopedDirectAuthority() {
                assert(grant && ready && bytes.equals(target));
                events.push([id, 'direct-readback']);
                return '0'.repeat(64);
            },
            async openMainWindow(options) {
                events.push([id, 'open']);
                if (i === 1 && secondOpenFails) throw Error('fixture failure');
                assert.deepEqual(options.bootstrap, { machineId: 'a'.repeat(32), managed: ['vless-in'], direct: grant,
                    routes: [{ inboundTag: 'vless-in', network: 'tcp', targetPort: 443, outboundTag: 'direct', targetIP: '127.0.0.1' }],
                    rollbackOnly: true, rollbackSteps: [{ stepId: work[i].stepId, currentSha256: sha(expected), targetSha256: sha(target),
                        ...(startOnly && { startOnly: true }), ...(grant && !startOnly && { preimageGeneration }) }] });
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
    if (agentless) nodes.push({ _id: bridgeOnly, xray: { agentPort: 0, agentToken: '' } });
    const stepNodes = Object.fromEntries(fixtures.map((id, i) => [`test-${i}`, id]));
    const bridge = createMainRecoveryBridge({ stepNodes, touchedNodes: new Set(fixtures),
        managedByNode: new Map(fixtures.map(id => [id, ['vless-in']])),
        nodes, transports, bindings, directStates, verify: () => owned, verifyAuthority: () => authorized,
        closeTransports(actual) { assert.equal(actual, transports); events.push(['all', 'close']); },
        sync: { _sendAgentRequest(card, method, path, body, options) {
            assert.deepEqual([method, path, body], ['GET', '/health', null]);
            events.push([card._id, 'health']);
            return typeof health === 'function' ? health(card, options) : { status: health ? 200 : 204 };
        } } });
    return { bridge, work, events, setOwner: value => { owned = value; }, setAuthority: value => { authorized = value; } };
}

const phases = ['read', 'stop', 'capture', 'publish', 'restart', 'start', 'reconcile', 'verify'];
const actions = events => events.filter(([, name]) => name !== 'health');

test('joins stopped observation, opens every native hold before the first inverse, and closes naturally', async () => {
    const { bridge, work, events } = fixture({ stopped: true });
    const before = await Promise.all(fixtures.map(id => bridge.observe(id)));
    assert(before.every(result => result.agent === 'stopped' && result.canStart === true && result.loaded === true));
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
        ...fixtures.map(id => [id, 'read']), ...fixtures.flatMap(id => phases.slice(1).map(phase => [id, phase])),
        ...fixtures.flatMap(id => [[id, 'release'], [id, 'finish']]), ['all', 'close']]);
});

test('roster-only bridge with no agent never enters the host observer', async () => {
    const { bridge, events } = fixture({ agentless: true });
    assert.deepEqual(await bridge.observe(bridgeOnly), { nodeId: bridgeOnly, agent: 'absent' });
    assert.deepEqual(events, []);
    assert.equal(await bridge.close(), true);
});

test('recovery accepts a bounded health reply slower than one second', async () => {
    const nodeId = fixtures[0];
    const responseMs = 1085;
    const { bridge, events } = fixture({ health(card, { timeout } = { timeout: 1000 }) {
        assert.equal(card._id, nodeId);
        if (timeout <= responseMs) throw Object.assign(new Error('Agent observation timed out'), {
            code: 'AGENT_OBSERVATION_TIMEOUT',
        });
        assert.equal(timeout, 4000);
        return { status: 200 };
    } });
    assert.equal((await bridge.observe(nodeId)).agent, 'ready');
    assert.deepEqual(events, [[nodeId, 'health']]);
    assert.equal(await bridge.close(), true);
});

test('recovery retries a transient health observation once under the current owner', async () => {
    for (const scenario of ['healthy', 'unavailable', 'owner-lost']) {
        let probes = 0;
        const f = fixture({ health(_card, { timeout }) {
            assert.equal(timeout, 4000);
            if (++probes === 2 && scenario === 'healthy') return { status: 200 };
            if (scenario === 'owner-lost') f.setOwner(false);
            throw Object.assign(new Error('listener refused'), { code: 'ECONNREFUSED' });
        } });
        const observation = f.bridge.observe(fixtures[0]);
        if (scenario === 'healthy') assert.equal((await observation).agent, 'ready');
        else await assert.rejects(observation);
        assert.equal(probes, scenario === 'owner-lost' ? 1 : 2);
        assert.deepEqual(actions(f.events), []);
        assert.equal(await f.bridge.close(), true);
    }
});

test('refuses unsafe inverse handoff on a same-byte generation change in the held read', async () => {
    const { bridge, work, events } = fixture({ tamper: (action, value) => action === 'read' ? { ...value, generation: ['1', '8', '3'] } : value });
    const [step] = work;
    await bridge.observe(step.nodeId);
    await assert.rejects(bridge.open([step], () => true));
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

test('requires live health and both authority checks, and refuses an invalid start-only request', async () => {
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
        assert.deepEqual(actions(drift.events), [[step.nodeId, 'open'], [step.nodeId, 'hold'], [step.nodeId, 'read'],
            [step.nodeId, 'abort'], ['all', 'close']]);
    }
});

test('installed DIRECT inverse binds the sealed predecessor and verifies settled authority', async () => {
    const { bridge, work: [step], events } = fixture({ stopped: true, direct: true });
    const before = await bridge.observe(step.nodeId);
    const { apply } = await bridge.open([step], () => true);
    assert.equal(await apply(step, before.snapshot, before.agent), true);
    const after = await bridge.observe(step.nodeId);
    assert.equal(await bridge.verifyFinal(step.nodeId, after.snapshot), true);
    assert.equal(await bridge.close(), true);
    assert.deepEqual(actions(events).map(([, action]) => action), ['open', 'hold', ...phases, 'direct-readback', 'release', 'finish', 'close']);
});

test('exact DIRECT preimage starts and verifies the agent while MAIN and Xray retain their generations', async () => {
    const { bridge, work: [step], events } = fixture({ stopped: true, direct: true, startOnly: true });
    const before = await bridge.observe(step.nodeId);
    const { apply } = await bridge.open([step], () => true);
    assert.equal(await apply(step, before.snapshot, before.agent), true);
    const after = await bridge.observe(step.nodeId);
    assert.deepEqual(after.snapshot, before.snapshot);
    assert.equal(after.agent, 'ready');
    assert.equal(await bridge.verifyFinal(step.nodeId, after.snapshot), true);
    assert.equal(await bridge.close(), true);
    assert.deepEqual(actions(events).map(([, action]) => action), ['open', 'hold', 'read', 'start', 'reconcile', 'verify',
        'direct-readback', 'release', 'finish', 'close']);
});
