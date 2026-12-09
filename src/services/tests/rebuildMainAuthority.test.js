'use strict';
const assert = require('node:assert/strict');
const test = require('node:test');
const { createHash } = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { join } = require('node:path');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { appliedLink } = require('../rebuildAppliedLink');
const { planSerialScopedTransition } = require('../rebuildTransitActivationPlan');
const { createSerialMainAuthority, mainCardIdentity, observeMain } = require('../rebuildMainAuthority');
const { geoFixture, expectedTailRoute } = require('./helpers/rebuildMainAuthorityGeoFixture');

const id = n => n.toString(16).padStart(24, '0');
const sha = value => createHash('sha256').update(value).digest('hex');
const refused = { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED' };
const directModule = require.resolve('../rebuildRelayDirect');
require.cache[directModule] = { exports: { bundledMainReceiverCommand() { assert.fail('authority must not run the receiver'); } } };

function fixture(withdrawal = false, { verifyApply = async () => {}, rollover = false } = {}) {
    const nodes = ['portal', 'relay', 'relay', 'bridge', 'bridge'].map((cascadeRole, i) => ({ _id: id(i+1), cascadeRole,
        type: 'xray', active: true, ip: `192.0.2.${i+1}`, port: 22001+i,
        xray: { security: 'none', agentTls: false, agentToken: 'synthetic-agent-token' } }));
    const ids = nodes.map(node => node._id);
    const links = [1, 2, 3, 4].map(n => ({ _id: id(100+n), portalNode: id(n === 4 ? 3 : n), bridgeNode: id(n+1), active: true,
        priority: n, mode: n === 2 ? 'forward' : 'reverse', tunnelProtocol: 'vless', tunnelTransport: 'tcp', tunnelPort: 24000+n,
        tunnelUuid: `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`, tunnelEncryption: 'none',
        ...(n === 1 && { rebuildExit: { nodeId: id(5), relayGeo: false } }) }));
    const relay = id(2), machineId = 'a'.repeat(32);
    const network = { clientCidr: '198.51.100.0/24', tproxyPort: 20443, fwmark: 120, routeTable: 120 };
    const state = { ...network, node: relay, rebuildMachineId: machineId, backupId: 'c'.repeat(32),
        status: 'installed', desiredState: 'installed', routingMode: 'follow-relay', routingVersion: 1,
        secretRevision: 1, routeGroup: id(80) };
    nodes[1].xray.inboundTag = 'relay-clients';
    nodes[1].xray.extraInbounds = [{ inboundTag: 'relay-extra', port: 22090, security: 'none', transport: 'ws' }];
    nodes[2].xray.inboundTag = 'transit-clients';
    nodes[2].aclRules = ['reject(::/0)', 'reject(geoip:cn)', 'reject(geoip:private)'];
    const addition = { nodes, links, followRelayStates: [state], controlPlaneAddresses: nodes.map(node => node.ip) };
    const stock = { ...addition, links: links.map(({ rebuildExit, ...link }) => ({ ...link, rebuildApplied: appliedLink(link),
        ...(rebuildExit && { rebuildExit: null, rebuildAppliedExit: rebuildExit }) })) };
    const [from, composition] = withdrawal ? [addition, stock] : [stock, addition];
    const before = composeRebuildProfiles(from), after = composeRebuildProfiles(composition);
    const steps = planSerialScopedTransition({ before, after, composition, allowMainRestart: true });
    let selectedMainTransition;
    if (rollover) {
        const nodeId = ids[0], tag = 'fixture-extra';
        const original = before.find(row => row.nodeId === nodeId && row.profile === 'main').config;
        const candidate = structuredClone(original);
        candidate.inbounds.push({ ...structuredClone(original.inbounds.find(row => row.tag === 'vless-in')), tag, port: 22100 });
        const config = tags => Buffer.from(JSON.stringify({ inbound_tag: 'vless-in', inbounds: tags.map(tag => ({ tag, flow: '' })) }));
        selectedMainTransition = { id: 'selected', nodeId, phase: 'prepare', before: original, after: candidate,
            agentConfig: { tag, beforeSha256: sha(config(['vless-in'])), after: config(['vless-in', tag]) } };
        after.splice(0, after.length, ...before.map(row => row.nodeId === nodeId && row.profile === 'main' ? { ...row, config: candidate } : row));
    }
    const entries = new Map(ids.map(n => {
        const data = Buffer.from(JSON.stringify(before.find(row => row.nodeId === n && row.profile === 'main').config));
        return [n, { snap: { data: data.toString('base64'), metadata: [0o640, 0, 34],
            generation: ['4','5','6'], xray: [14, '2'.repeat(32)] }, observationCount: 0, opens: [] }];
    }));
    const bindings = new Map(), states = new Map();
    assert.ok(steps.some(step => step.nodeId === relay));
    bindings.set(relay, { binding: { machineId, sshHostKeySha256: 'b'.repeat(64), host: nodes[1].ip, port: 22, username: 'root' } });
    states.set(relay, state);
    const transports = new Map(ids.map(n => {
        const entry = entries.get(n), xray = nodes.find(node => node._id === n).xray;
        entry.flows = [xray.inboundTag ?? 'vless-in', ...(xray.extraInbounds ?? []).map(row => row.inboundTag)].map(tag => [tag, '']);
        if (selectedMainTransition?.nodeId === n) entry.snap.agentConfig = { sha256: selectedMainTransition.agentConfig.beforeSha256,
            metadata: [0o600, 0, 0], generation: ['9','8','7'] };
        return [n, { async verifyMainConnection() { return true; }, async readMainSha256() {
            return sha(Buffer.from(entry.snap.data, 'base64'));
        }, async read(profile) {
            assert.equal(profile, 'main');
            return JSON.parse(Buffer.from(entry.snap.data, 'base64'));
        }, async observeMain(command) {
            entry.observationCount++;
            entry.observeCommand = command;
            assert.match(command, /^exec \/usr\/bin\/timeout -k 1s 10s \/usr\/bin\/env -i LC_ALL=C \/usr\/bin\/python3 -I -B -c /);
            assert.ok(!command.includes('synthetic-agent-token'));
            const { data, agentConfig: pin, ...snap } = entry.snap;
            if (entry.reply) return entry.reply();
            return { code: 0, stderr: '', stdout: JSON.stringify({ ...snap, ...entry.observation, main: sha(Buffer.from(data, 'base64')),
                token: sha('synthetic-agent-token'), tls: false, flows: entry.flows,
                agent: [entry.agentPid ?? 13, '1'.repeat(32), 100], agentConfig: pin?.generation ?? ['9','8',entry.agentConfig ?? '7'],
                ...(pin ? { agentConfigPin: entry.observedAgentConfig ?? pin } : {}) }) };
        }, async openMainWindow(options) { entry.opens.push(options); return 'synthetic channel'; } }];
    }));
    const env = { C3_REBUILD_CHAIN_APPLY: '1', ENCRYPTION_KEY: 'synthetic-only'.repeat(3) };
    const pins = new Map();
    const artifacts = { read(ctx, side, pin) {
        assert.equal(side, 'confirmed');
        assert.equal(ctx.step.id, pin.id);
        return pins.get(pin.id);
    } };
    const admit = createSerialMainAuthority({ env, transports, bindings, composition, admittedNodes: nodes, admittedStates: states,
        verifyApply, confirmation: { before, after }, stores: { journal: {}, artifacts }, selectedMainTransition });
    return { admit, args: { ids, nodes, states, async verify() {} }, ids, steps, entries, states, relay, machineId, network, env, pins,
        selectedMainTransition };
}

for (const [scenario, expected] of [['write-then-restart', true], ['write-then-restart-first-closer', true],
    ['restart-then-write', false], ['same-tick', false]]) {
    test(`agent config epoch: ${scenario}`, async () => {
        const f = fixture();
        await f.admit(f.args);
        const input = f.entries.get(f.steps[0].nodeId).observeCommand;
        assert.ok(input);
        const result = spawnSync('/usr/bin/python3', ['-IB', join(__dirname, 'helpers/agentConfigEpochFixture.py'), scenario],
            { input, encoding: 'utf8', timeout: 5000 });
        assert.ifError(result.error);
        assert.equal(result.status, 0, result.stderr);
        assert.deepEqual(JSON.parse(result.stdout), { observer: expected, receiver: expected, membership: expected });
    });
}

test('recovery observers accept established sockets only from the verified agent', async () => {
    const node = { ip: '192.0.2.1', xray: { agentTls: false, agentToken: 'synthetic-agent-token' } };
    for (const [main, membership, expectedMode] of [
        ['plan', false, 'main-recovery-plan'], [true, false, 'main-recovery'], [false, true, 'membership-recovery'],
    ]) {
        let command;
        const transport = { async observeMain(input) { command = input; return { code: 70, stderr: '', stdout: 'observe-listener' }; } };
        await assert.rejects(observeMain(transport, node, false, membership, main), refused);
        assert.match(command, new RegExp(` 62080 ${expectedMode}$`));
        const result = spawnSync('/usr/bin/python3', ['-IB', join(__dirname, 'helpers/agentConfigEpochFixture.py'), 'listener-roster'],
            { input: command, encoding: 'utf8', timeout: 5000 });
        assert.ifError(result.error);
        assert.equal(result.status, 0, result.stderr);
        assert.deepEqual(JSON.parse(result.stdout), { mode: expectedMode, owned: true, foreign: false,
            inactive: expectedMode === 'membership-recovery' ? null : false, idle: true,
            wrongListener: false, timeWait: true, closing: expectedMode !== 'membership-recovery' });
    }
});

test('selected authority advances only the matching staged agent config pin and binds terminal evidence', async () => {
    const f = fixture(false, { rollover: true }), step = f.selectedMainTransition;
    const authority = await f.admit(f.args), id = step.nodeId, entry = f.entries.get(id);
    const old = structuredClone(entry.snap), forward = { direction: 'forward' }, rollback = { direction: 'rollback' };
    const target = { nodeId: id, ip: f.args.nodes[0].ip, agentTls: false, agentPort: 62080 };
    assert.deepEqual(authority.peers.get(id).agentConfig, step.agentConfig);
    await authority.openWindow(id, {});
    assert.deepEqual(entry.opens[0].bootstrap.agentConfig.managed, [step.agentConfig.tag, 'vless-in']);
    assert.equal(await authority.verifySnapshot(id, 'before', old, forward), true);
    const current = (config, digest, inode) => ({ ...old, data: Buffer.from(JSON.stringify(config)).toString('base64'),
        agentConfig: { ...old.agentConfig, sha256: digest, generation: ['9', inode, '10'] } });
    Object.assign(entry, { snap: current(step.after, sha(step.agentConfig.after), '15'), agentPid: 16,
        flows: [['vless-in', ''], [step.agentConfig.tag, '']] });
    entry.observedAgentConfig = { ...entry.snap.agentConfig, generation: ['9','18','10'] };
    await assert.rejects(authority.verifyAgentEndpoint(id, target, entry.snap, forward), refused);
    delete entry.observedAgentConfig;
    const written = structuredClone(entry.snap);
    entry.snap.agentConfig.generation = old.agentConfig.generation;
    await assert.rejects(authority.verifyAgentEndpoint(id, target, entry.snap, forward), refused);
    entry.snap = written;
    assert.equal(await authority.verifyAgentEndpoint(id, target, entry.snap, forward), true);
    assert.equal(await authority.verifySnapshot(id, 'after', entry.snap, forward), true);
    assert.equal(await authority.verifySnapshot(id, 'before', entry.snap, rollback), true);
    Object.assign(entry, { snap: current(step.before, step.agentConfig.beforeSha256, '20'), agentPid: 21, flows: [['vless-in', '']] });
    assert.equal(await authority.verifyAgentEndpoint(id, target, entry.snap, rollback), true);
    assert.equal(await authority.verifySnapshot(id, 'after', entry.snap, rollback), true);
    const { evidence } = await authority.verifyTerminal(rollback, new Map([[id, entry.snap]]));
    const [codec, direction, rows] = JSON.parse(evidence);
    assert.equal(codec, 'rebuild-main-live-v2');
    assert.equal(direction, 'rollback');
    assert.deepEqual(rows[0][5], entry.snap.agentConfig);
});

test('stock authority derives the native option shapes and keeps untouched peers read-only', async () => {
    const f = fixture(), authority = await f.admit(f.args);
    const touched = new Set(f.steps.map(step => step.nodeId)), unchangedMainPins = new Map();
    for (const n of f.ids) {
        const entry = f.entries.get(n), peer = authority.peers.get(n);
        assert.match(peer.authoritySha256, /^[a-f0-9]{64}$/);
        assert.equal(await peer.verify(n, peer.authoritySha256), true);
        if (!touched.has(n)) {
            assert.equal(entry.observationCount, 0);
            unchangedMainPins.set(n, await peer.readMainSha256());
            await assert.rejects(authority.openWindow(n, {}), refused);
            continue;
        }
        assert.deepEqual(peer.managed, entry.flows.map(([tag]) => tag).sort());
        assert.deepEqual(entry.opens, []);
        assert.equal(await authority.openWindow(n, { maxFrameBytes: 64 }), 'synthetic channel');
        const { bootstrap } = entry.opens[0];
        assert.deepEqual(bootstrap.direct, n === f.relay ? { nodeId: n, backupId: 'c'.repeat(32), network: f.network } : null);
        assert.equal(bootstrap.machineId, n === f.relay ? f.machineId : null);
        assert.deepEqual(bootstrap.routes.map(route => route.inboundTag), peer.managed);
        assert.equal(bootstrap.routes[0].targetIP, '127.0.0.1');
        assert.equal(bootstrap.routes[0].targetDomain, undefined);
        assert.equal(await authority.verifySnapshot(n, 'before', entry.snap), true);
        const target = { nodeId: n, ip: f.args.nodes.find(node => node._id === n).ip, agentTls: false, agentPort: 62080 };
        assert.equal(await authority.verifyAgentEndpoint(n, target, entry.snap), true);
        entry.agentPid = 15;
        assert.equal(await authority.verifyAgentEndpoint(n, target, entry.snap), false);
        await assert.rejects(authority.readAgentManagedFlows(n, target, entry.snap), refused);
        entry.agentPid = 13;
        assert.deepEqual(await authority.readAgentManagedFlows(n, target, entry.snap), new Map(entry.flows));
        assert.equal(await authority.verifySnapshot(n, 'after', entry.snap), true);
    }
    const latest = new Map([...touched].map(n => [n, f.entries.get(n).snap]));
    assert.deepEqual((await authority.verifyTerminal({ direction: 'forward' }, latest)).unchangedMainPins, unchangedMainPins);
    const entry = f.entries.get(f.relay);
    entry.agentConfig = '999';
    await assert.rejects(authority.verifyTerminal({ direction: 'forward' }, latest), refused);
});

test('stock authority refuses without opt in or on stale DB state', async () => {
    const f = fixture();
    await assert.rejects(f.admit({ ...f.args, states: new Map() }), refused);
    const authority = await f.admit(f.args);
    delete f.env.C3_REBUILD_CHAIN_APPLY;
    await assert.rejects(f.admit(f.args), refused);
    await assert.rejects(authority.openWindow(f.relay, {}), refused);
    assert.deepEqual(f.entries.get(f.relay).opens, []);
    assert.deepEqual(mainCardIdentity({}), { machineId: null, sshHostKeySha256: null });
    assert.throws(() => mainCardIdentity({ machineId: 'x' }), refused);
    assert.throws(() => mainCardIdentity({ sshHostKeySha256: `${'a'.repeat(64)}\n` }), refused);
});

for (const [fault, expected] of [
    ['env-before', 'authority-env-before'], ['scope-false', 'authority-scope-cas'],
    ['scope-read', 'authority-scope-cas-unavailable'], ['binding-false', 'authority-apply-binding'],
    ['binding-read', 'authority-apply-binding-unavailable'], ['env-after', 'authority-env-after'],
]) test(`stock Withdraw provider attributes ${fault} without opening a writer`, async t => {
    t.mock.method(require('../../utils/logger'), 'warn', () => {});
    let injected = false;
    const unavailable = new Error('fixture-private read error');
    const f = fixture(true, { async verifyApply() {
        if (!injected) return true;
        if (fault === 'binding-false') return false;
        if (fault === 'binding-read') throw unavailable;
        if (fault === 'env-after') delete f.env.C3_REBUILD_CHAIN_APPLY;
        return true;
    } });
    const authority = await f.admit({ ...f.args, async verify() {
        if (injected && fault === 'scope-read') throw unavailable;
        return !(injected && fault === 'scope-false');
    } });
    injected = true;
    if (fault === 'env-before') delete f.env.C3_REBUILD_CHAIN_APPLY;
    const ids = [];
    await assert.rejects(authority.openWindow(f.steps[0].nodeId, {}, id => ids.push(id)), fault.endsWith('-read') ? e => e === unavailable : refused);
    assert.deepEqual(ids, [expected]);
    assert([...f.entries.values()].every(entry => entry.opens.length === 0));
});

test('host proof distinguishes target, file, runtime, agent and observer refusals without logging evidence', async t => {
    const warn = t.mock.method(require('../../utils/logger'), 'warn', () => {});
    const f = fixture(), authority = await f.admit(f.args);
    const entry = f.entries.get(f.relay), snap = structuredClone(entry.snap);
    const target = { nodeId: f.relay, ip: f.args.nodes.find(n => n._id === f.relay).ip, agentTls: false, agentPort: 62080 };
    const marker = 'synthetic-private-marker';
    const verify = (candidate = target) => authority.verifyAgentEndpoint(f.relay, candidate, snap);
    const check = checkId => {
        assert.deepEqual(warn.mock.calls.map(call => call.arguments), [[JSON.stringify({ event: 'rebuild.main_fence.refused', checkId })]]);
        warn.mock.resetCalls();
    };
    assert.equal(await verify(), true);
    await assert.rejects(verify({ ...target, ip: marker }), refused);
    check('host-agent-target');
    for (const [key, value, id] of [
        ['metadata', [0, 0, 0], 'host-main-metadata'], ['generation', ['4','7','6'], 'host-main-generation'],
        ['xray', [17, '2'.repeat(32)], 'host-xray-runtime'],
    ]) {
        entry.observation = { [key]: value };
        await assert.rejects(verify(), refused);
        check(id);
    }
    entry.observation = null;
    entry.agentPid = 45;
    assert.equal(await verify(), false);
    check('host-agent-runtime');
    entry.agentPid = null;
    entry.reply = () => ({ code: 70, stderr: '', stdout: 'observe-listener\n' });
    await assert.rejects(verify(), refused);
    check('observe-listener');
    entry.reply = () => ({ code: 70, stderr: marker, stdout: marker });
    await assert.rejects(verify(), refused);
    check('observe-reply');
    entry.reply = () => { throw new Error(marker); };
    await assert.rejects(verify(), { message: marker }); // Keep existing transport semantics; do not log the error.
    check('observe-transport');
});

test('withdrawal reopens the selector ACK and verifies not-yet-restarted generations before pruning', async () => {
    const f = fixture(true), authority = await f.admit(f.args);
    const all = f.steps.map(({ id, phase }) => ({ id, phase, window: 'main-agent' }));
    const plan = { steps: all };
    const acknowledged = [];
    for (const s of f.steps.filter(step => step.phase === 'withdraw-portal' || step.phase === 'withdraw-selector')) {
        const entry = f.entries.get(s.nodeId);
        entry.snap.data = Buffer.from(JSON.stringify(s.after)).toString('base64');
        const node = f.args.nodes.find(node => node._id === s.nodeId);
        assert.equal(await authority.verifyAgentEndpoint(s.nodeId,
            { nodeId: s.nodeId, ip: node.ip, agentTls: false, agentPort: 62080 }, entry.snap), true);
        assert.equal(await authority.verifySnapshot(s.nodeId, 'after', entry.snap), true);
        f.pins.set(s.id, Buffer.from(JSON.stringify(entry.snap)));
        acknowledged.push({ step: all.find(step => step.id === s.id), artifacts: { confirmed: { id: s.id } } });
    }
    assert(acknowledged.length);
    for (const node of f.ids.filter(node => !f.steps.some(step => step.nodeId === node))) await authority.peers.get(node).readMainSha256();
    await assert.rejects(authority.prove({ plan, confirmed: [] }), refused);
    assert.equal(await authority.prove({ plan, confirmed: acknowledged }), true);
    const neverRestarted = f.steps.find(step => !acknowledged.some(entry => f.steps.find(row => row.id === entry.step.id).nodeId === step.nodeId));
    assert(neverRestarted);
    f.entries.get(neverRestarted.nodeId).agentPid = 99;
    await assert.rejects(authority.prove({ plan, confirmed: acknowledged }), refused);
    f.entries.get(neverRestarted.nodeId).agentPid = undefined;
    f.pins.set(acknowledged.at(-1).step.id, Buffer.from('{}'));
    await assert.rejects(authority.prove({ plan, confirmed: acknowledged }), refused);
});

test('withdrawal rejects a same-byte Xray replacement before its first MAIN capture', async () => {
    const f = fixture(true), authority = await f.admit(f.args);
    const node = f.steps[0].nodeId, { snap } = f.entries.get(node);
    assert.equal(await authority.verifySnapshot(node, 'before', snap), true);
    snap.xray = [21, 'a'.repeat(32)];
    await assert.rejects(authority.verifySnapshot(node, 'before', snap), refused);
});

test('ordinary card identity accepts stored SSH leaves without requiring a pin', () => {
    const machineId = '4'.repeat(32), sshHostKeySha256 = '5'.repeat(64);
    assert.deepEqual(mainCardIdentity({ machineId, ssh: { hostKeySha256: sshHostKeySha256 } }), { machineId, sshHostKeySha256 });
    assert.deepEqual(mainCardIdentity({ ssh: { machineId } }), { machineId, sshHostKeySha256: null });
    assert.throws(() => mainCardIdentity({ machineId, ssh: { machineId: '6'.repeat(32) } }), refused);
});

test('relay VLESS tunnel listeners cannot be adopted as agent-managed subscribers', async () => {
    const f = fixture();
    const entry = f.entries.get(id(3));
    const cfg = JSON.parse(Buffer.from(entry.snap.data, 'base64'));
    const tunnel = cfg.inbounds.find(row => row.protocol === 'vless' && !entry.flows.some(([tag]) => row.tag === tag));
    assert(tunnel);
    entry.flows.push([tunnel.tag, '']);
    await assert.rejects(f.admit(f.args), refused);
});

test('an untouched peer cannot publish a digest for a different confirmed MAIN', async () => {
    const f = fixture(), authority = await f.admit(f.args);
    const n = f.ids.find(n => !f.steps.some(step => step.nodeId === n));
    const entry = f.entries.get(n);
    const cfg = JSON.parse(Buffer.from(entry.snap.data, 'base64'));
    entry.snap.data = Buffer.from(JSON.stringify({ ...cfg, log: { loglevel: 'error' } })).toString('base64');
    await assert.rejects(authority.peers.get(n).readMainSha256(), refused);
    assert.equal(entry.observationCount, 0);
    assert.deepEqual(entry.opens, []);
});

test('country GeoIP on a shared tail does not mask the literal loopback default', async () => {
    const f = geoFixture();
    const authority = await f.admit();
    await authority.openWindow(f.b._id, {});
    assert.deepEqual(f.opens.get(f.b._id).routes, expectedTailRoute(f));
    await authority.openWindow(f.r._id, {});
    assert.deepEqual(f.opens.get(f.r._id).direct, f.direct);
});

test('an earlier private GeoIP deny still wins for loopback', async () => {
    const f = geoFixture({ aclRules: ['reject(geoip:private)'] });
    await (await f.admit()).openWindow(f.b._id, {});
    assert.deepEqual(f.opens.get(f.b._id).routes, expectedTailRoute(f, 'block'));
});

for (const selector of ['geoip:!ru', 'geoip:custom', 'geoip:ru/24']) {
    test(`an earlier ${selector} selector is still unknown, not a non-match`, async () => {
        const f = geoFixture({ aclRules: [`reject(${selector})`] });
        await assert.rejects(f.admit(), refused);
        assert.equal(f.opens.size, 0);
    });
}
