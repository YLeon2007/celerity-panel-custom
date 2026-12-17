'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { execFileSync, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const { join } = require('node:path');
const { tmpdir } = require('node:os');
const { buildAgentConfig } = require('../buildAgentConfig');
const { agentConfigSuccessor, readAgentRefreshOptions, observeProfilePins, observeSelectedProfilePins,
    observeMainPreimage } = require('../rebuildOrdinaryLifecycle');
const { MAIN, BRIDGE } = require('../classicAppliedConfig');
const { observeMain } = require('../rebuildMainAuthority');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const token = 'fixture-agent-token';
const primary = { inboundTag: 'vless-in' };
const extra = { inboundTag: 'vless-extra', transport: 'xhttp' };
const node = extras => ({ xray: { ...primary, agentToken: token, extraInbounds: extras } });
const stock = (extras, options = { enabled: false }) => buildAgentConfig(node(extras), token, 62080, 61000, true, options);
const serialize = config => Buffer.from(JSON.stringify(config, null, 2));
const observation = config => ({ agentConfigPin: { sha256: digest(serialize(config)) },
    flows: config.inbounds.map(({ tag, flow }) => [tag, flow]) });

for (const add of [true, false]) test(`classic refresh successor for ${add ? 'Add' : 'Drop'}`, () => {
    const before = add ? [] : [extra], after = add ? [extra] : [];
    const change = { added: add ? [extra.inboundTag] : [], removed: add ? [] : [extra.inboundTag], edited: [] };
    const live = observation(stock(before));
    const result = agentConfigSuccessor(node(after), change, live, { enabled: false });
    assert.equal(result.beforeSha256, live.agentConfigPin.sha256);
    assert.equal(result.tag, extra.inboundTag);
    assert.ok(result.after.equals(serialize(stock(after))));
});

test('read-only successor rejects changes outside the one managed row', () => {
    const change = { added: [extra.inboundTag], removed: [], edited: [] };
    const target = node([extra]);
    const build = observed => agentConfigSuccessor(target, change, observed, { enabled: false });
    for (const cfg of [
        { ...stock([]), listen: '0.0.0.0:62081' },
        { ...stock([]), token: 'fixture-different-token' },
        { ...stock([]), xray_api: '127.0.0.1:61001' },
        { ...stock([]), unknown: true },
        stock([], { enabled: true }),
        { ...stock([]), inbounds: [{ tag: primary.inboundTag, flow: '' }] },
        stock([extra]),
    ]) assert.equal(build(observation(cfg)), undefined);
    const sameJSON = observation(stock([]));
    sameJSON.agentConfigPin.sha256 = digest(JSON.stringify(stock([])));
    assert.equal(build(sameJSON), undefined);
    target.xray.apiPort = 61001;
    assert.equal(build(observation(stock([]))), undefined);
});

test('read-only successor preserves the stock Install config without access_logs when shipping is disabled', () => {
    const change = { added: [extra.inboundTag], removed: [], edited: [] };
    const installed = stock([], null);
    assert.equal(Object.hasOwn(installed, 'access_logs'), false);
    const live = observation(installed);
    const result = agentConfigSuccessor(node([extra]), change, live, { enabled: false });
    assert.equal(result?.beforeSha256, live.agentConfigPin.sha256);
    assert.equal(result.tag, extra.inboundTag);
    assert.deepEqual(result.after, serialize(stock([extra], null)));
    assert.equal(Object.hasOwn(JSON.parse(result.after), 'access_logs'), false);
});

test('native observer admits a semantic JSON match but successor CAS pins exact raw bytes', async () => {
    const base = stock([]), reordered = Object.fromEntries(Object.entries(base).reverse());
    const target = node([extra]), change = { added: [extra.inboundTag], removed: [], edited: [] };
    const observe = config => observeMain({ async observeMain(command) {
        const result = spawnSync('/usr/bin/python3', ['-IB', join(__dirname, 'helpers/agentConfigEpochFixture.py'), 'semantic'], {
            input: JSON.stringify({ command, config }), encoding: 'utf8', timeout: 5000,
        });
        assert.ifError(result.error);
        return { code: result.status, stdout: result.stdout, stderr: result.stderr };
    } }, target, true);
    const raw = '\n' + JSON.stringify(reordered) + '\n';
    const observed = await observe(raw);
    assert.notEqual(observed.agentConfigPin.sha256, digest(serialize(base)));
    const result = agentConfigSuccessor(target, change, observed, { enabled: false });
    assert.equal(result?.beforeSha256, digest(raw));
    assert.deepEqual(result?.after, serialize(stock([extra])));
    const different = await observe(JSON.stringify({ ...reordered, unknown: true }));
    assert.equal(agentConfigSuccessor(target, change, different, { enabled: false }), undefined);
    await assert.rejects(() => observe('{"token":"other",' + raw.trim().slice(1)), { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED' });
});

test('read-only successor rejects the same stock Install config when shipping is enabled', () => {
    const change = { added: [extra.inboundTag], removed: [], edited: [] };
    const shipping = { enabled: true, ingestToken: 'synthetic-fixture-ingest', ingestUrl: 'https://fixture.invalid/ingest' };
    assert.equal(agentConfigSuccessor(node([extra]), change, observation(stock([], null)), shipping), undefined);
});

test('read-only refresh uses the exact existing access-log credential and classic options', async () => {
    const ingestToken = 'synthetic-fixture-ingest';
    const target = { ...node([extra]), _id: '1'.repeat(24), type: 'xray', cascadeRole: 'portal' };
    const settings = { accessLogs: { enabled: true, nodeScope: 'selected', nodeIds: [target._id],
        ingestUrl: 'https://fixture.invalid/ingest' }, nodeAuth: { insecure: true } };
    const readOptions = () => readAgentRefreshOptions(target, async () => settings);
    await assert.rejects(readOptions(), { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED' });
    target.xray.accessLogs = { ingestTokenEncrypted: require('../cryptoService').encrypt(ingestToken), ingestTokenHash: digest(ingestToken) };
    const expected = { enabled: true, ingestToken, ingestUrl: settings.accessLogs.ingestUrl, insecureTls: true,
        path: '/var/log/xray/access.log', spoolMaxBytes: 200 * 1024 * 1024, batchMaxEvents: 500, flushIntervalSeconds: 5, fileMaxBytes: 64 * 1024 * 1024 };
    const result = agentConfigSuccessor(target, { added: [extra.inboundTag], removed: [], edited: [] },
        observation(stock([], expected)), await readOptions());
    assert.ok(result?.after.equals(serialize(stock([extra], expected))));
    target.xray.accessLogs.ingestTokenHash = '0'.repeat(64);
    await assert.rejects(readOptions(), { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED' });
    settings.accessLogs.nodeIds = [];
    assert.deepEqual(await readOptions(), { enabled: false });
});

test('native profile probe hashes bytes, distinguishes inode replacement, and refuses unsafe inputs', async t => {
    const dir = fs.mkdtempSync(join(tmpdir(), 'ordinary-profile-probe-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const main = join(dir, 'main'), bridge = join(dir, 'bridge'), next = join(dir, 'next');
    const raw = '{"a": 1}\n';
    fs.writeFileSync(main, raw, { mode: 0o600 });
    fs.writeFileSync(bridge, '{}', { mode: 0o600 });
    const quote = str => `'${str.replaceAll("'", "'\\''")}'`;
    const transport = { verifyMainConnection: async () => true, async observeMain(command) {
        // Substitute only the two fixed leaf paths and fixture uid; run the
        // actual interpreter, time limit and file observer with no SSH/network.
        command = command.replace(MAIN, quote(main)).replace(BRIDGE, quote(bridge))
            .replace('s.st_uid == 0', `s.st_uid == ${process.geteuid()}`);
        try { return { code: 0, stderr: '', stdout: execFileSync('/bin/sh', ['-c', command], {
            encoding: 'utf8', timeout: 12000, maxBuffer: 4096, stdio: ['ignore', 'pipe', 'pipe'] }) }; }
        catch (error) { return { code: error.status, stdout: error.stdout, stderr: error.stderr }; }
    } };
    const before = await observeProfilePins(transport);
    assert.deepEqual(before.map(([sha]) => sha), [digest(raw), digest('{}')]);
    assert.deepEqual(await observeProfilePins(transport, true), [before[1]]);
    const metadata = mode => [mode, process.geteuid(), fs.statSync(main).gid];
    assert.deepEqual(await observeMainPreimage(transport), { sha256: digest(raw), generation: before[0][1].join(':'), metadata: metadata(0o600) });
    fs.writeFileSync(next, raw, { mode: 0o640 });
    fs.renameSync(next, main);
    const after = await observeProfilePins(transport);
    assert.equal(after[0][0], before[0][0]);
    assert.notDeepEqual(after[0][1], before[0][1]);
    assert.deepEqual(after[1], before[1]);
    assert.deepEqual(await observeMainPreimage(transport), { sha256: digest(raw), generation: after[0][1].join(':'), metadata: metadata(0o640) });
    fs.writeFileSync(bridge, '{"a":1,"a":2}');
    await assert.rejects(observeProfilePins(transport), { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED', detail: 'STEP:profile-pins-json' });
    assert.deepEqual(await observeSelectedProfilePins(transport, ['main']), [after[0]]);
    fs.unlinkSync(bridge);
    await assert.rejects(observeProfilePins(transport), {
        code: 'REBUILD_MAIN_AUTHORITY_UNPROVED', detail: 'STEP:profile-pins-bridge-missing',
    });
    await assert.rejects(observeProfilePins(transport, true), {
        code: 'REBUILD_MAIN_AUTHORITY_UNPROVED', detail: 'STEP:profile-pins-open',
    });
    fs.symlinkSync(main, bridge);
    await assert.rejects(observeProfilePins(transport), { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED', detail: 'STEP:profile-pins-open' });
    fs.unlinkSync(bridge);
    fs.renameSync(main, bridge);
    await assert.rejects(observeProfilePins(transport), { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED', detail: 'STEP:profile-pins-open' });
    const [bridgeOnly] = await observeSelectedProfilePins(transport, ['bridge']);
    assert.equal(bridgeOnly[0], digest(raw));
    assert.equal(bridgeOnly[1][1], after[0][1][1]);
});

test('profile pin detail rejects missing status, foreign labels and extra bytes', async () => {
    const code = 'REBUILD_MAIN_AUTHORITY_UNPROVED';
    const wire = { code: 70, stdout: 'STEP:profile-pins-generation\n', stderr: '' };
    let reply = wire;
    const transport = { verifyMainConnection: async () => true, observeMain: async () => reply };
    await assert.rejects(observeProfilePins(transport), { code, detail: 'STEP:profile-pins-generation' });
    for (reply of [{ ...wire, code: null }, { ...wire, code: 0 }, { ...wire, stderr: 'private' },
        { ...wire, stdout: `${wire.stdout}\n` }, { ...wire, stdout: 'STEP:scoped-profile-generation\n' },
        { ...wire, stdout: wire.stdout.replace('\n', '\r\n') }]) {
        await assert.rejects(observeProfilePins(transport), error =>
            error.code === code && error.message === code && !Object.hasOwn(error, 'detail'));
    }
});
