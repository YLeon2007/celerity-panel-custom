'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, rmdirSync, statSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { createTransport } = require('../rebuildTransport');
const { applyRelayNetwork } = require('../rebuildRelayDirect');
const { MAIN, BRIDGE } = require('../classicAppliedConfig');
const logger = require('../../utils/logger');
const { rebuildApplyMachineGuard } = require('./helpers/rebuildApplyMachineGuard');
const { unframeDirectStdin } = require('./helpers/unframeDirectStdin');

const machineId = '1'.repeat(32), backupId = '2'.repeat(32), opening = '3'.repeat(64), published = '4'.repeat(64);
const nodeId = '5'.repeat(24), operationId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const installation = { node: nodeId, rebuildMachineId: machineId, backupId,
    rebuildInstallToken: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
    clientCidr: '10.20.30.0/24', fwmark: 77, routeTable: 177, tproxyPort: 12345 };
const prepare = 'prepare-apply-network', verify = 'verify-apply-network', publish = 'publish-apply-profiles';
const restart = 'restart-apply-network', finalize = 'finalize-apply-profiles';
const enableMain = 'systemctl enable xray.service';
const stopBridge = 'systemctl stop xray-bridge.service';
const disableBridge = 'systemctl disable xray-bridge.service';
const enableBridge = 'systemctl enable xray-bridge.service && systemctl restart xray-bridge.service && systemctl is-active --quiet xray-bridge.service';
const loaded = 'direct-only-v1:loaded', absent = 'direct-only-v1:not-found';
const unknown = { code: 'REBUILD_L2TP_APPLY_NETWORK_OUTCOME_UNKNOWN', remoteOutcomeUncertain: true };
const idPattern = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const publishedFrame = { ok: true, backupId, proof: published };
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' });
const ack = frame => ok(`${JSON.stringify(frame)}\n`);
const tailAck = ordinaryTail => ack({ ...publishedFrame, ordinaryTail });

function fixture({ bridgeState = 'loaded', bridgeActive = false, mainEnabled = true, ordinary = true, publishReply } = {}) {
    const effects = [], stages = [], cleanup = [], paths = { main: MAIN, bridge: BRIDGE };
    const pair = ['main', 'bridge'].map(profile => ({ profile, config: {
        inbounds: profile === 'bridge' && bridgeActive ? [{ tag: 'fixture' }] : [], outbounds: [],
    } }));
    let connections = 0;
    class SSH {
        async connectDirectOnce() { connections++; }
        async exec(command, options) {
            if (command === '/usr/bin/head -c 34 /etc/machine-id') return ok(`${machineId}\n`);
            const unit = command.endsWith(' xray-bridge.service') ? 'bridge' : 'main';
            if (command.startsWith('systemctl show -p LoadState --value ')) return ok(unit === 'bridge' ? bridgeState : 'loaded');
            if (command.startsWith('systemctl show -p ExecStart --value ')) return ok(`path=/usr/local/bin/xray ; -config ${paths[unit]} ;`);
            if (command.startsWith('/usr/bin/timeout ')) {
                const request = JSON.parse(unframeDirectStdin(command, options.stdin));
                effects.push(request.action);
                assert.equal(Object.hasOwn(request, 'accountMap'), false);
                if (request.action === publish) {
                    assert.equal(request.operationId, ordinary ? operationId : undefined);
                    assert.equal(request.proof, opening);
                    assert.match(request.stageId, idPattern);
                    assert.deepEqual(stages.map(stage => stage.name), Object.values(paths).map(path => `${path}.rebuild-${request.stageId}.json`));
                    assert.deepEqual(request.profiles, Object.fromEntries(stages.map(({ profile, bytes }) =>
                        [profile, createHash('sha256').update(bytes).digest('hex')])));
                    return publishReply ?? ack(publishedFrame);
                }
                if (request.action === prepare || request.action === verify) return ack({ ...publishedFrame, proof: opening });
                assert.ok(request.action === restart || request.action === finalize);
                assert.equal(request.proof, published);
                assert.equal(mainEnabled, true, 'MAIN must be enabled before the DIRECT tail');
                return ack(publishedFrame);
            }
            const guarded = rebuildApplyMachineGuard(command);
            assert.ok(guarded.preamble, 'every panel write is guarded');
            const shell = guarded.command;
            if (shell.includes(' run -test -config ')) {
                const profile = stages.length === 0 ? 'main' : 'bridge';
                const name = /cat > (\S+)\);/.exec(shell)[1];
                assert.equal(options.stdin, JSON.stringify(pair[stages.length].config));
                stages.push({ profile, name, bytes: options.stdin, shell });
                effects.push(`stage:${profile}`);
            } else if (shell.startsWith('rm -f -- ')) {
                assert.deepEqual(shell.slice('rm -f -- '.length).split(' '), stages.map(stage => stage.name));
                cleanup.push(shell);
                effects.push('cleanup');
            } else {
                assert.ok([enableMain, stopBridge, disableBridge, enableBridge, 'systemctl daemon-reload'].includes(shell), shell);
                if (shell === enableMain) mainEnabled = true;
                effects.push(shell);
            }
            return ok();
        }
        disconnect() { effects.push('disconnect'); }
    }
    const peer = createTransport({ _id: nodeId }, SSH, { machineId, installation, merged: true, verify: async () => {} });
    return { effects, stages, cleanup, async run(expectedError) {
        const run = async () => {
            await peer.attest();
            await peer.stagePair(pair);
            await peer.prepareActivation();
            if (ordinary) await peer.putOrdinaryPair(pair, operationId);
            else await peer.putPair(pair);
        };
        try {
            if (expectedError) await assert.rejects(run, expectedError);
            else await run();
        } finally { await peer.close(); }
        assert.equal(connections, 1);
    } };
}

const prefix = ['stage:main', 'stage:bridge', prepare, verify, publish];
const disposal = ['cleanup', 'disconnect'];

test('ordinary Apply Complete uses only DIRECT Restart and Finalize after a loaded BRIDGE publication ACK', async () => {
    const f = fixture({ publishReply: ack({ ...publishedFrame, bridgeUnchanged: true, ordinaryTail: loaded }) });
    await f.run();
    assert.deepEqual(f.effects, [...prefix, restart, finalize, ...disposal]);
});

test('ordinary Apply Complete uses the same DIRECT-only tail for absent BRIDGE', async () => {
    const f = fixture({ bridgeState: 'not-found', publishReply: tailAck(absent) });
    await f.run();
    assert.deepEqual(f.effects, [...prefix, restart, finalize, ...disposal]);
});

test('ordinary Apply publication rejects malformed or cross-state tails without legacy effects', async t => {
    t.mock.method(logger, 'warn', () => {});
    for (const [name, publishReply, options] of [
        ['prefix/version', tailAck('direct-only-v2:loaded')],
        ['state', tailAck('direct-only-v1:failed')],
        ['null', tailAck(null)],
        ['boolean', tailAck(true)],
        ['array', tailAck([loaded])],
        ['misordered', ack({ ...publishedFrame, ordinaryTail: loaded, bridgeUnchanged: true })],
        ['duplicate', ok(ack({ ...publishedFrame, ordinaryTail: loaded }).stdout.replace('}\n', `,"ordinaryTail":"${loaded}"}\n`))],
        ['foreign key', ack({ ...publishedFrame, foreign: true, ordinaryTail: loaded })],
        ['same proof', ack({ ...publishedFrame, proof: opening, ordinaryTail: loaded })],
        ['loaded staged vs absent ACK', tailAck(absent)],
        ['absent staged vs loaded ACK', tailAck(loaded), { bridgeState: 'not-found' }],
        ['active BRIDGE', tailAck(loaded), { bridgeActive: true }],
        ['no operation ID', tailAck(loaded), { ordinary: false }],
    ]) await t.test(name, async () => {
        const f = fixture({ publishReply, ...options });
        await f.run(unknown);
        assert.deepEqual(f.effects, [...prefix, ...disposal]);
    });
});

test('DIRECT decoder refuses a tail on a mapped publication or with an invalid operation ID', async t => {
    const publication = { nodeId, stageId: operationId, profiles: { main: opening, bridge: opening }, bridgeUnit: '',
        bridgeActive: false, operationId };
    for (const [name, patch] of [
        ['accountMap', { accountMap: { before: [], after: [] } }],
        ['invalid UUID', { operationId: 'not-a-uuid' }],
        ['non-scalar UUID', { operationId: [operationId] }],
        ['trailing LF in UUID', { operationId: `${operationId}\n` }],
    ]) await t.test(name, async () => {
        const requests = [];
        let unframeError;
        const run = async (command, options) => {
            try { requests.push(JSON.parse(unframeDirectStdin(command, options.stdin))); }
            catch (error) { unframeError = error; }
            return tailAck(loaded);
        };
        await assert.rejects(applyRelayNetwork(run, machineId, installation, publish, opening, true, undefined,
            { ...publication, ...patch }), unknown);
        assert.ifError(unframeError);
        assert.equal(requests.length, 1);
        assert.equal(requests[0].action, publish);
        assert.deepEqual(requests[0].operationId, patch.operationId ?? operationId);
        assert.deepEqual(requests[0].accountMap, patch.accountMap);
    });
});

test('ordinary publication with real BRIDGE changes or non-enabled MAIN uses the unchanged legacy order', async t => {
    for (const [name, options, tail] of [
        ['loaded BRIDGE activation', { bridgeActive: true }, [stopBridge, enableMain, restart, enableBridge, finalize]],
        ['absent BRIDGE activation', { bridgeActive: true, bridgeState: 'not-found' }, ['systemctl daemon-reload', enableMain, restart, enableBridge, finalize]],
        ['loaded BRIDGE deactivation', {}, [stopBridge, enableMain, restart, disableBridge, finalize]],
        ['non-enabled MAIN with unchanged BRIDGE', { mainEnabled: false, publishReply: ack({ ...publishedFrame, bridgeUnchanged: true }) },
            [enableMain, restart, finalize]],
        ['non-enabled MAIN with absent BRIDGE', { bridgeState: 'not-found', mainEnabled: false }, [enableMain, restart, finalize]],
    ]) await t.test(name, async () => {
        const f = fixture(options);
        await f.run();
        assert.deepEqual(f.effects, [...prefix, ...tail, ...disposal]);
    });
});

test('a delayed loaded-profile stage can write only its own UUID name and never recreate a canonical directory', async t => {
    const f = fixture({ publishReply: ack({ ...publishedFrame, bridgeUnchanged: true, ordinaryTail: loaded }) });
    await f.run();
    const root = mkdtempSync(join(tmpdir(), 'ordinary-apply-stage-'));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const local = path => path.replace('/usr/local/etc', root);
    const run = (command, input) => {
        assert.ok(!command.includes('systemctl'));
        const safeCommand = command.replaceAll('/usr/local/etc', root).replace('/usr/local/bin/xray ', '/bin/true ');
        const result = spawnSync('/bin/sh', ['-c', safeCommand], { env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' }, input, timeout: 2000 });
        assert.ifError(result.error);
        return result.status;
    };
    const siblings = [];
    for (const { profile, name, bytes, shell } of f.stages) {
        const fixed = local(profile === 'main' ? MAIN : BRIDGE), dir = join(fixed, '..');
        const other = `${fixed}.rebuild-${operationId}.json`;
        siblings.push(fixed, other);
        mkdirSync(dir);
        rmdirSync(dir); // The already-dispatched command arrives after the old directory disappears.
        assert.notEqual(run(shell, bytes), 0);
        assert.equal(existsSync(dir), false);
        mkdirSync(dir);
        for (const path of [fixed, other]) writeFileSync(path, 'do not touch');
        assert.equal(run(shell, bytes), 0);
        assert.equal(statSync(local(name)).mode & 0o777, 0o600);
        assert.notEqual(run(shell, 'duplicate staging attempt'), 0);
        assert.equal(readFileSync(local(name), 'utf8'), bytes);
    }
    assert.deepEqual(f.effects, [...prefix, restart, finalize, ...disposal]);
    assert.equal(f.cleanup.length, 1);
    assert.equal(run(f.cleanup[0]), 0);
    assert.ok(f.stages.every(({ name }) => !existsSync(local(name))));
    for (const path of siblings) assert.equal(readFileSync(path, 'utf8'), 'do not touch');

    // An old first Apply with no BRIDGE unit or parent still needs the native
    // peer's fixed sibling staging path. Keep that legacy bootstrap viable.
    const old = fixture({ bridgeState: 'not-found' });
    await old.run();
    const bridgeDir = join(local(BRIDGE), '..');
    rmSync(bridgeDir, { recursive: true });
    const bridge = old.stages.find(stage => stage.profile === 'bridge');
    assert.equal(run(bridge.shell, bridge.bytes), 0);
    assert.equal(readFileSync(local(bridge.name), 'utf8'), bridge.bytes);
    assert.equal(existsSync(local(BRIDGE)), false);

    // A later ordinary Apply/I1/I2 has already provisioned the parent by
    // staging its own pair. A not-found writer in that window just adds its
    // own UUID file; it cannot replace the parent or the successor's data.
    const next = fixture({ bridgeState: 'not-found', publishReply: tailAck(absent) });
    await next.run();
    const successor = next.stages.find(stage => stage.profile === 'bridge');
    assert.notEqual(bridge.name, successor.name);
    assert.equal(run(old.cleanup[0]), 0);
    const fixed = local(BRIDGE), nextStage = local(successor.name);
    writeFileSync(fixed, 'installed or recovered data');
    writeFileSync(nextStage, 'successor stage');
    const identity = path => { const { dev, ino } = statSync(path); return [dev, ino]; };
    const paths = [bridgeDir, fixed, nextStage], pins = paths.map(identity);
    assert.equal(run(bridge.shell, bridge.bytes), 0);
    assert.equal(run(old.cleanup[0]), 0);
    assert.deepEqual(paths.map(identity), pins);
    assert.equal(existsSync(local(bridge.name)), false);
    assert.equal(readFileSync(fixed, 'utf8'), 'installed or recovered data');
    assert.equal(readFileSync(nextStage, 'utf8'), 'successor stage');
});
