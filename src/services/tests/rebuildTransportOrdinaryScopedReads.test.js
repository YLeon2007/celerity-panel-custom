'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');
const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { performance } = require('node:perf_hooks');
const { spawnSync } = require('node:child_process');
const { mkdtempSync, rmSync, symlinkSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { createTransport, profileSha256 } = require('../rebuildTransport');
const NodeSSH = require('../nodeSSH');
const { observeMain } = require('../rebuildMainAuthority');
const { markNativeFailure, nativeDetailForError } = require('../rebuildOrdinaryScopedNativeDiagnostics');
const { MAIN } = require('../classicAppliedConfig');

const machineId = 'a'.repeat(32);
const backupId = 'b'.repeat(32);
const nodeId = 'c'.repeat(24);
const pin = 'd'.repeat(64);
const installation = { node: nodeId, backupId, rebuildMachineId: machineId,
    rebuildInstallToken: '10000000-1000-4000-8000-100000000000',
    clientCidr: '10.12.34.0/24', tproxyPort: 12345, fwmark: 100, routeTable: 100 };
const reply = stdout => ({ code: 0, stdout, stderr: '' });
const refused = { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED' };

function fixture(handle, relay = false) {
    let live = true, opens = 0, authority = true;
    const exec = async (command, options, verify) => command === '/usr/bin/head -c 34 /etc/machine-id'
        ? reply(`${machineId}\n`) : handle(command, options, verify);
    exec.verifyConnection = () => live;
    const transport = createTransport({ _id: nodeId }, class {
        async connectApplyOnce() { opens++; return exec; }
        async connectDirectOnce() { opens++; return exec; }
        async exec() { assert.fail('ordinary scoped observation used a generic executor'); }
        disconnect() { live = false; }
    }, { mainApply: true, machineId, verify: async () => {}, verifyMainBinding: async () => authority,
        ...(relay && { relay, installation }) });
    return { transport, drop: () => { live = false; }, unbind: () => { authority = false; }, opens: () => opens };
}

test('MAIN observation classifies failures at the production authority and one-shot SSH boundaries', async t => {
    t.after(() => require('../sshPoolService').closeAll());
    for (const [fault, observeCause, dispatched] of [
        ['unattested', 'attest', 0], ['closed', 'attest', 0], ['authority', 'authority', 0],
        ['closed-during-authority', 'attest', 0], ['assert-entry', 'connection', 0], ['assert-exit', 'connection', 1],
        ['socket-revoked', 'connection', 1], ['timeout', 'exec-timeout', 1],
        ['output-limit', 'exec-output-limit', 1], ['exec-error', 'exec-error', 1],
    ]) await t.test(fault, async t => {
        const warn = t.mock.method(require('../../utils/logger'), 'warn', () => {});
        const card = { _id: nodeId, ip: '192.0.2.10', ssh: { port: 22, username: 'test' },
            xray: { agentPort: 61001, agentToken: 'fixture-private-agent-token' } };
        const privateError = Object.assign(new Error('fixture-private exec payload'), {
            code: 'ETIMEDOUT', observeCause: 'exec-timeout', elapsedMs: 9999,
        });
        const client = Object.assign(new EventEmitter(), { _sock: {}, end() {} });
        let calls = 0, opens = 0, verifies = 0, armed = false, now = 4000;
        const invoked = withResolversForTest();
        client.exec = (command, done) => {
            const stream = Object.assign(new EventEmitter(), { stderr: new EventEmitter(), destroy() {} });
            const emit = stdout => {
                stream.emit('data', stdout);
                stream.stderr.emit('end');
                stream.emit('close', 0);
            };
            if (command === '/usr/bin/head -c 34 /etc/machine-id') {
                done(null, stream);
                emit(`${machineId}\n`);
                return;
            }
            assert.match(command, /^exec \/usr\/bin\/timeout -k 1s 10s /);
            calls++;
            invoked.resolve();
            if (fault === 'timeout') return;
            if (fault === 'exec-error') {
                now += 17.25;
                done(privateError);
                return;
            }
            done(null, stream);
            if (fault === 'assert-exit') client._sock.destroyed = true;
            if (fault === 'socket-revoked') client.emit('end');
            emit(fault === 'output-limit' ? Buffer.alloc(65537) : 'fixture-private reply');
        };
        const transport = createTransport(card, class extends NodeSSH {
            async _openDirectClient() { opens++; return client; }
        }, { mainApply: true, machineId, sshOptions: { expectedHostKeySha256: pin,
            expectedEndpoint: { ip: card.ip, ...card.ssh } }, async verify() {
            if (!armed) return;
            verifies++;
            if (fault === 'authority') throw privateError;
            if (fault === 'closed-during-authority') await transport.close();
        } });
        t.after(() => transport.close());
        if (fault !== 'unattested') await transport.attest();
        if (fault === 'closed') await transport.close();
        if (fault === 'assert-entry') client._sock.destroyed = true;
        t.mock.method(performance, 'now', () => now);
        t.mock.method(Date, 'now', () => -now);
        if (fault === 'timeout') t.mock.timers.enable({ apis: ['setTimeout'] });
        armed = true;
        const read = assert.rejects(observeMain(transport, card), error => {
            const wrapped = markNativeFailure(new Error('safe wrapper'), 'MAIN_OBSERVE_EXEC', nodeId, error);
            const elapsedMs = fault === 'timeout' ? 12000 : fault === 'exec-error' ? 17 : 0;
            assert.deepEqual(nativeDetailForError(wrapped), { code: 'MAIN_OBSERVE_EXEC', nodeId, observeCause, elapsedMs });
            assert.deepEqual(warn.mock.calls.map(({ arguments: [message] }) => JSON.parse(message)),
                [{ event: 'rebuild.main_fence.refused', checkId: 'observe-transport', observeCause, elapsedMs }]);
            if (fault === 'authority' || fault === 'exec-error') assert.equal(error, privateError);
            return true;
        });
        if (fault === 'timeout') {
            await invoked.promise;
            now += 11999;
            t.mock.timers.tick(11999);
            now++;
            t.mock.timers.tick(1);
        }
        await read;
        assert.equal(opens, fault === 'unattested' ? 0 : 1);
        assert.equal(verifies, ['unattested', 'closed'].includes(fault) ? 0 : 1);
        assert.equal(calls, dispatched);
    });
});

test('scoped raw MAIN preserves exact bytes and rejects drift and a symlink', async t => {
    const directory = mkdtempSync(join(tmpdir(), 'scoped-raw-profile-'));
    t.after(() => rmSync(directory, { recursive: true, force: true }));
    const path = join(directory, 'config.json');
    const raw = Buffer.from(' {"inbounds": [], "outbounds":[], "routing":{"rules":[]}, "sample":"тест🚀"}\n');
    writeFileSync(path, raw, { mode: 0o640 });
    const f = fixture((command, options) => {
        assert.equal(options.stdin, undefined);
        assert.ok(options.maxOutputBytes > 8 << 20);
        const run = spawnSync('/bin/sh', ['-c', command.replace(MAIN, path).replace('st.st_uid == 0', `st.st_uid == ${process.getuid()}`)],
            { encoding: 'utf8', timeout: 2000 });
        assert.ifError(run.error);
        return { code: run.status, stdout: run.stdout, stderr: run.stderr };
    });
    const { transport } = f;
    t.after(() => transport.close());
    const digest = profileSha256(raw);
    await assert.rejects(() => transport.readOrdinaryScopedProfile('main', digest), refused);
    await transport.attest();
    assert.deepEqual(await transport.readOrdinaryScopedProfile('main', digest), raw);
    await assert.rejects(() => transport.readOrdinaryScopedProfile('main', pin), refused);
    await assert.rejects(() => transport.readOrdinaryScopedProfile('../main', digest), refused);
    rmSync(path);
    const other = join(directory, 'other.json');
    writeFileSync(other, raw, { mode: 0o640 });
    symlinkSync(other, path);
    await assert.rejects(() => transport.readOrdinaryScopedProfile('main', digest), { ...refused, detail: 'STEP:scoped-profile-open' });
    assert.equal(f.opens(), 1);
});

test('reserve MAIN observation compares the exact bytes of a rejected stock read', async t => {
    const { mainDriftWriterFixture } = require('./helpers/mainDriftWriterFixture');
    const { drift, rows } = mainDriftWriterFixture(t);
    const raw = (rules, clients) => Buffer.from(JSON.stringify({ inbounds: [{ settings: { clients } }], routing: { rules } }));
    const rules = [{ outboundTag: 'reserve' }, { outboundTag: 'block' }];
    const before = raw(rules, []);
    await drift.confirmMainWrite(await drift.beginMainWrite([nodeId]), nodeId, before);
    let observed, reads = 0;
    const { transport, opens } = fixture((command, { stdin }) => {
        assert.ok(command.endsWith(` ${MAIN}`));
        assert.equal(stdin, undefined);
        reads++;
        return observed;
    });
    t.after(() => transport.close());
    await transport.attest();
    const expectedSha = profileSha256(before);
    for (const [bytes, status] of [[raw(rules, [{ id: 'fixture-client' }]), 'matched'],
        [raw([...rules].reverse(), []), 'drift'], [null, 'read_failed']]) {
        observed = bytes ? reply(`${bytes.toString('base64')}\n`) : { code: 70, stdout: 'STEP:scoped-profile-open\n', stderr: '' };
        const priorReads = reads;
        await assert.rejects(() => transport.readOrdinaryScopedProfile('main', expectedSha, { observeMainDrift: true }), error => {
            assert.equal(error.code, refused.code);
            if (bytes) assert.equal(require('../rebuildTransport').coreReadbackIssue(error), 'mismatch');
            else assert.equal(error.detail, 'STEP:scoped-profile-open');
            return true;
        });
        assert.equal(reads, priorReads + 1);
        assert.equal(rows.get(nodeId).status, status);
    }
    assert.equal(opens(), 1);
});

test('scoped raw profile detail requires its exact terminal reply', async t => {
    let observed;
    const f = fixture(() => observed);
    t.after(() => f.transport.close());
    await f.transport.attest();
    const wire = { code: 70, stdout: 'STEP:scoped-profile-generation\n', stderr: '' };
    observed = wire;
    await assert.rejects(() => f.transport.readOrdinaryScopedProfile('bridge', pin),
        { ...refused, detail: 'STEP:scoped-profile-generation' });
    for (observed of [{ ...wire, code: 75 }, { ...wire, code: '70' }, { ...wire, code: 0 }, { ...wire, stderr: 'private\n' },
        { ...wire, stdout: `${wire.stdout}private\n` }, { ...wire, stdout: wire.stdout.trimEnd() },
        { ...wire, stdout: 'STEP:profile-pins-generation\n' }, { ...wire, stdout: 'STEP:scoped-profile-private\n' },
        { ...wire, stdout: 'scoped-profile-generation\n' }]) {
        await assert.rejects(() => f.transport.readOrdinaryScopedProfile('bridge', pin), error =>
            error.code === refused.code && error.message === refused.code && !Object.hasOwn(error, 'detail'));
    }
});

test('scoped DIRECT uses the original connection and accepts only an exact digest reply', async t => {
    const frame = (receipt, generation) => `${JSON.stringify({ authority: pin, receipt, generation })}\n`;
    let stdout = frame('e'.repeat(64), '1:2:3');
    let calls = 0;
    const f = fixture(async (command, options, verify) => {
        calls++;
        assert.equal(options.maxOutputBytes, 256);
        assert.equal(typeof verify, 'function');
        await verify();
        assert.match(command, /python3 -I -B/);
        assert.ok(Buffer.from(options.stdin).includes(Buffer.from('observe-ordinary-scoped-authority')));
        return reply(stdout);
    }, true);
    const { transport } = f;
    t.after(() => transport.close());
    await transport.attest();
    assert.equal(await transport.readOrdinaryScopedDirectAuthority(), pin);
    stdout += '\n';
    await assert.rejects(() => transport.readOrdinaryScopedDirectAuthority(), { code: 'REBUILD_L2TP_ORDINARY_SCOPED_AUTHORITY_UNPROVED' });
    stdout = frame('e'.repeat(64), '1:5:6');
    await assert.rejects(() => transport.readOrdinaryScopedDirectAuthority(), refused);
    stdout = frame('f'.repeat(64), '1:5:6');
    assert.equal(await transport.readOrdinaryScopedDirectAuthority(), pin);
    f.unbind();
    await assert.rejects(() => transport.readOrdinaryScopedDirectAuthority(), refused);
    f.drop();
    await assert.rejects(() => transport.readOrdinaryScopedDirectAuthority(), refused);
    assert.equal(calls, 4);
    assert.equal(f.opens(), 1);
});

test('legacy DIRECT observation accepts only an exact busctl refusal frame', async t => {
    const exact = { code: 70, stdout: '', stderr: 'DIRECT_XRAY_BUSCTL_FAILED\n' };
    let result = exact;
    let calls = 0;
    const { transport, opens } = fixture(async (_, options, verify) => {
        await verify();
        assert.match(Buffer.from(options.stdin).toString(), /"settledLegacy":true/);
        calls++;
        return result;
    }, true);
    t.after(() => transport.close());
    await transport.attest();
    await assert.rejects(() => transport.readOrdinaryScopedDirectAuthority(true), { code: 'REBUILD_L2TP_XRAY_BUSCTL_FAILED' });
    for (result of [{ ...exact, code: 75 }, { ...exact, stdout: 'private output' }, { ...exact, stderr: `${exact.stderr}extra` }]) {
        await assert.rejects(() => transport.readOrdinaryScopedDirectAuthority(true), { code: 'REBUILD_L2TP_ORDINARY_SCOPED_AUTHORITY_UNPROVED' });
    }
    assert.equal(calls, 4);
    assert.equal(opens(), 1);
});

test('legacy DIRECT completion sends once and requires the original exact ACK', async t => {
    const previous = { authority: pin, receipt: 'e'.repeat(64), generation: '1:2:3', completion: 'f'.repeat(64) };
    const completed = { authority: pin, receipt: previous.completion, generation: '1:4:5' };
    const refusedFrames = {
        'host-io': [70, 'DIRECT_SCOPED_RUNTIME_IO\n'], 'busctl-after': [70, 'DIRECT_XRAY_BUSCTL_FAILED\n'],
        'confirm-after': [70, 'DIRECT_SCOPED_RUNTIME_OBSERVATION_REFUSED\n'], 'exit-75': [75, ''],
        'malformed-ack': [0, 'unexpected trailer\n'],
    };
    for (const fault of ['none', 'lost-before', 'lost-after', 'wrong-successor', ...Object.keys(refusedFrames)]) await t.test(fault, async t => {
        let current = previous;
        const calls = [];
        const { transport, opens } = fixture(async (_, options, verify) => {
            await verify();
            const text = Buffer.from(options.stdin).toString();
            if (text.includes('complete-ordinary-scoped-runtime')) {
                calls.push('write');
                assert.ok(text.includes(JSON.stringify(previous)));
                if (fault === 'lost-before') throw new Error('fixture channel closed before replacement');
                current = fault === 'wrong-successor' ? { ...completed, receipt: 'a'.repeat(64) } : completed;
                if (Object.hasOwn(refusedFrames, fault)) {
                    const [code, stderr] = refusedFrames[fault];
                    return { code, stdout: '', stderr };
                }
                if (fault === 'lost-after') throw new Error('fixture channel closed after replacement');
                return reply(`${JSON.stringify(current)}\n`);
            }
            assert.ok(text.includes('observe-ordinary-scoped-authority'));
            calls.push('read');
            return reply(`${JSON.stringify(current)}\n`);
        }, true);
        t.after(() => transport.close());
        await transport.attest();
        assert.equal(await transport.readOrdinaryScopedDirectAuthority(true), pin);
        if (fault === 'none') {
            assert.equal(await transport.completeOrdinaryScopedRuntime(pin), true);
            assert.equal(await transport.completeOrdinaryScopedRuntime(pin), false);
        } else {
            await assert.rejects(() => transport.completeOrdinaryScopedRuntime(pin), fault === 'busctl-after'
                ? { code: 'REBUILD_L2TP_XRAY_BUSCTL_FAILED' } : undefined);
            await assert.rejects(() => transport.completeOrdinaryScopedRuntime(pin));
        }
        assert.deepEqual(calls, ['read', 'write']);
        assert.equal(opens(), 1);
    });
});

test('scoped path forwards binary input on the attested executor under the stdin gate', async t => {
    const proof = Buffer.alloc(134, 0xff);
    let calls = 0;
    let proofTimeout = 30000;
    const f = fixture(async (command, options, verify) => {
        calls++;
        assert.equal(command, options.stdin ? 'fixture path proof' : 'fixture host observation');
        assert.equal(options.stdin, command === 'fixture path proof' ? proof : undefined);
        assert.equal(options.timeout, command === 'fixture path proof' ? proofTimeout : 12000);
        assert.equal(options.maxOutputBytes, 65536);
        assert.equal(typeof verify, options.stdin ? 'function' : 'undefined');
        if (options.stdin) await verify();
        return reply('fixture path receipt');
    });
    t.after(() => f.transport.close());
    await f.transport.attest();
    await assert.rejects(() => f.transport.observeOrdinaryScopedPath('fixture path proof', 'text', 30000), refused);
    for (const timeout of [undefined, 0, 30001, 1.5, Infinity]) {
        await assert.rejects(() => f.transport.observeOrdinaryScopedPath('fixture path proof', proof, timeout), refused);
    }
    assert.deepEqual(await f.transport.observeOrdinaryScopedPath('fixture host observation'), reply('fixture path receipt'));
    assert.deepEqual(await f.transport.observeOrdinaryScopedPath('fixture path proof', proof, proofTimeout), reply('fixture path receipt'));
    proofTimeout = 23000;
    assert.deepEqual(await f.transport.observeOrdinaryScopedPath('fixture path proof', proof, proofTimeout), reply('fixture path receipt'));
    f.unbind();
    await assert.rejects(() => f.transport.observeOrdinaryScopedPath('fixture path proof', proof, proofTimeout), refused);
    assert.equal(calls, 3);
    assert.equal(f.opens(), 1);
});
