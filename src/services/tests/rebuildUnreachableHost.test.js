'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const assert = require('node:assert/strict');
const test = require('node:test');
const { spawn, spawnSync } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const { join } = require('node:path');
const { createUnreachableHost } = require('../rebuildUnreachableHost');
const { appliedLink } = require('../rebuildAppliedLink');
const { profileSha256 } = require('../rebuildTransport');
const { generateBridgeSystemdService } = require('../configGenerator');
const { nativeDetailForError } = require('../rebuildOrdinaryScopedNativeDiagnostics');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');

const relay = '000000000000000000000001';
const bridge = '000000000000000000000002';
const linkId = '000000000000000000000003';
const machine = '1'.repeat(32);
const pin = '2'.repeat(64);
const privateValue = 'stock-fixture-private-value';
const tunnelPort = 8443;
const verify = async () => true;
const mistake = code => ({ code: `REBUILD_UNREACHABLE_${code}` });
const noHost = class { constructor() { assert.fail('SSH must not be constructed'); } };

function inventory() {
    const node = (_id, cascadeRole, n) => ({ _id, cascadeRole, type: 'xray', active: true, ip: `192.0.2.${n}`,
        port: 24000 + n, xray: { inboundTag: `${cascadeRole}-client`, security: 'none', apiPort: 23000 + n } });
    const nodes = [{ ...node(relay, 'relay', 1), machineId: '7'.repeat(32) },
        { ...node(bridge, 'bridge', 2), machineId: machine, sshHostKeySha256: pin }];
    const link = { _id: linkId, portalNode: relay, bridgeNode: bridge, active: true, mode: 'forward', tunnelPort,
        tunnelProtocol: 'vless', tunnelUuid: '00000000-0000-4000-8000-0123456789ab', tunnelEncryption: 'none', tunnelSecurity: 'none' };
    const rows = composeRebuildProfiles({ nodes, links: [link], dialerVersions: new Map([[relay, '26.11.9']]) });
    const files = Object.fromEntries(rows.filter(x => x.nodeId === bridge).map(x => [x.profile, JSON.stringify(x.config)]));
    files.main += '\n';
    Object.assign(link, { rebuildApplyEpoch: 'a'.repeat(32), rebuildApplied: appliedLink(link),
        rebuildAppliedMainSha256: profileSha256(JSON.stringify(rows.find(x => x.nodeId === relay && x.profile === 'main').config)) });
    return { nodes, link, graph: { nodes, links: [link], dependencies: [] }, files };
}

function errorIsPrivate(error, code) {
    assert.equal(error.code, mistake(code).code);
    assert.equal(error.message, error.code);
    assert.equal(error.cause, undefined);
    assert.ok(!error.stack.includes(privateValue));
    return true;
}

async function fixture(t) {
    assert.equal(process.getuid(), 0, 'run inside fresh unshare -Urn');
    const inv = inventory();
    const root = fs.mkdtempSync(join(process.env.TMPDIR, 'unreachable-bridge-'));
    const p = (...rest) => join(root, ...rest);
    const trace = [];
    const flags = {};
    const child = spawn('/usr/bin/sleep', ['120'], { stdio: 'ignore' });
    const exit = once(child, 'exit');
    t.after(async () => {
        child.kill('SIGKILL');
        await exit;
        fs.rmSync(root, { recursive: true, force: true });
    });
    await once(child, 'spawn');
    const pid = String(child.pid);
    function put(name, value, mode = 0o644) {
        fs.mkdirSync(p(name, '..'), { recursive: true, mode: 0o755 });
        fs.writeFileSync(p(name), value, { mode });
    }
    put('machine', `${machine}\n`);
    put('main/config.json', inv.files.main, 0o640);
    put('bridge/config.json', inv.files.bridge, 0o640);
    put('system/xray-bridge.service', generateBridgeSystemdService());
    put('xray', 'simulated local xray inode\n', 0o755);
    put('proc/sys/kernel/random/boot_id', '11111111-2222-3333-4444-555555555555\n');
    put('cgroup/cgroup.procs', `${pid}\n`);
    put('cgroup/cgroup.events', 'populated 1\nfrozen 0\n');
    put(`proc/${pid}/cmdline`, [p('xray'), 'run', '-config', p('bridge/config.json'), ''].join('\0'));
    put(`proc/${pid}/cgroup`, '0::/system.slice/xray-bridge.service\n');
    put(`proc/${pid}/stat`, `${pid} (xray) S${' 1'.repeat(20)}\n`);
    put(`proc/${pid}/ns/net`, 'fake namespace inode');
    fs.mkdirSync(p('proc/self'));
    fs.mkdirSync(p('proc/self/ns'));
    fs.linkSync(p(`proc/${pid}/ns/net`), p('proc/self/ns/net'));
    fs.symlinkSync(p('xray'), p(`proc/${pid}/exe`));
    fs.symlinkSync('/', p(`proc/${pid}/root`));
    fs.mkdirSync(p(`proc/${pid}/fd`));
    fs.symlinkSync('socket:[424242]', p(`proc/${pid}/fd/4`));
    for (const table of ['tcp', 'tcp6', 'udp', 'udp6']) put(`proc/net/${table}`, 'header\n');
    const row = `0: ${'0'.repeat(32)}:${tunnelPort.toString(16)} remote 0A a b c d e 424242\n`;
    fs.appendFileSync(p('proc/net/tcp6'), row);
    const disk = () => Object.fromEntries(['main', 'bridge'].map(profile => [profile, fs.readFileSync(p(`${profile}/config.json`), 'utf8')]));
    function replace(name, bytes = fs.readFileSync(p(name))) {
        put(`${name}.replacement`, bytes, 0o640);
        fs.renameSync(p(`${name}.replacement`), p(name));
    }
    let openCount = 0;
    class SSH {
        constructor(node, options) {
            openCount++;
            assert.equal(node._id, bridge);
            assert.deepEqual(options, { expectedHostKeySha256: pin, expectedEndpoint: { ip: inv.nodes[1].ip, port: 22, username: 'root' } });
        }
        async connectDirectOnce() {
            assert.equal(this.usePool, false);
            const exec = async (command, options, beforeStdin) => {
                if (command === '/usr/bin/head -c 34 /etc/machine-id') {
                    trace.push('attest');
                    return { code: 0, stdout: `${flags.badMachine ? '4'.repeat(32) : machine}\n`, stderr: '' };
                }
                const action = / (observe|apply|readback) [a-f0-9]{32} [a-f0-9]{64} 8443$/.exec(command)?.[1];
                assert.ok(action, 'only fixed receiver commands permitted');
                assert.ok(!command.includes(privateValue) && !command.includes(inv.link.tunnelUuid));
                trace.push(action);
                if (action === 'apply') {
                    assert.equal(typeof beforeStdin, 'function');
                    await flags.onDispatch?.();
                    await beforeStdin();
                } else assert.equal(options.stdin, undefined);
                if (flags.reply) return flags.reply;
                const diagnose = process.env.UNREACHABLE_FIXTURE_DIAGNOSE === '1';
                const reply = spawnSync('/usr/bin/python3', ['-IB', join(__dirname, 'helpers/rebuildUnreachableBridgeFixture.py'), root, pid], {
                    input: JSON.stringify({ command, stdin: options.stdin ?? null, fault: flags[action], diagnose }),
                    encoding: 'utf8', timeout: 5000,
                });
                assert.ifError(reply.error);
                flags.lastReceiverReply = { code: reply.status, stdout: reply.stdout, stderr: reply.stderr };
                if (diagnose && reply.stderr) process.stderr.write(reply.stderr);
                if (action === 'apply' && flags.loseAck && reply.status === 0) throw new Error(privateValue);
                if (action === 'apply' && flags.afterApply && reply.status === 0) await flags.afterApply();
                return { code: reply.status, stdout: reply.stdout, stderr: reply.stderr };
            };
            exec.verifyConnection = () => !flags.dead;
            exec.dispose = async () => { if (flags.failClose) throw new Error(privateValue); };
            return exec;
        }
        disconnect() { trace.push('disconnect'); }
    }
    const open = (check = verify) => createUnreachableHost({ SSH }).open(inv.nodes[1], { verify: check, graph: inv.graph, linkId });
    const effects = () => fs.existsSync(p('trace')) ? fs.readFileSync(p('trace'), 'utf8').trim().split('\n') : [];
    return { ...inv, root, p, row, put, replace, open, trace, disk, effects, flags, opens: () => openCount };
}

test('forward standalone bridge: preview reads only, fresh confirm awaits intent, stages, subtracts and verifies independent readback', async t => {
    const f = await fixture(t);
    const a = await f.open();
    assert.deepEqual(f.disk(), f.files);
    assert.deepEqual(f.trace, ['attest', 'observe']);
    assert.deepEqual(f.effects(), []);
    assert.deepEqual(Object.keys(a.plan), ['changes']);
    assert.equal(a.plan.changes[0].tag, 'fwd-hop-00000003');
    await a.close();
    const c = await f.open();
    assert.equal(c.plan.generation, a.plan.generation);
    let unblock;
    const entered = withResolversForTest();
    const apply = c.apply({ verify, async beforeEffect() {
        entered.resolve();
        await new Promise(resolve => { unblock = resolve; });
        f.trace.push('durable-intent');
    } });
    await entered.promise;
    assert.ok(!f.trace.includes('apply'));
    assert.deepEqual(f.disk(), f.files);
    unblock();
    assert.equal(await apply, true);
    await c.close();
    await c.close();
    assert.deepEqual(f.trace, ['attest','observe','disconnect','attest','observe','observe','durable-intent','apply','readback','disconnect']);
    assert.equal(f.opens(), 2);
    assert.deepEqual(f.effects(), ['validate','stop']);
    assert.deepEqual(f.disk(), { main: f.files.main, bridge: c.plan.candidate.bridge.bytes });
    assert.deepEqual(fs.readdirSync(f.p('bridge')), ['config.json']);
    assert.equal(fs.statSync(f.p('bridge/config.json')).mode & 0o777, 0o640);
    await assert.rejects(c.apply({ verify, beforeEffect: assert.fail }), mistake('HOST_SESSION_UNAVAILABLE'));
});

test('MAIN, reverse BRIDGE, missing dependencies or enrolled pins do not construct a transport', async () => {
    const f = inventory();
    const { open } = createUnreachableHost({ SSH: noHost });
    const options = { verify, graph: f.graph, linkId };
    await assert.rejects(open(f.nodes[0], options), mistake('MAIN_HOST_AUTHORITY_UNPROVED'));
    f.link.mode = 'reverse';
    await assert.rejects(open(f.nodes[1], options), mistake('BRIDGE_RUNTIME_UNSUPPORTED'));
    f.link.mode = 'forward';
    delete f.graph.dependencies;
    await assert.rejects(open(f.nodes[1], options), mistake('DEPENDENCY'));
    f.graph.dependencies = [];
    f.nodes[0].machineId = machine;
    await assert.rejects(open(f.nodes[1], options), mistake('HOST_AUTHORITY_UNPROVED'));
    f.nodes[0].machineId = '7'.repeat(32);
    delete f.nodes[1].sshHostKeySha256;
    await assert.rejects(open(f.nodes[1], options), mistake('HOST_AUTHORITY_UNPROVED'));
});

test('failed read-only open does not hide unconfirmed SSH disposal', async t => {
    const f = await fixture(t);
    Object.assign(f.flags, { badMachine: true, failClose: true });
    await assert.rejects(f.open(), error => errorIsPrivate(error, 'HOST_CLOSE_UNCONFIRMED'));
    assert.deepEqual(f.trace, ['attest', 'disconnect']);
    assert.deepEqual(f.effects(), []);
    assert.deepEqual(f.disk(), f.files);
});

test('the BRIDGE receiver labels malformed input without exposing its value', () => {
    const reply = spawnSync('/usr/bin/python3', ['-IB', join(__dirname, '../rebuildUnreachableBridge.py'), privateValue], {
        encoding: 'utf8', timeout: 3000,
    });
    assert.ifError(reply.error);
    assert.deepEqual({ code: reply.status, stdout: reply.stdout, stderr: reply.stderr },
        { code: 70, stdout: 'STEP:bridge-input\n', stderr: '' });
});

test('one exact BRIDGE refusal frame produces detail and all malformed frames still refuse', async () => {
    const { nodes, graph } = inventory();
    let reply;
    const trace = [];
    class FramedSSH {
        async connectDirectOnce() {
            const exec = async (command, options) => {
                assert.equal(options.stdin, undefined);
                if (command === '/usr/bin/head -c 34 /etc/machine-id') {
                    trace.push('attest');
                    return { code: 0, stdout: `${machine}\n`, stderr: '' };
                }
                assert.match(command, / observe [a-f0-9]{32} [a-f0-9]{64} 8443$/);
                trace.push('observe');
                return reply;
            };
            exec.verifyConnection = () => true;
            exec.dispose = async () => {};
            return exec;
        }
        disconnect() { trace.push('disconnect'); }
    }
    const host = createUnreachableHost({ SSH: FramedSSH });
    for (const [overrides, expected] of [
        [{}, { code: 'BRIDGE_REPLY:bridge-lock', nodeId: bridge }],
        [{ stdout: 'STEP:bridge-lock' }, undefined],
        [{ stdout: 'STEP:bridge-lock\r\n' }, undefined],
        [{ stdout: `STEP:bridge-lock\n${privateValue}\n` }, undefined],
        [{ stdout: `STEP:${privateValue}\n` }, undefined],
        [{ stderr: privateValue }, undefined],
        [{ code: 75 }, undefined],
        [{ code: 0 }, undefined],
    ]) {
        reply = { code: 70, stdout: 'STEP:bridge-lock\n', stderr: '', ...overrides };
        trace.length = 0;
        await assert.rejects(host.open(nodes[1], { verify, graph, linkId }), error => {
            assert.deepEqual(nativeDetailForError(error), expected);
            return errorIsPrivate(error, 'HOST_PREFLIGHT_UNPROVED');
        });
        assert.deepEqual(trace, ['attest', 'observe', 'disconnect']);
    }
});

for (const [name, alter, check] of [
    ['machine mismatch', f => { f.flags.badMachine = true; }],
    ['DIRECT lifecycle vault', f => fs.mkdirSync(f.p('vault')), 'bridge-vault'],
    ['reverse systemd stop dependency', f => { f.flags.observe = 'dependency'; }, 'bridge-unit'],
    ['manager job', f => { f.flags.observe = 'job'; }, 'bridge-manager-idle'],
    ['unavailable pidfd proof', f => { f.flags.observe = 'pidfd-unsupported'; }, 'bridge-process'],
    ['DIRECT contender', f => { f.flags.observe = 'lock-contended'; }, 'bridge-lock'],
    ['foreign TCP listener', f => fs.appendFileSync(f.p('proc/net/tcp6'), f.row.replace('424242', '31337')), 'bridge-listeners'],
    ['UDP listener', f => fs.appendFileSync(f.p('proc/net/udp6'), f.row), 'bridge-listeners'],
]) test(`preview refuses ${name} without effects`, async t => {
    const f = await fixture(t);
    alter(f);
    await assert.rejects(f.open(), error => {
        assert.deepEqual(nativeDetailForError(error), check ? { code: `BRIDGE_REPLY:${check}`, nodeId: bridge } : undefined);
        return errorIsPrivate(error, 'HOST_PREFLIGHT_UNPROVED');
    });
    assert.deepEqual(f.flags.lastReceiverReply, check ? { code: 70, stdout: `STEP:${check}\n`, stderr: '' } : undefined);
    assert.deepEqual(f.disk(), f.files);
    assert.deepEqual(f.effects(), []);
    assert.equal(f.trace.at(-1), 'disconnect');
});

test('refuses an unrelated BRIDGE change that the pure subtraction would preserve', async t => {
    const f = await fixture(t);
    const live = JSON.parse(f.files.bridge);
    live.outbounds.push({ tag: 'unrelated', protocol: 'blackhole' });
    f.put('bridge/config.json', JSON.stringify(live), 0o640);
    await assert.rejects(f.open(), mistake('BRIDGE_RUNTIME_UNSUPPORTED'));
    assert.deepEqual(f.effects(), []);
    assert.deepEqual(f.trace, ['attest', 'observe', 'disconnect']);
});

test('an unconfirmed dedicated close is private and permanently revokes the session', async t => {
    const f = await fixture(t);
    const h = await f.open();
    f.flags.failClose = true;
    await assert.rejects(h.close(), err => errorIsPrivate(err, 'HOST_CLOSE_UNCONFIRMED'));
    await assert.rejects(h.close(), mistake('HOST_CLOSE_UNCONFIRMED'));
    await assert.rejects(h.apply({ verify, beforeEffect: assert.fail }), mistake('HOST_SESSION_UNAVAILABLE'));
    assert.deepEqual(f.trace, ['attest', 'observe', 'disconnect']);
});

test('same-byte inode replacement invalidates a prepared session before intent', async t => {
    const f = await fixture(t);
    const h = await f.open();
    f.replace('bridge/config.json');
    await assert.rejects(h.apply({ verify, beforeEffect: assert.fail }), mistake('HOST_PREIMAGE_CHANGED'));
    const c = await f.open();
    assert.notEqual(c.plan.generation, h.plan.generation);
    assert.deepEqual(c.plan.baseline, h.plan.baseline);
    await c.close();
    await h.close();
    assert.deepEqual(f.disk(), f.files);
    assert.deepEqual(f.effects(), []);
});

test('receiver rechecks the same-byte CAS after intent and before staging', async t => {
    const f = await fixture(t);
    const h = await f.open();
    f.flags.onDispatch = () => f.replace('bridge/config.json');
    await assert.rejects(h.apply({ verify, beforeEffect: verify }), error => {
        assert.equal(error.remoteOutcomeUncertain, true);
        assert.deepEqual(nativeDetailForError(error), { code: 'BRIDGE_REPLY:bridge-preimage', nodeId: bridge });
        return errorIsPrivate(error, 'HOST_OUTCOME_UNKNOWN');
    });
    assert.deepEqual(f.flags.lastReceiverReply, { code: 70, stdout: 'STEP:bridge-preimage\n', stderr: '' });
    assert.deepEqual(f.disk(), f.files);
    assert.deepEqual(f.effects(), []);
    assert.deepEqual(f.trace, ['attest', 'observe', 'observe', 'apply']);
    await h.close();
});

test('intent rejection and a late owner loss both withhold stdin', async t => {
    const f = await fixture(t);
    const h = await f.open();
    await assert.rejects(h.apply({ verify, async beforeEffect() { throw new Error(privateValue); } }),
        err => errorIsPrivate(err, 'HOST_PREFLIGHT_UNPROVED'));
    assert.ok(!f.trace.includes('apply'));
    await h.close();
    const c = await f.open();
    let owner = true;
    f.flags.onDispatch = () => { owner = false; };
    await assert.rejects(c.apply({ verify: () => owner, beforeEffect: verify }), err => err.remoteOutcomeUncertain === true
        && errorIsPrivate(err, 'HOST_OUTCOME_UNKNOWN'));
    assert.ok(f.trace.includes('apply'));
    assert.deepEqual(f.disk(), f.files);
    assert.deepEqual(f.effects(), []);
    await c.close();
});

for (const [fault, labels, installed, check] of [
    ['during-validate', ['validate'], false, 'bridge-stage-resample'],
    ['stage-drift', ['validate'], false, 'bridge-stage-resample'],
    ['validator', ['validate'], false, 'bridge-validator'],
    ['directory-sync', ['validate'], true, 'bridge-publish'],
    ['no-death', ['validate','stop'], true, 'bridge-process-death'],
    ['lingering', ['validate','stop'], true, 'bridge-listeners'],
]) test(`receiver refuses ${fault} and never retries`, async t => {
    const f = await fixture(t);
    const h = await f.open();
    f.flags.apply = fault;
    await assert.rejects(h.apply({ verify, beforeEffect: verify }), error => {
        assert.equal(error.remoteOutcomeUncertain, true);
        assert.deepEqual(nativeDetailForError(error), { code: `BRIDGE_REPLY:${check}`, nodeId: bridge });
        return errorIsPrivate(error, 'HOST_OUTCOME_UNKNOWN');
    });
    assert.deepEqual(f.flags.lastReceiverReply, { code: 70, stdout: `STEP:${check}\n`, stderr: '' });
    assert.deepEqual(f.effects(), labels);
    assert.equal(f.disk().bridge, installed ? h.plan.candidate.bridge.bytes : f.files.bridge);
    assert.equal(f.disk().main, f.files.main);
    assert.deepEqual(fs.readdirSync(f.p('bridge')), ['config.json']);
    await assert.rejects(h.apply({ verify, beforeEffect: assert.fail }), mistake('HOST_SESSION_UNAVAILABLE'));
    assert.equal(f.trace.filter(x => x === 'apply').length, 1);
    await h.close();
});

for (const [name, arm, readback] of [
    ['lost ACK', f => { f.flags.loseAck = true; }, false],
    ['same-byte replacement before independent readback', f => { f.flags.afterApply = () => f.replace('bridge/config.json'); }, true],
    ['byte drift on untouched MAIN before independent readback', f => { f.flags.afterApply = () => f.replace('main/config.json', `${f.files.main} `); }, true],
]) test(`${name} is unknown even though the candidate was installed`, async t => {
    const f = await fixture(t);
    const h = await f.open();
    arm(f);
    await assert.rejects(h.apply({ verify, beforeEffect: verify }), err => err.remoteOutcomeUncertain === true
        && errorIsPrivate(err, 'HOST_OUTCOME_UNKNOWN'));
    assert.equal(f.disk().bridge, h.plan.candidate.bridge.bytes);
    assert.deepEqual(f.effects(), ['validate', 'stop']);
    assert.equal(f.trace.includes('readback'), readback);
    await h.close();
});
