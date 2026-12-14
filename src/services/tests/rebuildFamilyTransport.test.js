'use strict';
const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const { tmpdir } = require('node:os');
const { dirname, join } = require('node:path');
const { test } = require('node:test');
const { createTransport } = require('../rebuildTransport');
const { generateBridgeSystemdService, generateXraySystemdService } = require('../configGenerator');

const machineId = 'a'.repeat(32);
const endpoint = { ip: '192.0.2.10', port: 22, username: 'root' };
const directLock = '/etc/systemd/system';
const paths = { main: '/usr/local/etc/xray/config.json', bridge: '/usr/local/etc/xray-bridge/config.json' };
const unitNames = { main: 'xray.service', bridge: 'xray-bridge.service' };
const refused = detail => ({ code: 'REBUILD_FAMILY_PROFILE_REFUSED', detail: `STEP:${detail}` });
const unknown = { code: 'REBUILD_FAMILY_PROFILE_OUTCOME_UNKNOWN', remoteOutcomeUncertain: true };

// The only programs invoked by the generated receiver besides Python are these
// two stand-ins. All reads, writes, renames and locks are actual Linux I/O.
const executable = `#!/usr/bin/python3
import hashlib, json, os, sys
from pathlib import Path
root = Path(${JSON.stringify('__ROOT__')})
base = root / 'etc/systemd/system'
control = json.loads((root / 'control').read_text())
args = sys.argv[1:]
mode = control.get('mode', '')
profiles = {'xray.service': '/usr/local/etc/xray/config.json',
            'xray-bridge.service': '/usr/local/etc/xray-bridge/config.json'}
unit = control['unit']
path = root / profiles[unit][1:]
core = root / 'usr/local/bin/xray'
def record(*items):
    with (root / 'calls').open('a') as f:
        print(*items, file=f)
def recreate():
    drift = path.with_name('drift')
    drift.write_bytes(path.read_bytes())
    drift.chmod(path.stat().st_mode & 0o777)
    os.replace(drift, path)
if Path(sys.argv[0]).name == 'xray':
    assert args[:3] == ['run', '-test', '-config'] and len(args) == 4
    candidate = Path(args[3]); assert candidate.parent == path.parent and candidate.name.startswith('.rebuild-family-')
    record('validate', hashlib.sha256(candidate.read_bytes()).hexdigest())
    if mode == 'syntax':
        print('private-config-diagnostic', file=sys.stderr)
        sys.exit(1)
    if mode == 'drift':
        recreate()
    sys.exit(0)
assert args[:2] == ['--no-pager', '--no-ask-password']
args = args[2:]
if args[0] == 'list-jobs':
    if mode == 'jobs':
        print('foreign-job')
    sys.exit(0)
name = args[-1]
marker = root / 'agent-stopped'
if args[0] in ('stop', 'start'):
    assert name == 'cc-agent.service' and args == [args[0], '--job-mode=fail', '--', name]
    record(args[0],name)
    if args[0] == 'stop':
        marker.touch()
        if mode == 'managed-drift':
            recreate()
    else:
        if mode == 'managed-lost': sys.exit(1)
        marker.unlink()
        (root / 'resumed').touch()
    sys.exit(0)
if args[0] == 'restart':
    assert args == ['restart', '--job-mode=fail', '--', unit]
    record('restart', name)
    if mode == 'restart-fail':
        sys.exit(1)
    (root / 'epoch').write_text(str(1 + int((root / 'epoch').read_text())))
    if mode == 'post-drift':
        recreate()
    sys.exit(0)
assert args[0] == 'show' and args[1] == '--all' and args[-2] == '--'
epoch = int((root / 'epoch').read_text())
props = {'Id': name, 'Job': '', 'LoadState': 'loaded', 'ActiveState': 'active', 'SubState': 'running',
         'MainPID': str(epoch + 10), 'ControlPID': '0', 'InvocationID': str(epoch + 1).zfill(32),
         'Result': 'success', 'NRestarts': '0', 'NeedDaemonReload': 'no',
         'FragmentPath': str(base / name), 'Type': 'simple', 'KillMode': 'control-group',
         'PrivateNetwork': 'no', 'PrivateTmp': 'no', 'PrivateMounts': 'no', 'FailureAction': 'none', 'SuccessAction': 'none',
         'StartLimitAction': 'none', 'JobTimeoutAction': 'none', 'StopWhenUnneeded': 'no',
         'RefuseManualStart': 'no', 'RefuseManualStop': 'no', 'User': 'nobody'}
if name in profiles:
    config = root / profiles[name][1:]
    if mode == 'exec' and name == unit:
        config = path.with_name('wrong.json')
    props.update(ExecStart=f'{{ path={core} ; argv[]={core} run -config {config} ; ignore_errors=no ; pid=1 ; }}',
                 Requires='sysinit.target system.slice', Conflicts='shutdown.target', ConflictedBy='shutdown.target')
    if mode == 'dropin':
        props['DropInPaths'] = str(base / 'foreign.conf')
    if mode == 'hook':
        props['ExecStartPre'] = '/bin/false'
    if mode == 'dependency':
        props['Wants'] = 'unexpected.service'
    if mode == 'failed' and epoch == 0:
        props.update(ActiveState='failed', SubState='failed', MainPID='0', Result='exit-code')
if name == 'cc-agent.service':
    if mode.startswith('managed'):
        agent = root / 'usr/local/bin/cc-agent'
        props.update(ExecStart=f'{{ path={agent} ; argv[]={agent} ; ignore_errors=no ; pid=1 ; }}', User='',
                     InvocationID=('2' if (root / 'resumed').exists() else '1') * 32)
    if marker.exists() or (mode != 'agent-active' and not mode.startswith('managed')):
        props.update(ActiveState='inactive', SubState='dead', MainPID='0')
if name == 'shutdown.target':
    props['ActiveState'] = 'inactive'
for p in args[2:-2]:
    assert p.startswith('-p')
    key = p[2:]
    print(key + '=' + props.get(key, ''))
`;

const image = (field, profile, tweak = {}) => Buffer.from(JSON.stringify({
    note: 'байты',
    ...(profile === 'main'
        ? { inbounds: [{ tag: 'rebuild-rp-conn-00000042', protocol: 'vless', listen: field, port: 51480, ...tweak }] }
        : { outbounds: [{ tag: 'rebuild-rp-dial-00000042', protocol: 'vless', settings: { address: field, port: 51480 }, ...tweak }] }),
}, null, 2) + '\n');
const stamp = path => {
    const { dev, ino, ctimeNs } = fs.lstatSync(path, { bigint: true });
    return [dev, ino, ctimeNs].join(':');
};

async function fixture(t, profile = 'main', authorityChanges = {}, attest = true) {
    const root = fs.mkdtempSync(join(tmpdir(), 'rebuild-family-'));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const path = join(root, paths[profile]);
    const before = image(profile === 'main' ? '0.0.0.0' : '192.0.2.42', profile);
    const after = image('2001:db8::42', profile);
    const neighbor = join(root, paths[profile === 'main' ? 'bridge' : 'main']);
    function put(where, content, mode = 0o644) {
        fs.mkdirSync(dirname(where), { recursive: true, mode: 0o755 });
        fs.writeFileSync(where, content, { mode });
        fs.chmodSync(where, mode);
    }
    put(path, before, 0o640);
    put(neighbor, 'neighbor sentinel');
    put(join(root, directLock, unitNames.main), generateXraySystemdService());
    put(join(root, directLock, unitNames.bridge), generateBridgeSystemdService());
    put(join(root, '/etc/machine-id'), `${machineId}\n`);
    // The fixture path is generated in a trusted temp parent and rebased in the
    // command below, while production defaults stay fixed at / and root UID.
    const script = executable.replace('"__ROOT__"', JSON.stringify(root));
    put(join(root, '/usr/local/bin/cc-agent'), script, 0o755);
    put(join(root, directLock, 'cc-agent.service'), '[Service]\nExecStart=/usr/local/bin/cc-agent\n');
    put(join(root, '/usr/local/bin/xray'), script, 0o755);
    put(join(root, '/usr/bin/systemctl'), script, 0o755);
    put(join(root, 'epoch'), '0');
    put(join(root, 'calls'), '');
    const mode = mode => put(join(root, 'control'), JSON.stringify({ unit: unitNames[profile], mode }));
    mode('');
    const events = [];
    const flags = { alive: true };
    const reply = (code, stdout, stderr) => ({ code, stdout, stderr });
    const exec = Object.assign(async (command, options, guard) => {
        if (command === '/usr/bin/head -c 34 /etc/machine-id') return reply(0, `${machineId}\n`, '');
        events.push('exec-open');
        if (command.endsWith("'inspect'")) {
            assert.equal(guard, undefined);
            assert.equal(options.stdin, undefined);
        } else {
            assert.equal(!!guard, true);
            await guard();
            assert.equal(events.at(-1), 'dispatch');
        }
        assert.match(command, /^exec \/usr\/bin\/timeout /);
        assert.match(command, /^ROOT = "\/"$/m);
        assert.match(command, /^OWNER = 0$/m);
        // The Python string lives inside the sender's single-quoted shell arg.
        const fixtureRoot = JSON.stringify(root).replaceAll("'", '\\u0027');
        const mapped = command.replace('ROOT = "/"', () => `ROOT = ${fixtureRoot}`)
            .replace('OWNER = 0', `OWNER = ${process.getuid()}`);
        assert.equal(mapped.includes(`ROOT = ${fixtureRoot}`), true);
        const proc = spawnSync('/bin/sh', ['-c', mapped], {
            input: flags.truncate ? options.stdin.subarray(0, -1) : options.stdin,
            encoding: 'utf8', timeout: 10000, env: {},
        });
        assert.ifError(proc.error);
        if (flags.drop) throw new Error('private SSH diagnostic');
        if (flags.invalidReply) return reply(proc.status, `${proc.stdout}unexpected\n`, proc.stderr);
        return reply(proc.status, proc.stdout, proc.stderr);
    }, { verifyConnection: () => flags.alive });
    let connects = 0;
    class SSH {
        async connectApplyOnce() { connects++; return exec; }
        async connectDirectOnce() { throw new Error('wrong SSH carrier'); }
        disconnect() { flags.alive = false; }
    }
    const authority = { mainApply: true, machineId, sshOptions: { expectedHostKeySha256: 'b'.repeat(64), expectedEndpoint: endpoint },
        verify: async () => true, verifyMainBinding: async () => true, ...authorityChanges };
    const transport = createTransport({ ip: endpoint.ip, ssh: endpoint }, SSH, authority);
    if (attest) await transport.attest();
    t.after(() => transport.close());
    const generation = stamp(path);
    const replace = opts => transport.replaceFamilyProfile({ profile, before, after, generation, async verify() {
        events.push('verify');
        return events.filter(step => step === 'verify').length !== flags.vetoAt;
    }, onDispatch() { events.push('dispatch'); }, ...opts });
    return { root, transport, profile, path, before, after, neighbor, events, flags, replace, mode,
        connects: () => connects, calls: () => fs.readFileSync(join(root, 'calls'), 'utf8').trim().split('\n').filter(Boolean) };
}

test('family MAIN drains and resumes the active stock agent, preserving a late flush', async t => {
    for (const mode of ['managed', 'managed-drift', 'managed-lost']) {
        const f = await fixture(t, 'main');
        f.mode(mode);
        assert.equal(await f.transport.inspectFamilyProfile({profile:'main',before:f.before,generation:stamp(f.path)}),true);
        assert.deepEqual(f.calls(),[]);
        if (mode === 'managed') assert.equal(await f.replace(),true);
        else await assert.rejects(f.replace(), mode === 'managed-drift' ? refused('preimage') : unknown);
        const drift = mode === 'managed-drift';
        assert.deepEqual(fs.readFileSync(f.path),drift ? f.before : f.after);
        assert.deepEqual(f.calls().slice(1),['stop cc-agent.service',...drift?[]:['restart xray.service'],'start cc-agent.service']);
    }
});

test('family preflight checks the running unit and agent without staging or restarting', async t => {
    const f = await fixture(t, 'main');
    const generation = stamp(f.path);
    const check = () => f.transport.inspectFamilyProfile({profile:'main',before:f.before,generation});
    assert.equal(await check(),true);
    f.mode('agent-active');
    assert.equal(await check(),'main-writer');
    f.mode('failed');
    assert.equal(await check(),false);
    assert.equal(stamp(f.path),generation);
    assert.deepEqual(f.calls(),[]);
});

for (const profile of ['main', 'bridge']) {
    test(`replaces just ${profile}, preserves file metadata and rolls it back on the same pinned connection`, async t => {
        const f = await fixture(t, profile);
        const before = fs.statSync(f.path);
        const neighbor = stamp(f.neighbor);
        const initial = stamp(f.path);
        assert.equal(await f.replace(), true);
        assert.deepEqual(fs.readFileSync(f.path), f.after);
        const installed = stamp(f.path), after = fs.statSync(f.path);
        assert.notEqual(installed, initial);
        for (const property of ['mode', 'uid', 'gid']) assert.equal(after[property], before[property]);
        assert.equal(await f.replace({ before: f.after, after: f.before, generation: installed }), true);
        assert.deepEqual(fs.readFileSync(f.path), f.before);
        assert.equal(stamp(f.neighbor), neighbor);
        assert.deepEqual(f.calls().map(line => line.split(' ')[0]), ['validate', 'restart', 'validate', 'restart']);
        assert.deepEqual(f.calls().filter(line => line.startsWith('restart')), Array(2).fill(`restart ${unitNames[profile]}`));
        assert.deepEqual(f.events, ['verify', 'exec-open', 'verify', 'dispatch', 'verify', 'exec-open', 'verify', 'dispatch']);
        assert.equal(f.connects(), 1);
        assert.deepEqual(fs.readdirSync(dirname(f.path)), ['config.json']);
    });
}

test('requires attested, live pinned ordinary authority and a verifier through the stdin handoff', async t => {
    for (const authority of [{ mainApply: false }, { relay: true }, { installation: {} },
        { unreachable: true }, { sshOptions: undefined }, { machineId: null }]) {
        const f = await fixture(t, 'main', authority, false);
        assert.equal(f.transport.replaceFamilyProfile, undefined);
    }
    const unattested = await fixture(t, 'main', {}, false);
    await assert.rejects(unattested.replace(), { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED' });
    const dead = await fixture(t);
    dead.flags.alive = false;
    await assert.rejects(dead.replace(), { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED' });
    for (const vetoAt of [1, 2]) {
        const f = await fixture(t);
        f.flags.vetoAt = vetoAt;
        await assert.rejects(f.replace(), { code: 'REBUILD_LOCK_LOST' });
        assert.equal(f.events.includes('dispatch'), false);
        assert.deepEqual(f.calls(), []);
    }
    const f = await fixture(t);
    const veto = new Error('intent could not be persisted');
    await assert.rejects(f.replace({ onDispatch() { throw veto; } }), error => error === veto);
    await assert.rejects(f.replace({ async onDispatch() {} }), { code: 'REBUILD_FAMILY_PROFILE_INVALID' });
    assert.deepEqual(f.calls(), []);
});

test('rejects malformed operands, stale generation, wrong SHA and partial stdin', async t => {
    const f = await fixture(t);
    for (const invalid of [{ profile: 'constructor' }, { before: f.before.toString() }, { generation: stamp(f.path) + '\n' },
        { verify: undefined }, { onDispatch: undefined }]) {
        await assert.rejects(f.replace(invalid), { code: 'REBUILD_FAMILY_PROFILE_INVALID' });
    }
    assert.deepEqual(f.events, []);
    await assert.rejects(f.replace({ generation: '1:2:3' }), refused('preimage'));
    await assert.rejects(f.replace({ before: image('192.0.2.43', f.profile) }), refused('preimage'));
    f.flags.truncate = true;
    await assert.rejects(f.replace(), refused('input'));
    assert.deepEqual(f.calls(), []);
    assert.deepEqual(fs.readFileSync(f.path), f.before);
});

test('refuses non-family changes and unexpected unit layout before staging', async t => {
    const f = await fixture(t);
    for (const after of [image('192.0.2.20', 'main'), image('2001:db8::42', 'main', { port: 51481 }),
        image('2001:db8::42', 'main', { tag: 'vless-in' }),
        Buffer.from(f.after.toString().replace('"note":', '"note": null, "note":'))]) {
        await assert.rejects(f.replace({ after }), refused('family-delta'));
    }
    for (const change of ['exec', 'dropin', 'hook', 'dependency', 'jobs']) {
        f.mode(change);
        await assert.rejects(f.replace(), refused('unit'));
    }
    f.mode('agent-active');
    await assert.rejects(f.replace(), refused('main-writer'));
    assert.deepEqual(f.calls(), []);
    assert.deepEqual(fs.readFileSync(f.path), f.before);
    const bridge = await fixture(t, 'bridge');
    const settings = { address: '2001:db8::42', port: 51480, id: 'unrelated-change' };
    await assert.rejects(bridge.replace({ after: image(settings.address, 'bridge', { settings }) }), refused('family-delta'));
});

test('refuses a concurrent host lock without validating a candidate', async t => {
    for (const lock of [directLock, dirname(paths.main)]) {
        const f = await fixture(t);
        // Hold a competing open file description in a separate process for the
        // actual replacement. The child announces acquisition before dispatch.
        const holder = spawn('/usr/bin/flock', ['-x', join(f.root, lock), '/usr/bin/python3', '-c',
            'import sys; print("held", flush=True); sys.stdin.buffer.read(1)'], { stdio: ['pipe', 'pipe', 'ignore'] });
        const exit = once(holder, 'exit');
        try {
            const [ready] = await once(holder.stdout, 'data');
            assert.equal(ready.toString(), 'held\n');
            await assert.rejects(f.replace(), refused('host-lock'));
        } finally { holder.stdin.end(); await exit; }
        assert.deepEqual(f.calls(), []);
        assert.deepEqual(fs.readFileSync(f.path), f.before);
    }
});

test('fails before publication on Xray syntax refusal, symlink, and same-byte replacement during validation', async t => {
    const f = await fixture(t);
    f.mode('syntax');
    await assert.rejects(f.replace(), refused('xray-test'));
    assert.deepEqual(fs.readdirSync(dirname(f.path)), ['config.json']);
    f.mode('drift');
    const pin = stamp(f.path);
    await assert.rejects(f.replace(), refused('preimage'));
    assert.notEqual(stamp(f.path), pin);
    assert.deepEqual(fs.readFileSync(f.path), f.before);
    assert.equal(f.calls().length, 2);
    const symlink = await fixture(t);
    fs.renameSync(symlink.path, `${symlink.path}.target`);
    fs.symlinkSync(`${symlink.path}.target`, symlink.path);
    await assert.rejects(symlink.replace({ generation: stamp(symlink.path) }), refused('preimage'));
    assert.deepEqual(symlink.calls(), []);
});

test('distinguishes verified remote failure after publication from loss/malformed reply', async t => {
    for (const [mode, step] of [['restart-fail', 'restart'], ['post-drift', 'readback']]) {
        const f = await fixture(t);
        f.mode(mode);
        await assert.rejects(f.replace(), { code: 'REBUILD_FAMILY_PROFILE_APPLIED_UNVERIFIED',
            detail: `STEP:${step}`, remoteProfilePublished: true });
        assert.deepEqual(fs.readFileSync(f.path), f.after);
        assert.equal(f.calls().filter(line => line.startsWith('restart')).length, 1);
        if (mode === 'restart-fail') {
            f.mode('failed');
            assert.equal(await f.replace({ before: f.after, after: f.before, generation: stamp(f.path) }), true);
            assert.deepEqual(fs.readFileSync(f.path), f.before);
        }
    }
    for (const fault of ['drop', 'invalidReply']) {
        const f = await fixture(t);
        f.flags[fault] = true;
        await assert.rejects(f.replace(), unknown);
        assert.deepEqual(fs.readFileSync(f.path), f.after);
        await assert.rejects(f.replace({ before: f.after, after: f.before, generation: stamp(f.path) }), unknown);
        assert.equal(f.calls().filter(line => line.startsWith('restart')).length, 1);
    }
});
