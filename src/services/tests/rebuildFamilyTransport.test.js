'use strict';
const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs');
const { tmpdir } = require('node:os');
const { dirname, join } = require('node:path');
const { test } = require('node:test');
const { createTransport } = require('../rebuildTransport');
const { generateBridgeSystemdService, generateXraySystemdService } = require('../configGenerator');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/tests/helpers/rebuildComposerFixture');
const { planPathController } = require('../rebuildPathController');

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
import hashlib, json, os, select, shutil, signal, socket, subprocess, sys, time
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
if Path(sys.argv[0]).name == 'ss':
    assert args[0] == '-Hltn' and args[1].startswith('sport = :') and args[1][9:].isdigit()
    if mode == 'port-occupied':
        print('occupied')
    sys.exit(0)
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
        if mode == 'managed-native-core-drift':
            replacement = core.with_name('replacement')
            shutil.copy2(core, replacement)
            os.replace(replacement, core)
    else:
        if mode == 'managed-lost': sys.exit(1)
        marker.unlink()
        resumed = root / 'resumed'
        resumed.write_text(str(1 + (int(resumed.read_text()) if resumed.exists() else 0)))
        if mode == 'managed-resume-drift':
            recreate()
    sys.exit(0)
if args[0] == 'restart':
    assert args == ['restart', '--job-mode=fail', '--', unit]
    record('restart', name)
    if mode in ('restart-fail', 'managed-restart-fail'):
        sys.exit(1)
    (root / 'epoch').write_text(str(1 + int((root / 'epoch').read_text())))
    if mode == 'managed-native-restart':
        assert marker.exists()
        pid_file = root / 'native.pid'
        old_pid = int(pid_file.read_text())
        with os.fdopen(os.pidfd_open(old_pid), 'rb') as old:
            os.kill(old_pid, signal.SIGTERM)
            assert select.select([old], [], [], 4)[0]
        with (root / 'native.log').open('ab') as log:
            child = subprocess.Popen([str(core), 'run', '-config', str(path)], stdin=subprocess.DEVNULL,
                                     stdout=log, stderr=log, start_new_session=True)
        pid_file.write_text(str(child.pid))
        port = next(row['port'] for row in json.loads(path.read_bytes())['inbounds'] if row['tag'] == 'API_INBOUND')
        for _ in range(80):
            assert child.poll() is None
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=0.1):
                    break
            except ConnectionRefusedError:
                time.sleep(0.025)
        else:
            raise RuntimeError()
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
if mode in ('user-xray', 'user-root', 'user-other') and name == unit:
    props['User'] = {'user-xray': 'xray', 'user-root': 'root', 'user-other': 'www-data'}[mode]
if name in profiles:
    config = root / profiles[name][1:]
    native_pid = root / 'native.pid'
    if native_pid.exists():
        props['MainPID'] = native_pid.read_text().strip()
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
        resumed = root / 'resumed'
        props.update(ExecStart=f'{{ path={agent} ; argv[]={agent} ; ignore_errors=no ; pid=1 ; }}', User='',
                     InvocationID=str(1 + (int(resumed.read_text()) if resumed.exists() else 0)).zfill(32))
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
    put(join(root, '/usr/bin/ss'), script, 0o755);
    put(join(root, 'epoch'), '0');
    put(join(root, 'calls'), '');
    const mode = mode => put(join(root, 'control'), JSON.stringify({ unit: unitNames[profile], mode }));
    mode('');
    const events = [];
    const flags = { alive: true };
    const reply = (code, stdout, stderr) => ({ code, stdout, stderr });
    const exec = Object.assign(async (command, options, guard) => {
        if (command === '/usr/bin/head -c 34 /etc/machine-id') return reply(0, `${flags.machine ?? machineId}\n`, '');
        if (flags.controller) return flags.controller(command, options, guard, reply);
        if (command.includes('scoped-profile-open')) {
            assert.equal(guard, undefined);
            assert.ok(command.endsWith(` ${paths[profile]}`));
            const mapped = command.replace('st.st_uid == 0', `st.st_uid == ${process.getuid()}`)
                .slice(0, -paths[profile].length) + `'${path}'`;
            const proc = spawnSync('/bin/sh', ['-c', mapped], { encoding: 'utf8', timeout: 10000, env: {} });
            assert.ifError(proc.error);
            return reply(proc.status, proc.stdout, proc.stderr);
        }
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
        let mapped = command.replace('ROOT = "/"', () => `ROOT = ${fixtureRoot}`)
            .replace('OWNER = 0', `OWNER = ${process.getuid()}`);
        assert.equal(mapped.includes(`ROOT = ${fixtureRoot}`), true);
        if (flags.failHotInbounds || flags.denyPortalApi) {
            const point = 'def report_hot_failure():\n';
            assert.equal(mapped.split(point).length, 2);
            const veto = flags.denyPortalApi ? 'True' : 'verb == "adi"';
            mapped = mapped.replace(point, `stock_call = ReservePortalApi.call
def fail_adi(self, verb, *args, **kwargs):
    if ${veto}:
        (ROOT / "unexpected-api").touch()
        raise AssertionError()
    return stock_call(self, verb, *args, **kwargs)
ReservePortalApi.call = fail_adi

${point}`);
        }
        const proc = spawnSync('/bin/sh', ['-c', mapped], {
            input: flags.truncate ? options.stdin.subarray(0, -1) : options.stdin,
            encoding: 'utf8', timeout: flags.native ? 50000 : 10000, env: {},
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
    const replace = opts => transport.replaceFamilyProfile({ profile, before, after, generation: stamp(path), async verify() {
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
    // The official Xray installer runs the unit as its own xray account.
    f.mode('user-xray');
    assert.equal(await check(),true);
    for (const other of ['user-root', 'user-other']) {
        f.mode(other);
        assert.equal(await check(),false);
    }
    assert.equal(stamp(f.path),generation);
    assert.deepEqual(f.calls(),[]);
});

test('family inspection reports only the exact native refusal without changing its verdict', async t => {
    const f = await fixture(t, 'main');
    const details = [];
    const check = before => f.transport.inspectFamilyProfile({ profile: 'main', before,
        generation: stamp(f.path), onRefusal: step => details.push(step) });
    assert.equal(await check(f.before), true);
    assert.equal(await check(f.after), false);
    f.mode('failed');
    assert.equal(await check(f.before), false);
    f.mode('agent-active');
    assert.equal(await check(f.before), 'main-writer');
    f.flags.invalidReply = true;
    assert.equal(await check(f.before), false);
    assert.deepEqual(details, ['STEP:preimage', 'STEP:unit', 'STEP:main-writer']);
    assert.deepEqual(f.calls(), []);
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
        assert.equal(f.transport.pathController, undefined);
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

const id = n => n.toString(16).padStart(24, '0');

const bytes = config => Buffer.from(JSON.stringify(config) + '\n');
function reverseEditImage(profile, dual, port, sni = 'old.example', fingerprint = 'chrome') {
    const listener = profile === 'main';
    const kind = listener ? 'conn' : 'dial';
    const rows = (dual ? [6, 4] : [4]).map(family => {
        const prefix = family === 6 ? 'v6-' : '';
        const address = family === 6 ? '2001:db8::42' : '192.0.2.42';
        const auth = { id: family === 6 ? 'cdb250f4-1f22-40b8-b87d-c3d717d1ac33' : '129a0000-0000-4000-8000-000000000042',
            reverse: { tag: `${prefix}rebuild-rp-${listener ? 'egress' : 'ingress'}-00000042` } };
        return { tag: `${prefix}rebuild-rp-${kind}-00000042`, protocol: 'vless',
            ...(listener ? { listen: dual ? address : '0.0.0.0', port,
                settings: { clients: [auth], decryption: 'none' } }
                : { settings: { address, port, encryption: 'none', ...auth } }),
            streamSettings: { network: 'tcp', security: 'reality',
                ...(listener && family === 6 && { sockopt: { v6only: true } }),
                realitySettings: listener ? { serverNames: [sni], dest: 'old.example:443', privateKey: 'unchanged', shortIds: [''] }
                    : { serverName: sni, fingerprint, publicKey: 'unchanged', shortId: '' } } };
    });
    const peer = { tag: 'unrelated', listen: '127.0.0.1', port: 51483, protocol: 'dokodemo-door' };
    return { inbounds: [peer, ...(listener ? rows : [])], outbounds: listener ? [] : rows, routing: { rules: [{ outboundTag: 'block' }] } };
}

test('typed reverse TCP port and REALITY edits install and invert on the selected profiles', async t => {
    const linkEditId = id(0x42);
    for (const profile of ['main', 'bridge']) {
        const f = await fixture(t, profile);
        const neighbor = stamp(f.neighbor);
        for (const [dual, port, sni, fingerprint] of [[false, 51481], [true, 51481], [true, 51480, 'new.example', 'firefox']]) {
            const before = bytes(reverseEditImage(profile, dual, 51480));
            const after = bytes(reverseEditImage(profile, dual, port, sni, fingerprint));
            fs.writeFileSync(f.path, before);
            assert.equal(await f.replace({ linkEditId, before, after }), true);
            assert.deepEqual(fs.readFileSync(f.path), after);
            assert.equal(await f.replace({ linkEditId, before: after, after: before }), true);
            assert.deepEqual(fs.readFileSync(f.path), before);
        }
        assert.equal(stamp(f.neighbor), neighbor);
        assert.deepEqual(fs.readdirSync(dirname(f.path)), ['config.json']);
        assert.equal(f.calls().filter(line => line === `restart ${unitNames[profile]}`).length, 6);
    }
});

test('typed reverse link edit refuses ambiguous selectors and unrelated or unsafe mutations before staging', async t => {
    const f = await fixture(t);
    const linkEditId = id(0x42), old = reverseEditImage('main', true, 51480), before = bytes(old);
    fs.writeFileSync(f.path, before);
    const valid = reverseEditImage('main', true, 51481), after = bytes(valid);
    for (const scope of [{ linkEditId: `${linkEditId}\n` }, { linkEditId: null }, { linkEditId, pathLinkId: linkEditId }])
        await assert.rejects(f.replace({ ...scope, before, after }), { code: 'REBUILD_FAMILY_PROFILE_INVALID' });
    for (const scope of [{}, { pathLinkId: linkEditId }, { linkEditId: id(0x43) }])
        await assert.rejects(f.replace({ ...scope, before, after }), refused('family-delta'));
    for (const mutate of [
        cfg => { cfg.inbounds[1].port = 51480; },
        cfg => { cfg.inbounds[1].port = cfg.inbounds[2].port = 51483; },
        cfg => { cfg.inbounds[1].listen = '::'; },
        cfg => { cfg.inbounds[1].streamSettings.realitySettings.privateKey = 'new-key'; },
        cfg => { cfg.inbounds[1].settings.clients[0].id = '129a0000-0000-4000-8000-000000000043'; },
        cfg => { cfg.inbounds[0].port++; },
        cfg => { cfg.routing.rules[0].outboundTag = 'different'; },
        cfg => { cfg.inbounds.push(cfg.inbounds[1]); },
    ]) {
        const candidate = structuredClone(valid);
        mutate(candidate);
        await assert.rejects(f.replace({ linkEditId, before, after: bytes(candidate) }), refused('family-delta'));
    }
    await assert.rejects(f.replace({ linkEditId, before, after: bytes(reverseEditImage('main', true, 51480, 'new.example:443')) }),
        refused('family-delta'));
    f.mode('port-occupied');
    await assert.rejects(f.replace({ linkEditId, before, after }), refused('family-delta'));
    assert.deepEqual(f.calls(), []);
    assert.deepEqual(fs.readFileSync(f.path), before);
});

function composeToggle(pathLinkId, mode, ipVersion, pinned = false) {
    const [portal, relay, gateway, other] = ['portal', 'relay', 'bridge', 'bridge'].map((cascadeRole, i) => ({
        _id: id(i + 1), cascadeRole, type: 'xray', active: true, ip: `192.0.2.${i + 1}`,
        ipv6: `2001:db8::${i + 1}`, port: 18001 + i,
        xray: { inboundTag: `client-${i + 1}`, apiPort: 19001 + i, security: 'none' },
    }));
    portal.aclRules = ['reject(blocked.invalid)'];
    const link = (n, source, target, mode, extras = {}) => ({
        _id: id(n), portalNode: source._id, bridgeNode: target._id, mode, priority: n,
        active: true, tunnelPort: 17000 + n, tunnelUuid: `129a0000-0000-4000-8000-${id(n).slice(-12)}`,
        tunnelTransport: 'tcp', tunnelEncryption: 'none', ...extras,
    });
    const usersByNode = { [portal._id]: [{ xrayUuid: '129a0000-0000-4000-8000-000000000001', userId: 'synthetic' }] };
    if (pinned) portal.xray.extraInbounds = [{ port: 18100, inboundTag: 'pinned', security: 'none', relayExitNodeId: gateway._id }];
    const nodes = [portal, relay, gateway, other];
    const links = [link(101, portal, pinned ? relay : gateway, mode, { ipVersion }),
        link(102, relay, gateway, 'reverse', { priority: 2, dualStack: true }),
        link(103, relay, other, 'forward', { priority: 1 }),
        ...(pinned ? [link(104, portal, other, 'forward', { dualStack: true, priority: 104 })] : [])];
    const configs = dualStack => composeRebuildProfiles({ nodes, usersByNode, links: links.map(row => row._id === pathLinkId
        ? { ...row, dualStack } : row) });
    const old = configs(false), next = configs(true);
    return old.map(({ nodeId, profile, config }, i) => ({ nodeId, profile,
        before: Buffer.from(JSON.stringify(config) + '\n'), after: Buffer.from(JSON.stringify(next[i].config) + '\n') }))
        .filter(({ before, after }) => !before.equals(after));
}

function composeReserve(family, neighbor = false, detachedProbe = false, primaryDual = false, exitFamily = 6, shared = primaryDual) {
    const roles = primaryDual ? ['portal', 'relay', 'relay', 'bridge', 'relay', 'bridge'] : ['portal', 'relay', 'relay', 'bridge', 'portal'];
    const nodes = roles.map((cascadeRole, i) => ({
        _id: id(i + 1), cascadeRole, type: 'xray', active: true, ip: `192.0.2.${i + 1}`,
        ipv6: `2001:db8::${i + 1}`, port: 18001 + i,
        xray: { inboundTag: `client-${i + 1}`, apiPort: 19001 + i, security: 'none' },
    }));
    nodes[0].aclRules = ['reject(blocked.invalid)'];
    if (primaryDual) nodes[0].xray.extraInbounds = [{ port: 8443, inboundTag: 'pinned-gateway', security: 'none', relayExitNodeId: id(4) }];
    const link = (n, a, b, extra = {}) => ({ _id: id(n), portalNode: id(a), bridgeNode: id(b), active: true,
        mode: 'reverse', priority: n, tunnelPort: 17000 + n, tunnelTransport: 'tcp', tunnelEncryption: 'none',
        tunnelUuid: `129a0000-0000-4000-8000-${id(n).slice(-12)}`, ipVersion: family, ...extra });
    const [anchorLinkId, primaryExitLinkId, reserveIngressLinkId, reserveExitLinkId] = [11, 12, 13, 14].map(id);
    const branch = { nodeId: id(3), inboundLinkId: reserveIngressLinkId, outboundLinkId: reserveExitLinkId };
    const usersByNode = { [id(1)]: [{ xrayUuid: '129a0000-0000-4000-8000-123456789abc', userId: 'synthetic' }] };
    const primary = link(12, 2, 4, primaryDual ? { dualStack: true, ipVersion: exitFamily, returnDelaySec: 17 } : {});
    if (primaryDual) {
        primary.pathGroup = require('../rebuildPathGroup').pathGroupFor(primary);
        primary.rebuildAppliedPathGroup = require('../rebuildPathCutover').groupReceipt(primary);
    }
    const images = add => composeRebuildProfiles({ nodes, usersByNode, links: [
        link(11, 1, 2, add ? { rebuildRelayReserve: branch } : detachedProbe ? { rebuildRelayPrimaryProbe: primaryExitLinkId } : {}),
        primary,
        ...(shared ? [link(15, 1, 5, { geoRouting: { enabled: true, domains: ['domain:sibling.invalid'] } }), link(16, 5, 6)]
            : detachedProbe ? [] : [link(15, 5, 4)]),
        ...(neighbor ? [link(17, 1, 4, { dualStack: true })] : []),
        ...(add ? [link(13, 1, 3, { rebuildRelayReserveFor: anchorLinkId }),
            link(14, 3, 4, { rebuildRelayReserveFor: anchorLinkId, ...(primaryDual && { ipVersion: exitFamily }) })] : []),
    ] });
    const [old, next] = [images(false), images(true)];
    return [['portal', 1, 'main'], ['reserve', 3, 'main'], ['gateway', 4, 'bridge']].map(([role, n, profile]) => {
        const get = rows => Buffer.from(JSON.stringify(rows.find(row => row.nodeId === id(n) && row.profile === profile).config));
        return { profile, before: get(old), after: get(next), scope: { kind: 'relay-reserve', role, direction: 'add',
            anchorLinkId, primaryExitLinkId, reserveIngressLinkId, reserveExitLinkId, ...(primaryDual && { primaryDual: true }) } };
    });
}

function composeSimpleFork() {
    const { composeSimpleForkReserveProfiles } = require('../rebuildSimpleForkReserveProfiles');
    const nodes = ['portal', 'relay', 'relay', 'bridge', 'bridge'].map((cascadeRole, i) => ({
        _id: id(i + 1), cascadeRole, type: 'xray', active: true, ip: `10.77.0.${i + 1}`,
        port: 18001 + i, xray: { inboundTag: `client-${i + 1}`, apiPort: 19001 + i, security: 'none' },
    }));
    const link = (n, a, b, extra = {}) => ({
        _id: id(n), portalNode: id(a), bridgeNode: id(b), active: true, mode: 'reverse', priority: n,
        tunnelPort: 17000 + n, tunnelTransport: 'tcp', tunnelEncryption: 'none',
        tunnelUuid: `129a0000-0000-4000-8000-${id(n).slice(-12)}`, ...extra,
    });
    const primaryGeo = link(13, 2, 4, {
        geoRouting: { enabled: true, domains: ['full:geo.fixture.invalid'], geoip: ['198.51.100.42/32'] },
    });
    const stock = { nodes, links: [link(11, 1, 2), link(12, 2, 5), primaryGeo] };
    const reserveLinks = [link(14, 1, 3), link(15, 3, 5),
        link(16, 3, 4, { geoRouting: structuredClone(primaryGeo.geoRouting) })];
    const { profiles, previousProfiles, changes } = composeSimpleForkReserveProfiles({ stock, reserveLinks, probeTargets: {
        [id(4)]: { host: 'geo.fixture.invalid' }, [id(5)]: { host: 'default.fixture.invalid', address: '198.51.100.43' },
    } });
    const get = (rows, nodeId, profile) => Buffer.from(JSON.stringify(rows.find(row => row.nodeId === nodeId && row.profile === profile).config));
    return changes.map(({ nodeId, profile }) => ({ profile, before: get(previousProfiles, nodeId, profile), after: get(profiles, nodeId, profile), scope: {
        kind: 'simple-fork-reserve', role: nodeId === id(1) ? 'portal' : nodeId === id(3) ? 'reserve' : 'gateway', direction: 'add',
        anchorLinkId: id(11), primaryExitLinkId: id(12), primaryGeoExitLinkId: id(13), reserveIngressLinkId: id(14),
        reserveExitLinkId: id(15), geoOutboundLinkId: id(16), geoGatewayId: id(4), defaultGatewayId: id(5),
        ...(profile === 'bridge' && { gatewayId: nodeId }),
    } }));
}

test('stock simple fork receiver performs exact four-slot Add and inverse', async t => {
    const core = process.env.C3_TEST_NATIVE_SIMPLE_FORK_CORE;
    for (const image of composeSimpleFork()) {
        const f = await fixture(t, image.profile);
        fs.writeFileSync(f.path, image.before);
        if (core) {
            const localCore = join(f.root, '/usr/local/bin/xray');
            const assets = process.env.C3_TEST_NATIVE_RESERVE_ASSETS ?? dirname(core);
            fs.copyFileSync(core, localCore);
            for (const name of ['geoip.dat', 'geosite.dat']) fs.copyFileSync(join(assets, name), join(dirname(localCore), name));
            fs.chmodSync(localCore, 0o755);
            const candidate = join(f.root, 'exact-candidate.json');
            fs.writeFileSync(candidate, image.after);
            const syntax = spawnSync(localCore, ['run', '-test', '-config', candidate], { encoding: 'utf8', env: {}, timeout: 10000 });
            assert.ifError(syntax.error);
            assert.equal(syntax.status, 0, `${image.scope.role}: ${syntax.stdout}${syntax.stderr}`);
        }
        const neighbor = stamp(f.neighbor);
        const installed = await f.replace(image).catch(error => {
            throw new Error(`${image.scope.role}: ${error.code} ${error.detail ?? ''}`, { cause: error });
        });
        assert.equal(stamp(f.path), installed.generation);
        assert.deepEqual(fs.readFileSync(f.path), image.after);
        const removed = await f.replace({ ...image, before: image.after, after: image.before, scope: { ...image.scope, direction: 'remove' } });
        assert.equal(stamp(f.path), removed.generation);
        assert.deepEqual(fs.readFileSync(f.path), image.before);
        assert.equal(stamp(f.neighbor), neighbor);
        const restart = `restart ${unitNames[image.profile]}`;
        assert.deepEqual(f.calls().filter(line => line.startsWith('restart ')), [restart, restart]);
    }
});

test('stock simple fork refuses protected changes, wrong gateway ownership, and the managed NET marker', async t => {
    for (const image of composeSimpleFork()) {
        const f = await fixture(t, image.profile);
        fs.writeFileSync(f.path, image.before);
        const invalid = JSON.parse(image.after);
        if (image.scope.role === 'portal') invalid.inbounds.at(-1).settings.address = 'cross-path.fixture.invalid';
        if (image.scope.role === 'reserve') invalid.routing.rules.at(-1).outboundTag = 'block';
        if (image.scope.role === 'gateway') invalid.routing.rules.at(-2).ip[0] = 'geoip:us';
        const before = stamp(f.path);
        await assert.rejects(f.replace({ ...image, after: Buffer.from(JSON.stringify(invalid)) }), refused('family-delta'));
        const unowned = JSON.parse(image.after);
        unowned.log.loglevel = unowned.log.loglevel === 'error' ? 'info' : 'error';
        await assert.rejects(f.replace({ ...image, after: Buffer.from(JSON.stringify(unowned)) }), refused('family-delta'));
        if (image.scope.role === 'gateway') {
            const gatewayId = image.scope.gatewayId === image.scope.geoGatewayId ? image.scope.defaultGatewayId : image.scope.geoGatewayId;
            await assert.rejects(f.replace({ ...image, scope: { ...image.scope, gatewayId } }), refused('family-delta'));
        }
        await assert.rejects(f.replace({ ...image, scope: { ...image.scope, role: 'primary' } }), { code: 'REBUILD_FAMILY_PROFILE_INVALID' });
        await assert.rejects(f.replace({ ...image, scope: { ...image.scope, primaryDual: true } }), { code: 'REBUILD_FAMILY_PROFILE_INVALID' });
        fs.writeFileSync(join(f.root, directLock, 'celerity-rebuild-l2tp-network.service'), 'managed');
        await assert.rejects(f.replace(image), refused('host-lock'));
        assert.equal(stamp(f.path), before);
        assert.deepEqual(f.calls(), []);
    }
});

// Run in a fresh loopback-only namespace with 10.77.0.1/32 on lo.
if (process.env.C3_TEST_NATIVE_SIMPLE_FORK_HOT) test('stock simple fork keeps the native portal invocation during hot Add and Remove', async t => {
    const [portal, reserve] = composeSimpleFork();
    const f = await fixture(t, 'main');
    const core = join(f.root, 'usr/local/bin/xray');
    const source = process.env.C3_TEST_NATIVE_SIMPLE_FORK_CORE;
    const assets = process.env.C3_TEST_NATIVE_RESERVE_ASSETS ?? dirname(source);
    assert.equal(createHash('sha256').update(fs.readFileSync(source)).digest('hex'),
        'e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d');
    assert.deepEqual(Object.keys(require('node:os').networkInterfaces()), ['lo']);
    fs.copyFileSync(source, core);
    fs.chmodSync(core, 0o755);
    for (const name of ['geoip.dat', 'geosite.dat']) fs.copyFileSync(join(assets, name), join(dirname(core), name));
    f.flags.native = true;
    fs.writeFileSync(f.path, portal.before);
    const reservePath = join(f.root, 'exact-reserve-main.json');
    fs.writeFileSync(reservePath, reserve.after);
    const children = [];
    const boot = path => {
        const child = spawn(core, ['run', '-config', path], { stdio: ['ignore', 'pipe', 'pipe'], env: {} });
        const ended = once(child, 'close');
        let log = '';
        for (const stream of [child.stdout, child.stderr]) stream.on('data', chunk => { log = (log + chunk).slice(-8192); });
        children.push({ child, ended, log: () => log });
        return child;
    };
    try {
        const p = boot(f.path);
        fs.writeFileSync(join(f.root, 'native.pid'), String(p.pid));
        boot(reservePath);
        let ready = false;
        for (let round = 0; round < 30; round++) {
            const probe = spawnSync(core, ['api', 'lsrules', '-s=127.0.0.1:19001', '-t=1'], { timeout: 1500, env: {} });
            if (probe.status === 0) { ready = true; break; }
            await new Promise(resolve => setTimeout(resolve, 50));
        }
        assert.equal(ready, true, children.map(row => row.log()).join('\n'));
        const scope = { ...portal.scope, hotPortal: true };
        assert.equal(await f.transport.inspectFamilyProfile({ ...portal, generation: stamp(f.path), scope }), true);
        assert.deepEqual(await f.replace({ ...portal, scope }), { generation: stamp(f.path) });
        assert.deepEqual(fs.readFileSync(f.path), portal.after);
        let handoff = false;
        assert.deepEqual(await f.replace({ before: portal.after, after: portal.before, scope: { ...scope, direction: 'remove' },
            beforeDispatch() { handoff = true; } }), { generation: stamp(f.path) });
        assert.equal(handoff, true);
        assert.deepEqual(fs.readFileSync(f.path), portal.before);
        assert.equal(p.exitCode, null);
        assert.deepEqual(f.calls(), []);
    } finally {
        for (const { child } of children) if (child.exitCode === null && child.signalCode === null) child.kill();
        for (const { ended, log } of children) assert.deepEqual(await ended, [0, null], log());
    }
});

test('reserve readiness accepts the exact IPv4 or IPv6 primary peer and requires sibling registration', () => {
    const { reserveCarrier, reserveCarrierCommand } = require('../rebuildPinnedFamilyProbe');
    const stub = String.raw`
def generation(): return '1:2:3'
def process(): return ('fixture', 1)
def owned_sockets(root):
    def record(local, remote, state):
        return ['0:', local, remote, state, '', '', '', '', '', '10']
    yield record('0100007F:59D9', '00000000:0000', '0A')
    yield record('0100007F:426C', os.environ['REMOTE'] + ':426C', '01')
def printed_api(*args, **kwargs):
    return json.dumps({'outbounds': [{'tag': os.environ['TAG']}]})
subprocess.check_output = printed_api
sys.byteorder = 'little'
`;
    const source = reserveCarrier.replace('\ntry:\n    if ready():', `${stub}\ntry:\n    if ready():`);
    assert.notEqual(source, reserveCarrier);
    const run = (args, remote, tag = '') => spawnSync('python3', ['-I', '-B', '-c', source, ...args], {
        encoding: 'utf8', timeout: 3000, env: { REMOTE: remote, TAG: tag },
    });
    const dialer = { profile: 'bridge', direction: 'dialer', port: 17004, peer: '192.0.2.2', alternatePeer: '2001:db8::2', generation: '1:2:3' };
    assert.match(reserveCarrierCommand(dialer), /'2001:db8::2'$/);
    assert.throws(() => reserveCarrierCommand({ ...dialer, alternatePeer: '192.0.2.8' }), { code: 'REBUILD_INVALID_PROFILE' });
    const args = ['bridge', 'dialer', '17004', dialer.peer, '1:2:3', 'sample', '', '', '', dialer.alternatePeer];
    for (const remote of ['020200C0', 'B80D0120000000000000000002000000']) {
        const result = run(args, remote);
        assert.equal(result.stderr, '');
        assert.equal(result.status, 0);
        assert.equal(result.stdout, 'READY\n');
    }
    assert.equal(run(args, '030200C0').status, 70);
    const tag = 'rebuild-rp-egress-0000000f';
    const sibling = ['main', 'registration', '17004', '', '1:2:3', 'sample', '23001', tag, '', ''];
    assert.match(reserveCarrierCommand({profile:'main',direction:'registration',port:17004,generation:'1:2:3',apiPort:23001,reverseTag:tag}),
        /'registration'.*'rebuild-rp-egress-0000000f' '' ''$/);
    assert.equal(run(sibling, '020200C0', tag).stdout, 'READY\n');
    assert.equal(run(sibling, '020200C0', 'rebuild-rp-egress-0000000e').status, 70);
});

test('dedicated dual-primary reserve receiver replaces only the three authorized profiles and rejects drift', async t => {
    for (const [family, exitFamily] of [[4, 6], [6, 6], [6, 4]]) {
        for (const { profile, before, after, scope } of composeReserve(family, false, true, true, exitFamily, false)) {
            const f = await fixture(t, profile);
            fs.writeFileSync(f.path, before);
            const neighborGeneration = stamp(f.neighbor);
            const invalid = JSON.parse(after);
            if (scope.role === 'portal') {
                const attached = JSON.parse(after);
                assert.equal(attached.observatory, undefined);
                const group = attached.routing.balancers.find(row => row.tag === `rebuild-path-group-${scope.anchorLinkId}`);
                assert.deepEqual(group, {
                    tag: `rebuild-path-group-${scope.anchorLinkId}`,
                    selector: [`rebuild-rp-egress-${scope.anchorLinkId.slice(-8)}`],
                    strategy: { type: 'random' },
                });
            }
            if (scope.role === 'gateway') {
                invalid.outbounds.find(row => row.tag.startsWith('v6-rebuild-rp-dial-')).settings.port++;
            } else if (scope.role === 'portal') {
                invalid.inbounds.find(row => row.tag === 'pinned-gateway').settings.clients.pop();
            } else {
                invalid.inbounds.find(row => row.tag.startsWith('rebuild-rp-conn-')).listen = '0.0.0.0';
            }
            await assert.rejects(f.replace({ before, after: bytes(invalid, false), scope }), refused('family-delta'));
            assert.deepEqual(f.calls(), []);
            assert.deepEqual(await f.replace({ before, after, scope }), { generation: stamp(f.path) });
            assert.deepEqual(fs.readFileSync(f.path), after);
            const remove = { before: after, after: before, scope: { ...scope, direction: 'remove' } };
            if (scope.role === 'gateway') {
                const detached = JSON.parse(before);
                detached.routing.rules.find(row => row.ruleTag?.startsWith('rebuild-path-detached-sentinel-')).inboundTag.pop();
                await assert.rejects(f.replace({ ...remove, after: bytes(detached, false) }), refused('family-delta'));
            }
            assert.deepEqual(await f.replace(remove), { generation: stamp(f.path) });
            assert.deepEqual(fs.readFileSync(f.path), before);
            assert.equal(stamp(f.neighbor), neighborGeneration);
        }
    }
});

test('shared portal rejects an unknown core and requires an explicit activation mode', async t => {
    const [portal] = composeReserve(4, false, true, true);
    const f = await fixture(t, 'main');
    fs.writeFileSync(f.path, portal.before);
    const generation = stamp(f.path);
    for (const mode of ['hotPortal', 'restartPortal']) {
        const scope = { ...portal.scope, [mode]: true };
        const refusals = [];
        assert.equal(await f.transport.inspectFamilyProfile({ ...portal, scope, generation,
            onRefusal: detail => refusals.push(detail) }), false);
        assert.deepEqual(refusals, ['STEP:hot-portal-core']);
        await assert.rejects(f.replace({ ...portal, scope }), refused('hot-portal-core'));
    }
    await assert.rejects(f.replace(portal), refused('family-delta'));
    assert.equal(stamp(f.path), generation);
    assert.deepEqual(f.calls(), []);
});

test('restart portal selector accepts only an explicit true on a dual-primary portal', async t => {
    const [portal, reserve, gateway] = composeReserve(4, false, true, true);
    const f = await fixture(t, 'main');
    for (const scope of [{ ...portal.scope, restartPortal: false }, { ...portal.scope, restartPortal: 'true' },
        { ...portal.scope, restartPortal: true, hotPortal: true }, { ...portal.scope, restartPortal: true, primaryDual: false },
        { ...reserve.scope, restartPortal: true }, { ...gateway.scope, restartPortal: true }]) {
        await assert.rejects(f.replace({ ...portal, scope }), { code: 'REBUILD_FAMILY_PROFILE_INVALID' });
    }
    assert.deepEqual(f.events, []);
});

if (process.env.C3_TEST_NATIVE_RESTART_PORTAL_CORE) for (const restartFails of [false,true]) test(
    `old native shared portal restarts with exact inverse and fences uncertain publication (failure: ${restartFails})`, async t => {
    const [portal] = composeReserve(4, false, true, true);
    const f = await fixture(t, 'main');
    f.flags.native = true;
    f.flags.denyPortalApi = true;
    f.mode('managed-native-restart');
    fs.writeFileSync(f.path, portal.before);
    const neighbor = stamp(f.neighbor);
    const source = process.env.C3_TEST_NATIVE_RESTART_PORTAL_CORE;
    const assets = process.env.C3_TEST_NATIVE_RESERVE_ASSETS ?? dirname(source);
    const sha = '8255dd939c34cf966cc91517b6324dd3c8d0bcf49ffac8beca049a38c46845ed';
    assert.equal(createHash('sha256').update(fs.readFileSync(source)).digest('hex'), sha);
    const core = join(f.root, 'usr/local/bin/xray');
    fs.copyFileSync(source, core);
    fs.chmodSync(core, 0o755);
    for (const name of ['geoip.dat', 'geosite.dat']) fs.copyFileSync(join(assets, name), join(dirname(core), name));
    const pidFile = join(f.root, 'native.pid');
    const pid = () => Number(fs.readFileSync(pidFile, 'utf8'));
    const proc = spawn(core, ['run', '-config', f.path], { stdio: ['ignore', 'pipe', 'pipe'], env: {} });
    const ended = once(proc, 'close');
    let output = '';
    for (const stream of [proc.stdout, proc.stderr]) stream.on('data', chunk => { output = (output + chunk).slice(-8192); });
    fs.writeFileSync(pidFile, String(proc.pid));
    const apiPort = JSON.parse(portal.before).inbounds.find(row => row.tag === 'API_INBOUND').port;
    const hot = { ...portal.scope, hotPortal: true };
    const restart = { ...portal.scope, restartPortal: true };
    const inspect = (scope, before = portal.before, onRefusal) => f.transport.inspectFamilyProfile({ profile: 'main',
        before, generation: stamp(f.path), scope, onRefusal });
    try {
        for (let attempt = 0; attempt < 30; attempt++) {
            const probe = spawnSync(core, ['api', 'lsrules', `-s=127.0.0.1:${apiPort}`, '-t=1'], { timeout: 1500, env: {} });
            if (probe.status === 0) break;
            assert.equal(proc.exitCode, null, output);
            await new Promise(resolve => setTimeout(resolve, 50));
        }
        const generation = stamp(f.path);
        assert.equal(await inspect(hot), 'restart-portal', output);
        assert.equal(await inspect(restart), true);
        assert.equal(await inspect(hot, Buffer.from('{}')), false);
        assert.equal(await inspect({ ...hot, direction: 'remove' }), false);
        await assert.rejects(f.replace({ ...portal, scope: hot }), refused('hot-portal-core'));
        const invalid = JSON.parse(portal.after);
        invalid.routing.rules.find(row => row.domain?.includes('domain:sibling.invalid')).outboundTag = 'block';
        await assert.rejects(f.replace({ ...portal, after: Buffer.from(JSON.stringify(invalid)), scope: restart }), refused('family-delta'));
        assert.equal(stamp(f.path), generation);
        assert.deepEqual(f.calls(), []);

        const added = await f.replace({ ...portal, scope: restart });
        assert.deepEqual(added, { generation: stamp(f.path) });
        assert.notEqual(added.generation, generation);
        assert.deepEqual(await ended, [0, null], output);
        const addedPid = pid();
        assert.notEqual(addedPid, proc.pid);
        assert.equal(createHash('sha256').update(fs.readFileSync(`/proc/${addedPid}/exe`)).digest('hex'), sha);
        assert.deepEqual(fs.readFileSync(f.path), portal.after);
        const remove = { ...restart, direction: 'remove' };
        assert.equal(await inspect(remove, portal.after), true);
        const removed = await f.replace({ before: portal.after, after: portal.before, scope: remove });
        assert.deepEqual(removed, { generation: stamp(f.path) });
        assert.notEqual(removed.generation, added.generation);
        assert.notEqual(pid(), addedPid);
        assert.equal(createHash('sha256').update(fs.readFileSync(`/proc/${pid()}/exe`)).digest('hex'), sha);
        assert.deepEqual(fs.readFileSync(f.path), portal.before);
        assert.equal(stamp(f.neighbor), neighbor);
        const order = ['stop', 'restart', 'start'];
        assert.deepEqual(f.calls().map(line => line.split(' ')[0]), [...order, ...order]);
        assert.equal(fs.existsSync(join(f.root, 'unexpected-api')), false);

        if (restartFails) {
            const live = pid();
            f.mode('managed-restart-fail');
            await assert.rejects(f.replace({ ...portal, scope: restart }), {
                code: 'REBUILD_FAMILY_PROFILE_APPLIED_UNVERIFIED', detail: 'STEP:restart', remoteProfilePublished: true,
            });
            assert.deepEqual(f.calls().slice(2 * order.length).map(line => line.split(' ')[0]), ['stop', 'restart']);
            assert.ok(fs.existsSync(join(f.root, 'agent-stopped')));
            assert.equal(pid(), live);
            assert.deepEqual(fs.readFileSync(f.path), portal.after);
        } else {
            f.mode('managed-native-core-drift');
            await assert.rejects(f.replace({ ...portal, scope: restart }), refused('unit'));
            assert.equal(stamp(f.path), removed.generation);
            assert.deepEqual(f.calls().slice(2 * order.length).map(line => line.split(' ')[0]), ['stop', 'start']);
            assert.equal(await inspect(restart), false);
        }
    } finally {
        if (pid() !== proc.pid) process.kill(pid(), 'SIGTERM');
        if (proc.exitCode === null && proc.signalCode === null) proc.kill();
        await ended;
    }
});

// This regression is run in a disposable network namespace with pinned assets.
if (process.env.C3_TEST_NATIVE_RESERVE_CORE) test('hot reserve receiver keeps the native portal running across Add and Remove', async t => {
    const images = composeReserve(4, false, true, true);
    const portal = images.find(row => row.scope.role === 'portal');
    const reserve = images.find(row => row.scope.role === 'reserve');
    const f = await fixture(t, 'main');
    const scope = { ...portal.scope, hotPortal: true };
    f.flags.native = true;
    f.mode('managed');
    fs.writeFileSync(f.path, portal.before);
    const inspect = () => f.transport.inspectFamilyProfile({ profile: 'main', before: portal.before, generation: stamp(f.path), scope });
    assert.equal(await inspect(), false);
    assert.deepEqual(f.calls(), []);
    const source = process.env.C3_TEST_NATIVE_RESERVE_CORE;
    const assets = process.env.C3_TEST_NATIVE_RESERVE_ASSETS ?? dirname(source);
    assert.equal(createHash('sha256').update(fs.readFileSync(source)).digest('hex'),
        'e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d');
    const core = join(f.root, 'usr/local/bin/xray');
    fs.copyFileSync(source, core);
    for (const name of ['geoip.dat', 'geosite.dat']) fs.copyFileSync(join(assets, name), join(dirname(core), name));
    fs.chmodSync(core, 0o755);
    const apiPort = JSON.parse(portal.before).inbounds.find(row => row.tag === 'API_INBOUND').port;
    function boot(label, path) {
        const child = spawn(core, ['run', '-config', path], { stdio: ['ignore', 'pipe', 'pipe'], env: {} });
        let output = '';
        child.stdout.on('data', chunk => { output = (output + chunk).slice(-8192); });
        child.stderr.on('data', chunk => { output = (output + chunk).slice(-8192); });
        const ended = once(child, 'close');
        t.after(async () => {
            if (child.exitCode === null && child.signalCode === null) child.kill();
            assert.deepEqual(await ended, [0, null], `${label}: ${output}`);
        });
        return { child, output: () => output };
    }
    const p = boot('portal', f.path);
    fs.writeFileSync(join(f.root, 'native.pid'), String(p.child.pid));
    for (let round = 0; round < 30; round++) {
        const probe = spawnSync(core, ['api', 'lsrules', `-s=127.0.0.1:${apiPort}`, '-t=1'], { timeout: 1500, env: {} });
        if (probe.status === 0) break;
        assert.equal(p.child.exitCode, null, p.output());
        await new Promise(resolve => setTimeout(resolve, 50));
    }
    assert.equal(await inspect(), true, p.output());
    assert.equal(await f.transport.inspectFamilyProfile({ profile: 'main', before: portal.before, generation: stamp(f.path),
        scope: { ...portal.scope, restartPortal: true } }), false);
    await assert.rejects(f.replace({ ...portal, scope: { ...portal.scope, restartPortal: true } }), refused('hot-portal-core'));
    f.flags.denyPortalApi = true;
    assert.equal(await inspect(), false);
    f.flags.denyPortalApi = false;
    const dial = JSON.parse(reserve.after).outbounds.find(row => row.tag.startsWith('rebuild-rp-dial-'));
    dial.settings.address = '127.0.0.1';
    const dialPath = join(f.root, 'reserve-dial.json');
    fs.writeFileSync(dialPath, JSON.stringify({ log: { loglevel: 'warning' }, outbounds: [dial] }));
    boot('reserve dialer', dialPath);
    assert.deepEqual(await f.replace({ ...portal, scope }), { generation: stamp(f.path) });
    assert.deepEqual(fs.readFileSync(f.path), portal.after);
    assert.deepEqual(await f.replace({ before: portal.after, after: portal.before, scope: { ...scope, direction: 'remove' } }),
        { generation: stamp(f.path) });
    assert.deepEqual(fs.readFileSync(f.path), portal.before);
    assert.equal(await inspect(), true, p.output());
    assert.equal(f.calls().filter(line => line === 'restart xray.service').length, 0);
    assert.equal(p.child.exitCode, null, p.output());
    const originalCalls = f.calls().length;
    f.flags.failHotInbounds = true;
    await assert.rejects(f.replace({ ...portal, scope }), { ...unknown, detail: 'STEP:hot-inbounds' });
    assert.deepEqual(fs.readFileSync(f.path), portal.after);
    assert.deepEqual(f.calls().slice(originalCalls), ['stop cc-agent.service']);
    assert.equal(p.child.exitCode, null, p.output());
});

test('reserve Remove validates the detached probe and rejects a route placed after its policy', async t => {
    for (const { profile, before: detached, after: attached, scope } of composeReserve(4, false, true)) {
        if (scope.role === 'reserve') continue;
        const f = await fixture(t, profile);
        if (profile === 'main') f.mode('managed');
        fs.writeFileSync(f.path, attached);
        const remove = { before: attached, scope: { ...scope, direction: 'remove' } };
        const invalid = JSON.parse(detached);
        const rules = invalid.routing.rules;
        rules.push(...rules.splice(profile === 'main' ? 1 : 0, 1));
        await assert.rejects(f.replace({ ...remove, after: bytes(invalid, false) }), refused('family-delta'));
        assert.deepEqual(fs.readFileSync(f.path), attached);
        assert.deepEqual(f.calls(), []);
        assert.deepEqual(await f.replace({ ...remove, after: detached }), { generation: stamp(f.path) });
        assert.deepEqual(fs.readFileSync(f.path), detached);
        assert.deepEqual(await f.replace({ before: detached, after: attached, scope }), { generation: stamp(f.path) });
    }
});

test('both primary links can use the stock dual-stack cutover after reserve removal', async t => {
    const { groupReceipt, pathPredecessor } = require('../rebuildPathCutover');
    const [portal, relay, gateway] = ['portal', 'relay', 'bridge'].map((cascadeRole, i) => ({
        _id: id(i + 1), cascadeRole, type: 'xray', active: true, ip: `192.0.2.${i + 1}`,
        ipv6: `2001:db8::${i + 1}`, port: 18001 + i,
        xray: { inboundTag: `client-${i + 1}`, apiPort: 19001 + i, security: 'none' },
    }));
    const link = (n, a, b) => {
        const row = { _id: id(n), portalNode: a._id, bridgeNode: b._id, active: true,
            mode: 'reverse', priority: n, tunnelPort: 17000 + n, tunnelTransport: 'tcp', tunnelEncryption: 'none',
            tunnelUuid: `129a0000-0000-4000-8000-${id(n).slice(-12)}`, ipVersion: 4, rebuildApplyEpoch: 'a'.repeat(32) };
        row.rebuildApplied = require('../rebuildAppliedLink').appliedLink(row);
        return row;
    };
    const exit = link(12, relay, gateway);
    // The detached primary and newly enabled IPv6 probes hash to the same port.
    const anchor = { ...link(11, portal, relay), _id: '6789abcde012345678000fe4', rebuildRelayPrimaryProbe: exit._id };
    const nodes = [portal, relay, gateway];
    const before = composeRebuildProfiles({ nodes, links: [anchor, exit] });
    const detachedTag = `rebuild-path-probe-${anchor._id}-primary`;
    const detachedPort = profiles => profiles.find(row => row.nodeId === portal._id && row.profile === 'main')
        .config.inbounds.find(row => row.tag === detachedTag).port;
    assert.equal(detachedPort(before), 25974);
    for (const edited of [anchor, exit]) {
        const desired = { ...edited, dualStack: true, returnDelaySec: 10 };
        desired.pathGroup = require('../rebuildPathGroup').pathGroupFor(desired);
        const links = [anchor, exit].map(row => row === edited ? desired : row);
        const after = composeRebuildProfiles({ nodes, links });
        assert.equal(detachedPort(after), detachedPort(before));
        const changed = before.filter((row, i) => JSON.stringify(row.config) !== JSON.stringify(after[i].config));
        assert.deepEqual(changed.map(row => row.nodeId).sort(), [edited.portalNode, edited.bridgeNode].sort());
        const plan = pathPredecessor({ composition: { nodes, links }, anchor: desired,
            links, preimages: before, candidates: after });
        assert.equal(plan.familyRestarts.length, 2);
        assert.deepEqual(plan.path.receipt, groupReceipt(desired));
        for (const row of changed) {
            const old = bytes(row.config), next = bytes(after.find(({ nodeId, profile }) => nodeId === row.nodeId && profile === row.profile).config);
            const f = await fixture(t, row.profile);
            fs.writeFileSync(f.path, old);
            assert.equal(await f.replace({ pathLinkId: edited._id, before: old, after: next }), true);
            assert.equal(await f.replace({ pathLinkId: edited._id, before: next, after: old }), true);
            assert.deepEqual(fs.readFileSync(f.path), old);
        }
    }
});

test('stock family receiver activates all three reserve roles and their exact inverses', async t => {
    for (const [family, neighbor] of [[4, false], [6, true]]) {
        for (const { profile, before, after, scope } of composeReserve(family, neighbor)) {
            const f = await fixture(t, profile);
            if (profile === 'main') f.mode('managed');
            fs.writeFileSync(f.path, before);
            const gen = stamp(f.path), neighborGen = stamp(f.neighbor);
            const added = await f.replace({ before, after, scope });
            assert.deepEqual(added, { generation: stamp(f.path) }, scope.role);
            assert.notEqual(stamp(f.path), gen);
            assert.equal(await f.transport.inspectFamilyProfile({ profile, before: after, generation: stamp(f.path) }), true);
            const sha = createHash('sha256').update(after).digest('hex');
            assert.deepEqual(await f.transport.readOrdinaryScopedProfile(profile, sha), after);
            const removed = await f.replace({ before: after, after: before, scope: { ...scope, direction: 'remove' } });
            assert.deepEqual(removed, { generation: stamp(f.path) });
            assert.notEqual(removed.generation, added.generation);
            assert.deepEqual(fs.readFileSync(f.path), before);
            assert.equal(stamp(f.neighbor), neighborGen);
            assert.deepEqual(f.calls().map(line => line.split(' ')[0]), profile === 'main'
                ? ['validate', 'stop', 'restart', 'start', 'validate', 'stop', 'restart', 'start']
                : ['validate', 'restart', 'validate', 'restart']);
        }
    }
});

test('confirmed portal Remove refuses before staging when its primary probe is not owned by Xray', async t => {
    const [{ profile, before, after, scope }] = composeReserve(4, false);
    assert.equal(scope.role, 'portal');
    const f = await fixture(t, profile);
    fs.writeFileSync(f.path, after);
    const generation = stamp(f.path);
    let checkedHandoff = false;
    await assert.rejects(f.replace({ before: after, after: before,
        scope: { ...scope, direction: 'remove' }, beforeDispatch: async () => { checkedHandoff = true; },
    }), refused('primary-probe'));
    assert.equal(checkedHandoff, true);
    assert.deepEqual(fs.readFileSync(f.path), after);
    assert.equal(stamp(f.path), generation);
    assert.deepEqual(f.calls(), []);
    assert.deepEqual(fs.readdirSync(dirname(f.path)).sort(), ['config.json']);
});

test('reserve selector and Python delta reject changes outside the generated branch', async t => {
    const [portal, reserve, gateway] = composeReserve(4, true);
    const f = await fixture(t);
    fs.writeFileSync(f.path, portal.before);
    for (const patch of [{ role: 'gateway' }, { bogus: 0 }, { anchorLinkId: portal.scope.reserveIngressLinkId },
        { reserveExitLinkId: `${portal.scope.reserveExitLinkId}\n` }, { direction: 'flip' }]) {
        await assert.rejects(f.replace({ ...portal, scope: { ...portal.scope, ...patch } }), { code: 'REBUILD_FAMILY_PROFILE_INVALID' });
    }
    await assert.rejects(f.replace({ ...portal, pathLinkId: portal.scope.anchorLinkId }), { code: 'REBUILD_FAMILY_PROFILE_INVALID' });
    assert.deepEqual(f.events, []);
    for (const [row, mutations] of [
        [portal, [
            cfg => cfg.inbounds.find(row => row.tag === 'client-1').settings.clients.pop(),
            cfg => { cfg.inbounds.find(row => row.tag.endsWith('-primary')).listen = '0.0.0.0'; },
            cfg => { cfg.inbounds.find(row => row.tag.endsWith('-primary')).port = cfg.inbounds[0].port; },
            cfg => { cfg.routing.rules.find(rule => rule.ruleTag === 'rebuild-policy-default').port = '1-65535'; },
            cfg => { cfg.routing.rules.find(rule => rule.ruleTag === 'rebuild-policy-default').inboundTag.push('API_INBOUND'); },
            cfg => { cfg.routing.rules.splice(1, 0, cfg.routing.rules.pop()); },
            cfg => { cfg.routing.balancers.at(-1).fallbackTag = 'block'; },
            cfg => cfg.observatory.subjectSelector.reverse(),
            cfg => { cfg.log = { access: cfg.log.access, loglevel: cfg.log.loglevel }; },
        ]],
        [reserve, [
            cfg => { cfg.outbounds.at(-1).settings.address = '127.0.0.1'; },
            cfg => cfg.outbounds.reverse(),
            cfg => { cfg.routing.rules.at(-2).inboundTag.push('client-3'); },
            cfg => { cfg.routing.rules.at(-1).outboundTag = cfg.routing.rules.at(-2).outboundTag; },
        ]],
        [gateway, [
            cfg => cfg.outbounds.unshift(cfg.outbounds.splice(2, 1)[0]),
            cfg => { cfg.routing.rules.find(rule => rule.ruleTag?.includes('reserve-sentinel-block')).inboundTag.pop(); },
            cfg => { delete cfg.routing.rules.find(rule => rule.ruleTag?.endsWith('0000000e')).ip; },
            cfg => { cfg.routing.rules.at(-2).outboundTag = 'freedom'; },
        ]],
    ]) {
        const host = row === portal ? f : await fixture(t, row.profile);
        fs.writeFileSync(host.path, row.before);
        for (const mutate of mutations) {
            const config = JSON.parse(row.after);
            mutate(config);
            await assert.rejects(host.replace({ ...row, after: Buffer.from(JSON.stringify(config)) }), refused('family-delta'));
        }
        await assert.rejects(host.replace({ ...row, scope: { ...row.scope, direction: 'remove' } }), refused('family-delta'));
        assert.deepEqual(fs.readFileSync(host.path), row.before);
        assert.deepEqual(host.calls(), []);
    }
    f.mode('port-occupied');
    await assert.rejects(f.replace(portal), refused('family-delta'));
    f.mode('agent-active');
    await assert.rejects(f.replace(portal), refused('main-writer'));
    assert.deepEqual(f.calls(), []);
});

test('composed forward and reverse dual profile deltas activate and revert with the stock writer drained', async t => {
    const pathLinkId = id(101);
    for (const [mode, family, pinned] of [['reverse', 4, false], ['forward', 6, false],
        ['reverse', 6, true], ['forward', 4, true]]) {
        const changes = composeToggle(pathLinkId, mode, family, pinned);
        assert.equal(changes.length, 2);
        if (pinned) assert.equal(JSON.parse(changes[0].after).routing.balancers.some(row =>
            row.tag.startsWith(`rebuild-path-group-${pathLinkId}-`)), true);
        for (const { profile, nodeId, before, after } of changes) {
            const f = await fixture(t, profile);
            fs.writeFileSync(f.path, before);
            const isPortal = nodeId === id(1);
            if (isPortal) f.mode('managed');
            assert.equal(await f.transport.inspectFamilyProfile({ profile, before, generation: stamp(f.path) }), true);
            assert.equal(await f.replace({ pathLinkId, before, after }), true);
            assert.deepEqual(fs.readFileSync(f.path), after);
            assert.equal(await f.replace({ pathLinkId, before: after, after: before }), true);
            assert.deepEqual(fs.readFileSync(f.path), before);
            if (isPortal) assert.deepEqual(f.calls().map(line => line.split(' ')[0]),
                ['validate', 'stop', 'restart', 'start', 'validate', 'stop', 'restart', 'start']);
            assert.deepEqual(fs.readdirSync(dirname(f.path)), ['config.json']);
        }
    }
});

test('path delta refuses an unscoped family edit and changes to peers, subscribers, or routing', async t => {
    const pathLinkId = id(101);
    const [{ before, after }] = composeToggle(pathLinkId, 'forward', 4, true);
    const f = await fixture(t);
    fs.writeFileSync(f.path, before);
    for (const invalid of [null, 101, pathLinkId + '\n', pathLinkId.slice(1)])
        await assert.rejects(f.replace({ pathLinkId: invalid, before, after }), { code: 'REBUILD_FAMILY_PROFILE_INVALID' });
    for (const scope of [undefined, id(104), id(999)])
        await assert.rejects(f.replace({ pathLinkId: scope, before, after }), refused('family-delta'));
    for (const mutate of [
        cfg => cfg.inbounds.find(row => row.tag === 'client-1').settings.clients.pop(),
        cfg => cfg.inbounds.find(row => row.tag.startsWith('rebuild-path-probe-')).listen = '0.0.0.0',
        cfg => cfg.outbounds.find(row => row.tag === 'v6-fwd-00000065').settings.vnext[0].users[0].id = '129a0000-0000-4000-8000-000000000003',
        cfg => cfg.outbounds.find(row => row.tag === 'fwd-00000065').settings.vnext[0].port++,
        cfg => cfg.routing.rules.find(row => row.ruleTag === 'rebuild-policy-default').domain = ['full:other.invalid'],
        cfg => cfg.routing.balancers.find(row => row.tag === `rebuild-path-group-${id(104)}`).fallbackTag = 'block',
        cfg => cfg.observatory.subjectSelector.reverse(),
    ]) {
        const candidate = JSON.parse(after);
        mutate(candidate);
        await assert.rejects(f.replace({ pathLinkId, before, after: Buffer.from(JSON.stringify(candidate)) }), refused('family-delta'));
    }
    assert.deepEqual(f.calls(), []);
    assert.deepEqual(fs.readFileSync(f.path), before);
});

test('dual MAIN distinguishes a final writer flush from a resume-time publication drift', async t => {
    const pathLinkId = id(101);
    const [{ before, after }] = composeToggle(pathLinkId, 'reverse', 4);
    for (const mode of ['managed-drift', 'managed-resume-drift']) {
        const f = await fixture(t);
        fs.writeFileSync(f.path, before);
        f.mode(mode);
        const published = mode === 'managed-resume-drift';
        await assert.rejects(f.replace({ pathLinkId, before, after }), published
            ? { code: 'REBUILD_FAMILY_PROFILE_APPLIED_UNVERIFIED', detail: 'STEP:readback', remoteProfilePublished: true }
            : refused('preimage'));
        assert.equal(fs.existsSync(join(f.root, 'resumed')), true);
        assert.deepEqual(fs.readFileSync(f.path), published ? after : before);
    }
});

test('pathController brackets status and guards change handoff on the same attested connection', async t => {
    let owner = true, verifyCalls = 0, dispatches = 0, frames = 0;
    const f = await fixture(t, 'main', { verifyMainBinding: () => owner }, false);
    const idString = id(101), bootId = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';
    const status = { activeFamily: null, lastSwitchAt: null, observedAt: null,
        paths: [{ family: 6, ok: null }, { family: 4, ok: null }], controller: 'stopped' };
    const controller = f.transport.pathController({ verify() { verifyCalls++; }, onDispatch() { dispatches++; } });
    let veto;
    f.flags.controller = async (command, { stdin, maxOutputBytes }, guard, reply) => {
        assert.match(command, /python3 -I -B -S -c /);
        assert.equal(maxOutputBytes, 65536);
        const frame = JSON.parse(stdin);
        assert.equal(frame.machineId, machineId);
        veto?.();
        if (guard) assert.equal(await guard(), true);
        frames++;
        if (frame.op === 'change') return reply(0, `${JSON.stringify({ ...frame.target, bootId })}\n`, '');
        assert.equal(frame.groupId, idString);
        return reply(0, `${JSON.stringify({ groupId: idString, status })}\n`, '');
    };
    await assert.rejects(controller.status(idString), { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED' });
    await f.transport.attest();
    assert.deepEqual(await f.transport.pathController().status(idString), status);
    assert.deepEqual(await controller.status(idString), status);
    assert.ok(verifyCalls >= 2);
    f.flags.machine = 'b'.repeat(32);
    await assert.rejects(controller.status(idString), { code: 'REBUILD_L2TP_MACHINE_ID_MISMATCH' });
    delete f.flags.machine;
    const plan = planPathController({ bootId, generation: null, config: null, running: false, enabled: false },
        { version: 1, apiPort: 19001, groups: [{ groupId: idString, balancerTag: 'test-balancer', returnDelaySec: 10,
            paths: [6, 4].map((family, priority) => ({ pathId: `v${family}`, family, tag: `tag-${family}`, priority, probePort: 20001 + priority })) }] });
    veto = () => { owner = false; };
    await assert.rejects(controller.apply(plan), { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED' });
    assert.equal(dispatches, 0);
    assert.equal(frames, 2);
    owner = true;
    veto = undefined;
    assert.equal((await controller.apply(plan)).action, 'install');
    assert.equal(dispatches, 1);
    await f.transport.close();
    await assert.rejects(controller.status(idString), { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED' });
    assert.equal(f.connects(), 1);
});
