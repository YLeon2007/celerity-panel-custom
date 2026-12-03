'use strict';

const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const { once } = require('node:events');
const { readFileSync, readlinkSync, statSync, writeFileSync } = require('node:fs');
const { createInterface } = require('node:readline');
const { setTimeout: sleep } = require('node:timers/promises');
const test = require('node:test');

// Fail before altering any canonical pathname if launched outside the fixture.
assert.equal(process.getuid(), 0);
assert.equal(process.cwd(), '/work');
assert.ok(process.env.C3_OBSERVER_PARENT_NETNS);
assert.notEqual(readlinkSync('/proc/self/ns/net'), process.env.C3_OBSERVER_PARENT_NETNS);
assert.deepEqual(readFileSync('/proc/net/dev', 'utf8').trimEnd().split('\n').slice(2).map(line => line.split(':')[0].trim()), ['lo']);
assert.match(readFileSync('/usr/bin/systemctl', 'utf8').slice(0, 100), /Strict process seam/);

const { geoFixture, expectedTailRoute, sha, token, refused } = require('../../src/services/tests/helpers/rebuildMainAuthorityGeoFixture');
const mainPath = '/usr/local/etc/xray/config.json';
const agentPath = '/etc/cc-agent/config.json';
const managerUnits = ['xray.service', 'cc-agent.service'];
const port = 62080;
const generation = s => [s.dev, s.ino, s.ctimeNs].map(String);
const unit = (pid, invocation, exe) => ({ ActiveState: 'active', SubState: 'running', MainPID: pid,
    InvocationID: invocation.repeat(32), Job: '', ExecStart: `{ path=${exe} ; argv[]=${exe} ; }`, NeedDaemonReload: 'no' });

async function child(t, file, args, input) {
    const proc = spawn(file, args, { stdio: ['pipe', 'pipe', 'inherit'] });
    const exited = once(proc, 'exit');
    const lines = createInterface({ input: proc.stdout });
    t.after(async () => {
        proc.kill();
        assert.deepEqual(await exited, [null, 'SIGTERM']);
        lines.close();
    });
    const ready = once(lines, 'line', { signal: AbortSignal.timeout(5000) });
    proc.stdin.end(input);
    assert.deepEqual(await ready, ['ready']);
    return proc.pid;
}

async function host(t, tail, agentConfig) {
    writeFileSync(mainPath, JSON.stringify(tail), { mode: 0o640, flag: 'wx' });
    writeFileSync(agentPath, agentConfig, { mode: 0o600, flag: 'wx' });
    writeFileSync('/work/manager.calls', '');
    writeFileSync('/work/run', 'import time\nprint("ready", flush=True)\ntime.sleep(90)\n');
    // /proc/stat's btime truncates to whole seconds. Leave a full second
    // between writing the agent config and starting the listener process.
    await sleep(1100);
    const xray = '/usr/local/bin/xray', agent = '/usr/local/bin/cc-agent';
    const xpid = await child(t, xray, ['run', '-c', mainPath]);
    const apid = await child(t, agent, [], `import socket, time\ns = socket.socket()\ns.bind(('0.0.0.0', ${port}))\ns.listen(1)\nprint('ready', flush=True)\ntime.sleep(90)\n`);
    writeFileSync('/work/units.json', JSON.stringify({ [managerUnits[0]]: unit(xpid, '1', xray),
        [managerUnits[1]]: unit(apid, '2', agent) }));
    return { xpid, apid };
}

function runObserver(command) {
    // Execute the command handed to the real transport seam verbatim,
    // including timeout, env -i, Python flags and shell quoting.
    const result = spawnSync('/bin/sh', ['-c', command], { encoding: 'utf8', timeout: 12000 });
    assert.ifError(result.error);
    assert.equal(result.signal, null);
    return { code: result.status, stdout: result.stdout, stderr: result.stderr };
}

function assertCalls(names) {
    assert.equal(readFileSync('/work/manager.calls', 'ascii'), names.map(name => `${name}\n`).join(''));
}

function checkObservation(result, f, pids) {
    assert.equal(result.code, 0, 'shipped observer process exit');
    assert.equal(result.stderr, '');
    assert.ok(!result.stdout.includes(token));
    const proof = JSON.parse(result.stdout), data = readFileSync(mainPath);
    const stat = statSync(mainPath, { bigint: true });
    assert.deepEqual(proof, {
        main: sha(data), metadata: [0o640, 0, Number(stat.gid)], generation: generation(stat),
        xray: [pids.xpid, '1'.repeat(32)], agent: [pids.apid, '2'.repeat(32),
            Number(readFileSync(`/proc/${pids.apid}/stat`, 'ascii').split(') ').at(-1).split(' ')[19])],
        agentConfig: generation(statSync(agentPath, { bigint: true })),
        token: sha(token), tls: false, flows: [[f.b.xray.inboundTag, '']],
    });
    const { metadata, generation: gen, xray } = proof;
    return { data: data.toString('base64'), metadata, generation: gen, xray };
}

function agentConfig(f) {
    return JSON.stringify({ listen: `0.0.0.0:${port}`, token, inbounds: [{ tag: f.b.xray.inboundTag, flow: '' }] });
}

test('shipped MAIN observer and authority admit the shared Geo-RU tail with relayGeo=false', async t => {
    let pids, snap;
    const f = geoFixture({ observeTail(command) {
        const result = runObserver(command);
        snap = checkObservation(result, f, pids);
        return result;
    } });
    pids = await host(t, f.tail, agentConfig(f));
    const authority = await f.admit();
    await authority.openWindow(f.r._id, {});
    assert.deepEqual(f.opens.get(f.r._id).direct, f.direct);
    await authority.openWindow(f.b._id, {});
    assert.deepEqual(f.opens.get(f.b._id).routes, expectedTailRoute(f));
    assert.equal(await authority.verifySnapshot(f.b._id, 'before', snap), true);
    assertCalls([...managerUnits, ...managerUnits, ...managerUnits, ...managerUnits]);
    t.diagnostic('observer exit=0 twice; 8 manager calls; real procfs and PID-owned TCP listener; tail route=shared default');

    await t.test('duplicate systemctl property refuses before opening any window', async () => {
        writeFileSync('/work/manager.calls', '');
        writeFileSync('/work/duplicate-property', '');
        const duplicate = geoFixture({ observeTail(command) {
            const result = runObserver(command);
            assert.deepEqual(result, { code: 70, stdout: 'observe-xray-unit\n', stderr: '' });
            return result;
        } });
        await assert.rejects(duplicate.admit(), refused);
        assert.equal(duplicate.opens.size, 0);
        assertCalls([managerUnits[0]]);
    });
});
