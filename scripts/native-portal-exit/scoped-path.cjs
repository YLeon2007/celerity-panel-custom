'use strict';

// Only run in the disposable loopback netns documented in scoped-path.md.
const assert = require('node:assert/strict');
const { once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync, spawn } = require('node:child_process');
const { setTimeout: delay } = require('node:timers/promises');
const { stockFixture, EAST, THIRD, P, sha } = require('../../src/services/tests/helpers/stockOrdinaryScoped');
const { deriveOrdinaryScopedStageImages } = require('../../src/services/rebuildOrdinaryScopedStageImages');
const { planOrdinaryScopedPathObservations, createOrdinaryScopedPathObserver } = require('../../src/services/rebuildOrdinaryScopedPathProof');

const [xray, rpc, scratch] = process.argv.slice(2);
const run = (bin, argv, options = {}) => execFileSync(bin, argv, { encoding: 'utf8', timeout: 6000, ...options });
const ns = fs.readlinkSync('/proc/self/ns/net');
assert(process.env.C3_CUTOVER_PARENT_NETNS && ns !== process.env.C3_CUTOVER_PARENT_NETNS);
assert.deepEqual(JSON.parse(run('/usr/sbin/ip', ['-j', 'link', 'show'])).map(row => row.ifname), ['lo']);
for (const family of ['-4', '-6']) assert.deepEqual(JSON.parse(run('/usr/sbin/ip', ['-j', family, 'route', 'show', 'default'])), []);
const binaryHash = sha(fs.readFileSync(xray));
assert.equal(binaryHash, 'e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d');
assert.match(run(xray, ['version']), /^Xray 26\.11\.9 /);
const work = fs.mkdtempSync(path.join(scratch, 'scoped-path.'));
const phaseImage = { prepared: 'prepared', cutover: 'switched', final: 'after', restored: 'before' };

function field(tag, content) {
    assert(content.length < 128);
    return Buffer.concat([Buffer.from([tag << 3 | 2, content.length]), content]);
}
const geo = (label, ip, mask) => field(1, Buffer.concat([field(1, Buffer.from(label)),
    field(2, Buffer.concat([field(1, Buffer.from(ip)), Buffer.from([16, mask])]))]));
fs.writeFileSync(path.join(work, 'geoip.dat'), Buffer.concat([geo('PRIVATE', [127, 0, 0, 0], 8), geo('RU', [198, 51, 100, 0], 24)]));

function pin(file) {
    const st = fs.statSync(file, { bigint: true });
    return { sha256: sha(fs.readFileSync(file)), generation: `${st.dev}:${st.ino}:${st.ctimeNs}` };
}

function sockets(processes) {
    const owners = new Map();
    for (const [profile, { child }] of Object.entries(processes)) {
        for (const fd of fs.readdirSync(`/proc/${child.pid}/fd`)) {
            let name;
            try { name = fs.readlinkSync(`/proc/${child.pid}/fd/${fd}`); }
            catch (e) { if (e.code === 'ENOENT') continue; throw e; }
            const inode = /^socket:\[(\d+)\]$/.exec(name)?.[1];
            if (inode) {
                assert(!owners.has(inode) || owners.get(inode) === profile);
                owners.set(inode, profile);
            }
        }
    }
    return ['tcp', 'tcp6', 'udp', 'udp6'].flatMap(table => fs.readFileSync(`/proc/net/${table}`, 'ascii').trim().split('\n').slice(1)
        .map(line => line.trim().split(/\s+/)).filter(fields => table.startsWith('udp') || fields[3] === '0A')
        .map(fields => ({ port: Number.parseInt(fields[1].split(':')[1], 16), inode: fields[9],
            network: table.slice(0, 3), profile: owners.get(fields[9]) })));
}

async function main() {
    const input = stockFixture(EAST, THIRD, { first: 'reverse', middle: 'forward', edit({ nodes, links, followRelayStates }) {
        for (const [i, node] of nodes.entries()) node.ip = `127.0.0.${i + 1}`;
        for (const [i, state] of followRelayStates.entries()) state.tproxyPort += i;
        links[8].geoRouting.geoip = ['ru'];
    } });
    const images = deriveOrdinaryScopedStageImages(input).plannerInput;
    const geoIPs = { 'geoip:ru': '198.51.100.7' };
    const evidencePlan = planOrdinaryScopedPathObservations(images, { fallbackIP: '192.0.2.1', geoIPs });
    const active = new Map(), children = [], stops = [];
    const key = (id, profile) => `${id}:${profile}`;
    function processRuntime({ child, file }) {
        assert.equal(child.exitCode, null);
        const proc = `/proc/${child.pid}`;
        assert.equal(fs.readlinkSync(`${proc}/exe`), xray);
        assert.equal(fs.readlinkSync(`${proc}/ns/net`), ns);
        assert.deepEqual(fs.readFileSync(`${proc}/cmdline`, 'utf8').split('\0').slice(0, -1), [xray, 'run', '-config', file]);
        const stat = fs.readFileSync(`${proc}/stat`, 'ascii');
        const startTicks = stat.slice(stat.lastIndexOf(') ') + 2).split(' ')[19];
        return { pid: child.pid, startTicks, invocation: sha(`${child.pid}:${startTicks}`).slice(0, 32),
            executable: binaryHash, netns: ns.match(/\d+/)[0] };
    }
    async function stop(row) {
        if (!row) return;
        row.child.kill('SIGTERM');
        const [code, signal] = await row.exited;
        assert.deepEqual([code, signal], [0, null]);
        row.stopped = true;
        stops.push(code);
    }
    async function stage(name, wanted) {
        for (const { nodeId, profile, bytes } of images[name]) {
            const id = key(nodeId, profile), digest = sha(bytes), prior = active.get(id);
            if (prior?.digest === digest) continue;
            await stop(prior);
            const file = path.join(work, `${id}-${name}-${children.length}.json`);
            fs.writeFileSync(file, bytes, { mode: 0o600, flag: 'wx' });
            const child = spawn(xray, ['run', '-config', file], { env: { XRAY_LOCATION_ASSET: work }, stdio: ['ignore', 'pipe', 'pipe'] });
            const row = { child, file, digest, exited: once(child, 'exit'), diagnostic: '' };
            for (const pipe of [child.stdout, child.stderr]) pipe.on('data', data => {
                if (row.diagnostic.length < 4096) row.diagnostic += data.toString('utf8').slice(0, 4096 - row.diagnostic.length);
            });
            children.push(row);
            active.set(id, row);
        }
        const end = performance.now() + 3500;
        while (performance.now() < end) {
            if ([...active.values()].some(row => row.child.exitCode !== null)) break;
            if (wanted.hosts.every(({ nodeId, listeners }) => {
                const rows = sockets(Object.fromEntries(['main', 'bridge'].map(profile => [profile, active.get(key(nodeId, profile))])));
                return listeners.every(ln => !ln.present || rows.some(row => row.port === ln.port && row.network === ln.network && row.profile === ln.profile));
            })) return;
            await delay(30);
        }
        const failed = [...active.values()].find(row => row.child.exitCode !== null);
        throw new Error(`native stage readiness failed at ${name}${failed ? `: ${failed.diagnostic}` : ''}`);
    }
    const { planDigest } = evidencePlan;
    const make = plan => createOrdinaryScopedPathObserver({ plan, deadline: performance.now() + 26000,
        verify: async () => fs.readlinkSync('/proc/self/ns/net') === ns,
        async readHost(request) {
            const { nodeId } = request;
            const pair = Object.fromEntries(['main', 'bridge'].map(profile => [profile, active.get(key(nodeId, profile))]));
            const rows = sockets(pair);
            const listeners = request.checks.listeners.flatMap(ln => {
                const matches = rows.filter(row => row.port === ln.port && row.network === ln.network);
                assert.equal(matches.length, ln.present ? 1 : 0);
                if (!ln.present) return [];
                assert.equal(matches[0].profile, ln.profile);
                return [{ ...ln, inode: matches[0].inode }];
            });
            return { binding: request.binding, pins: { main: pin(pair.main.file), bridge: pin(pair.bridge.file) },
                main: processRuntime(pair.main), bridge: processRuntime(pair.bridge), listeners };
        },
        async testMain(request) {
            const row = active.get(key(request.nodeId, 'main'));
            const check = () => {
                assert.deepEqual(processRuntime(row), request.runtime);
                assert.deepEqual(pin(row.file), request.pins.main);
                const api = sockets({ main: row }).filter(ln => ln.port === request.checks.apiPort && ln.network === 'tcp');
                assert.equal(api.length, 1);
                assert.equal(api[0].profile, 'main');
            };
            check();
            const observed = JSON.parse(run(rpc, [String(request.checks.apiPort)], { input: JSON.stringify({
                contexts: request.checks.routes.map(route => route.context), tags: request.checks.named.map(row => row.tag),
            }), env: { C3_CUTOVER_PARENT_NETNS: process.env.C3_CUTOVER_PARENT_NETNS } }));
            check();
            return { binding: request.binding, ...observed };
        },
    });
    const identity = Object.freeze({ scope: '00800000-8000-4000-8000-000000000001', operationId: '00800000-8000-4000-8000-000000000001',
        fenceId: '00800000-8000-4000-8000-000000000002', planDigest });
    const observe = (observer, phase) => observer.observePath(phase, identity,
        Object.fromEntries([...active.entries()].map(([id, row]) => [id, pin(row.file)])));
    try {
        const forward = make(evidencePlan), inverse = make(evidencePlan);
        await stage('before', evidencePlan.restored);
        for (const [observer, phase] of [[inverse, 'prepared'], [inverse, 'cutover'], [inverse, 'restored'],
            [forward, 'prepared'], [forward, 'cutover'], [forward, 'final']]) {
            await stage(phaseImage[phase], evidencePlan[phase]);
            if (observer === inverse && phase === 'prepared') {
                const wrong = planOrdinaryScopedPathObservations(images, { fallbackIP: '198.51.100.8', geoIPs });
                await assert.rejects(observe(make(wrong), phase), /PATH_UNPROVED/);
                console.log('native sampled route rejected a GeoIP-hit fallback');
            }
            const receipt = await observe(observer, phase);
            assert.equal(receipt.activeExit, ['prepared', 'restored'].includes(phase) ? EAST : THIRD);
            assert(receipt.hosts.find(host => host.nodeId === P).checkedRoutes >= 6);
            console.log(`${phase}: ${receipt.hosts.length} host tuples, ${receipt.hosts.reduce((n, row) => n + row.checkedRoutes, 0)} native route RPCs`);
        }
    } finally {
        try { await Promise.all(children.filter(row => !row.stopped).map(stop)); }
        finally { fs.rmSync(work, { recursive: true }); }
    }
    assert.equal(stops.length, children.length);
    console.log(`${stops.length} original Xray children reaped with exit 0`);
}

main().catch(error => { console.error(error.stack); process.exitCode = 1; });
