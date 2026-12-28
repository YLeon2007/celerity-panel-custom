'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const assert = require('node:assert/strict');
const test = require('node:test');
const { spawnSync } = require('node:child_process');
const { setImmediate: tick } = require('node:timers/promises');
const { stockFixture, P, R, S, EAST, row, sha, tag } = require('./helpers/stockOrdinaryScoped');
const { deriveOrdinaryScopedStageImages } = require('../rebuildOrdinaryScopedStageImages');
const { planOrdinaryScopedActivation } = require('../rebuildOrdinaryScopedApply');
const { prepareOrdinaryScopedNativeAdmission: prepare } = require('../rebuildOrdinaryScopedNativeAdmission');
const { nativeDetailForError } = require('../rebuildOrdinaryScopedNativeDiagnostics');
const { createOrdinaryScopedReadBatch } = require('../rebuildOrdinaryScopedReadBatch');

process.env.NODE_ENV = 'production';
delete process.env.C3_REBUILD_CHAIN_APPLY;

function fixture() {
    const input = stockFixture(EAST, null, { edit({ nodes }) {
        nodes.forEach((node, index) => {
            node.xray.apiPort = 61000;
            node.xray.agentToken = `fixture-${index}`;
            node.machineId = `${index + 1}`.repeat(32).slice(0, 32);
            node.sshHostKeySha256 = 'f'.repeat(64);
        });
    } });
    // Match the native stock profile-generation wire.
    input.before.forEach((pin, index) => { pin.generation = `1:${index + 1}:3`; });
    input.current.forEach((pin, index) => { pin.generation = input.before[index].generation; });
    const images = deriveOrdinaryScopedStageImages(input);
    assert.ok(images);
    const plan = planOrdinaryScopedActivation(images.plannerInput);
    const transports = new Map(), peers = new Map(), states = new Map(), bindings = new Map();
    const hosts = new Map();
    for (const node of input.composition.nodes) {
        const id = node._id;
        const main = row(images.plannerInput.before, id).bytes;
        const generation = input.before.find(pin => pin.nodeId === id && pin.profile === 'main').generation.split(':');
        const nodeIndex = input.composition.nodes.indexOf(node);
        const agent = [100 + nodeIndex, 'a'.repeat(32), 900];
        const xray = [200 + nodeIndex, 'b'.repeat(32)];
        const managed = [node.xray.inboundTag, ...(node.xray.extraInbounds ?? []).map(extra => extra.inboundTag)].sort();
        const host = { agent, xray, generation, main, managed, connected: true, routing: true, rpc: true, observations: 0,
            agentConfig: { sha256: sha(`agent file ${id}`), generation: ['1', '2', '4'], metadata: [384, 0, 0] } };
        hosts.set(id, host);
        const transport = {
            mainConnectionIssue: () => host.connected ? undefined : 'closed',
            verifyMainConnection: async () => host.connected,
            openOrdinaryScopedMainWindow: () => assert.fail('readiness tried to open a window'),
            checkMainRoutingService: async () => host.routing,
            async observeMain(command) {
                if (command.includes('inboundusercount')) {
                    if (host.userObserver) return host.userObserver(command);
                    const config = JSON.parse(host.main);
                    const users = managed.map(inboundTag => {
                        const { clients, flow: defaultFlow = '' } = config.inbounds.find(inbound => inbound.tag === inboundTag).settings;
                        const rows = clients.map(({ email, id, level = 0, flow }) => [email, id, flow || defaultFlow, level]);
                        return [inboundTag, rows.sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)];
                    });
                    return { code: host.rpc ? 0 : 70, stderr: '', stdout: JSON.stringify({ roster: host.roster ?? sha(JSON.stringify(users)) }) };
                }
                assert.match(command, /agent-config-pin/);
                host.observations++;
                const fields = { main: sha(host.main), metadata: [420, 0, 0], generation: host.generation,
                    xray: host.xray, agent: host.agent, agentConfig: host.agentConfig.generation,
                    agentConfigPin: host.agentConfig, flows: managed.map(inboundTag => [inboundTag, '']),
                    token: sha(node.xray.agentToken), tls: true };
                const result = { code: 0, stderr: '', stdout: JSON.stringify(fields) };
                host.afterObserve?.();
                return result;
            },
        };
        transports.set(id, transport);
        const direct = input.nodes.find(entry => entry.id === id).direct ?? null;
        peers.set(id, { transport, direct });
        if (direct) {
            states.set(id, { node: id, rebuildMachineId: node.machineId, backupId: 'e'.repeat(32),
                clientCidr: '10.42.0.0/24', tproxyPort: 18000, fwmark: 20, routeTable: 120 });
            bindings.set(id, { binding: { nodeId: id, host: node.ip, machineId: node.machineId, sshHostKeySha256: node.sshHostKeySha256 } });
        }
    }
    const checks = {};
    const args = { ...input, images, plan, transports, peers, bindings, states,
        verify: async () => (await checks.verify?.()) ?? true,
        verifyOwner: async () => (await checks.verifyOwner?.()) ?? true, timeout: 1800000 };
    const identity = { scope: 'd3d0eb42-6ead-481a-8dea-41792ae32f1e', operationId: 'd3d0eb42-6ead-481a-8dea-41792ae32f1e',
        fenceId: 'e3d0eb42-6ead-481a-8dea-41792ae32f1e', planDigest: 'c'.repeat(64) };
    const resume = (step, direction = 'forward') => {
        const host = hosts.get(step.nodeId);
        const expected = direction === 'forward' ? step.afterSha256 : step.beforeSha256;
        host.main = ['before', 'prepared', 'switched', 'after'].map(phase => row(images.plannerInput[phase], step.nodeId).bytes)
            .find(bytes => sha(bytes) === expected);
        host.xray = [host.xray[0] + 100, sha(`xray ${host.xray}`).slice(0, 32)];
        host.agent = [host.agent[0] + 100, sha(`agent ${host.agent}`).slice(0, 32), host.agent[2] + 20];
        host.generation = ['1', String(Number(host.generation[1]) + 200), '4'];
        return [{ identity, phase: step.phase, nodeId: step.nodeId, stepId: step.id, direction },
            { data: host.main.toString('base64'), metadata: [420, 0, 0], generation: host.generation, xray: host.xray },
            transports.get(step.nodeId)];
    };
    return { args, hosts, resume, plan, checks };
}

const refused = { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED' };

test('readiness binds the same native epochs across fresh connections and prepares touched MAIN only', async () => {
    const f = fixture();
    const baseline = await prepare(fixture().args);
    f.args.readNodes = createOrdinaryScopedReadBatch(f.args.composition.nodes, f.args.transports, f.args.bindings);
    const a = await prepare(f.args);
    assert.equal(a.binding, baseline.binding);
    assert.match(a.binding, /^[a-f0-9]{64}$/);
    assert.deepEqual([...a.bootstraps.keys()].sort(), [P, R, S]);
    assert.deepEqual(a.bootstraps.get(P).managed, [tag, 'Direct-Extra', 'Other-Extra', 'main-0'].sort());
    assert.equal(a.bootstraps.get(P).direct, null);
    assert.deepEqual(a.bootstraps.get(R).direct, { nodeId: R, backupId: 'e'.repeat(32),
        network: { clientCidr: '10.42.0.0/24', tproxyPort: 18000, fwmark: 20, routeTable: 120 } });
    assert.ok(a.bootstraps.get(P).routes.length);
});

test('readiness joins independent node observations before returning the refusal', async () => {
    const f = fixture(), release = withResolversForTest(), entered = new Set();
    f.args.readNodes = createOrdinaryScopedReadBatch(f.args.composition.nodes, f.args.transports, f.args.bindings);
    for (const id of [P, R, S]) {
        const transport = f.args.transports.get(id), observe = transport.observeMain;
        transport.observeMain = async command => {
            entered.add(id);
            if (id === P) return { code: 70 };
            await release.promise;
            return observe(command);
        };
    }
    let settled = false;
    const rejected = assert.rejects(prepare(f.args), error => {
        assert.equal(nativeDetailForError(error).nodeId, P);
        return error.code === refused.code;
    }).finally(() => { settled = true; });
    try {
        await tick();
        assert.deepEqual(entered, new Set([P, R, S]));
        assert.equal(settled, false);
    } finally { release.resolve(); await rejected; }
});

test('missing native API, bad opening pin and a changed agent during readiness refuse', async () => {
    for (const mutate of [host => { host.routing = false; }, host => { host.rpc = false; },
        host => { host.roster = sha('different UUID at the same email'); },
        host => { host.generation = ['1', '7', '8']; },
        host => { host.afterObserve = () => { host.agent = [1, 'e'.repeat(32), 4]; }; }]) {
        const f = fixture();
        mutate(f.hosts.get(P));
        await assert.rejects(prepare(f.args), refused);
    }
});

test('a transient failure of the shared fence vetoes queued observations in the same batch', async () => {
    const f = fixture();
    f.args.readNodes = createOrdinaryScopedReadBatch(f.args.composition.nodes, f.args.transports, f.args.bindings);
    let calls = 0;
    f.checks.verify = () => ++calls !== 2;
    await assert.rejects(prepare(f.args), error => {
        assert.deepEqual(nativeDetailForError(error), { code: 'ADMISSION_SNAPSHOT', nodeId: P });
        return error.code === refused.code;
    });
    assert.equal(calls, 2);
    assert.ok([...f.hosts.values()].every(host => host.observations === 0));
});

test('the embedded users observer reports a fixed step on listener failure', async () => {
    const f = fixture();
    let observed;
    f.hosts.get(P).userObserver = command => {
        // Run the actual embedded source with a modeled procfs failure.
        const harness = `import json, os, shlex, sys
argv = shlex.split(json.load(sys.stdin))
def fail(*args):
    raise OSError('fixture-private-path')
os.readlink = fail
i = argv.index('-c')
sys.argv = ['observer', *argv[i + 2:]]
exec(compile(argv[i + 1], '<users-observer>', 'exec'), {})`;
        const reply = spawnSync('/usr/bin/python3', ['-IB', '-c', harness], {
            input: JSON.stringify(command), encoding: 'utf8', timeout: 3000,
        });
        assert.ifError(reply.error);
        observed = { code: reply.status, stdout: reply.stdout, stderr: reply.stderr };
        return observed;
    };
    await assert.rejects(prepare(f.args), refused);
    assert.deepEqual(observed, { code: 70, stdout: 'STEP:users-listener\n', stderr: '' });
});

test('users reply detail requires the exact known frame and exit status', async () => {
    for (const [overrides, expected] of [
        [{}, 'USERS_RPC_REPLY:users-listener'],
        [{ stdout: 'STEP:users-listener' }, 'USERS_RPC_REPLY'],
        [{ stdout: 'STEP:users-listener\r\n' }, 'USERS_RPC_REPLY'],
        [{ stdout: 'STEP:users-listener\nprivate-runtime-data\n' }, 'USERS_RPC_REPLY'],
        [{ stdout: 'STEP:users-private-runtime-data\n' }, 'USERS_RPC_REPLY'],
        [{ stderr: 'private-runtime-data' }, 'USERS_RPC_REPLY'],
        [{ code: 75 }, 'USERS_RPC_REPLY'],
        [{ code: 0 }, 'USERS_RPC_DECODE'],
    ]) {
        const f = fixture();
        f.hosts.get(P).userObserver = () => ({ code: 70, stdout: 'STEP:users-listener\n', stderr: '', ...overrides });
        await assert.rejects(prepare(f.args), error => {
            assert.equal(error.code, refused.code);
            assert.equal(error.message, refused.code);
            assert.deepEqual(nativeDetailForError(error), { code: expected, nodeId: P });
            assert.equal(error.cause, undefined);
            return true;
        });
    }
});

test('reconcile accepts exact native epochs on forward and reverse stages', async () => {
    const f = fixture(), admission = await prepare(f.args);
    for (const step of f.plan.steps) {
        const proof = await admission.verifyReconciled(...f.resume(step));
        assert.ok(Buffer.isBuffer(proof) && proof.length > 0 && proof.length < 8192);
        assert.equal(proof.includes('fixture-subscriber'), false);
    }
    for (const step of f.plan.steps.toReversed()) {
        assert.ok((await admission.verifyReconciled(...f.resume(step, 'rollback'))).length);
    }
});

test('reconcile rejects a foreign transport, stale agent, changed agent config, and drift after API read', async () => {
    const mutants = [({ argv }) => { argv[2] = {}; }, ({ host, prior }) => { host.agent = prior; },
        ({ host }) => { host.agentConfig = { ...host.agentConfig, sha256: '0'.repeat(64) }; },
        ({ host }) => { host.roster = sha('changed runtime-only user'); },
        ({ host }) => { host.afterObserve = () => { host.xray = [1, 'e'.repeat(32)]; }; },
        ({ argv }) => { argv[1].generation = ['1', '1', '1']; }];
    for (const mutate of mutants) {
        const f = fixture(), admission = await prepare(f.args), step = f.plan.steps[0], host = f.hosts.get(step.nodeId);
        const prior = host.agent, argv = f.resume(step);
        mutate({ argv, host, prior });
        await assert.rejects(admission.verifyReconciled(...argv), refused);
        argv[2] = f.args.transports.get(step.nodeId);
        await assert.rejects(admission.verifyReconciled(...argv), refused);
    }
});

test('reconcile preserves the failed check in each panel fence', async t => {
    for (const [fence, index] of [['before-observe', 1], ['after-serving', 2]]) {
        for (const [check, code] of [['verifyOwner', 'ADMISSION_OWNER'], ['verify', 'ADMISSION_SNAPSHOT'],
            ['verifyMainConnection', 'ADMISSION_CONNECTION'], ['mainConnectionIssue', 'ADMISSION_CONNECTION_ISSUE']]) {
            await t.test(`${fence} ${check}`, async () => {
                const f = fixture(), admission = await prepare(f.args), step = f.plan.steps[0];
                const argv = f.resume(step), host = f.hosts.get(step.nodeId), before = host.observations;
                const target = Object.hasOwn(argv[2], check) ? argv[2] : f.checks;
                const original = target[check];
                let calls = 0;
                target[check] = () => {
                    if (++calls === index) throw new Error('fixture-private fence payload');
                    return original?.();
                };
                await assert.rejects(admission.verifyReconciled(...argv), error => {
                    assert.equal(error.code, refused.code);
                    assert.equal(error.message, refused.code);
                    assert.deepEqual(nativeDetailForError(error), { code, nodeId: step.nodeId, fence });
                    return true;
                });
                assert.equal(calls, index);
                assert.equal(host.observations - before, index === 1 ? 0 : 2);
            });
        }
    }
});

test('a present chain flag refuses readiness before observing native state', async () => {
    const f = fixture();
    process.env.C3_REBUILD_CHAIN_APPLY = '0';
    try {
        await assert.rejects(prepare(f.args), refused);
        assert.ok([...f.hosts.values()].every(host => host.observations === 0));
    } finally { delete process.env.C3_REBUILD_CHAIN_APPLY; }
});
