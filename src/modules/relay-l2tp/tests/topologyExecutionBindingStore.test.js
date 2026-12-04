'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const modulePath = path.join(__dirname, '../repositories/topologyExecutionBindingStore.js');
const contract = fs.existsSync(modulePath) ? require(modulePath) : {};
const { PRODUCTION_TOPOLOGY_EXECUTION_CONTEXT: PROD } = require('../domain/topologyExecutionContext');

test('binding store requires exact canonical server context and scoped external authority', () => {
    assert.equal(typeof contract.TopologyExecutionBindingStore, 'function', 'durable binding store is missing');
    for (const executionContext of [undefined, { ...PROD, forged: true },
        { target: 'production', hostIdentity: 'test.infograd.online' },
        { target: 'test', hostIdentity: 'lm1.infograd.online' }]) {
        assert.throws(() => new contract.TopologyExecutionBindingStore({ executionContext }), /server-owned production context/);
    }
    assert.throws(() => new contract.TopologyExecutionBindingStore({ executionContext: PROD }), /external authority/);
    assert.throws(() => new contract.TopologyExecutionBindingStore({ executionContext: { target: 'test', hostIdentity: 'test.infograd.online' } }), /external authority/);
});

const fsp = require('node:fs/promises');
const net = require('node:net');
const { spawn } = require('node:child_process');
const { randomUUID, createHash } = require('node:crypto');
const mongoose = require('mongoose');
const { TopologyOperationRepository } = require('../repositories/topologyOperationRepository');
const { NodeOperationLockRepository } = require('../services/nodeOperationLockRepository');
const { freeze, bindingRecord } = require('./helpers/topologyV2Fixture');
let connection, child, directory, models;
const dbName = `binding_scratch_${randomUUID().replaceAll('-', '')}`;
const NODE = '507f1f77bcf86cd799439011';
const IDENTITY = freeze({ machineId: '1'.repeat(32), sshHostKeySha256: '2'.repeat(64) });
const ENDPOINT = freeze({ ip: '192.0.2.17', port: 22, username: 'synthetic' });
const OWNER_GENERATION = randomUUID();
const PREDECESSOR = randomUUID();
const BOOT = randomUUID();
const MAINTENANCE = randomUUID();
const content = '{"inbounds":[],"outbounds":[{"tag":"direct"}],"routing":{"rules":[]}}\n';
const hash = createHash('sha256').update(content).digest('hex');
const frozenNode = freeze({ node: NODE, nodeRef: 'portal', role: 'portal', targetProfile: 'xray-main',
    configPath: '/usr/local/etc/xray/config.json', serviceUnit: 'xray.service',
    serviceUnitPath: '/etc/systemd/system/xray.service', checks: [], candidateHash: hash,
    candidate: { mediaType: 'application/vnd.celerity.xray-topology-node+json;version=1',
        bytes: [...Buffer.from(content)], sha256: hash } });
async function until(work) {
    let error;
    for (let i = 0; i < 120; i++) {
        try { return await work(); } catch (e) { error = e; }
        await new Promise(resolve => setTimeout(resolve, 50));
    }
    throw error;
}
test.before(async () => {
    assert.ok(process.env.C3_MONGOD, 'C3_MONGOD must name an isolated local Mongo binary; no skipped proof');
    assert.ok(process.env.TMPDIR, 'scratch files require TMPDIR');
    directory = await fsp.mkdtemp(path.join(process.env.TMPDIR, 'c3-binding-db-'));
    const port = await new Promise(resolve => {
        const server = net.createServer();
        server.listen(0, '127.0.0.1', () => { const p = server.address().port; server.close(() => resolve(p)); });
    });
    child = spawn(process.env.C3_MONGOD, ['--dbpath', directory, '--port', String(port), '--bind_ip', '127.0.0.1',
        '--setParameter', 'enableTestCommands=1', '--replSet', 'bindingScratch', '--logpath', path.join(directory, 'mongo.log')], { stdio: 'ignore' });
    const uri = `mongodb://127.0.0.1:${port}/${dbName}?directConnection=true`;
    const client = new mongoose.mongo.MongoClient(uri, { serverSelectionTimeoutMS: 100 });
    try {
        await until(() => client.connect());
        await client.db('admin').command({ replSetInitiate: { _id: 'bindingScratch', members: [{ _id: 0, host: `127.0.0.1:${port}` }] } });
        await until(async () => assert.equal((await client.db('admin').command({ hello: 1 })).isWritablePrimary, true));
        assert.equal((await client.db('admin').admin().listDatabases()).databases.some(db => db.name === dbName), false);
    } finally { await client.close(); }
    connection = await mongoose.createConnection(uri.replace('?directConnection=true', '?replicaSet=bindingScratch'),
        { serverSelectionTimeoutMS: 1000, monitorCommands: true }).asPromise();
});
test.after(async () => {
    try {
        if (connection) {
            assert.match(dbName, /^binding_scratch_[a-f0-9]{32}$/);
            await connection.dropDatabase();
            assert.equal((await connection.getClient().db('admin').admin().listDatabases()).databases.some(db => db.name === dbName), false);
            await connection.close();
        }
    } finally {
        if (child && child.exitCode === null) {
            const exited = new Promise(resolve => child.once('exit', resolve)); child.kill('SIGTERM'); await exited;
        }
        if (directory) await fsp.rm(directory, { recursive: true, force: true });
    }
});
function evidence(challenge, changes = {}) {
    return { authority: 'external-execution-maintenance-v1', status: 'verified', challenge: structuredClone(challenge),
        proofId: randomUUID(), maintenanceId: MAINTENANCE, maintenance: 'held', allWriters: 'drained',
        bootstrapWriters: 'excluded', physicalIdentity: { ...IDENTITY }, owner: 'topology',
        // Fixed server fixture, NOT copied from the caller challenge or mutable DB.
        connectionAttestation: { authority: 'server-physical-ssh-endpoint-v1', endpoint: { ...ENDPOINT },
            physicalIdentity: { ...IDENTITY }, maintenanceId: MAINTENANCE, aliases: 'excluded',
            hostKeyDigest: 'raw-ssh-public-key-sha256', endpointReassignment: 'excluded' },
        predecessor: { generation: PREDECESSOR, bootId: BOOT, status: 'pre-enrolled' },
        oldBackend: { instanceId: 'simulated-old-prod', pid: 42, processStartTime: 'simulated-start',
            processTree: 'stopped', dispatch: 'disabled' }, ...changes };
}
const goodAuthority = async (challenge, work) => work(evidence(challenge));
const missingInstanceAuthority = async (challenge, work) => {
    const proof = evidence(challenge);
    delete proof.oldBackend.instanceId;
    return work(proof);
};
function newStore(authority = goodAuthority) {
    return new contract.TopologyExecutionBindingStore({ executionContext: PROD, withVerifiedAuthority: authority, ...models });
}

test('stock BRIDGE card and native preEnroll join the pinned Rebuild observer', async t => {
    const env = { PANEL_DOMAIN: PROD.hostIdentity, ACME_EMAIL: 'fixture@panel.invalid',
        ENCRYPTION_KEY: 'fixture-only-encryption-key-do-not-use', SESSION_SECRET: 'fixture-session' };
    const previous = Object.keys(env).map(k => [k, process.env[k]]);
    t.after(() => {
        for (const [k, v] of previous) {
            if (v === undefined) delete process.env[k];
            else process.env[k] = v;
        }
    });
    Object.assign(process.env, env);
    const { generateKeyPairSync } = require('node:crypto');
    const { once } = require('node:events');
    const { Server, utils } = require('ssh2');
    const { observeVerifiedBridgeBinding } = require('../../../services/rebuildBridgeBinding');
    const { makeLocks, withNodes } = require('../../../services/rebuildLocks');
    const cryptoService = require('../../../services/cryptoService');
    require('../../../services/sshPoolService').cleanupTimer.unref();

    const key = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ format: 'pem', type: 'pkcs1' });
    const identity = { machineId: IDENTITY.machineId,
        sshHostKeySha256: createHash('sha256').update(utils.parseKey(key).getPublicSSH()).digest('hex') };
    const commands = [], peers = new Set();
    let connections = 0;
    const ssh = new Server({ hostKeys: [key] }, client => {
        connections++;
        peers.add(client);
        client.on('error', () => {});
        client.once('close', () => peers.delete(client));
        client.on('authentication', ctx => {
            if (ctx.method === 'password' && ctx.username === 'fixture' && ctx.password === 'dummy-password') ctx.accept();
            else ctx.reject(['password']);
        });
        client.on('ready', () => client.on('session', session => session().on('exec', (accept, reject, { command }) => {
            commands.push(command);
            if (command !== '/usr/bin/head -c 34 /etc/machine-id') return reject();
            const channel = accept();
            channel.exit(0);
            channel.end(`${identity.machineId}\n`);
        })));
    });
    ssh.listen(0, '127.0.0.1');
    try {
        await once(ssh, 'listening');
        const endpoint = { ip: '127.0.0.1', port: ssh.address().port, username: 'fixture' };
        const { enrollment } = await setup(goodAuthority, { endpoint });
        await models.HyNode.updateOne({ _id: NODE }, { $set: { cascadeRole: 'bridge', 'ssh.password': cryptoService.encrypt('dummy-password') },
            $unset: { 'ssh.privateKey': '' } });
        await models.Owner.collection.updateOne({}, { $set: { profile: 'xray-bridge', nodeIdentity: identity } });
        const producer = newStore((challenge, work) => {
            const proof = evidence(challenge);
            return work({ ...proof, physicalIdentity: identity,
                connectionAttestation: { ...proof.connectionAttestation, endpoint, physicalIdentity: identity } });
        });
        await producer.preEnroll(freeze({ ...enrollment, targetProfile: 'xray-bridge', nodeIdentity: identity }));
        // The observer reads only the durable physical alias; it does not
        // borrow permission from the topology owner synthesized by setup().
        await models.Owner.collection.deleteMany({});
        const store = connection.collection('c3_rebuild_locks');
        const generation = await makeLocks(store).run(() => withNodes([NODE], () =>
            observeVerifiedBridgeBinding({ Node: models.HyNode, nodeId: NODE })));
        assert.match(generation.generation, /^[a-f0-9]{64}$/);
        assert.equal(connections, 1);
        assert.deepEqual(commands, Array(2).fill('/usr/bin/head -c 34 /etc/machine-id'));
        assert.equal(await store.countDocuments(), 0);
    } finally {
        for (const peer of peers) peer.end();
        await new Promise(resolve => ssh.close(resolve));
    }
});

async function assembled(store, { onResolved, onBootstrap, localRunner, onCommand, executionContext = PROD } = {}) {
    const { TopologyOperationExecutor } = require('../services/topologyOperationExecutor');
    const { TopologyNodeExecutionResolver } = require('../services/topologyNodeExecutionResolver');
    const { runnerRequest, v2Receipt } = require('./helpers/topologyV2Fixture');
    const events = [];
    const Node = models.HyNode;
    class LocalSSH {
        constructor(node, trustedConnection) {
            const { SIMULATED_TRUSTED_CONNECTION } = require('./helpers/topologyV2Fixture');
            assert.deepEqual(trustedConnection, SIMULATED_TRUSTED_CONNECTION);
            assert.deepEqual({ ip: node.ip, port: node.ssh.port, username: node.ssh.username },
                SIMULATED_TRUSTED_CONNECTION.expectedEndpoint);
            events.push('ssh-adapter');
        }
        async writeFile() { events.push('local-upload'); }
        async exec(command, options) {
            const request = runnerRequest(command);
            events.push(request);
            await onCommand?.(request);
            if (localRunner) return localRunner.execute(command, options);
            return { code: 0, stdout: `${JSON.stringify(v2Receipt(request, { bootId: BOOT }))}\n`, stderr: '' };
        }
    }
    class LocalBootstrapper { async ensureRunner() { events.push('local-bootstrap'); await onBootstrap?.(); } }
    const resolver = new TopologyNodeExecutionResolver({ ...executionContext, NodeSSH: LocalSSH,
        HyNode: { findById(id) { events.push('node-read'); return Node.findById(id); } } });
    // REAL durable connection reader. Only external physical/maintenance
    // attestation and the SSH adapter are simulated locally; no pin wrapper.
    const reader = store;
    const executor = new TopologyOperationExecutor({ ...executionContext, nodeExecutionResolver: {
        async resolve(request, trustedConnection) {
            const { SIMULATED_TRUSTED_CONNECTION } = require('./helpers/topologyV2Fixture');
            assert.deepEqual(trustedConnection, SIMULATED_TRUSTED_CONNECTION);
            assert.deepEqual(Object.keys(request).sort(), ['nodeId', 'role']);
            const ssh = await resolver.resolve(request, trustedConnection); await onResolved?.(); return ssh;
        },
    },
        RunnerBootstrapper: LocalBootstrapper, ...(reader ? { executionBindingReader: reader } : {}) });
    return { executor, events, Node };
}
async function setup(authority = goodAuthority, { publicOwner = false, nodes = [frozenNode], selected = {},
    endpoint = ENDPOINT, owner = 'worker-17', emptyOriginal = false, queued = false } = {}) {
    if (!models) {
        const bind = (name, location) => connection.model(name, require(location).schema);
        models = {
            Operation: bind('TopologyOperation', '../models/topologyOperationModel'),
            Lock: bind('NodeOperationLock', '../models/nodeOperationLockModel'),
            Owner: bind('TopologyConfigOwner', '../../../models/topologyConfigOwnerModel'),
            Enrollment: bind('TopologyExecutionEnrollment', '../models/topologyExecutionEnrollmentModel'),
            Binding: bind('TopologyExecutionBinding', '../models/topologyExecutionBindingModel'),
            HyNode: connection.model('BindingLocalNode', require('../../../models/hyNodeModel').schema),
        };
        await Promise.all(Object.values(models).map(model => model.init()));
    }
    // Administrative fixture cleanup uses raw collections; public immutable models refuse mutation.
    await Promise.all(Object.values(models).map(model => model.collection.deleteMany({})));
    await models.HyNode.create({ _id: NODE, ip: endpoint.ip, name: 'local-only', type: 'xray', active: true,
        cascadeRole: 'portal', ssh: { port: endpoint.port, username: endpoint.username,
            privateKey: 'synthetic-local-fixture-not-a-key' } });
    const operationId = new mongoose.Types.ObjectId().toString();
    const context = { operationId, topologyRevision: 17, priorDeployedRevision: 16, node: nodes[0],
        executionFence: freeze({ owner, attempt: 1, generation: randomUUID() }) };
    const repository = new TopologyOperationRepository({ model: models.Operation });
    await connection.transaction(async session => repository.createFrozen({ operationId, executionContext: PROD,
        idempotencyKey: `topology:production:revision-17:host-${PROD.hostIdentity}:${randomUUID()}`,
        topologyRevision: 17, priorDeployedRevision: 16, nodes, heldTopologyAdmission: true,
        admissionFingerprint: 'f'.repeat(64), ...selected, session }));
    if (!queued) {
        await repository.claim({ operationId, executionContext: PROD, owner, now: new Date(), leaseMs: 120000 });
        await new NodeOperationLockRepository({ model: models.Lock }).acquireLease({ node: NODE, operationId,
            owner, generation: context.executionFence.generation, leaseUntil: new Date(Date.now() + 120000) });
    }
    const originalSnapshot = { configSha256: emptyOriginal ? emptyHash() : '3'.repeat(64), unitSha256: '4'.repeat(64), serviceActive: 'active', serviceEnabled: 'enabled' };
    let ownerGeneration = OWNER_GENERATION;
    if (publicOwner) {
        // Receipt-contract regression uses the real native owner producer too.
        // Only external maintenance/readback is modeled; no owner authority seed.
        const { TopologyConfigTransfer } = require('../../../services/topologyConfigTransfer');
        const transfer = new TopologyConfigTransfer({ executionContext: PROD, TopologyConfigOwner: models.Owner,
            async withVerifiedMaintenance({ binding, proofRef }, work) {
                assert.equal(proofRef, 'SIMULATED-native-original');
                assert.equal(binding.node, NODE); assert.equal(binding.profile, 'xray-main');
                assert.deepEqual(binding.nodeIdentity, IDENTITY);
                await work({ status: 'verified', authority: 'external-maintenance-v1', binding: structuredClone(binding),
                    proofId: randomUUID(), maintenanceId: randomUUID(), maintenance: 'held', allWriters: 'drained',
                    oldBackend: { instanceId: 'simulated-old-prod', pid: 42, processStartTime: 'simulated-start',
                        processTree: 'stopped', dispatch: 'disabled' }, readback: { source: 'node-readback', ...originalSnapshot } });
            } });
        const classic = await transfer.initializeClassic({ node: NODE, profile: 'xray-main', nodeIdentity: IDENTITY });
        assert.equal(classic.owner, 'classic'); assert.equal(classic.adoptionReceipt, undefined);
        const adopted = await transfer.adopt({ node: NODE, profile: 'xray-main', generation: classic.generation,
            proofRef: 'SIMULATED-native-original' });
        assert.equal(adopted.owner, 'topology');
        assert.equal(adopted.adoptionReceipt.fromGeneration, classic.generation);
        assert.equal(adopted.adoptionReceipt.toGeneration, adopted.generation);
        assert.deepEqual(adopted.originalSnapshot, originalSnapshot);
        ownerGeneration = adopted.generation;
    } else await models.Owner.create({ executionContext: PROD, node: NODE, profile: 'xray-main', nodeIdentity: IDENTITY,
        owner: 'topology', generation: OWNER_GENERATION, originalSnapshot,
        adoptionReceipt: { proofId: randomUUID(), maintenanceId: randomUUID(), fromGeneration: randomUUID(),
            toGeneration: OWNER_GENERATION, oldBackendInstanceId: 'simulated-old-prod', oldPid: 42,
            oldProcessStartTime: 'simulated-start', verifiedAt: new Date() } });
    const { attemptId: _a, predecessorGeneration: _p, commandIds: _c, bootId: _b, maintenanceId: _m, ...expected } = bindingRecord(context, PROD.hostIdentity);
    const store = new contract.TopologyExecutionBindingStore({ executionContext: PROD, withVerifiedAuthority: authority, ...models });
    return { store, context, expected: freeze(expected), enrollment: freeze({ nodeId: NODE, targetProfile: 'xray-main',
        endpoint, nodeIdentity: IDENTITY, ownerGeneration, predecessorGeneration: PREDECESSOR, bootId: BOOT }) };
}

// Local replica set; only the physical reply is delayed. A heartbeat cannot
// resurrect an expired lease or accept a replacement lock generation.
for (const loseLock of [false, true]) test(`reservation survives slow physical return only with original fences: lost=${loseLock}`, async () => {
    const { TopologyOperationWorker: Worker } = require('../workers/topologyOperationWorker');
    const { NodeOperationLockService } = require('../services/nodeOperationLockService');
    const leaseMs = 1000;
    let delay = true, during = 0;
    const { store, expected, enrollment } = await setup(async (challenge, work) => {
        const result = await work(evidence(challenge));
        if (challenge.action === 'create' && delay) {
            delay = false;
            const getLease = async () => (await models.Operation.findById(expected.operationId).lean()).leaseUntil;
            const initial = await getLease();
            if (loseLock) await models.Lock.collection.updateOne({operationId:expected.operationId}, {$set:{generation:randomUUID()}});
            await new Promise(resolve => setTimeout(resolve, leaseMs + 500));
            during = (await getLease()) - initial;
        }
        return result;
    });
    await store.preEnroll(enrollment);
    const clock = { now: () => new Date() };
    const worker = Object.assign(Object.create(Worker.prototype), { operationRepository: new TopologyOperationRepository({model:models.Operation}),
        lockService: new NodeOperationLockService({repository:new NodeOperationLockRepository({model:models.Lock}),clock}),
        workerId:expected.owner, leaseMs, renewalIntervalMs:100, clock, timer:{setInterval,clearInterval} });
    const hb = worker.createLeaseHeartbeat(expected.operationId, [{node:expected.nodeId,generation:expected.generation}]);
    try {
        const reserve = () => worker.reserveWithHeartbeat(store, expected, hb);
        if (loseLock) await assert.rejects(reserve(), /lease|unconfirmed|unproven/i);
        else {
            const first = await reserve();
            assert.ok(during >= leaseMs, 'original operation lease continuously renewed while the reply was delayed');
            assert.deepEqual(await reserve(), first, 'same immutable command IDs on reread');
        }
        assert.equal(await models.Binding.countDocuments({operationId:expected.operationId}), 1);
        assert.equal((await models.Operation.findById(expected.operationId).lean()).heldTopologyAdmission, true);
    } finally { await hb.stop(); }
});

// Real public TEST enrollment/store/transfer on OWN scratch Mongo. Only physical
// capture/maintenance IO is modeled; no supplied owner or enrollment success.
async function zeroBusinessEnrollmentFixture() {
    await setup();
    await Promise.all(Object.values(models).map(model => model.collection.deleteMany({})));
    const State = connection.models.ZeroBusinessTopologyState
        ?? connection.model('ZeroBusinessTopologyState', require('../models/cascadeTopologyStateModel').schema);
    await State.deleteMany({});
    await State.create({ _id: 'singleton', revision: 0, deployedRevision: 0, remoteAdmissionCount: 0, topologyAdmissionCount: 0 });
    await models.HyNode.create({ _id: NODE, ip: ENDPOINT.ip, name: 'zero-business-local-only', type: 'xray', active: true,
        cascadeRole: 'portal', ssh: { port: ENDPOINT.port, username: ENDPOINT.username } });
    const TEST = require('../domain/topologyExecutionContext').TEST_TOPOLOGY_EXECUTION_CONTEXT;
    const entry = require('../../../../scripts/test-topology-owner');
    const env = { PANEL_DOMAIN: TEST.hostIdentity, L2TP_EXECUTION_ENABLED: 'true', L2TP_MIGRATIONS_ENABLED: 'true',
        TOPOLOGY_TEST_EXECUTION_ENABLED: 'true', TOPOLOGY_TEST_STARTUP_MODE: 'dedicated-runtime-v1' };
    let maintenanceId = randomUUID(), bootId = randomUUID(), stores = 0;
    const snapshot = { configSha256: '3'.repeat(64), unitSha256: '4'.repeat(64), serviceActive: 'inactive', serviceEnabled: 'disabled' };
    const lifecycle = { executionContext: TEST, run: work => work(), async withCapturedTestOwnerEnrollment(work) {
        return work({ nodes: [{ nodeId: NODE, targetProfile: 'xray-main', endpoint: ENDPOINT, nodeIdentity: IDENTITY,
            bootId, originalSnapshot: { proofRef: 'dedicated-' + maintenanceId, ...snapshot } }] }, async () => {});
    }, async withVerifiedMaintenance({ binding }, work) {
        return work({ authority: 'external-maintenance-v1', status: 'verified', binding, proofId: randomUUID(), maintenanceId,
            maintenance: 'held', allWriters: 'drained', oldBackend: { processTree: 'stopped', dispatch: 'disabled',
                instanceId: 'modeled-zero-business-old-process', pid: 42, processStartTime: '123' }, readback: { source: 'node-readback', ...snapshot } });
    } };
    const store = new contract.TopologyExecutionBindingStore({ executionContext: TEST, ...models, async withVerifiedAuthority(challenge, work) {
        stores++;
        const proof = evidence(challenge, { maintenanceId, predecessor: { generation: 'none', bootId,
            ...(challenge.action === 'enroll' ? { status: 'empty', protocolVersion: 2, journal: 'absent', legacyState: 'absent', writers: 'excluded' } : { status: 'pre-enrolled' }) } });
        proof.connectionAttestation.maintenanceId = maintenanceId;
        return work(proof);
    } });
    const stateModels = { CascadeTopologyState: State, TopologyConfigOwner: models.Owner,
        TopologyOperation: models.Operation, TopologyExecutionBinding: models.Binding, TopologyExecutionEnrollment: models.Enrollment,
        NodeOperationLock: models.Lock };
    for (const [name, file] of [['RemoteAdmission','remoteAdmissionModel'], ['TopologyCreateIntent','topologyCreateIntentModel']]) {
        stateModels[name] = connection.models[name] ?? connection.model(name, require('../models/' + file).schema);
    }
    const transfer = new (require('../../../services/topologyConfigTransfer').TopologyConfigTransfer)({ executionContext: TEST,
        TopologyConfigOwner: models.Owner, withVerifiedMaintenance: lifecycle.withVerifiedMaintenance });
    const enroll = resumeOnly => entry.enrollTestOwners({ env, lifecycle, store, TopologyConfigOwner: models.Owner,
        TopologyExecutionEnrollment: models.Enrollment, dedicatedModels: stateModels, resumeOnly });
    const first = await enroll(false);
    await transfer.handback({ node: NODE, profile: 'xray-main', generation: first.nodes[0].ownerGeneration, proofRef: 'dedicated-' + maintenanceId });
    return { enroll, transfer, stateModels, snapshot, stores: () => stores, nextEpoch() { maintenanceId = randomUUID(); bootId = randomUUID(); },
        nextBoot() { bootId = randomUUID(); }, inspect: () => entry.inspectTestOwnerHandback({ env, models: stateModels }),
        current: () => ({ maintenanceId, bootId }), handback: generation => transfer.handback({ node: NODE, profile: 'xray-main', generation, proofRef: 'dedicated-' + maintenanceId }) };
}
for (const resumeOnly of [false, true]) test(`dedicated TEST zero-business real enrollment → public handback → reentry/resume; retained alias: ${resumeOnly}`, async () => {
    const f = await zeroBusinessEnrollmentFixture();
    const alias = mongoose.mongo.BSON.serialize(await models.Enrollment.collection.findOne({ nodeId: NODE }));
    const previous = await models.Owner.findOne().lean(); f.nextEpoch();
    const result = await f.enroll(resumeOnly), node = result.nodes[0];
    const current = await models.Owner.findOne().select('+executionEnrollment').lean();
    assert.equal(result.status, 'enrolled'); assert.notEqual(node.ownerGeneration, previous.generation);
    assert.equal(current.adoptionReceipt.fromGeneration, previous.generation);
    assert.deepEqual(current.executionEnrollment.previousHandbackReceipt, previous.handbackReceipt);
    assert.equal(current.executionEnrollment.enrollment.bootId, f.current().bootId);
    assert.equal(current.executionEnrollment.enrollment.maintenanceId, f.current().maintenanceId);
    assert.equal((await f.enroll(true)).nodes[0].ownerGeneration, node.ownerGeneration, 'actual pristine resume uses current private epoch, not historical alias');
    f.nextBoot();
    assert.equal((await f.enroll(true)).nodes[0].runtimeBootId, f.current().bootId, 'same held epoch pristine boot resume must not rewrite permanent alias');
    const handbackPins = await f.inspect();
    assert.equal(handbackPins[0].ownerGeneration, node.ownerGeneration);
    assert.equal(handbackPins[0].proofRef, 'dedicated-' + f.current().maintenanceId);
    assert.equal((await f.handback(node.ownerGeneration)).owner, 'classic');
    assert.deepEqual(mongoose.mongo.BSON.serialize(await models.Enrollment.collection.findOne({ nodeId: NODE })), alias);
    assert.equal(await models.Enrollment.countDocuments(), 1);
    assert.equal(await models.Operation.countDocuments(), 0); assert.equal(await models.Binding.countDocuments(), 0);
});
for (const fault of ['settled-business', 'binding-business', 'operation-business', 'stale-owner', 'alias-epoch']) {
    test(`dedicated TEST zero-business reentry refuses ${fault} without adoption/history writes`, async () => {
        const f = await zeroBusinessEnrollmentFixture(); f.nextEpoch();
        if (fault === 'settled-business') await models.Owner.collection.updateOne({}, { $set: { lastSettledOperation: 'retained-business' } });
        if (fault === 'binding-business') await models.Binding.collection.insertOne({ nodeId: NODE, retained: true });
        if (fault === 'operation-business') await models.Operation.collection.insertOne({ nodes: [{ node: new mongoose.Types.ObjectId(NODE) }], retained: true });
        if (fault === 'stale-owner') await models.Owner.collection.updateOne({}, { $set: { generation: randomUUID() } });
        if (fault === 'alias-epoch') await models.Enrollment.collection.updateOne({}, { $set: { ownerGeneration: randomUUID() } });
        const before = await models.Owner.findOne().select('+executionEnrollment').lean(), calls = f.stores();
        const alias = mongoose.mongo.BSON.serialize(await models.Enrollment.collection.findOne({ nodeId: NODE }));
        const writes = [], record = event => { if (['insert','update','delete','commitTransaction'].includes(event.commandName)) writes.push(event.commandName); };
        connection.getClient().on('commandStarted', record);
        try { await assert.rejects(f.enroll(false), fault.endsWith('business') ? { code: 'TOPOLOGY_BUSINESS_REENTRY_BLOCKED' } : undefined); }
        finally { connection.getClient().off('commandStarted', record); }
        assert.deepEqual(writes, []); assert.equal(f.stores(), calls);
        assert.deepEqual(await models.Owner.findOne().select('+executionEnrollment').lean(), before);
        assert.deepEqual(mongoose.mongo.BSON.serialize(await models.Enrollment.collection.findOne({ nodeId: NODE })), alias);
    });
}

// Two fixed, independent LOCAL physical inventories; the requested endpoint or
// identity never supplies its own attestation. Persistence below is real Mongo.
const BRIDGE = '507f1f77bcf86cd799439012';
const BRIDGE_IDENTITY = freeze({ machineId: '5'.repeat(32), sshHostKeySha256: '6'.repeat(64) });
const BRIDGE_ENDPOINT = freeze({ ip: '192.0.2.18', port: 2222, username: 'bridge_fixture' });
const bridgeNode = freeze({ ...frozenNode, node: BRIDGE, nodeRef: 'bridge', role: 'bridge', targetProfile: 'xray-bridge',
    configPath: '/usr/local/etc/xray-bridge/config.json', serviceUnit: 'xray-bridge.service',
    serviceUnitPath: '/etc/systemd/system/xray-bridge.service' });
const emptyHash = () => createHash('sha256').update('{}\n').digest('hex');
async function pairedScopes(afterWork, { firstApply = false, portalNode = frozenNode, startup = false, queued = false } = {}) {
    const ep = startup ? {...ENDPOINT, username:'root'} : ENDPOINT,
        eb = startup ? {...BRIDGE_ENDPOINT, username:'root'} : BRIDGE_ENDPOINT;
    const held = new Set(), calls = [], inventory = new Map([
        [NODE, { endpoint: ep, identity: IDENTITY }],
        [BRIDGE, { endpoint: eb, identity: BRIDGE_IDENTITY }],
    ]);
    let revoked = false;
    const authority = async (challenge, work) => {
        const id = challenge.enrollment.nodeId, fixed = inventory.get(id);
        assert.ok(fixed, 'no authority for a foreign node');
        assert.equal(held.has(id), false, 'external authority is not reentrant per node');
        calls.push({ id, action: challenge.action }); held.add(id);
        const proof = evidence(challenge, { physicalIdentity: { ...fixed.identity } });
        if (firstApply) proof.predecessor = { generation: 'none', bootId: BOOT, ...(challenge.action === 'enroll'
            ? { status: 'empty', protocolVersion: 2, journal: 'absent', legacyState: 'absent', writers: 'excluded' }
            : { status: 'pre-enrolled' }) };
        proof.connectionAttestation.endpoint = { ...fixed.endpoint };
        proof.connectionAttestation.physicalIdentity = { ...fixed.identity };
        try {
            const result = await work(proof);
            await afterWork?.(challenge);
            return result;
        } finally { held.delete(id); }
    };
    const nodes = [portalNode, bridgeNode], linkId = '507f1f77bcf86cd799439013';
    const selected = !firstApply ? {} : { kind: 'link.apply', linkId, linkIds: [linkId], staged: false, admissionScope: 'selected',
        resourceNodeIds: [NODE, BRIDGE], baselineTopology: { nodes: [], links: [], groups: [] }, effectiveTopology: {
            nodes: nodes.map(n => ({ id: n.node, role: n.role, type: 'xray', active: true })), groups: [],
            links: [{ id: linkId, source: NODE, target: BRIDGE, mode: 'reverse', tunnelPort: 1443 }] } };
    const first = await setup(authority, { publicOwner: true, nodes, selected, endpoint:ep, emptyOriginal:startup, queued, ...(startup ? {owner:`panel-${process.pid}-topology`} : {}) });
    await models.HyNode.create({ _id: BRIDGE, ip: eb.ip, name: 'local-bridge', type: 'xray', active: true,
        cascadeRole: 'bridge', ssh: { port: eb.port, username: eb.username,
            privateKey: 'synthetic-local-fixture-not-a-key' } });
    const { TopologyConfigTransfer } = require('../../../services/topologyConfigTransfer');
    const originalSnapshot = { configSha256: startup ? emptyHash() : '7'.repeat(64), unitSha256: '8'.repeat(64), serviceActive: 'active', serviceEnabled: 'enabled' };
    const transfer = new TopologyConfigTransfer({ executionContext: PROD, TopologyConfigOwner: models.Owner,
        async withVerifiedMaintenance({ binding, proofRef }, work) {
            assert.equal(proofRef, 'SIMULATED-bridge-original');
            assert.equal(binding.node, BRIDGE); assert.equal(binding.profile, 'xray-bridge');
            assert.deepEqual(binding.nodeIdentity, BRIDGE_IDENTITY);
            return work({ status: 'verified', authority: 'external-maintenance-v1', binding: structuredClone(binding),
                proofId: randomUUID(), maintenanceId: randomUUID(), maintenance: 'held', allWriters: 'drained',
                oldBackend: { instanceId: 'simulated-old-bridge', pid: 43, processStartTime: 'simulated-bridge-start',
                    processTree: 'stopped', dispatch: 'disabled' }, readback: { source: 'node-readback', ...originalSnapshot } });
        } });
    const classic = await transfer.initializeClassic({ node: BRIDGE, profile: 'xray-bridge', nodeIdentity: BRIDGE_IDENTITY });
    const adopted = await transfer.adopt({ node: BRIDGE, profile: 'xray-bridge', generation: classic.generation,
        proofRef: 'SIMULATED-bridge-original' });
    const context = { ...first.context, node: bridgeNode,
        executionFence: freeze({ ...first.context.executionFence, generation: randomUUID() }) };
    if (!queued) await new NodeOperationLockRepository({ model: models.Lock }).acquireLease({ node: BRIDGE,
        operationId: context.operationId, owner: context.executionFence.owner, generation: context.executionFence.generation,
        leaseUntil: new Date(Date.now() + 120000) });
    const { attemptId: _a, predecessorGeneration: _p, commandIds: _c, bootId: _b, maintenanceId: _m, ...expected } = bindingRecord(context, PROD.hostIdentity);
    const second = { context, expected: freeze(expected), enrollment: freeze({ nodeId: BRIDGE, targetProfile: 'xray-bridge',
        endpoint: eb, nodeIdentity: BRIDGE_IDENTITY, ownerGeneration: adopted.generation,
        predecessorGeneration: PREDECESSOR, bootId: BOOT }) };
    const store = new contract.TopologyExecutionBindingStore({ executionContext: PROD, withVerifiedAuthority: authority,
        assertAuthorityHeld: async () => { assert.equal(revoked, false, 'external authority revoked'); assert.ok(held.size); }, ...models });
    for (const state of [first, second]) {
        await store.preEnroll(firstApply ? freeze({ ...state.enrollment, predecessorGeneration: 'none' }) : state.enrollment);
        if (!queued && (!firstApply || state === first)) state.binding = await store.createBinding(state.expected);
    }
    calls.length = 0;
    return { store, states: [first, second], held, calls, revoke: () => { revoked = true; } };
}

// This fixture deliberately has neither the two-guard takeover capability nor a
// finalizer. The positive is `cold startup matrix: bindings-1` below, using the
// real runtime, DB-clock expiry, a second PID, two close proofs and zero holds.
test('a scan with an advanced local clock but no takeover capability keeps a portal-only reservation', async () => {
    const { store, states: [p] } = await pairedScopes(undefined, { firstApply: true });
    const operationId = p.context.operationId;
    const repo = new TopologyOperationRepository({ model: models.Operation });
    const old = await models.Operation.findById(operationId).lean();
    assert.equal(old.kind, 'link.apply'); assert.equal(old.attempts, 1); assert.equal(old.status, 'preparing');
    assert.deepEqual(old.nodes.map(n => [n.state,n.backupId]), [['pending',''],['pending','']]);
    const originalBindings = await models.Binding.find({operationId}).lean();
    assert.deepEqual(originalBindings.map(b => [b.nodeId,b.predecessorGeneration]), [[NODE,'none']]);
    const locks = await models.Lock.find({operationId}).sort({node:1}).lean(); assert.equal(locks.length, 2); assert.ok(locks.every(l => l.remoteUncertain));
    const clock = { now: () => new Date(Math.max(+old.leaseUntil, ...locks.map(l => +l.leaseUntil)) + 1) };
    const { executor } = await assembled(store);
    const { NodeOperationLockService } = require('../services/nodeOperationLockService');
    const { TopologyOperationWorker } = require('../workers/topologyOperationWorker');
    const worker = new TopologyOperationWorker({ executionContext: PROD, operationRepository: repo,
        executor, finalizer: { finalizeSucceeded() { throw Error('requires independently proven settlement'); } },
        lockService: new NodeOperationLockService({repository:new NodeOperationLockRepository({model:models.Lock}),clock}),
        workerId: 'worker-after-restart', leaseMs: 120000, clock,
        bindingProvisioner: {executionContext:PROD, reserveBinding: e => store.createBinding(e)},
        bindingLifecycle: {executionContext:PROD, run: work => work(), async assertHeld() {} } });
    const outcomes = [];
    const recovery = require('../runtime/createTopologyOperationRecoveryLifecycle').createTopologyOperationRecoveryLifecycle({
        executionContext: PROD, env: { PANEL_DOMAIN:PROD.hostIdentity, L2TP_EXECUTION_ENABLED:'true',
            L2TP_MIGRATIONS_ENABLED:'true', TOPOLOGY_PRODUCTION_EXECUTION_ENABLED:'true' }, clock, operationModel:models.Operation,
        worker: { async run(id) { assert.equal(id,operationId); const result=await worker.run(id); outcomes.push(result);return result; } } });
    assert.equal(recovery.start().enabled, true); await recovery.stop();
    assert.equal(outcomes.length,1,'ordinary startup tick must actually inspect the partial operation');
    const after = await models.Operation.findById(operationId).lean();
    assert.equal(outcomes[0].claimed,false);
    assert.equal(after.heldTopologyAdmission,true);
    assert.deepEqual(after,old);
    assert.deepEqual(await models.Lock.find({operationId}).sort({node:1}).lean(),locks);
    assert.deepEqual(await models.Binding.find({operationId}).lean(),originalBindings);
});

// The first backend owns a normally admitted operation. SIGKILL follows an acknowledged
// product boundary. The second backend receives neither the id nor the former worker id.
const crashPoints = ['bindings-0','bindings-1','bindings-2','prepared-P','prepared-B',
    'committed-P','committed-B','verified','closing','closed-P','succeeded',
    'prepare-receipt-P','prepare-receipt-B','commit-receipt-P','commit-receipt-B',
    'users-restored','closed-B','proven','portal-takeover-kill','closing-takeover-kill','portal-recheck-takeover-kill','empty-to-portal-takeover-kill'];
const reservationControls=['first-connection-granted','full-reservation-takeover-kill','prepared-portal-takeover-kill','bridge-connection-granted'];
for (const cut of [...crashPoints,...reservationControls]) test(`${reservationControls.includes(cut)?'reservation control':'cold startup matrix'}: ${cut}`, {timeout:cut.endsWith('-takeover-kill')?430000:230000}, async t=>{
    const startup = true;
    const user = { xrayUuid: '550e8400-e29b-41d4-a716-446655440000', userId: 'local-fixture' };
    const port = await new Promise(resolve => {
        const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
    });
    const config = { api: { tag: 'API', services: ['HandlerService'] }, inbounds: [
        { tag: 'API_INBOUND', listen:'127.0.0.1', port, protocol:'dokodemo-door', settings:{address:'127.0.0.1'} },
        { tag: 'users', listen:'127.0.0.1', port:0, protocol:'vless', settings:{decryption:'none', clients:[]} }],
        outbounds:[{tag:'direct',protocol:'freedom'}], routing:{rules:[{type:'field', inboundTag:['API_INBOUND'],outboundTag:'API'}]} };
    const canonical = value => Array.isArray(value) ? value.map(canonical) : value && typeof value === 'object'
        ? Object.fromEntries(Object.keys(value).sort().map(k => [k,canonical(value[k])])) : value;
    const bytes = Buffer.from(JSON.stringify(canonical(config))+'\n'), sha256 = createHash('sha256').update(bytes).digest('hex');
    const portalNode = freeze({...frozenNode,candidateHash:sha256,candidate:{...frozenNode.candidate,bytes:[...bytes],sha256}});
    const {states}=await pairedScopes(undefined,{firstApply:true,portalNode,startup,queued:true});
    const operationId=states[0].context.operationId;
    const stateModel = startup ? 'CascadeTopologyState' : 'SettlementTopology';
    const Topology = connection.models[stateModel] || connection.model(stateModel, require('../models/cascadeTopologyStateModel').schema);
    await Topology.deleteMany({}); await Topology.create({_id:'singleton',revision:17,deployedRevision:16,remoteAdmissionCount:0,topologyAdmissionCount:1});
    // The admitted selection is fixture input; use real owner rows and the native closing CAS.
    const owners = await models.Owner.find({}).sort({node:1}).lean();
    const pins = owners.map(o => ({node:String(o.node),profile:o.profile,generation:o.generation}));
    await models.Operation.collection.updateOne({_id:new mongoose.Types.ObjectId(operationId)}, {$set:{selectedOwnerPins:pins}});
    let selected = { async verifySelected(op) { assert.deepEqual(op.selectedOwnerPins,pins); assert.deepEqual(op.resourceNodeIds,[NODE,BRIDGE]); } };
    const linkModel = startup ? 'CascadeLink' : 'ClosingLink';
    const Link = connection.models[linkModel] || connection.model(linkModel, require('../../../models/cascadeLinkModel').schema);
    const linkId = '507f1f77bcf86cd799439013';
    await Link.deleteMany({}); await Link.create({_id:linkId, name:'local',portalNode:NODE,bridgeNode:BRIDGE,tunnelUuid:randomUUID(),status:'pending'});
    if (startup) {
        // Build the pre-crash selection with the real admission reader, not fabricated pins.
        const snapshotReader={HyNode:models.HyNode,CascadeLink:Link,readDraft:async()=>({groups:[],installedRouteOwners:[]})};
        selected=new (require('../repositories/topologyDeploymentRepository').TopologyDeploymentRepository)({snapshotReader,CascadeTopologyState:Topology,
            TopologyOperation:models.Operation,TopologyConfigOwner:models.Owner,NodeOperationLock:models.Lock});
        const snapshot=await snapshotReader.readDraft(), data=await selected.readSelected({snapshot,scope:{kind:'link.apply',linkId},executionContext:PROD});
        const fields=Object.fromEntries(['baselineTopology','effectiveTopology','resourceNodeIds','selectedOwnerPins','desiredVersion','routeState'].map(k=>[k,data[k]]));
        const id={_id:new mongoose.Types.ObjectId(operationId)}, raw=await models.Operation.collection.findOne(id);
        fields.admissionFingerprint=require('../repositories/topologyOperationRepository').selectedAdmissionFingerprint({...raw,...fields});
        await models.Operation.collection.updateOne(id,{$set:fields});
    }
        const schemaModels = {...require('..').registerModels(),HyNode:require('../../../models/hyNodeModel'),CascadeLink:require('../../../models/cascadeLinkModel')};
        for (const M of Object.values(schemaModels)) {
            const local = connection.models[M.modelName] || connection.model(M.modelName,M.schema,M.collection.name);
            await local.init(); await local.createCollection(); await local.createIndexes();
        }
        const hy=connection.models.HyNode; await hy.deleteMany({}); await hy.collection.insertMany(await models.HyNode.collection.find().toArray());
        const users=connection.db.collection(require('../../../models/hyUserModel').collection.name);
        await users.deleteMany({userId:user.userId});await users.insertOne({...user,enabled:true,groups:[],nodes:[new mongoose.Types.ObjectId(NODE)]});
        const {config:replica}=await connection.getClient().db('admin').command({replSetGetConfig:1});
    const localNodes=[], sockets=[];
    try {
        const {fakeRunner}=require('./helpers/topologyTerminalFakeRunner');
        for(const s of states) {
            const n=s.expected.nodeId, f=fakeRunner(t,BOOT), root=f.root, gen=s.enrollment.ownerGeneration;
                const original=n===NODE?['3','4']:['7','8'];
                const pin={kind:'node',nodeId:n,targetProfile:s.enrollment.targetProfile,physical:{...s.enrollment.nodeIdentity,bootId:BOOT},endpoint:s.enrollment.endpoint,
                    privateKeyPath:'/etc/celerity/unused-local-fixture',maintenanceId:MAINTENANCE,policySha256:original[0].repeat(64),proofRef:'local-original',
                    acceptedOwner:{owner:'topology',generation:gen},originalScope:{epoch:randomUUID(),bundleSha256:original[1].repeat(64),ownerGeneration:gen},
                    originalSnapshot:{source:'node-readback',configSha256:emptyHash(),unitSha256:original[1].repeat(64),serviceActive:'active',serviceEnabled:'enabled'}};
            const socket=path.join(root,'guard.sock');
            const server=net.createServer(c=>c.resume()); await new Promise((ok,no)=>server.once('error',no).listen(socket,ok));sockets.push(server);
            f.put(s.context.node.configPath,'{}\n');f.put('usr/local/bin/celerity-topology-node-runner-v2',fs.readFileSync(path.join(__dirname,'../node-artifacts/topology/runner.sh')),0o750);
            if(n===BRIDGE) f.put('etc/systemd/system/xray-bridge.service',require('../../../services/configGenerator').generateBridgeSystemdService());
            localNodes.push({id:n,root,socket,pin,journal:path.join(root,'var/lib/celerity/topology/fences',pin.targetProfile,'journal.json'),configPath:path.join(root,s.context.node.configPath)});
        }
        // Run a private Xray at the selected loopback API port independently of mock systemd.
        const xcfg=path.join(localNodes[0].root,'api-fixture.json');fs.writeFileSync(xcfg,bytes);
        // Keep the scratch executable in place; never stage a second binary in the fake root.
        const localXray = path.join(localNodes[0].root, 'usr/local/bin/xray');
        fs.unlinkSync(localXray); // only the shell stub created by fakeRunner above
        fs.symlinkSync(fs.realpathSync(process.env.C3_XRAY), localXray);
        const xray=spawn(process.env.C3_XRAY,['run','-config',xcfg],{stdio:'ignore'});
        t.after(async()=>{if(xray.exitCode===null && !xray.signalCode){const end=new Promise(ok=>xray.once('exit',ok));xray.kill();await end;}});
        await until(()=>new Promise((ok,no)=>{const c=net.connect(port,'127.0.0.1');c.once('error',no);c.once('connect',()=>{c.destroy();ok();});}));
            const rootConfig={version:1,executionContext:PROD,mode:'runtime',host:{...localNodes[0].pin,kind:'host'},nodes:localNodes.map(n=>n.pin),
                admission:{serverContext:PROD,databaseName:dbName,maintenanceGeneration:randomUUID(),deployment:{setName:replica._id,replicaSetId:String(replica.settings.replicaSetId)},
                    manifestSha256:require('../services/productionAdmissionInitializer').REVIEWED_MANIFEST_SHA256}};
        async function boot(failpoint,fault) {
            const child=spawn(process.execPath,[path.join(__dirname,'helpers/topologyClosingRootStartup.js')],{cwd:directory,
                env:{TMPDIR:process.env.TMPDIR,PATH:process.env.PATH,NODE_ENV:'test',PANEL_DOMAIN:'test.invalid',ACME_EMAIL:'fixture@test.invalid',
                    SESSION_SECRET:'local-only-test',JWT_SECRET:'local-only-test',ENCRYPTION_KEY:'0'.repeat(32)},stdio:['pipe','pipe','pipe']});
            let out='';child.stdout.on('data',b=>{out+=b;});child.stderr.resume();
            const joined=new Promise((ok,no)=>{child.once('error',no);child.once('close',(code,signal)=>ok({code,signal}));});
            const timer=setTimeout(()=>child.kill('SIGKILL'),45000);
            child.stdin.end(JSON.stringify({uri:`mongodb://127.0.0.1:${connection.port}/${dbName}?replicaSet=bindingScratch`,
                config:rootConfig,nodes:localNodes,operationCollection:models.Operation.collection.name,cut:failpoint,fault}));
            let result;try{result=await joined;}finally{clearTimeout(timer);}
            const line=out.split('\n').find(l=>l.startsWith('CLOSING_ROOT '));const trace=line?JSON.parse(line.slice(13)):null;
            if(failpoint){assert.equal(result.signal,'SIGKILL',JSON.stringify(trace));assert.ok(out.split('\n').includes('CRASH_POINT '+failpoint));}
            else {assert.equal(result.code,0);assert.ok(trace);}
            const crashTrace=out.split('\n').find(l=>l.startsWith('CRASH_TRACE '));
            return {pid:child.pid,trace,commands:failpoint?JSON.parse(crashTrace.slice(12)):trace.runner};
        }
        const snapshot=async()=>({op:await models.Operation.findById(operationId).select('+reservationHandoff +closingHandoff').lean(),locks:await models.Lock.find({operationId}).select('+reservationHandoffId +closingHandoffId').sort({node:1}).lean(),
            bindings:await models.Binding.find({operationId}).sort({nodeId:1}).lean(),count:(await Topology.findById('singleton').lean()).topologyAdmissionCount});
        const rechecked=cut==='portal-recheck-takeover-kill', added=cut==='empty-to-portal-takeover-kill';
        const portalKill=cut==='portal-takeover-kill'||rechecked||added, closingKill=cut==='closing-takeover-kill';
        const fullKill=cut==='full-reservation-takeover-kill';
        const prepKill=cut==='prepared-portal-takeover-kill';
        const doubleKill=portalKill || closingKill || fullKill || prepKill, firstCut=added?'bindings-0':portalKill?'bindings-1':closingKill?'closing':fullKill?'bindings-2':prepKill?'prepared-P':cut;
        assert.equal((await snapshot()).op.status,'queued');const first=await boot(firstCut);const pre=await snapshot();
        assert.equal(pre.bindings.length,firstCut.startsWith('bindings-')?Number(firstCut.slice(-1)):2);
        assert.equal(pre.locks.length,cut==='succeeded'?0:2); assert.equal(pre.count,cut==='succeeded'?0:1);
        const receiptCut=/^(prepare|commit)-receipt-(P|B)$/.exec(cut);
        if(receiptCut){
            const [,cmd,role]=receiptCut,i=role==='P'?0:1,n=localNodes[i],b=pre.bindings.find(row=>row.nodeId===n.id);
            const journal=JSON.parse(fs.readFileSync(n.journal));const r=journal.generations[b.generation].commands[b.commandIds[cmd]];
            assert.equal(r.state,'completed');assert.equal(r.receipt.commandId,b.commandIds[cmd]);assert.equal(r.receipt.operationId,operationId);
            assert.equal(pre.op.nodes[i].state,cmd==='prepare'?'pending':'prepared');
            assert.equal(first.commands.filter(([id,c])=>id===n.id&&c===cmd).length,1);
        }
        const waitExpiry=async state=>{
            const dbNow=(await connection.db.admin().command({hello:1})).localTime;
            const due=Math.max(+state.op.leaseUntil,...state.locks.map(l=>+l.leaseUntil));
            assert.ok(due-Number(dbNow)<=121000);await new Promise(ok=>setTimeout(ok,Math.max(0,due-Number(dbNow))+25));
        };
        const assertConflictingReceiptRefused=async state=>{
            const bridge=localNodes[1], b=state.bindings.find(row=>row.nodeId===bridge.id);
            const original=fs.readFileSync(bridge.journal);
            const {trace}=await boot(undefined,{kind:'conflicting-runner-receipt',generation:b.generation,verify:b.commandIds.verify,other:randomUUID()});
            assert.equal(trace.receiptConflictObserved,true);assert.deepEqual(trace.runner,[]);assert.deepEqual(trace.transfers,[]);
            assert.deepEqual(await snapshot(),state);assert.deepEqual(fs.readFileSync(bridge.journal),original);
        };
        const assertUnexpectedPrepareRefused=async state=>{
            const b=state.bindings.find(row=>row.nodeId===BRIDGE), id=randomUUID();
            const identity=Object.fromEntries(['operationId','nodeId','candidateHash','backupId','targetProfile','executionContext','attemptId','generation','predecessorGeneration'].map(k=>[k,b[k]]));
            assert.notEqual(b.commandIds.prepare,id);
            const receipt=require('./helpers/topologyV2Fixture').v2Receipt({...identity,command:'prepare',commandId:id},{bootId:b.bootId});
            const view={version:2,executionContext:b.executionContext,nodeId:b.nodeId,bootId:b.bootId,head:b.generation,
                generations:{[b.generation]:{binding:identity,phase:'prepared',commands:{[id]:{command:'prepare',state:'completed',receipt}}}}};
            const {trace}=await boot(undefined,{kind:'unexpected-prepare',view});
            assert.deepEqual(trace.scanned,[[operationId]]);assert.equal(trace.receiptConflictObserved,true);
            assert.deepEqual(trace.runner,[]);assert.equal(trace.ssh,0);assert.deepEqual(trace.transfers,[]);
            assert.deepEqual(await snapshot(),state);for(const n of localNodes)assert.equal(fs.existsSync(n.journal),false);
        };
        const assertPortalReceiptConflictRefused=async state=>{
            const n=localNodes[0], b=state.bindings.find(row=>row.nodeId===n.id), original=fs.readFileSync(n.journal);
            assert.deepEqual(state.op.nodes.map(v=>v.state),['prepared','pending']);
            const {trace}=await boot(undefined,{kind:'prepared-portal-conflict',generation:b.generation,prepare:b.commandIds.prepare,other:randomUUID()});
            assert.deepEqual(trace.scanned,[[operationId]]);assert.equal(trace.receiptConflictObserved,true);
            assert.deepEqual(trace.runner,[]);assert.equal(trace.ssh,0);assert.deepEqual(trace.transfers,[]);assert.deepEqual(await snapshot(),state);
            assert.deepEqual(fs.readFileSync(n.journal),original);assert.equal(fs.existsSync(localNodes[1].journal),false);
        };
        if(cut!=='succeeded') {
            // Wait for the real DB clock, no fake expired lease and no recovery edits.
            await waitExpiry(pre);
            const bridge=localNodes[1], original=fs.readFileSync(bridge.configPath);
            if(cut==='closing')await assertConflictingReceiptRefused(pre);
            if(firstCut==='bindings-2')await assertUnexpectedPrepareRefused(pre);
            if(firstCut==='prepared-P')await assertPortalReceiptConflictRefused(pre);
            for(const fault of ['node','guard','drift']) {
                if(fault==='guard')fs.renameSync(bridge.socket,bridge.socket+'.held');
                if(fault==='drift')fs.appendFileSync(bridge.configPath,' ');
                try {const {trace}=await boot(undefined,fault);const blocked=await snapshot();
                    assert.deepEqual(trace.runner,[],fault);assert.deepEqual(blocked.locks,pre.locks,fault);assert.equal(blocked.count,1);
                    assert.deepEqual(blocked.bindings,pre.bindings);assert.equal(blocked.op.heldTopologyAdmission,true);
                    if(firstCut==='bindings-2'){assert.deepEqual(trace.transfers,[],fault);assert.equal(trace.ssh,0,fault);assert.deepEqual(blocked,pre,fault);}
                }finally{if(fault==='drift')fs.writeFileSync(bridge.configPath,original);if(fault==='guard')fs.renameSync(bridge.socket+'.held',bridge.socket);}
            }
        }
        let transferredBindings=[];
        if(doubleKill){
            const middle=await boot(fullKill||prepKill?'partial-takeover':rechecked||added?'bindings-1':portalKill?'partial-takeover':'closing-takeover');
            const transferred=await snapshot(), holder=`panel-${middle.pid}-topology`;
            if(portalKill)assert.deepEqual(first.commands,[]);
            assert.deepEqual(middle.commands,[]);
            assert.notEqual(holder,pre.op.leaseOwner);assert.equal(transferred.op.leaseOwner,holder);
            if(added){assert.equal(transferred.bindings.length,1);assert.equal(transferred.bindings[0].owner,holder);}
            else assert.deepEqual(transferred.bindings,pre.bindings);
            transferredBindings=transferred.bindings;assert.equal(transferred.op.attempts,1);assert.equal(transferred.count,1);
            assert.deepEqual(transferred.locks.map(l=>[String(l.node),l.owner,l.generation,l.remoteUncertain]),
                pre.locks.map(l=>[String(l.node),holder,l.generation,true]));
            if(!rechecked&&!added)assert.ok(transferred.locks.every(l=>+l.leaseUntil===+transferred.op.leaseUntil));
            await waitExpiry(transferred);
            if(closingKill)await assertConflictingReceiptRefused(transferred);
            if(fullKill)await assertUnexpectedPrepareRefused(transferred);
            if(prepKill)await assertPortalReceiptConflictRefused(transferred);
        }
        const second=await boot();assert.notEqual(first.pid,second.pid);const after=await snapshot();
        if(cut==='bridge-connection-granted'){
            assert.deepEqual(first.commands,[[NODE,'prepare']]);assert.deepEqual(pre.op.nodes.map(v=>v.state),['prepared','pending']);
            assert.deepEqual(second.trace.scanned,[[operationId]]);assert.deepEqual(second.commands,[]);assert.equal(second.trace.ssh,0);
            assert.deepEqual(second.trace.transfers,[]);assert.deepEqual(after,pre);assert.equal(fs.existsSync(localNodes[1].journal),false);return;
        }
        if(firstCut==='prepared-P'){
            assert.deepEqual(first.commands,[[NODE,'prepare']]);assert.equal(after.op.status,'succeeded');
            assert.ok(second.trace.transfers.length===3 && second.trace.transfers.every(r=>r.transaction && r.session===second.trace.transfers[0].session && r.tx===second.trace.transfers[0].tx && r.pairReads.includes(NODE)));
        }
        if(cut==='first-connection-granted'){
            assert.deepEqual(first.commands,[]);assert.deepEqual(second.commands,[]);assert.deepEqual(second.trace.transfers,[]);
            assert.deepEqual(second.trace.scanned,[[operationId]]);assert.deepEqual(after,pre);
            for(const n of localNodes)assert.equal(fs.existsSync(n.journal),false);
            return;
        }
        if(receiptCut){const [,cmd,role]=receiptCut;assert.ok(!second.commands.some(([id,c])=>id===localNodes[role==='P'?0:1].id && c===cmd),'acknowledged effect dispatched twice');}
        if(firstCut==='bindings-2'){
            const rows=second.trace.transfers;
            assert.equal(rows.length,3);assert.ok(rows.every(r=>r.transaction && r.session && r.tx===rows[0].tx && r.session===rows[0].session));
            for(const r of rows)assert.deepEqual(r.pristinePair,[NODE,BRIDGE]);
            assert.deepEqual(rows.map(r=>r.generation).filter(Boolean).sort(),pre.locks.map(l=>l.generation).sort());
            assert.equal(rows.filter(r=>r.generation===null).length,1);
        }
        if(doubleKill || firstCut==='bindings-2' || firstCut==='prepared-P') for(const n of localNodes)for(const cmd of ['prepare','commit','verify','close']){
            const calls=[...first.commands,...second.commands].filter(([id,c])=>id===n.id&&c===cmd).length;
            assert.ok(calls<=1,`duplicate ${cmd} on ${n.id}`);
            if(after.op.status==='succeeded')assert.equal(calls,1);
        }
        assert.equal(await models.Operation.countDocuments({}),1);assert.equal(after.op.attempts,pre.op.attempts);
        assert.deepEqual(second.trace.scanned,[cut==='succeeded'?[]:[operationId]]);
        for(const b of [...pre.bindings,...transferredBindings])assert.deepEqual(after.bindings.find(v=>v._id===b._id),b);
        assert.ok(['succeeded','rolled_back','failed'].includes(after.op.status),`${cut}: still ${after.op.status}, locks=${after.locks.length} admission=${after.count}`);
        const why = JSON.stringify({cut,status:after.op.status,states:after.op.nodes.map(n=>n.state),
            commands:second.trace.runner.map(([,command])=>command), failures:second.trace.failures.map(({phase,code,frames})=>({phase,code,frames}))});
        if (cut.startsWith('bindings-') || doubleKill) assert.equal(after.op.status, 'succeeded', why);
        assert.equal(after.op.heldTopologyAdmission,false,why);assert.equal(after.locks.length,0);assert.equal(after.count,0);
        if(after.op.status==='succeeded')assert.equal(after.op.v2Terminal.proofs.length,2);
        else for(const n of localNodes)assert.equal(fs.readFileSync(n.configPath,'utf8'),'{}\n');
    }finally{await Promise.all(sockets.map(s=>new Promise(ok=>s.close(ok))));}
});

// Crash-boundary replay on the fixture's private loopback replica set. No pp16 I/O.
for (const scenario of ['drift', 'ambiguous close', 'same owner', 'matching pair', 'startup: matching pair', 'startup: guard unavailable', 'startup: prior lease live', 'startup: bridge lease live']) test(`retained first apply closing with expired lease: ${scenario}`, { timeout: 55000 }, async t => {
    const startup = scenario.startsWith('startup:');
    const user = { xrayUuid: '550e8400-e29b-41d4-a716-446655440000', userId: 'local-fixture' };
    const port = await new Promise(resolve => {
        const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
    });
    const config = { api: { tag: 'API', services: ['HandlerService'] }, inbounds: [
        { tag: 'API_INBOUND', listen:'127.0.0.1', port, protocol:'dokodemo-door', settings:{address:'127.0.0.1'} },
        { tag: 'users', listen:'127.0.0.1', port:0, protocol:'vless', settings:{decryption:'none', clients:[]} }],
        outbounds:[{tag:'direct',protocol:'freedom'}], routing:{rules:[{type:'field', inboundTag:['API_INBOUND'],outboundTag:'API'}]} };
    const canonical = value => Array.isArray(value) ? value.map(canonical) : value && typeof value === 'object'
        ? Object.fromEntries(Object.keys(value).sort().map(k => [k,canonical(value[k])])) : value;
    const bytes = Buffer.from(JSON.stringify(canonical(config))+'\n'), sha256 = createHash('sha256').update(bytes).digest('hex');
    const portalNode = freeze({...frozenNode,candidateHash:sha256,candidate:{...frozenNode.candidate,bytes:[...bytes],sha256}});
    const { states, store } = await pairedScopes(undefined, { firstApply: true, portalNode, startup });
    const [p, b] = states, operationId = p.context.operationId, owner = p.expected.owner;
    b.binding = await store.createBinding(b.expected);
    const { fakeRunner } = require('./helpers/topologyTerminalFakeRunner');
    const { TopologyOperationExecutor } = require('../services/topologyOperationExecutor');
    const { TopologyOperationWorker } = require('../workers/topologyOperationWorker');
    const { TopologyOperationFinalizationRepository } = require('../repositories/topologyOperationFinalizationRepository');
    const { NodeOperationLockService } = require('../services/nodeOperationLockService');
    const { TopologyOperationFinalizer } = require('../services/topologyOperationFinalizer');
    const clock = { now: () => new Date() }, repo = new TopologyOperationRepository({ model: models.Operation });
    const roots = new Map(states.map(s => [s.expected.nodeId, fakeRunner(t, BOOT)]));
    roots.get(BRIDGE).put('usr/local/etc/xray-bridge/config.json', '{"old":true}\n');
    if (startup) for (const s of states) roots.get(s.expected.nodeId).put(s.context.node.configPath, '{}\n');
    const dispatch = [];
    const executor = new TopologyOperationExecutor({ ...PROD, executionBindingReader: store,
        RunnerBootstrapper: class { async ensureRunner() {} async verifyExisting() {} }, nodeExecutionResolver: { async resolve({nodeId}, pin) {
            const s = states.find(s => s.expected.nodeId === nodeId);
            assert.deepEqual(pin, {expectedEndpoint:s.enrollment.endpoint,expectedHostKeySha256:s.enrollment.nodeIdentity.sshHostKeySha256});
            return {async exec(command, options) { dispatch.push([nodeId, require('./helpers/topologyV2Fixture').runnerRequest(command).command]); return roots.get(nodeId).execute(command, options); }};
        } } });
    for (const s of states) {
        const prepared = await executor.prepare(s.context), ctx = {...s.context, backupId:prepared.backupId, prepared:prepared.prepared};
        await executor.commit(ctx); await executor.verify(ctx);
        assert.equal(await repo.recordNode({operationId, owner, node:s.expected.nodeId, now:clock.now(), state:'committed',backupId:ctx.backupId}), true);
    }
    assert.equal(await repo.setPhase({operationId,owner,now:clock.now(),from:'preparing',to:'committing'}), true);
    const stateModel = startup ? 'CascadeTopologyState' : 'SettlementTopology';
    const Topology = connection.models[stateModel] || connection.model(stateModel, require('../models/cascadeTopologyStateModel').schema);
    await Topology.deleteMany({}); await Topology.create({_id:'singleton',revision:17,deployedRevision:16,remoteAdmissionCount:0,topologyAdmissionCount:1});
    // The admitted selection is fixture input; use real owner rows and the native closing CAS.
    const owners = await models.Owner.find({}).sort({node:1}).lean();
    const pins = owners.map(o => ({node:String(o.node),profile:o.profile,generation:o.generation}));
    await models.Operation.collection.updateOne({_id:new mongoose.Types.ObjectId(operationId)}, {$set:{selectedOwnerPins:pins}});
    let selected = { async verifySelected(op) { assert.deepEqual(op.selectedOwnerPins,pins); assert.deepEqual(op.resourceNodeIds,[NODE,BRIDGE]); } };
    const linkModel = startup ? 'CascadeLink' : 'ClosingLink';
    const Link = connection.models[linkModel] || connection.model(linkModel, require('../../../models/cascadeLinkModel').schema);
    const linkId = '507f1f77bcf86cd799439013';
    await Link.deleteMany({}); await Link.create({_id:linkId, name:'local',portalNode:NODE,bridgeNode:BRIDGE,tunnelUuid:randomUUID(),status:'pending'});
    if (startup) {
        // Build the pre-crash selection with the real admission reader, not fabricated pins.
        const snapshotReader={HyNode:models.HyNode,CascadeLink:Link,readDraft:async()=>({groups:[],installedRouteOwners:[]})};
        selected=new (require('../repositories/topologyDeploymentRepository').TopologyDeploymentRepository)({snapshotReader,CascadeTopologyState:Topology,
            TopologyOperation:models.Operation,TopologyConfigOwner:models.Owner,NodeOperationLock:models.Lock});
        const snapshot=await snapshotReader.readDraft(), data=await selected.readSelected({snapshot,scope:{kind:'link.apply',linkId},executionContext:PROD});
        const fields=Object.fromEntries(['baselineTopology','effectiveTopology','resourceNodeIds','selectedOwnerPins','desiredVersion','routeState'].map(k=>[k,data[k]]));
        const id={_id:new mongoose.Types.ObjectId(operationId)}, raw=await models.Operation.collection.findOne(id);
        fields.admissionFingerprint=require('../repositories/topologyOperationRepository').selectedAdmissionFingerprint({...raw,...fields});
        await models.Operation.collection.updateOne(id,{$set:fields});
    }
    const finalizer = new TopologyOperationFinalizer({clock, repository:new TopologyOperationFinalizationRepository({TopologyOperation:models.Operation,
        CascadeLink:Link, CascadeTopologyState:Topology, NodeOperationLock:models.Lock, TopologyConfigOwner:models.Owner, TopologyExecutionBinding:models.Binding,
        TopologyExecutionEnrollment:models.Enrollment, selectedTopologyRepository:selected})});
    const before = await models.Operation.findById(operationId).lean();
    await finalizer.beginV2Closure({operationId,owner,topologyRevision:17,priorDeployedRevision:16,leaseUntil:before.leaseUntil,bindings:states.map(s=>s.binding)});
    const expired = new Date(Date.now()-10000);
    const live = new Date(Date.now()+120000), priorLease = scenario === 'startup: prior lease live' ? live : expired;
    await models.Operation.updateOne({_id:operationId},{$set:{leaseUntil:priorLease}}); await models.Lock.updateMany({operationId},{$set:{leaseUntil:priorLease}});
    if (scenario === 'startup: bridge lease live') await models.Lock.updateOne({operationId,node:BRIDGE},{$set:{leaseUntil:live}});
    const pre = await models.Operation.findById(operationId).lean(); assert.deepEqual(pre.nodes.map(n=>n.state),['committed','committed']);
    assert.equal(pre.v2Terminal.state,'closing'); assert.deepEqual(pre.v2Terminal.proofs,[]); assert.equal(pre.v2Terminal.sideEffects,undefined);
    const originalLocks=await models.Lock.find({operationId}).sort({node:1}).lean(); assert.equal(originalLocks.length,2);
    assert.ok(originalLocks.every(l=>l.remoteUncertain && +l.leaseUntil===+(scenario === 'startup: bridge lease live' && String(l.node)===BRIDGE ? live : priorLease))); dispatch.length=0;
    if (scenario === 'drift') fs.appendFileSync(path.join(roots.get(BRIDGE).root,bridgeNode.configPath),' ');
    const journalFile = s => path.join(roots.get(s.expected.nodeId).root,'var/lib/celerity/topology/fences',s.binding.targetProfile,'journal.json');
    if (scenario === 'ambiguous close') {
        const j = JSON.parse(fs.readFileSync(journalFile(b)));
        j.generations[j.head].commands[b.binding.commandIds.close] = {state:'running',command:'close'};
        fs.writeFileSync(journalFile(b),JSON.stringify(j));
    }
    let reads = 0;
    const readUnclosedPair = async () => {
        reads++;
        return states.map(s => ({ nodeId:s.binding.nodeId, targetProfile:s.binding.targetProfile,runnerIdle:true,
            physical:{bootId:BOOT}, journal:JSON.parse(fs.readFileSync(journalFile(s))), current:{source:'node-readback',serviceActive:'active',
                configSha256:createHash('sha256').update(fs.readFileSync(path.join(roots.get(s.binding.nodeId).root,s.context.node.configPath))).digest('hex')} }));
    };
    if (scenario.endsWith('matching pair')) {
        assert.ok(process.env.C3_XRAY, 'loopback Xray required');
        const root = roots.get(NODE).root;
        const localXray = path.join(root, 'usr/local/bin/xray');
        fs.unlinkSync(localXray); // fakeRunner's fixture-owned stub
        fs.symlinkSync(fs.realpathSync(process.env.C3_XRAY), localXray);
        const child = spawn(process.env.C3_XRAY,['run','-config',path.join(root,portalNode.configPath)],{stdio:'ignore'});
        t.after(async () => { if (child.exitCode === null && !child.signalCode) { const joined = new Promise(r=>child.once('exit',r)); child.kill(); await joined; } });
        await until(async () => { await new Promise((resolve,reject) => {const c=net.connect(port,'127.0.0.1');c.once('error',reject);c.once('connect',()=>{c.destroy();resolve();});}); });
    }
    if (startup) {
        // Complete the local startup catalog before spawning the independent backend.
        // Root initialization is read-only: it receives neither worker ID nor operation ID.
        const schemaModels = {...require('..').registerModels(),HyNode:require('../../../models/hyNodeModel'),CascadeLink:require('../../../models/cascadeLinkModel')};
        for (const M of Object.values(schemaModels)) {
            const local = connection.models[M.modelName] || connection.model(M.modelName,M.schema,M.collection.name);
            await local.init(); await local.createCollection(); await local.createIndexes();
        }
        const hy=connection.models.HyNode; await hy.deleteMany({}); await hy.collection.insertMany(await models.HyNode.collection.find().toArray());
        const users=connection.db.collection(require('../../../models/hyUserModel').collection.name);
        await users.deleteMany({userId:user.userId});await users.insertOne({...user,enabled:true,groups:[],nodes:[new mongoose.Types.ObjectId(NODE)]});
        const {config:replica}=await connection.getClient().db('admin').command({replSetGetConfig:1});
        const sockets=[], localNodes=[];
        try {
            for(const s of states) {
                const n=s.expected.nodeId, root=roots.get(n).root, gen=s.enrollment.ownerGeneration;
                const original=n===NODE?['3','4']:['7','8'];
                const pin={kind:'node',nodeId:n,targetProfile:s.binding.targetProfile,physical:{...s.enrollment.nodeIdentity,bootId:BOOT},endpoint:s.enrollment.endpoint,
                    privateKeyPath:'/etc/celerity/unused-local-fixture',maintenanceId:MAINTENANCE,policySha256:original[0].repeat(64),proofRef:'local-original',
                    acceptedOwner:{owner:'topology',generation:gen},originalScope:{epoch:randomUUID(),bundleSha256:original[1].repeat(64),ownerGeneration:gen},
                    originalSnapshot:{source:'node-readback',configSha256:emptyHash(),unitSha256:original[1].repeat(64),serviceActive:'active',serviceEnabled:'enabled'}};
                const socket=path.join(root,'guard.sock');
                if(!(scenario==='startup: guard unavailable' && n===BRIDGE)) {
                    const server=net.createServer(c=>c.resume()); await new Promise((ok,no)=>server.once('error',no).listen(socket,ok)); sockets.push(server);
                }
                const journal=journalFile(s), configPath=path.join(root,s.context.node.configPath), j=JSON.parse(fs.readFileSync(journal));
                assert.equal(j.head,s.binding.generation); assert.equal(j.generations[j.head].phase,'verified');
                assert.ok(!Object.hasOwn(j.generations[j.head].commands,s.binding.commandIds.close));
                assert.equal(createHash('sha256').update(fs.readFileSync(configPath)).digest('hex'),s.context.node.candidateHash);
                roots.get(n).put('usr/local/bin/celerity-topology-node-runner-v2', fs.readFileSync(path.join(__dirname,'../node-artifacts/topology/runner.sh')),0o750);
                if(n===BRIDGE) roots.get(n).put('etc/systemd/system/xray-bridge.service',require('../../../services/configGenerator').generateBridgeSystemdService());
                localNodes.push({id:n,root,socket,pin,journal,configPath});
            }
            const config={version:1,executionContext:PROD,mode:'runtime',host:{...localNodes[0].pin,kind:'host'},nodes:localNodes.map(n=>n.pin),
                admission:{serverContext:PROD,databaseName:dbName,maintenanceGeneration:randomUUID(),deployment:{setName:replica._id,replicaSetId:String(replica.settings.replicaSetId)},
                    manifestSha256:require('../services/productionAdmissionInitializer').REVIEWED_MANIFEST_SHA256}};
            const run=spawn(process.execPath,[path.join(__dirname,'helpers/topologyClosingRootStartup.js')],{cwd:directory,env:{PATH:process.env.PATH,TMPDIR:process.env.TMPDIR,
                NODE_ENV:'test',PANEL_DOMAIN:'test.invalid',ACME_EMAIL:'fixture@test.invalid',SESSION_SECRET:'local-start',JWT_SECRET:'local-start',ENCRYPTION_KEY:'0'.repeat(32)},stdio:['pipe','pipe','pipe']});
            let out='';run.stdout.on('data',chunk=>out+=chunk);run.stderr.resume();const joined=new Promise((ok,no)=>{run.once('error',no);run.once('close',ok);});
            const timeout=setTimeout(()=>run.kill('SIGKILL'),30000);
            run.stdin.end(JSON.stringify({uri:`mongodb://127.0.0.1:${connection.port}/${dbName}?replicaSet=bindingScratch`,config,nodes:localNodes,operationCollection:models.Operation.collection.name}));
            let rc;try{rc=await joined;}finally{clearTimeout(timeout);}
            const line=out.split('\n').find(l=>l.startsWith('CLOSING_ROOT '));assert.ok(line,`local startup produced no trace (exit ${rc})`);
            const trace=JSON.parse(line.slice(13)); assert.equal(rc,0,JSON.stringify(trace)); assert.notEqual(trace.pid,process.pid);
            const fresh=await models.Operation.findById(operationId).lean(); const lockRows=await models.Lock.find({operationId}).sort({node:1}).lean();
            const admission=(await Topology.findById('singleton').lean()).topologyAdmissionCount;
            assert.equal(await models.Operation.countDocuments({}),1);assert.equal(fresh.attempts,pre.attempts);assert.deepEqual(fresh.v2Terminal.bindings,pre.v2Terminal.bindings);
            t.diagnostic(`startup=${JSON.stringify(trace)} status=${fresh.status} retained=${fresh.heldTopologyAdmission} proofs=${fresh.v2Terminal.proofs.length} locks=${lockRows.length} admission=${admission}`);
            if(scenario!=='startup: matching pair') {assert.deepEqual(lockRows,originalLocks);assert.deepEqual(fresh.v2Terminal,pre.v2Terminal);assert.equal(fresh.leaseOwner,pre.leaseOwner);
                assert.equal(+fresh.leaseUntil,+priorLease);assert.equal(fresh.heldTopologyAdmission,true);assert.equal(admission,1);assert.deepEqual(trace.runner,[]);}
            if(scenario==='startup: guard unavailable') {assert.ok(!trace.started);assert.deepEqual(trace.guardErrors,[[BRIDGE,'ENOENT']]);assert.equal(trace.ssh,0);
                assert.equal(fresh.v2Terminal.state,'closing');assert.deepEqual(trace.scanned,[]);return;}
            assert.ok(trace.started,'ordinary root did not start');assert.deepEqual(trace.attached,[NODE,BRIDGE]);
            if (scenario==='startup: prior lease live' || scenario==='startup: bridge lease live') {
                assert.deepEqual(trace.scanned,scenario==='startup: prior lease live' ? [[]] : [[operationId]]);
                assert.equal(trace.ssh,0); assert.equal(fresh.v2Terminal.state,'closing'); return;
            }
            assert.deepEqual(trace.scanned,[[operationId]]);
            assert.deepEqual(trace.worker,{id:`panel-${trace.pid}-topology`,boundResync:true,pppGate:true,typed:true});
            assert.ok(pre.v2Terminal.bindings.every(b=>b.operationId===operationId && b.owner===owner && b.owner!==trace.worker.id));
            assert.equal(fresh.status,'succeeded','ordinary startup must finish the discovered operation under its new process identity');
            assert.deepEqual(trace.physicalPairReads,[NODE,BRIDGE,NODE,BRIDGE]);
            assert.deepEqual(trace.transfers.map(x=>[x.from,x.to,x.generation,x.pairReads]),
                [null,...states.map(s=>s.binding.generation)].map(g=>[owner,trace.worker.id,g,[NODE,BRIDGE]]));
            assert.equal(new Set(trace.transfers.map(x=>x.tx)).size,1);
            assert.equal(admission,0);assert.equal(lockRows.length,0);assert.equal(fresh.heldTopologyAdmission,false);
            assert.deepEqual(fresh.v2Terminal.proofs.map(r=>r.commandId),states.map(s=>s.binding.commandIds.close));
            assert.deepEqual(trace.runner,[[NODE,'restore-users'],[NODE,'close'],[NODE,'status'],[BRIDGE,'close'],[BRIDGE,'status']]);
            return;
        } finally { await Promise.all(sockets.map(server=>new Promise(ok=>server.close(ok)))); }
    }
    const {TopologyUserResync} = require('../services/topologyUserResync');
    const userResync = new TopologyUserResync({HyNode:models.HyNode,preferBoundRunner:true,syncService:{
        _getUsersForNode:async n=>String(n._id)===NODE?[user]:[],addXrayUser:()=>assert.fail('classic writer') }});
    const noRelay=()=>assert.fail('P/B only, no PPP');
    const pppReadinessGate=new (require('../services/topologyPppReadinessGate').TopologyPppReadinessGate)({
        RelayL2tpState:{findOne:noRelay},L2tpUser:{find:noRelay},L2tpOperation:{findOne:noRelay},transportResolver:noRelay});
    const worker = new TopologyOperationWorker({executionContext:PROD,operationRepository:repo,selectedTopologyRepository:selected,executor,finalizer,userResync,pppReadinessGate,
        workerId:scenario==='same owner'?owner:'fresh-closing-worker',clock,leaseMs:120000,lockService:new NodeOperationLockService({repository:new NodeOperationLockRepository({model:models.Lock}),clock}),
        bindingProvisioner:{executionContext:PROD,reserveBinding:()=>assert.fail('no second reservation')},
        bindingLifecycle:{executionContext:PROD,run:work=>work(),assertHeld:async()=>{},readUnclosedPair} });
    const result=await worker.run(operationId), after=await models.Operation.findById(operationId).lean();
    assert.equal(after.attempts,pre.attempts); assert.deepEqual(after.v2Terminal.bindings,pre.v2Terminal.bindings);
    assert.ok(!dispatch.some(([,cmd])=>['prepare','commit','verify','rollback'].includes(cmd)));
    if (scenario !== 'matching pair') {
        assert.equal(after.status,'committing'); assert.deepEqual(after.v2Terminal,pre.v2Terminal); assert.equal(after.heldTopologyAdmission,true);
        assert.deepEqual(await models.Lock.find({operationId}).sort({node:1}).lean(),originalLocks); assert.equal((await Topology.findById('singleton').lean()).topologyAdmissionCount,1);
    }
    if (scenario !== 'matching pair') { assert.equal(result.stopped,true); assert.equal(reads,1); assert.deepEqual(dispatch,[]); assert.equal(+after.leaseUntil,+expired); return; }
    assert.equal(after.status,'succeeded',`matching pair: worker=${result.errorCode}, claimed=${result.claimed}, pairReads=${reads}, dispatch=${dispatch.map(([,c])=>c).join(",")}, proofs=${after.v2Terminal.proofs.length}, locks=${await models.Lock.countDocuments({operationId})}`);
    assert.equal(after.heldTopologyAdmission,false); assert.equal((await Topology.findById('singleton').lean()).topologyAdmissionCount,0);
    assert.equal(await models.Lock.countDocuments({operationId}),0); assert.equal(after.v2Terminal.state,'proven');
    assert.ok(reads >= 2); assert.equal((await Link.findById(linkId).lean()).status,'deployed');
    assert.deepEqual(dispatch,[[NODE,'restore-users'],[NODE,'close'],[NODE,'status'],[BRIDGE,'close'],[BRIDGE,'status']]);
    assert.deepEqual(after.v2Terminal.proofs.map(r=>r.commandId),states.map(s=>s.binding.commandIds.close));
});

test('nested independent node scopes resolve both exact held connections without external reentry in either order', async t => {
    for (const reverse of [false, true]) await t.test(reverse ? 'bridge then portal' : 'portal then bridge', async () => {
        const f = await pairedScopes(), states = reverse ? [...f.states].reverse() : f.states;
        await f.store.withVerifiedBinding(states[0].expected, async () => {
            await f.store.withVerifiedBinding(states[1].expected, async () => {
                assert.equal(f.held.size, 2);
                for (const state of states) {
                    const result = await f.store.readVerifiedConnection(state.expected, state.binding);
                    assert.deepEqual(result, { binding: state.binding, connection: {
                        expectedEndpoint: state.enrollment.endpoint, expectedHostKeySha256: state.enrollment.nodeIdentity.sshHostKeySha256 } });
                    assert.equal(Object.isFrozen(result.connection.expectedEndpoint), true);
                }
                assert.deepEqual(f.calls, states.map(state => ({ id: state.expected.nodeId, action: 'terminal' })));
            });
            assert.equal(f.held.size, 1);
            assert.deepEqual((await f.store.readVerifiedConnection(states[0].expected, states[0].binding)).binding, states[0].binding);
        });
        assert.equal(f.held.size, 0);
        assert.equal(await models.Lock.countDocuments(), 2);
        assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
    });
});

test('multi-node held scope refuses cross-paired, changed, unfrozen and foreign bindings without reacquisition', async () => {
    const f = await pairedScopes(), [p, b] = f.states;
    const denied = { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' };
    await f.store.withVerifiedBinding(b.expected, async () => {
        await assert.rejects(f.store.readVerifiedConnection(p.expected, p.binding), denied);
        assert.equal(f.calls.length, 1, 'foreign current scope must not fall back to new authority');
        await f.store.withVerifiedBinding(p.expected, async () => {
            for (const [expected, binding] of [
                [p.expected, b.binding], [b.expected, p.binding],
                [freeze({ ...p.expected, generation: randomUUID() }), p.binding],
                [p.expected, freeze({ ...p.binding, attemptId: randomUUID() })],
                [p.expected, freeze({ ...p.binding, commandIds: { ...p.binding.commandIds, close: randomUUID() } })],
                [p.expected, { ...p.binding }],
                [freeze({ ...p.expected, nodeId: '507f1f77bcf86cd799439099' }), p.binding],
            ]) await assert.rejects(f.store.readVerifiedConnection(expected, binding), denied);
            assert.equal(f.calls.length, 2);
        });
    });
});

test('multi-node held scope closes lexical frames before authority cleanup and rejects escaped inner contexts', async () => {
    const { AsyncLocalStorage } = require('node:async_hooks');
    let inner, outer, checkedCleanup = false, f;
    const denied = { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' };
    f = await pairedScopes(async challenge => {
        if (challenge.action !== 'terminal' || challenge.enrollment.nodeId !== BRIDGE) return;
        checkedCleanup = true;
        for (const state of f.states) await assert.rejects(inner(() => f.store.readVerifiedConnection(state.expected, state.binding)), denied);
    });
    const [p, b] = f.states;
    await f.store.withVerifiedBinding(p.expected, async () => {
        outer = AsyncLocalStorage.snapshot();
        await f.store.withVerifiedBinding(b.expected, async () => { inner = AsyncLocalStorage.snapshot(); });
        for (const state of f.states) await assert.rejects(inner(() => f.store.readVerifiedConnection(state.expected, state.binding)), denied);
        assert.deepEqual((await f.store.readVerifiedConnection(p.expected, p.binding)).binding, p.binding);
    });
    assert.equal(checkedCleanup, true);
    for (const state of f.states) await assert.rejects(outer(() => f.store.readVerifiedConnection(state.expected, state.binding)), denied);
    assert.equal(f.calls.length, 2);
});

test('multi-node held scope refuses an outer read whose inner lexical frame closes during majority delivery', async () => {
    const f = await pairedScopes(), [p, b] = f.states;
    const find = models.HyNode.findOne;
    let pending, release, reached, armed = false;
    const blocked = new Promise(resolve => { release = resolve; });
    const delivered = new Promise(resolve => { reached = resolve; });
    models.HyNode.findOne = function (...args) {
        const query = find.apply(this, args), lean = query.lean;
        query.lean = async function (...leanArgs) {
            const row = await lean.apply(this, leanArgs);
            if (armed && this.getOptions().readConcern?.level === 'majority' && String(this.getFilter()._id) === NODE) {
                armed = false; reached(); await blocked;
            }
            return row;
        };
        return query;
    };
    try {
        await f.store.withVerifiedBinding(p.expected, async () => {
            await f.store.withVerifiedBinding(b.expected, async () => {
                armed = true;
                pending = f.store.readVerifiedConnection(p.expected, p.binding);
                pending.catch(() => {});
                await delivered;
            });
            release();
            await assert.rejects(pending, { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
            assert.deepEqual((await f.store.readVerifiedConnection(p.expected, p.binding)).binding, p.binding);
        });
    } finally { release(); models.HyNode.findOne = find; }
    assert.equal(f.calls.length, 2);
});

test('multi-node held scope isolates concurrent siblings while both external authorities remain held', async () => {
    const f = await pairedScopes(), [p, b] = f.states;
    let pReady, bReady;
    const firstReady = new Promise(resolve => { pReady = resolve; });
    const bothReady = new Promise(resolve => { bReady = resolve; });
    const first = f.store.withVerifiedBinding(p.expected, async () => {
        pReady(); await bothReady;
        assert.equal(f.held.size, 2);
        await assert.rejects(f.store.readVerifiedConnection(b.expected, b.binding), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
        assert.deepEqual((await f.store.readVerifiedConnection(p.expected, p.binding)).binding, p.binding);
    });
    await firstReady;
    const second = f.store.withVerifiedBinding(b.expected, async () => {
        bReady(); await first;
        await assert.rejects(f.store.readVerifiedConnection(p.expected, p.binding), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
        assert.deepEqual((await f.store.readVerifiedConnection(b.expected, b.binding)).binding, b.binding);
    });
    await Promise.all([first, second]);
    assert.equal(f.calls.length, 2); assert.equal(f.held.size, 0);
});

test('multi-node held scope retains original revocation and outer ownership freshness refusals', async t => {
    for (const fault of ['revoked', 'outer-lock', 'outer-lease', 'outer-endpoint']) await t.test(fault, async () => {
        const f = await pairedScopes(), [p, b] = f.states;
        const winner = randomUUID();
        await assert.rejects(f.store.withVerifiedBinding(p.expected, async () => {
            await f.store.withVerifiedBinding(b.expected, async () => {
                if (fault === 'revoked') f.revoke();
                if (fault === 'outer-lock') await models.Lock.collection.updateOne({ node: new mongoose.Types.ObjectId(NODE) }, { $set: { generation: winner } });
                if (fault === 'outer-lease') await models.Operation.updateOne({}, { $set: { leaseUntil: new Date(0) } });
                if (fault === 'outer-endpoint') await models.HyNode.updateOne({ _id: NODE }, { $set: { ip: '192.0.2.99' } });
                await assert.rejects(f.store.readVerifiedConnection(p.expected, p.binding));
            });
        }));
        assert.equal(f.calls.length, 2); assert.equal(f.held.size, 0);
        assert.equal(await models.Lock.countDocuments(), 2);
        assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
        assert.equal((await models.Lock.findOne({ node: NODE }).lean()).generation, fault === 'outer-lock' ? winner : p.expected.generation);
    });
});

test('multi-node held read-only recovery resolves both exact connections with zero Mongo mutations', async () => {
    const f = await pairedScopes(), [p, b] = f.states;
    const commands = [], observe = event => commands.push(event.commandName);
    connection.getClient().on('commandStarted', observe);
    try {
        await f.store.withReadOnlyVerifiedBinding(p.expected, async () => {
            await f.store.withReadOnlyVerifiedBinding(b.expected, async () => {
                for (const state of f.states) assert.deepEqual((await f.store.readVerifiedConnection(state.expected, state.binding)).binding, state.binding);
            });
        });
    } finally { connection.getClient().off('commandStarted', observe); }
    assert.deepEqual(commands.filter(name => ['insert', 'update', 'delete', 'commitTransaction', 'abortTransaction'].includes(name)), []);
    assert.deepEqual(f.calls.map(call => call.action), ['probe', 'probe']);
});

test('server-attested exact endpoint is snapshotted immutably with physical enrollment', async () => {
    const { expected, enrollment } = await setup();
    const endpoint = freeze({ ip: '192.0.2.17', port: 22, username: 'synthetic' });
    const store = newStore(async (challenge, work) => work(evidence(challenge, {
        connectionAttestation: { authority: 'server-physical-ssh-endpoint-v1', endpoint: { ...endpoint },
            physicalIdentity: { ...IDENTITY }, maintenanceId: MAINTENANCE, aliases: 'excluded',
            hostKeyDigest: 'raw-ssh-public-key-sha256', endpointReassignment: 'excluded' },
    })));
    const accepted = await store.preEnroll(freeze({ ...enrollment, endpoint }));
    assert.deepEqual(accepted.endpoint, endpoint);
    assert.equal(Object.isFrozen(accepted.endpoint), true);
    await store.createBinding(expected);
    for (const Model of [models.Enrollment, models.Binding]) {
        assert.deepEqual((await Model.findOne().lean()).endpoint, endpoint);
    }
});

test('real store returns frozen exact connection authority only for the accepted immutable binding', async () => {
    const { store, expected, enrollment } = await setup();
    await store.preEnroll(enrollment);
    const binding = await store.createBinding(expected);
    assert.equal(typeof store.readVerifiedConnection, 'function', 'real store connection reader is missing');
    const result = await store.readVerifiedConnection(expected, binding);
    assert.deepEqual(result, { binding, connection: { expectedEndpoint: ENDPOINT,
        expectedHostKeySha256: IDENTITY.sshHostKeySha256 } });
    for (const value of [result, result.binding, result.binding.commandIds, result.connection, result.connection.expectedEndpoint]) {
        assert.equal(Object.isFrozen(value), true);
    }
});

test('external authority must explicitly exclude endpoint reassignment while maintenance is held', async () => {
    const { enrollment } = await setup();
    const store = newStore(async (challenge, work) => {
        const proof = evidence(challenge); delete proof.connectionAttestation.endpointReassignment; return work(proof);
    });
    await assert.rejects(store.preEnroll(enrollment), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
    assert.equal(await models.Enrollment.countDocuments(), 0);
});

test('connection reader rejects malformed array proof metadata even when executor projection hides it', async () => {
    const { store, expected, enrollment } = await setup();
    await store.preEnroll(enrollment); const binding = await store.createBinding(expected);
    const row = await models.Binding.findOne().lean();
    await models.Binding.collection.updateOne({}, { $set: { proofId: [row.proofId] } });
    await assert.rejects(store.readVerifiedConnection(expected, binding), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
});

test('actual Mongo stores pre-enrollment and insert-only execution binding; fresh reader verifies exact accepted operation and acquired lock', async () => {
    assert.equal(typeof contract.TopologyExecutionBindingStore.prototype.preEnroll, 'function', 'pre-enrollment is missing');
    const { store, expected, enrollment } = await setup();
    const enrolled = await store.preEnroll(enrollment);
    const row = await store.createBinding(expected);
    assert.equal(enrolled.predecessorGeneration, PREDECESSOR);
    assert.deepEqual(Object.fromEntries(Object.keys(expected).map(key => [key, row[key]])), expected);
    assert.equal(row.predecessorGeneration, PREDECESSOR);
    assert.match(row.attemptId, /^[a-f0-9-]{36}$/);
    assert.equal(new Set(Object.values(row.commandIds)).size, 5);
    assert.match(row.commandIds.close, /^[a-f0-9-]{36}$/);
    assert.equal(row.bootId, BOOT);
    assert.match(row.maintenanceId, /^[a-f0-9-]{36}$/);
    assert.equal(Object.isFrozen(row), true);
    assert.equal(Object.isFrozen(row.commandIds), true);
    assert.equal(await models.Binding.countDocuments(), 1);
    const restarted = new contract.TopologyExecutionBindingStore({ executionContext: PROD, withVerifiedAuthority: goodAuthority, ...models });
    assert.deepEqual(await restarted.readVerified(expected), row);
    await assert.rejects(store.createBinding(expected), { code: 'TOPOLOGY_EXECUTION_BINDING_CONFLICT' });
    assert.equal(await models.Binding.countDocuments(), 1);
});

test('assembled executor refuses a cloned binding with extra persisted authority fields before resolver or SSH', async () => {
    const { store, expected, enrollment, context } = await setup();
    await store.preEnroll(enrollment);
    await store.createBinding(expected);
    await models.Binding.collection.updateOne({}, { $set: { clone: true } });
    const { executor, events } = await assembled(store);
    await assert.rejects(executor.prepare(context), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
    assert.deepEqual(events, []);
    assert.equal((await models.Lock.findOne().lean()).generation, expected.generation);
    assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
});

test('enrollment rejects old-backend proof missing its instance identity without inserting a row', async () => {
    const { store, enrollment } = await setup(missingInstanceAuthority);
    await assert.rejects(store.preEnroll(enrollment), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
    assert.equal(await models.Enrollment.countDocuments(), 0);
});

test('missing enrollment, caller-supplied IDs/proofs and non-enrolled predecessor never create or infer authority', async t => {
    const { store, expected, enrollment } = await setup();
    await assert.rejects(store.createBinding(expected), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
    for (const predecessorGeneration of [undefined, 'none', '', expected.generation]) {
        await t.test(`predecessor ${String(predecessorGeneration)}`, async () => {
            if (predecessorGeneration === expected.generation) {
                // Even an explicit current generation cannot be the enrolled predecessor.
                const authority = async (challenge, work) => work(evidence(challenge,
                    { predecessor: { generation: predecessorGeneration, bootId: BOOT, status: 'pre-enrolled' } }));
                const custom = newStore(authority);
                await custom.preEnroll(freeze({ ...enrollment, predecessorGeneration }));
                await assert.rejects(custom.createBinding(expected), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
                await models.Enrollment.collection.deleteMany({});
            } else await assert.rejects(store.preEnroll({ ...enrollment, predecessorGeneration }), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
        });
    }
    await store.preEnroll(enrollment);
    for (const extra of [{ attemptId: randomUUID() }, { commandIds: {} }, { predecessorGeneration: PREDECESSOR },
        { proof: evidence({}) }, { target: 'production' }]) {
        await assert.rejects(store.createBinding(freeze({ ...expected, ...extra })), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
    }
    assert.equal(await models.Binding.countDocuments(), 0);
});

test('all authority stages fail closed on absent old-writer, physical, owner, bootstrap or predecessor proof', async t => {
    const mutations = {
        noCallback: null,
        noProof: () => undefined,
        unheld: proof => ({ ...proof, maintenance: 'released' }),
        oldDispatch: proof => ({ ...proof, oldBackend: { ...proof.oldBackend, dispatch: 'enabled' } }),
        oldWriter: proof => ({ ...proof, oldBackend: { ...proof.oldBackend, processTree: 'unknown' } }),
        oldIdentity: proof => ({ ...proof, oldBackend: { ...proof.oldBackend, instanceId: undefined } }),
        bootstrap: proof => ({ ...proof, bootstrapWriters: 'unknown' }),
        owner: proof => ({ ...proof, owner: 'classic' }),
        physicalClone: proof => ({ ...proof, physicalIdentity: { ...IDENTITY, machineId: 'f'.repeat(32) } }),
        foreignPredecessor: proof => ({ ...proof, predecessor: { ...proof.predecessor, generation: randomUUID() } }),
        foreignBoot: proof => ({ ...proof, predecessor: { ...proof.predecessor, bootId: randomUUID() } }),
        forgedChallenge: proof => ({ ...proof, challenge: { ...proof.challenge, nonce: randomUUID() } }),
    };
    for (const [label, mutate] of Object.entries(mutations)) await t.test(label, async () => {
        const { store, expected, enrollment } = await setup();
        const authority = mutate ? async (challenge, work) => work(mutate(evidence(challenge))) : async () => true;
        const denied = newStore(authority);
        await assert.rejects(denied.preEnroll(enrollment), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
        assert.equal(await models.Enrollment.countDocuments(), 0);
        await store.preEnroll(enrollment);
        await assert.rejects(denied.createBinding(expected), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
        assert.equal(await models.Binding.countDocuments(), 0);
        await store.createBinding(expected);
        await assert.rejects(denied.readVerified(expected), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
        assert.equal(await models.Binding.countDocuments(), 1);
    });
});

test('actual transactional CAS denies wrong context, claim attempt/owner, revision, node/profile, candidate, missing or foreign acquired generation', async t => {
    const mutations = {
        foreignContext: async () => models.Operation.collection.updateOne({}, { $set: { executionContext: { target: 'test', hostIdentity: 'test.infograd.online' } } }),
        clonedContext: async () => models.Operation.collection.updateOne({}, { $set: { 'executionContext.clone': true } }),
        missingContext: async () => models.Operation.collection.updateOne({}, { $unset: { executionContext: 1 } }),
        malformedAcceptedKey: async () => models.Operation.collection.updateOne({}, { $set: { idempotencyKey: 'forged' } }),
        revision: async () => models.Operation.collection.updateOne({}, { $set: { topologyRevision: 18 } }),
        priorRevision: async () => models.Operation.collection.updateOne({}, { $set: { priorDeployedRevision: 15 } }),
        owner: async () => models.Operation.collection.updateOne({}, { $set: { leaseOwner: 'foreign-worker' } }),
        attempt: async () => models.Operation.collection.updateOne({}, { $set: { attempts: 2 } }),
        expiredClaim: async () => models.Operation.collection.updateOne({}, { $set: { leaseUntil: new Date(0) } }),
        unheldAdmission: async () => models.Operation.collection.updateOne({}, { $set: { heldTopologyAdmission: false } }),
        terminal: async () => models.Operation.collection.updateOne({}, { $set: { status: 'succeeded' } }),
        foreignProfile: async () => models.Operation.collection.updateOne({}, { $set: { 'nodes.0.targetProfile': 'xray-bridge' } }),
        foreignCandidate: async () => models.Operation.collection.updateOne({}, { $set: { 'nodes.0.candidateHash': '0'.repeat(64) } }),
        changedBytes: async () => models.Operation.collection.updateOne({}, { $set: { 'nodes.0.candidate.bytes': [123, 125] } }),
        duplicatedNode: async () => {
            const row = await models.Operation.findOne().lean();
            return models.Operation.collection.updateOne({}, { $push: { nodes: row.nodes[0] } });
        },
        absentLock: async () => models.Lock.collection.deleteMany({}),
        foreignGeneration: async () => models.Lock.collection.updateOne({}, { $set: { generation: randomUUID() } }),
        foreignLockOwner: async () => models.Lock.collection.updateOne({}, { $set: { owner: 'foreign-worker' } }),
        foreignLockOperation: async () => models.Lock.collection.updateOne({}, { $set: { operationId: new mongoose.Types.ObjectId().toString() } }),
        expiredLock: async () => models.Lock.collection.updateOne({}, { $set: { leaseUntil: new Date(0) } }),
        absentUncertainty: async () => models.Lock.collection.updateOne({}, { $unset: { remoteUncertain: 1 } }),
        physicalClone: async () => models.Owner.collection.updateOne({}, { $set: { 'nodeIdentity.machineId': 'f'.repeat(32) } }),
        foreignOwnershipGeneration: async () => models.Owner.collection.updateOne({}, { $set: { generation: randomUUID() } }),
        classicOwner: async () => models.Owner.collection.updateOne({}, { $set: { owner: 'classic' } }),
        absentAdoption: async () => models.Owner.collection.updateOne({}, { $unset: { adoptionReceipt: 1 } }),
    };
    for (const [label, mutate] of Object.entries(mutations)) await t.test(label, async () => {
        const { store, expected, enrollment, context } = await setup();
        await store.preEnroll(enrollment);
        await mutate();
        const snapshot = await models.Operation.findOne().lean();
        await assert.rejects(store.createBinding(expected), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
        assert.equal(await models.Binding.countDocuments(), 0);
        assert.deepEqual(await models.Operation.findOne().lean(), snapshot, 'failed transaction must not publish a CAS nonce');
        const { executor, events } = await assembled(store);
        await assert.rejects(executor.prepare(context), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
        assert.deepEqual(events, []);
    });
});

test('real resolver/executor/transport seam consumes only majority-confirmed durable IDs and retains ownership; default executor still refuses', async () => {
    const { store, expected, enrollment, context } = await setup();
    await store.preEnroll(enrollment);
    const row = await store.createBinding(expected);
    const { executor, events } = await assembled(store);
    const prepared = await executor.prepare(context);
    const lifecycle = { ...context, ...prepared };
    delete lifecycle.ok;
    await executor.commit(lifecycle);
    await executor.verify(lifecycle);
    await executor.rollback(lifecycle);
    const dispatched = events.filter(event => typeof event === 'object');
    assert.deepEqual(dispatched.map(event => event.command), ['prepare', 'commit', 'verify', 'rollback']);
    assert.equal(events.filter(event => event === 'node-read').length, 1);
    for (const request of dispatched) {
        assert.equal(request.commandId, row.commandIds[request.command]);
        assert.equal(request.attemptId, row.attemptId);
        assert.equal(request.generation, expected.generation);
        assert.equal(request.predecessorGeneration, PREDECESSOR);
        assert.equal(request.executionContext, PROD.hostIdentity);
    }
    assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
    assert.equal((await models.Lock.findOne().lean()).generation, expected.generation);
    const normal = await assembled();
    await assert.rejects(normal.executor.prepare(context), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
    assert.deepEqual(normal.events, []);
});

test('matching mutable DB endpoint without external connection attestation never enrolls or dispatches', async () => {
    const { expected, enrollment, context } = await setup();
    const store = newStore(async (challenge, work) => {
        const proof = evidence(challenge); delete proof.connectionAttestation; return work(proof);
    });
    await assert.rejects(store.preEnroll(enrollment), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
    assert.equal(await models.Enrollment.countDocuments(), 0);
    assert.equal(await models.Binding.countDocuments(), 0);
    const { executor, events } = await assembled(store);
    await assert.rejects(executor.prepare(context), {
        code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN', remoteOutcomeUncertain: false,
    });
    assert.deepEqual(events, []);
});

test('real store refuses mutable DB endpoint changes before resolver or SSH instead of adopting them as authority', async t => {
    for (const [field, value] of [['ip', '192.0.2.99'], ['ssh.port', 2222], ['ssh.username', 'foreign-user']]) {
        await t.test(field, async () => {
            const { store, expected, enrollment, context } = await setup();
            await store.preEnroll(enrollment); const row = await store.createBinding(expected);
            const { executor, events, Node } = await assembled(store);
            await Node.updateOne({ _id: NODE }, { $set: { [field]: value } });
            await assert.rejects(executor.prepare(context));
            assert.deepEqual(events, []);
            assert.equal((await models.Lock.findOne().lean()).generation, expected.generation);
            assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
        });
    }
});

test('persisted binding cannot be read under a replacement claim, acquired generation or ownership identity', async t => {
    for (const [label, update] of [
        ['attempt', async () => models.Operation.collection.updateOne({}, { $set: { attempts: 2 } })],
        ['claim owner', async () => models.Operation.collection.updateOne({}, { $set: { leaseOwner: 'next-worker' } })],
        ['node generation', async () => models.Lock.collection.updateOne({}, { $set: { generation: randomUUID() } })],
        ['physical identity', async () => models.Owner.collection.updateOne({}, { $set: { 'nodeIdentity.sshHostKeySha256': 'f'.repeat(64) } })],
        ['foreign context', async () => models.Binding.collection.updateOne({}, { $set: { executionContext: 'test.infograd.online' } })],
        ['missing proof', async () => models.Binding.collection.updateOne({}, { $unset: { proofId: 1 } })],
        ['changed command', async () => models.Binding.collection.updateOne({}, { $set: { 'commandIds.prepare': randomUUID() } })],
        ['cloned enrollment', async () => models.Enrollment.collection.updateOne({}, { $set: { clone: true } })],
    ]) await t.test(label, async () => {
        const { store, expected, enrollment, context } = await setup();
        await store.preEnroll(enrollment); await store.createBinding(expected); await update();
        const { executor, events } = await assembled(store);
        await assert.rejects(executor.prepare(context), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
        assert.deepEqual(events, []);
        assert.equal(await models.Binding.countDocuments(), 1);
        assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
    });
});

test('required actual unique indexes reject missing physical isolation and block alias enrollment', async () => {
    const { store, enrollment } = await setup();
    const key = { 'nodeIdentity.machineId': 1, targetProfile: 1 };
    const index = (await models.Enrollment.collection.indexes()).find(value => JSON.stringify(value.key) === JSON.stringify(key));
    await models.Enrollment.collection.dropIndex(index.name);
    try {
        await assert.rejects(store.preEnroll(enrollment), { code: 'TOPOLOGY_EXECUTION_BINDING_INDEX_REQUIRED' });
        assert.equal(await models.Enrollment.countDocuments(), 0);
    } finally { await models.Enrollment.createIndexes(); }
    await store.preEnroll(enrollment);
    const owner = await models.Owner.findOne().lean();
    const alias = new mongoose.Types.ObjectId().toString();
    delete owner._id;
    await models.Owner.create({ ...owner, node: alias });
    const node = await models.HyNode.findOne().lean(); delete node._id;
    const endpoint = { ...ENDPOINT, ip: '192.0.2.18' };
    await models.HyNode.create({ ...node, _id: alias, ip: endpoint.ip });
    const aliasStore = newStore(async (challenge, work) => {
        const proof = evidence(challenge); proof.connectionAttestation.endpoint = { ...endpoint }; return work(proof);
    });
    await assert.rejects(aliasStore.preEnroll(freeze({ ...enrollment, nodeId: alias, endpoint })), { code: 'TOPOLOGY_EXECUTION_BINDING_CONFLICT' });
    assert.equal(await models.Enrollment.countDocuments(), 1);
    assert.equal((await models.Owner.findOne({ node: alias }).lean()).executionBindingCheck, owner.executionBindingCheck,
        'losing alias transaction must roll back its owner CAS');
});

test('physical machine alias is excluded globally even under a different target profile', async () => {
    const { store, enrollment } = await setup();
    await store.preEnroll(enrollment);
    const row = await models.Enrollment.findOne().lean();
    await assert.rejects(models.Enrollment.create({ ...row, _id: randomUUID(),
        nodeId: new mongoose.Types.ObjectId().toString(), targetProfile: 'xray-bridge',
        endpoint: { ...ENDPOINT, ip: '192.0.2.18' },
        nodeIdentity: { ...IDENTITY, sshHostKeySha256: 'f'.repeat(64) },
    }), error => error.code === 11000);
    assert.equal(await models.Enrollment.countDocuments(), 1);
});

test('concurrent insert-only binding writers have one durable winner without replacing IDs', async () => {
    const { store, expected, enrollment } = await setup();
    await store.preEnroll(enrollment);
    const outcomes = await Promise.allSettled([store.createBinding(expected), newStore().createBinding(expected)]);
    assert.equal(outcomes.filter(value => value.status === 'fulfilled').length, 1);
    assert.equal(outcomes.filter(value => value.status === 'rejected').length, 1);
    assert.equal(await models.Binding.countDocuments(), 1);
    const winner = outcomes.find(value => value.status === 'fulfilled').value;
    assert.deepEqual(await newStore().readVerified(expected), winner);
});

test('lock/claim winners between transactional snapshot and CAS abort the entire binding insert', async t => {
    for (const name of ['Lock', 'Operation']) await t.test(name, async () => {
        const { store, expected, enrollment } = await setup();
        await store.preEnroll(enrollment);
        const snapshot = await models.Operation.findOne().lean();
        const Model = models[name];
        const original = Model.updateOne;
        const winningGeneration = randomUUID();
        let injected = false;
        Model.updateOne = async function (...args) {
            if (!injected) {
                injected = true;
                await Model.collection.updateOne({}, { $set: name === 'Lock'
                    ? { generation: winningGeneration, owner: 'winner' } : { attempts: 2, leaseOwner: 'winner' } });
            }
            return original.apply(this, args);
        };
        try { await assert.rejects(store.createBinding(expected), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' }); }
        finally { Model.updateOne = original; }
        assert.equal(injected, true);
        assert.equal(await models.Binding.countDocuments(), 0);
        if (name === 'Lock') {
            assert.equal((await models.Lock.findOne().lean()).generation, winningGeneration);
            assert.deepEqual(await models.Operation.findOne().lean(), snapshot);
        } else assert.equal((await models.Operation.findOne().lean()).leaseOwner, 'winner');
    });
});

function unknownCommit() {
    const error = new mongoose.mongo.MongoServerError({ message: 'injected unknown commit outcome' });
    error.addErrorLabel('UnknownTransactionCommitResult');
    return error;
}
async function injectCommit(work, afterCommit) {
    const start = connection.startSession;
    let calls = 0;
    connection.startSession = async function (...args) {
        const session = await start.apply(this, args);
        const commit = session.commitTransaction.bind(session);
        session.commitTransaction = async options => {
            calls++;
            assert.equal(options.timeoutMS, 5000);
            if (afterCommit) await commit(options);
            else await session.abortTransaction({ timeoutMS: 5000 });
            throw unknownCommit();
        };
        return session;
    };
    try { return await work(() => calls); }
    finally { connection.startSession = start; }
}

test('injected unknown commit is acknowledged only by exact bounded primary-majority readback; no transaction/ID regeneration', async () => {
    const { store, expected, enrollment } = await setup();
    await store.preEnroll(enrollment);
    const commands = [];
    const observe = event => { commands.push({ name: event.commandName, command: event.command }); };
    connection.getClient().on('commandStarted', observe);
    let row;
    try {
        await injectCommit(async count => { row = await store.createBinding(expected); assert.equal(count(), 1); }, true);
    } finally { connection.getClient().off('commandStarted', observe); }
    const committed = commands.find(event => event.name === 'commitTransaction').command;
    assert.equal(committed.writeConcern.w, 'majority');
    assert.ok(committed.maxTimeMS > 0 && committed.maxTimeMS <= 5000);
    const confirmation = commands.find(event => event.name === 'find'
        && event.command.find === models.Binding.collection.name && event.command.autocommit === undefined);
    assert.ok(confirmation, 'confirmation must be outside the transaction');
    assert.equal(confirmation.command.readConcern.level, 'majority');
    assert.equal(confirmation.command.filter._id, (await models.Binding.findOne().lean())._id);
    assert.ok(confirmation.command.maxTimeMS > 0 && confirmation.command.maxTimeMS <= 5000);
    assert.ok(commands.filter(event => event.name === 'find' && event.command.autocommit === undefined)
        .every(event => !event.command.$readPreference || event.command.$readPreference.mode === 'primary'));
    assert.deepEqual(await newStore().readVerified(expected), row);
    assert.equal(await models.Binding.countDocuments(), 1);
});

test('unknown non-commit absence and failed majority confirmation never acknowledge or remove retained ownership', async t => {
    await t.test('absence after injected abort', async () => {
        const { store, expected, enrollment } = await setup(); await store.preEnroll(enrollment);
        const before = await models.Operation.findOne().lean();
        await injectCommit(async count => {
            await assert.rejects(store.createBinding(expected), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
            assert.equal(count(), 1);
        }, false);
        assert.equal(await models.Binding.countDocuments(), 0);
        assert.deepEqual(await models.Operation.findOne().lean(), before);
    });
    await t.test('readback unavailable after actual commit', async () => {
        const { store, expected, enrollment, context } = await setup(); await store.preEnroll(enrollment);
        const find = models.Binding.findOne;
        let readbacks = 0;
        models.Binding.findOne = function (...args) {
            const query = find.apply(this, args);
            query.lean = async function () {
                readbacks++;
                assert.equal(this.getOptions().readConcern.level, 'majority');
                assert.equal(this.getOptions().readPreference.mode, 'primary');
                assert.ok(this.getOptions().maxTimeMS > 0 && this.getOptions().maxTimeMS <= 5000);
                throw new Error('injected primary majority read failure');
            };
            return query;
        };
        try {
            await injectCommit(async count => {
                await assert.rejects(store.createBinding(expected), { code: 'TOPOLOGY_EXECUTION_BINDING_UNCONFIRMED' });
                assert.equal(count(), 1); assert.equal(readbacks, 1);
            }, true);
            const { executor, events } = await assembled(store);
            await assert.rejects(executor.prepare(context), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
            assert.deepEqual(events, []);
        } finally { models.Binding.findOne = find; }
        assert.equal(await models.Binding.countDocuments(), 1);
        assert.equal((await models.Lock.findOne().lean()).generation, expected.generation);
        assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
    });
});

test('authority callback cannot outlive held scope or run later, and incomplete scope leaves no durable enrollment', async () => {
    const { enrollment } = await setup();
    let late, challenge;
    const lateStore = newStore(async (value, callback) => { challenge = value; late = callback; });
    await assert.rejects(lateStore.preEnroll(enrollment), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
    assert.throws(() => late(evidence(challenge)), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
    const original = models.Owner.updateOne;
    let unblock;
    const blocked = new Promise(resolve => { unblock = resolve; });
    models.Owner.updateOne = async function (...args) { await blocked; return original.apply(this, args); };
    const premature = newStore(async (value, callback) => {
        callback(evidence(value));
        setImmediate(unblock);
        // Broken authority returns without awaiting the transaction/readback.
    });
    try { await assert.rejects(premature.preEnroll(enrollment), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' }); }
    finally { unblock(); models.Owner.updateOne = original; }
    assert.equal(await models.Enrollment.countDocuments(), 0);
});

test('actual binding reader rechecks ownership lost during real resolution or local bootstrap before dispatch', async t => {
    for (const hook of ['onResolved', 'onBootstrap']) await t.test(hook, async () => {
        const { store, expected, enrollment, context } = await setup();
        await store.preEnroll(enrollment); const row = await store.createBinding(expected);
        const winner = randomUUID();
        const { executor, events } = await assembled(store, {
            [hook]: async () => models.Lock.collection.updateOne({}, { $set: { generation: winner, owner: 'winner' } }),
        });
        await assert.rejects(executor.prepare(context), { code: 'TOPOLOGY_OPERATION_EXECUTION_FAILED', remoteOutcomeUncertain: true });
        assert.equal(events.filter(event => typeof event === 'object').length, 0);
        if (hook === 'onResolved') assert.equal(events.includes('local-bootstrap'), false);
        assert.equal((await models.Lock.findOne().lean()).generation, winner);
        assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
    });
});

test('confirmation cannot silently accept changed immutable authority metadata hidden from the public executor record', async () => {
    const { store, expected, enrollment } = await setup(); await store.preEnroll(enrollment);
    const find = models.Binding.findOne;
    models.Binding.findOne = function (...args) {
        const query = find.apply(this, args);
        const lean = query.lean;
        query.lean = async function () {
            const row = await lean.call(this);
            return row ? { ...row, maintenanceId: randomUUID() } : row;
        };
        return query;
    };
    try { await assert.rejects(store.createBinding(expected), { code: 'TOPOLOGY_EXECUTION_BINDING_UNCONFIRMED' }); }
    finally { models.Binding.findOne = find; }
    assert.equal(await models.Binding.countDocuments(), 1, 'actual commit remains retained, never deleted after refused confirmation');
});

test('actual unique indexes exclude cross-record attempt and cross-command token reuse', async t => {
    const { store, expected, enrollment } = await setup();
    await store.preEnroll(enrollment); await store.createBinding(expected);
    const original = await models.Binding.findOne().lean();
    for (const key of ['attemptId', 'commandTokens']) await t.test(key, async () => {
        const commandIds = Object.fromEntries(['prepare', 'commit', 'verify', 'rollback', 'close'].map(command => [command, randomUUID()]));
        const clone = { ...original, _id: randomUUID(), operationId: new mongoose.Types.ObjectId().toString(),
            enrollmentId: randomUUID(), attemptId: key === 'attemptId' ? original.attemptId : randomUUID(),
            commandIds, commandTokens: key === 'commandTokens'
                ? [original.commandIds.verify, ...Object.values(commandIds).slice(1)] : Object.values(commandIds) };
        await assert.rejects(models.Binding.create(clone), error => error.code === 11000);
        assert.equal(await models.Binding.countDocuments(), 1);
    });
});

test('durable reader refuses a direct connection that can rewrite primary reads to primaryPreferred', async () => {
    await setup();
    const direct = await mongoose.createConnection(`mongodb://127.0.0.1:${connection.port}/${dbName}?directConnection=true`,
        { serverSelectionTimeoutMS: 1000 }).asPromise();
    try {
        const directModels = Object.fromEntries(Object.entries(models).map(([key, Model]) => [key, direct.model(Model.modelName, Model.schema)]));
        assert.throws(() => new contract.TopologyExecutionBindingStore({ executionContext: PROD,
            withVerifiedAuthority: goodAuthority, ...directModels }), /discovered replica set/);
    } finally { await direct.close(); }
});

test('immutable binding/enrollment models deny document deletion as well as updates, replacements, bulk writes and query deletion', async () => {
    const { store, expected, enrollment } = await setup();
    await store.preEnroll(enrollment);
    await store.createBinding(expected);
    for (const Model of [models.Binding, models.Enrollment]) {
        const document = await Model.findOne();
        await assert.rejects(document.deleteOne(), { code: 'TOPOLOGY_EXECUTION_BINDING_IMMUTABLE' });
        await assert.rejects(Model.updateOne({}, { $set: { predecessorGeneration: randomUUID() } }), { code: 'TOPOLOGY_EXECUTION_BINDING_IMMUTABLE' });
        await assert.rejects(Model.replaceOne({}, document.toObject()), { code: 'TOPOLOGY_EXECUTION_BINDING_IMMUTABLE' });
        await assert.rejects(Model.deleteMany({}), { code: 'TOPOLOGY_EXECUTION_BINDING_IMMUTABLE' });
        await assert.rejects(Model.bulkWrite([{ deleteOne: { filter: {} } }]), { code: 'TOPOLOGY_EXECUTION_BINDING_IMMUTABLE' });
        document.predecessorGeneration = randomUUID();
        await assert.rejects(document.save(), /immutable/i);
        assert.equal(await Model.countDocuments(), 1);
    }
});

// Regression lineage: c3-binding-independent-probes.cjs, real failCommand insert stall.
test('both enrollment and binding inserts honor the five-second driver I/O budget', async t => {
    for (const name of ['Enrollment', 'Binding']) await t.test(name, async () => {
        const { store, expected, enrollment } = await setup();
        if (name === 'Binding') await store.preEnroll(enrollment);
        const collection = models[name].collection;
        const originals = Object.fromEntries(['insertOne', 'insertMany'].map(key => [key, collection[key]]));
        const observed = [];
        for (const key of Object.keys(originals)) collection[key] = function (rows, options, ...rest) {
            observed.push({ timeoutMS: options.timeoutMS, session: Boolean(options.session) });
            return originals[key].call(this, rows, options, ...rest);
        };
        await connection.db.admin().command({ configureFailPoint: 'failCommand', mode: { times: 1 },
            data: { failCommands: ['insert'], blockConnection: true, blockTimeMS: 6500 } });
        let outcome, elapsed;
        try {
            const start = Date.now();
            outcome = await Promise.allSettled([name === 'Binding' ? store.createBinding(expected) : store.preEnroll(enrollment)]);
            elapsed = Date.now() - start;
        } finally {
            Object.assign(collection, originals);
            await connection.db.admin().command({ configureFailPoint: 'failCommand', mode: 'off' });
        }
        assert.equal(outcome[0].status, 'rejected', `stalled ${name} insert was accepted after ${elapsed}ms`);
        assert.equal(outcome[0].reason.code, 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN');
        assert.ok(elapsed >= 4500 && elapsed < 6000, `bounded refusal took ${elapsed}ms`);
        assert.deepEqual(observed, [{ timeoutMS: 5000, session: true }]);
        assert.equal(await models[name].countDocuments(), 0);
        assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
        assert.equal((await models.Lock.findOne().lean()).generation, expected.generation);
    });
});

// Keep the real Mongo reads; delay only delivery of the final owner confirmation.
// This reuses the independent reproducer's precise executor dispatch boundary.
test('expired lease after final confirmation or awaited cleanup never returns binding authority or dispatches', async t => {
    for (const boundary of ['read', 'executor', 'session-cleanup', 'authority-return']) await t.test(boundary, async () => {
        let untilDate, delayed = false;
        const authority = async (challenge, work) => {
            const result = await work(evidence(challenge));
            if (delayed && boundary === 'authority-return') await new Promise(resolve => setTimeout(resolve, 1500));
            return result;
        };
        const { store, expected, enrollment, context } = await setup(authority);
        await store.preEnroll(enrollment); await store.createBinding(expected);
        const execution = boundary === 'executor'
            ? await assembled(store) : null;
        untilDate = new Date(Date.now() + 1200);
        await models.Operation.updateOne({}, { $set: { leaseUntil: untilDate } });
        await models.Lock.updateOne({}, { $set: { leaseUntil: untilDate } });
        const find = models.Owner.findOne;
        const startSession = connection.startSession;
        let confirmations = 0, postcommitWitness = false, commits = 0;
        const committed = event => { if (event.commandName === 'commitTransaction') commits++; };
        if (boundary === 'read') connection.getClient().on('commandSucceeded', committed);
        models.Owner.findOne = function (...args) {
            const query = find.apply(this, args);
            const lean = query.lean;
            query.lean = async function (...leanArgs) {
                const row = await lean.apply(this, leanArgs);
                if (this.getOptions().readConcern?.level !== 'majority') return row;
                // A1 also reads the owner before the transaction. Only the
                // postcommit confirmation carries the committed CAS nonce.
                if (boundary === 'read') {
                    const nonce = this.getFilter().executionBindingCheck;
                    if (typeof nonce !== 'string') return row;
                    assert.equal(this.getOptions().session, undefined);
                    assert.equal(this.getOptions().readPreference.mode, 'primary');
                    assert.equal(commits, 1, 'the actual transaction must have committed');
                    assert.equal(row.executionBindingCheck, nonce);
                    assert.equal(await models.Binding.countDocuments(), 1);
                    postcommitWitness = true;
                }
                confirmations++;
                if (!delayed && (boundary === 'executor' ? execution.events.includes('ssh-adapter') : confirmations === 1)) {
                    delayed = true;
                    if (['read', 'executor'].includes(boundary)) await new Promise(resolve => setTimeout(resolve, 1500));
                }
                return row;
            };
            return query;
        };
        if (boundary === 'session-cleanup') connection.startSession = async function (...args) {
            const session = await startSession.apply(this, args);
            const end = session.endSession.bind(session);
            session.endSession = async (...endArgs) => {
                await end(...endArgs);
                if (delayed) await new Promise(resolve => setTimeout(resolve, 1500));
            };
            return session;
        };
        try {
            await assert.rejects(execution ? execution.executor.prepare(context) : store.readVerified(expected),
                execution ? { code: 'TOPOLOGY_OPERATION_EXECUTION_FAILED', remoteOutcomeUncertain: true }
                    : { code: 'TOPOLOGY_EXECUTION_BINDING_UNCONFIRMED' });
        } finally {
            models.Owner.findOne = find; connection.startSession = startSession;
            if (boundary === 'read') connection.getClient().off('commandSucceeded', committed);
        }
        if (boundary === 'read') assert.equal(postcommitWitness, true, 'expiry fault must fire at postcommit confirmation');
        assert.equal(delayed, true);
        assert.ok(Date.now() > untilDate.getTime(), 'lease must actually expire at this boundary');
        if (execution) assert.equal(execution.events.filter(event => typeof event === 'object').length, 0);
        assert.equal((await models.Lock.findOne().lean()).generation, expected.generation);
        assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
    });
});

test('Mongo IO budget is not a lease expiry during held authority cleanup', async t => {
    for (const action of ['readVerified', 'withReadOnlyVerifiedBinding']) await t.test(action, async () => {
        let armed = false;
        const fixture = await pairedScopes(async () => {
            if (armed) await new Promise(resolve => setTimeout(resolve, 5100));
        });
        const beforeOperation = await models.Operation.findOne().lean();
        const beforeLocks = await models.Lock.find().lean();
        const commands = [];
        const observe = event => {
            if (event.commandName === 'find') commands.push(event.command);
        };
        connection.getClient().on('commandStarted', observe);
        armed = true;
        try {
            for (const state of fixture.states) {
                const start = Date.now();
                const result = action === 'readVerified'
                    ? await fixture.store.readVerified(state.expected)
                    : await fixture.store.withReadOnlyVerifiedBinding(state.expected, async binding => binding);
                assert.ok(Date.now() - start >= 5100, 'actual cleanup must cross the Mongo IO budget');
                assert.deepEqual(result, state.binding);
            }
        } finally { connection.getClient().off('commandStarted', observe); }
        assert.ok(commands.length > 0);
        assert.ok(commands.every(command => command.maxTimeMS > 0 && command.maxTimeMS <= 5000),
            'authority cleanup cannot increase any actual Mongo read deadline');
        const operation = await models.Operation.findOne().lean();
        assert.deepEqual(operation.leaseUntil, beforeOperation.leaseUntil);
        assert.ok(operation.leaseUntil.getTime() > Date.now());
        for (const lock of await models.Lock.find().lean()) {
            const before = beforeLocks.find(row => row.node.equals(lock.node));
            assert.deepEqual(lock.leaseUntil, before.leaseUntil);
            assert.equal(lock.generation, before.generation);
            assert.ok(lock.leaseUntil.getTime() > Date.now());
        }
        assert.equal(operation.heldTopologyAdmission, true);
        assert.equal(await models.Binding.countDocuments(), 2);
    });
});

// Public Mongoose aggregation-pipeline updates bypass ordinary field casting,
// even with runValidators:true. Scalar query equality alone matches array elements.
test('malformed BSON authority arrays never authorize enrollment, binding creation or executor dispatch', async t => {
    const cases = {
        Operation: { leaseOwner: 'worker-17', attempts: 1, heldTopologyAdmission: true, topologyRevision: 17,
            priorDeployedRevision: 16, status: 'preparing', idempotencyKey: null, leaseUntil: null },
        Lock: { owner: 'worker-17', operationId: null, generation: null, remoteUncertain: true, leaseUntil: null, node: null },
        Owner: { owner: 'topology', generation: OWNER_GENERATION, profile: 'xray-main', node: null,
            executionContext: { ...PROD }, nodeIdentity: { ...IDENTITY }, 'adoptionReceipt.toGeneration': OWNER_GENERATION },
    };
    for (const [name, fields] of Object.entries(cases)) for (const key of Object.keys(fields)) {
        await t.test(`${name}.${key}`, async () => {
            const { store, expected, enrollment, context } = await setup();
            await store.preEnroll(enrollment); await store.createBinding(expected);
            const before = await models[name].findOne().lean();
            const value = key.split('.').reduce((row, part) => row[part], before);
            const array = [value, key === 'remoteUncertain' ? false : value];
            await models[name].updateOne({}, [{ $set: { [key]: { $literal: array } } }], { runValidators: true });
            const malformed = await models[name].collection.findOne({});
            assert.deepEqual(key.split('.').reduce((row, part) => row[part], malformed), array);
            const { executor, events } = await assembled(store);
            await assert.rejects(executor.prepare(context), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
            assert.deepEqual(events, []);
            await models.Binding.collection.deleteMany({});
            const operation = await models.Operation.collection.findOne({});
            await assert.rejects(store.createBinding(expected), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
            assert.equal(await models.Binding.countDocuments(), 0);
            assert.deepEqual(await models.Operation.collection.findOne({}), operation, 'failed transaction must roll back all CAS nonces');
            if (name === 'Owner') {
                await models.Enrollment.collection.deleteMany({});
                await assert.rejects(store.preEnroll(enrollment), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
                assert.equal(await models.Enrollment.countDocuments(), 0);
            }
            assert.equal(await models.Lock.countDocuments(), 1);
        });
    }
});

test('only a complete non-null restoration snapshot and coherent adoption receipt authorize the store', async t => {
    const changes = {
        nullSnapshot: { originalSnapshot: null },
        emptySnapshot: { originalSnapshot: {} },
        missingConfig: { originalSnapshot: { unitSha256: '4'.repeat(64), serviceActive: 'active', serviceEnabled: 'enabled' } },
        badConfig: { 'originalSnapshot.configSha256': 'not-a-digest' },
        arrayConfig: { 'originalSnapshot.configSha256': ['3'.repeat(64)] },
        badUnit: { 'originalSnapshot.unitSha256': 'not-a-digest' },
        badActive: { 'originalSnapshot.serviceActive': 'unknown' },
        badEnabled: { 'originalSnapshot.serviceEnabled': 'unknown' },
        nullReceipt: { adoptionReceipt: null },
        emptyReceipt: { adoptionReceipt: { toGeneration: OWNER_GENERATION } },
        badProof: { 'adoptionReceipt.proofId': 'not-a-uuid' },
        arrayProof: { 'adoptionReceipt.proofId': [randomUUID()] },
        badMaintenance: { 'adoptionReceipt.maintenanceId': 'not-a-uuid' },
        badFrom: { 'adoptionReceipt.fromGeneration': 'not-a-uuid' },
        sameGeneration: { 'adoptionReceipt.fromGeneration': OWNER_GENERATION },
        blankInstance: { 'adoptionReceipt.oldBackendInstanceId': '' },
        nonpositivePid: { 'adoptionReceipt.oldPid': 0 },
        fractionalPid: { 'adoptionReceipt.oldPid': 1.5 },
        stringPid: { 'adoptionReceipt.oldPid': '42' },
        blankProcessStart: { 'adoptionReceipt.oldProcessStartTime': '' },
        invalidVerificationDate: { 'adoptionReceipt.verifiedAt': 'yesterday' },
        futureVerificationDate: { 'adoptionReceipt.verifiedAt': new Date(Date.now() + 86400000) },
    };
    for (const [label, update] of Object.entries(changes)) await t.test(label, async () => {
        const { store, expected, enrollment, context } = await setup();
        await store.preEnroll(enrollment); await store.createBinding(expected);
        if (label === 'nullSnapshot') {
            // Original review reproducer: ordinary validated model update + document
            // validation accepted null. Keep that real persisted boundary explicit.
            await models.Owner.updateOne({}, { $set: update }, { runValidators: true });
            await (await models.Owner.findOne()).validate();
        } else await models.Owner.updateOne({}, [{ $set: Object.fromEntries(
            Object.entries(update).map(([key, value]) => [key, { $literal: value }])) }], { runValidators: true });
        const { executor, events } = await assembled(store);
        await assert.rejects(executor.prepare(context), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
        assert.deepEqual(events, []);
        await models.Binding.collection.deleteMany({});
        await assert.rejects(store.createBinding(expected), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
        assert.equal(await models.Binding.countDocuments(), 0);
        await models.Enrollment.collection.deleteMany({});
        await assert.rejects(store.preEnroll(enrollment), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
        assert.equal(await models.Enrollment.countDocuments(), 0);
        assert.equal((await models.Lock.findOne().lean()).generation, expected.generation);
        assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
    });
});

test('majority confirmation refuses authority fields changed after commit, including an array CAS nonce', async t => {
    for (const [name, key] of [['Operation', 'leaseOwner'], ['Lock', 'generation'], ['Owner', 'owner'],
        ['Operation', 'executionBindingCheck'], ['Lock', 'executionBindingCheck'], ['Owner', 'executionBindingCheck'],
        ['Owner', 'originalSnapshot']]) await t.test(`${name}.${key}`, async () => {
        const { store, expected, enrollment } = await setup();
        await store.preEnroll(enrollment);
        const find = models[name].findOne;
        let injected = false, postcommitWitness = false, commits = 0;
        const committed = event => { if (event.commandName === 'commitTransaction') commits++; };
        if (name === 'Owner') connection.getClient().on('commandSucceeded', committed);
        models[name].findOne = function (...args) {
            const query = find.apply(this, args);
            const lean = query.lean;
            query.lean = async function (...leanArgs) {
                if (!injected && this.getOptions().readConcern?.level === 'majority'
                    && (name !== 'Owner' || typeof this.getFilter().executionBindingCheck === 'string')) {
                    const row = await models[name].collection.findOne({});
                    if (name === 'Owner') {
                        assert.equal(commits, 1, 'the actual create transaction must have committed');
                        assert.equal(this.getOptions().session, undefined);
                        assert.equal(this.getOptions().readPreference.mode, 'primary');
                        assert.equal(row.executionBindingCheck, this.getFilter().executionBindingCheck);
                        assert.equal(await models.Binding.countDocuments(), 1);
                        postcommitWitness = true;
                    }
                    injected = true;
                    await models[name].updateOne({}, [{ $set: { [key]: { $literal: key === 'originalSnapshot' ? null : [row[key]] } } }],
                        { runValidators: true });
                }
                return lean.apply(this, leanArgs);
            };
            return query;
        };
        try { await assert.rejects(store.createBinding(expected), { code: 'TOPOLOGY_EXECUTION_BINDING_UNCONFIRMED' }); }
        finally {
            models[name].findOne = find;
            if (name === 'Owner') connection.getClient().off('commandSucceeded', committed);
        }
        if (name === 'Owner') assert.equal(postcommitWitness, true, 'owner fault must fire at postcommit confirmation');
        assert.equal(injected, true);
        assert.equal(await models.Binding.countDocuments(), 1, 'refused readback must retain the real commit');
        assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
        assert.equal(await models.Lock.countDocuments(), 1);
    });
});

test('operation node authority fields are exact scalar values in both transaction and majority readback', async t => {
    for (const phase of ['transaction', 'confirmation']) for (const key of ['node', 'targetProfile', 'candidateHash']) {
        await t.test(`${phase}.${key}`, async () => {
            const { store, expected, enrollment, context } = await setup();
            await store.preEnroll(enrollment); await store.createBinding(expected);
            const operation = await models.Operation.findOne().lean();
            // Pipeline dot paths are object paths, not positional array updates.
            const mutate = () => models.Operation.updateOne({}, [{ $set: { nodes: { $literal:
                operation.nodes.map(node => ({ ...node, [key]: [node[key]] })) } } }], { runValidators: true });
            const find = models.Operation.findOne;
            let injected = false;
            if (phase === 'transaction') await mutate();
            else models.Operation.findOne = function (...args) {
                const query = find.apply(this, args);
                const lean = query.lean;
                query.lean = async function (...leanArgs) {
                    if (!injected && this.getOptions().readConcern?.level === 'majority') {
                        injected = true; await mutate();
                    }
                    return lean.apply(this, leanArgs);
                };
                return query;
            };
            const { executor, events } = await assembled(store);
            try { await assert.rejects(executor.prepare(context), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' }); }
            finally { models.Operation.findOne = find; }
            if (phase === 'confirmation') assert.equal(injected, true);
            assert.deepEqual(events, []);
        });
    }
});

test('real commit writeConcern uncertainty remains conservative with one bounded primary-majority binding confirmation', async () => {
    const { store, expected, enrollment } = await setup();
    await store.preEnroll(enrollment);
    const commands = [];
    const observe = event => commands.push({ name: event.commandName, command: event.command });
    const start = connection.startSession;
    let labels = [];
    connection.startSession = async function (...args) {
        const session = await start.apply(this, args);
        const commit = session.commitTransaction.bind(session);
        session.commitTransaction = async (...commitArgs) => {
            try { return await commit(...commitArgs); }
            catch (error) { labels = error.errorLabels; throw error; }
        };
        return session;
    };
    connection.getClient().on('commandStarted', observe);
    await connection.db.admin().command({ configureFailPoint: 'failCommand', mode: { times: 1 },
        data: { failCommands: ['commitTransaction'], writeConcernError: {
            code: 64, codeName: 'WriteConcernFailed', errmsg: 'local binding regression commit uncertainty',
        } } });
    let outcome;
    try { outcome = (await Promise.allSettled([store.createBinding(expected)]))[0]; }
    finally {
        connection.startSession = start;
        connection.getClient().off('commandStarted', observe);
        await connection.db.admin().command({ configureFailPoint: 'failCommand', mode: 'off' });
    }
    assert.ok(labels.includes('UnknownTransactionCommitResult'), 'server must actually produce unknown commit');
    const readbacks = commands.filter(({ name, command }) => name === 'find'
        && command.find === models.Binding.collection.name && !Object.hasOwn(command, 'autocommit'));
    assert.equal(readbacks.length, 1);
    const confirmation = readbacks[0].command;
    assert.equal(confirmation.readConcern.level, 'majority');
    assert.ok(!confirmation.$readPreference || confirmation.$readPreference.mode === 'primary');
    assert.ok(confirmation.maxTimeMS > 0 && confirmation.maxTimeMS <= 5000);
    assert.equal(commands.filter(({ name }) => name === 'insert').length, 1, 'unknown commit cannot regenerate IDs or retry the transaction');
    const durable = await until(async () => {
        const row = await models.Binding.findOne().read('primary').readConcern('majority').lean();
        assert.ok(row); return row;
    });
    assert.equal(confirmation.filter._id, durable._id);
    if (outcome.status === 'fulfilled') assert.equal(outcome.value.attemptId, durable.attemptId);
    else assert.ok(['TOPOLOGY_EXECUTION_BINDING_UNPROVEN', 'TOPOLOGY_EXECUTION_BINDING_UNCONFIRMED'].includes(outcome.reason.code));
    assert.equal(await models.Binding.countDocuments(), 1);
    assert.equal((await models.Lock.findOne().lean()).generation, expected.generation);
    assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
});

async function terminalFixture(t, { authority = goodAuthority, onCommand, publicOwner = false } = {}) {
    const { fakeRunner } = require('./helpers/topologyTerminalFakeRunner');
    const state = await setup(authority, { publicOwner });
    const { store, expected, enrollment, context } = state;
    await store.preEnroll(enrollment);
    const row = await store.createBinding(expected);
    const localRunner = fakeRunner(t, BOOT);
    const prefix = `runner --command close --operation-id predecessor --node-id ${NODE} --candidate-hash ${expected.candidateHash} --backup-id previous --target-profile xray-main --execution-context ${PROD.hostIdentity} --attempt-id previous --generation ${PREDECESSOR} --predecessor-generation none --command-id previous-close`;
    assert.equal(localRunner.execute(prefix).code, 0);
    const assembledState = await assembled(store, { localRunner, onCommand });
    const { executor } = assembledState;
    const prepared = await executor.prepare(context);
    const lifecycle = { ...context, backupId: prepared.backupId, prepared: prepared.prepared };
    await executor.commit(lifecycle);
    return { ...state, ...assembledState, row, localRunner, prefix, lifecycle };
}

async function settlementPrepared(t, options) {
    const state = await terminalFixture(t, options);
    await state.executor.verify(state.lifecycle);
    const Topology = connection.models.SettlementTopology || connection.model('SettlementTopology',
        require('../models/cascadeTopologyStateModel').schema);
    await Topology.deleteMany({});
    await Topology.create({ _id: 'singleton', revision: 17, deployedRevision: 16, topologyAdmissionCount: 1 });
    await models.Operation.updateOne({}, { $set: { status: 'committing', 'nodes.0.state': 'committed', 'nodes.0.backupId': state.expected.backupId } });
    const { TopologyOperationFinalizationRepository: Repository } = require('../repositories/topologyOperationFinalizationRepository');
    const repository = new Repository({ TopologyOperation: models.Operation, CascadeTopologyState: Topology,
        NodeOperationLock: models.Lock, TopologyConfigOwner: models.Owner,
        TopologyExecutionBinding: models.Binding, TopologyExecutionEnrollment: models.Enrollment });
    const request = { operationId: state.expected.operationId, owner: state.expected.owner,
        leaseUntil: (await models.Operation.findOne().lean()).leaseUntil, topologyRevision: 17, priorDeployedRevision: 16, now: new Date() };
    await repository.beginV2Closure({ ...request, bindings: [state.row] });
    const proof = await state.executor.close(state.lifecycle);
    const sideEffects = { usersVerified: true, pppProof: [], attachVerified: false };
    return { ...state, Topology, repository, request, proof, sideEffects };
}

test('assembled TEST worker uses real Mongo finalizer and real runner while PROD quiescence stays closed', async t => {
    for (const scenario of ['portal', 'non-PPP transit', 'transit producer race']) await t.test(scenario, async t => {
        const transit = scenario !== 'portal', raced = scenario === 'transit producer race';
        const { TEST_TOPOLOGY_EXECUTION_CONTEXT: TEST } = require('../domain/topologyExecutionContext');
        const { TopologyOperationWorker } = require('../workers/topologyOperationWorker');
        const { TopologyOperationFinalizer } = require('../services/topologyOperationFinalizer');
        const { TopologyOperationFinalizationRepository: Repository } = require('../repositories/topologyOperationFinalizationRepository');
        const state = await setup();
        await state.store.preEnroll(state.enrollment); await state.store.createBinding(state.expected);
        // Legacy synthetic settlement-only inventory, not a host-wiring proof.
        // Public TEST enrollment + real-store host assembly is exercised separately
        // by topologyTestHostBinding.test.js; this fixture tests settlement races.
        await models.Operation.collection.updateOne({}, { $set: { executionContext: TEST, status: 'queued', attempts: 0,
            idempotencyKey: `topology:test:revision-17:host-${TEST.hostIdentity}:${randomUUID()}`, leaseOwner: '', leaseUntil: null } });
        await models.Binding.collection.updateOne({}, { $set: { executionContext: TEST.hostIdentity } });
        await models.Enrollment.collection.updateOne({}, { $set: { executionContext: TEST.hostIdentity } });
        await models.Owner.collection.updateOne({}, { $set: { executionContext: TEST } });
        await models.Lock.deleteMany({});
        if (transit) {
            await models.Operation.collection.updateOne({}, { $set: { 'nodes.0.role': 'relay',
                'nodes.0.nodeRef': 'relay-1', 'nodes.0.targetProfile': 'xray-bridge',
                'nodes.0.configPath': '/usr/local/etc/xray-bridge/config.json',
                'nodes.0.serviceUnit': 'xray-bridge.service',
                'nodes.0.serviceUnitPath': '/etc/systemd/system/xray-bridge.service' } });
            await models.HyNode.updateOne({}, { $set: { cascadeRole: 'relay' } });
            const backupId = bindingRecord({ ...state.context, node: { ...frozenNode, targetProfile: 'xray-bridge' } }).backupId;
            await models.Binding.collection.updateOne({}, { $set: { targetProfile: 'xray-bridge', backupId } });
            await models.Enrollment.collection.updateOne({}, { $set: { targetProfile: 'xray-bridge' } });
            await models.Owner.collection.updateOne({}, { $set: { profile: 'xray-bridge' } });
        }
        const { RECORD_KEYS } = require('../models/topologyExecutionBindingContract');
        const bindingRow = await models.Binding.findOne().lean();
        const binding = freeze(Object.fromEntries(RECORD_KEYS.map(key => [key, bindingRow[key]])));
        const lockRepository = new NodeOperationLockRepository({ model: models.Lock });
        let held = 0;
        const assertCurrent = async () => {
            const operation = await models.Operation.findById(binding.operationId).lean();
            const lock = await models.Lock.findOne().lean();
            assert.equal(operation.attempts, binding.attempt); assert.equal(operation.leaseOwner, binding.owner);
            assert.ok(operation.leaseUntil > new Date()); assert.equal(operation.heldTopologyAdmission, true);
            assert.equal(lock.generation, binding.generation); assert.equal(lock.owner, binding.owner); assert.ok(lock.leaseUntil > new Date());
        };
        const reader = {
            async readVerified() { await assertCurrent(); return binding; },
            async readVerifiedConnection() { await assertCurrent(); return freeze({ binding,
                connection: require('./helpers/topologyV2Fixture').SIMULATED_TRUSTED_CONNECTION }); },
            async withVerifiedBinding(expected, work) {
                held++; try { await assertCurrent(); const result = await work(binding, assertCurrent); await assertCurrent(); return result; }
                finally { held--; }
            },
        };
        const runner = require('./helpers/topologyTerminalFakeRunner').fakeRunner(t, BOOT);
        if (transit) runner.put('usr/local/etc/xray-bridge/config.json', '{"old":true}\n');
        assert.equal(runner.execute(`runner --command close --operation-id predecessor --node-id ${NODE} --candidate-hash ${binding.candidateHash} --backup-id previous --target-profile ${binding.targetProfile} --execution-context ${TEST.hostIdentity} --attempt-id previous --generation ${PREDECESSOR} --predecessor-generation none --command-id previous-close`).code, 0);
        const { executor, events } = await assembled(reader, { executionContext: TEST, localRunner: runner });
        const Topology = connection.models.SettlementTopology || connection.model('SettlementTopology', require('../models/cascadeTopologyStateModel').schema);
        await Topology.deleteMany({}); await Topology.create({ _id: 'singleton', revision: 17, deployedRevision: 16, topologyAdmissionCount: 1 });
        const Relay = connection.models.WorkerTransitRelay || connection.model('WorkerTransitRelay', require('../models/relayL2tpStateModel').schema);
        const User = connection.models.WorkerTransitUser || connection.model('WorkerTransitUser', require('../models/l2tpUserModel').schema);
        const L2tpOperation = connection.models.WorkerTransitOperation || connection.model('WorkerTransitOperation', require('../models/l2tpOperationModel').schema);
        for (const model of [Relay, User, L2tpOperation]) await model.deleteMany({});
        if (transit) await Relay.create({ node: NODE, status: 'not_installed', desiredState: 'absent', secretRevision: 4 });
        const { TopologyPppReadinessGate: Gate } = require('../services/topologyPppReadinessGate');
        const gate = new Gate({ RelayL2tpState: Relay, L2tpUser: User, L2tpOperation,
            transportResolver: async () => { throw new Error('non-PPP transit must not resolve transport'); } });
        const { L2tpUserManagementRepository: UserRepository } = require('../repositories/l2tpUserManagementRepository');
        const producer = new UserRepository({ executionContext: TEST, HyNode: models.HyNode,
            RelayL2tpState: Relay, L2tpUser: User, L2tpOperation });
        const finalizer = new TopologyOperationFinalizer({ clock: { now: () => new Date() }, repository: new Repository({
            TopologyOperation: models.Operation, CascadeTopologyState: Topology, RelayL2tpState: Relay, NodeOperationLock: models.Lock,
            HyNode: models.HyNode, L2tpUser: User, L2tpOperation, TopologyConfigOwner: models.Owner, TopologyExecutionBinding: models.Binding, TopologyExecutionEnrollment: models.Enrollment }) });
        const worker = new TopologyOperationWorker({ executionContext: TEST, allowUnprovenTestExecution: true,
            operationRepository: new TopologyOperationRepository({ model: models.Operation }), executor, finalizer,
            workerId: binding.owner, clock: { now: () => new Date() }, leaseMs: 120000,
            lockService: { async acquire({ node, owner, operationId, leaseMs }) {
                const result = await lockRepository.acquireLease({ node, owner, operationId, generation: binding.generation,
                    leaseUntil: new Date(Date.now() + leaseMs) }); return { ok: result.acquired, lock: result.lock };
            }, async renew(request) { return { ok: await lockRepository.renewLease({ ...request, now: new Date(), leaseUntil: new Date(Date.now() + request.leaseMs) }) }; },
            async release() { throw new Error('no separate V2 release'); } },
            userResync: { async resyncPlan() { assert.ok(held); await assertCurrent(); return { ok: true }; } },
            pppReadinessGate: { async verifyPlan(plan) {
                assert.ok(held); await assertCurrent();
                const result = await gate.verifyPlan(plan);
                assert.equal(result.ok, true);
                if (raced) await producer.createUserAndQueueSync({ relayNode: NODE, login: 'worker-race-user',
                    ip: '10.0.0.2', enabled: true, passwordEncrypted: 'synthetic-encrypted-not-a-secret' });
                return result;
            } } });
        const result = await worker.run(binding.operationId);
        assert.equal(result.status, raced ? 'committing' : 'succeeded');
        if (raced) assert.equal(result.errorCode, 'TOPOLOGY_V2_SETTLEMENT_UNCONFIRMED');
        const operation = await models.Operation.findOne().lean();
        assert.equal(operation.heldTopologyAdmission, raced);
        assert.equal(await models.Lock.countDocuments(), raced ? 1 : 0);
        assert.equal((await Topology.findOne().lean()).topologyAdmissionCount, raced ? 1 : 0);
        if (transit && !raced) assert.deepEqual(operation.v2Terminal.sideEffects.skippedPppProof,
            [{ relayNode: NODE, state: 'not_installed', desiredState: 'absent', credentialRevision: 4 }]);
        assert.equal(await User.countDocuments(), raced ? 1 : 0);
        assert.equal(await L2tpOperation.countDocuments({ status: 'queued' }), raced ? 1 : 0);
        assert.deepEqual(events.filter(event => typeof event === 'object').map(event => event.command), ['prepare', 'commit', 'verify', 'close', 'status']);
        const before = [...events];
        if (!raced) {
            assert.equal((await worker.run(binding.operationId)).status, 'succeeded');
            assert.deepEqual(events, before, 'settled replay reads durable outcome without SSH');
        }
    });
});

test('V2 native persisted receipt contracts preserve distinct proof authorities and refuse owner root drift', async t => {
    for (const drift of ['unchanged', 'adoption-proof', 'original-snapshot']) await t.test(drift, async t => {
        const f = await settlementPrepared(t, { publicOwner: true });
        const durable = await models.Binding.findOne().lean();
        const enrolled = await models.Enrollment.findById(durable.enrollmentId).lean();
        const owner = await models.Owner.findOne().lean();
        assert.equal(models.Binding.schema.path('ownerReceiptProofId'), undefined);
        assert.equal(Object.hasOwn(durable, 'ownerReceiptProofId'), false);
        assert.notEqual(durable.proofId, owner.adoptionReceipt.proofId);
        assert.notEqual(enrolled.proofId, owner.adoptionReceipt.proofId);
        const terminal = (await models.Operation.findOne().lean()).v2Terminal;
        assert.deepEqual(terminal.ownerFences[0].adoptionReceipt, owner.adoptionReceipt);
        assert.deepEqual(terminal.ownerFences[0].originalSnapshot, owner.originalSnapshot);
        if (drift !== 'unchanged') {
            const key = drift === 'adoption-proof' ? 'adoptionReceipt.proofId' : 'originalSnapshot.unitSha256';
            const value = drift === 'adoption-proof' ? randomUUID() : 'e'.repeat(64);
            await models.Owner.updateOne({ _id: owner._id }, { $set: { [key]: value } });
            const changed = await models.Owner.findOne().lean();
            assert.equal(key.split('.').reduce((row, part) => row[part], changed), value);
            await assert.rejects(f.repository.probeV2Settlement({ operationId: f.request.operationId }),
                { code: 'TOPOLOGY_V2_SETTLEMENT_UNCONFIRMED' });
            await assert.rejects(f.repository.persistV2TerminalProofs({ ...f.request, proofs: [f.proof], sideEffects: f.sideEffects }),
                { code: 'TOPOLOGY_V2_SETTLEMENT_UNCONFIRMED' });
            assert.deepEqual((await models.Operation.findOne().lean()).v2Terminal, terminal);
            assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
            assert.equal(await models.Lock.countDocuments(), 1);
            assert.equal((await f.Topology.findOne().lean()).topologyAdmissionCount, 1);
        } else {
            await f.repository.persistV2TerminalProofs({ ...f.request, proofs: [f.proof], sideEffects: f.sideEffects });
            assert.ok(await f.repository.finalizeV2Succeeded(f.request));
            assert.equal((await f.repository.probeV2Settlement({ operationId: f.request.operationId })).status, 'succeeded');
            assert.equal(await models.Lock.countDocuments(), 0);
            assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, false);
        }
    });
});

test('V2 settlement rejects forged proof, changed bindings, ownership and lease fences without partial publication', async t => {
    for (const fault of ['unbranded', 'close-id', 'boot', 'attempt', 'operation', 'foreign-lock', 'expired-lock',
        'expired-lease', 'array-status', 'owner-snapshot', 'topology-drift', 'transaction-abort']) await t.test(fault, async t => {
        const f = await settlementPrepared(t);
        if (fault === 'unbranded') {
            await assert.rejects(f.repository.persistV2TerminalProofs({ ...f.request, sideEffects: f.sideEffects, proofs: [{ ...f.proof }] }));
        } else {
            await f.repository.persistV2TerminalProofs({ ...f.request, sideEffects: f.sideEffects, proofs: [f.proof] });
            const proofField = { 'close-id': 'commandId', boot: 'bootId', attempt: 'attemptId', operation: 'operationId' }[fault];
            if (proofField) await models.Operation.collection.updateOne({}, { $set: { [`v2Terminal.proofs.0.${proofField}`]: randomUUID() } });
            if (fault === 'foreign-lock') await models.Lock.collection.updateOne({}, { $set: { generation: randomUUID(), owner: 'winner' } });
            if (fault === 'expired-lock') await models.Lock.updateOne({}, { $set: { leaseUntil: new Date(0) } });
            if (fault === 'expired-lease') await models.Operation.updateOne({}, { $set: { leaseUntil: new Date(0) } });
            if (fault === 'array-status') await models.Operation.collection.updateOne({}, { $set: { status: ['committing'] } });
            if (fault === 'owner-snapshot') await models.Owner.updateOne({}, { $set: { 'originalSnapshot.configSha256': 'f'.repeat(64) } });
            if (fault === 'topology-drift') await f.Topology.updateOne({}, { $set: { revision: 18 } });
            const before = await Promise.all([models.Operation, models.Lock, models.Owner, f.Topology].map(model => model.findOne().lean()));
            const original = f.Topology.updateOne;
            if (fault === 'transaction-abort') f.Topology.updateOne = async () => { throw new Error('local injected publication failure'); };
            try { await assert.rejects(f.repository.finalizeV2Succeeded(f.request)); }
            finally { f.Topology.updateOne = original; }
            assert.deepEqual(await Promise.all([models.Operation, models.Lock, models.Owner, f.Topology].map(model => model.findOne().lean())), before);
        }
        assert.equal(await models.Lock.countDocuments(), 1);
        assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
        assert.equal((await f.Topology.findOne().lean()).topologyAdmissionCount, 1);
    });
});

test('V2 relay settlement fences the proved PPP credential revision in the publication transaction', async t => {
    for (const drift of [false, true]) await t.test(drift ? 'credential drift retains locks and admission' : 'exact PPP revision settles', async t => {
        const state = await setup();
        const node = freeze({ ...frozenNode, role: 'relay', nodeRef: 'relay-1', targetProfile: 'xray-bridge',
            configPath: '/usr/local/etc/xray-bridge/config.json', serviceUnit: 'xray-bridge.service',
            serviceUnitPath: '/etc/systemd/system/xray-bridge.service' });
        await models.Operation.collection.updateOne({}, { $set: { 'nodes.0.role': 'relay', 'nodes.0.nodeRef': 'relay-1', 'nodes.0.targetProfile': 'xray-bridge' } });
        await models.Owner.collection.updateOne({}, { $set: { profile: 'xray-bridge' } });
        await models.HyNode.updateOne({}, { $set: { cascadeRole: 'relay' } });
        const context = { ...state.context, node };
        const { attemptId: _a, predecessorGeneration: _p, commandIds: _c, bootId: _b, maintenanceId: _m, ...expected } = bindingRecord(context, PROD.hostIdentity);
        await state.store.preEnroll(freeze({ ...state.enrollment, targetProfile: 'xray-bridge' }));
        const binding = await state.store.createBinding(freeze(expected));
        const runner = require('./helpers/topologyTerminalFakeRunner').fakeRunner(t, BOOT);
        runner.put('usr/local/etc/xray-bridge/config.json', '{"old":true}\n');
        assert.equal(runner.execute(`runner --command close --operation-id predecessor --node-id ${NODE} --candidate-hash ${expected.candidateHash} --backup-id previous --target-profile xray-bridge --execution-context ${PROD.hostIdentity} --attempt-id previous --generation ${PREDECESSOR} --predecessor-generation none --command-id previous-close`).code, 0);
        const { executor } = await assembled(state.store, { localRunner: runner });
        const prepared = await executor.prepare(context);
        const lifecycle = { ...context, backupId: prepared.backupId, prepared: prepared.prepared };
        await executor.commit(lifecycle); await executor.verify(lifecycle);
        await models.Operation.updateOne({}, { $set: { status: 'committing', 'nodes.0.state': 'committed', 'nodes.0.backupId': expected.backupId } });
        const Topology = connection.models.SettlementTopology || connection.model('SettlementTopology', require('../models/cascadeTopologyStateModel').schema);
        const Relay = connection.models.SettlementRelay || connection.model('SettlementRelay', require('../models/relayL2tpStateModel').schema);
        await Topology.deleteMany({}); await Relay.deleteMany({});
        await Topology.create({ _id: 'singleton', revision: 17, deployedRevision: 16, topologyAdmissionCount: 1 });
        await Relay.create({ node: NODE, status: 'installed', desiredState: 'installed', secretRevision: 4, routeGroup: new mongoose.Types.ObjectId() });
        const { TopologyOperationFinalizationRepository: Repository } = require('../repositories/topologyOperationFinalizationRepository');
        const repository = new Repository({ TopologyOperation: models.Operation, CascadeTopologyState: Topology, RelayL2tpState: Relay,
            NodeOperationLock: models.Lock, TopologyConfigOwner: models.Owner, TopologyExecutionBinding: models.Binding, TopologyExecutionEnrollment: models.Enrollment });
        const request = { operationId: expected.operationId, owner: expected.owner,
            leaseUntil: (await models.Operation.findOne().lean()).leaseUntil, topologyRevision: 17, priorDeployedRevision: 16, now: new Date() };
        await repository.beginV2Closure({ ...request, bindings: [binding] });
        const sideEffects = await executor.withVerifiedMutationScope([lifecycle], async assertCurrent => {
            await assertCurrent();
            assert.equal((await models.Lock.findOne().lean()).generation, binding.generation);
            assert.equal((await models.Owner.findOne().lean()).owner, 'topology');
            return { usersVerified: true, pppProof: [{ relayNode: NODE, credentialRevision: 4 }], attachVerified: false };
        });
        const proof = await executor.close(lifecycle);
        const recoveryCommands = [], observeRecovery = event => recoveryCommands.push(event.commandName);
        connection.getClient().on('commandStarted', observeRecovery);
        try { assert.equal((await executor.probeTerminalBinding(binding, 'relay')).commandId, binding.commandIds.close); }
        finally { connection.getClient().off('commandStarted', observeRecovery); }
        assert.deepEqual(recoveryCommands.filter(name => ['update', 'insert', 'delete', 'commitTransaction', 'abortTransaction'].includes(name)), [],
            'terminal recovery must use read-only durable authority checks, not binding CAS transactions');
        await repository.persistV2TerminalProofs({ ...request, proofs: [proof], sideEffects });
        if (drift) await Relay.updateOne({}, { $inc: { secretRevision: 1 } });
        if (drift) {
            await assert.rejects(repository.finalizeV2Succeeded(request));
            assert.equal(await models.Lock.countDocuments(), 1);
            assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
            assert.equal((await Topology.findOne().lean()).topologyAdmissionCount, 1);
        } else {
            assert.ok(await repository.finalizeV2Succeeded(request));
            assert.equal(await models.Lock.countDocuments(), 0);
            assert.equal((await Relay.findOne().lean()).secretRevision, 4);
        }
    });
});

test('V2 public finalization rejects supplied sessions and symbol capabilities before any publication', async t => {
    for (const active of [false, true]) await t.test(active ? 'foreign active session' : 'nonactive session', async t => {
        const f = await terminalFixture(t);
        await f.executor.verify(f.lifecycle);
        const Topology = connection.models.SettlementTopology || connection.model('SettlementTopology', require('../models/cascadeTopologyStateModel').schema);
        await Topology.deleteMany({});
        await Topology.create({ _id: 'singleton', revision: 17, deployedRevision: 16, topologyAdmissionCount: 1 });
        await models.Operation.updateOne({}, { $set: { status: 'committing', 'nodes.0.state': 'committed', 'nodes.0.backupId': f.expected.backupId } });
        const { TopologyOperationFinalizationRepository: Repository } = require('../repositories/topologyOperationFinalizationRepository');
        const { TopologyOperationFinalizer: Finalizer } = require('../services/topologyOperationFinalizer');
        const repository = new Repository({ TopologyOperation: models.Operation, CascadeTopologyState: Topology,
            NodeOperationLock: models.Lock, TopologyConfigOwner: models.Owner,
            TopologyExecutionBinding: models.Binding, TopologyExecutionEnrollment: models.Enrollment });
        const request = { operationId: f.expected.operationId, owner: f.expected.owner,
            leaseUntil: (await models.Operation.findOne().lean()).leaseUntil, topologyRevision: 17, priorDeployedRevision: 16 };
        const finalizer = new Finalizer({ repository, clock: { now: () => new Date() } });
        await finalizer.beginV2Closure({ ...request, bindings: [f.row] });
        assert.equal(await finalizer.finalizeSucceeded(request), null);
        const before = await Promise.all([models.Operation, Topology, models.Lock].map(model => model.findOne().lean()));
        const session = await connection.startSession();
        if (active) session.startTransaction();
        const settlement = require('../repositories/topologyV2Settlement');
        // Exercise the original exported bypass if present, plus arbitrary
        // symbol/session attempts after it is removed. inTransaction is not authority.
        const capability = settlement.SESSION ?? Symbol('V2_SETTLEMENT_SESSION');
        const commands = [], observe = event => commands.push(event.commandName);
        connection.getClient().on('commandStarted', observe);
        try {
            await assert.rejects(finalizer.finalizeSucceeded({ ...request, [capability]: session }), TypeError);
            await assert.rejects(repository.finalizeSucceeded({ ...request, now: new Date(), [capability]: session }), TypeError);
            await assert.rejects(finalizer.finalizeSucceeded({ ...request, session }), TypeError);
            await assert.rejects(repository.finalizeSucceeded({ ...request, now: new Date(), session }), TypeError);
            assert.deepEqual(commands, [], 'public capability rejection must happen before database access');
        } finally {
            connection.getClient().off('commandStarted', observe);
            if (session.inTransaction()) await session.abortTransaction();
            await session.endSession();
        }
        assert.equal(Object.hasOwn(settlement, 'SESSION'), false);
        assert.deepEqual(await Promise.all([models.Operation, Topology, models.Lock].map(model => model.findOne().lean())), before);
        assert.deepEqual(f.events.filter(e => e && typeof e === 'object').map(e => e.command), ['prepare', 'commit', 'verify']);
        assert.equal(before[0].v2Terminal.state, 'closing'); assert.deepEqual(before[0].v2Terminal.proofs, []);
    });
});

test('V2 skipped PPP epoch rejects actual user producer races across persistence and settlement', async t => {
    for (const timing of ['before-gate', 'during-gate', 'last-gate-read', 'before-persist', 'during-persist',
        'after-persist', 'during-settle', 'epoch-before-persist', 'epoch-after-persist', 'unchanged', 'missing', 'missing-replaced']) await t.test(timing, async t => {
        const state = await setup();
        const node = freeze({ ...frozenNode, role: 'relay', nodeRef: 'relay-1', targetProfile: 'xray-bridge',
            configPath: '/usr/local/etc/xray-bridge/config.json', serviceUnit: 'xray-bridge.service',
            serviceUnitPath: '/etc/systemd/system/xray-bridge.service' });
        await models.Operation.collection.updateOne({}, { $set: { 'nodes.0.role': 'relay', 'nodes.0.nodeRef': 'relay-1', 'nodes.0.targetProfile': 'xray-bridge' } });
        await models.Owner.collection.updateOne({}, { $set: { profile: 'xray-bridge' } });
        await models.HyNode.updateOne({}, { $set: { cascadeRole: 'relay' } });
        const context = { ...state.context, node };
        const { attemptId: _a, predecessorGeneration: _p, commandIds: _c, bootId: _b, maintenanceId: _m, ...expected } = bindingRecord(context, PROD.hostIdentity);
        await state.store.preEnroll(freeze({ ...state.enrollment, targetProfile: 'xray-bridge' }));
        const binding = await state.store.createBinding(freeze(expected));
        const runner = require('./helpers/topologyTerminalFakeRunner').fakeRunner(t, BOOT);
        runner.put('usr/local/etc/xray-bridge/config.json', '{"old":true}\n');
        assert.equal(runner.execute('runner --command close --operation-id predecessor --node-id ' + NODE + ' --candidate-hash ' + expected.candidateHash + ' --backup-id previous --target-profile xray-bridge --execution-context ' + PROD.hostIdentity + ' --attempt-id previous --generation ' + PREDECESSOR + ' --predecessor-generation none --command-id previous-close').code, 0);
        const { executor } = await assembled(state.store, { localRunner: runner });
        const prepared = await executor.prepare(context);
        const lifecycle = { ...context, backupId: prepared.backupId, prepared: prepared.prepared };
        await executor.commit(lifecycle); await executor.verify(lifecycle);
        await models.Operation.updateOne({}, { $set: { status: 'committing', 'nodes.0.state': 'committed', 'nodes.0.backupId': expected.backupId } });
        const Topology = connection.models.ReviewTopology || connection.model('ReviewTopology', require('../models/cascadeTopologyStateModel').schema);
        const Relay = connection.models.ReviewRelay || connection.model('ReviewRelay', require('../models/relayL2tpStateModel').schema);
        const User = connection.models.ReviewUser || connection.model('ReviewUser', require('../models/l2tpUserModel').schema);
        const Operation = connection.models.ReviewL2tpOperation || connection.model('ReviewL2tpOperation', require('../models/l2tpOperationModel').schema);
        for (const model of [Topology, Relay, User, Operation]) await model.deleteMany({});
        await Topology.create({ _id: 'singleton', revision: 17, deployedRevision: 16, topologyAdmissionCount: 1 });
        await Relay.create({ node: NODE, status: 'not_installed', desiredState: 'absent', secretRevision: 4, routeGroup: new mongoose.Types.ObjectId() });
        const { TopologyOperationFinalizationRepository: Repository } = require('../repositories/topologyOperationFinalizationRepository');
        const repository = new Repository({ TopologyOperation: models.Operation, CascadeTopologyState: Topology, RelayL2tpState: Relay,
            NodeOperationLock: models.Lock, TopologyConfigOwner: models.Owner,
            TopologyExecutionBinding: models.Binding, TopologyExecutionEnrollment: models.Enrollment,
            HyNode: models.HyNode, L2tpUser: User, L2tpOperation: Operation });
        assert.ok(repository.HyNode === models.HyNode, 'settlement retains the actual node inventory');
        assert.ok(repository.L2tpUser === User, 'settlement retains the actual credential producer model');
        assert.ok(repository.L2tpOperation === Operation, 'settlement retains the actual sync queue model');
        const request = { operationId: expected.operationId, owner: expected.owner,
            leaseUntil: (await models.Operation.findOne().lean()).leaseUntil, topologyRevision: 17, priorDeployedRevision: 16, now: new Date() };
        await repository.beginV2Closure({ ...request, bindings: [binding] });
        const { TopologyPppReadinessGate: Gate } = require('../services/topologyPppReadinessGate');
        const gate = new Gate({ RelayL2tpState: Relay, L2tpUser: User, L2tpOperation: Operation,
            transportResolver: async () => { throw new Error('absent relay should not use transport'); } });
        const missing = timing.startsWith('missing');
        if (missing) await Relay.deleteMany({});
        const plan = missing ? { staged: true, nodes: [frozenNode, node] } : { nodes: [node] };
        const { L2tpUserManagementRepository: UserRepository } = require('../repositories/l2tpUserManagementRepository');
        const userRepository = new UserRepository({ executionContext: PROD, HyNode: models.HyNode,
            L2tpUser: User, RelayL2tpState: Relay, L2tpOperation: Operation });
        const addUser = () => userRepository.createUserAndQueueSync({ relayNode: NODE, login: 'review-user',
            ip: '10.0.0.2', enabled: true, passwordEncrypted: 'synthetic-encrypted-not-a-secret' });
        const epochOnly = timing.startsWith('epoch-');
        const produce = async () => {
            await addUser();
            if (epochOnly) {
                // Simulate completed/removed successor work without resetting
                // its monotonic credential epoch. A clean CURRENT gate must
                // not replace the original checked epoch at settlement.
                await User.deleteMany({}); await Operation.deleteMany({});
            }
        };
        if (timing === 'before-gate') await addUser();
        const find = Relay.findOne;
        let gateReads = 0, gateProof;
        // Real reads and real producer: suspend delivery, not the Mongo result.
        if (['during-gate', 'last-gate-read'].includes(timing)) Relay.findOne = function (...args) {
            const query = find.apply(this, args), lean = query.lean;
            const read = ++gateReads;
            query.lean = async function (...args) {
                const result = await lean.apply(this, args);
                if (read === (timing === 'during-gate' ? 1 : 2)) await addUser();
                return result;
            };
            return query;
        };
        try { gateProof = await executor.withVerifiedMutationScope([lifecycle], () => gate.verifyPlan(plan)); }
        finally { Relay.findOne = find; }
        const gateRefused = ['before-gate', 'during-gate'].includes(timing);
        assert.equal(gateProof.ok, !gateRefused);
        if (!gateRefused) {
            assert.deepEqual(gateProof.relayRevisions, []);
            if (!missing) assert.deepEqual(gateProof.skippedRelayRevisions,
                [{ relayNode: NODE, state: 'not_installed', desiredState: 'absent', credentialRevision: 4 }]);
            const sideEffects = { usersVerified: true, pppProof: gateProof.relayRevisions,
                ...(gateProof.skippedRelayRevisions ? { skippedPppProof: gateProof.skippedRelayRevisions } : {}), attachVerified: false };
            const proof = await executor.close(lifecycle);
            if (timing === 'missing-replaced') await Relay.create({ node: NODE, status: 'not_installed',
                desiredState: 'absent', secretRevision: 4, routeGroup: new mongoose.Types.ObjectId() });
            if (['before-persist', 'epoch-before-persist'].includes(timing)) await produce();
            const raceWrite = async work => {
                const update = Relay.updateOne;
                let injected = false;
                Relay.updateOne = async function (...args) {
                    if (!injected) { injected = true; await addUser(); }
                    return update.apply(this, args);
                };
                try { await assert.rejects(work()); }
                finally { Relay.updateOne = update; }
                assert.equal(injected, true, 'race must reach the real transactional state fence');
            };
            const persist = () => repository.persistV2TerminalProofs({ ...request, proofs: [proof], sideEffects });
            if (timing === 'during-persist') await raceWrite(persist);
            else if (missing || ['before-persist', 'last-gate-read', 'epoch-before-persist'].includes(timing)) {
                await assert.rejects(persist(), { code: 'TOPOLOGY_V2_SETTLEMENT_UNCONFIRMED' });
            } else {
                await persist();
                const durable = (await models.Operation.findOne().lean()).v2Terminal.sideEffects;
                assert.deepEqual(durable.skippedPppProof, sideEffects.skippedPppProof);
                if (['after-persist', 'epoch-after-persist'].includes(timing)) {
                    await produce();
                    await assert.rejects(repository.finalizeV2Succeeded(request), { code: 'TOPOLOGY_V2_SETTLEMENT_UNCONFIRMED' });
                } else if (timing === 'during-settle') await raceWrite(() => repository.finalizeV2Succeeded(request));
                else assert.ok(await repository.finalizeV2Succeeded(request));
            }
        }
        const retained = timing !== 'unchanged', produced = retained && !missing;
        assert.equal((await Relay.findOne().lean())?.secretRevision,
            timing === 'missing' ? undefined : produced ? 5 : 4);
        if (!missing) assert.equal((await gate.verifyPlan(plan)).ok, epochOnly || !produced);
        const operation = await models.Operation.findOne().lean();
        assert.equal(operation.status, retained ? 'committing' : 'succeeded');
        assert.equal(operation.heldTopologyAdmission, retained);
        assert.equal(await models.Lock.countDocuments(), retained ? 1 : 0);
        assert.equal((await Topology.findOne().lean()).topologyAdmissionCount, retained ? 1 : 0);
        assert.equal(await User.countDocuments(), produced && !epochOnly ? 1 : 0);
        assert.equal(await Operation.countDocuments({ status: 'queued' }), produced && !epochOnly ? 1 : 0);
        if (missing) assert.equal(await Relay.countDocuments(), timing === 'missing' ? 0 : 1, 'never create/adopt missing state to settle');
    });
});

test('V2 closing intent cannot be reclaimed after expiry and recovery never allocates replacement IDs', async t => {
    const f = await settlementPrepared(t);
    await models.Operation.updateOne({}, { $set: { leaseUntil: new Date(0) } });
    const before = await models.Operation.findOne().lean();
    const repository = new TopologyOperationRepository({ model: models.Operation });
    assert.equal(await repository.claim({ operationId: f.request.operationId, executionContext: PROD,
        owner: 'replacement-worker', now: new Date(), leaseMs: 120000 }), null);
    assert.deepEqual(await models.Operation.findOne().lean(), before);
    const bindingBefore = await models.Binding.findOne().lean();
    const eventsBefore = f.events.length;
    const recovery = await f.repository.probeV2Settlement({ operationId: f.request.operationId });
    await assert.rejects(f.executor.probeTerminalBinding(recovery.terminal.bindings[0]));
    assert.equal(f.events.length, eventsBefore, 'expired authority refuses before connection/bootstrap/transport');
    assert.deepEqual(await models.Binding.findOne().lean(), bindingBefore);
    assert.deepEqual(await models.Operation.findOne().lean(), before);
    assert.equal(await models.Lock.countDocuments(), 1);
});

test('V2 unknown commit never retries or aborts after the attempted atomic settlement', async t => {
    const f = await settlementPrepared(t);
    await f.repository.persistV2TerminalProofs({ ...f.request, sideEffects: f.sideEffects, proofs: [f.proof] });
    const commands = [], observe = event => commands.push(event.commandName);
    await connection.getClient().db('admin').command({ configureFailPoint: 'failCommand', mode: { times: 1 },
        data: { failCommands: ['commitTransaction'], writeConcernError: { code: 64, codeName: 'WriteConcernFailed', errmsg: 'local synthetic uncertainty' },
            errorLabels: ['UnknownTransactionCommitResult'] } });
    connection.getClient().on('commandStarted', observe);
    try { await assert.rejects(f.repository.finalizeV2Succeeded(f.request)); }
    finally {
        connection.getClient().off('commandStarted', observe);
        await connection.getClient().db('admin').command({ configureFailPoint: 'failCommand', mode: 'off' });
    }
    assert.equal(commands.filter(name => name === 'commitTransaction').length, 1);
    assert.equal(commands.includes('abortTransaction'), false);
    const operation = await models.Operation.findOne().lean();
    assert.equal((await models.Owner.findOne().lean()).owner, 'topology');
    if (operation.status === 'committing') {
        assert.equal(operation.heldTopologyAdmission, true);
        assert.equal(await models.Lock.countDocuments(), 1);
        assert.equal((await f.Topology.findOne().lean()).topologyAdmissionCount, 1);
    } else {
        assert.equal(operation.status, 'succeeded');
        assert.equal(operation.heldTopologyAdmission, false);
        assert.equal(await models.Lock.countDocuments(), 0);
        assert.equal((await f.Topology.findOne().lean()).topologyAdmissionCount, 0);
    }
});

test('V2 settlement readback uncertainty makes one commit and recovery only reads exact durable outcome', async t => {
    const f = await settlementPrepared(t);
    await f.repository.persistV2TerminalProofs({ ...f.request, sideEffects: f.sideEffects, proofs: [f.proof] });
    const commands = [], observe = event => commands.push(event.commandName);
    const original = models.Operation.findOne;
    models.Operation.findOne = function (...args) {
        const query = original.apply(this, args), lean = query.lean;
        query.lean = function (...args) {
            if (query.getOptions().readConcern?.level === 'majority') throw new Error('injected primary-majority read failure');
            return lean.apply(this, args);
        }; return query;
    };
    connection.getClient().on('commandStarted', observe);
    try { await assert.rejects(f.repository.finalizeV2Succeeded(f.request)); }
    finally { models.Operation.findOne = original; connection.getClient().off('commandStarted', observe); }
    assert.equal(commands.filter(name => name === 'commitTransaction').length, 1);
    assert.equal(commands.includes('abortTransaction'), false);
    const after = await Promise.all([models.Operation, models.Lock, models.Owner, f.Topology].map(model => model.findOne().lean()));
    assert.equal(after[0].status, 'succeeded');
    assert.equal(after[1], null);
    assert.equal(after[2].owner, 'topology');
    assert.equal(after[3].topologyAdmissionCount, 0);
    assert.equal((await f.repository.probeV2Settlement({ operationId: f.request.operationId })).retained, false);
    assert.equal((await f.repository.probeV2Settlement({ operationId: f.request.operationId })).status, 'succeeded');
    assert.deepEqual(await Promise.all([models.Operation, models.Lock, models.Owner, f.Topology].map(model => model.findOne().lean())), after);
});

test('V2 settlement refuses terminal proof without durable user and PPP evidence', async t => {
    const state = await terminalFixture(t);
    await state.executor.verify(state.lifecycle);
    const Topology = connection.models.SettlementTopology || connection.model('SettlementTopology',
        require('../models/cascadeTopologyStateModel').schema);
    await Topology.deleteMany({});
    await Topology.create({ _id: 'singleton', revision: 17, deployedRevision: 16, topologyAdmissionCount: 1 });
    await models.Operation.updateOne({}, { $set: { status: 'committing', 'nodes.0.state': 'committed', 'nodes.0.backupId': state.expected.backupId } });
    const { TopologyOperationFinalizationRepository: Repository } = require('../repositories/topologyOperationFinalizationRepository');
    const repository = new Repository({ TopologyOperation: models.Operation, CascadeTopologyState: Topology,
        NodeOperationLock: models.Lock, TopologyConfigOwner: models.Owner,
        TopologyExecutionBinding: models.Binding, TopologyExecutionEnrollment: models.Enrollment });
    const request = { operationId: state.expected.operationId, owner: state.expected.owner,
        leaseUntil: (await models.Operation.findOne().lean()).leaseUntil, topologyRevision: 17, priorDeployedRevision: 16, now: new Date() };
    await repository.beginV2Closure({ ...request, bindings: [state.row] });
    const proof = await state.executor.close(state.lifecycle);
    await assert.rejects(repository.persistV2TerminalProofs({ ...request, proofs: [proof] }));
    assert.equal(await models.Lock.countDocuments(), 1);
    assert.equal((await models.Operation.findOne().lean()).v2Terminal.state, 'closing');
});

test('V2 settlement atomically publishes exact real-executor close proofs and retains permanent topology ownership', async t => {
    const { TopologyOperationFinalizationRepository } = require('../repositories/topologyOperationFinalizationRepository');
    const { executor, lifecycle, row, expected, localRunner } = await terminalFixture(t);
    await executor.verify(lifecycle);
    const Topology = connection.models.SettlementTopology || connection.model('SettlementTopology',
        require('../models/cascadeTopologyStateModel').schema);
    await Topology.deleteMany({});
    await Topology.create({ _id: 'singleton', revision: 17, deployedRevision: 16, topologyAdmissionCount: 1 });
    await models.Operation.updateOne({}, { $set: { status: 'committing', 'nodes.0.state': 'committed',
        'nodes.0.backupId': expected.backupId } });
    const repository = new TopologyOperationFinalizationRepository({ TopologyOperation: models.Operation,
        CascadeTopologyState: Topology, NodeOperationLock: models.Lock, TopologyConfigOwner: models.Owner,
        TopologyExecutionBinding: models.Binding, TopologyExecutionEnrollment: models.Enrollment });
    const request = { operationId: expected.operationId, owner: expected.owner,
        leaseUntil: (await models.Operation.findOne().lean()).leaseUntil,
        topologyRevision: 17, priorDeployedRevision: 16, now: new Date() };
    assert.equal(typeof repository.beginV2Closure, 'function', 'missing durable pre-close boundary');
    assert.ok(await repository.beginV2Closure({ ...request, bindings: [row] }));
    const proof = await executor.close(lifecycle);
    assert.ok(await repository.persistV2TerminalProofs({ ...request, proofs: [proof],
        sideEffects: { usersVerified: true, pppProof: [], attachVerified: false } }));
    assert.equal(await models.Lock.countDocuments(), 1, 'proof persistence must not release');
    assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
    assert.ok(await repository.finalizeV2Succeeded(request));
    const operation = await models.Operation.findOne().lean();
    assert.equal(operation.status, 'succeeded');
    assert.equal(operation.heldTopologyAdmission, false);
    assert.deepEqual(operation.v2Terminal.proofs, [proof]);
    assert.equal(await models.Lock.countDocuments(), 0);
    const owner = await models.Owner.findOne().lean();
    assert.equal(owner.owner, 'topology', 'closing a generation is not classic handback');
    assert.equal(owner.generation, OWNER_GENERATION);
    assert.equal(owner.lastSettledOperation, expected.operationId);
    assert.equal(owner.lastSettledGeneration, expected.generation);
    assert.equal((await Topology.findById('singleton').lean()).topologyAdmissionCount, 0);
    assert.equal((await Topology.findById('singleton').lean()).deployedRevision, 17);
    const firstId = (await models.Binding.findOne().lean())._id;
    const successorAuthority = async (challenge, work) => work(evidence(challenge, {
        predecessor: { bindingId: firstId, generation: row.generation, headGeneration: row.generation,
            bootId: BOOT, status: 'terminal', receipt: proof },
    }));
    const store = newStore(successorAuthority);
    const operationId = new mongoose.Types.ObjectId().toString();
    const operationRepository = new TopologyOperationRepository({ model: models.Operation });
    await connection.transaction(async session => {
        await operationRepository.createFrozen({ operationId, executionContext: PROD,
            idempotencyKey: `topology:production:revision-18:host-${PROD.hostIdentity}:${randomUUID()}`,
            topologyRevision: 18, priorDeployedRevision: 17, nodes: [frozenNode], heldTopologyAdmission: true,
            admissionFingerprint: 'f'.repeat(64), session });
        await Topology.updateOne({ _id: 'singleton', topologyAdmissionCount: 0 },
            { $set: { revision: 18, topologyAdmissionCount: 1 } }, { session });
    });
    await operationRepository.claim({ operationId, executionContext: PROD, owner: 'worker-18', now: new Date(), leaseMs: 120000 });
    const generation = randomUUID();
    await new NodeOperationLockRepository({ model: models.Lock }).acquireLease({ node: NODE, operationId,
        owner: 'worker-18', generation, leaseUntil: new Date(Date.now() + 120000) });
    const next = freeze({ ...expected, operationId, owner: 'worker-18', generation, topologyRevision: 18,
        priorDeployedRevision: 17, backupId: `topology-${createHash('sha256').update([operationId, NODE, expected.candidateHash, expected.targetProfile].join('\0')).digest('hex')}` });
    const second = await store.createSuccessor(next, firstId);
    const { executor: nextExecutor } = await assembled(store, { localRunner });
    const nextContext = { operationId, topologyRevision: 18, priorDeployedRevision: 17, node: frozenNode,
        executionFence: freeze({ owner: next.owner, attempt: 1, generation }) };
    const prepared = await nextExecutor.prepare(nextContext);
    const nextLifecycle = { ...nextContext, ...prepared }; delete nextLifecycle.ok;
    await nextExecutor.commit(nextLifecycle);
    await nextExecutor.verify(nextLifecycle);
    await models.Operation.updateOne({ _id: operationId }, { $set: { status: 'committing',
        'nodes.0.state': 'committed', 'nodes.0.backupId': next.backupId } });
    const nextRequest = { ...request, operationId, owner: next.owner, topologyRevision: 18, priorDeployedRevision: 17,
        leaseUntil: (await models.Operation.findById(operationId).lean()).leaseUntil, now: new Date() };
    await repository.beginV2Closure({ ...nextRequest, bindings: [second] });
    const nextProof = await nextExecutor.close(nextLifecycle);
    await repository.persistV2TerminalProofs({ ...nextRequest, proofs: [nextProof],
        sideEffects: { usersVerified: true, pppProof: [], attachVerified: false } });
    await repository.finalizeV2Succeeded(nextRequest);
    assert.equal(await models.Operation.countDocuments({ status: 'succeeded', heldTopologyAdmission: false }), 2);
    assert.equal(await models.Enrollment.countDocuments(), 1);
    assert.equal(await models.Binding.countDocuments(), 2);
    assert.equal(await models.Lock.countDocuments(), 0);
    assert.equal(nextProof.commandId, second.commandIds.close);
    assert.deepEqual((await models.Binding.findOne({ generation }).lean()).predecessorReceipt, proof);
    assert.equal((await Topology.findById('singleton').lean()).topologyAdmissionCount, 0);
    assert.equal((await Topology.findById('singleton').lean()).deployedRevision, 18);
});

test('executor produces terminal proof data after verify or rollback with fresh exact real-runner status and retained Mongo ownership', async t => {
    for (const outcome of ['verify', 'rollback']) await t.test(outcome, async t => {
        const { executor, lifecycle, row, localRunner, prefix, expected, events } = await terminalFixture(t);
        await executor[outcome](lifecycle);
        assert.equal(typeof executor.close, 'function');
        const proof = await executor.close(lifecycle);
        assert.equal(proof.terminal, true);
        assert.equal(proof.command, 'status');
        assert.equal(proof.completedCommand, 'close');
        assert.equal(proof.commandId, row.commandIds.close);
        assert.equal(proof.bootId, BOOT);
        assert.equal(proof.terminalOutcome, outcome === 'verify' ? 'verified' : 'rolledback');
        assert.equal(proof.ownershipRetained, true);
        assert.equal(Object.isFrozen(proof), true);
        assert.deepEqual(events.filter(e => typeof e === 'object').map(e => e.command),
            ['prepare', 'commit', outcome, 'close', 'status']);
        const effects = fs.readFileSync(path.join(localRunner.root, 'systemctl.log'), 'utf8');
        for (const command of ['prepare', 'commit']) {
            const delayed = prefix.replace('--command close', `--command ${command}`)
                .replace('--operation-id predecessor', `--operation-id ${expected.operationId}`)
                .replace('--backup-id previous', `--backup-id ${expected.backupId}`)
                .replace('--attempt-id previous', `--attempt-id ${row.attemptId}`)
                .replace(`--generation ${PREDECESSOR}`, `--generation ${expected.generation}`)
                .replace('--predecessor-generation none', `--predecessor-generation ${PREDECESSOR}`)
                .replace('--command-id previous-close', `--command-id late-${command}`);
            assert.match(localRunner.execute(delayed, { stdin: content }).stderr, /GENERATION_CLOSED/);
        }
        assert.equal(fs.readFileSync(path.join(localRunner.root, 'systemctl.log'), 'utf8'), effects);
        assert.equal((await models.Lock.findOne().lean()).generation, expected.generation);
        assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
    });
});

test('terminal status unknown, corrupt, missing, rebooted or in-flight never returns proof or releases ownership', async t => {
    const { spawnSync } = require('node:child_process');
    for (const fault of ['unknown', 'corrupt', 'missing', 'in-flight', 'reboot', 'changed-status']) {
        await t.test(fault, async t => {
            const { executor, lifecycle, expected, localRunner } = await terminalFixture(t);
            await executor.verify(lifecycle);
            const execute = localRunner.execute;
            let statuses = 0;
            localRunner.execute = (command, options) => {
                if (!command.includes('--command status ')) return execute(command, options);
                statuses++;
                const journal = path.join(localRunner.root, 'var/lib/celerity/topology/fences/xray-main/journal.json');
                if (fault === 'unknown') command = command.replace(/--command-id \S+/, '--command-id unknown-close');
                if (fault === 'corrupt') fs.writeFileSync(journal, '{');
                if (fault === 'missing') fs.unlinkSync(journal);
                if (fault === 'reboot') localRunner.put('proc/sys/kernel/random/boot_id', `${randomUUID()}\n`);
                if (fault === 'in-flight') {
                    const result = spawnSync('flock', ['-x', path.join(path.dirname(journal), 'lock'), 'bash',
                        path.join(__dirname, '../node-artifacts/topology/runner.sh'), ...command.split(' ').slice(1)],
                    { env: { ...process.env, CELERITY_TOPOLOGY_ROOT: localRunner.root }, encoding: 'utf8' });
                    assert.match(result.stderr, /COMMAND_IN_FLIGHT/);
                    return { code: result.status, stdout: result.stdout, stderr: result.stderr };
                }
                const result = execute(command, options);
                if (fault === 'changed-status') {
                    const receipt = JSON.parse(result.stdout);
                    receipt.bootId = randomUUID();
                    return { ...result, stdout: `${JSON.stringify(receipt)}\n` };
                }
                return result;
            };
            await assert.rejects(executor.close(lifecycle), {
                code: 'TOPOLOGY_OPERATION_EXECUTION_FAILED', remoteOutcomeUncertain: true,
            });
            assert.equal(statuses, 1);
            await assert.rejects(executor.commit(lifecycle));
            await assert.rejects(executor.close(lifecycle));
            assert.equal(statuses, 1, 'uncertain close is sticky, never redispatched');
            assert.equal((await models.Lock.findOne().lean()).generation, expected.generation);
            assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
            assert.equal((await models.Owner.findOne().lean()).owner, 'topology');
        });
    }
});

test('terminal executor refuses missing scoped authority, switched maintenance and unsafe bootstrap/classic authority before close', async t => {
    for (const fault of ['bootstrap', 'classic', 'maintenance', 'absent-scope']) await t.test(fault, async t => {
        let unsafe = false;
        const authority = async (challenge, work) => work(evidence(challenge, unsafe ? {
            ...(fault === 'bootstrap' ? { bootstrapWriters: 'unknown' } : {}),
            ...(fault === 'classic' ? { allWriters: 'unknown' } : {}),
            ...(fault === 'maintenance' ? { maintenanceId: randomUUID() } : {}),
        } : {}));
        const { executor, lifecycle, expected, store, events } = await terminalFixture(t, { authority });
        await executor.verify(lifecycle);
        unsafe = true;
        if (fault === 'absent-scope') store.withVerifiedBinding = undefined;
        await assert.rejects(executor.close(lifecycle));
        assert.deepEqual(events.filter(e => typeof e === 'object').map(e => e.command), ['prepare', 'commit', 'verify']);
        assert.equal((await models.Lock.findOne().lean()).generation, expected.generation);
        assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
        assert.equal((await models.Owner.findOne().lean()).owner, 'topology');
    });
});

test('terminal dispatch stays inside held authority and ownership loss before or after status prevents proof', async t => {
    for (const lostAt of ['none', 'close', 'status']) await t.test(lostAt, async t => {
        let held = false;
        const authority = async (challenge, work) => {
            held = true;
            try { return await work(evidence(challenge)); } finally { held = false; }
        };
        const winner = randomUUID();
        const { executor, lifecycle, expected, events } = await terminalFixture(t, {
            authority,
            onCommand: async request => {
                if (!['close', 'status'].includes(request.command)) return;
                assert.equal(held, true, 'terminal commands escaped external exclusion');
                if (request.command === lostAt) await models.Lock.collection.updateOne({}, {
                    $set: { generation: winner, owner: 'winner' },
                });
            },
        });
        await executor.verify(lifecycle);
        if (lostAt === 'none') assert.equal((await executor.close(lifecycle)).terminal, true);
        else await assert.rejects(executor.close(lifecycle), {
            code: 'TOPOLOGY_OPERATION_EXECUTION_FAILED', remoteOutcomeUncertain: true,
        });
        assert.equal(held, false);
        const statuses = events.filter(e => e?.command === 'status').length;
        assert.equal(statuses, lostAt === 'close' ? 0 : 1);
        assert.equal((await models.Lock.findOne().lean()).generation, lostAt === 'none' ? expected.generation : winner);
        assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
    });
});

test('binding creation cannot switch maintenance authority after predecessor enrollment', async () => {
    const { store, expected, enrollment } = await setup();
    await store.preEnroll(enrollment);
    const switched = newStore(async (challenge, work) => work(evidence(challenge, { maintenanceId: randomUUID() })));
    await assert.rejects(switched.createBinding(expected), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
    assert.equal(await models.Binding.countDocuments(), 0);
    assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
});

test('terminal scope holds original maintenance authority and rechecks persisted ownership after callback', async () => {
    const { store, expected, enrollment } = await setup();
    await store.preEnroll(enrollment);
    const original = await store.createBinding(expected);
    assert.equal(typeof store.withVerifiedBinding, 'function');
    let held = false;
    const scoped = newStore(async (challenge, work) => {
        assert.equal(challenge.action, 'terminal', 'read-only authority must not silently grant terminal dispatch');
        held = true;
        try { return await work(evidence(challenge)); } finally { held = false; }
    });
    assert.equal(await scoped.withVerifiedBinding(expected, async row => {
        assert.equal(held, true);
        assert.deepEqual(row, original);
        return 'proof-data-only';
    }), 'proof-data-only');
    assert.equal(held, false);
    let invoked = false;
    const switched = newStore(async (challenge, work) => work(evidence(challenge, { maintenanceId: randomUUID() })));
    await assert.rejects(switched.withVerifiedBinding(expected, async () => { invoked = true; }),
        { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
    assert.equal(invoked, false);
    const winner = randomUUID();
    await assert.rejects(scoped.withVerifiedBinding(expected, async () => {
        await models.Lock.collection.updateOne({}, { $set: { generation: winner, owner: 'winner' } });
        return 'must-not-escape';
    }), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
    assert.equal((await models.Lock.findOne().lean()).generation, winner);
    assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
});

test('endpoint enrollment rejects missing, non-exact, malformed or un-attested selected endpoints', async t => {
    const invalid = {
        missing: undefined, array: [ENDPOINT], extra: { ...ENDPOINT, hostKey: IDENTITY.sshHostKeySha256 },
        missingIp: { port: 22, username: 'synthetic' }, ipArray: { ...ENDPOINT, ip: [ENDPOINT.ip] },
        hostname: { ...ENDPOINT, ip: 'caller-selected.example' }, emptyIp: { ...ENDPOINT, ip: '' },
        portArray: { ...ENDPOINT, port: [22] }, stringPort: { ...ENDPOINT, port: '22' },
        zeroPort: { ...ENDPOINT, port: 0 }, highPort: { ...ENDPOINT, port: 65536 },
        fractionalPort: { ...ENDPOINT, port: 22.5 }, usernameArray: { ...ENDPOINT, username: ['synthetic'] },
        emptyUser: { ...ENDPOINT, username: '' }, extraWhitespace: { ...ENDPOINT, username: ' synthetic' },
        foreignIp: { ...ENDPOINT, ip: '192.0.2.99' }, foreignPort: { ...ENDPOINT, port: 2222 },
        foreignUser: { ...ENDPOINT, username: 'foreign-user' },
    };
    for (const [name, endpoint] of Object.entries(invalid)) await t.test(name, async () => {
        const { store, enrollment } = await setup();
        // Even matching mutable selection is not independent physical authority.
        if (['foreignIp', 'foreignPort', 'foreignUser'].includes(name)) {
            await models.HyNode.updateOne({}, { $set: { ip: endpoint.ip, 'ssh.port': endpoint.port, 'ssh.username': endpoint.username } });
        }
        const input = { ...enrollment, endpoint }; if (name === 'missing') delete input.endpoint;
        await assert.rejects(store.preEnroll(freeze(input)), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
        assert.equal(await models.Enrollment.countDocuments(), 0);
        assert.equal((await models.Owner.findOne().lean()).executionBindingCheck, undefined);
    });
});

test('every connection authority read requires the same held independently attested endpoint and raw host key', async t => {
    const changes = {
        missing: proof => { delete proof.connectionAttestation; },
        switchedAuthority: proof => { proof.authority = 'db-endpoint-authority'; },
        switchedAttestor: proof => { proof.connectionAttestation.authority = 'request-selected'; },
        released: proof => { proof.maintenance = 'released'; },
        switchedMaintenance: proof => { proof.maintenanceId = randomUUID(); proof.connectionAttestation.maintenanceId = proof.maintenanceId; },
        mismatchedMaintenance: proof => { proof.connectionAttestation.maintenanceId = randomUUID(); },
        aliasesUnknown: proof => { proof.connectionAttestation.aliases = 'unknown'; },
        reassignmentAllowed: proof => { proof.connectionAttestation.endpointReassignment = 'allowed'; },
        wrongDigestRepresentation: proof => { proof.connectionAttestation.hostKeyDigest = 'pem-sha256'; },
        changedIp: proof => { proof.connectionAttestation.endpoint.ip = '192.0.2.99'; },
        changedPort: proof => { proof.connectionAttestation.endpoint.port = 2222; },
        changedUser: proof => { proof.connectionAttestation.endpoint.username = 'foreign'; },
        extraEndpoint: proof => { proof.connectionAttestation.endpoint.clone = true; },
        endpointArray: proof => { proof.connectionAttestation.endpoint = [ENDPOINT]; },
        changedMachine: proof => { proof.connectionAttestation.physicalIdentity.machineId = 'f'.repeat(32); },
        changedKey: proof => { proof.connectionAttestation.physicalIdentity.sshHostKeySha256 = 'f'.repeat(64); },
        keyArray: proof => { proof.connectionAttestation.physicalIdentity.sshHostKeySha256 = [IDENTITY.sshHostKeySha256]; },
        proofArray: proof => { proof.proofId = [proof.proofId]; },
        maintenanceArray: proof => { proof.maintenanceId = [proof.maintenanceId]; },
    };
    for (const [name, mutate] of Object.entries(changes)) await t.test(name, async () => {
        const { store, expected, enrollment, context } = await setup();
        await store.preEnroll(enrollment); const binding = await store.createBinding(expected);
        const denied = newStore(async (challenge, work) => { const proof = evidence(challenge); mutate(proof); return work(proof); });
        await assert.rejects(denied.readVerifiedConnection(expected, binding), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
        const { executor, events } = await assembled(denied);
        await assert.rejects(executor.prepare(context), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
        assert.deepEqual(events, []);
        assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
        assert.equal((await models.Lock.findOne().lean()).generation, expected.generation);
    });
});

test('immutable connection records reject cloned, missing, changed or array-valued enrollment and binding evidence', async t => {
    const changes = {
        missingEndpoint: row => ({ $unset: { endpoint: 1 } }),
        endpointArray: row => ({ $set: { endpoint: [row.endpoint] } }),
        ipArray: row => ({ $set: { 'endpoint.ip': [row.endpoint.ip] } }),
        portArray: row => ({ $set: { 'endpoint.port': [row.endpoint.port] } }),
        userArray: row => ({ $set: { 'endpoint.username': [row.endpoint.username] } }),
        extraEndpoint: row => ({ $set: { 'endpoint.clone': true } }),
        changedIp: row => ({ $set: { 'endpoint.ip': '192.0.2.99' } }),
        changedPort: row => ({ $set: { 'endpoint.port': 2222 } }),
        changedUser: row => ({ $set: { 'endpoint.username': 'foreign' } }),
        changedKey: row => ({ $set: { 'nodeIdentity.sshHostKeySha256': 'f'.repeat(64) } }),
        keyArray: row => ({ $set: { 'nodeIdentity.sshHostKeySha256': [row.nodeIdentity.sshHostKeySha256] } }),
        machineArray: row => ({ $set: { 'nodeIdentity.machineId': [row.nodeIdentity.machineId] } }),
        proofArray: row => ({ $set: { proofId: [row.proofId] } }),
        maintenanceArray: row => ({ $set: { maintenanceId: [row.maintenanceId] } }),
        foreignContext: row => ({ $set: { executionContext: 'test.infograd.online' } }),
    };
    for (const name of ['Enrollment', 'Binding']) for (const [label, update] of Object.entries(changes)) {
        await t.test(`${name}.${label}`, async () => {
            const { store, expected, enrollment, context } = await setup();
            await store.preEnroll(enrollment); const binding = await store.createBinding(expected);
            await models[name].collection.updateOne({}, update(await models[name].findOne().lean()));
            await assert.rejects(store.readVerifiedConnection(expected, binding), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
            const { executor, events } = await assembled(store);
            await assert.rejects(executor.prepare(context), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
            assert.deepEqual(events, []);
            assert.equal(await models.Binding.countDocuments(), 1);
        });
    }
});

test('current selected HyNode connection is strict BSON authority comparison before resolver or SSH', async t => {
    const changes = { ip: [ENDPOINT.ip], 'ssh.port': [22], 'ssh.username': ['synthetic'],
        ssh: [{ port: 22, username: 'synthetic' }], active: [true], type: ['xray'], cascadeRole: ['portal'] };
    for (const phase of ['transaction', 'confirmation']) for (const [field, value] of Object.entries(changes)) {
        await t.test(`${phase}.${field}`, async () => {
            const { store, expected, enrollment, context } = await setup();
            await store.preEnroll(enrollment); const binding = await store.createBinding(expected);
            const change = () => models.HyNode.updateOne({}, [{ $set: { [field]: { $literal: value } } }], { runValidators: true });
            const find = models.HyNode.findOne; let injected = false;
            if (phase === 'transaction') await change();
            else models.HyNode.findOne = function (...args) {
                const query = find.apply(this, args), lean = query.lean;
                query.lean = async function (...args) {
                    if (!injected && this.getOptions().readConcern?.level === 'majority') { injected = true; await change(); }
                    return lean.apply(this, args);
                }; return query;
            };
            try {
                await assert.rejects(store.readVerifiedConnection(expected, binding), {
                    code: phase === 'confirmation' ? 'TOPOLOGY_EXECUTION_BINDING_UNCONFIRMED' : 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN',
                });
            } finally { models.HyNode.findOne = find; }
            if (phase === 'confirmation') assert.equal(injected, true);
            const { executor, events } = await assembled(store);
            await assert.rejects(executor.prepare(context), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
            assert.deepEqual(events, []);
        });
    }
});

test('concurrent endpoint reassignment wins before CAS without publishing losing enrollment or binding authority', async t => {
    for (const action of ['enroll', 'create', 'read']) await t.test(action, async () => {
        const { store, expected, enrollment } = await setup();
        if (action !== 'enroll') await store.preEnroll(enrollment);
        const binding = action === 'read' ? await store.createBinding(expected) : null;
        const before = await Promise.all(['Operation', 'Lock', 'Owner'].map(name => models[name].findOne().lean()));
        const update = models.HyNode.updateOne; let injected = false;
        models.HyNode.updateOne = async function (...args) {
            if (!injected) { injected = true; await models.HyNode.collection.updateOne({}, { $set: { ip: '192.0.2.99' } }); }
            return update.apply(this, args);
        };
        try {
            await assert.rejects(action === 'enroll' ? store.preEnroll(enrollment) : action === 'create'
                ? store.createBinding(expected) : store.readVerifiedConnection(expected, binding), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
        } finally { models.HyNode.updateOne = update; }
        assert.equal(injected, true);
        assert.deepEqual(await Promise.all(['Operation', 'Lock', 'Owner'].map(name => models[name].findOne().lean())), before);
        assert.equal((await models.HyNode.findOne().lean()).ip, '192.0.2.99');
        assert.equal(await models.Enrollment.countDocuments(), action === 'enroll' ? 0 : 1);
        assert.equal(await models.Binding.countDocuments(), action === 'read' ? 1 : 0);
    });
});

test('endpoint reassignment after resolution or bootstrap is rechecked before any local transport command', async t => {
    for (const hook of ['onResolved', 'onBootstrap']) await t.test(hook, async () => {
        const { store, expected, enrollment, context } = await setup();
        await store.preEnroll(enrollment); await store.createBinding(expected);
        const { executor, events } = await assembled(store, {
            [hook]: async () => models.HyNode.collection.updateOne({}, { $set: { 'ssh.username': 'foreign-winner' } }),
        });
        await assert.rejects(executor.prepare(context), { code: 'TOPOLOGY_OPERATION_EXECUTION_FAILED', remoteOutcomeUncertain: true });
        assert.equal(events.filter(event => typeof event === 'object').length, 0);
        assert.equal(events.includes('local-upload'), false);
        if (hook === 'onResolved') assert.equal(events.includes('local-bootstrap'), false);
        assert.equal((await models.Lock.findOne().lean()).generation, expected.generation);
    });
});

test('concurrent cross-profile physical aliases have exactly one immutable enrollment winner on the local replica set', async () => {
    const { enrollment } = await setup();
    const alias = new mongoose.Types.ObjectId().toString(), endpoint = freeze({ ...ENDPOINT, ip: '192.0.2.18' });
    const owner = await models.Owner.findOne().lean(); delete owner._id;
    await models.Owner.create({ ...owner, node: alias, profile: 'xray-bridge' });
    const node = await models.HyNode.findOne().lean(); delete node._id;
    await models.HyNode.create({ ...node, _id: alias, ip: endpoint.ip, cascadeRole: 'bridge' });
    // Fixed server inventory for this LOCAL fixture; never use challenge.endpoint as evidence.
    const inventory = new Map([[NODE, ENDPOINT], [alias, endpoint]]);
    const authority = async (challenge, work) => {
        const proof = evidence(challenge); proof.connectionAttestation.endpoint = { ...inventory.get(challenge.enrollment.nodeId) };
        return work(proof);
    };
    const outcomes = await Promise.allSettled([newStore(authority).preEnroll(enrollment),
        newStore(authority).preEnroll(freeze({ ...enrollment, nodeId: alias, targetProfile: 'xray-bridge', endpoint }))]);
    assert.equal(outcomes.filter(outcome => outcome.status === 'fulfilled').length, 1);
    assert.equal(outcomes.filter(outcome => outcome.status === 'rejected').length, 1);
    assert.equal(await models.Enrollment.countDocuments(), 1);
    const winner = (await models.Enrollment.findOne().lean()).nodeId;
    const loser = winner === NODE ? alias : NODE;
    assert.equal((await models.Owner.findOne({ node: loser }).lean()).executionBindingCheck, undefined);
    assert.equal((await models.HyNode.collection.findOne({ _id: new mongoose.Types.ObjectId(loser) })).executionBindingCheck, undefined);
});

test('global SSH-key and listener indexes exclude clones even with different machine IDs, profiles or usernames', async t => {
    for (const kind of ['ssh-key', 'listener']) await t.test(kind, async () => {
        const { store, enrollment } = await setup(); await store.preEnroll(enrollment);
        const row = await models.Enrollment.findOne().lean();
        await assert.rejects(models.Enrollment.create({ ...row, _id: randomUUID(),
            nodeId: new mongoose.Types.ObjectId().toString(), targetProfile: 'xray-bridge',
            endpoint: { ...ENDPOINT, ip: kind === 'ssh-key' ? '192.0.2.18' : ENDPOINT.ip, username: 'different-user' },
            nodeIdentity: { machineId: 'f'.repeat(32), sshHostKeySha256: kind === 'ssh-key' ? IDENTITY.sshHostKeySha256 : 'f'.repeat(64) },
        }), error => error.code === 11000);
        assert.equal(await models.Enrollment.countDocuments(), 1);
    });
});

test('connection capability refuses caller-replaced or unfrozen binding records and cannot escape a terminal authority scope', async () => {
    const { store, expected, enrollment } = await setup();
    await store.preEnroll(enrollment); const binding = await store.createBinding(expected);
    for (const value of [undefined, { ...binding }, freeze({ ...binding, clone: true }),
        freeze({ ...binding, attemptId: randomUUID() }), freeze({ ...binding, commandIds: { ...binding.commandIds, prepare: randomUUID() } })]) {
        await assert.rejects(store.readVerifiedConnection(expected, value), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
    }
    let escaped;
    await store.withVerifiedBinding(expected, async () => {
        assert.deepEqual((await store.readVerifiedConnection(expected, binding)).binding, binding);
        escaped = require('node:async_hooks').AsyncLocalStorage.snapshot();
    });
    await assert.rejects(escaped(() => store.readVerifiedConnection(expected, binding)), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
});

test('connection confirmation monitors real primary-majority HyNode reads with bounded credential-free projection', async () => {
    const { store, expected, enrollment } = await setup();
    await store.preEnroll(enrollment); const binding = await store.createBinding(expected);
    const commands = [], observe = event => commands.push({ name: event.commandName, command: event.command });
    connection.getClient().on('commandStarted', observe);
    try { await store.readVerifiedConnection(expected, binding); }
    finally { connection.getClient().off('commandStarted', observe); }
    const confirmations = commands.filter(({ name, command }) => name === 'find'
        && command.find === models.HyNode.collection.name && !Object.hasOwn(command, 'autocommit'));
    assert.ok(confirmations.length >= 1);
    for (const { command } of confirmations) {
        assert.equal(command.readConcern.level, 'majority');
        assert.ok(!command.$readPreference || command.$readPreference.mode === 'primary');
        assert.ok(command.maxTimeMS > 0 && command.maxTimeMS <= 5000);
        assert.deepEqual(command.projection, { _id: 1, ip: 1, type: 1, active: 1, cascadeRole: 1, 'ssh.port': 1, 'ssh.username': 1 });
        assert.equal(typeof command.filter.executionBindingCheck, 'string');
    }
});

test('each global physical isolation index must actually exist before connection authority can be read', async t => {
    for (const key of [{ 'nodeIdentity.machineId': 1 }, { 'nodeIdentity.sshHostKeySha256': 1 }, { 'endpoint.ip': 1, 'endpoint.port': 1 }]) {
        await t.test(JSON.stringify(key), async () => {
            const { store, expected, enrollment } = await setup();
            await store.preEnroll(enrollment); const binding = await store.createBinding(expected);
            const index = (await models.Enrollment.collection.indexes()).find(index => JSON.stringify(index.key) === JSON.stringify(key));
            await models.Enrollment.collection.dropIndex(index.name);
            try { await assert.rejects(store.readVerifiedConnection(expected, binding), { code: 'TOPOLOGY_EXECUTION_BINDING_INDEX_REQUIRED' }); }
            finally { await models.Enrollment.createIndexes(); }
        });
    }
});

test('selected node deletion, foreign role, inactive status or missing endpoint never authorizes SSH', async t => {
    const changes = {
        missing: () => models.HyNode.collection.deleteMany({}),
        foreignNode: async () => {
            const node = await models.HyNode.findOne().lean(); delete node._id;
            await models.HyNode.collection.deleteMany({});
            await models.HyNode.create({ ...node, _id: new mongoose.Types.ObjectId() });
        },
        foreignRole: () => models.HyNode.collection.updateOne({}, { $set: { cascadeRole: 'bridge' } }),
        inactive: () => models.HyNode.collection.updateOne({}, { $set: { active: false } }),
        missingPort: () => models.HyNode.collection.updateOne({}, { $unset: { 'ssh.port': 1 } }),
        missingUser: () => models.HyNode.collection.updateOne({}, { $unset: { 'ssh.username': 1 } }),
    };
    for (const [label, change] of Object.entries(changes)) await t.test(label, async () => {
        const { store, expected, enrollment, context } = await setup();
        await store.preEnroll(enrollment); const binding = await store.createBinding(expected);
        await change();
        await assert.rejects(store.readVerifiedConnection(expected, binding), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
        const { executor, events } = await assembled(store);
        await assert.rejects(executor.prepare(context), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
        assert.deepEqual(events, []);
    });
});

test('last HyNode majority delivery cannot outlive either exact lease or confirm an array CAS nonce', async t => {
    for (const fault of ['expired-claim', 'expired-lock', 'array-nonce']) await t.test(fault, async () => {
        const { store, expected, enrollment } = await setup();
        await store.preEnroll(enrollment); const binding = await store.createBinding(expected);
        let untilDate;
        if (fault !== 'array-nonce') {
            untilDate = new Date(Date.now() + 1200);
            await models[fault === 'expired-claim' ? 'Operation' : 'Lock'].updateOne({}, { $set: { leaseUntil: untilDate } });
        }
        const find = models.HyNode.findOne; let injected = false;
        models.HyNode.findOne = function (...args) {
            const query = find.apply(this, args), lean = query.lean;
            query.lean = async function (...args) {
                if (!injected && this.getOptions().readConcern?.level === 'majority') {
                    injected = true;
                    if (fault === 'array-nonce') {
                        const node = await models.HyNode.collection.findOne({});
                        await models.HyNode.updateOne({}, [{ $set: { executionBindingCheck: { $literal: [node.executionBindingCheck] } } }], { runValidators: true });
                    } else {
                        const row = await lean.apply(this, args);
                        await new Promise(resolve => setTimeout(resolve, 1500));
                        return row;
                    }
                }
                return lean.apply(this, args);
            }; return query;
        };
        try { await assert.rejects(store.readVerifiedConnection(expected, binding), { code: 'TOPOLOGY_EXECUTION_BINDING_UNCONFIRMED' }); }
        finally { models.HyNode.findOne = find; }
        assert.equal(injected, true);
        if (untilDate) assert.ok(Date.now() > untilDate.getTime());
        assert.equal((await models.Lock.findOne().lean()).generation, expected.generation);
        assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
    });
});

// Real Mongo race from fresh TEST f2b8...: an ordinary same-owner heartbeat
// renews Lock after the binding snapshot and before its CAS (Mongo 112).
for (const fault of ['one-renewal', 'continuous-renewal', 'foreign-winner']) test(`known-aborted binding revalidation race: ${fault}`, async () => {
    const { store, expected, enrollment } = await setup();
    await store.preEnroll(enrollment);
    const binding = await store.createBinding(expected);
    const originalBinding = await models.Binding.findOne().lean();
    const update = models.Lock.updateOne;
    let renewals = 0, conflicts = 0, callbackCount = 0;
    models.Lock.updateOne = async function(filter, changes, options) {
        if (options?.session && (fault === 'continuous-renewal' || renewals === 0)) {
            renewals++;
            if (fault === 'foreign-winner') {
                await models.Lock.collection.updateOne({ node: new mongoose.Types.ObjectId(NODE) }, { $set: { owner: 'foreign-winner', generation: randomUUID() } });
            } else {
                const repository = new NodeOperationLockRepository({ model: models.Lock });
                assert.equal(await repository.renewLease({ node: NODE, owner: expected.owner,
                    operationId: expected.operationId, generation: expected.generation,
                    now: new Date(), leaseUntil: new Date(Date.now() + 180000 + renewals) }), true);
            }
        }
        try { return await update.call(this, filter, changes, options); }
        catch (error) {
            if (error.code === 112) { conflicts++; assert.equal(error.hasErrorLabel('TransientTransactionError'), true); }
            throw error;
        }
    };
    try {
        const run = () => store.withVerifiedBinding(expected, async current => {
            callbackCount++;
            assert.deepEqual(current, binding);
            assert.deepEqual((await store.readVerifiedConnection(expected, binding)).binding, binding);
            return 'verified';
        });
        if (fault === 'one-renewal') {
            assert.equal(await run(), 'verified');
            assert.equal(conflicts, 1); assert.equal(renewals, 1); assert.equal(callbackCount, 1);
        } else {
            await assert.rejects(run(), { code: 'TOPOLOGY_EXECUTION_BINDING_UNPROVEN' });
            assert.equal(callbackCount, 0);
            assert.ok(conflicts >= 1 && conflicts <= 3, 'known-aborted retries are finite');
            if (fault === 'continuous-renewal') assert.equal(conflicts, 3);
        }
    } finally { models.Lock.updateOne = update; }
    assert.equal(await models.Binding.countDocuments(), 1, 'no IDs/bindings are reallocated');
    assert.deepEqual(await models.Binding.findOne().lean(), originalBinding);
    assert.equal((await models.Operation.findOne().lean()).attempts, 1, 'not an operation replay');
    assert.equal((await models.Operation.findOne().lean()).heldTopologyAdmission, true);
    assert.equal(await models.Lock.countDocuments(), 1, 'no ownership is released');
});
