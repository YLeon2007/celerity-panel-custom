'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { createHash, randomUUID } = require('node:crypto');
const { once } = require('node:events');
const { readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const { createInterface } = require('node:readline');
const test = require('node:test');
const { createContext, runInContext, runInNewContext } = require('node:vm');
const ejs = require('ejs');
const express = require('express');
const { mongo: { BSON }, Types: { ObjectId } } = require('mongoose');
const auth = require('../../middleware/auth');
const { t: translate } = require('../../middleware/i18n');
const { issuePanelCsrfToken } = require('../panel/csrf');
const { routerForRebuild } = require('../cascadeRebuild');
const { fixture } = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { appliedLink } = require('../../services/rebuildAppliedLink');
const { REBUILD_LOCK_COLLECTION, nodeLockVerifier } = require('../../services/rebuildLocks');
const { CONTROLLER_RELEASE } = require('../../services/rebuildPathController');
const { createAppliedLinkScopeSnapshot, COLLECTION } = require('../../services/rebuildShortLinkScope');
const { createRebuildService } = require('../../services/rebuildService');
const NodeSSH = require('../../services/nodeSSH');
const { unframeDirectStdin } = require('../../services/tests/helpers/unframeDirectStdin');
const { rebuildApplyMachineGuard } = require('../../services/tests/helpers/rebuildApplyMachineGuard');

const id = n => n.toString(16).padStart(24, '0');
const [P, R1, R2, A, B, ANCHOR, PA, PB] = [1, 2, 3, 4, 5, 10, 11, 12].map(id);
const [OP, OB, OG, OP_R2, R2_OB, R2_OG] = [6, 7, 8, 20, 21, 22].map(id);
const roles = new Map([[P, 'portal'], [R1, 'relay'], [R2, 'relay'], [A, 'bridge'], [B, 'bridge']]);
const paths = { main: '/usr/local/etc/xray/config.json', bridge: '/usr/local/etc/xray-bridge/config.json' };
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const slot = (id, profile) => `${id}:${profile}`;
const majority = { readPreference: 'primary', readConcern: { level: 'majority' } };
const write = { writeConcern: { w: 'majority' } };
const probeTargets = { geo: { host: 'probe-a.fixture.invalid' }, default: { host: 'probe-b.fixture.invalid', address: '198.51.100.43' } };
const bootId = '12345678-1234-4321-abcd-123456789abc';
const root = resolve(__dirname, '../../..');
const okay = stdout => ({ code: 0, stdout, stderr: '' });
const line = value => JSON.stringify(value) + '\n';
const managedState = { node: new ObjectId(R2), status: 'installed', desiredState: 'installed',
    routingMode: 'follow-relay', routingVersion: 1, tproxyPort: 12456, secretRevision: 1,
    clientCidr: '10.66.0.0/24', fwmark: 12345, routeTable: 123,
    installedAt: new Date('2026-11-01T00:00:00Z'), backupId: 'c'.repeat(32), rebuildMachineId: '3'.repeat(32),
    rebuildInstallToken: '129a0000-0000-4000-8000-000000000003' };

// Real receiver with synthetic observers, driven by the mounted route over
// pipes. No generated SSH command is executed. Other host effects are modeled.
function scopedRuntimeFixture(t, fault) {
    const child = spawn('/usr/bin/python3', ['-B', resolve(root, 'src/services/tests/rebuildRelayDirectLegacyScopedHost.py'),
        '--scoped-stdio', { 'lost-before': 'io-before', 'lost-after': 'none', 'damaged-ack': 'none' }[fault] ?? fault], {
        cwd: process.env.TMPDIR, env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' }, stdio: ['pipe', 'pipe', 'inherit'],
    });
    const closed = once(child, 'close');
    const replies = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    t.after(async () => {
        child.stdin.end();
        assert.deepEqual(await closed, [0, null]);
    });
    const frames = [];
    return { frames, async send({ action, opening, settledLegacy }) {
        child.stdin.write(line({ action, opening, settledLegacy }));
        const row = await replies.next();
        assert.equal(row.done, false, 'fixture returned no host reply');
        const { published, ...reply } = JSON.parse(row.value);
        frames.push([action, reply.code, published]);
        return { published, reply };
    } };
}

function hostFixture(t, { simple, coldPortal, cards, runtime, locks, managed, coreProbe, ordinary, busy, installOnly, legacy, completionFault }) {
    const contacts = [], reads = [], attempts = [], effects = [], unexpected = [], authorityReads = [];
    const portalCold = () => coreProbe?.serial ? coreProbe.cold : coldPortal;
    const allowed = new Set(ordinary ? [P, B] : busy ? cards.map(row => String(row._id)) : simple ? [P, R2, A, B] : [P, R2, B]);
    let nextGeneration = 100;
    let controller = { bootId, generation: null, config: null, running: false, enabled: false, release: null };
    let marker;
    const peer = id => cards.find(row => String(row._id) === id);
    const state = (nodeId, profile) => {
        const row = runtime.get(slot(nodeId, profile));
        assert.ok(row, `missing modeled profile ${slot(nodeId, profile)}`);
        return row;
    };
    const active = new Set();
    const opened = new WeakMap();
    const plain = new WeakMap();
    const directAttestation = new WeakMap();
    let allowOwnPreviewTransport = false;
    const deny = label => { unexpected.push(label); assert.fail(label); };
    t.mock.method(NodeSSH.prototype, 'connect', async function () {
        if (!ordinary && !(allowOwnPreviewTransport && [OP, OB, OG].includes(String(this.node._id)))) return deny('ordinary SSH connector');
        plain.set(this, await connect.call(this, false));
    });
    if (ordinary || installOnly) t.mock.method(NodeSSH.prototype, 'exec', function (command, options) {
        if (installOnly && allowOwnPreviewTransport && directAttestation.has(this))
            return directAttestation.get(this)(command, options);
        return plain.has(this) ? plain.get(this)(command, options) : deny('unexpected ordinary SSH exec');
    });
    t.mock.method(NodeSSH.prototype, 'disconnect', function () { active.delete(opened.get(this)); });
    let fault, revision = 1;
    const nativeRuntime = completionFault && scopedRuntimeFixture(t, completionFault);
    const direct = [], proof = () => sha(`settled ${revision}`);
    const currentReceipt = () => ({ authority: sha('owned runtime'), receipt: proof(), generation: `1:3:${revision}`,
        ...(legacy && { completion: sha(`settled ${revision + 1}`) }) });
    async function connect(useDirect) {
        const nodeId = String(this.node._id);
        contacts.push(nodeId);
        if (!allowed.has(nodeId) && !(coreProbe?.active && nodeId === R1)) return deny(`unselected host ${nodeId}`);
        assert.equal(useDirect, Boolean(managed && nodeId === R2));
        assert.ok(nodeLockVerifier(nodeId)());
        assert.ok(await locks.findOne({ _id: 'apply' }, majority));
        if (coreProbe?.beforeConnect) await coreProbe.beforeConnect(nodeId);
        const connection = {};
        active.add(connection);
        opened.set(this, connection);
        const verify = () => active.has(connection);
        const staged = new Map();
        let pending;
        return Object.assign(async (rawCommand, options, handoff) => {
            if (coreProbe?.readOnly) {
                const kind = rawCommand === '/usr/bin/head -c 34 /etc/machine-id' ? 'identity'
                    : rawCommand === require('../../services/rebuildCoreReadback').CORE_READ_COMMAND ? 'core'
                    : rawCommand.startsWith('exec /usr/bin/timeout ') && rawCommand.includes('profile-pins-open') ? 'pins'
                    : rawCommand.startsWith('exec /usr/bin/timeout ') && rawCommand.includes('scoped-profile-open') ? 'profile'
                    : 'forbidden';
                coreProbe.wire.push({ nodeId, kind });
                assert.notEqual(kind, 'forbidden', 'snapshot recheck attempted a non-read SSH command');
                assert.equal(options?.stdin, undefined, 'snapshot recheck never writes on SSH stdin');
            }
            assert.ok(verify());
            assert.ok(nodeLockVerifier(nodeId)());
            const machineId = peer(nodeId).machineId;
            const { command, accepts } = useDirect ? rebuildApplyMachineGuard(rawCommand) : { command: rawCommand };
            if (accepts) assert.ok(accepts(machineId));
            if (command === '/usr/bin/head -c 34 /etc/machine-id') return okay(machineId + '\n');
            if (coreProbe && command === require('../../services/rebuildCoreReadback').CORE_READ_COMMAND) {
                assert.equal(options.stdin, undefined);
                const row = coreProbe.cores.get(nodeId);
                assert.ok(row, 'only applied-component hosts are eligible');
                coreProbe.observations.push(nodeId);
                const digest = coreProbe.lateDrift && coreProbe.observations.length > coreProbe.cores.size * 4 && nodeId === R1
                    ? sha('neighbor drift only during second closing observation') : row.digest;
                const updated = (nodeId === P || (coreProbe.serial && nodeId === R2)) && row.digest === coreProbe.nextDigest;
                return okay(line([row.version, digest, ['1', updated ? '9' : '2', '3']]));
            }
            if (command === '/usr/local/bin/xray version') {
                const version = ordinary || coreProbe?.serial ? coreProbe.cores.get(nodeId).version :
                    (nodeId === P && coldPortal ? '26.3.27' : '26.5.9');
                return okay(`Xray ${version} (fixture)\n`);
            }
            if (useDirect || ordinary || allowOwnPreviewTransport) {
                for (const [profile, path] of Object.entries(paths)) {
                    if (command === `if test -f ${path}; then cat ${path}; elif test ! -e ${path}; then printf 'C3_CLASSIC_PROFILE_ABSENT'; else exit 1; fi`)
                        return okay(state(nodeId, profile).bytes.toString());
                }
            }
            if (command.includes('profile-pins-open')) {
                const selected = Object.entries(paths).filter(([, path]) => command.endsWith(` ${path}`) || command.endsWith(` ${path} ${paths.bridge}`));
                assert.ok(selected.length);
                return okay(line(selected.map(([profile]) => {
                    reads.push(slot(nodeId, profile));
                    const { bytes, generation } = state(nodeId, profile);
                    return [sha(bytes), generation.split(':')];
                })));
            }
            if (command.includes('scoped-profile-open')) {
                const profile = Object.keys(paths).find(key => command.endsWith(` ${paths[key]}`));
                assert.ok(profile);
                if (coreProbe?.active) coreProbe.rawReads.push(slot(nodeId, profile));
                return okay(state(nodeId, profile).bytes.toString('base64') + '\n');
            }
            for (const [profile, path] of Object.entries(paths)) {
                if (command.startsWith(`if test -f ${path}; then cat ${path};`))
                    return okay(state(nodeId, profile).bytes.toString());
            }
            // Ordinary Capture and Apply use the stock byte reader and stage/
            // rename commands. Model the live rename, not a successful reply
            // alone, so the ordinary Apply's independent readback must pass.
            if (ordinary) {
                for (const [profile, path] of Object.entries(paths)) {
                    const unit = profile === 'main' ? 'xray' : 'xray-bridge';
                    if (command === `systemctl show -p LoadState --value ${unit}.service`) return okay('loaded\n');
                    if (command === `systemctl show -p ExecStart --value ${unit}.service`)
                        return okay(`path=/usr/local/bin/xray ; argv[]=/usr/local/bin/xray run -config ${path} ;`);
                    if (command.includes(`cat > ${path}.rebuild-`)) {
                        attempts.push(slot(nodeId, profile));
                        staged.set(profile, Buffer.from(options.stdin));
                        return okay('');
                    }
                    if (command.includes(` mv -fT ${path}.rebuild-`) && command.endsWith(` ${path}`)) {
                        assert.ok(staged.has(profile));
                        effects.push(['ordinary', slot(nodeId, profile)]);
                        runtime.set(slot(nodeId, profile), { bytes: staged.get(profile), generation: `1:2:${++nextGeneration}` });
                        return okay('');
                    }
                }
                if (command.startsWith('rm -f -- ') || command === 'systemctl stop xray-bridge.service' ||
                    command === 'systemctl disable xray-bridge.service' ||
                    ['xray', 'xray-bridge'].some(unit => command ===
                        `systemctl enable ${unit}.service && systemctl restart ${unit}.service && systemctl is-active --quiet ${unit}.service`)) return okay('');
            }
            if (useDirect) {
                for (const [profile, path] of Object.entries(paths)) {
                    const unit = profile === 'main' ? 'xray' : 'xray-bridge';
                    if (command === `systemctl show -p LoadState --value ${unit}.service`) return okay(profile === 'main' ? 'loaded\n' : 'not-found\n');
                    if (command === `systemctl show -p ExecStart --value ${unit}.service`) return okay(`path=/usr/local/bin/xray ; argv[]=/usr/local/bin/xray run -config ${path} ;`);
                    if (command.includes(`cat > ${path}.rebuild-`)) {
                        assert.equal((await locks.findOne({ _id: 'apply' }, majority)).allowStaleUnlock, false);
                        direct.push(`stage:${profile}`);
                        staged.set(profile, Buffer.from(options.stdin));
                        return okay('');
                    }
                }
                if (command.startsWith('rm -f -- ') || command === 'systemctl enable xray.service') return okay('');
                if (command.startsWith('/usr/bin/timeout -k 4s 125s ')) {
                    const request = JSON.parse(unframeDirectStdin(command, options.stdin));
                    const { action, machineId: machine, backupId, network } = request;
                    assert.equal(machine, managedState.rebuildMachineId);
                    assert.equal(backupId, managedState.backupId);
                    assert.deepEqual(network, { clientCidr: managedState.clientCidr, tproxyPort: managedState.tproxyPort,
                        fwmark: managedState.fwmark, routeTable: managedState.routeTable });
                    const reply = value => okay(line({ ok: true, backupId, proof: value }));
                    if (action === 'observe-ordinary-scoped-authority') {
                        assert.equal(request.nodeId, R2);
                        assert.equal(pending, undefined);
                        authorityReads.push(nodeId);
                        if (installOnly) return { code: 70, stdout: '', stderr: 'ROLLBACK_DRIFT\n' };
                        if (nativeRuntime) return (await nativeRuntime.send(request)).reply;
                        if (legacy && request.settledLegacy !== true) return { code: 70, stdout: '', stderr: 'DIRECT_PREREQUISITE\n' };
                        return okay(line(currentReceipt()));
                    }
                    if (action === 'complete-ordinary-scoped-runtime') {
                        assert.equal(request.nodeId, R2);
                        assert.equal((await locks.findOne({ _id: 'apply' }, majority)).allowStaleUnlock, false);
                        assert.equal(legacy, true);
                        assert.equal(pending, undefined);
                        assert.equal(staged.size, 0);
                        direct.push(action);
                        if (nativeRuntime) {
                            const { published, reply } = await nativeRuntime.send(request);
                            if (published) { legacy = false; revision++; }
                            if (nativeRuntime.frames.filter(([name]) => name === action).length === 1) {
                                if (completionFault === 'lost-before' || completionFault === 'lost-after')
                                    throw Object.assign(new Error('modeled SSH channel loss'), { code: 'ECONNRESET' });
                                if (completionFault === 'damaged-ack') return { ...reply, stdout: reply.stdout + '\n' };
                            }
                            return reply;
                        }
                        assert.deepEqual(request.opening, currentReceipt());
                        if (fault === 'complete-lost-before') return { code: undefined, stdout: '', stderr: '' };
                        legacy = false;
                        revision++;
                        return okay(line(currentReceipt()));
                    }
                    direct.push(action);
                    if (action === 'check-apply-network' || action === 'prepare-apply-network') {
                        assert.equal(pending, undefined);
                        if (fault === 'network-reattest' && action === 'check-apply-network') {
                            return { code: 70, stdout: '', stderr: 'DIRECT_RUNTIME_REATTEST_REQUIRED\n' };
                        }
                        if (fault === 'network-refused' && action === 'check-apply-network') {
                            return { code: 70, stdout: '', stderr: 'DIRECT_RUNTIME_UNPROVED\n' };
                        }
                        return reply(proof());
                    }
                    if (action === 'verify-apply-network') {
                        assert.equal(request.proof, proof());
                        return reply(proof());
                    }
                    if (action === 'publish-apply-profiles') {
                        assert.equal(request.proof, proof());
                        assert.equal(request.nodeId, R2);
                        assert.deepEqual(request.profiles, Object.fromEntries([...staged].map(([key, bytes]) => [key, sha(bytes)])));
                        assert.deepEqual(staged.get('bridge'), state(R2, 'bridge').bytes);
                        const add = JSON.parse(staged.get('main')).routing.rules.some(row => row.ruleTag?.startsWith('rebuild-simple-fork-classify-'));
                        attempts.push(slot(R2, 'main'));
                        effects.push([add ? 'add' : 'remove', slot(R2, 'main')]);
                        for (const [profile, bytes] of staged) runtime.set(slot(R2, profile), { bytes, generation: `1:2:${++nextGeneration}` });
                        pending = sha(`publication ${++revision}`);
                        if (fault === 'publish-lost') return { code: undefined, stdout: '', stderr: '' };
                        return reply(pending);
                    }
                    assert.equal(request.proof, pending);
                    assert.ok(['restart-apply-network', 'finalize-apply-profiles'].includes(action), action);
                    const result = reply(pending);
                    if (action === 'finalize-apply-profiles') pending = undefined;
                    return result;
                }
                return deny(`unexpected modeled DIRECT command: ${command.slice(0, 120)}`);
            }
            const family = / '(main|bridge)' '([a-f0-9]{32})' '(\d+:\d+:\d+)' '([a-f0-9]{64})' '([a-f0-9]{64}|-)'(?: '([a-z0-9:-]+)')? '(inspect|\d+)'$/.exec(command);
            if (family && command.startsWith('exec /usr/bin/timeout -k 1s 55s ')) {
                const [, profile, machine, generation, before, after, scope, action] = family;
                const row = state(nodeId, profile);
                assert.equal(machine, machineId);
                assert.equal(generation, row.generation);
                assert.equal(before, sha(row.bytes));
                const scopeRole = nodeId === P ? 'portal' : nodeId === R2 ? 'reserve' : 'gateway';
                const checkScope = value => {
                    const [kind, role, direction, ...ids] = value.split(':');
                    assert.equal(kind, simple ? 'simple-fork-reserve' : 'relay-reserve');
                    assert.equal(role, scopeRole);
                    assert.ok(['add', 'remove'].includes(direction));
                    const portalMode = !portalCold() || (action === 'inspect' && value.endsWith(':hot-portal')) ? 'hot-portal' : 'restart-portal';
                    assert.deepEqual(ids, [ANCHOR, PB, marker.inboundLinkId, marker.outboundLinkId,
                        ...(simple ? [PA, marker.geoOutboundLinkId, A, B, role === 'gateway' ? nodeId : '-'] : []),
                        ...(role === 'portal' && simple ? [portalMode] : []),
                        ...(!simple && role === 'portal' && action !== 'inspect' && direction === 'remove' ? ['live-primary'] : [])]);
                    return direction;
                };
                if (action === 'inspect') {
                    assert.equal(options.stdin, undefined);
                    if (scope !== undefined) checkScope(scope);
                    return okay(portalCold() && scope?.endsWith(':hot-portal') ? 'FAMILY:restart-portal\n' : 'FAMILY:ok\n');
                }
                attempts.push(slot(nodeId, profile));
                const direction = checkScope(scope);
                assert.equal(profile, scopeRole === 'gateway' ? 'bridge' : 'main');
                assert.ok(Buffer.isBuffer(options.stdin));
                assert.equal(Number(action), options.stdin.length);
                assert.equal(after, sha(options.stdin));
                assert.equal(await handoff(), true);
                assert.equal((await locks.findOne({ _id: 'apply' }, majority)).allowStaleUnlock, false);
                if (fault === 'refuse-remove-before-direct' && direction === 'remove' && nodeId === B) {
                    assert.equal(legacy, false, 'the metadata completion preceded the ordinary effect');
                    return { code: 70, stdout: 'STEP:stage\n', stderr: '' };
                }
                effects.push([direction, slot(nodeId, profile)]);
                const newGeneration = `1:2:${++nextGeneration}`;
                runtime.set(slot(nodeId, profile), { bytes: Buffer.from(options.stdin), generation: newGeneration });
                return okay(`FAMILY:ok:${newGeneration}\n`);
            }
            if (command.includes('base64.b64decode(') && typeof options.stdin === 'string') {
                assert.equal(nodeId, P);
                const { op, machineId: machine, groupId, expected, target } = JSON.parse(options.stdin);
                assert.equal(machine, machineId);
                if (op === 'inspect' || op === 'preflight') return okay(line(controller));
                if (op === 'status') {
                    assert.equal(groupId, ANCHOR);
                    const { paths } = controller.config.groups.find(group => group.groupId === groupId);
                    return okay(line({ groupId, status: { controller: 'running', observedAt: new Date().toISOString(),
                        lastSwitchAt: null, activeFamily: paths[0].family, activePathId: 'primary',
                        paths: paths.map(({ pathId, family }) => ({ pathId, family, ok: true })) } }));
                }
                assert.equal(op, 'change');
                attempts.push('controller');
                assert.deepEqual(expected, controller);
                assert.equal(await handoff(), true);
                const direction = target.config ? 'add' : 'remove';
                effects.push([direction, 'controller']);
                controller = { ...target, bootId };
                return okay(line(controller));
            }
            if (!simple && / '(main|bridge)' '(listener|dialer|registration)' '\d+' /.test(command)) {
                assert.ok([P, B].includes(nodeId));
                const profile = nodeId === P ? 'main' : 'bridge';
                assert.ok(command.includes(`'${state(nodeId, profile).generation}'`));
                return okay('READY\n');
            }
            return deny(`unexpected modeled command: ${command.slice(0, 105)} … ${command.slice(-80)}`);
        }, { verifyConnection: verify, verifyAttestationConnection: verify, async dispose() { active.delete(connection); } });
    }
    t.mock.method(NodeSSH.prototype, 'connectApplyOnce', function () { return connect.call(this, false); });
    t.mock.method(NodeSSH.prototype, 'connectDirectOnce', async function () {
        const exec = await connect.call(this, true);
        directAttestation.set(this, exec);
        return exec;
    });
    return { contacts, reads, attempts, effects, unexpected, authorityReads, active, direct, nativeRuntime,
        setFault(value) { fault = value; }, setMarker(value) { marker = value; },
        // Only for compensation coverage: model an already-applied predecessor
        // whose physical receipt still needs the two runtime keys.
        modelLegacyRuntime() { assert.equal(legacy, false); legacy = true; revision++; },
        markReceiptPublished() { if (legacy) { legacy = false; revision++; } },
        enableOwnPreviewTransport() { allowOwnPreviewTransport = true; },
        controller: () => structuredClone(controller) };
}

async function mount(t, models, env, service, operations) {
    const app = express();
    app.set('env', 'production');
    const sanitizer = readFileSync(resolve(root, 'index.js'), 'utf8')
        .split('// Sanitize error details from 500 responses in production\n')[1]?.split('\n\n')[0];
    assert.ok(sanitizer?.startsWith('app.use('));
    runInNewContext(sanitizer, { app, process: { env } });
    const admin = require('../../services/tests/helpers/panelAdminFixture').panelAdminFixture('fixture');
    admin.mockLookup(t);
    const session = { ...admin.session };
    const csrf = issuePanelCsrfToken({ session });
    app.use(express.json(), express.urlencoded({ extended: true }), (req, _res, next) => {
        req.session = session;
        req.sessionID = req.headers['x-fixture-session'] || 'mounted-reserve-fixture';
        next();
    });
    app.use('/api/cascade', auth, routerForRebuild({ ...models, env, service, ...(operations && { operations }) }));
    if (env.C3_CORE_RECHECK_FIXTURE) {
        const { mountCoreSnapshotRecheck, takeCoreSnapshotRecheckResult } = require('../panel/rebuildCoreSnapshotRecheck');
        const { recheckCoreSnapshot } = require('../../services/rebuildCoreReattestation');
        const { readCoreSnapshotCard } = require('../../services/rebuildCoreSnapshotStatus');
        const panel = express.Router();
        mountCoreSnapshotRecheck(panel, { enabled: () => true, recheck: input => recheckCoreSnapshot({ ...input, ...models }) });
        if (env.C3_CORE_RECHECK_CONTENTION_FIXTURE) {
            const { mountNodeBinaryUpdates } = require('../panel/nodeBinaryUpdates');
            const { createNodeBinaryUpdates, createMongoStore } = require('../../services/nodeBinaryUpdates');
            const { createUpdateNodeLock } = require('../../services/nodeBinaryUpdatesLock');
            const { makeLocks } = require('../../services/rebuildLocks');
            const { Node, Link } = models;
            const updates = createNodeBinaryUpdates({
                store: createMongoStore(() => Node.db.db.collection('c3_node_binary_updates')),
                loadRoster: ids => Node.collection.find({ _id: { $in: ids.map(id => new ObjectId(id)) } }, majority).toArray(),
                resolveRelease: async () => ({ version: '26.11.9' }),
                withNode: createUpdateNodeLock({ Node, Link, locks: makeLocks, enabled: () => true,
                    checkAccounts: () => assert.fail('contending updater entered admission') }),
                updateNode: () => assert.fail('contending updater entered effect lane'),
            });
            mountNodeBinaryUpdates(panel, { service: updates });
        }
        panel.get('/nodes/:id', async (req, res) => {
            const { reason, canRecheck } = await readCoreSnapshotCard({ nodeId: req.params.id, Node: models.Node });
            res.send(await ejs.renderFile(resolve(root, 'views/partials/core-snapshot-status.ejs'), {
                t: key => translate(key, 'en'), node: { _id: req.params.id }, c3Rebuild: true, csrfToken: csrf,
                coreSnapshotReason: reason, coreSnapshotCanRecheck: canRecheck,
                coreSnapshotRecheckResult: takeCoreSnapshotRecheckResult(req, req.params.id),
            }));
        });
        app.use('/panel', auth, panel);
    }
    if (env.C3_CORE_CARD_FIXTURE) {
        app.set('views', resolve(root, 'views'));
        app.set('view engine', 'ejs');
        app.use('/panel', auth, require('../../middleware/i18n').i18nMiddleware, (req, res, next) => {
            res.locals.c3Rebuild = true;
            next();
        }, require('../panel/nodes'));
    }
    const server = app.listen(0, '127.0.0.1');
    t.after(async () => { await new Promise((done, reject) => server.close(error => error ? reject(error) : done())); });
    await once(server, 'listening');
    const base = `http://127.0.0.1:${server.address().port}`;
    return async (path, { method = 'GET', body, operation, sessionId, journal, form } = {}) => {
        const res = await fetch(base + (path.startsWith('/panel/') ? '' : '/api/cascade') + path, { method,
            headers: { origin: base, ...(form === undefined && { 'x-csrf-token': csrf }), 'sec-fetch-site': 'same-origin', 'accept-language': 'en',
                ...(body !== undefined && { 'content-type': 'application/json' }),
                ...(form && { 'content-type': 'application/x-www-form-urlencoded' }),
                ...(operation && { 'x-rebuild-operation-id': operation }),
                ...(journal && { 'x-rebuild-operation-journal': '1' }),
                ...(sessionId && { 'x-fixture-session': sessionId }) },
            redirect: form ? 'manual' : 'follow',
            body: form ? new URLSearchParams({ ...form, _csrf: form._csrf ?? csrf }) : body === undefined ? undefined : JSON.stringify(body) });
        const text = await res.text();
        return { status: res.status, body: res.headers.get('content-type')?.includes('application/json') ? JSON.parse(text) : text,
            ...(form && { location: res.headers.get('location') }) };
    };
}

async function estate(t, { simple, coldPortal, managed, operations, coreProbe, ordinary, busy, installOnly, legacy, completionFault }) {
    assert.deepEqual(Object.keys(require('node:os').networkInterfaces()), ['lo']);
    const mongo = fixture();
    t.after(() => mongo.stop());
    await mongo.start();
    const { CascadeLink: Link, HyNode: Node, RelayL2tpState: State, L2tpUser } = mongo.models;
    const db = mongo.connection.db;
    const cards = [...roles, ...(busy ? [[OP, 'portal'], [OB, 'bridge'], [OG, 'bridge']] : [])]
        .filter(([nodeId]) => ordinary ? [P, B].includes(nodeId) : simple || nodeId !== A).map(([nodeId, cascadeRole]) => {
        const n = Number.parseInt(nodeId, 16);
        return { _id: new ObjectId(nodeId), name: `Fixture ${cascadeRole} ${n}`, cascadeRole, type: 'xray', active: true,
            ip: `192.0.2.${n}`, machineId: String(n).repeat(32), sshHostKeySha256: String(n).repeat(64), port: 18000 + n,
            xray: { inboundTag: `client-${n}`, apiPort: 19000 + n, security: 'none', transport: 'tcp' } };
    });
    if (coreProbe?.serial) for (const card of cards.filter(row => [P, R2].includes(String(row._id)))) {
        card.ssh = { port: 22, username: 'root', password: 'synthetic-only' };
    }
    if (simple) cards[0].xray.extraInbounds = [{ port: 18100, inboundTag: 'portal-extra', security: 'none' }];
    if (managed) cards.find(row => String(row._id) === R2).ssh = { port: 22, username: 'root' };
    const edge = (linkId, portalNode, bridgeNode, extra) => ({ _id: new ObjectId(linkId), name: `Fixture edge ${linkId}`, active: true,
        portalNode: new ObjectId(portalNode), bridgeNode: new ObjectId(bridgeNode), status: 'deployed', mode: 'reverse',
        tunnelPort: 17000 + Number.parseInt(linkId, 16), tunnelProtocol: 'vless', tunnelSecurity: 'none', tunnelEncryption: 'none',
        tunnelTransport: 'tcp', priority: 10, tunnelUuid: `129a0000-0000-4000-8000-${linkId.slice(-12)}`, ...extra });
    const stock = ordinary ? [edge(ANCHOR, P, B)] : [edge(ANCHOR, P, R1), edge(PB, R1, B), ...(simple ? [edge(PA, R1, A, {
        geoRouting: { enabled: true, domains: [`full:${probeTargets.geo.host}`], ...((!managed || busy) && { geoip: ['198.51.100.42/32'] }) },
    })] : [])];
    const own = busy ? [edge(OP_R2, OP, R2), edge(R2_OB, R2, OB), edge(R2_OG, R2, OG, {
        geoRouting: { enabled: true, domains: ['full:own.fixture.invalid'] },
    })] : [];
    const env = { NODE_ENV: 'production', C3_REBUILD_ENABLED: 'true', C3_REBUILD_RELAY_RESERVE: '1',
        ENCRYPTION_KEY: 'x'.repeat(32), ...(simple && { C3_REBUILD_SIMPLE_FORK_PROBES: JSON.stringify(probeTargets) }) };
    if (coreProbe && !ordinary) env.C3_CORE_CARD_FIXTURE = true;
    if (coreProbe?.recheck) env.C3_CORE_RECHECK_FIXTURE = true;
    if (coreProbe?.contention) env.C3_CORE_RECHECK_CONTENTION_FIXTURE = true;
    const forkCards = cards.filter(row => roles.has(String(row._id)));
    const ownCards = cards.filter(row => [OP, R2, OB, OG].includes(String(row._id)));
    const composition = { nodes: forkCards, links: stock, controlPlaneAddresses: forkCards.map(row => row.ip) };
    const ownComposition = { nodes: ownCards, links: own, followRelayStates: [managedState],
        controlPlaneAddresses: ownCards.map(row => row.ip) };
    const candidates = composeRebuildProfiles(composition);
    if (managed) {
        const relay = cards.find(row => String(row._id) === R2);
        env.C3_REBUILD_L2TP_INSTALL_ENABLED = 'true';
        env.C3_REBUILD_L2TP_RELAYS_JSON = JSON.stringify([{ nodeId: R2, host: relay.ip, port: 22, username: 'root',
            machineId: relay.machineId, sshHostKeySha256: relay.sshHostKeySha256 }]);
        const owned = composeRebuildProfiles(busy ? ownComposition : { ...composition, followRelayStates: [managedState] });
        for (const row of candidates) if (row.nodeId === R2) row.config = owned.find(x => x.nodeId === R2 && x.profile === row.profile).config;
        if (busy) candidates.push(...owned.filter(row => row.nodeId !== R2));
        await State.collection.insertOne({ ...managedState }, write);
    }
    const runtime = new Map(candidates.map(({ nodeId, profile, config }) => [slot(nodeId, profile),
        { bytes: Buffer.from(JSON.stringify(config)), generation: '1:2:3' }]));
    let installBaseMainSha256;
    if (installOnly) {
        assert.ok(busy && managed);
        const base = composeRebuildProfiles({ ...ownComposition, followRelayStates: [] });
        const main = JSON.stringify(base.find(row => row.nodeId === R2 && row.profile === 'main').config);
        const bridge = JSON.stringify(base.find(row => row.nodeId === R2 && row.profile === 'bridge').config);
        installBaseMainSha256 = sha(main);
        const { composeRebuildRelayPair } = require('../../services/rebuildRelayInstallSteps');
        const { compileRebuildGraph } = require('../../modules/relay-l2tp/domain/rebuildTopologyCompiler');
        const installed = composeRebuildRelayPair({ main, bridge }, { nodeId: R2, tproxyPort: managedState.tproxyPort,
            carryDomain: compileRebuildGraph(ownComposition).byNodeId.get(R2).carryDomain,
            controlPlaneAddresses: ownComposition.controlPlaneAddresses.slice().sort(),
            mainSha256: installBaseMainSha256, bridgeSha256: sha(bridge) });
        assert.equal(installed.bridge, undefined);
        assert.equal(installed.main, `${runtime.get(slot(R2, 'main')).bytes}\n`);
        assert.equal(bridge, runtime.get(slot(R2, 'bridge')).bytes.toString());
        runtime.get(slot(R2, 'main')).bytes = Buffer.from(installed.main);
    }
    const pins = candidates.map(({ nodeId, profile }) => ({ nodeId, profile, sha256: sha(runtime.get(slot(nodeId, profile)).bytes) }));
    const installed = forkCards.filter(row => String(row._id) !== R2);
    const edges = [...stock, ...own].map(row => ({ ...row, rebuildApplied: { ...appliedLink(row), listener: row.portalNode },
        rebuildApplyEpoch: 'a'.repeat(32), rebuildAppliedMainSha256: (String(row.portalNode) === R2 && installBaseMainSha256) ||
            runtime.has(slot(String(row.portalNode), 'main')) && sha(runtime.get(slot(String(row.portalNode), 'main')).bytes) }));
    await Node.collection.insertMany(cards, write);
    await Link.collection.insertMany(edges, write);
    const snapshots = db.collection(COLLECTION), locks = db.collection(REBUILD_LOCK_COLLECTION);
    const store = require('../../services/rebuildShortLinkScope').createLinkScopeSnapshotStore({ Link });
    const seed = (group, rows, hints) => require('../../services/rebuildRelayInstallTransaction').transactOnce(Link, Node,
        session => store.stage({ session, insertOnly: true, nodes: group, links: rows, composition: hints,
            observed: pins.filter(row => group.some(card => String(card._id) === row.nodeId)),
            candidates: candidates.filter(row => group.some(card => String(card._id) === row.nodeId)) }));
    if (busy) {
        await seed(installed, edges.slice(0, stock.length), { ...composition, nodes: installed });
        await seed(ownCards, edges.slice(stock.length), ownComposition);
    } else if (!ordinary) {
        await snapshots.insertOne(createAppliedLinkScopeSnapshot({ nodes: installed, links: edges,
            composition: { ...composition, nodes: installed }, observed: pins.filter(row => row.nodeId !== R2),
            candidates: candidates.filter(row => row.nodeId !== R2) }), write);
    }
    const host = hostFixture(t, { simple, coldPortal, cards, runtime, locks, managed, coreProbe, ordinary, busy, installOnly, legacy, completionFault });
    const publications = [];
    if (!ordinary) {
        t.mock.method(require('../../services/cascadeService'), '_invalidateTopologyCache', () => publications.push('topology'));
        t.mock.method(require('../../services/configGenerator'), 'buildPanelInlineCertificate', () => null);
    }
    const models = { Link, Node, State };
    const service = createRebuildService({ ...models, env, L2tpUser, ...(managed && { grantDb: mongo.connection }),
        ...(!ordinary && { sync: { async _getUsersForNode() { return []; } },
            cache: { async invalidateAllSubscriptions() { publications.push('subscriptions'); } } }) });
    const send = await mount(t, models, env, service, operations);
    const normalApply = (expectedPreview, operation, consent, journal) => send('/topology/deploy', { method: 'POST', operation, journal,
        body: { linkId: ANCHOR, expectedPreview, ...(consent !== undefined && { acceptPortalRestart: consent }) } });
    const rows = () => Link.collection.find({}, majority).sort({ _id: 1 }).toArray();
    const snapshot = () => snapshots.find({}, majority).sort({ _id: 1 }).toArray();
    const readback = async () => ({ rows: await rows(), snapshots: await snapshot(),
        cards: await Node.collection.find({}, majority).sort({ _id: 1 }).toArray(),
        states: await State.collection.find({}, majority).toArray(),
        runtime: structuredClone(runtime), controller: host.controller(), publications: publications.slice() });
    return { mongo, env, send, normalApply, rows, snapshot, readback, runtime, host, locks,
        preview: (operation, journal) => send('/rebuild/preview', { method: 'POST', operation, journal, body: { linkId: ANCHOR } }),
        save: nodeId => send(`/rebuild/relay-reserve/${ANCHOR}`, { method: 'PUT', body: { nodeId } }),
        status: (operation, sessionId) => send(`/rebuild/operations/${operation}`, { sessionId }) };
}

const markerIds = marker => Object.fromEntries(Object.entries(marker).map(([key, value]) => [key, String(value)]));
const getAnchor = rows => rows.find(row => String(row._id) === ANCHOR);
const assertReply = (reply, label, status = 200) => assert.equal(reply.status, status, `${label}: ${JSON.stringify(reply.body)}`);
const labels = { timeout: 90_000, skip: !process.env.C3_MONGOD && 'requires owned Mongo in a private loopback namespace' };

for (const mode of ['missing', 'unsupported', 'mismatch']) {
    test(`real Mongo ordinary Capture and Apply after core update: ${mode}`, labels, async t => {
        const { withCoreUpdateSnapshotScope, readCoreSnapshotStatus, CORE_SNAPSHOT_MISMATCH, CORE_SNAPSHOT_UNSUPPORTED } =
            require('../../services/rebuildCoreReattestation');
        const { STATUS_COLLECTION } = require('../../services/rebuildCoreSnapshotStatus');
        const { makeLocks } = require('../../services/rebuildLocks');
        const previousCore = { version: '26.5.9', digest: sha('previous core') };
        const currentCore = { version: '26.11.9', digest: sha('updated core') };
        const probe = { cores: new Map([[P, previousCore], [B, previousCore]]), nextDigest: currentCore.digest, observations: [], rawReads: [] };
        const f = await estate(t, { ordinary: true, coreProbe: probe });
        const { CascadeLink: Link, HyNode: Node } = f.mongo.models;
        const statusRows = f.mongo.connection.db.collection(STATUS_COLLECTION);
        const readMarker = () => statusRows.findOne({ _id: ANCHOR }, majority);
        const capture = () => f.send('/rebuild/applied-profile-snapshot', { method: 'POST', body: { linkId: ANCHOR } });
        assert.deepEqual(await f.snapshot(), []);
        assert.equal(await readMarker(), null);
        if (mode !== 'missing') {
            const seeded = await capture();
            assertReply(seeded, 'stock Capture establishes an existing snapshot');
            assert.deepEqual(seeded.body, { status: 'prepared' });
        }
        const [before] = await f.snapshot();
        if (before) assert.match(before.generation, /^[a-f0-9]{32}$/);
        let opening = previousCore;
        if (mode === 'unsupported') {
            opening = { ...previousCore, version: '24.9.1' };
            probe.cores.set(P, opening);
        }
        const updateFrom = f.mongo.commands.length;
        const reply = await makeLocks().run((_verify, retain) => withCoreUpdateSnapshotScope({ nodeId: P, retain, Node, Link },
            async ({ reattestAfterCoreUpdate }) => {
                for (const node of [P, B]) assert.equal(nodeLockVerifier(node)(), true);
                probe.cores.set(P, currentCore);
                if (mode === 'mismatch') {
                    const key = slot(B, 'bridge');
                    const { bytes, generation } = f.runtime.get(key);
                    f.runtime.set(key, { bytes: Buffer.concat([bytes, Buffer.from('\n')]), generation });
                }
                return reattestAfterCoreUpdate({ nodeId: P, previousCore: opening, currentCore,
                    selectedIdentity: { machineId: '1'.repeat(32), sshHostKeySha256: '1'.repeat(64) } });
            }), { allowStaleUnlock: false });
        const marker = await readMarker();
        const updateCommands = f.mongo.commands.slice(updateFrom);
        const reason = mode === 'unsupported' ? CORE_SNAPSHOT_UNSUPPORTED : CORE_SNAPSHOT_MISMATCH;
        assert.deepEqual(await f.snapshot(), before ? [before] : []);
        assert.deepEqual(f.host.effects, []);

        if (mode === 'missing') {
            const from = f.mongo.commands.length;
            const captured = await capture();
            t.diagnostic(`update=${reply.status} marker=${marker?.reason ?? 'absent'} before=${marker?.before === null ? 'null' : 'absent'} ` +
                `capture=${captured.status}:${captured.body.error?.code ?? captured.body.status}`);
            assertReply(captured, 'stock Capture after updating a component with no previous snapshot');
            assert.deepEqual(captured.body, { status: 'prepared' });
            assert.deepEqual(reply, { status: 'not-applicable' });
            assert.equal(marker, null);
            assert.ok(!updateCommands.some(cmd => cmd.collection === STATUS_COLLECTION && ['insert', 'update', 'delete'].includes(cmd.name)));
            assert.deepEqual(probe.observations, []);
            const [capturedSnapshot] = await f.snapshot();
            assert.match(capturedSnapshot.generation, /^[a-f0-9]{32}$/);
            assert.ok(f.mongo.commands.slice(from).some(cmd => cmd.name === 'commitTransaction' && cmd.writeConcern?.w === 'majority'));
        } else {
            assert.deepEqual(reply, { status: 'review-required', reason });
            assert.equal(marker.reason, reason);
            assert.equal(marker.before, before.generation);
            assert.equal(await readCoreSnapshotStatus({ Node, nodeId: P }), reason);
        }

        const savedSnapshots = await f.snapshot();
        assert.equal(savedSnapshots.length, 1);
        const [savedSnapshot] = savedSnapshots;
        const priorEpoch = getAnchor(await f.rows()).rebuildApplyEpoch;
        const preview = await f.preview();
        assertReply(preview, 'ordinary Preview');
        assert.equal(preview.body.allowed, true);
        assert.match(preview.body.previewId, /^[a-f0-9]{128}$/);
        const operation = randomUUID();
        const applied = await f.normalApply(preview.body.previewId, operation);
        assertReply(applied, 'ordinary Apply');
        assert.equal((await f.status(operation)).body.status, 'succeeded');
        assert.notEqual(getAnchor(await f.rows()).rebuildApplyEpoch, priorEpoch);
        const expectedSlots = [P, B].flatMap(node => ['main', 'bridge'].map(profile => slot(node, profile))).sort();
        assert.deepEqual(f.host.attempts.slice().sort(), expectedSlots);
        assert.deepEqual(f.host.effects.map(([kind, key]) => { assert.equal(kind, 'ordinary'); return key; }).sort(), expectedSlots);
        for (const { nodeId, profile, sha256 } of savedSnapshot.profiles)
            assert.equal(sha(f.runtime.get(slot(nodeId, profile)).bytes), sha256, 'Apply readback matches stock snapshot bytes');
        assert.deepEqual(await f.snapshot(), [savedSnapshot]);
        assert.deepEqual(await readMarker(), marker);
        assert.equal(await readCoreSnapshotStatus({ Node, nodeId: P }), before ? reason : undefined);
        if (before) {
            const refused = await capture();
            t.diagnostic(`ordinary Apply=succeeded marker=${marker.reason} unchanged=true capture=${refused.status}:${refused.body.error?.code}`);
            assertReply(refused, 'existing-snapshot diagnostic still blocks Capture after ordinary Apply', 409);
            assert.equal(refused.body.error.code, reason);
            assert.deepEqual(await f.snapshot(), [before]);
            assert.deepEqual(await readMarker(), marker);
        }
        assert.equal(await f.locks.findOne({ _id: 'apply' }, majority), null);
        assert.deepEqual(f.host.unexpected, []);
        assert.equal(f.host.active.size, 0);
    });
}

for (const mode of ['ssh-then-success', 'profile-mismatch', 'generation-race', 'marker-race', 'graph-race',
    'graph-race-after-snapshot-read', 'unknown', 'lost-commit', 'concurrent-writers']) {
    test(`real Mongo mounted core snapshot recheck: ${mode}`, labels, async t => {
        const { withCoreUpdateSnapshotScope } = require('../../services/rebuildCoreReattestation');
        const { makeLocks, withNode } = require('../../services/rebuildLocks');
        const { STATUS_COLLECTION, CORE_SNAPSHOT_MISMATCH, CORE_SNAPSHOT_UNKNOWN } = require('../../services/rebuildCoreSnapshotStatus');
        const previousCore = { version: '26.5.9', digest: sha('prior recheck core') };
        const currentCore = { version: '26.11.9', digest: sha('new recheck core') };
        const probe = { recheck: true, contention: mode === 'concurrent-writers', active: true,
            cores: new Map([[P, previousCore], [B, previousCore]]),
            nextDigest: currentCore.digest, observations: [], rawReads: [] };
        const f = await estate(t, { ordinary: true, coreProbe: probe });
        const { CascadeLink: Link, HyNode: Node } = f.mongo.models;
        const markerRows = f.mongo.connection.db.collection(STATUS_COLLECTION);
        const snapRows = f.mongo.connection.db.collection(COLLECTION);
        const readMarker = () => markerRows.findOne({ _id: ANCHOR }, majority);
        const capture = () => f.send('/rebuild/applied-profile-snapshot', { method: 'POST', body: { linkId: ANCHOR } });
        assertReply(await capture(), 'stock Capture');
        const [before] = await f.snapshot();
        const result = await makeLocks().run((_verify, retain) => withCoreUpdateSnapshotScope({ nodeId: P, retain, Node, Link },
            async ({ reattestAfterCoreUpdate }) => {
                probe.cores.set(P, currentCore);
                probe.beforeConnect = async node => {
                    assert.equal(node, P);
                    throw Object.assign(new Error('synthetic link failure'), { code: 'ECONNREFUSED', syscall: 'connect' });
                };
                return reattestAfterCoreUpdate({ nodeId: P, previousCore, currentCore,
                    selectedIdentity: { machineId: '1'.repeat(32), sshHostKeySha256: '1'.repeat(64) } });
            }), { allowStaleUnlock: false });
        probe.beforeConnect = undefined;
        assert.deepEqual(result, { status: 'review-required', reason: CORE_SNAPSHOT_MISMATCH });
        assert.deepEqual(await f.snapshot(), [before]);
        let marker = await readMarker();
        assert.equal(marker.before, before.generation);
        if (mode === 'unknown') {
            assert.equal((await markerRows.updateOne({ _id: ANCHOR }, { $set: { reason: CORE_SNAPSHOT_UNKNOWN } }, write)).modifiedCount, 1);
            marker = await readMarker();
        }
        if (mode === 'profile-mismatch') {
            const key = slot(B, 'bridge'), current = f.runtime.get(key);
            f.runtime.set(key, { ...current, bytes: Buffer.concat([current.bytes, Buffer.from('\n')]) });
        }
        const path = `/panel/nodes/${P}`, action = `${path}/recheck-core-snapshot`;
        const beforeCard = f.host.contacts.length;
        const card = await f.send(path);
        assertReply(card, 'recheck card');
        assert.equal(f.host.contacts.length, beforeCard, 'GET does not contact any node');
        const token = card.body.match(/name="_csrf" value="([A-Za-z0-9_-]+)"/)?.[1];
        assert.equal(Boolean(token), mode !== 'unknown');
        if (token) assert.ok(card.body.includes(`action="${action}"`));
        // UNKNOWN hides the action but must also refuse a valid direct POST.
        const submit = async () => {
            const reply = await f.send(action, { method: 'POST', form: { _csrf: token } });
            assert.equal(reply.status, 303);
            assert.equal(reply.location, path);
            const rendered = await f.send(reply.location);
            assertReply(rendered, 'read back recheck result');
            return rendered.body;
        };
        if (mode === 'ssh-then-success') {
            const opening = f.mongo.commands.length;
            const blocked = await capture();
            assertReply(blocked, 'Capture is blocked by the original marker', 409);
            assert.equal(blocked.body.error.code, CORE_SNAPSHOT_MISMATCH);
            assert.deepEqual(await f.snapshot(), [before]);
            assert.deepEqual(await readMarker(), marker);
            assert.ok(!f.mongo.commands.slice(opening).some(cmd => cmd.name === 'commitTransaction'));
        }
        if (mode === 'concurrent-writers') {
            const opening = f.host.contacts.length;
            await makeLocks().run(async () => {
                const owner = await f.locks.findOne({ _id: 'apply' }, majority);
                const refused = await submit();
                assert.ok(refused.includes(translate('network.rebuildPreview.operationErrors.REBUILD_BUSY', 'en')));
                assert.equal(f.host.contacts.length, opening);
                assert.equal((await f.locks.findOne({ _id: 'apply' }, majority)).token, owner.token);
                assert.deepEqual(await f.snapshot(), [before]);
                assert.deepEqual(await readMarker(), marker);
            }, { allowStaleUnlock: false });
        }
        const original = await f.readback();
        let generation;
        const from = f.host.contacts.length;
        const execFrom = probe.observations.length, rawFrom = probe.rawReads.length;
        if (mode === 'ssh-then-success') {
            probe.beforeConnect = async () => { throw Object.assign(new Error('synthetic link failure'), { code: 'ECONNREFUSED' }); };
            assert.ok((await submit()).includes(translate('nodes.coreSnapshotRecheck.unreachable', 'en')));
            assert.deepEqual(await f.snapshot(), [before]);
            assert.deepEqual(await readMarker(), marker);
            assert.deepEqual(f.host.contacts.slice(from), [P]);
            probe.beforeConnect = undefined;
        }
        let racedMarker, racedLink;
        if (['generation-race', 'marker-race', 'graph-race'].includes(mode)) {
            const startSession = f.mongo.connection.startSession.bind(f.mongo.connection);
            t.mock.method(f.mongo.connection, 'startSession', async (...args) => {
                assert.deepEqual(f.host.contacts.slice(from), [P, B, P, B]);
                if (mode === 'generation-race') {
                    generation = '9'.repeat(32);
                    assert.equal((await snapRows.updateOne({ _id: ANCHOR, generation: before.generation }, { $set: { generation } }, write)).matchedCount, 1);
                } else if (mode === 'marker-race') {
                    racedMarker = { ...marker, attempt: '8'.repeat(32) };
                    assert.equal((await markerRows.replaceOne({ _id: ANCHOR, attempt: marker.attempt }, racedMarker, write)).modifiedCount, 1);
                } else {
                    racedLink = { ...getAnchor(original.rows), name: 'Independently edited edge' };
                    assert.equal((await Link.collection.updateOne({ _id: racedLink._id }, { $set: { name: racedLink.name } }, write)).modifiedCount, 1);
                }
                return startSession(...args);
            });
        }
        if (mode === 'graph-race-after-snapshot-read') {
            const collection = f.mongo.connection.collection(COLLECTION);
            const findOne = collection.findOne.bind(collection);
            t.mock.method(collection, 'findOne', async (query, options) => {
                const found = await findOne(query, options);
                if (options?.session?.inTransaction() && !racedLink) {
                    assert.equal(found.generation, before.generation);
                    racedLink = { ...getAnchor(original.rows), name: 'Graph changed after transaction snapshot opened' };
                    assert.equal((await Link.collection.updateOne({ _id: racedLink._id }, { $set: { name: racedLink.name } }, write)).modifiedCount, 1);
                }
                return found;
            });
        }
        let lost = 0;
        if (mode === 'lost-commit') {
            const client = f.mongo.connection.getClient(), getDb = client.db.bind(client);
            t.mock.method(client, 'db', function (name, ...opts) {
                const db = getDb(name, ...opts);
                if (name === 'admin') {
                    const command = db.command.bind(db);
                    db.command = async (body, ...args) => {
                        const reply = await command(body, ...args);
                        if (body.commitTransaction === 1) {
                            lost++;
                            throw Error('fixture lost reply after genuine majority commit');
                        }
                        return reply;
                    };
                }
                return db;
            });
        }
        const commandFrom = f.mongo.commands.length;
        probe.wire = [];
        probe.readOnly = true;
        let body;
        if (mode === 'concurrent-writers') {
            const entered = withResolversForTest(), release = withResolversForTest();
            probe.beforeConnect = async node => {
                assert.equal(node, P);
                probe.beforeConnect = undefined;
                entered.resolve();
                await release.promise;
            };
            const pending = submit();
            try {
                await Promise.race([entered.promise, pending.then(() => assert.fail('recheck did not reach held readback'))]);
                const owner = await f.locks.findOne({ _id: 'apply' }, majority);
                assert.deepEqual(owner?.binaryUpdate?.nodes, [P, B]);
                const rebuild = await f.preview();
                assertReply(rebuild, 'concurrent Rebuild refuses', 409);
                assert.equal(rebuild.body.error.code, 'REBUILD_BUSY');
                const { createUpdateNodeLock } = require('../../services/nodeBinaryUpdatesLock');
                const update = createUpdateNodeLock({ Node, Link, locks: makeLocks, enabled: () => true,
                    checkAccounts: () => assert.fail('contending updater entered admission') });
                await assert.rejects(update(P, randomUUID(), () => assert.fail('contending updater entered effect lane'), 'xray'),
                    { code: 'REBUILD_BUSY' });
                const updatePath = '/panel/broadcast-updates';
                const queued = await f.send(updatePath, { method: 'POST', body: { kind: 'xray', nodeIds: [P], canaryId: P } });
                assertReply(queued, 'node update journal admitted for evaluation', 202);
                const { operationId } = queued.body.operation;
                assert.match(operationId, /^[a-f0-9-]{36}$/);
                const end = performance.now() + 5000;
                let settled;
                do {
                    const polled = await f.send(`${updatePath}/${operationId}`);
                    assertReply(polled, 'read the original update receipt');
                    settled = polled.body.operation;
                    if (!['queued', 'running'].includes(settled.status)) break;
                    await new Promise(resolve => setTimeout(resolve, 30));
                } while (performance.now() < end);
                assert.equal(settled.status, 'failed');
                assert.deepEqual(settled.rows.map(({ nodeId, status, reason }) => [nodeId, status, reason]), [[P, 'skipped', 'REBUILD_BUSY']]);
                assert.equal((await f.locks.findOne({ _id: 'apply' }, majority)).token, owner.token);
                assert.deepEqual(f.host.contacts.slice(from), [P]);
            } finally {
                release.resolve();
                body = await pending;
            }
        } else body = await submit();
        probe.readOnly = false;
        if (mode === 'profile-mismatch') {
            assert.ok(body.includes('The configuration on Fixture bridge 5 differs from the snapshot.'));
            assert.ok(!body.includes(translate('nodes.coreSnapshotRecheck.unreachable', 'en')));
        }
        const business = new Set([COLLECTION, STATUS_COLLECTION]);
        const commands = f.mongo.commands.slice(commandFrom);
        const writes = commands.filter(cmd => business.has(cmd.collection) && ['insert', 'update', 'delete'].includes(cmd.name));
        const commits = commands.filter(cmd => cmd.name === 'commitTransaction');
        const after = await f.readback();
        if (['graph-race', 'graph-race-after-snapshot-read'].includes(mode)) assert.ok(racedLink);
        const graphWrites = commands.filter(cmd => cmd.collection === Link.collection.name && ['insert', 'update', 'delete'].includes(cmd.name));
        assert.deepEqual(graphWrites.map(cmd => cmd.name), racedLink ? ['update'] : []);
        assert.deepEqual({ ...after, snapshots: original.snapshots }, {
            ...original, rows: racedLink ? original.rows.map(row => String(row._id) === ANCHOR ? racedLink : row) : original.rows,
        }, 'recheck leaves nodes, topology, runtime bytes and publications alone; only the competing graph write is visible');
        assert.deepEqual(f.host.attempts, []);
        assert.ok(probe.wire.every(({ kind }) => kind !== 'forbidden'));
        assert.deepEqual(f.host.effects, []);
        assert.deepEqual(f.host.unexpected, []);
        assert.equal(f.host.active.size, 0);
        const retained = await f.locks.findOne({ _id: 'apply' }, majority);
        if (mode === 'lost-commit') {
            assert.equal(lost, 1);
            assert.ok(body.includes(translate(`network.rebuildPreview.operationErrors.${CORE_SNAPSHOT_UNKNOWN}`, 'en')));
            assert.equal(retained?.allowStaleUnlock, false);
            assert.deepEqual(retained?.binaryUpdate?.nodes, [P, B]);
            const locks = makeLocks();
            for (const node of [P, B]) await withNode(node, () =>
                assert.rejects(locks.assertAgentWriterAllowed(node), { code: 'REBUILD_AGENT_WRITER_BLOCKED' }));
            const contacts = f.host.contacts.length;
            assert.ok((await submit()).includes(translate('network.rebuildPreview.operationErrors.REBUILD_BUSY', 'en')));
            assert.equal(f.host.contacts.length, contacts);
            assert.deepEqual(await f.locks.findOne({ _id: 'apply' }, majority), retained);
            assert.equal(commands.filter(cmd => cmd.name === 'abortTransaction').length, 0);
        } else assert.equal(retained, null);
        if (['ssh-then-success', 'lost-commit', 'concurrent-writers'].includes(mode)) {
            if (mode !== 'lost-commit') assert.ok(body.includes(translate('nodes.coreSnapshotRecheck.success', 'en')));
            assert.doesNotMatch(body, /data-core-snapshot-recheck/);
            const [successor] = after.snapshots;
            assert.notEqual(successor.generation, before.generation);
            assert.deepEqual(successor.coreIdentities, [[P, currentCore], [B, previousCore]]);
            assert.deepEqual(successor.profiles, before.profiles);
            assert.equal(await readMarker(), null);
            assert.deepEqual(f.host.contacts.slice(from + (mode === 'ssh-then-success' ? 1 : 0)), [P, B, P, B]);
            assert.deepEqual(probe.observations.slice(execFrom), [P, P, B, B, P, P, B, B]);
            assert.deepEqual(probe.rawReads.slice(rawFrom), [P, B, P, B].flatMap(node => ['main', 'bridge'].map(p => slot(node, p))));
            assert.deepEqual(writes.map(cmd => [cmd.name, cmd.collection]), [['update', COLLECTION], ['delete', STATUS_COLLECTION]]);
            assert.equal(commits.length, 1);
            assert.equal(commits[0].writeConcern.w, 'majority');
            for (const cmd of writes) assert.deepEqual([cmd.lsid, cmd.txnNumber, cmd.autocommit],
                [commits[0].lsid, commits[0].txnNumber, false]);
            for (const nodeId of [P, B]) for (const kind of ['core', 'pins', 'profile'])
                assert.equal(probe.wire.filter(row => row.nodeId === nodeId && row.kind === kind).length, 4);
            if (mode === 'ssh-then-success') {
                const captured = await capture();
                assertReply(captured, 'stock Capture after removing the marker');
                assert.deepEqual(captured.body, { status: 'prepared' });
            }
        } else {
            const code = mode === 'unknown' ? CORE_SNAPSHOT_UNKNOWN : CORE_SNAPSHOT_MISMATCH;
            if (mode !== 'profile-mismatch') assert.ok(body.includes(translate(`network.rebuildPreview.operationErrors.${code}`, 'en')));
            assert.deepEqual(after.snapshots, [generation ? { ...before, generation } : before]);
            assert.deepEqual(await readMarker(), racedMarker ?? marker);
            assert.equal(commits.length, 0);
            assert.deepEqual(writes.map(cmd => [cmd.name, cmd.collection]), generation ? [['update', COLLECTION]]
                : racedMarker ? [['update', STATUS_COLLECTION]] : [], 'no write by recheck after a conflict');
            if (mode === 'unknown') assert.deepEqual(f.host.contacts.slice(from), []);
        }
    });
}

test('real Mongo mounted core snapshot recheck: restores reserve Add Preview', labels, async t => {
    const { withCoreUpdateSnapshotScope } = require('../../services/rebuildCoreReattestation');
    const { makeLocks } = require('../../services/rebuildLocks');
    const { STATUS_COLLECTION, CORE_SNAPSHOT_MISMATCH } = require('../../services/rebuildCoreSnapshotStatus');
    const peers = [P, R1, A, B];
    const cores = new Map(peers.map(nodeId => [nodeId, { version: '26.5.9', digest: sha(nodeId) }]));
    const previousCore = cores.get(P), currentCore = { version: '26.11.9', digest: sha('updated test core') };
    const probe = { recheck: true, active: true, cores, nextDigest: currentCore.digest, observations: [], rawReads: [] };
    const f = await estate(t, { simple: true, coreProbe: probe });
    const { CascadeLink: Link, HyNode: Node } = f.mongo.models;
    assertReply(await f.save(R2), 'save separate reserve draft');
    const initial = await f.readback();
    f.host.setMarker(markerIds(getAnchor(initial.rows).rebuildRelayReserve));
    const statusRows = f.mongo.connection.db.collection(STATUS_COLLECTION);
    const review = await makeLocks().run((_verify, retain) => withCoreUpdateSnapshotScope({ nodeId: P, retain, Node, Link },
        async ({ reattestAfterCoreUpdate }) => {
            cores.set(P, currentCore);
            probe.beforeConnect = async () => { throw Object.assign(new Error('fixture SSH unavailable'), { code: 'ECONNREFUSED' }); };
            return reattestAfterCoreUpdate({ nodeId: P, previousCore, currentCore,
                selectedIdentity: { machineId: '1'.repeat(32), sshHostKeySha256: '1'.repeat(64) } });
        }), { allowStaleUnlock: false });
    probe.beforeConnect = undefined;
    assert.deepEqual(review, { status: 'review-required', reason: CORE_SNAPSHOT_MISMATCH });
    assert.equal((await statusRows.findOne({ _id: ANCHOR }, majority)).reason, CORE_SNAPSHOT_MISMATCH);
    const blocked = await f.preview();
    assertReply(blocked, 'reserve Preview before recovery', 409);
    assert.equal(blocked.body.error.code, CORE_SNAPSHOT_MISMATCH);
    const path = `/panel/nodes/${P}`, old = await f.send(path);
    const csrf = old.body.match(/name="_csrf" value="([A-Za-z0-9_-]+)"/)?.[1];
    assert.ok(csrf);
    probe.wire = [];
    probe.readOnly = true;
    const post = await f.send(`${path}/recheck-core-snapshot`, { method: 'POST', form: { _csrf: csrf } });
    assertReply(post, 'stock recheck form POST', 303);
    assert.equal(post.location, path);
    probe.readOnly = false;
    const returned = await f.send(path);
    assert.ok(returned.body.includes(translate('nodes.coreSnapshotRecheck.success', 'en')));
    assert.equal(await statusRows.findOne({ _id: ANCHOR }, majority), null);
    assert.deepEqual([...new Set(probe.wire.map(row => row.nodeId))], peers);
    for (const nodeId of peers) for (const kind of ['core', 'pins', 'profile'])
        assert.equal(probe.wire.filter(row => row.nodeId === nodeId && row.kind === kind).length, 4);
    const allowed = await f.preview();
    assertReply(allowed, 'reserve Add Preview after recheck');
    assert.equal(allowed.body.allowed, true);
    assert.match(allowed.body.previewId, /^[a-f0-9]{128}$/);
    const after = await f.readback();
    assert.equal(after.snapshots.length, 1);
    assert.notEqual(after.snapshots[0].generation, initial.snapshots[0].generation);
    assert.deepEqual(after.snapshots[0].coreIdentities, [...cores]);
    assert.deepEqual({ ...after, snapshots: initial.snapshots }, initial);
    assert.deepEqual(f.host.attempts, []);
    assert.deepEqual(f.host.effects, []);
    assert.deepEqual(f.host.unexpected, []);
    assert.equal(await f.locks.findOne({ _id: 'apply' }, majority), null);
});

for (const orphan of [false, true]) {
    test(`real Mongo + managed Xray update after reserve Add: ${orphan ? 'orphan anchor refuses before dispatch' : 'R2 then P and hot Remove Preview'}`, labels, async t => {
        const { createNodeBinaryUpdates, createMongoStore } = require('../../services/nodeBinaryUpdates');
        const { createUpdateNodeLock } = require('../../services/nodeBinaryUpdatesLock');
        const { makeLocks } = require('../../services/rebuildLocks');
        const { assertNoPendingRelayAccounts } = require('../../services/rebuildRelayAccountsStore');
        const { readCoreSnapshotStatus } = require('../../services/rebuildCoreReattestation');
        const peers = [P, R1, R2, A, B];
        const old = { version: '26.3.27', digest: sha('old core') };
        const next = { version: '26.11.9', digest: sha('successor core') };
        const cores = new Map(peers.map(node => [node, [R2, P].includes(node) ? old : next]));
        const probe = { serial: true, cold: true, cores, observations: [], rawReads: [], nextDigest: next.digest };
        const f = await estate(t, { simple: true, coldPortal: true, coreProbe: probe });
        const { CascadeLink: Link, HyNode: Node } = f.mongo.models;
        const db = f.mongo.connection.db;

        assertReply(await f.save(R2), 'reserve save');
        f.host.setMarker(markerIds(getAnchor(await f.rows()).rebuildRelayReserve));
        const add = await f.preview();
        assertReply(add, 'Add Preview');
        assert.equal(add.body.allowed, true);
        assert.ok(add.body.reserveRestart.nodes.some(n => n.nodeId === P));
        const addId = randomUUID();
        assertReply(await f.normalApply(add.body.previewId, addId, add.body.reserveRestart.consentToken), 'Add');
        assert.equal((await f.status(addId)).body.status, 'succeeded');

        const added = await f.readback();
        assert.equal(added.rows.length, 6);
        assert.equal(added.snapshots.length, 1);
        const [opening] = added.snapshots;
        assert.deepEqual(opening.nodes.map(([id]) => id), peers);
        assert.equal(opening.links.length, 6);
        assert.deepEqual(opening.versions, []); // no version-dependent link options in this fixture
        assert.equal(opening.coreIdentities, undefined);
        if (orphan) {
            // Only the isolated negative fixture can corrupt the link roster.
            // Keep the anchor reference but remove every physical leg to R2.
            f.mongo.guarded();
            const r2 = new ObjectId(R2);
            assert.equal((await Link.collection.deleteMany({ $or: [{ portalNode: r2 }, { bridgeNode: r2 }] }, write)).deletedCount, 3);
            assert.deepEqual(getAnchor(await f.rows()), getAnchor(added.rows));
        }

        const profileEvidence = ({ generation, versions, coreIdentities, ...evidence }) => evidence;
        const events = [];
        let afterR2;
        const service = createNodeBinaryUpdates({
            store: createMongoStore(() => db.collection('c3_node_binary_updates')),
            loadRoster: ids => Node.collection.find({ _id: { $in: ids.map(id => new ObjectId(id)) } }, majority).toArray(),
            resolveRelease: async () => ({ version: next.version }),
            withNode: createUpdateNodeLock({ Node, Link, locks: makeLocks, enabled: () => true, checkAccounts: assertNoPendingRelayAccounts }),
            updateNode: async ({ node, verify, arm, operationId }) => {
                const id = String(node._id);
                events.push(id);
                assert.equal(orphan, false, 'a selector is not a physical leg');
                const [pre] = await f.snapshot();
                if (id === R2) assert.deepEqual(pre, opening);
                else {
                    assert.deepEqual(profileEvidence(pre), profileEvidence(opening));
                    assert.notEqual(pre.generation, opening.generation);
                    assert.deepEqual(pre.coreIdentities, [...cores]);
                    assert.equal(await readCoreSnapshotStatus({ Node, nodeId: R2 }), undefined);
                    afterR2 = pre.generation;
                }
                assert.ok(peers.every(peer => nodeLockVerifier(peer)()));
                await verify();
                await arm();
                assert.deepEqual((await f.locks.findOne({ _id: 'apply' }, majority)).binaryUpdate, { operationId, nodes: peers });
                const previousCore = cores.get(id);
                assert.deepEqual(previousCore, old);
                cores.set(id, next);
                if (id === P) probe.cold = false;
                return { status: 'succeeded', currentVersion: next.version, previousCore, currentCore: next };
            },
        });
        probe.active = true;
        const owner = 'synthetic-updates-owner';
        const { operationId } = await service.start(owner, { kind: 'xray', nodeIds: [P, R2], canaryId: R2 });
        const end = performance.now() + 15_000;
        let settled;
        while (performance.now() < end) {
            settled = await service.get(owner, operationId);
            if (!['queued', 'running'].includes(settled.status)) break;
            await new Promise(resolve => setTimeout(resolve, 45));
        }
        const rows = settled.rows.map(({ nodeId, status, reason }) => [nodeId, status, reason]);
        assert.equal((await service.current(owner)).operationId, operationId);
        assert.equal(await f.locks.findOne({ _id: 'apply' }, majority), null);
        assert.equal(f.host.active.size, 0);
        assert.deepEqual(f.host.unexpected, []);
        if (orphan) {
            assert.equal(settled.status, 'unknown');
            assert.deepEqual(rows, [[R2, 'unknown', 'LOCK_UNCONFIRMED'], [P, 'stopped', 'AFTER_FAILURE']]);
            assert.deepEqual(events, []);
            assert.deepEqual(probe.observations, []);
            assert.deepEqual(await f.snapshot(), [opening]);
            return;
        }

        assert.equal(settled.status, 'succeeded', JSON.stringify(rows));
        assert.deepEqual(rows, [[R2, 'succeeded', null], [P, 'succeeded', null]]);
        assert.deepEqual(events, [R2, P]);
        const closed = await f.readback();
        assert.equal(closed.snapshots.length, 1);
        const [current] = closed.snapshots;
        assert.match(current.generation, /^[a-f0-9]{32}$/);
        assert.notEqual(current.generation, opening.generation);
        assert.notEqual(current.generation, afterR2);
        assert.deepEqual(profileEvidence(current), profileEvidence(opening));
        assert.deepEqual(current.versions, opening.versions);
        assert.deepEqual(current.coreIdentities, [...cores]);
        assert.deepEqual(closed.rows, added.rows);
        assert.deepEqual(closed.runtime, added.runtime);
        assert.equal(await readCoreSnapshotStatus({ Node, nodeId: P }), undefined);

        const clear = await f.save(null);
        assertReply(clear, 'clear reserve draft');
        assert.equal(clear.body.appliedReserveNodeId, R2);
        delete f.env.C3_REBUILD_SIMPLE_FORK_PROBES;
        const attempts = f.host.attempts.slice();
        const remove = await f.preview();
        assertReply(remove, 'Remove Preview');
        assert.equal(remove.body.allowed, true);
        assert.ok(remove.body.reserveRestart.nodes.every(n => n.nodeId !== P));
        assert.deepEqual(f.host.attempts, attempts);
        assert.deepEqual(await f.snapshot(), [current]);
        assert.deepEqual(f.host.unexpected, []);
    });
}

for (const mode of ['success', 'unsupported-core', 'neighbor-digest', 'second-pass-drift', 'profile-bytes', 'missing-snapshot',
    'wrong-node-receipt', 'inventory-cas', 'graph-cas', 'lost-commit']) {
    test(`real Mongo + reserve HTTP core reattestation: ${mode}`, labels, async t => {
        const { withCoreUpdateSnapshotScope, readCoreSnapshotStatus, CORE_SNAPSHOT_MISMATCH, CORE_SNAPSHOT_UNKNOWN, CORE_SNAPSHOT_UNSUPPORTED } =
            require('../../services/rebuildCoreReattestation');
        const { makeLocks } = require('../../services/rebuildLocks');
        const peers = [P, R1, A, B];
        const cores = new Map(peers.map(node => [node, { version: '26.5.9', digest: sha(node) }]));
        const previousCore = cores.get(P), currentCore = { version: mode === 'unsupported-core' ? '24.9.1' : previousCore.version,
            digest: sha('different release bytes') };
        const probe = { cores, nextDigest: currentCore.digest, observations: [], rawReads: [], lateDrift: mode === 'second-pass-drift' };
        const f = await estate(t, { simple: true, coreProbe: probe });
        const { CascadeLink: Link, HyNode: Node } = f.mongo.models;
        assertReply(await f.save(R2), 'reserve save');
        if (mode === 'missing-snapshot') await f.mongo.connection.db.collection(COLLECTION).deleteMany({}, write);
        const before = await f.readback();
        f.host.setMarker(markerIds(getAnchor(before.rows).rebuildRelayReserve));
        const client = f.mongo.connection.getClient();
        let lost = 0, cas, raced = false;
        client.on('commandStarted', event => {
            if (event.commandName === 'update' && event.command.update === COLLECTION) {
                cas = { selector: Object.keys(event.command.updates[0].q), inTransaction: event.command.autocommit === false };
            }
        });
        const getDb = client.db.bind(client);
        if (mode === 'lost-commit') t.mock.method(client, 'db', function (name, ...opts) {
            const db = getDb(name, ...opts);
            if (name === 'admin') {
                const command = db.command.bind(db);
                db.command = async (body, ...args) => {
                    const reply = await command(body, ...args);
                    if (body.commitTransaction === 1 && !lost++) throw Error('fixture lost reply after genuine majority commit');
                    return reply;
                };
            }
            return db;
        });
        if (mode === 'inventory-cas' || mode === 'graph-cas') {
            const start = f.mongo.connection.startSession.bind(f.mongo.connection);
            t.mock.method(f.mongo.connection, 'startSession', async (...opts) => {
                // Independently committed evidence change after the host
                // observations, before opening the real transaction.
                if (mode === 'inventory-cas') await f.mongo.connection.db.collection(COLLECTION)
                    .updateOne({ _id: ANCHOR }, { $set: { generation: 'f'.repeat(32) } }, write);
                else await Link.collection.updateOne({ _id: new ObjectId(PA) }, { $set: { name: 'out-of-band fixture edit' } }, write);
                raced = true;
                return start(...opts);
            });
        }
        const locks = makeLocks();
        const call = () => locks.run((_verify, retain) => withCoreUpdateSnapshotScope({ nodeId: P, retain, Node, Link },
            async ({ reattestAfterCoreUpdate }) => {
                assert.deepEqual(peers.map(node => nodeLockVerifier(node)()), [true, true, true, true]);
                assert.equal(nodeLockVerifier(R2)(), false);
                cores.set(P, currentCore);
                if (mode === 'neighbor-digest') cores.set(R1, { ...cores.get(R1), digest: sha('changed neighbor, same number') });
                if (mode === 'profile-bytes') {
                    const row = f.runtime.get(slot(R1, 'main'));
                    row.bytes = Buffer.concat([row.bytes, Buffer.from('\n')]);
                }
                return reattestAfterCoreUpdate({ nodeId: P, previousCore, currentCore,
                    selectedIdentity: { machineId: (mode === 'wrong-node-receipt' ? '2' : '1').repeat(32), sshHostKeySha256: '1'.repeat(64) } });
            }), { allowStaleUnlock: false });
        probe.active = true;
        const mark = f.mongo.commands.length;
        if (mode === 'lost-commit') {
            await assert.rejects(call(), { code: CORE_SNAPSHOT_UNKNOWN });
            assert.equal(lost, 1);
            assert.equal(await readCoreSnapshotStatus({ Node, nodeId: P }), CORE_SNAPSHOT_UNKNOWN);
            assert.equal((await locks.status()).stale, false);
            const contactCount = f.host.contacts.length;
            await assert.rejects(call(), { code: 'REBUILD_BUSY' });
            assert.equal(f.host.contacts.length, contactCount);
            assert.equal((await f.snapshot())[0].coreIdentities[0][1].digest, currentCore.digest);
        } else if (mode === 'success') {
            assert.deepEqual(await call(), { status: 'reattested' });
            const [snapshot] = await f.snapshot();
            const { generation, coreIdentities, ...preserved } = snapshot;
            assert.match(generation, /^[a-f0-9]{32}$/);
            assert.deepEqual(preserved, before.snapshots[0]);
            assert.deepEqual(coreIdentities, [...cores]);
            assert.deepEqual(probe.observations, Array.from({ length: 3 }, () => peers.flatMap(node => [node, node])).flat());
            assert.deepEqual(probe.rawReads, Array.from({ length: 3 }, () => peers.flatMap(node => ['main', 'bridge'].map(profile => slot(node, profile)))).flat());
            assert.equal(await readCoreSnapshotStatus({ Node, nodeId: P }), undefined);
        } else if (mode === 'missing-snapshot') {
            assert.deepEqual(await call(), { status: 'not-applicable' });
            assert.equal(await readCoreSnapshotStatus({ Node, nodeId: P }), undefined);
            assert.deepEqual(await f.snapshot(), []);
            assert.deepEqual(f.host.contacts, []);
        } else {
            const reason = mode === 'unsupported-core' ? CORE_SNAPSHOT_UNSUPPORTED : CORE_SNAPSHOT_MISMATCH;
            assert.deepEqual(await call(), { status: 'review-required', reason });
            assert.equal(await readCoreSnapshotStatus({ Node, nodeId: P }), mode === 'inventory-cas' ? undefined : reason);
            assert.deepEqual(await f.snapshot(), mode === 'inventory-cas'
                ? [{ ...before.snapshots[0], generation: 'f'.repeat(32) }] : before.snapshots);
            if (mode === 'unsupported-core') {
                // A genuine existing snapshot can also produce before:null:
                // the legacy snapshot written by this fixture has no generation.
                const { STATUS_COLLECTION } = require('../../services/rebuildCoreSnapshotStatus');
                const marker = await f.mongo.connection.db.collection(STATUS_COLLECTION).findOne({ _id: ANCHOR }, majority);
                assert.equal(before.snapshots[0].generation, undefined);
                assert.equal(marker.before, null);
                assert.equal(marker.reason, CORE_SNAPSHOT_UNSUPPORTED);
            }
            if (mode === 'inventory-cas' || mode === 'graph-cas') assert.equal(raced, true);
            if (mode === 'second-pass-drift') assert.equal(probe.observations.length, peers.length * 6);
        }
        const observed = f.mongo.commands.slice(mark);
        const commits = observed.filter(row => row.name === 'commitTransaction');
        assert.equal(commits.length, ['success', 'lost-commit'].includes(mode) ? 1 : 0);
        if (commits.length) {
            assert.equal(commits[0].writeConcern.w, 'majority');
            assert.deepEqual(cas, { selector: ['_id', '$expr', 'version', 'generation'], inTransaction: true });
            assert.ok(observed.some(row => row.name === 'find' && row.collection === COLLECTION && row.readConcern?.level === 'majority'));
        }
        if (!['lost-commit', 'inventory-cas'].includes(mode)) {
            const from = f.mongo.commands.length;
            const response = await f.preview();
            if (mode === 'success' || mode === 'missing-snapshot') {
                assertReply(response, 'reserve Preview after binary update');
                assert.equal(response.body.allowed, true);
                assert.match(response.body.previewId, /^[a-f0-9]{128}$/);
                if (mode === 'missing-snapshot') {
                    const captured = await f.snapshot();
                    assert.equal(captured.length, 1);
                    assert.match(captured[0].generation, /^[a-f0-9]{32}$/);
                    assert.deepEqual(captured[0].nodes.map(([nodeId]) => nodeId), peers);
                    assert.ok(f.mongo.commands.slice(from).some(cmd => cmd.name === 'commitTransaction' && cmd.writeConcern?.w === 'majority'));
                    t.diagnostic('reserve Preview=200:allowed after stock auto-capture');
                }
            } else {
                assertReply(response, 'typed reserve snapshot refusal', 409);
                assert.equal(response.body.error.code, mode === 'unsupported-core' ? CORE_SNAPSHOT_UNSUPPORTED : CORE_SNAPSHOT_MISMATCH);
            }
        }
        if (['success', 'unsupported-core', 'lost-commit'].includes(mode)) {
            const readCount = f.host.contacts.length, from = f.mongo.commands.length;
            const oldFlag = process.env.C3_REBUILD_ENABLED;
            let page;
            try {
                process.env.C3_REBUILD_ENABLED = 'true';
                page = await f.send(`/panel/nodes/${P}`);
            } finally {
                if (oldFlag === undefined) delete process.env.C3_REBUILD_ENABLED;
                else process.env.C3_REBUILD_ENABLED = oldFlag;
            }
            assert.equal(page.status, 200, 'stock node card');
            assert.ok(f.mongo.commands.slice(from).some(row =>
                row.name === 'find' && row.collection === 'c3_rebuild_core_snapshot_status' && row.readConcern?.level === 'majority'));
            assert.equal(f.host.contacts.length, readCount, 'card status is DB-only');
            const reason = mode === 'lost-commit' ? CORE_SNAPSHOT_UNKNOWN : CORE_SNAPSHOT_UNSUPPORTED;
            const message = translate(`network.rebuildPreview.operationErrors.${reason}`, 'en');
            assert.equal(page.body.includes(`<p class="alert alert-warning" role="status">${message}</p>`), mode !== 'success');
        }
        const after = await f.readback();
        assert.deepEqual(after.rows, mode === 'graph-cas' ? before.rows.map(row => String(row._id) === PA
            ? { ...row, name: 'out-of-band fixture edit' } : row) : before.rows);
        assert.deepEqual(after.cards, before.cards);
        assert.deepEqual(after.publications, before.publications);
        if (mode !== 'profile-bytes') assert.deepEqual(after.runtime, before.runtime);
        assert.deepEqual(f.host.attempts, []);
        assert.deepEqual(f.host.effects, []);
        assert.deepEqual(f.host.unexpected, []);
        assert.equal(f.host.contacts.includes(R1), true);
        assert.equal(f.host.active.size, 0);
    });
}

// Feed the unchanged mounted DTO to the exact EJS-selected consumer. This
// verifies its DOM contract, not a browser-originated HTTP mutation.
async function confirmInShippedDialog(report) {
    const html = await ejs.renderFile(resolve(root, 'views/partials/rebuild-preview.ejs'), {
        t: key => translate(key, 'en'), locales: require('../../locales/en.json'), canEditRelayReserve: false,
    });
    const [, labelsScript] = html.match(/<script>\s*(window\._networkRebuildPreviewI18n = [\s\S]*?)<\/script>/);
    const [, asset, digest] = html.match(/<script src="(\/js\/rebuild-preview\.js)\?v=([a-f0-9]+)"/);
    const script = readFileSync(resolve(root, `public${asset}`), 'utf8');
    assert.equal(digest, sha(script).slice(0, 16));
    const fields = new Map([...html.matchAll(/\bid="([\w-]+)"/g)].map(([, id]) => [id, {}]));
    const get = suffix => fields.get(`rebuildPreview${suffix}`);
    const dialog = get(''), questions = [];
    dialog.showModal = () => {
        dialog.open = true;
        questions.push({ title: get('Title').textContent, applyHidden: get('Apply').hidden,
            warning: get('Warning').textContent });
        queueMicrotask(() => get(get('Apply').hidden ? 'Cancel' : 'Apply').onclick({ detail: 1 }));
    };
    dialog.close = () => { dialog.open = false; dialog.onclose(); };
    const window = {}, document = { getElementById: id => fields.get(id), querySelectorAll: () => [] };
    const context = createContext({ window, document });
    runInContext(labelsScript, context);
    runInContext(script, context);
    const result = await window.C3RebuildPreview.confirmDeploy({ report, removing: false, linkId: ANCHOR,
        requireReserveRestart: true, lookupNode: nodeId => ({ role: roles.get(nodeId), label: `Fixture ${nodeId}` }) });
    return { questions, result: result === null ? null : { ...result } };
}

test('real Mongo mounted simple fork: consented Add and Remove use four stock transports, never R1', labels, async t => {
    const f = await estate(t, { simple: true, coldPortal: true });
    const original = await f.readback();
    const stockR1 = original.rows.filter(row => String(row.portalNode) === R1);
    const order = [slot(R2, 'main'), slot(B, 'bridge'), slot(A, 'bridge'), slot(P, 'main')];
    const selected = [P, R2, A, B].sort();
    const expectContacts = from => assert.deepEqual(f.host.contacts.slice(from).sort(), selected);
    const draft = await f.save(R2);
    assertReply(draft, 'reserve draft Save');
    assert.equal(draft.body.reserveNodeId, R2);
    const opened = await f.readback();
    const branch = markerIds(getAnchor(opened.rows).rebuildRelayReserve);
    f.host.setMarker(branch);
    assert.deepEqual(Object.keys(branch).sort(), ['geoOutboundLinkId', 'inboundLinkId', 'nodeId', 'outboundLinkId']);
    assert.equal(branch.nodeId, R2);
    assert.deepEqual(opened.runtime, original.runtime);
    assert.deepEqual(f.host.contacts, []);
    let previousConsent;
    const previews = [];
    for (const direction of ['add', 'remove']) {
        const removing = direction === 'remove';
        const expectedOrder = removing ? [...order].reverse() : order;
        if (removing) {
            const clear = await f.save(null);
            assertReply(clear, 'reserve draft clear');
            assert.equal(clear.body.reserveNodeId, null);
            assert.equal(clear.body.appliedReserveNodeId, R2);
            // Remove must use the settled targets, not the Add-only environment.
            delete f.env.C3_REBUILD_SIMPLE_FORK_PROBES;
        }
        const before = await f.readback();
        const seen = f.host.contacts.length, attempts = f.host.attempts.length, effects = f.host.effects.length, commands = f.mongo.commands.length;
        const preview = await f.preview();
        assertReply(preview, `${direction} Preview`);
        expectContacts(seen);
        const { allowed, previewId, reserveRestart, portalRestart, nodes } = preview.body;
        assert.equal(allowed, true, `${direction} Preview not admitted`);
        assert.match(previewId, /^[a-f0-9]{128}$/);
        assert.equal(portalRestart, undefined);
        assert.deepEqual(nodes.map(row => slot(row.nodeId, row.profiles[0].profile)), expectedOrder);
        assert.ok(nodes.every(row => row.profiles.length === 1 && row.profiles[0].change === 'replace'));
        previews.push([direction, preview.body]);
        assert.match(reserveRestart?.consentToken, /^[a-f0-9]{64}$/);
        assert.notEqual(reserveRestart.consentToken, previousConsent);
        assert.deepEqual(reserveRestart.nodes.map(({ nodeId, profile, ...rest }) => {
            assert.deepEqual(rest, { estimatedSeconds: [5, 10], ppp: false });
            return slot(nodeId, profile);
        }), expectedOrder);
        for (const consent of [undefined, previousConsent ?? 'e'.repeat(64)]) {
            const operation = randomUUID();
            const contacted = f.host.contacts.length;
            const refused = await f.normalApply(previewId, operation, consent);
            assertReply(refused, `${direction} without exact consent`, 409);
            expectContacts(contacted);
            assert.equal(refused.body.error.code, 'REBUILD_RELAY_RESERVE_PORTAL_RESTART_CONFIRMATION_REQUIRED');
            assert.equal(refused.body.applyOutcome, 'not-dispatched');
            assert.deepEqual(await f.status(operation), { status: 200, body: { operationId: operation, status: 'not-dispatched' } });
        }
        assert.deepEqual(await f.readback(), before);
        const businessWrites = rows => rows.filter(row => ['insert', 'update', 'delete', 'findAndModify'].includes(row.name) &&
            row.collection !== REBUILD_LOCK_COLLECTION);
        assert.deepEqual(businessWrites(f.mongo.commands.slice(commands)), []);
        assert.ok(f.mongo.commands.slice(commands).every(row => row.name !== 'commitTransaction'));
        assert.deepEqual(f.host.attempts.slice(attempts), []);
        assert.deepEqual(f.host.effects.slice(effects), []);
        assert.equal(await f.locks.findOne({ _id: 'apply' }, majority), null);
        if (removing) {
            const edge = (id, source, target, state = 'retained') => ({ id, source, target, state });
            assert.deepEqual(preview.body.previewGraph, {
                version: 1, kind: 'remove-reserve',
                nodes: [P,R1,R2,A,B].map((id, i) => ({ id, label: `Fixture ${roles.get(id)} ${i+1}`,
                    state: id === R1 ? 'retained' : 'changed', role: roles.get(id), flag: '', status: 'unknown' })),
                edges: [edge(ANCHOR,P,R1), edge(PA,R1,A), edge(PB,R1,B),
                    edge(branch.inboundLinkId,P,R2,'reserve-removed'), edge(branch.geoOutboundLinkId,R2,A,'reserve-removed'),
                    edge(branch.outboundLinkId,R2,B,'reserve-removed')].sort((a, b) => a.id.localeCompare(b.id)),
            });
        } else {
            const nodeState = id => order.includes(slot(id, 'main')) ? 'restarting'
                : order.includes(slot(id, 'bridge')) ? 'updated' : 'retained';
            const edge = (id, source, target, state = 'retained') => ({ id, source, target, state });
            assert.deepEqual(preview.body.previewGraph, {
                version: 1, kind: 'add-reserve',
                nodes: [P,R1,R2,A,B].map((id, i) => ({ id, label: `Fixture ${roles.get(id)} ${i+1}`,
                    state: nodeState(id), role: roles.get(id), flag: '', status: 'unknown' })),
                edges: [edge(ANCHOR,P,R1), edge(PA,R1,A), edge(PB,R1,B),
                    edge(branch.inboundLinkId,P,R2,'reserve-added'), edge(branch.geoOutboundLinkId,R2,A,'reserve-added'),
                    edge(branch.outboundLinkId,R2,B,'reserve-added')].sort((a, b) => a.id.localeCompare(b.id)),
            });
        }
        const contacted = f.host.contacts.length, appliedFrom = f.mongo.commands.length;
        const operation = randomUUID();
        const applied = await f.normalApply(previewId, operation, reserveRestart.consentToken);
        assertReply(applied, `${direction} with exact consent`);
        expectContacts(contacted);
        assert.equal(applied.body.allowed, true);
        assert.equal(applied.body.previewGraph, undefined);
        assert.equal(applied.body.previewId, previewId);
        assert.equal(applied.body.operationId, operation);
        assert.deepEqual(await f.status(operation), { status: 200, body: { operationId: operation, status: 'succeeded' } });
        assert.equal((await f.status(operation, 'other-session')).status, 404);
        const applyCommands = f.mongo.commands.slice(appliedFrom);
        const commits = applyCommands.filter(row => row.name === 'commitTransaction');
        assert.equal(commits.length, 1);
        const [commit] = commits;
        assert.equal(commit.writeConcern.w, 'majority');
        const changes = businessWrites(applyCommands);
        assert.ok(changes.some(row => row.collection === COLLECTION));
        assert.ok(changes.some(row => row.collection === 'cascadelinks'));
        assert.ok(changes.every(row => row.lsid === commit.lsid && row.txnNumber === commit.txnNumber && row.autocommit === false));
        const writes = [...expectedOrder, 'controller'];
        assert.deepEqual(f.host.attempts.slice(attempts), writes);
        assert.deepEqual(f.host.effects.slice(effects), writes.map(key => [direction, key]));

        assert.deepEqual(f.host.unexpected, []);
        assert.equal(f.host.active.size, 0);
        assert.equal(await f.locks.findOne({ _id: 'apply' }, majority), null);
        const after = await f.readback();
        assert.deepEqual(after.rows.filter(row => String(row.portalNode) === R1), stockR1);
        assert.deepEqual(after.cards, original.cards);
        assert.deepEqual(after.states, original.states);
        assert.equal(after.snapshots.length, 1);
        for (const pin of after.snapshots[0].profiles) assert.equal(pin.sha256, sha(f.runtime.get(slot(pin.nodeId, pin.profile)).bytes));
        const anchor = getAnchor(after.rows);
        if (!removing) {
            assert.deepEqual(markerIds(anchor.rebuildAppliedRelayReserve), branch);
            assert.deepEqual(after.snapshots[0].simpleForkProbeTargets, { [A]: probeTargets.geo, [B]: probeTargets.default });
            assert.equal(after.controller.release, CONTROLLER_RELEASE);
            assert.deepEqual(after.controller.config.groups[0].probeHosts, [probeTargets.geo.host, probeTargets.default.host]);
            assert.ok(after.controller.config.groups[0].paths.every(path => path.probePorts.length === 2));
            const portalBefore = JSON.parse(Buffer.from(original.runtime.get(slot(P, 'main')).bytes));
            const portalAfter = JSON.parse(f.runtime.get(slot(P, 'main')).bytes);
            assert.deepEqual(portalAfter.inbounds.filter(row => portalBefore.inbounds.some(old => old.tag === row.tag)), portalBefore.inbounds);
            assert.equal(portalAfter.inbounds.filter(row => row.tag.startsWith(`rebuild-simple-fork-probe-${ANCHOR}-`)).length, 4);
            for (const owned of after.rows.filter(row => String(row.rebuildRelayReserveFor) === ANCHOR)) {
                assert.equal(owned.status, 'deployed');
                assert.equal(String(owned.rebuildApplied.listener), String(owned.portalNode));
                assert.equal(owned.rebuildAppliedMainSha256, sha(f.runtime.get(slot(String(owned.portalNode), 'main')).bytes));
            }
            assert.equal(after.rows.length, 6);
        } else {
            assert.equal(anchor.rebuildAppliedRelayReserve, null);
            assert.equal(anchor.rebuildRelayReserve, null);
            assert.equal(anchor.rebuildRelayPrimaryProbe, undefined);
            assert.equal(after.rows.length, 3);
            assert.equal(after.snapshots[0]._id, original.snapshots[0]._id);
            assert.equal(after.snapshots[0].simpleForkProbeTargets, undefined);
            assert.equal(after.controller.config, null);
            assert.equal(after.controller.running, false);
            assert.deepEqual(after.publications, ['subscriptions', 'topology', 'subscriptions', 'topology']);
            for (const [key, row] of f.runtime) assert.deepEqual(row.bytes, Buffer.from(original.runtime.get(key).bytes));
        }
        for (const [key, row] of after.runtime) {
            if (!order.includes(key)) assert.deepEqual(row, original.runtime.get(key));
        }
        previousConsent = reserveRestart.consentToken;
    }
    assert.ok(f.host.reads.every(key => !key.startsWith(`${R1}:`)));
    const settlements = f.mongo.commands.filter(row => row.name === 'commitTransaction' && row.writeConcern?.w === 'majority');
    assert.equal(settlements.length, 4);
    assert.ok(settlements.every(row => row.lsid && row.txnNumber && row.autocommit === false));
    t.diagnostic('Mounted HTTP Add and Remove each succeeded with exact consent; all four refusal receipts preceded transport dispatch.');
    await t.test('mounted Previews unlock both stock dialog confirmations without a subscriber-change warning', async () => {
        const receipts = [];
        for (const [direction, report] of previews) {
            const { questions, result } = await confirmInShippedDialog(report);
            receipts.push([direction, report.nodes.filter(row => row.profiles[0].protectedChanged).map(row => row.nodeId),
                questions.map(row => row.applyHidden), result?.expectedPreview === report.previewId,
                result?.acceptPortalRestart === report.reserveRestart.consentToken]);
        }
        assert.deepEqual(receipts, [['add', [], [false, false], true, true], ['remove', [], [false, false], true, true]]);
    });
});

test('real Mongo mounted legacy reserve still settles a three-key Add and Remove without restart consent', labels, async t => {
    const f = await estate(t, { simple: false, coldPortal: false });
    const original = await f.readback();
    const order = [slot(B, 'bridge'), slot(R2, 'main'), slot(P, 'main')];
    const draft = await f.save(R2);
    assertReply(draft, 'legacy reserve draft Save');
    const branch = markerIds(getAnchor(await f.rows()).rebuildRelayReserve);
    assert.deepEqual(Object.keys(branch).sort(), ['inboundLinkId', 'nodeId', 'outboundLinkId']);
    f.host.setMarker(branch);
    for (const direction of ['add', 'remove']) {
        const removing = direction === 'remove';
        if (removing) assertReply(await f.save(null), 'legacy reserve draft clear');
        const preview = await f.preview();
        assertReply(preview, `legacy ${direction} Preview`);
        assert.equal(preview.body.allowed, true);
        assert.match(preview.body.previewId, /^[a-f0-9]{128}$/);
        assert.equal(preview.body.reserveRestart, undefined);
        assert.equal(preview.body.portalRestart, undefined);
        const operation = randomUUID();
        const applied = await f.normalApply(preview.body.previewId, operation);
        assertReply(applied, `legacy ${direction} Apply`);
        assert.deepEqual(await f.status(operation), { status: 200, body: { operationId: operation, status: 'succeeded' } });
        const settled = await f.readback();
        assert.equal(settled.rows.length, removing ? 2 : 4);
        const receipt = getAnchor(settled.rows).rebuildAppliedRelayReserve;
        if (removing) {
            assert.equal(receipt, null);
            assert.equal(String(getAnchor(settled.rows).rebuildRelayPrimaryProbe), PB);
        } else assert.deepEqual(markerIds(receipt), branch);
        assert.equal(Boolean(settled.controller.config), !removing);
        assert.equal(settled.snapshots.length, 1);
        assert.equal(settled.snapshots[0].simpleForkProbeTargets, undefined);
        assert.deepEqual(settled.rows.filter(row => String(row.portalNode) === R1), original.rows.filter(row => String(row.portalNode) === R1));
        assert.equal(await f.locks.findOne({ _id: 'apply' }, majority), null);
    }
    assert.deepEqual(f.host.effects, [...order, 'controller'].map(key => ['add', key])
        .concat([...order].reverse().concat('controller').map(key => ['remove', key])));
    assert.deepEqual([...new Set(f.host.contacts)].sort(), [P, R2, B].sort());
    assert.ok(f.host.reads.every(key => !key.startsWith(`${R1}:`)));
    assert.deepEqual(f.host.unexpected, []);
    assert.equal(f.host.active.size, 0);
    assert.equal(f.mongo.commands.filter(row => row.name === 'commitTransaction' && row.writeConcern?.w === 'majority').length, 4);
});

for (const simple of [false, true]) test(`reserve Preview and Apply preserve stock order with observation (simple=${simple})`, labels, async t => {
    const { persistence } = require('../../services/tests/helpers/rebuildOperationFixture');
    const receipts = [];
    for (const journal of [false, true]) await t.test(journal ? 'with journal' : 'without journal', async sub => {
        const p = persistence();
        const f = await estate(sub, { simple, coldPortal: simple, operations: p.operations });
        const waitJournal = async (operation, kind) => {
            const path = `/rebuild/operations/${operation}/journal`;
            if (!journal) return assert.equal((await f.send(path)).status, 404);
            for (let i = 0; i < 30; i++) {
                const reply = await f.send(path);
                if (reply.body?.status === 'succeeded') {
                    assert.equal(reply.body.kind, kind);
                    assert.equal(reply.body.work.percent, 100);
                    if (kind === 'apply') {
                        const stages = reply.body.events.filter(x => x.result === 'started').map(x => x.step);
                        for (const name of ['recheck', 'publish', 'controller', 'verify', 'settle', 'finish']) assert.ok(stages.includes(name), name);
                    }
                    return;
                }
                await new Promise(done => setTimeout(done, 20));
            }
            assert.fail('missing terminal observation');
        };
        assertReply(await f.save(R2), 'draft reserve');
        f.host.setMarker(markerIds(getAnchor(await f.rows()).rebuildRelayReserve));
        const contract = [];
        for (const direction of ['add', 'remove']) {
            if (direction === 'remove') assertReply(await f.save(null), 'clear reserve');
            const before = await f.readback();
            const { attempts, effects, reads, direct } = f.host;
            const offsets = [attempts, effects, reads, direct].map(x => x.length);
            const runEffects = () => [attempts, effects, reads, direct].map((x, i) => structuredClone(x.slice(offsets[i])));
            const previewId = randomUUID();
            const preview = await f.preview(previewId, journal);
            assertReply(preview, 'reserve Preview');
            assert.equal(preview.body.allowed, true);
            assert.deepEqual(await f.readback(), before);
            const previewEffects = runEffects();
            assert.deepEqual(previewEffects.slice(0, 2), [[], []]);
            await waitJournal(previewId, 'preview');
            const commitCount = f.mongo.commands.filter(x => x.name === 'commitTransaction').length;
            const applyId = randomUUID();
            const applied = await f.normalApply(preview.body.previewId, applyId, preview.body.reserveRestart?.consentToken, journal);
            assertReply(applied, 'reserve Apply');
            assert.deepEqual(await f.status(applyId), { status: 200, body: { operationId: applyId, status: 'succeeded' } });
            await waitJournal(applyId, 'apply');
            const after = await f.readback();
            assert.equal(await f.locks.findOne({ _id: 'apply' }, majority), null);
            contract.push({ direction, previewEffects, combinedEffects: runEffects(),
                commits: f.mongo.commands.filter(x => x.name === 'commitTransaction').length - commitCount,
                publications: after.publications.slice(before.publications.length),
                profiles: preview.body.nodes.map(x => [x.nodeId, x.profiles]), controller: Boolean(after.controller.config),
                links: after.rows.length, applied: Boolean(getAnchor(after.rows).rebuildAppliedRelayReserve) });
        }
        assert.equal(p.commands.length > 0, journal);
        receipts.push(contract);
    });
    assert.deepEqual(receipts[1], receipts[0]);
});

test('real Mongo mounted managed R2 requires PPP consent and settles DIRECT Add and exact Remove', labels, async t => {
    const f = await estate(t, { simple: true, coldPortal: true, managed: true });
    const original = await f.readback();
    assertReply(await f.save(R2), 'managed reserve draft Save');
    f.host.setMarker(markerIds(getAnchor(await f.rows()).rebuildRelayReserve));
    f.host.setFault('network-refused');
    const unproved = await f.preview();
    assertReply(unproved, 'read-only DIRECT network refusal', 409);
    assert.equal(unproved.body.allowed, undefined);
    assert.deepEqual(f.host.effects, []);
    assert.deepEqual(f.host.direct, ['check-apply-network']);
    f.host.setFault(undefined);
    let consent;
    for (const direction of ['add', 'remove']) {
        if (direction === 'remove') {
            assertReply(await f.save(null), 'managed draft clear');
            const key = slot(R2, 'bridge'), settledBridge = f.runtime.get(key);
            // Identical JSON and bytes do not admit a replacement generation.
            f.runtime.set(key, { ...settledBridge, generation: '1:9:999' });
            const drifted = await f.preview();
            assertReply(drifted, 'Remove must refuse changed BRIDGE generation', 409);
            assert.equal(drifted.body.error.code, 'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
            f.runtime.set(key, settledBridge);
        }
        const start = await f.readback();
        const directStart = f.host.direct.length;
        const p = await f.preview();
        assertReply(p, `${direction} Preview`);
        assert.equal(p.body.allowed, true);
        const restarted = p.body.reserveRestart.nodes.filter(row => row.ppp);
        assert.deepEqual(restarted, [{ nodeId: R2, profile: 'main', estimatedSeconds: [5, 10], ppp: true }]);
        const dialog = await confirmInShippedDialog(p.body);
        assert.deepEqual(dialog.result, { expectedPreview: p.body.previewId, acceptPortalRestart: p.body.reserveRestart.consentToken });
        assert.equal(dialog.questions.length, 2);
        assert.ok(dialog.questions.every(question => question.warning.includes('PPP')));
        for (const wrong of [undefined, consent ?? 'f'.repeat(64)]) {
            const operation = randomUUID();
            const refused = await f.normalApply(p.body.previewId, operation, wrong);
            assertReply(refused, `${direction} without PPP consent`, 409);
            assert.equal(refused.body.applyOutcome, 'not-dispatched');
            assert.deepEqual(await f.status(operation), { status: 200, body: { operationId: operation, status: 'not-dispatched' } });
        }
        assert.deepEqual(await f.readback(), start);
        assert.ok(f.host.direct.length > directStart);
        assert.ok(f.host.direct.slice(directStart).every(item => item === 'check-apply-network'));
        consent = p.body.reserveRestart.consentToken;
        const operation = randomUUID();
        assertReply(await f.normalApply(p.body.previewId, operation, consent), `${direction} DIRECT Apply`);
        assert.deepEqual(await f.status(operation), { status: 200, body: { operationId: operation, status: 'succeeded' } });
        assert.deepEqual(f.host.direct.slice(directStart).filter(item => item !== 'check-apply-network'), ['stage:main', 'stage:bridge',
            'prepare-apply-network', 'verify-apply-network', 'publish-apply-profiles', 'restart-apply-network', 'finalize-apply-profiles']);
        for (const profile of ['main', 'bridge']) {
            assert.notEqual(f.runtime.get(slot(R2, profile)).generation, start.runtime.get(slot(R2, profile)).generation);
        }
        if (direction === 'add') {
            const [snapshot] = await f.snapshot();
            assert.equal(snapshot.simpleForkDirect.nodeId, R2);
            assert.deepEqual(snapshot.simpleForkDirect.attached, ['main', 'bridge'].map(profile => {
                const { bytes, generation } = f.runtime.get(slot(R2, profile));
                return { nodeId: R2, profile, sha256: sha(bytes), generation: generation.split(':') };
            }));
        }
    }
    const end = await f.readback();
    assert.deepEqual(end.states, original.states);
    assert.deepEqual(end.cards, original.cards);
    for (const [key, row] of end.runtime) assert.deepEqual(row.bytes, original.runtime.get(key).bytes);
    assert.equal(end.rows.length, original.rows.length);
    assert.equal(end.snapshots[0].simpleForkDirect, undefined);
    assert.ok(!f.host.contacts.includes(R1));
    assert.deepEqual(f.host.unexpected, []);
});

test('real Mongo mounted managed R2 retains the original Apply owner after an unknown DIRECT publication', labels, async t => {
    const f = await estate(t, { simple: true, coldPortal: true, managed: true });
    assertReply(await f.save(R2), 'managed reserve draft Save');
    f.host.setMarker(markerIds(getAnchor(await f.rows()).rebuildRelayReserve));
    const p = await f.preview();
    assertReply(p, 'Add Preview');
    const original = await f.readback();
    const operation = randomUUID();
    f.host.setFault('publish-lost');
    const failed = await f.normalApply(p.body.previewId, operation, p.body.reserveRestart.consentToken);
    assertReply(failed, 'lost DIRECT publication acknowledgement', 409);
    assert.equal(failed.body.error.code, 'REBUILD_MAIN_CUTOVER_UNRESOLVED');
    assert.equal(failed.body.applyOutcome, 'unknown');
    const outcome = await f.status(operation);
    assert.equal(outcome.body.status, 'unknown');
    const retained = await f.locks.findOne({ _id: 'apply' }, majority);
    assert.equal(retained.allowStaleUnlock, false);
    assert.deepEqual(f.host.effects, [['add', slot(R2, 'main')]]);
    assert.equal(f.host.direct.at(-1), 'publish-apply-profiles');
    assert.ok(!f.host.contacts.includes(R1));
    const after = await f.readback();
    assert.deepEqual(after.rows, original.rows);
    assert.deepEqual(after.snapshots, original.snapshots);
    assert.deepEqual(after.states, original.states);
    assert.deepEqual(after.publications, []);
});

test('real Mongo mounted busy R2 Install-only profiles advise first Apply before Add', labels, async t => {
    const f = await estate(t, { simple: true, coldPortal: true, managed: true, busy: true, installOnly: true });
    const request = (intent, extra) => f.send('/rebuild/preview', { method: 'POST', body: {
        intent, linkId: ANCHOR, reserveNodeId: R2, ...extra,
    } });
    const expected = { error: { code: 'REBUILD_RELAY_RESERVE_FIRST_APPLY_REQUIRED',
        message: 'No chain has been applied on R2 since L2TP was installed. Click Apply for its own link, then add the reserve.',
        previewGuidance: { kind: 'reserve-first-apply', anchorLinkId: ANCHOR, reserveNodeId: R2, linkId: R2_OB } } };
    const begin = () => f.mongo.commands.length;
    const noBusinessWrites = start => assert.deepEqual(f.mongo.commands.slice(start).filter(row =>
        ['insert','update','findAndModify','delete','commitTransaction'].includes(row.name) &&
        row.collection !== REBUILD_LOCK_COLLECTION).map(row => [row.name,row.collection]), []);
    const noAdvice = ({ status, body }) => {
        assert.equal(status, 409);
        assert.notEqual(body.error?.code, expected.error.code);
        assert.equal(body.error?.previewGuidance, undefined);
        assert.equal(body.previewId, undefined);
    };
    const opening = await f.readback();
    const ownSnapshot = opening.snapshots.find(row => row._id === OP_R2);
    assert.ok(ownSnapshot.profiles.find(pin => pin.nodeId === R2 && pin.profile === 'main').installBaseMainSha256);
    const proposed = begin();
    const observation = await request('reserve-add-observation');
    assert.equal(observation.status, 409);
    assert.deepEqual(observation.body, expected);
    noBusinessWrites(proposed);
    assert.deepEqual(await f.readback(), opening);
    const forged = await request('reserve-add-observation', { previewGuidance: expected.error.previewGuidance });
    assert.deepEqual([forged.status, forged.body.error.code, forged.body.error.previewGuidance], [400, 'REBUILD_INVALID_REQUEST', undefined]);
    const ownSelector = { intent: 'reserve-first-apply-preview', linkId: R2_OB, nodeId: R2 };
    const followup = body => f.send('/rebuild/preview', { method: 'POST', body });
    const beforeFollowup = begin();
    const wrongSource = await followup({ ...ownSelector, nodeId: OP });
    assert.deepEqual([wrongSource.status, wrongSource.body.error.code], [409, 'REBUILD_LINK_CHANGED']);
    const forgedConfirm = await f.send('/topology/deploy', { method: 'POST', body: { ...ownSelector, expectedPreview: 'a'.repeat(128) } });
    assert.deepEqual([forgedConfirm.status, forgedConfirm.body.error.code], [400, 'REBUILD_INVALID_REQUEST']);
    noBusinessWrites(beforeFollowup);
    assertReply(await f.save(R2), 'busy Add draft');
    const saved = await f.readback();
    const persisted = begin();
    const preview = await request('reserve-add-preview');
    assert.equal(preview.status, 409);
    assert.deepEqual(preview.body, expected);
    assert.deepEqual(await f.preview(), preview);
    assert.deepEqual(f.host.authorityReads, []);
    noAdvice(await request('reserve-add-preview', { reserveNodeId: R1 }));
    noAdvice(await followup(ownSelector)); // Same stock component guard: do not clear the saved draft.
    noBusinessWrites(persisted);
    assert.deepEqual(await f.readback(), saved);
    const store = f.mongo.connection.db.collection(COLLECTION);
    const markerOnly = structuredClone(ownSnapshot);
    markerOnly.profiles.find(pin => pin.nodeId === R2 && pin.profile === 'main').installBaseMainSha256 = 'f'.repeat(64);
    assert.equal((await store.replaceOne({ _id: OP_R2 }, markerOnly, write)).modifiedCount, 1);
    const forgedMarker = begin();
    noAdvice(await request('reserve-add-preview'));
    noBusinessWrites(forgedMarker);
    assert.equal((await store.replaceOne({ _id: OP_R2 }, ownSnapshot, write)).modifiedCount, 1);
    for (const profile of ['main', 'bridge']) {
        const key = slot(R2, profile), prior = f.runtime.get(key);
        f.runtime.set(key, { bytes: Buffer.concat([prior.bytes, Buffer.from(' ')]), generation: '1:2:4' });
        const stale = begin();
        noAdvice(await request('reserve-add-preview'));
        noBusinessWrites(stale);
        f.runtime.set(key, prior);
    }
    assert.deepEqual(f.host.authorityReads, [R2, R2, R2]);
    assert.deepEqual(await f.readback(), saved);
    assert.deepEqual(f.host.direct, []);
    assert.deepEqual(f.host.effects, []);
    assert.deepEqual(f.host.unexpected, []);
    assert.deepEqual(await f.locks.find({}, majority).toArray(), []);
    assertReply(await f.save(null), 'clear unapplied reserve draft explicitly');
    const cleared = await f.readback();
    const beforeOwnPreview = begin();
    f.host.enableOwnPreviewTransport();
    const ownLink = await followup(ownSelector);
    assert.deepEqual(f.host.unexpected, []);
    assertReply(ownLink, 'guarded stock own link Preview');
    assert.equal(ownLink.body.allowed, true, JSON.stringify({ transitRefusal: ownLink.body.transitRefusal,
        noChanges: ownLink.body.noChanges, previewGuidance: ownLink.body.previewGuidance }));
    assert.match(ownLink.body.previewId, /^[a-f0-9]{128}$/);
    assert.deepEqual(f.host.direct, ['check-apply-network']);
    assert.deepEqual(await followup({ linkId: R2_OB }), ownLink, 'the handoff uses the ordinary confirmation report and ID');
    f.host.setFault('network-reattest');
    noAdvice(await followup(ownSelector));
    assert.deepEqual(f.host.direct, Array(3).fill('check-apply-network'));
    noBusinessWrites(beforeOwnPreview);
    assert.deepEqual(await f.readback(), cleared);
    assert.deepEqual(f.host.effects, []);
    assert.deepEqual(f.host.unexpected, []);
});

for (const fault of ['busctl-before', 'busctl-after', 'confirm-after', 'deadline', 'io-after', 'lost-before',
    'lost-after', 'damaged-ack', 'held-before', 'held-after']) test(`busy R2 real DIRECT completion: ${fault}`, labels, async t => {
    const f = await estate(t, { simple: true, coldPortal: true, managed: true, busy: true, legacy: true, completionFault: fault });
    assertReply(await f.save(R2), 'busy reserve draft');
    f.host.setMarker(markerIds(getAnchor(await f.rows()).rebuildRelayReserve));
    const preview = await f.preview();
    assertReply(preview, 'legacy Add Preview');
    assert.equal(preview.body.allowed, true);
    const before = await f.readback();
    const begin = f.mongo.commands.length;
    const calls = f.host.nativeRuntime.frames;
    const firstFrame = calls.length;
    const result = await f.normalApply(preview.body.previewId, randomUUID(), preview.body.reserveRestart.consentToken);
    const writer = 'complete-ordinary-scoped-runtime';
    const held = fault.startsWith('held-');
    let landed = !['busctl-before', 'lost-before', 'held-before'].includes(fault);
    const exactHostAck = ['lost-after', 'damaged-ack'].includes(fault);
    const index = calls.findIndex(([action], i) => i >= firstFrame && action === writer);
    assert.notEqual(index, -1);
    assert.deepEqual(calls.slice(index), [[writer, held ? null : exactHostAck ? 0 : 70, landed]], 'no recovery read or second receipt write');
    assert.equal(await f.locks.findOne({ _id: 'apply' }, majority), null);
    assertReply(result, 'completion without exact ACK', 409);
    assert.equal(result.body.applyOutcome, 'not-dispatched');
    assert.equal(result.body.error.handbackConfirmed, true);
    assert.equal(result.body.error.reserveReceiptStopped, true);
    assert.deepEqual(f.host.effects, []);
    assert.deepEqual(f.host.attempts, []);
    assert.deepEqual(f.host.direct.filter(item => item !== 'check-apply-network'), [writer]);
    assert.deepEqual(await f.readback(), before);
    assert.deepEqual(f.mongo.commands.slice(begin).filter(row => ['insert', 'update', 'delete', 'commitTransaction'].includes(row.name) &&
        ['cascadelinks', COLLECTION, 'commitTransaction'].includes(row.coll ?? row.name)), []);
    if (held) {
        const blocked = calls.length;
        assertReply(await f.preview(), 'fresh Preview while original helper still holds flock', 409);
        assertReply(await f.normalApply(preview.body.previewId, randomUUID(), preview.body.reserveRestart.consentToken),
            'Apply cannot pass fresh admission while original helper still holds flock', 409);
        assert.deepEqual(calls.slice(blocked), Array(2).fill(['observe-ordinary-scoped-authority', 75, landed]));
        assert.equal(await f.locks.findOne({ _id: 'apply' }, majority), null);
        assert.deepEqual(f.host.effects, []);
        assert.deepEqual(f.host.attempts, []);
        assert.deepEqual(await f.readback(), before);
        await f.host.nativeRuntime.send({ action: 'fixture-release-writer' });
        landed = true;
        f.host.markReceiptPublished();
    }
    const from = calls.length;
    const fresh = await f.preview();
    assertReply(fresh, 'fresh Preview after refusal');
    assert.equal(fresh.body.allowed, true);
    assert.ok(calls.length > from);
    assert.ok(calls.slice(from).every(([action, code, published]) => action === 'observe-ordinary-scoped-authority' &&
        code === 0 && published === landed));
    if (['lost-before', 'lost-after'].includes(fault)) {
        const applied = await f.normalApply(fresh.body.previewId, randomUUID(), fresh.body.reserveRestart.consentToken);
        assertReply(applied, 'new consent after fresh Preview');
        assert.deepEqual(calls.slice(from).filter(([action]) => action === writer), landed ? [] : [[writer, 0, true]]);
        assert.ok(f.host.effects.some(([, target]) => target === 'controller'));
    }
    assert.deepEqual(f.host.unexpected, []);
});

for (const direction of ['add', 'remove']) for (const fault of ['BSON type drift', 'foreign successor key', 'predecessor generation drift']) {
    test(`busy R2 pre-dispatch snapshot ${direction}: ${fault}`, labels, async t => {
        const f = await estate(t, { simple: true, coldPortal: true, managed: true, busy: true, legacy: true });
        const { CascadeLink: Link } = f.mongo.models;
        const native = f.mongo.connection.db.collection(COLLECTION);
        const store = f.mongo.connection.collection(COLLECTION);
        const adding = direction === 'add';
        const collision = fault === 'foreign successor key';
        const generationDrift = fault === 'predecessor generation drift';
        const newGeneration = 'f'.repeat(32);
        const successorKey = adding ? id(9) : OP_R2;
        const target = collision ? successorKey : adding ? OP_R2 : ANCHOR;
        assertReply(await f.save(R2), 'busy reserve draft');
        if (adding && collision) {
            // The merged snapshot key is the minimum link ID. Model an
            // ordinary saved pending branch whose ingress sorts below both
            // existing snapshot keys; do not assume Add always reuses a key.
            const { inboundLinkId } = getAnchor(await f.rows()).rebuildRelayReserve;
            const branch = await Link.collection.findOne({ _id: inboundLinkId }, majority);
            assert.equal(branch.status, 'pending');
            assert.equal((await Link.collection.deleteOne({ _id: inboundLinkId }, write)).deletedCount, 1);
            const replacement = new ObjectId(successorKey);
            await Link.collection.insertOne({ ...branch, _id: replacement }, write);
            assert.equal((await Link.collection.updateOne({ _id: new ObjectId(ANCHOR) },
                { $set: { 'rebuildRelayReserve.inboundLinkId': replacement } }, write)).modifiedCount, 1);
        }
        f.host.setMarker(markerIds(getAnchor(await f.rows()).rebuildRelayReserve));
        if (!adding) {
            const add = await f.preview();
            assertReply(add, 'Add Preview before Remove');
            assertReply(await f.normalApply(add.body.previewId, randomUUID(), add.body.reserveRestart.consentToken), 'Add before Remove');
            assertReply(await f.save(null), 'busy Remove draft');
            f.host.modelLegacyRuntime();
        }
        const preview = await f.preview();
        assertReply(preview, `${direction} Preview`);
        assert.equal(preview.body.allowed, true);
        const before = await f.readback();
        const original = before.snapshots.find(row => row._id === target);
        const readNative = options => native.findOne({ _id: target }, { ...majority, ...options });
        assert.equal(collision, original === undefined);
        const fields = { 'followRelayStates.0.secretRevision': new BSON.Double(1) };
        const [attempts, effects, direct] = [f.host.attempts.length, f.host.effects.length, f.host.direct.length];
        const commands = f.mongo.commands, from = commands.length;
        let anchorReads = 0, injected, faultRange, owner;
        const findOne = store.findOne.bind(store);
        t.mock.method(store, 'findOne', async (query, options) => {
            const row = await findOne(query, options);
            // The first read selects the predecessor. Exercise plain drift
            // visible at preparation's recheck (second read), or commit the
            // other faults just after the activation recheck's original read.
            if (query?._id !== ANCHOR || options?.raw || options?.session || ++anchorReads !== (generationDrift ? 2 : 3)) return row;
            assert.deepEqual(row, before.snapshots.find(s => s._id === ANCHOR));
            assert.deepEqual(f.host.attempts.slice(attempts), []);
            assert.deepEqual(f.host.direct.slice(direct).filter(item => item !== 'check-apply-network'), []);
            owner = await f.locks.findOne({ _id: 'apply' }, majority);
            assert.equal(owner?.allowStaleUnlock, false);
            assert.ok([P, R1, R2, A, B, OP, OB, OG].every(id => nodeLockVerifier(id)()));
            const start = commands.length;
            if (collision) {
                assert.equal(await readNative(), null);
                assert.equal((await native.insertOne({ _id: target, foreign: true }, write)).insertedId, target);
            } else if (generationDrift) {
                assert.equal((await native.updateOne({ _id: target }, { $set: { generation: newGeneration } }, write)).modifiedCount, 1);
            } else {
                const type = row => row.followRelayStates[0].secretRevision._bsontype;
                assert.equal(type(await readNative({ promoteValues: false })), 'Int32');
                assert.equal((await native.updateOne({ _id: target }, { $set: fields }, write)).matchedCount, 1);
                assert.equal(type(await readNative({ promoteValues: false })), 'Double');
                assert.deepEqual(await readNative(), original, 'promoted JS snapshot has not changed');
            }
            faultRange = [start, commands.length];
            injected = await readNative({ raw: true });
            return generationDrift ? findOne(query, options) : row;
        });
        const client = f.mongo.connection.getClient();
        const deletions = new Map(), lockAcks = [];
        const started = ({ commandName, requestId, command }) => {
            if (commandName === 'delete' && command.delete === REBUILD_LOCK_COLLECTION && owner &&
                command.deletes.length === 1 && command.deletes[0].q._id === 'apply' && command.deletes[0].q.token === owner.token) {
                deletions.set(requestId, command.writeConcern?.w);
            }
        };
        const succeeded = ({ requestId, reply }) => { if (deletions.has(requestId)) lockAcks.push([reply.ok, reply.n]); };
        client.on('commandStarted', started);
        client.on('commandSucceeded', succeeded);
        let failed;
        const operation = randomUUID();
        try { failed = await f.normalApply(preview.body.previewId, operation, preview.body.reserveRestart.consentToken); }
        finally { client.off('commandStarted', started); client.off('commandSucceeded', succeeded); }
        assert.ok(Buffer.isBuffer(injected), 'real fault landed after snapshot selection and before any writer');
        const attempted = f.host.attempts.slice(attempts), nonReads = f.host.direct.slice(direct).filter(item => item !== 'check-apply-network');
        t.diagnostic(`held fault=${fault}; Apply=${failed.status}:${failed.body.applyOutcome}; ` +
            `profile/controller calls=${attempted.length}; DIRECT writes=${nonReads.join(',') || 'none'}; exact lock delete ACKs=${lockAcks.length}`);
        assertReply(failed, 'pre-dispatch snapshot refusal', 409);
        assert.deepEqual([failed.body.error.code, failed.body.applyOutcome, failed.body.error.handbackConfirmed],
            ['REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', 'not-dispatched', true]);
        assert.deepEqual(await f.status(operation), { status: 200, body: { operationId: operation, status: 'not-dispatched' } });
        assert.deepEqual(attempted, []);
        assert.deepEqual(nonReads, []);
        assert.deepEqual(f.host.effects.slice(effects), []);
        assert.deepEqual(f.host.unexpected, []);
        assert.equal(f.host.active.size, 0);
        const after = await f.readback();
        assert.deepEqual({ ...after, snapshots: before.snapshots }, before);
        assert.deepEqual(after.snapshots, collision
            ? [...before.snapshots, { _id: target, foreign: true }].sort((a, b) => a._id.localeCompare(b._id))
            : before.snapshots.map(row => generationDrift && row._id === target ? { ...row, generation: newGeneration } : row));
        assert.deepEqual(await readNative({ raw: true }), injected);
        const afterFault = [...commands.slice(from, faultRange[0]), ...commands.slice(faultRange[1])];
        assert.deepEqual(afterFault.filter(cmd => cmd.collection !== REBUILD_LOCK_COLLECTION &&
            ['insert', 'update', 'delete', 'findAndModify', 'commitTransaction', 'abortTransaction'].includes(cmd.name)), []);
        assert.deepEqual([...deletions.values()], ['majority']);
        assert.deepEqual(lockAcks, [[1, 1]]);
        assert.equal(await f.locks.findOne({ _id: 'apply' }, majority), null);
    });
}

for (const legacy of [false, true]) test(`real Mongo mounted busy DIRECT R2 adopts ${legacy ? 'legacy' : 'complete'} receipt, merges on Add and splits on Remove`, labels, async t => {
    const f = await estate(t, { simple: true, coldPortal: true, managed: true, busy: true, legacy });
    const opening = await f.readback();
    const ownRows = rows => rows.filter(row => [OP_R2, R2_OB, R2_OG].includes(String(row._id)));
    const snapshotStore = f.mongo.connection.db.collection(COLLECTION);
    const observe = () => f.send('/rebuild/preview', { method: 'POST', body: {
        intent: 'reserve-add-observation', linkId: ANCHOR, reserveNodeId: R2,
    } });
    const choices = await f.send(`/rebuild/relay-reserve/${R1}`);
    assert.equal(choices.status, 200, choices.body.error?.code);
    assert.deepEqual(choices.body.chains.find(row => row.linkId === ANCHOR)?.options.map(row => row.nodeId), [R2]);
    const ownSnapshot = opening.snapshots.find(row => row._id === OP_R2);
    assert.equal((await snapshotStore.deleteOne({ _id: OP_R2 }, write)).deletedCount, 1);
    const absent = await f.readback();
    assert.equal((await observe()).body.error?.code, 'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
    assert.equal((await f.save(R2)).body.error?.code, 'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
    assert.deepEqual(await f.readback(), absent);
    assert.deepEqual(f.host.effects, []);
    await snapshotStore.insertOne(ownSnapshot, write);
    const ready = await observe();
    assert.equal(ready.status, 200, ready.body.error?.code);
    assert.deepEqual(ready.body, { allowed: true, reserveNodeId: R2 });
    assert.ok(f.host.authorityReads.length >= 2 && f.host.authorityReads.every(node => node === R2));
    assert.deepEqual(await f.readback(), opening);
    assert.deepEqual(f.host.effects, []);
    const save = await f.save(R2);
    assert.equal(save.status, 200, save.body.error?.code);
    f.host.setMarker(markerIds(getAnchor(await f.rows()).rebuildRelayReserve));
    const stablePpp = image => JSON.parse(Buffer.from(image.bytes)).routing.rules.filter(row =>
        row.inboundTag?.some(tag => tag === `relay-l2tp-${R2}` || tag === 'rebuild-relay-ingress'));
    const ppp = stablePpp(opening.runtime.get(slot(R2, 'main')));
    assert.equal(ppp.find(row => row.ruleTag === 'rebuild-policy-default')?.outboundTag, `rebuild-rp-egress-${R2_OB.slice(-8)}`);
    const order = [slot(R2, 'main'), slot(B, 'bridge'), slot(A, 'bridge'), slot(P, 'main')];
    for (const direction of ['add', 'remove']) {
        const add = direction === 'add';
        if (!add) {
            assertReply(await f.save(null), 'busy Remove draft');
            delete f.env.C3_REBUILD_SIMPLE_FORK_PROBES;
        }
        // Each operation proves its own current predecessor; neither simply
        // accepts the presence of a snapshot at the canonical collection key.
        const predecessor = (await f.snapshot()).find(row => row._id === (add ? OP_R2 : ANCHOR));
        const bad = structuredClone(predecessor);
        bad.nodes[0][1] = 'f'.repeat(64);
        assert.equal((await snapshotStore.replaceOne({ _id: bad._id }, bad, write)).modifiedCount, 1);
        const stale = await f.readback();
        const effects = f.host.effects.slice();
        assert.equal((await f.preview()).body.error?.code, 'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
        assert.deepEqual(await f.readback(), stale);
        assert.deepEqual(f.host.effects, effects);
        assert.equal((await snapshotStore.replaceOne({ _id: bad._id }, predecessor, write)).modifiedCount, 1);
        const readPreview = () => add ? f.send('/rebuild/preview', { method: 'POST', body: {
            intent: 'reserve-add-preview', linkId: ANCHOR, reserveNodeId: R2,
        } }) : f.preview();
        const rollbackLegacy = legacy && !add;
        if (rollbackLegacy) f.host.modelLegacyRuntime();
        const preview = await readPreview();
        assert.equal(preview.status, 200, `${direction}: ${preview.body.error?.code}`);
        let report = preview.body;
        assert.equal(report.allowed, true);
        assert.equal(report.reserveAddNodeId, add ? R2 : undefined);
        assert.deepEqual(report.reserveDnsStrategy, { nodeId: R2, from: add ? 'IPIfNonMatch' : 'IPOnDemand',
            to: add ? 'IPOnDemand' : 'IPIfNonMatch' });
        assert.equal(report.reserveRestart.nodes.find(row => row.nodeId === R2)?.ppp, true);
        const before = await f.readback();
        const refused = await f.normalApply(report.previewId, randomUUID());
        assert.equal(refused.body.applyOutcome, 'not-dispatched');
        assert.deepEqual(await f.readback(), before);
        assert.equal(f.host.direct.includes('complete-ordinary-scoped-runtime'), legacy && !add);
        if (legacy && add) {
            const directStart = f.host.direct.length;
            const operation = randomUUID();
            f.host.setFault('complete-lost-before');
            const stopped = await f.normalApply(report.previewId, operation, report.reserveRestart.consentToken);
            assertReply(stopped, 'no exact completion ACK', 409);
            assert.equal(stopped.body.applyOutcome, 'not-dispatched');
            assert.deepEqual(f.host.direct.slice(directStart).filter(item => item !== 'check-apply-network'),
                ['complete-ordinary-scoped-runtime']);
            assert.deepEqual(await f.readback(), before);
            assert.deepEqual(f.host.effects, []);
            assert.equal(await f.locks.findOne({ _id: 'apply' }, majority), null);
            // A fresh explicit operation, not a replay of the failed dispatch.
            const next = await readPreview();
            assertReply(next, 'new legacy Add Preview');
            report = next.body;
            f.host.setFault(undefined);
        }
        if (rollbackLegacy) {
            const directStart = f.host.direct.length;
            const effectStart = f.host.effects.length;
            f.host.setFault('refuse-remove-before-direct');
            const rolled = await f.normalApply(report.previewId, randomUUID(), report.reserveRestart.consentToken);
            assertReply(rolled, 'compensation after metadata completion', 409);
            assert.equal(rolled.body.applyOutcome, 'rolled-back');
            assert.deepEqual(f.host.direct.slice(directStart).filter(item => item !== 'check-apply-network'),
                ['complete-ordinary-scoped-runtime']);
            assert.deepEqual(f.host.effects.slice(effectStart), [
                ['remove', slot(P, 'main')], ['remove', slot(A, 'bridge')],
                ['add', slot(A, 'bridge')], ['add', slot(P, 'main')],
            ]);
            const { runtime, ...state } = await f.readback();
            const { runtime: oldRuntime, ...oldState } = before;
            assert.deepEqual(state, oldState);
            for (const [key, image] of oldRuntime) {
                if ([slot(P, 'main'), slot(A, 'bridge')].includes(key)) {
                    assert.deepEqual(runtime.get(key).bytes, image.bytes);
                    assert.notEqual(runtime.get(key).generation, image.generation);
                } else assert.deepEqual(runtime.get(key), image);
            }
            assert.equal(await f.locks.findOne({ _id: 'apply' }, majority), null);
            f.host.setFault(undefined);
            const next = await readPreview();
            assertReply(next, 'explicit Remove Preview after compensated attempt');
            report = next.body;
        }
        const directStart = f.host.direct.length;
        const effectStart = f.host.effects.length;
        const begin = f.mongo.commands.length;
        const applied = await f.normalApply(report.previewId, randomUUID(), report.reserveRestart.consentToken);
        assert.equal(applied.status, 200, `${direction}: ${applied.body.error?.code}`);
        const nonReads = f.host.direct.slice(directStart).filter(item => item !== 'check-apply-network');
        assert.deepEqual(nonReads, [...(legacy && add ? ['complete-ordinary-scoped-runtime'] : []),
            'stage:main', 'stage:bridge', 'prepare-apply-network', 'verify-apply-network', 'publish-apply-profiles',
            'restart-apply-network', 'finalize-apply-profiles']);
        f.host.setFault(undefined);
        const after = await f.readback();
        const commits = f.mongo.commands.slice(begin).filter(row => row.name === 'commitTransaction');
        assert.equal(commits.length, 1);
        assert.equal(commits[0].writeConcern.w, 'majority');
        assert.deepEqual(ownRows(after.rows), ownRows(opening.rows));
        assert.deepEqual(after.states, opening.states);
        assert.deepEqual(stablePpp(after.runtime.get(slot(R2, 'main'))), ppp);
        assert.deepEqual(after.runtime.get(slot(R2, 'bridge')).bytes, opening.runtime.get(slot(R2, 'bridge')).bytes);
        for (const nodeId of [OP, OB, OG, R1]) for (const profile of ['main', 'bridge']) {
            assert.deepEqual(after.runtime.get(slot(nodeId, profile)), opening.runtime.get(slot(nodeId, profile)));
        }
        assert.deepEqual(f.host.effects.slice(effectStart), [...(add ? order : [...order].reverse()), 'controller']
            .map(target => [direction, target]));
        if (add) {
            assert.equal(after.snapshots.length, 1);
            assert.equal(after.snapshots[0].nodes.length, 8);
            assert.equal(after.snapshots[0].links.length, 9);
            assert.ok(after.snapshots[0].simpleForkDirect);
            assert.deepEqual(Object.keys(after.snapshots[0].simpleForkProbeTargets).sort(), [A, B].sort());
            assert.equal(JSON.parse(Buffer.from(after.runtime.get(slot(R2, 'main')).bytes)).routing.domainStrategy, 'IPOnDemand');
            const ownPreview = await f.send('/rebuild/preview', { method: 'POST', body: { linkId: R2_OB } });
            assertReply(ownPreview, 'own-link edit while busy', 409);
            assert.equal(ownPreview.body.error?.code, 'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
            assert.equal(ownPreview.body.error?.reserveAction, undefined);
            assert.equal(ownPreview.body.previewId, undefined);
            assert.deepEqual(await f.readback(), after);
        } else {
            assert.equal(after.snapshots.length, 2);
            const { generation, ...restored } = after.snapshots.find(row => row._id === OP_R2);
            const { generation: previous, ...original } = ownSnapshot;
            assert.match(generation, /^[a-f0-9]{32}$/);
            assert.notEqual(generation, previous);
            assert.deepEqual(restored, original);
            assert.deepEqual(after.runtime.get(slot(R2, 'main')).bytes, opening.runtime.get(slot(R2, 'main')).bytes);
            assert.equal(after.rows.length, opening.rows.length);
            assert.equal(getAnchor(after.rows).rebuildAppliedRelayReserve, null);
            assert.equal(after.controller.config, null);
        }
        assert.equal(await f.locks.findOne({ _id: 'apply' }, majority), null);
    }
    assert.deepEqual(f.host.unexpected, []);
});
