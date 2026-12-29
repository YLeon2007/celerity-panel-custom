'use strict';

// Never load the VM launcher or send Apply. DELETE is one-shot and stops at
// the modeled native boundary. Mongo is disposable; HTTP uses a private socket.
// Requires C3_MONGOD, FIVE_OUTER_NET and the pinned NODE_PATH; never attaches
// to an existing DB. The opening order is corroborated by the retained
// 170-testb/06-five-ordinary-census-retry/run/vm/activation-progress.jsonl
// (baseline-settled → fork-ppp-install-verified → profile-snapshot-verified).
// No historical credentials, native replies or operation IDs are replayed.
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { createHash, randomUUID } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { runInNewContext } = require('node:vm');
const test = require('node:test');
const { setTimeout: delay } = require('node:timers/promises');
const { isDeepStrictEqual } = require('node:util');

const root = path.resolve(__dirname, '../..');
const id = n => n.toString(16).padStart(24, '0');
const [P, R1, A, B, PR, RB, RA] = [1, 2, 4, 5, 10, 11, 12].map(id);
const labels = new Map([[P, 'P'], [R1, 'R1'], [A, 'A'], [B, 'B']]);
const paths = { main: '/usr/local/etc/xray/config.json', bridge: '/usr/local/etc/xray-bridge/config.json' };
const slot = (node, profile) => `${node}:${profile}`;
const sha = value => createHash('sha256').update(value).digest('hex');
const majority = { readPreference: 'primary', readConcern: { level: 'majority' } };
const write = { writeConcern: { w: 'majority' } };
const geo = 'full:geo.fixture.invalid';
const canary = 'full:recovery-unused.testb.invalid';
const good = stdout => ({ code: 0, stdout, stderr: '' });
const line = value => JSON.stringify(value) + '\n';
const fields = (object, keys) => keys.filter(key => Object.hasOwn(object, key));
const activeBridge = bytes => {
    const bridge = JSON.parse(bytes);
    return bridge.inbounds.length > 0 || bridge.outbounds.some(o => o.protocol === 'vless' && o.settings?.reverse?.tag);
};

function isolate() {
    assert.match(process.env.FIVE_OUTER_NET ?? '', /^net:\[\d+\]$/);
    assert.notEqual(fs.readlinkSync('/proc/self/ns/net'), process.env.FIVE_OUTER_NET);
    const ip = (...args) => execFileSync('/usr/bin/ip', args, { encoding: 'utf8' });
    assert.deepEqual(JSON.parse(ip('-j', 'link', 'show')).map(row => row.ifname), ['lo']);
    for (const family of ['-4', '-6']) assert.deepEqual(JSON.parse(ip('-j', family, 'route', 'show')), []);
    assert.equal(fs.realpathSync(process.env.NODE_PATH), '/home/leon/c3-1677-fork-simple/node_modules');
    assert.ok(require.resolve('express').startsWith(`${process.env.NODE_PATH}/`));
    assert.ok(fs.realpathSync(process.env.TMPDIR).startsWith('/home/leon/.hermes/cache/scratch/'));
    assert.equal(fs.existsSync(path.join(root, '.env')), false);
    assert.equal(process.env.C3_INSTALLED_EDIT_MONGO_EVIDENCE, undefined);
}

function hostModel(t, cards, runtime, binding, installation, locks, journals) {
    const NodeSSH = require('../../src/services/nodeSSH');
    const { nodeLockVerifier } = require('../../src/services/rebuildLocks');
    const { rebuildApplyMachineGuard } = require('../../src/services/tests/helpers/rebuildApplyMachineGuard');
    const { unframeDirectStdin } = require('../../src/services/tests/helpers/unframeDirectStdin');
    const opened = new WeakMap(), active = new Set(), reads = new Set(), direct = [], rejected = [], contacts = new Set();
    const deletePeers = [], boundary = [], stageOrder = [], modeledWrites = [], staged = new Map();
    let deleteOperation;
    const proof = sha('modeled settled DIRECT network');
    const peerBoot = randomUUID();
    const deny = label => { rejected.push(label); throw Error(`fixture denied: ${label}`); };
    async function open(mode) {
        const node = String(this.node._id), card = cards.find(row => String(row._id) === node);
        if (!card || (mode === 'direct') !== (node === R1)) return deny('unbound or foreign connector');
        assert.ok(nodeLockVerifier(node)());
        assert.ok(await locks.findOne({ _id: 'apply' }, majority));
        if (node === R1) assert.equal(this.node.ip, binding.host);
        contacts.add(node);
        const session = {};
        active.add(session);
        const verify = () => active.has(session);
        const run = async (wire, options = {}) => {
            assert.ok(verify());
            assert.ok(nodeLockVerifier(node)());
            const { command, accepts } = mode !== 'ordinary' ? rebuildApplyMachineGuard(wire) : { command: wire };
            if (accepts) assert.ok(accepts(card.machineId));
            if (command === '/usr/bin/head -c 34 /etc/machine-id') return good(`${card.machineId}\n`);
            if (command === '/usr/local/bin/xray version') return good('Xray 26.11.9 (fixture)\n');
            for (const [profile, file] of Object.entries(paths)) {
                const key = slot(node, profile);
                if (command === `if test -f ${file}; then cat ${file}; elif test ! -e ${file}; then printf 'C3_CLASSIC_PROFILE_ABSENT'; else exit 1; fi`) {
                    assert.equal(options.stdin, undefined);
                    reads.add(key);
                    return good(runtime.get(key));
                }
                const unit = profile === 'main' ? 'xray.service' : 'xray-bridge.service';
                if (command === `systemctl show -p LoadState --value ${unit}`)
                    return good(node === R1 && profile === 'bridge' ? 'not-found\n' : 'loaded\n');
                if (command === `systemctl show -p ExecStart --value ${unit}`)
                    return good(`path=/usr/local/bin/xray ; argv[]=/usr/local/bin/xray run -config ${file} ;`);
            }
            if (command.includes('profile-pins-open') && command.startsWith('exec /usr/bin/timeout ')) {
                const selected = Object.entries(paths).filter(([, file]) => command.endsWith(` ${file}`) || command.endsWith(` ${file} ${paths.bridge}`));
                assert.ok(selected.length && options.stdin === undefined);
                return good(line(selected.map(([profile]) => {
                    const key = slot(node, profile);
                    reads.add(key);
                    return [sha(runtime.get(key)), ['1', '2', '3']];
                })));
            }
            if (command.includes('scoped-profile-open') && command.startsWith('exec /usr/bin/timeout ')) {
                const profile = Object.keys(paths).find(key => command.endsWith(` ${paths[key]}`));
                assert.ok(profile && options.stdin === undefined);
                const key = slot(node, profile);
                reads.add(key);
                return good(`${Buffer.from(runtime.get(key)).toString('base64')}\n`);
            }
            const peerPhase = ['before', 'after'].find(phase => command.endsWith(` ${phase} ${paths.main} ${paths.bridge}`));
            if (deleteOperation && mode === 'apply' && peerPhase && command.includes('assert abs(offset()-start)<=10**8')) {
                assert.equal(options.stdin, undefined);
                deletePeers.push([node, peerPhase]);
                const bytes = ['main', 'bridge'].map(p => runtime.get(slot(node, p)));
                const after = peerPhase === 'after';
                assert.ok(!after || node === P && modeledWrites.includes('restart-main'));
                return good(line([peerBoot, bytes.map((b, i) => [sha(b), ['1', String(i + (after ? 4 : 2)), '3', '4', String(Buffer.byteLength(b))]]),
                    [after ? ['102', 'c'.repeat(32), '12347'] : ['100', 'a'.repeat(32), '12345'],
                        activeBridge(bytes[1]) ? ['101', 'b'.repeat(32), '12346'] : null]]));
            }
            if (deleteOperation) {
                for (const [profile, file] of Object.entries(paths)) {
                    const stage = command.match(/\/usr\/local\/bin\/xray run -test -config (\S+) >\/dev\/null 2>&1$/)?.[1];
                    const key = slot(node, profile);
                    if (stage?.startsWith(`${file}.rebuild-`) && command.startsWith('set -eu; umask 077; test ! -L ') &&
                        command.includes(`(set -C; cat > ${stage}); `)) {
                        const token = stage.slice(`${file}.rebuild-`.length, -'.json'.length);
                        assert.match(token, /^[a-f0-9-]{36}$/);
                        assert.ok(accepts && !staged.has(key) && stage.endsWith('.json'));
                        assert.equal(typeof JSON.parse(options.stdin), 'object');
                        staged.set(key, { name: stage, token, bytes: options.stdin });
                        stageOrder.push(key);
                        return good('');
                    }
                    const image = staged.get(key);
                    if (node === P && mode === 'apply' && accepts && image &&
                        command.endsWith(`; mv -fT ${image.name} ${file}`)) {
                        assert.equal(options.stdin, undefined);
                        runtime.set(key, image.bytes);
                        modeledWrites.push(profile);
                        return good('');
                    }
                }
                if (node === P && mode === 'apply' && accepts && options.stdin === undefined) {
                    const commandRole = new Map([
                        ['systemctl stop xray-bridge.service', 'stop-bridge'],
                        ['systemctl enable xray.service && systemctl restart xray.service && systemctl is-active --quiet xray.service', 'restart-main'],
                        ['systemctl disable xray-bridge.service', 'disable-bridge'],
                    ]).get(command);
                    if (commandRole) { modeledWrites.push(commandRole); return good(''); }
                }
                const temporary = ['main', 'bridge'].map(p => staged.get(slot(node, p))?.name);
                if (accepts && temporary.every(Boolean) && command === `rm -f -- ${temporary.join(' ')}`) {
                    assert.equal(options.stdin, undefined);
                    return good('');
                }
            }
            if (command.startsWith('/usr/bin/timeout -k 4s 125s ') && mode === 'direct') {
                const request = JSON.parse(unframeDirectStdin(command, options.stdin));
                const { action, machineId, backupId, network } = request;
                assert.ok(machineId === binding.machineId && backupId === installation.backupId);
                const { clientCidr, tproxyPort, fwmark, routeTable } = installation;
                assert.deepEqual(network, { clientCidr, tproxyPort, fwmark, routeTable });
                const keys = ['action', 'backupId', 'machineId', 'network'];
                direct.push(action);
                if (deleteOperation && action === 'publish-apply-profiles') {
                    const [owner, operation] = await Promise.all([
                        locks.findOne({ _id: 'apply' }, majority), journals.findOne({ _id: deleteOperation }, majority),
                    ]);
                    // DIRECT derives bridge activity from staged bytes, not a
                    // caller-supplied field. Don't execute the journal writer.
                    const bridge = staged.get(slot(R1, 'bridge'));
                    const checks = { r1: request.nodeId === R1, operationId: request.operationId === deleteOperation,
                        inactiveBridge: Boolean(bridge && !activeBridge(bridge.bytes)),
                        proof: request.proof === proof,
                        keys: isDeepStrictEqual(Object.keys(request).sort(), [...keys, 'bridgeUnit', 'nodeId',
                            'operationId', 'profiles', 'proof', 'stageId'].sort()),
                        profiles: isDeepStrictEqual(Object.keys(request.profiles ?? {}).sort(), ['bridge', 'main']) };
                    for (const profile of ['main', 'bridge']) {
                        const image = staged.get(slot(R1, profile));
                        checks[profile] = Boolean(image && image.token === request.stageId && sha(image.bytes) === request.profiles?.[profile]);
                    }
                    boundary.push({ node, mode, owner, operation, operationId: request.operationId, stageId: request.stageId, checks });
                    throw Error('fixture stops before the R1 DIRECT journal-writing RPC');
                }
                if (deleteOperation && action === 'verify-apply-network') {
                    assert.equal(request.proof, proof);
                    keys.push('proof');
                } else if (action !== 'check-apply-network' && !(deleteOperation && action === 'prepare-apply-network')) {
                    return deny('unrecognized DIRECT frame');
                }
                assert.deepEqual(Object.keys(request).sort(), keys);
                return good(line({ ok: true, backupId, proof }));
            }
            return deny('unrecognized host command');
        };
        const dispose = async () => { active.delete(session); };
        Object.assign(run, { verifyConnection: verify, verifyAttestationConnection: verify, dispose });
        opened.set(this, run);
        return run;
    }
    t.mock.method(NodeSSH.prototype, 'connectApplyOnce', function () { return open.call(this, 'apply'); });
    t.mock.method(NodeSSH.prototype, 'connectDirectOnce', function () { return open.call(this, 'direct'); });
    t.mock.method(NodeSSH.prototype, 'connect', async function () { await open.call(this, 'ordinary'); });
    t.mock.method(NodeSSH.prototype, 'exec', function (...args) {
        return opened.get(this)?.(...args) ?? deny('unopened SSH command');
    });
    t.mock.method(NodeSSH.prototype, 'disconnect', function () { return opened.get(this)?.dispose(); });
    return { active, reads, direct, rejected, contacts, deletePeers, boundary, stageOrder, modeledWrites,
        beginDelete(id) { assert.equal(deleteOperation, undefined); deleteOperation = id; } };
}

async function mount(t, models, service, env, session, safeErrors, kind) {
    const express = require('express');
    const { issuePanelCsrfToken } = require('../../src/routes/panel/csrf');
    const { routerForRebuild } = require('../../src/routes/cascadeRebuild');
    const auth = require('../../src/middleware/auth');
    const app = express();
    app.set('env', 'production');
    const sanitizer = fs.readFileSync(path.join(root, 'index.js'), 'utf8')
        .split('// Sanitize error details from 500 responses in production\n')[1]?.split('\n\n')[0];
    assert.ok(sanitizer?.startsWith('app.use('));
    runInNewContext(sanitizer, { app, process: { env } });
    const csrf = issuePanelCsrfToken({ session });
    let stage = 0;
    const target = `/api/cascade/links/${RA}`;
    const preview = '/api/cascade/rebuild/preview';
    const editOp = randomUUID(), previewOp = randomUUID(), deleteOp = randomUUID();
    const journalPath = id => `/api/cascade/rebuild/operations/${id}/journal`;
    app.use(express.json(), (req, res, next) => {
        // The sole DELETE can follow its Preview. No Apply, Resolve, retry or
        // other writer is reachable, even on failure.
        if ((kind === 'apply' && stage === 0 && req.method === 'PUT' && req.path === target) ||
            (stage === (kind === 'apply' ? 1 : 0) && req.method === 'POST' && req.path === preview) ||
            (kind === 'delete' && stage === 1 && req.method === 'DELETE' && req.path === target &&
                req.get('x-rebuild-operation-id') === deleteOp)) {
            stage++;
        } else if (req.method === 'GET' && (kind === 'apply' && stage >= 1 && req.path === journalPath(editOp) ||
                   stage >= (kind === 'apply' ? 2 : 1) && req.path === journalPath(previewOp) ||
                   kind === 'delete' && stage === 2 && req.path === journalPath(deleteOp))) {
            // Only the fixture's operation IDs may be observed.
        } else { safeErrors.push('unexpected HTTP dispatch'); return res.sendStatus(405); }
        Object.assign(req, { session, sessionID: 'mounted-recovery-preview' });
        next();
    });
    app.use('/api/cascade', auth, routerForRebuild({ ...models, env, service }));
    const directory = fs.mkdtempSync(path.join(process.env.TMPDIR, 'rp-'));
    const fd = fs.openSync(directory, fs.constants.O_DIRECTORY | fs.constants.O_RDONLY);
    const socketPath = `/proc/self/fd/${fd}/panel.sock`;
    const server = app.listen(socketPath);
    t.after(async () => {
        try { if (server.listening) await new Promise((resolve, reject) => server.close(e => e ? reject(e) : resolve())); }
        finally { fs.closeSync(fd); fs.rmSync(directory, { recursive: true, force: true }); }
    });
    await once(server, 'listening');
    const send = (method, path, data, operation) => new Promise((resolve, reject) => {
        const body = data === undefined ? undefined : JSON.stringify(data);
        const request = http.request({ socketPath, method, path, agent: false, timeout: 5000, headers: {
            host: 'panel.testb.invalid', origin: 'http://panel.testb.invalid', 'sec-fetch-site': 'same-origin',
            accept: 'application/json', ...(body !== undefined && { 'x-csrf-token': csrf,
                'content-type': 'application/json', 'content-length': Buffer.byteLength(body) }),
            ...(operation && { 'x-rebuild-operation-id': operation, 'x-rebuild-operation-journal': '1' }),
        } }, response => {
            const chunks = [];
            response.on('data', chunk => chunks.push(chunk));
            response.on('error', reject);
            response.on('end', () => {
                try { resolve({ status: response.statusCode, body: JSON.parse(Buffer.concat(chunks).toString()) }); }
                catch { reject(Error('non-JSON mounted reply')); }
            });
        });
        request.on('error', reject);
        request.on('timeout', () => request.destroy(Error('mounted request timed out')));
        request.end(body);
    });
    async function terminal(id, kind) {
        const end = performance.now() + 5000;
        do {
            const response = await send('GET', journalPath(id));
            if (response.status === 200 && response.body.status !== 'running') {
                assert.ok(response.body.operationId === id && response.body.kind === kind && response.body.status === 'succeeded',
                    'original journal did not confirm the acknowledged operation');
                return;
            }
            assert.ok([200, 404].includes(response.status), 'journal read refused');
            await delay(30);
        } while (performance.now() < end);
        assert.fail('original journal did not reach a terminal state');
    }
    return { edit: body => send('PUT', target, body, editOp), deleteOp,
        remove: expectedPreview => send('DELETE', target, { expectedPreview }, deleteOp),
        deleteJournal: () => send('GET', journalPath(deleteOp)),
        preview: () => send('POST', preview, { linkId: RA, ...(kind === 'delete' && { remove: true }) }, previewOp),
        editJournal: () => terminal(editOp, 'link-draft'), previewJournal: () => terminal(previewOp, 'preview') };
}

// Print only closed public fields; no ticket, headers, config, tunnel or SSH values.
function report(reply) {
    const body = reply.body;
    const flags = ['allowed', 'noChanges', 'removalRefusal', 'acceptClientChanges', 'portalRestart', 'transitBlocked',
        'transitRefusal', 'pathControllers', 'familyRestarts', 'cascadePublications', 'removalFallbacks',
        'idleRelayPreparation', 'accountExitPreviewOnly', 'extraInboundExitChanges'];
    const nodeFlags = ['mainRestartCount', 'routingServiceRequired', 'transitListeners', 'exitImpact', 'accountExitChange',
        'portalExitChange', 'portalExitPath', 'portalExitGeoPaths'];
    return {
        http: reply.status, allowed: body.allowed === true, ticketPresent: typeof body.previewId === 'string',
        error: /^[A-Z][A-Z_0-9]{1,80}$/.test(body.error?.code) ? body.error.code : null,
        flags: fields(body, flags),
        nodes: (body.nodes ?? []).map(n => ({ node: labels.get(n.nodeId) ?? 'unexpected', flags: fields(n, nodeFlags),
            ...(Number.isSafeInteger(n.mainRestartCount) && { mainRestartCount: n.mainRestartCount }),
            profiles: n.profiles.map(({ profile, change, sections }) => ({ profile, change, sections })) })),
    };
}

async function settledFork(t, kind) {
    isolate();
    // Drop eager file/console logging without replacing any response handling.
    const safeErrors = [];
    const logger = require.resolve('../../src/utils/logger');
    require.cache[logger] = { id: logger, filename: logger, loaded: true, exports: {
        info() {}, warn() {}, debug() {}, error(...args) {
            for (const arg of args) if (/^[A-Z][A-Z_0-9]{1,80}$/.test(arg?.code)) safeErrors.push(arg.code);
        },
    } };
    const { fixture } = require('../../src/modules/relay-l2tp/tests/helpers/installedEditMongoFixture');
    const { composeRebuildProfiles } = require('../../src/modules/relay-l2tp/services/rebuildTopologyComposer');
    const { compileRebuildGraph } = require('../../src/modules/relay-l2tp/domain/rebuildTopologyCompiler');
    const { composeRebuildRelayPair } = require('../../src/services/rebuildRelayInstallSteps');
    const { createRebuildService } = require('../../src/services/rebuildService');
    const { GRANTS } = require('../../src/services/rebuildRelayGrantStore');
    const { appliedLink } = require('../../src/services/rebuildAppliedLink');
    const { prepareLinks } = require('../../src/services/rebuildLinkKeys');
    const { makeLocks, nodeLockVerifier, REBUILD_LOCK_COLLECTION } = require('../../src/services/rebuildLocks');
    const { keyEnvelopeField } = require('../../src/services/rebuildLinkSnapshot');
    const { createAppliedLinkScopeSnapshot, COLLECTION } = require('../../src/services/rebuildShortLinkScope');
    const User = require('../../src/models/hyUserModel');
    const Admin = require('../../src/models/adminModel');
    const generator = require('../../src/services/configGenerator');
    t.mock.method(generator, 'buildPanelInlineCertificate', () => null);
    const { mongo: { BSON }, Types: { ObjectId } } = require('mongoose');
    const mongo = fixture();
    t.after(() => mongo.stop());
    await mongo.start();
    const { CascadeLink: Link, HyNode: Node, RelayL2tpState: State, L2tpUser } = mongo.models;
    await Promise.all([User.init(), Admin.init()]);
    const db = mongo.connection.db;
    const locks = db.collection(REBUILD_LOCK_COLLECTION);
    const journals = db.collection('rebuild_operations');
    const grants = db.collection(GRANTS);
    const snapshots = db.collection(COLLECTION);
    const models = { Link, Node, State };
    const env = {
        NODE_ENV: 'production', C3_REBUILD_ENABLED: 'true', PANEL_DOMAIN: 'panel.testb.invalid',
        ENCRYPTION_KEY: randomUUID(), SESSION_SECRET: randomUUID(),
        C3_REBUILD_L2TP_INSTALL_ENABLED: 'true', C3_REBUILD_L2TP_RELAYS_JSON: '[]',
        C3_REBUILD_RELAY_RESERVE: '1', C3_REBUILD_SIMPLE_FORK_PROBES: '{"default":{"host":"default.fixture.invalid"},"geo":{"host":"geo.fixture.invalid"}}',
    };
    const roles = new Map([[P, 'portal'], [R1, 'relay'], [A, 'bridge'], [B, 'bridge']]);
    const cards = [...roles].map(([key, cascadeRole], i) => ({
        _id: new ObjectId(key), name: labels.get(key), cascadeRole, type: 'xray', active: true,
        ip: `192.0.2.${i + 1}`, machineId: sha(`machine ${key}`).slice(0, 32), sshHostKeySha256: sha(`key ${key}`),
        port: 24443, ssh: { port: 22, username: 'root', password: 'fixture-only-not-a-credential' },
        xray: { inboundTag: `client-${i}`, security: 'none', transport: 'tcp', apiPort: 23300 + i },
    }));
    const relay = cards.find(row => String(row._id) === R1);
    const binding = { nodeId: R1, host: relay.ip, port: relay.ssh.port, username: relay.ssh.username,
        machineId: relay.machineId, sshHostKeySha256: relay.sshHostKeySha256 };
    const installed = { node: relay._id, status: 'installed', desiredState: 'installed', routingMode: 'follow-relay',
        routingVersion: 1, secretRevision: 1, tproxyPort: 32120, clientCidr: '10.66.0.0/24', fwmark: 12345, routeTable: 123,
        installedAt: new Date(), backupId: sha('modeled backup').slice(0, 32),
        rebuildMachineId: relay.machineId, rebuildInstallToken: randomUUID() };
    const edges = [[PR, P, R1], [RB, R1, B], [RA, R1, A]].map(([key, from, to], i) => ({
        _id: new ObjectId(key), name: `link-${i}`, portalNode: new ObjectId(from), bridgeNode: new ObjectId(to),
        status: 'online', active: true, mode: 'reverse', tunnelPort: 25101 + i, tunnelUuid: randomUUID(),
        tunnelProtocol: 'vless', tunnelSecurity: 'none', tunnelEncryption: 'vless-enc', tunnelTransport: 'tcp',
        ipVersion: 4, dualStack: false, tcpFastOpen: false, muxEnabled: false, autoDeploy: false, priority: to === A ? 100 : 50,
        ...(to === A && { geoRouting: { enabled: true, domains: [geo], geoip: [] } }),
    }));
    assert.ok(edges.every(edge => !Object.hasOwn(edge, 'rebuildExit') && !edge.dualStack));
    const user = { userId: 'model-subscriber', username: 'model-subscriber', xrayUuid: randomUUID(),
        nodes: [new ObjectId(P)], enabled: true };
    const now = new Date();
    const admin = { _id: new ObjectId(), username: 'preview-fixture', authVersion: 0 };
    const session = { authenticated: true, adminId: String(admin._id), adminUsername: admin.username, authVersion: 0 };
    await Node.collection.insertMany(cards, write);
    await User.collection.insertOne(user, write);
    await Admin.collection.insertOne(admin, write);
    await State.collection.insertOne(installed, write);
    await grants.insertOne({ ...binding, generation: randomUUID(), createdAt: now, confirmedAt: now,
        createdBy: 'preview-fixture', confirmedBy: 'preview-fixture' }, write);
    // Use the schema defaults a stock chain save would have persisted, so a
    // later hydrated edit doesn't first populate fields missing from our seed.
    await Link.insertMany(edges, write);
    const readLinks = () => Link.collection.find({}, majority).sort({ _id: 1 }).toArray();
    // The settled vless-enc opening has real envelopes, not synthetic key
    // strings or legacy rows that would independently disqualify scoped Apply.
    const prepared = await prepareLinks(Link, await readLinks(), { env, privateInventory: true });
    await makeLocks().run(verify => prepareLinks(Link, prepared, { persist: true, verify, env }));
    const afterKeys = await readLinks();
    assert.ok(afterKeys.every(row => Object.hasOwn(row, keyEnvelopeField)));
    const composition = { nodes: cards, links: await prepareLinks(Link, afterKeys, { env, privateInventory: true }),
        controlPlaneAddresses: [env.PANEL_DOMAIN, ...cards.map(row => row.ip)], usersByNode: new Map([[P, [user]]]),
        panelTls: { serverName: env.PANEL_DOMAIN } };
    const baseline = composeRebuildProfiles(composition);
    const runtime = new Map(baseline.map(row => [slot(row.nodeId, row.profile), JSON.stringify(row.config)]));
    const r1Main = slot(R1, 'main');
    const r1Bridge = slot(R1, 'bridge');
    const preInstallSha = sha(runtime.get(r1Main));
    const published = composeRebuildRelayPair({ main: runtime.get(r1Main), bridge: runtime.get(r1Bridge) }, {
        nodeId: R1, tproxyPort: installed.tproxyPort, controlPlaneAddresses: composition.controlPlaneAddresses.slice().sort(),
        carryDomain: compileRebuildGraph(composition).byNodeId.get(R1).carryDomain,
        mainSha256: preInstallSha, bridgeSha256: sha(runtime.get(r1Bridge)),
    });
    assert.equal(published.bridge, undefined);
    assert.ok(published.main.endsWith('\n'));
    runtime.set(r1Main, published.main);
    const installedComposition = { ...composition, followRelayStates: [installed] };
    const installedProfiles = composeRebuildProfiles(installedComposition);
    for (const { nodeId, profile, config } of installedProfiles) {
        const key = slot(nodeId, profile);
        assert.ok(runtime.get(key) === JSON.stringify(config) + (key === r1Main ? '\n' : ''), 'installed profile composition');
        assert.ok(!config.routing?.rules?.some(row => row.ruleTag?.startsWith('rebuild-policy-transit-')));
    }
    const r1MainConfig = JSON.parse(runtime.get(r1Main)), r1BridgeConfig = JSON.parse(runtime.get(r1Bridge));
    assert.ok(r1MainConfig.inbounds.some(inbound => inbound.port === installed.tproxyPort));
    assert.ok(r1MainConfig.inbounds.some(inbound => inbound.port === 25103));
    assert.ok(!r1BridgeConfig.inbounds?.some(inbound => inbound.port === 25103));
    // Model the settled opening rows, not a successful Apply response. DIRECT
    // Install changes MAIN bytes but leaves the older source receipt. Capture
    // pins the installed MAIN with its distinct pre-Install source digest.
    for (const edge of edges) {
        const source = String(edge.portalNode);
        await Link.collection.updateOne({ _id: edge._id }, { $set: {
            rebuildApplied: { ...appliedLink(edge), listener: edge.portalNode }, rebuildApplyEpoch: 'a'.repeat(32),
            rebuildAppliedMainSha256: source === R1 ? preInstallSha : sha(runtime.get(slot(source, 'main'))),
        } }, write);
    }
    const observed = installedProfiles.map(({ nodeId, profile }) => ({ nodeId, profile, sha256: sha(runtime.get(slot(nodeId, profile))) }));
    const openingRows = await readLinks();
    const snapshot = createAppliedLinkScopeSnapshot({ nodes: cards, links: openingRows,
        composition: installedComposition, candidates: installedProfiles, observed });
    const installedPin = snapshot.profiles.find(row => row.nodeId === R1 && row.profile === 'main');
    assert.ok(installedPin.sha256 === sha(runtime.get(r1Main)) && installedPin.installBaseMainSha256 === preInstallSha &&
        installedPin.sha256 !== preInstallSha, 'stock Capture distinguishes installed and pre-Install MAIN pins');
    await snapshots.insertOne(snapshot, write);
    const host = hostModel(t, cards, runtime, binding, installed, locks, journals);
    const service = createRebuildService({ ...models, env, L2tpUser, grantDb: mongo.connection });
    const panel = await mount(t, models, service, env, session, safeErrors, kind);
    const rawPin = value => sha(BSON.serialize({ value }));
    const read = collection => collection.find({}, majority).sort({ _id: 1 }).toArray();
    const facts = async () => ({ links: (await readLinks()).map(rawPin), nodes: (await read(Node.collection)).map(rawPin),
        subscribers: (await read(User.collection)).map(rawPin), installations: (await read(State.collection)).map(rawPin),
        grants: (await read(grants)).map(rawPin), snapshots: (await read(snapshots)).map(rawPin),
        runtime: [...runtime.entries()].map(([key, bytes]) => [key, sha(bytes)]) });
    const opening = await facts();
    assert.equal(opening.links.length, 3);
    assert.equal(opening.snapshots.length, 1);
    return { panel, facts, opening, readLinks, openingRows, locks, roles, nodeLockVerifier, host, safeErrors,
        preInstallSha, installedPin, runtime, journals };
}

test('stock recovery Geo edit previews ordinary Apply with installed L2TP on P→R1→{A,B}', { timeout: 45_000 }, async t => {
    const { panel, facts, opening, readLinks, openingRows, locks, roles, nodeLockVerifier, host, safeErrors,
        preInstallSha, installedPin, runtime } = await settledFork(t, 'apply');
    const ack = await panel.edit({ geoRouting: { enabled: true, domains: [geo, canary], geoip: [] }, autoDeploy: false });
    assert.equal(ack.status, 200, `save refusal: ${report(ack).error ?? 'unknown'}`);
    assert.ok(ack.body.linkId === RA && ack.body.executionMode === 'rebuild' && ack.body.desiredSaved === true && ack.body.status === 'saved');
    assert.deepEqual(fields(ack.body, ['error', 'preview', 'priorityAdjusted']), []);
    await panel.editJournal();
    assert.equal(host.contacts.size, 0, 'save-only did not enter host I/O');
    const edited = await facts();
    const postEdit = await readLinks();
    const original = postEdit.find(row => String(row._id) === RA);
    assert.deepEqual(original.geoRouting, { enabled: true, domains: [geo, canary], geoip: [] });
    assert.ok(original.status === 'pending' && original.autoDeploy === false && original.rebuildDesiredEdited === true &&
        original.rebuildAppliedMainSha256 === preInstallSha &&
        original.rebuildApplyEpoch === 'a'.repeat(32));
    assert.deepEqual({ ...edited, links: edited.links.slice(0, 2) }, { ...opening, links: opening.links.slice(0, 2) });
    assert.notEqual(edited.links[2], opening.links[2]);
    const outsideDraft = ({ geoRouting, rebuildDesiredEdited, updatedAt, status, __v, ...unchanged }) => unchanged;
    const left = outsideDraft(openingRows.find(row => String(row._id) === RA)), right = outsideDraft(original);
    assert.deepEqual([...new Set([...Object.keys(left), ...Object.keys(right)])]
        .filter(key => !isDeepStrictEqual(left[key], right[key])), [], 'only expected draft fields changed');
    assert.equal(await locks.countDocuments({}, majority), 0);

    const reply = await panel.preview();
    const safe = report(reply);
    t.diagnostic(JSON.stringify({ ...safe, hostReads: host.reads.size, directReads: host.direct, rejected: host.rejected, safeErrors,
        postInstallSourceReceiptMatchesMain: original.rebuildAppliedMainSha256 === installedPin.sha256 }));
    assert.deepEqual(await facts(), edited, 'Preview preserves all business rows, captured scope and host bytes');
    assert.equal(await locks.countDocuments({}, majority), 0);
    assert.ok([...roles.keys()].every(node => !nodeLockVerifier(node)()), 'component locks released');
    assert.equal(host.active.size, 0, 'host sessions disposed');
    assert.deepEqual(host.rejected, []);
    assert.deepEqual(safeErrors, []);
    assert.equal(reply.status, 200, 'stock Preview status');
    assert.deepEqual(safe.flags, ['allowed'], 'no nonordinary top-level mode or refusal');
    assert.ok(safe.allowed && /^[a-f0-9]{128}$/.test(reply.body.previewId));
    assert.deepEqual(reply.body.clientChanges ?? [], []);
    assert.deepEqual(safe.nodes.map(row => row.node).sort(), [...labels.values()].sort());
    for (const node of reply.body.nodes) {
        assert.deepEqual(safe.nodes.find(row => row.node === labels.get(node.nodeId)).flags, [], 'no scoped restart/listener or exit delta');
        assert.deepEqual(node.profiles.map(({ profile }) => profile).sort(), ['bridge', 'main']);
        for (const profile of node.profiles) {
            assert.equal(profile.protectedChanged, false);
            assert.equal(Object.hasOwn(profile, 'tunnelMigration'), false);
            const delta = node.nodeId === R1 && profile.profile === 'main';
            assert.equal(profile.change, delta ? 'replace' : 'unchanged');
            assert.deepEqual(profile.sections, delta ? ['routing'] : []);
        }
    }
    assert.deepEqual(validateWirePreview('apply', reply.body), { changes: { main: 'replace', bridge: 'unchanged' } });
    assert.deepEqual(host.reads, new Set(runtime.keys()));
    assert.deepEqual(host.direct, ['check-apply-network']);
    await panel.previewJournal();
});

function validateWirePreview(kind, raw) {
    // Only call the real, pure Wire validator. No Wire constructor, launcher,
    // HTTP transport or native probe. Feed the unmodified HTTP JSON via stdin.
    const script = `
import json, re, sys
from vm_recovery_wire import Hold, Wire
kind, raw, roster = json.load(sys.stdin)
wire = object.__new__(Wire)
wire.node_id, wire._portal_id, wire.geo_id, wire.target, links = roster
wire._links = {key: tuple(edge) for key, edge in links.items()}
wire._port = wire._links[wire.target][2]
wire._nodes = {node for edge in wire._links.values() for node in edge[:2]}
try:
    _, changes = wire._validate_preview(kind, raw, 1)
    print(json.dumps({'changes': changes}))
except Hold as error:
    assert re.fullmatch(r'FIVE_RECOVERY_[A-Z_]+', str(error))
    print(json.dumps({'refusal': str(error)}))`;
    return JSON.parse(execFileSync('/usr/bin/python3', ['-E', '-B', '-c', script], {
        cwd: __dirname, timeout: 3000, encoding: 'utf8',
        input: JSON.stringify([kind, raw, [R1, P, A, RA, { [PR]: [P, R1, 25101], [RB]: [R1, B, 25102], [RA]: [R1, A, 25103] }]]),
    }));
}

test('stock recovery DELETE Preview and dispatch on a freshly settled L2TP fork', { timeout: 45_000 }, async t => {
    const { panel, facts, opening, openingRows, locks, roles, nodeLockVerifier, host, safeErrors, journals } = await settledFork(t, 'delete');
    assert.ok(openingRows.every(row => row.status === 'online' && !row.rebuildDesiredEdited));
    const reply = await panel.preview();
    const wire = validateWirePreview('delete', reply.body);
    t.diagnostic(JSON.stringify({ ...report(reply), wire, hostReads: host.reads.size,
        directReads: host.direct, rejected: host.rejected, safeErrors }));
    assert.deepEqual(await facts(), opening, 'DELETE Preview preserves all rows, captured scope and host bytes');
    assert.equal(await locks.countDocuments({}, majority), 0);
    assert.ok([...roles.keys()].every(node => !nodeLockVerifier(node)()), 'component locks released');
    assert.equal(host.active.size, 0, 'host sessions disposed');
    assert.deepEqual(host.rejected, []);
    assert.deepEqual(safeErrors, []);
    assert.equal(reply.status, 200);
    assert.equal(host.reads.size, 8);
    assert.deepEqual(host.direct, ['check-apply-network'], 'only a read-only DIRECT probe in DELETE Preview');
    assert.deepEqual(host.stageOrder, []);
    assert.deepEqual(wire, { changes: { main: 'replace', bridge: 'unchanged' } });
    await panel.previewJournal();

    host.beginDelete(panel.deleteOp);
    const ack = await panel.remove(reply.body.previewId);
    let row, poll;
    const end = performance.now() + 5000;
    do {
        row = await journals.findOne({ _id: panel.deleteOp }, majority);
        poll = await panel.deleteJournal();
        if (row && row.status !== 'running' && poll.status === 200 && poll.body.status !== 'running') break;
        await delay(30);
    } while (performance.now() < end);
    const effect = host.boundary[0], intent = effect?.owner?.onlineDelete;
    t.diagnostic(JSON.stringify({ dispatch: report(ack), peers: host.deletePeers.map(([node, phase]) => [labels.get(node), phase]),
        boundary: effect && { node: labels.get(effect.node), mode: effect.mode, checks: effect.checks },
        intent: intent?.nodes.map(n => ({ node: labels.get(n.nodeId), phase: n.phase, bound: n.bound })),
        stages: effect?.operation?.ordinaryRecoveryStages?.map(n => labels.get(n.nodeId)), advisoryStatus: row?.status,
        directActions: host.direct, staged: host.stageOrder.map(key => [labels.get(key.split(':')[0]), key.split(':')[1]]),
        modeledPortalWrites: host.modeledWrites, rejected: host.rejected, safeErrors }));
    assert.deepEqual(host.rejected, []);
    assert.deepEqual(safeErrors, []);
    assert.deepEqual(host.stageOrder, [P, R1, A, B].flatMap(node => ['main', 'bridge'].map(p => slot(node, p))));
    assert.deepEqual(host.direct, ['check-apply-network', 'check-apply-network', 'prepare-apply-network',
        'verify-apply-network', 'publish-apply-profiles']);
    assert.deepEqual(host.modeledWrites, ['stop-bridge', 'bridge', 'main', 'restart-main', 'disable-bridge']);
    assert.equal(host.boundary.length, 1, 'exactly one attempted DIRECT publication');
    assert.ok(Object.values(effect.checks).every(Boolean), 'native frame is bound to the staged R1 pair and original DELETE');
    assert.ok(intent, 'stock online DELETE owner existed at DIRECT publication');
    assert.equal(effect.node, R1);
    assert.equal(effect.mode, 'direct');
    assert.ok(intent.operationId === panel.deleteOp && effect.operationId === panel.deleteOp);
    assert.equal(intent.linkId, RA);
    assert.ok(intent.db === 'open' && intent.drained === false && effect.owner.allowStaleUnlock === false);
    assert.deepEqual(intent.nodes.map(n => [n.nodeId, n.phase, n.bound]), [
        [P, 'done', false], [R1, 'sending', true], [A, 'staged', false], [B, 'staged', false],
    ]);
    assert.ok(effect.operation?.kind === 'delete' && effect.operation.status === 'running');
    assert.deepEqual(effect.operation.ordinaryRecoveryStages.map(n => [n.nodeId, n.stageId]), [[R1, effect.stageId]]);
    assert.ok(isDeepStrictEqual(row.ordinaryRecoveryStages, effect.operation.ordinaryRecoveryStages));
    assert.equal(ack.status, 409);
    assert.equal(report(ack).error, 'REBUILD_DELETE_OUTCOME_UNKNOWN');
    assert.ok(row.kind === 'delete' && row.status === 'unknown');
    assert.ok(poll.status === 200 && poll.body.operationId === panel.deleteOp && poll.body.kind === 'delete' && poll.body.status === 'unknown');
    const remaining = await locks.findOne({ _id: 'apply' }, majority);
    assert.ok(remaining?.token === effect.owner.token && remaining.allowStaleUnlock === false &&
        isDeepStrictEqual(remaining.onlineDelete, { ...intent, drained: true }), 'drained writer retains exact online DELETE ownership');
    assert.equal(host.active.size, 0, 'host sessions disposed');
    const after = await facts();
    assert.deepEqual({ ...after, runtime: undefined }, { ...opening, runtime: undefined }, 'no business commit');
    assert.deepEqual(after.runtime.filter(([key]) => key !== slot(P, 'main')),
        opening.runtime.filter(([key]) => key !== slot(P, 'main')), 'only the modeled portal MAIN changed');
    assert.notDeepEqual(after.runtime, opening.runtime);
});
