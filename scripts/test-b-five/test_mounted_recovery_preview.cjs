'use strict';

// Preview only; never load the VM launcher or send Apply. Use the existing
// installed-edit Mongo fixture in a fresh netns, with HTTP on a private socket.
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

function hostModel(t, cards, runtime, binding, installation, locks) {
    const NodeSSH = require('../../src/services/nodeSSH');
    const { nodeLockVerifier } = require('../../src/services/rebuildLocks');
    const { rebuildApplyMachineGuard } = require('../../src/services/tests/helpers/rebuildApplyMachineGuard');
    const { unframeDirectStdin } = require('../../src/services/tests/helpers/unframeDirectStdin');
    const opened = new WeakMap(), active = new Set(), reads = new Set(), direct = [], rejected = [], contacts = new Set();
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
            const { command, accepts } = mode === 'direct' ? rebuildApplyMachineGuard(wire) : { command: wire };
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
            if (command.startsWith('/usr/bin/timeout -k 4s 125s ') && mode === 'direct') {
                const request = JSON.parse(unframeDirectStdin(command, options.stdin));
                if (request.action !== 'check-apply-network') return deny('non-read DIRECT frame');
                const { action, machineId, backupId, network } = request;
                assert.ok(machineId === binding.machineId && backupId === installation.backupId);
                const { clientCidr, tproxyPort, fwmark, routeTable } = installation;
                assert.deepEqual(network, { clientCidr, tproxyPort, fwmark, routeTable });
                assert.deepEqual(Object.keys(request).sort(), ['action', 'backupId', 'machineId', 'network']);
                direct.push(action);
                return good(line({ ok: true, backupId, proof: sha('modeled settled DIRECT network') }));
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
    return { active, reads, direct, rejected, contacts };
}

async function mount(t, models, service, env, session, safeErrors) {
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
    const editOp = randomUUID(), previewOp = randomUUID();
    const journalPath = id => `/api/cascade/rebuild/operations/${id}/journal`;
    app.use(express.json(), (req, res, next) => {
        // No Apply endpoint or other writer is reachable, even on failure.
        if ((stage === 0 && req.method === 'PUT' && req.path === target) ||
            (stage === 1 && req.method === 'POST' && req.path === preview)) {
            stage++;
        } else if (req.method === 'GET' && (stage >= 1 && req.path === journalPath(editOp) ||
                   stage === 2 && req.path === journalPath(previewOp))) {
            // Only the two admitted operation IDs may be observed.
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
    return { edit: body => send('PUT', target, body, editOp), preview: () => send('POST', preview, { linkId: RA }, previewOp),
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

test('stock recovery Geo edit previews ordinary Apply with installed L2TP on P→R1→{A,B}', { timeout: 45_000 }, async t => {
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
    const host = hostModel(t, cards, runtime, binding, installed, locks);
    const service = createRebuildService({ ...models, env, L2tpUser, grantDb: mongo.connection });
    const panel = await mount(t, models, service, env, session, safeErrors);
    const rawPin = value => sha(BSON.serialize({ value }));
    const read = collection => collection.find({}, majority).sort({ _id: 1 }).toArray();
    const facts = async () => ({ links: (await readLinks()).map(rawPin), nodes: (await read(Node.collection)).map(rawPin),
        subscribers: (await read(User.collection)).map(rawPin), installations: (await read(State.collection)).map(rawPin),
        grants: (await read(grants)).map(rawPin), snapshots: (await read(snapshots)).map(rawPin),
        runtime: [...runtime.entries()].map(([key, bytes]) => [key, sha(bytes)]) });
    const opening = await facts();
    assert.equal(opening.links.length, 3);
    assert.equal(opening.snapshots.length, 1);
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
    assert.deepEqual(host.reads, new Set(runtime.keys()));
    assert.deepEqual(host.direct, ['check-apply-network']);
    await panel.previewJournal();
});
