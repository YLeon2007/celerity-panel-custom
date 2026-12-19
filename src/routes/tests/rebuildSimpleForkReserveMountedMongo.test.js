'use strict';

const assert = require('node:assert/strict');
const { createHash, randomUUID } = require('node:crypto');
const { once } = require('node:events');
const { readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const test = require('node:test');
const { createContext, runInContext, runInNewContext } = require('node:vm');
const ejs = require('ejs');
const express = require('express');
const { Types: { ObjectId } } = require('mongoose');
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

const id = n => n.toString(16).padStart(24, '0');
const [P, R1, R2, A, B, ANCHOR, PA, PB] = [1, 2, 3, 4, 5, 10, 11, 12].map(id);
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

// Model only the pinned SSH executor. Production transport factories, stale
// guards, byte codecs and controller handoffs stay in the request path. None
// of the generated host commands is executed by this integration fixture.
function hostFixture(t, { simple, coldPortal, cards, runtime, locks }) {
    const contacts = [], reads = [], attempts = [], effects = [], unexpected = [];
    const allowed = new Set(simple ? [P, R2, A, B] : [P, R2, B]);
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
    const deny = label => { unexpected.push(label); assert.fail(label); };
    t.mock.method(NodeSSH.prototype, 'connect', () => deny('ordinary SSH connector'));
    t.mock.method(NodeSSH.prototype, 'connectDirectOnce', () => deny('DIRECT SSH connector'));
    t.mock.method(NodeSSH.prototype, 'disconnect', function () { active.delete(opened.get(this)); });
    t.mock.method(NodeSSH.prototype, 'connectApplyOnce', async function () {
        const nodeId = String(this.node._id);
        contacts.push(nodeId);
        if (!allowed.has(nodeId)) return deny(`unselected host ${nodeId}`);
        assert.ok(nodeLockVerifier(nodeId)());
        assert.ok(await locks.findOne({ _id: 'apply' }, majority));
        const connection = {};
        active.add(connection);
        opened.set(this, connection);
        const verify = () => active.has(connection);
        return Object.assign(async (command, options, handoff) => {
            assert.ok(verify());
            assert.ok(nodeLockVerifier(nodeId)());
            const machineId = peer(nodeId).machineId;
            if (command === '/usr/bin/head -c 34 /etc/machine-id') return okay(machineId + '\n');
            if (command === '/usr/local/bin/xray version') return okay(`Xray ${nodeId === P && coldPortal ? '26.3.27' : '26.5.9'} (fixture)\n`);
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
                return okay(state(nodeId, profile).bytes.toString('base64') + '\n');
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
                    const portalMode = !coldPortal || (action === 'inspect' && value.endsWith(':hot-portal')) ? 'hot-portal' : 'restart-portal';
                    assert.deepEqual(ids, [ANCHOR, PB, marker.inboundLinkId, marker.outboundLinkId,
                        ...(simple ? [PA, marker.geoOutboundLinkId, A, B, role === 'gateway' ? nodeId : '-'] : []),
                        ...(role === 'portal' && simple ? [portalMode] : []),
                        ...(!simple && role === 'portal' && action !== 'inspect' && direction === 'remove' ? ['live-primary'] : [])]);
                    return direction;
                };
                if (action === 'inspect') {
                    assert.equal(options.stdin, undefined);
                    if (scope !== undefined) checkScope(scope);
                    return okay(coldPortal && scope?.endsWith(':hot-portal') ? 'FAMILY:restart-portal\n' : 'FAMILY:ok\n');
                }
                attempts.push(slot(nodeId, profile));
                const direction = checkScope(scope);
                assert.equal(profile, scopeRole === 'gateway' ? 'bridge' : 'main');
                assert.ok(Buffer.isBuffer(options.stdin));
                assert.equal(Number(action), options.stdin.length);
                assert.equal(after, sha(options.stdin));
                assert.equal(await handoff(), true);
                assert.equal((await locks.findOne({ _id: 'apply' }, majority)).allowStaleUnlock, false);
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
    });
    return { contacts, reads, attempts, effects, unexpected, active, setMarker(value) { marker = value; },
        controller: () => structuredClone(controller) };
}

async function mount(t, models, env, service) {
    const app = express();
    app.set('env', 'production');
    const sanitizer = readFileSync(resolve(root, 'index.js'), 'utf8')
        .split('// Sanitize error details from 500 responses in production\n')[1]?.split('\n\n')[0];
    assert.ok(sanitizer?.startsWith('app.use('));
    runInNewContext(sanitizer, { app, process: { env } });
    const session = { authenticated: true, adminUsername: 'fixture' };
    const csrf = issuePanelCsrfToken({ session });
    app.use(express.json(), (req, _res, next) => {
        req.session = session;
        req.sessionID = req.headers['x-fixture-session'] || 'mounted-reserve-fixture';
        next();
    });
    app.use('/api/cascade', auth, routerForRebuild({ ...models, env, service }));
    const server = app.listen(0, '127.0.0.1');
    t.after(async () => { await new Promise((done, reject) => server.close(error => error ? reject(error) : done())); });
    await once(server, 'listening');
    const base = `http://127.0.0.1:${server.address().port}`;
    return async (path, { method = 'GET', body, operation, sessionId } = {}) => {
        const res = await fetch(base + '/api/cascade' + path, { method,
            headers: { origin: base, 'x-csrf-token': csrf, 'sec-fetch-site': 'same-origin', 'accept-language': 'en',
                ...(body !== undefined && { 'content-type': 'application/json' }),
                ...(operation && { 'x-rebuild-operation-id': operation }),
                ...(sessionId && { 'x-fixture-session': sessionId }) },
            body: body === undefined ? undefined : JSON.stringify(body) });
        const text = await res.text();
        return { status: res.status, body: res.headers.get('content-type')?.includes('application/json') ? JSON.parse(text) : text };
    };
}

async function estate(t, { simple, coldPortal }) {
    assert.deepEqual(Object.keys(require('node:os').networkInterfaces()), ['lo']);
    const mongo = fixture();
    t.after(() => mongo.stop());
    await mongo.start();
    const { CascadeLink: Link, HyNode: Node, RelayL2tpState: State, L2tpUser } = mongo.models;
    const db = mongo.connection.db;
    const cards = [...roles].filter(([nodeId]) => simple || nodeId !== A).map(([nodeId, cascadeRole]) => {
        const n = Number.parseInt(nodeId, 16);
        return { _id: new ObjectId(nodeId), name: `Fixture ${cascadeRole} ${n}`, cascadeRole, type: 'xray', active: true,
            ip: `192.0.2.${n}`, machineId: String(n).repeat(32), sshHostKeySha256: String(n).repeat(64), port: 18000 + n,
            xray: { inboundTag: `client-${n}`, apiPort: 19000 + n, security: 'none', transport: 'tcp' } };
    });
    if (simple) cards[0].xray.extraInbounds = [{ port: 18100, inboundTag: 'portal-extra', security: 'none' }];
    const edge = (linkId, portalNode, bridgeNode, extra) => ({ _id: new ObjectId(linkId), name: `Fixture edge ${linkId}`, active: true,
        portalNode: new ObjectId(portalNode), bridgeNode: new ObjectId(bridgeNode), status: 'deployed', mode: 'reverse',
        tunnelPort: 17000 + Number.parseInt(linkId, 16), tunnelProtocol: 'vless', tunnelSecurity: 'none', tunnelEncryption: 'none',
        tunnelTransport: 'tcp', priority: 10, tunnelUuid: `129a0000-0000-4000-8000-${linkId.slice(-12)}`, ...extra });
    const stock = [edge(ANCHOR, P, R1), edge(PB, R1, B), ...(simple ? [edge(PA, R1, A, {
        geoRouting: { enabled: true, domains: [`full:${probeTargets.geo.host}`], geoip: ['198.51.100.42/32'] },
    })] : [])];
    const env = { NODE_ENV: 'production', C3_REBUILD_ENABLED: 'true', C3_REBUILD_RELAY_RESERVE: '1',
        ENCRYPTION_KEY: 'x'.repeat(32), ...(simple && { C3_REBUILD_SIMPLE_FORK_PROBES: JSON.stringify(probeTargets) }) };
    const composition = { nodes: cards, links: stock, controlPlaneAddresses: cards.map(row => row.ip) };
    const candidates = composeRebuildProfiles(composition);
    const runtime = new Map(candidates.map(({ nodeId, profile, config }) => [slot(nodeId, profile),
        { bytes: Buffer.from(JSON.stringify(config)), generation: '1:2:3' }]));
    const pins = candidates.map(({ nodeId, profile }) => ({ nodeId, profile, sha256: sha(runtime.get(slot(nodeId, profile)).bytes) }));
    const installed = cards.filter(row => String(row._id) !== R2);
    const edges = stock.map(row => ({ ...row, rebuildApplied: { ...appliedLink(row), listener: row.portalNode },
        rebuildApplyEpoch: 'a'.repeat(32), rebuildAppliedMainSha256: runtime.has(slot(String(row.portalNode), 'main')) &&
            sha(runtime.get(slot(String(row.portalNode), 'main')).bytes) }));
    await Node.collection.insertMany(cards, write);
    await Link.collection.insertMany(edges, write);
    const snapshots = db.collection(COLLECTION), locks = db.collection(REBUILD_LOCK_COLLECTION);
    await snapshots.insertOne(createAppliedLinkScopeSnapshot({ nodes: installed, links: edges, composition: { ...composition, nodes: installed },
        observed: pins.filter(row => row.nodeId !== R2), candidates: candidates.filter(row => row.nodeId !== R2) }), write);
    const host = hostFixture(t, { simple, coldPortal, cards, runtime, locks });
    const publications = [];
    t.mock.method(require('../../services/cascadeService'), '_invalidateTopologyCache', () => publications.push('topology'));
    t.mock.method(require('../../services/configGenerator'), 'buildPanelInlineCertificate', () => null);
    const models = { Link, Node, State };
    const service = createRebuildService({ ...models, env, L2tpUser, sync: { async _getUsersForNode() { return []; } },
        cache: { async invalidateAllSubscriptions() { publications.push('subscriptions'); } } });
    const send = await mount(t, models, env, service);
    const normalApply = (expectedPreview, operation, consent) => send('/topology/deploy', { method: 'POST', operation,
        body: { linkId: ANCHOR, expectedPreview, ...(consent !== undefined && { acceptPortalRestart: consent }) } });
    const rows = () => Link.collection.find({}, majority).sort({ _id: 1 }).toArray();
    const snapshot = () => snapshots.find({}, majority).sort({ _id: 1 }).toArray();
    const readback = async () => ({ rows: await rows(), snapshots: await snapshot(),
        cards: await Node.collection.find({}, majority).sort({ _id: 1 }).toArray(),
        states: await State.collection.find({}, majority).toArray(),
        runtime: structuredClone(runtime), controller: host.controller(), publications: publications.slice() });
    return { mongo, env, send, normalApply, rows, snapshot, readback, runtime, host, locks,
        preview: () => send('/rebuild/preview', { method: 'POST', body: { linkId: ANCHOR } }),
        save: nodeId => send(`/rebuild/relay-reserve/${ANCHOR}`, { method: 'PUT', body: { nodeId } }),
        status: (operation, sessionId) => send(`/rebuild/operations/${operation}`, { sessionId }) };
}

const markerIds = marker => Object.fromEntries(Object.entries(marker).map(([key, value]) => [key, String(value)]));
const getAnchor = rows => rows.find(row => String(row._id) === ANCHOR);
const assertReply = (reply, label, status = 200) => assert.equal(reply.status, status, `${label}: ${JSON.stringify(reply.body)}`);
const labels = { timeout: 90_000, skip: !process.env.C3_MONGOD && 'requires owned Mongo in a private loopback namespace' };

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
        questions.push({ title: get('Title').textContent, applyHidden: get('Apply').hidden });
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
        const contacted = f.host.contacts.length, appliedFrom = f.mongo.commands.length;
        const operation = randomUUID();
        const applied = await f.normalApply(previewId, operation, reserveRestart.consentToken);
        assertReply(applied, `${direction} with exact consent`);
        expectContacts(contacted);
        assert.equal(applied.body.allowed, true);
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
