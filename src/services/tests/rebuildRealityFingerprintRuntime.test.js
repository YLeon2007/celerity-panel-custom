'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');

test('subscriber fingerprint checks the effective pool against the portal version', () => {
    const { fingerprintAllowed, fingerprintValues } = require('../rebuildSubscriberFingerprint');
    const effective = fingerprintValues({ fingerprint: 'random', fingerprintPool: ['chrome', 'firefox', 'safari'] });
    assert.deepEqual(effective, ['chrome', 'firefox', 'safari']);
    for (const version of [undefined, '26.11.9', '26.3.27']) assert.equal(fingerprintAllowed(effective, version), true);
    for (const version of [undefined, '26.11.9']) {
        assert.equal(fingerprintAllowed(['chrome', 'random'], version), false);
        assert.equal(fingerprintAllowed(['random'], version), false);
    }
    assert.equal(fingerprintAllowed(['chrome', 'random'], '26.3.27'), true);
    assert.deepEqual(fingerprintValues({ fingerprint: 'random', fingerprintPool: [] }), ['random']);
});
const { createRebuildService } = require('../rebuildService');
const { createTransport } = require('../rebuildTransport');
const { assertRealityFingerprint } = require('../rebuildRealityFingerprint');
const { keyEnvelopeField } = require('../rebuildLinkSnapshot');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const generator = require('../configGenerator');
test.after(() => require.cache[require.resolve('../sshPoolService')]?.exports.closeAll());

const nodes = ['portal', 'relay', 'bridge', 'bridge'].map((cascadeRole, i) => ({
    _id: 'abcd'[i].repeat(24), active: true, cascadeRole, type: 'xray', ip: `192.0.2.${i + 1}`, port: 23000 + i,
    xray: { security: 'none', inboundTag: `client-${i}`, apiPort: 24000 + i },
    // Stored version must not stand in for the checked binary, on any endpoint.
    xrayVersion: '26.3.27',
}));
const [portal, relay, bridge, backup] = nodes.map(node => node._id);
const edge = (n, portalNode, bridgeNode, fields) => ({
    _id: String(n).padStart(24, '0'), active: true, mode: 'reverse', priority: n, portalNode, bridgeNode,
    tunnelPort: 25000 + n, tunnelUuid: `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`, ...fields,
});
const reality = { tunnelSecurity: 'reality', realityPrivateKey: 'fixture-private-key',
    realityPublicKey: 'fixture-public-key', realityShortIds: ['aabbccdd'], realitySni: ['decoy.invalid'] };
const forward = edge(1, portal, bridge, { ...reality, mode: 'forward', realityFingerprint: 'safari' });
const reverse = edge(2, portal, relay, { ...reality, realityFingerprint: 'firefox' });
const encrypted = edge(3, relay, bridge); // would persist a VLESS key on Apply
const removeTarget = edge(4, portal, backup, { tunnelEncryption: 'none' });
const outboundFingerprint = (profiles, nodeId, tag) => profiles.find(p => p.nodeId === nodeId && p.profile === 'main')
    .config.outbounds.find(o => o.tag === tag)?.streamSettings.realitySettings.fingerprint;
const banner = (version, revision = '676eaf6') => `Xray ${version} (Xray, Penetrates Everything.) ${revision} (go1.27.3 linux/amd64)\nA unified platform for anti-censorship.\n`;

const versionsFor = (dialerVersion, listenerVersion) => new Map([[portal, dialerVersion], [bridge, listenerVersion]]);
const unsupported = (endpointRole, endpointId, version, fingerprint, allowed = ['chrome', 'firefox', 'safari']) => ({
    code: 'REBUILD_REALITY_FINGERPRINT_UNSUPPORTED', fingerprintIssue: { endpointRole, endpointId, version, fingerprint, allowed },
});

test('either endpoint at 26.11+ triggers strict REALITY admission, with safe role/version diagnostics', () => {
    for (const version of ['26.11.0', '26.11.9', '26.12.1', '27.0.1']) {
        for (const [value, label] of [['random', 'random'], ['ios', 'ios'], ['edge', 'edge'], ['untrusted <stored> text', 'unknown']]) {
            const link = { ...forward, realityFingerprint: value };
            assert.throws(() => assertRealityFingerprint(link, versionsFor(version, '26.3.27')), unsupported('dialer', portal, version, label));
            assert.throws(() => assertRealityFingerprint(link, versionsFor('26.3.27', version)), unsupported('listener', bridge, version, label));
        }
        for (const value of [undefined, null, '', ' \t', 'chrome', 'firefox', 'safari']) {
            assert.equal(assertRealityFingerprint({ ...forward, realityFingerprint: value }, versionsFor('26.3.27', version)), value?.trim() || 'chrome');
        }
    }
    const legacy = { ...forward, realityFingerprint: 'random' };
    assert.equal(assertRealityFingerprint(legacy, versionsFor('26.10.31', '26.3.27')), 'random');
    for (const value of [undefined, 26.11, '26.11', '26.11.9\n', '26.11.9-custom', 'Xray 26.11.9']) {
        assert.throws(() => assertRealityFingerprint(legacy, versionsFor('26.3.27', value)), { code: 'REBUILD_XRAY_VERSION_UNKNOWN' });
    }
});

function matches(row, filter) {
    return Object.entries(filter).every(([field, condition]) => {
        if (field === '$or') return condition.some(branch => matches(row, branch));
        const value = row[field];
        if (condition && typeof condition === 'object') {
            if (Object.hasOwn(condition, '$in')) return [value].flat().some(entry => condition.$in.includes(entry));
            if (Object.hasOwn(condition, '$ne')) return condition.$ne === null ? value != null : value !== condition.$ne;
            if (Object.hasOwn(condition, '$exists')) return Object.hasOwn(row, field) === condition.$exists;
            assert.fail(`Unsupported fixture filter for ${field}`);
        }
        return value === condition;
    });
}

function fixture(t, reverseFingerprint = 'firefox') {
    t.mock.method(generator, 'buildPanelInlineCertificate', () => null);
    let links = structuredClone([forward, { ...reverse, realityFingerprint: reverseFingerprint }, encrypted, removeTarget]);
    const banners = new Map([[portal, banner('26.3.27')], [relay, banner('26.11.9')],
        [bridge, banner('26.11.9')], [backup, banner('26.3.27')]]);
    const files = new Map(composeRebuildProfiles({ nodes, links: [] }).map(p => [`${p.nodeId}:${p.profile}`, p.config]));
    const probes = [], writes = [], candidates = [];
    const query = read => {
        let session;
        return {
            select() { return this; }, read() { return this; }, readConcern() { return this; }, maxTimeMS() { return this; },
            session(value) { session = value; return this; },
            async lean() { return structuredClone(read(session)); },
        };
    };
    const db = {
        async startSession() {
            let active = false;
            return {
                startTransaction() { this.draft = structuredClone(links); active = true; writes.push('begin'); },
                inTransaction() { return active; },
                async abortTransaction() { active = false; writes.push('abort'); },
                async endSession() { assert.equal(active, false); },
                transaction: { transition(state) { assert.equal(state, 'TRANSACTION_COMMITTED'); active = false; } },
            };
        },
        getClient: () => ({ db: name => ({ async command(command, { session }) {
            assert.equal(name, 'admin');
            assert.equal(command.commitTransaction, 1);
            assert.equal(command.writeConcern.w, 'majority');
            assert.ok(session.inTransaction());
            links = session.draft;
            writes.push('commit');
            return { ok: 1 };
        } }) }),
    };
    const service = createRebuildService({
        Node: { db, find: filter => query(() => nodes.filter(node => matches(node, filter))) },
        State: { db, find: () => query(() => []) }, sync: { _getUsersForNode: async () => [] },
        Link: {
            db, find: filter => query(session => (session ? session.draft : links).filter(link => matches(link, filter))),
            async updateOne(filter, { $set }, { session }) {
                assert.ok(session.inTransaction());
                assert.ok(!Object.hasOwn($set, 'rebuildDelete'));
                const row = session.draft.find(link => matches(link, filter));
                assert.ok(row);
                writes.push(Object.hasOwn($set, keyEnvelopeField) ? 'persist-keys' : 'publish');
                Object.assign(row, $set);
                return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
            },
            async deleteMany(filter, { session }) {
                assert.ok(session.inTransaction());
                assert.deepEqual(Object.keys(filter), ['_id']);
                writes.push('delete');
                const before = session.draft.length;
                session.draft = session.draft.filter(link => !matches(link, filter));
                return { acknowledged: true, deletedCount: before - session.draft.length };
            },
        },
        env: { C3_REBUILD_ENABLED: 'true', ENCRYPTION_KEY: process.env.ENCRYPTION_KEY },
        locks: { run: fn => fn(async () => {}, () => writes.push('retain')) }, assertNoRelayAccountIntent: async () => {},
        cache: { invalidateAllSubscriptions: async () => { writes.push('invalidate'); } },
        compose(input) { const profiles = composeRebuildProfiles(input); candidates.push(profiles); return profiles; },
        connect: node => ({ ...createTransport(node, class {
            async connect() {}
            disconnect() {}
            async exec(command, options) {
                assert.equal(command, '/usr/local/bin/xray version');
                assert.equal(options.stdin, undefined);
                probes.push(node._id);
                return { code: 0, stdout: banners.get(node._id) };
            }
        }),
        read: async name => structuredClone(files.get(`${node._id}:${name}`)),
        checkActivation: async ({ readOnly }) => { if (!readOnly) writes.push('check-activation'); },
        prepareActivation: async () => { writes.push('prepare-activation'); },
        stagePair: async () => { writes.push('stage'); },
        putPair: async pair => {
            writes.push('put');
            for (const p of pair) files.set(`${p.nodeId}:${p.profile}`, structuredClone(p.config));
        } }),
    });
    return { service, banners, get links() { return links; }, files, probes, writes, candidates };
}

test('Preview and Apply bind REALITY dialer AND listener identities, including same-triplet listener build drift', async t => {
    const f = fixture(t);
    // Remove the fourth edge through the exact-removal path while both REALITY dialers remain desired.
    const req = { linkId: removeTarget._id, remove: true };
    const { previewId, allowed, removal } = await f.service.execute({ ...req, preview: true });
    assert.equal(allowed, true);
    assert.equal(removal, true);
    const [first] = f.candidates;
    assert.equal(outboundFingerprint(first, portal, 'fwd-00000001'), 'safari');
    assert.equal(outboundFingerprint(first, relay, 'rebuild-rp-dial-00000002'), 'firefox');
    for (const [endpoint, changed] of [[bridge, banner('26.11.9', 'ffffffa')], [bridge, banner('27.0.0')], [relay, banner('26.11.10')], [portal, banner('26.3.28')]]) {
        const original = f.banners.get(endpoint);
        f.banners.set(endpoint, changed);
        await assert.rejects(f.service.execute({ ...req, preview: false, expectedPreview: previewId }), { code: 'REBUILD_PREVIEW_CHANGED' });
        f.banners.set(endpoint, original);
        assert.deepEqual(f.candidates.at(-1), first);
        assert.deepEqual(f.writes, []);
    }
    assert.equal(f.candidates.length, 5);
    assert.deepEqual(f.probes, Array.from({ length: 5 }, () => [portal, relay, bridge, backup]).flat());
});

test('incompatible or unknown desired sibling endpoint refuses before composition or any effects', async t => {
    const f = fixture(t, 'random');
    const req = { linkId: forward._id }; // Anchor itself is compatible; the reverse sibling is not.
    await assert.rejects(f.service.execute({ ...req, preview: true }), unsupported('dialer', relay, '26.11.9', 'random'));
    f.banners.set(relay, banner('26.3.27'));
    const ticket = await f.service.execute({ ...req, preview: true });
    assert.equal(ticket.allowed, true);
    f.banners.set(portal, banner('27.0.1'));
    await assert.rejects(f.service.execute({ ...req, expectedPreview: ticket.previewId }), unsupported('listener', portal, '27.0.1', 'random'));
    f.banners.set(portal, 'unrecognizable banner');
    for (const options of [{ preview: true }, { expectedPreview: ticket.previewId }]) {
        await assert.rejects(f.service.execute({ ...req, ...options }), { code: 'REBUILD_XRAY_VERSION_UNKNOWN' });
    }
    assert.equal(f.candidates.length, 1);
    assert.deepEqual(f.writes, []);
});

test('an incompatible removed link does not block Preview or removal of that link', async t => {
    const f = fixture(t, 'random');
    const req = { linkId: reverse._id, remove: true };
    const { allowed, previewId, removal } = await f.service.execute({ ...req, preview: true });
    assert.equal(allowed, true);
    assert.equal(removal, true);
    assert.deepEqual(f.writes, []);
    // Relay is no longer a REALITY participant: a compatible core change there
    // must not stale the confirmation for the remaining REALITY endpoints.
    f.banners.set(relay, banner('26.11.10'));
    const applied = await f.service.execute({ ...req, preview: false, expectedPreview: previewId });
    assert.equal(applied.allowed, true);
    assert.equal(applied.removal, true);
    assert.deepEqual(f.links.map(link => link._id), [forward._id, encrypted._id, removeTarget._id]);
    assert.ok(f.links.find(link => link._id === encrypted._id)[keyEnvelopeField]);
    assert.deepEqual(f.writes, [
        ...nodes.map(() => 'stage'), ...nodes.map(() => 'prepare-activation'), ...nodes.map(() => 'put'),
        'begin', 'persist-keys', 'publish', 'publish', 'publish', 'delete', 'commit', 'invalidate',
    ]);
    assert.equal(outboundFingerprint(f.candidates.at(-1), portal, 'fwd-00000001'), 'safari');
    assert.equal(outboundFingerprint(f.candidates.at(-1), relay, 'rebuild-rp-dial-00000002'), undefined);
});

test('draft HTTP probes a pinned relay in either role under lock, reports the real endpoint and refuses before persistence', async t => {
    const express = require('express');
    const { routerForRebuild } = require('../../routes/cascadeRebuild');
    const Link = require('../../models/cascadeLinkModel');
    const { bindProfileWire, pin } = require('./helpers/rebuildBoundProfileWire');
    const source = '1'.repeat(24), target = '2'.repeat(24), machineId = 'e'.repeat(32);
    const relayNodes = [source, target].map((_id, i) => ({ _id, active: true, type: 'xray', cascadeRole: 'relay',
        ip: `192.0.2.${i + 1}`, xrayVersion: '26.3.27', ssh: { port: 22, username: 'root', password: 'offline-fixture-auth' } }));
    const probes = [], saved = [];
    let held = false;
    const query = rows => ({ select() { return this; }, sort() { return this; }, read() { return this; }, readConcern() { return this; },
        maxTimeMS() { return this; }, limit() { return this; }, lean: async () => structuredClone(rows) });
    const Node = { find(filter) {
        assert.ok(held);
        if (filter._id) return query(relayNodes.filter(n => filter._id.$in.includes(n._id)));
        assert.deepEqual(filter, { 'xray.extraInbounds.relayExitNodeId': { $ne: null } });
        return query(relayNodes.filter(n => n.xray?.extraInbounds?.some(extra => extra.relayExitNodeId != null)));
    } };
    const State = { find: () => query([]) };
    let priorityReads = 0, reserveReads = 0;
    const siblings = t.mock.method(Link, 'find', filter => {
        assert.ok(held, 'ownership and priority reads must hold the draft lock');
        if (filter.$or) {
            assert.deepEqual(filter, { $or: [
                { active: true }, { rebuildDelete: true }, { lifecycle: { $ne: null } },
                { rebuildRelayReserveFor: { $exists: true } }, { rebuildRelayReserve: { $ne: null } },
                { rebuildAppliedRelayReserve: { $ne: null } },
            ] });
            reserveReads++;
        } else {
            assert.deepEqual(filter, { portalNode: source, active: true, rebuildDelete: { $ne: true },
                lifecycle: null, 'geoRouting.enabled': { $ne: true } });
            priorityReads++;
        }
        return query([]);
    });
    t.mock.method(Link.prototype, 'save', async function () { saved.push(this.realityFingerprint); });
    const service = createRebuildService({ Node, State, Link, assertNoRelayAccountIntent: async () => {},
        env: { C3_REBUILD_ENABLED: 'true', C3_REBUILD_L2TP_INSTALL_ENABLED: 'true', C3_REBUILD_L2TP_RELAY_ID: target,
            C3_REBUILD_L2TP_RELAY_MACHINE_ID: machineId, C3_REBUILD_L2TP_SSH_SHA256: pin },
        locks: { async run(fn) { held = true; try { return await fn(async () => assert.ok(held)); } finally { held = false; } } },
        connect(node) {
            assert.equal(node._id, source, 'the pinned relay must not use the ordinary connector');
            return createTransport(node, class {
                async connect() {}
                disconnect() {}
                async exec(command) {
                    assert.equal(command, '/usr/local/bin/xray version');
                    assert.ok(held);
                    probes.push(source);
                    return { code: 0, stdout: banner('26.3.27') };
                }
            });
        },
    });
    bindProfileWire(t.mock.method.bind(t.mock), relayNodes[1].ip, machineId, () => ({
        async requireSupportedCore() { assert.ok(held); probes.push(target); return '27.0.1'; },
        async close() {},
    }));
    const admin = require('./helpers/panelAdminFixture').panelAdminFixture('fixture-admin');
    admin.mockLookup(t);
    const app = express(), csrf = 'fixture-csrf';
    const session = { ...admin.session, panelCsrfToken: csrf };
    app.use(express.json(), (req, _res, next) => { Object.assign(req, { session, sessionID: 'fixture-session' }); next(); });
    app.use(routerForRebuild({ service, Link, Node }));
    const server = await new Promise(resolve => { const handle = app.listen(0, '127.0.0.1', () => resolve(handle)); });
    t.after(() => new Promise(resolve => server.close(resolve)));
    const post = async (realityFingerprint, mode) => {
        const response = await fetch(`http://127.0.0.1:${server.address().port}/links`, {
            method: 'POST', headers: { 'content-type': 'application/json', 'x-csrf-token': csrf },
            body: JSON.stringify({ name: 'mixed fixture', portalNodeId: source, bridgeNodeId: target, mode, tunnelPort: 24443,
                realityPrivateKey: 'A'.repeat(43), realityPublicKey: 'B'.repeat(43), realityFingerprint, autoDeploy: false }),
        });
        return { status: response.status, body: await response.json() };
    };
    for (const [mode, endpointRole] of [['forward', 'listener'], ['reverse', 'dialer']]) {
        const { code, fingerprintIssue } = unsupported(endpointRole, target, '27.0.1', 'safari', ['chrome', 'firefox']);
        assert.deepEqual(await post('safari', mode), { status: 409, body: { error: { code }, fingerprintIssue } });
        assert.deepEqual(saved, []);
    }
    const { code, fingerprintIssue } = unsupported('listener', target, '27.0.1', 'unknown', ['chrome', 'firefox']);
    assert.deepEqual(await post('fixture <private>', 'forward'), { status: 409, body: { error: { code }, fingerprintIssue } });
    assert.deepEqual(saved, []);
    const { status, body } = await post('firefox', 'forward');
    assert.equal(status, 200, JSON.stringify(body));
    assert.equal(body.desiredSaved, true);
    assert.equal(siblings.mock.callCount(), 8);
    assert.equal(reserveReads, 4);
    assert.equal(priorityReads, 4);
    assert.deepEqual(saved, ['firefox']);
    assert.deepEqual(probes, [source, target, target, source, source, target, source, target]);
});

test('unknown versions keep a newly requested legacy choice in draft with a safe initial publication', () => {
    const { fingerprintValues, stageSubscriberFingerprints } = require('../rebuildSubscriberFingerprint');
    const portal = { type: 'xray', cascadeRole: 'portal', ip: '192.0.2.4' };
    const proposal = { security: 'reality', fingerprint: 'random', extraInbounds: [
        { id: 'extra', inboundTag: 'extra-tag', security: 'reality', fingerprint: 'android' },
        { id: 'tls', inboundTag: 'tls-tag', security: 'tls' },
    ] };
    const next = structuredClone(proposal);
    const pending = stageSubscriberFingerprints({ profile: portal, next, patch: proposal });
    assert.deepEqual(fingerprintValues(next), ['chrome', 'firefox', 'safari']);
    assert.deepEqual(fingerprintValues(next.extraInbounds[0]), ['chrome', 'firefox', 'safari']);
    assert.deepEqual(pending.map(row => row.choice.fingerprint), ['random', 'android']);
    assert.equal(next.extraInbounds[1].fingerprintPool, undefined);
    const old = structuredClone(proposal);
    assert.equal(stageSubscriberFingerprints({ profile: portal, next: old, patch: proposal, version: '26.3.27' }), undefined);
    assert.equal(old.fingerprint, 'random');
    assert.equal(old.extraInbounds[0].fingerprint, 'android');
});

test('portal card fingerprint overlay leaves TLS extras on the ordinary form path', () => {
    const { subscriberFingerprintFormView } = require('../rebuildSubscriberFingerprint');
    const ip = '192.0.2.4';
    const card = { type: 'xray', cascadeRole: 'portal', ip, active: true,
        xray: { extraInbounds: [
            { id: 'tls', inboundTag: 'tls-extra', security: 'tls', port: 4431, fingerprint: 'firefox' },
            { id: 'reality', inboundTag: 'reality-extra', security: 'reality', port: 4432, fingerprint: 'firefox' },
        ] },
        rebuildAppliedExtraInbounds: { v: 1, ip, extras: [
            { tag: 'tls-extra', client: { security: 'tls', port: 4431, fingerprint: 'chrome' },
                endpoint: { ip }, inboundSha256: 'a'.repeat(64) },
            { tag: 'reality-extra', client: { security: 'reality', port: 4432, fingerprint: 'random' },
                endpoint: { ip }, inboundSha256: 'b'.repeat(64) },
        ] },
    };
    const view = subscriberFingerprintFormView(card);
    assert.equal(view.extras[0], undefined, 'form reads the TLS fingerprint directly from the card');
    assert.equal(view.extras[1].fingerprint, 'random');
    assert.equal(view.extras[1].warnsRandom, true);
});

test('Preview warns about a random fingerprint on a new REALITY extra without starting a separate consent', () => {
    const { planSubscriberFingerprints } = require('../rebuildSubscriberFingerprint');
    const tag = 'extra', port = 8443;
    const inbound = { id: 'new', inboundTag: tag, port, fingerprint: 'random' };
    const card = { type: 'xray', cascadeRole: 'portal', active: true, xray: { extraInbounds: [inbound] } };
    const observed = { inbounds: [] };
    const candidate = { inbounds: [{ tag, protocol: 'vless', port, streamSettings: { security: 'reality' } }] };
    const legacy = planSubscriberFingerprints(card, observed, candidate, '26.3.27');
    assert.equal(legacy.version, '26.3.27');
    assert.deepEqual(legacy.warnings, [{ tag, port }]);
    assert.deepEqual(legacy.changes, []);
    inbound.fingerprintPool = ['chrome', 'firefox', 'safari'];
    assert.deepEqual(planSubscriberFingerprints(card, observed, candidate, '26.11.9').warnings, []);
    card.rebuildSubscriberFingerprintDraft = [{ id: 'new', tag, choice: { fingerprint: 'random', fingerprintPool: [] } }];
    const pending = planSubscriberFingerprints(card, observed, candidate, '26.11.9');
    assert.deepEqual(pending.warnings, [{ tag, port }]);
    assert.deepEqual(pending.applied, []);
});
