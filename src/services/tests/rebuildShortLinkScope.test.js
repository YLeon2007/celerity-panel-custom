'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { mongo: { BSON } } = require('mongoose');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { appliedLink } = require('../rebuildAppliedLink');
const { createAppliedLinkScopeSnapshot, createLinkScopeSnapshotStore, priorLinkScopeComposition, planShortLinkScope,
    linkScopeCompositionHints, COLLECTION } = require('../rebuildShortLinkScope');

const id = n => n.toString(16).padStart(24, '0');
const uuid = n => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const sha = config => createHash('sha256').update(JSON.stringify(config)).digest('hex');
const key = ({ nodeId, profile }) => `${nodeId}:${profile}`;
const portal = id(1), relay = id(2), selectedExit = id(3), pppExit = id(4);
const selected = id(101);
const refusal = { code: 'REBUILD_SHORT_LINK_SCOPE_UNPROVED' };

function fixture(edit = { realityFingerprint: 'firefox' }, initial = {}) {
    const card = (n, cascadeRole) => ({ _id: id(n), active: true, type: 'xray', cascadeRole,
        ip: `192.0.2.${n}`, ipv6: `2001:db8::${n}`, port: 24000 + n,
        machineId: String(n).repeat(32), sshHostKeySha256: String(n).repeat(64),
        xray: { inboundTag: `subscriber-${n}`, transport: 'tcp', security: 'none', apiPort: 23000 + n } });
    const nodes = [card(1, 'portal'), card(2, 'relay'), card(3, 'bridge'), card(4, 'bridge')];
    const edge = (n, source, target, extra = {}) => ({ _id: id(n), active: true, status: 'online', mode: 'reverse',
        portalNode: source, bridgeNode: target, tunnelPort: 13000 + n, tunnelUuid: uuid(n), tunnelEncryption: 'none', ...extra });
    const anchor = edge(101, portal, selectedExit, { ipVersion: 4, tunnelSecurity: 'reality', realityFingerprint: 'chrome',
        realityDest: 'old.example.invalid:443', realitySni: ['old.example.invalid'], realityShortIds: ['12ab'],
        realityPublicKey: 'synthetic-public-key', realityPrivateKey: 'synthetic-private-key', __v: 0, ...initial });
    for (const field of Object.keys(initial)) if (initial[field] === undefined) delete anchor[field];
    const pppIngress = edge(102, portal, relay, { priority: 50, geoRouting: { enabled: true, domains: ['domain:geo.invalid'] } });
    const pppEgress = edge(103, relay, pppExit);
    const previous = { nodes, links: [anchor, pppIngress, pppEgress],
        dialerVersions: new Map([[portal, '26.11.9'], [selectedExit, '26.11.9']]),
        usersByNode: { [portal]: [{ userId: 'fixture-only', xrayUuid: uuid(1) }] },
        controlPlaneAddresses: nodes.map(row => row.ip),
        followRelayStates: [{ node: relay, status: 'installed', desiredState: 'installed', routingMode: 'follow-relay',
            routingVersion: 1, secretRevision: 1, tproxyPort: 39000, clientCidr: '10.14.0.0/24', fwmark: 11, routeTable: 111 }] };
    const before = composeRebuildProfiles(previous);
    const links = previous.links.map((link, i) => ({ ...link, rebuildApplied: appliedLink(link),
        rebuildApplyEpoch: String(i + 1).repeat(32),
        rebuildAppliedMainSha256: sha(before.find(row => key(row) === `${link.portalNode}:main`).config) }));
    const observed = before.map(row => ({ nodeId: row.nodeId, profile: row.profile, sha256: sha(row.config) }));
    const snapshot = createAppliedLinkScopeSnapshot({ nodes, links, observed, composition: previous });
    const desiredRows = [{ ...links[0], ...edit, __v: 1, status: 'pending', rebuildDesiredEdited: true }, ...links.slice(1)];
    const prepare = ({ rebuildApplied, rebuildAppliedExit, ...row }) => row;
    previous.links = links.map(prepare);
    const current = { ...previous, links: desiredRows.map(prepare) };
    const after = composeRebuildProfiles(current);
    const input = { linkId: selected, nodes, links: desiredRows, previous, current, before, after, snapshot };
    return { input, observed, settledLinks: links };
}

function find(rows, nodeId, profile) {
    return rows.find(row => row.nodeId === nodeId && row.profile === profile).config;
}

test('fingerprint-only plans the terminal BRIDGE and retains every sibling profile byte', () => {
    const { input } = fixture();
    const plan = planShortLinkScope(input);
    assert.deepEqual(plan.nodeIds, [selectedExit]);
    assert.deepEqual(plan.changedProfiles, [{ nodeId: selectedExit, profile: 'bridge' }]);
    for (const row of input.before) {
        if (key(row) === `${selectedExit}:bridge`) continue;
        assert.equal(JSON.stringify(row.config), JSON.stringify(find(input.after, row.nodeId, row.profile)));
    }
    const ppp = find(input.before, relay, 'main');
    assert.ok(ppp.inbounds.some(row => row.tag.startsWith('relay-l2tp-')));
    assert.equal(JSON.stringify(ppp), JSON.stringify(find(input.after, relay, 'main')));
    assert.match(plan.binding, /^[a-f0-9]{64}$/);
});

test('SNI and family changes include only the owning MAIN and BRIDGE and preserve the shared portal sibling', () => {
    const edits = [{ realitySni: ['new.example.invalid'] }, { ipVersion: 6 }];
    for (const edit of edits) {
        const { input } = fixture(edit);
        const plan = planShortLinkScope(input);
        assert.deepEqual(plan.nodeIds, [portal, selectedExit]);
        assert.deepEqual(plan.changedProfiles, [{ nodeId: portal, profile: 'main' }, { nodeId: selectedExit, profile: 'bridge' }]);
        const siblingTag = `rebuild-rp-conn-${id(102).slice(-8)}`;
        const sibling = rows => find(rows, portal, 'main').inbounds.find(i => i.tag === siblingTag);
        assert.ok(sibling(input.before));
        assert.equal(JSON.stringify(sibling(input.before)), JSON.stringify(sibling(input.after)));
        assert.equal(JSON.stringify(find(input.before, portal, 'main').routing), JSON.stringify(find(input.after, portal, 'main').routing));
        for (const nodeId of [relay, pppExit]) for (const profile of ['main', 'bridge']) {
            assert.equal(JSON.stringify(find(input.before, nodeId, profile)), JSON.stringify(find(input.after, nodeId, profile)));
        }
    }
});

test('legacy source MAIN pins cannot stand in for any missing or stale applied snapshot image', () => {
    const { input, observed, settledLinks } = fixture();
    assert.throws(() => planShortLinkScope({ ...input, snapshot: undefined }), refusal);
    const snapshot = structuredClone(input.snapshot);
    snapshot.profiles.pop();
    assert.throws(() => planShortLinkScope({ ...input, snapshot }), refusal);
    assert.throws(() => createAppliedLinkScopeSnapshot({ ...input, observed: observed.filter(row => row.profile === 'main') }), refusal);
    const wrong = observed.map(row => key(row) === `${selectedExit}:bridge`
        ? { ...row, sha256: sha(find(input.after, selectedExit, 'bridge')) } : row);
    const differentSnapshot = createAppliedLinkScopeSnapshot({ ...input, links: settledLinks, observed: wrong });
    assert.throws(() => planShortLinkScope({ ...input, snapshot: differentSnapshot }), refusal);
});

test('snapshot supplies only the relay settings used by the compiler and pins its output', () => {
    const { input, observed, settledLinks } = fixture();
    const { previous, nodes } = input;
    previous.followRelayStates[0].rebuildInstallToken = 'fixture-only-install-token';
    const snapshot = createAppliedLinkScopeSnapshot({ nodes, links: settledLinks, observed, composition: previous });
    const { followRelayStates } = linkScopeCompositionHints(snapshot);
    assert.deepEqual(followRelayStates, [{ node: relay, status: 'installed', desiredState: 'installed',
        routingMode: 'follow-relay', routingVersion: 1, tproxyPort: 39000, secretRevision: 1,
        routeGroup: null, activePathKey: null }]);
    assert.deepEqual(composeRebuildProfiles({ ...previous, followRelayStates }), input.before);
    const drifted = { ...snapshot, followRelayStates: [{ ...followRelayStates[0], tproxyPort: 39001 }] };
    assert.throws(() => planShortLinkScope({ ...input, snapshot: drifted }), refusal);
});

test('rejects unrelated bytes or business drift including a second draft, peer epoch and physical alias', () => {
    for (const drift of [
        ({ after }) => { find(after, relay, 'main').routing.rules.reverse(); },
        ({ after }) => { find(after, portal, 'main').inbounds.find(row => row.tag === `rebuild-rp-conn-${id(102).slice(-8)}`).port++; },
        ({ links }) => { links[1].rebuildDesiredEdited = true; },
        ({ links }) => { links[1].rebuildApplyEpoch = 'a'.repeat(32); },
        ({ links }) => { links[0].rebuildApplied.port++; },
        ({ links }) => { links[1].tunnelPort++; },
        ({ nodes }) => { nodes[2].machineId = nodes[1].machineId; },
    ]) {
        const { input } = fixture();
        drift(input);
        assert.throws(() => planShortLinkScope(input), refusal);
    }
});

test('retained options recompose the predecessor without copying credentials', () => {
    const { input } = fixture({ ipVersion: 6, realityFingerprint: 'firefox' });
    const saved = BSON.serialize(input.snapshot);
    assert.equal(saved.includes(Buffer.from('synthetic-private-key')), false);
    const snapshot = BSON.deserialize(saved);
    const previous = priorLinkScopeComposition({ ...input, snapshot, composition: input.current });
    assert.deepEqual(composeRebuildProfiles(previous), input.before);
    const row = previous.links.find(row => row._id === selected);
    assert.equal(row.ipVersion, 4);
    assert.equal(row.realityFingerprint, 'chrome');
    assert.deepEqual(row.realitySni, ['old.example.invalid']);
    assert.ok(!Object.hasOwn(row, 'tunnelTransport'));
});

test('stock IPv4 omission matches the complete prior snapshot for a plaintext family edit', () => {
    const { input } = fixture({ ipVersion: 6 }, { ipVersion: undefined, tunnelSecurity: 'none' });
    const previous = priorLinkScopeComposition({ ...input, composition: input.current });
    assert.ok(!Object.hasOwn(previous.links[0], 'ipVersion'));
    const before = composeRebuildProfiles(previous);
    assert.deepEqual(before, input.before);
    assert.deepEqual(planShortLinkScope({ ...input, previous, before }).nodeIds, [portal, selectedExit]);
});

test('stock L2TP Install MAIN is a byte-pinned predecessor only on an unchanged sibling', () => {
    const { input, observed, settledLinks } = fixture({ ipVersion: 6 });
    const { nodes, previous, before } = input;
    const pristine = composeRebuildProfiles({ ...previous, followRelayStates: [] });
    const oldMain = find(pristine, relay, 'main');
    const oldBridge = find(pristine, relay, 'bridge');
    const digest = bytes => createHash('sha256').update(bytes).digest('hex');
    const { compileRebuildGraph } = require('../../modules/relay-l2tp/domain/rebuildTopologyCompiler');
    const { composeRebuildRelayPair } = require('../rebuildRelayInstallSteps');
    const { main, bridge } = composeRebuildRelayPair({ main: JSON.stringify(oldMain), bridge: JSON.stringify(oldBridge) }, {
        nodeId: relay, tproxyPort: previous.followRelayStates[0].tproxyPort,
        carryDomain: compileRebuildGraph(previous).byNodeId.get(relay).carryDomain,
        controlPlaneAddresses: [...previous.controlPlaneAddresses].sort(),
        mainSha256: sha(oldMain), bridgeSha256: sha(oldBridge),
    });
    assert.equal(bridge, undefined);
    assert.equal(main, JSON.stringify(find(before, relay, 'main')) + '\n');
    const oldPin = row => row.portalNode === relay ? { ...row, rebuildAppliedMainSha256: sha(oldMain) } : row;
    const links = settledLinks.map(oldPin);
    const rawPins = observed.map(row => key(row) === `${relay}:main` ? { ...row, sha256: digest(main) } : row);
    const snapshot = createAppliedLinkScopeSnapshot({ nodes, links, observed: rawPins, composition: previous, candidates: before });
    assert.equal(snapshot.profiles.find(row => key(row) === `${relay}:main`).installBaseMainSha256, sha(oldMain));
    const planInput = { ...input, snapshot, links: input.links.map(oldPin),
        previous: { ...previous, links: previous.links.map(oldPin) },
        current: { ...input.current, links: input.current.links.map(oldPin) } };
    const plan = planShortLinkScope(planInput);
    assert.deepEqual(plan.nodeIds, [portal, selectedExit]);
    assert.equal(plan.retainedRawProfiles[`${relay}:main`], digest(main));
    const wrongPins = rawPins.map(row => key(row) === `${relay}:main` ? { ...row, sha256: digest(main + '\n') } : row);
    assert.throws(() => createAppliedLinkScopeSnapshot({ nodes, links, observed: wrongPins, composition: previous, candidates: before }), refusal);
    assert.throws(() => createAppliedLinkScopeSnapshot({ nodes, links, observed: wrongPins, composition: previous,
        candidates: before, diagnoseMismatch: true }), { code: 'REBUILD_APPLIED_SNAPSHOT_PROFILE_MISMATCH' });
    const forgedBase = links.map(row => row.portalNode === relay ? { ...row, rebuildAppliedMainSha256: 'e'.repeat(64) } : row);
    assert.throws(() => createAppliedLinkScopeSnapshot({ nodes, links: forgedBase, observed: rawPins, composition: previous, candidates: before }), refusal);
    const after = structuredClone(input.after);
    find(after, relay, 'main').routing.rules.reverse();
    assert.throws(() => planShortLinkScope({ ...planInput, after }), refusal);
});

test('snapshot store uses primary majority reads and writes inside the owning transaction', async () => {
    const { input, observed, settledLinks } = fixture();
    let stored = null, reads = 0, writes = 0;
    const client = {};
    const session = { client, inTransaction: () => true };
    const collection = {
        async findOne(filter, options) {
            reads++;
            assert.deepEqual(filter, { _id: selected });
            if (!options.session) {
                assert.equal(options.readPreference, 'primary');
                assert.deepEqual(options.readConcern, { level: 'majority' });
            } else assert.equal(options.session, session);
            return stored && structuredClone(stored);
        },
        async replaceOne(filter, snapshot, options) {
            writes++;
            assert.deepEqual(filter, { _id: selected });
            assert.equal(options.session, session);
            assert.equal(options.upsert, true);
            stored = BSON.deserialize(BSON.serialize(snapshot));
            return { acknowledged: true, matchedCount: 0, upsertedCount: 1, upsertedId: selected };
        },
    };
    const store = createLinkScopeSnapshotStore({ Link: { db: { getClient: () => client, collection: () => collection } } });
    assert.equal(await store.read(input), null);
    stored = undefined;
    await assert.rejects(store.read(input), refusal);
    stored = null;
    await assert.rejects(store.stage({ ...input, links: settledLinks, observed, composition: input.previous }), refusal);
    assert.equal(writes, 0);
    const { generation, ...staged } = await store.stage({ ...input, links: settledLinks, observed, composition: input.previous, session });
    assert.match(generation, /^[a-f0-9]{32}$/);
    assert.deepEqual(staged, input.snapshot);
    assert.deepEqual(await store.read(input), { ...input.snapshot, generation });
    assert.equal(writes, 1);
    const args = { ...input, links: settledLinks, observed, composition: input.previous, session };
    assert.deepEqual(await store.stage(args), { ...input.snapshot, generation });
    assert.equal(writes, 1, 'an unchanged capture must not change the snapshot generation');
    const versions = new Map(input.snapshot.versions);
    stored.coreIdentities = input.snapshot.nodes.map(([id]) => [id, { version: versions.get(id) ?? '26.5.9', digest: 'b'.repeat(64) }]);
    const attested = structuredClone(stored);
    assert.deepEqual(await store.stage(args), attested);
    assert.equal(writes, 1, 'an unchanged capture must preserve the reattested core identities');
    assert.equal(reads, 9);
});

test('only settlement with the exact admitted predecessor replaces changed attested profiles', async () => {
    const { input, settledLinks } = fixture();
    const client = {}, session = { client, inTransaction: () => true };
    const versions = new Map(input.snapshot.versions);
    const attested = { ...input.snapshot, generation: 'c'.repeat(32), coreIdentities:
        input.snapshot.nodes.map(([id]) => [id, { version: versions.get(id) ?? '26.5.9', digest: 'b'.repeat(64) }]) };
    let stored = structuredClone(attested), writes = 0;
    const store = createLinkScopeSnapshotStore({ Link: { db: { getClient: () => client, collection: () => ({
        async findOne() { return structuredClone(stored); },
        async replaceOne(query, next, opts) {
            writes++;
            assert.deepEqual(query, { _id: selected });
            assert.equal(opts.session, session);
            stored = structuredClone(next);
            return { acknowledged: true, matchedCount: 1, upsertedCount: 0 };
        },
    }) } } });
    const edited = { ...settledLinks[0], realityFingerprint: 'firefox', rebuildApplyEpoch: 'e'.repeat(32) };
    edited.rebuildApplied = appliedLink(edited);
    const next = { nodes: input.nodes, links: [edited, ...settledLinks.slice(1)], composition: input.current,
        candidates: input.after, session, observed: input.after.map(row => ({
            nodeId: row.nodeId, profile: row.profile, sha256: sha(row.config),
        })) };
    assert.notEqual(next.observed.find(row => key(row) === `${selectedExit}:bridge`).sha256,
        input.snapshot.profiles.find(row => key(row) === `${selectedExit}:bridge`).sha256);
    await assert.rejects(store.stage(next), refusal);
    await assert.rejects(store.stage({ ...next, appliedPredecessor: { ...attested, generation: 'f'.repeat(32) } }), refusal);
    assert.deepEqual(stored, attested);
    assert.equal(writes, 0);
    const successor = await store.stage({ ...next, appliedPredecessor: attested });
    assert.deepEqual(successor, stored);
    assert.notEqual(successor.generation, attested.generation);
    assert.equal(Object.hasOwn(successor, 'coreIdentities'), false);
    assert.equal(writes, 1);
});

test('manual and insert-only capture cannot clear a core update refusal for the same generation', async () => {
    const { input, observed, settledLinks } = fixture();
    const { STATUS_COLLECTION, CORE_SNAPSHOT_MISMATCH } = require('../rebuildCoreSnapshotStatus');
    const client = {}, session = { client, inTransaction: () => true };
    const generation = 'c'.repeat(32);
    let before = generation;
    let stored = { ...input.snapshot, generation };
    let writes = 0;
    const store = createLinkScopeSnapshotStore({ Link: { db: { db: {}, getClient: () => client, collection(name) {
        if (name === STATUS_COLLECTION) return { async findOne(query, options) {
            assert.deepEqual(query, { _id: selected });
            assert.equal(options.session, session);
            return { _id: selected, nodeId: input.snapshot.nodes[0][0], before, attempt: 'd'.repeat(32), reason: CORE_SNAPSHOT_MISMATCH };
        } };
        assert.equal(name, COLLECTION);
        return { async findOne() { return stored && structuredClone(stored); },
            async insertOne() { writes++; }, async replaceOne() { writes++; } };
    } } } });
    const args = { ...input, links: settledLinks, observed, composition: input.previous, session };
    await assert.rejects(store.stage(args), { code: CORE_SNAPSHOT_MISMATCH });
    assert.deepEqual(stored, { ...input.snapshot, generation });
    stored = null;
    before = null;
    await assert.rejects(store.stage({ ...args, insertOnly: true }), { code: CORE_SNAPSHOT_MISMATCH });
    assert.equal(stored, null);
    assert.equal(writes, 0);
});
