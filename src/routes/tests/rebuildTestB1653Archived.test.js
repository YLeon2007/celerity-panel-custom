'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const archive = require('../../services/tests/helpers/testB1653ArchivedRows.json');

// SYNTHETIC application configuration and log sink. The fixtures need neither
// local secrets nor a file logger, including when the stock router is imported.
const config = require.resolve('../../../config');
const logger = require.resolve('../../utils/logger');
require.cache[config] ??= { exports: { PANEL_DOMAIN: 'fixture.invalid' } };
require.cache[logger] ??= { exports: { debug() {}, info() {}, warn() {}, error() {} } };

const { componentFor } = require('../../services/rebuildCoordinator');
const { compileRebuildGraph } = require('../../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { confirmedRelayExitPins, hasPossiblyAppliedRelayExitPins } = require('../../services/rebuildExtraInboundExitStore');
const { hasObservedScopedTransit } = require('../../services/rebuildPreviewExitImpact');
const { admitLifecycle, lifecycleScopedRefusal, matchesMembership, proveManagedMembership, summarize } = require('../../services/rebuildClientChanges');
const { createRebuildService } = require('../../services/rebuildService');
const { legacyJournal } = require('../../services/rebuildLegacyMembershipJournal');
const { base, mount, persistence, waitForResolution } = require('../../services/tests/helpers/rebuildOperationFixture');

const { hynodes: cards, cascadelinks: links, relayl2tpstates: states } = archive.db;
const { profiles } = archive.observed;
const { portal, relay, exit } = archive.audit;
const card = cards.find(node => node._id === portal);
const extra = card.xray.extraInbounds[0];
const ingress = links.find(link => link.portalNode === portal);
const suffix = links.find(link => link.portalNode === relay && link.bridgeNode === exit);
const geo = links.find(link => link.portalNode === relay && link.geoRouting.enabled);
const nodes = componentFor(links, [portal]);
const installedProfiles = new Map(profiles.filter(row => row.profile === 'main').map(row => [row.nodeId, row.config]));
const portalMain = installedProfiles.get(portal);
const portalBridge = profiles.find(row => row.nodeId === portal && row.profile === 'bridge').config;

const graphForCapture = () => compileRebuildGraph({ nodes: cards, links, affectedNodeIds: nodes });
const desiredPath = () => graphForCapture().byNodeId.get(portal).extraInboundRelayExits.get(0);

test('archived TEST B selected extra resolves the reverse ingress, forward exit and Geo sibling', () => {
    assert.equal(nodes.length, 5);
    assert.equal(cards.length, 6);
    assert.equal(links.length, 6);
    assert.deepEqual([...installedProfiles.keys()].sort(), nodes);
    assert.deepEqual(desiredPath(), {
        nodeId: exit,
        path: [
            { id: ingress._id, source: portal, target: relay, mode: 'reverse' },
            { id: suffix._id, source: relay, target: exit, mode: 'forward' },
        ],
        defaultLink: { id: suffix._id, source: relay, target: exit, mode: 'forward' },
        geoLinks: [{ id: geo._id, source: relay, target: geo.bridgeNode, mode: 'forward' }],
    });
    const pins = card.rebuildExtraInboundRelayExitPins;
    assert.deepEqual(confirmedRelayExitPins(graphForCapture(), portal), [ingress._id, geo._id, suffix._id].sort());
    assert.equal(hasPossiblyAppliedRelayExitPins(pins), false);
    assert.equal(ingress.rebuildAppliedExit, null);
    assert.equal(Object.hasOwn(suffix, 'rebuildAppliedExit'), false);
    const installed = states.find(row => row.node === relay);
    const absent = states.find(row => row.desiredState === 'absent');
    assert.deepEqual([installed.status, installed.desiredState, installed.routingMode, installed.routingVersion],
        ['installed', 'installed', 'follow-relay', 1]);
    assert.equal(Object.hasOwn(installed, 'routeGroup'), false);
    assert.equal(absent.status, 'not_installed');
    assert.equal(nodes.includes(absent.node), false);
    assert.equal(Object.hasOwn(absent, 'routingMode'), false);
});

test('archived TEST B MAIN contains a physical carrier and an orphaned carrier vetoes removal', () => {
    assert.equal(hasObservedScopedTransit(installedProfiles, links), false);
    const carrier = ingress._id.slice(-8);
    assert.ok(portalMain.inbounds.some(row => row.tag === `rebuild-rp-conn-${carrier}`));
    assert.ok(installedProfiles.get(relay).outbounds.some(row => row.tag === `rebuild-rp-dial-${carrier}`));
    // SYNTHETIC inventory cut. Only the original physical row is removed from
    // the classifier input and both captured profile projections stay exact.
    const incompleteLinks = links.filter(link => link !== ingress);
    assert.equal(hasObservedScopedTransit(installedProfiles, incompleteLinks), true);
    assert.deepEqual(admitLifecycle({ request: { remove: true }, nodes, links: incompleteLinks, preimages: profiles }),
        { refusal: lifecycleScopedRefusal });
});

test('archived TEST B extra yields a single Drop report and desired scoped state vetoes membership', () => {
    const { inboundTag: tag, port } = extra;
    assert.deepEqual(card.rebuildAppliedExtraInbounds.extras.map(row => [row.tag, row.client.port]), [[tag, port]]);
    // SYNTHETIC candidate. Delete just the observed listener and its references
    // in routing. The unmodified archive still has the desired and applied row.
    const candidate = structuredClone(portalMain);
    candidate.inbounds = candidate.inbounds.filter(row => row.tag !== tag);
    for (const rule of candidate.routing.rules) {
        if (rule.inboundTag?.includes(tag)) rule.inboundTag = rule.inboundTag.filter(value => value !== tag);
    }
    const diff = summarize(portalMain.inbounds, candidate.inbounds);
    assert.deepEqual(diff.inbounds, [{ tag, port, changes: [{ field: 'removed' }] }]);
    assert.equal(diff.membershipChanged, true);
    assert.equal(diff.membership.kind, 'removed');
    assert.equal(matchesMembership(portalMain, candidate, portalBridge, diff.membership, card.xray.inboundTag), true);
    assert.equal(proveManagedMembership({ primaryTag: card.xray.inboundTag, desired: card.xray.extraInbounds,
        applied: card.rebuildAppliedExtraInbounds }, diff.membership), false);
    const inputs = {
        request: { nodeSelection: true, nodeId: portal }, nodes, links, card, preimages: profiles,
        candidates: profiles.map(row => row.nodeId === portal && row.profile === 'main' ? { ...row, config: candidate } : row),
        membershipChanged: true, ordinaryMain: true, ordinaryMembership: true,
    };
    assert.deepEqual(admitLifecycle({ ...inputs, transit: { after: [desiredPath()] } }), { refusal: lifecycleScopedRefusal });
    assert.equal(admitLifecycle(inputs), undefined);
});

function auditedDb(findOne, calls) {
    return Object.freeze({ collection(name) {
        assert.ok(Object.hasOwn(archive.db, name) || archive.audit.absentCollections.includes(name), name);
        return Object.freeze({ async findOne(filter, options) {
            calls.push({ name, filter: Object.keys(filter) });
            assert.deepEqual(options.readConcern, { level: 'majority' });
            assert.equal(options.readPreference, 'primary');
            return findOne(name, filter, options);
        } });
    } });
}

async function assertMountedResolve(t, findOne) {
    const calls = [], raw = auditedDb(findOne, calls), wrapper = { db: raw, collection: raw.collection };
    const model = { db: wrapper };
    const unexpected = () => assert.fail('Resolve crossed the archived absence boundary');
    const cache = { invalidate: unexpected };
    const sync = { _sendAgentRequest: unexpected, _getUsersForNode: unexpected };
    const locks = { withMainCutoverRecovery: unexpected, withMembershipRecovery: unexpected };
    const env = { C3_REBUILD_ENABLED: 'true' };
    const service = createRebuildService({ Link: model, Node: model, State: model, L2tpUser: model,
        locks, cache, sync, env, createRelayDirect: unexpected });
    const app = await mount(t, service, persistence().operations, model, env);
    const advisory = archive.db.rebuild_operations[0];
    const publication = archive.db.c3_rebuild_main_publications[0];
    assert.equal(advisory.status, 'succeeded');
    assert.equal(legacyJournal(advisory, new Date()), false);
    assert.notEqual(advisory._id, publication._id);
    assert.equal(archive.db.c3_rebuild_locks.length, 0);
    const resolve = (id, params) => app.send(`${base}/rebuild/operations/${id}/resolve`, {
        method: 'POST', body: {}, ...params,
    }).result;
    assert.equal((await resolve(advisory._id, { csrf: 'invalid' })).status, 403);
    assert.deepEqual(calls, []);
    for (const { _id: id } of [advisory, publication]) {
        calls.length = 0;
        const response = await resolve(id);
        assert.equal(response.status, 202);
        assert.deepEqual(response.body, { operationId: id, status: 'running' });
        assert.deepEqual(await waitForResolution(app, id), {
            operationId: id, kind: 'apply', recovery: 'resolve', status: 'unknown', applyOutcome: 'unknown', reason: 'evidence-missing',
        });
        // Polling may separately look up the membership and MAIN receipts.
        // The recovery-only preimage and advisory lookups must still run once.
        const recoveryReads = [
            { name: 'c3_rebuild_locks', filter: ['_id'] },
            { name: 'c3_rebuild_main_recovery', filter: ['_id'] },
            { name: 'c3_rebuild_membership_operations', filter: ['_id', 'binding'] },
            { name: 'c3_rebuild_membership_operations', filter: ['_id'] },
            { name: 'rebuild_operations', filter: ['_id'] },
        ];
        let matched = 0;
        for (const call of calls) {
            const expected = recoveryReads[matched];
            if (expected && call.name === expected.name && call.filter.join(',') === expected.filter.join(',')) matched++;
        }
        assert.equal(matched, recoveryReads.length);
        for (const call of recoveryReads.slice(3)) assert.equal(calls.filter(read => read.name === call.name &&
            read.filter.join(',') === call.filter.join(',')).length, 1);
        assert.equal((await app.poll(id)).status, 404);
    }
}

test('mounted stock Resolve declines archived advisory success and publication evidence with an absent owner', async t => {
    await assertMountedResolve(t, (name, filter) => structuredClone((archive.db[name] ?? []).find(row =>
        Object.entries(filter).every(([field, value]) => row[field] === value)) ?? null));
});

test('mounted stock Resolve repeats the archived absence verdict with real Mongo majority reads',
    { skip: !process.env.C3_MONGOD, timeout: 30_000 }, async t => {
        const mongo = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture').fixture({ shutdownTimeoutMs: 60_000 });
        t.after(() => mongo.stop());
        await mongo.start();
        mongo.guarded();
        const db = mongo.connection.db;
        const tables = ['c3_rebuild_locks', 'rebuild_operations', 'c3_rebuild_main_publications'];
        for (const name of tables) {
            await db.createCollection(name);
            if (archive.db[name].length) {
                await db.collection(name).insertMany(structuredClone(archive.db[name]), { writeConcern: { w: 'majority', j: true } });
            }
        }
        const read = { readConcern: { level: 'majority' }, readPreference: 'primary' };
        const snapshot = async () => Promise.all(tables.map(name => db.collection(name).find({}, read).toArray()));
        const before = await snapshot();
        assert.deepEqual(before, tables.map(name => archive.db[name]));
        const boundary = mongo.commands.length;
        await assertMountedResolve(t, (name, filter, options) => db.collection(name).findOne(filter, options));
        assert.deepEqual(await snapshot(), before);
        const commands = mongo.commands.slice(boundary);
        assert.ok(commands.length >= 10);
        assert.ok(commands.every(command => command.name === 'find' && command.readConcern?.level === 'majority'));
        const collectionNames = (await db.listCollections({}, { nameOnly: true }).toArray()).map(row => row.name);
        for (const name of archive.audit.absentCollections) assert.equal(collectionNames.includes(name), false);
    });
