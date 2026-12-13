'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');
const { runRebuild, isCascadePublicationPreview } = require('../rebuildCoordinator');
const { captureCascadePublication, settleCascadePublication, verifyCascadePublication,
    cascadePublicationField } = require('../rebuildCascadePublicationSettlement');
const { transactOnce } = require('../rebuildRelayInstallTransaction');

const [portal, bridge, link] = ['1', '2', '3'].map(value => value.repeat(24));
const settings = { publishMode: 'both', balancerStrategy: 'random', fallback: 'block',
    probeUrl: 'https://example.test/generate_204', probeInterval: '1m' };
const snapshot = label => ({ schema: 1, settings, exits: [{ linkId: link, bridgeId: bridge, routeId: 1,
    label, publishInSubscription: true, includeInBalancer: true }] });

function fixture() {
    const links = [{ _id: link, portalNode: portal, bridgeNode: bridge, active: true, mode: 'reverse', routeId: 1 }];
    const profiles = new Map([[`${portal}:main`, { inbounds: [{ tag: 'primary', port: 443, protocol: 'vless', settings: { clients: [] } }] }],
        [`${bridge}:main`, { inbounds: [] }], [`${portal}:bridge`, { inbounds: [] }], [`${bridge}:bridge`, { inbounds: [] }]]);
    const trace = [];
    let applied = null, draft = snapshot('Bridge'), revision = 1, held = false, nodeLocks = false;
    const d = {
        global: async work => { held = true; try { return await work(() => assert.ok(held)); } finally { held = false; } },
        withNodes: async (ids, work) => {
            assert.deepEqual(ids, [portal, bridge]);
            nodeLocks = true;
            try { return await work(); } finally { nodeLocks = false; }
        },
        links: async () => structuredClone(links),
        nodeName: () => 'Portal',
        async build() {
            const candidates = [...profiles].map(([key, config]) => {
                const [nodeId, profile] = key.split(':');
                return { nodeId, profile, config: structuredClone(config) };
            });
            const currentRevision = revision;
            return { candidates, clientAuthority: true, cascadePublication: {
                binding: [applied, draft, revision], enabled: true,
                changes: JSON.stringify(applied) === JSON.stringify(draft) ? [] : [{ nodeId: portal, tag: 'primary', before: applied, after: draft }],
                async recheck() {
                    assert.ok(held && nodeLocks);
                    if (revision !== currentRevision) throw Object.assign(new Error(), { code: 'REBUILD_PUBLICATION_STALE' });
                },
                async preflight(check) { await check({ snapshot: true }); },
            } };
        },
        read: async (id, profile, before) => {
            if (!before) trace.push('readback');
            return structuredClone(profiles.get(`${id}:${profile}`));
        },
        stagePair: async () => { trace.push('stage'); },
        putPair: async () => { trace.push('put'); },
        checkClientAuthority: async () => { assert.ok(held && nodeLocks); },
        async finish({ publicationAccepted, checkPublicationSnapshot }) {
            assert.ok(held && nodeLocks);
            assert.equal(publicationAccepted, true);
            await checkPublicationSnapshot({ snapshot: true });
            trace.push('finish');
            applied = draft;
        },
    };
    const preview = (selector = { linkId: link }) => runRebuild(d, { ...selector, preview: true });
    const apply = (report, consent = report.acceptClientChanges) => runRebuild(d, { linkId: link,
        expectedPreview: report.previewId, ...(consent && { acceptClientChanges: consent }) });
    return { preview, apply, d, links, trace, applied: () => applied,
        changeDraft: value => { draft = value; revision++; }, drift: () => { revision++; } };
}

test('publication is previewed without writing and settles after all host readbacks with exact consent', async () => {
    const f = fixture();
    const report = await f.preview();
    assert.equal(report.allowed, false);
    assert.equal(report.clientChangesConfirmable, true);
    assert.equal(isCascadePublicationPreview({ linkId: link, expectedPreview: report.previewId }), true);
    assert.equal(isCascadePublicationPreview({ linkId: bridge, expectedPreview: report.previewId }), false);
    assert.deepEqual(report.cascadePublications, [{ nodeId: portal, before: null, after: snapshot('Bridge') }]);
    assert.equal(report.clientChanges[0].inbounds[0].changes[0].field, 'cascadePublication');
    assert.deepEqual(f.trace, []);
    await assert.rejects(f.apply(report, null), { code: 'REBUILD_CLIENT_CHANGE' });
    await assert.rejects(f.apply(report, 'a'.repeat(64)), { code: 'REBUILD_PUBLICATION_STALE' });
    assert.deepEqual(f.trace, []);
    assert.equal((await f.apply(report)).allowed, true);
    assert.deepEqual(f.applied(), snapshot('Bridge'));
    assert.deepEqual(f.trace, ['stage', 'stage', 'put', 'put', 'readback', 'readback', 'readback', 'readback', 'finish']);
});

test('label, link and reversion drift invalidate the original publication confirmation', async () => {
    for (const edit of [f => f.changeDraft(snapshot('Other')), f => { f.links[0].routeId = 2; }, f => f.changeDraft(null)]) {
        const f = fixture();
        const report = await f.preview();
        edit(f);
        await assert.rejects(f.apply(report), { code: 'REBUILD_PUBLICATION_STALE' });
        assert.deepEqual(f.trace, []);
        assert.equal(f.applied(), null);
    }
});

test('late prewrite draft drift stops at the last read-only activation boundary', async () => {
    const f = fixture();
    const report = await f.preview();
    f.d.checkActivation = async () => { f.drift(); };
    await assert.rejects(f.apply(report), { code: 'REBUILD_PUBLICATION_STALE' });
    assert.deepEqual(f.trace, []);
});

test('host readback mismatch never enters publication settlement', async () => {
    const f = fixture();
    const report = await f.preview();
    const read = f.d.read;
    f.d.read = async (...args) => args[2] ? read(...args) : { inbounds: [] };
    await assert.rejects(f.apply(report), { code: 'REBUILD_READBACK_MISMATCH' });
    assert.deepEqual(f.trace, ['stage', 'stage', 'put', 'put']);
    assert.equal(f.applied(), null);
});

test('legacy cards require no planner; configured deletion and malformed receipt fail before planning', () => {
    const card = { _id: portal, active: true, type: 'xray', cascadeRole: 'portal' };
    assert.equal(captureCascadePublication([card], []), undefined);
    assert.throws(() => captureCascadePublication([{ ...card, cascadePortal: settings }], [], { removing: true }),
        { code: 'REBUILD_PUBLICATION_UNSUPPORTED' });
    const unsafe = { ...snapshot('Bridge'), settings: { ...settings, probeUrl: 'https://user:pass@example.test/' } };
    assert.throws(() => captureCascadePublication([{ ...card, [cascadePublicationField]: unsafe }], []),
        { code: 'REBUILD_PUBLICATION_INVALID' });
});

test('snapshot CAS and readback join the existing one-shot link transaction', async () => {
    const card = { _id: portal, active: true, type: 'xray', cascadeRole: 'portal', cascadePortal: settings };
    const after = snapshot('Bridge');
    const { changes } = captureCascadePublication([card], [], { plan: () => after });
    let visible = structuredClone(card), pending, linksPending, linksVisible = false, active = false, commits = 0, aborts = 0;
    let staleDraft = false, damagedReadback = false;
    const session = {
        transaction: { transition: () => { active = false; } },
        startTransaction: () => { active = true; pending = structuredClone(visible); },
        inTransaction: () => active,
        async abortTransaction() { aborts++; active = false; },
        async endSession() { assert.equal(active, false); },
    };
    const db = { startSession: async () => session, getClient: () => ({ db: () => ({
        async command(command, options) {
            assert.equal(options.session, session);
            assert.equal(command.commitTransaction, 1);
            assert.equal(active, true);
            commits++;
            linksVisible = linksPending;
            visible = structuredClone(pending);
            return { ok: 1 };
        },
    }) }) };
    const QueryModel = mongoose.model('CascadePublicationReadbackFixture', new mongoose.Schema({
        active: Boolean, type: String, cascadeRole: String,
        [cascadePublicationField]: { type: mongoose.Schema.Types.Mixed, select: false },
        unrelated: { type: String, select: false },
    }));
    const Node = {
        db,
        collection: { async updateOne(filter, update, options) {
            assert.equal(options.session, session);
            assert.equal(active, true);
            assert.equal(filter._id, portal);
            assert.deepEqual(filter.cascadePortal, { $exists: true, $eq: settings });
            const exactPrior = Object.hasOwn(pending, cascadePublicationField)
                ? { $exists: true, $eq: pending[cascadePublicationField] } : { $exists: false };
            assert.deepEqual(filter[cascadePublicationField], exactPrior);
            if (staleDraft) return { acknowledged: true, matchedCount: 0, modifiedCount: 0 };
            if (update.$unset) delete pending[cascadePublicationField];
            else Object.assign(pending, update.$set);
            return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
        } },
        find(filter) {
            assert.deepEqual(filter, { _id: { $in: [portal] } });
            const query = QueryModel.find(filter);
            query.lean = async function () {
                this._applyPaths();
                assert.equal(this.projection()[cascadePublicationField], 1);
                assert.equal(this.projection().unrelated, undefined);
                const attached = this.getOptions().session;
                if (attached) assert.equal(attached, session);
                else assert.equal(this.getOptions().readConcern.level, 'majority');
                return [attached && damagedReadback ? card : structuredClone(attached ? pending : visible)];
            };
            return query;
        },
    };
    const apply = edits => transactOnce({ db }, Node, async current => {
        linksPending = true;
        assert.equal(current, session);
        await settleCascadePublication(Node, edits, current);
    });
    await assert.rejects(settleCascadePublication(Node, changes), { code: 'REBUILD_PUBLICATION_UNSUPPORTED' });
    staleDraft = true;
    await assert.rejects(apply(changes), { code: 'REBUILD_PUBLICATION_STALE' });
    staleDraft = false;
    damagedReadback = true;
    await assert.rejects(apply(changes), { code: 'REBUILD_PUBLICATION_STALE' });
    assert.deepEqual({ commits, aborts, linksVisible }, { commits: 0, aborts: 2, linksVisible: false });
    assert.equal(Object.hasOwn(visible, cascadePublicationField), false);
    damagedReadback = false;
    await apply(changes);
    await verifyCascadePublication(Node, changes);
    assert.deepEqual({ commits, linksVisible, snapshot: visible[cascadePublicationField] }, { commits: 1, linksVisible: true, snapshot: after });
});
