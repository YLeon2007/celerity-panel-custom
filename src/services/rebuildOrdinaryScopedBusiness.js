'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { mongo: { BSON, ObjectId } } = require('mongoose');
const { applyWriterVerifier, cutoverOwner, nodeLockVerifier, REBUILD_LOCK_COLLECTION } = require('./rebuildLocks');
const { transactOnce } = require('./rebuildRelayInstallTransaction');
const { deriveOrdinaryScopedStageImages } = require('./rebuildOrdinaryScopedStageImages');
const { measure } = require('./rebuildOperationTiming');
const { activateOrdinaryScoped, planOrdinaryScopedActivation } = require('./rebuildOrdinaryScopedApply');
const { createOrdinaryScopedAdapter } = require('./rebuildOrdinaryScopedAdapter');
const { markScopeFailure } = require('./rebuildOrdinaryScopedRefusals');
const { compileRebuildGraph } = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { mainPublicationImage, mainPublicationNodeImage } = require('./rebuildMainPublicationEvidence');
const { linkSnapshotBytes } = require('./rebuildLinkSnapshot');
const { prepareExtraPublication, publicationField } = require('./rebuildExtraInboundPublication');
const { confirmedRelayExitPins, PIN_FIELD } = require('./rebuildExtraInboundExitStore');
const { appliedLink } = require('./rebuildAppliedLink');
const { BUSINESS_COLLECTION } = require('./rebuildMainCutoverOwnerHistory');
const { isKcp, isReverse, kcpApplyFingerprint, unverified } = require('./rebuildReverseLinkHealth');
const { storedExit } = require('./rebuildExit');

const MAIN_PIN = 'rebuildAppliedMainSha256';

const LIMIT = 128;
const MAX_BYTES = 16 * 1024 * 1024;
const collation = { locale: 'simple' };
const majority = { readPreference: 'primary', readConcern: { level: 'majority' }, timeoutMS: 5000, collation };
const typed = { promoteValues: false, bsonRegExp: true };
const id = value => typeof value === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(value);
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const { scopedMode: ordinary } = require('./rebuildMode');
const failed = () => Object.assign(new Error('REBUILD_ORDINARY_SCOPED_BUSINESS_UNPROVED'), {
    code: 'REBUILD_ORDINARY_SCOPED_BUSINESS_UNPROVED', retryAllowed: false,
});
const need = condition => { if (!condition) throw failed(); };
const businessFailure = error => markScopeFailure(error instanceof Error ? error : failed(), { code: 'SCOPE:BUSINESS_VERIFY' });
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const majorityOrSession = session => session ? { session, collation, timeoutMS: 5000 } : majority;
const readOptions = session => ({ ...majorityOrSession(session), raw: true });
const exact = row => ({ _id: row._id, $expr: { $eq: ['$$ROOT', { $literal: row }] } });
const matched = reply => reply?.acknowledged === true && reply.matchedCount === 1;

const businessId = (identity, head) => ({ _id: identity.operationId, version: 1, identity, head });
const commitments = (card, links) => ({
    card: sha(mainPublicationNodeImage(card)),
    links: [...links].sort(([a], [b]) => a.localeCompare(b)).map(([id, row]) => [id, sha(mainPublicationImage(row))]),
});

async function verifyPublishedOrdinaryScopedBusiness({ Node, Link, identity, head, portalId, linkIds, session }) {
    const db = Node.db;
    const receipt = await db.collection(BUSINESS_COLLECTION).findOne({ _id: identity.operationId }, majorityOrSession(session));
    if (receipt === null) return false;
    need(db === Link.db && id(portalId) && linkIds.every(id) && new Set(linkIds).size === linkIds.length);
    const card = decode(await Node.collection.findOne({ _id: new ObjectId(portalId) }, readOptions(session))).exact;
    const links = new Map();
    for (const id of linkIds) {
        const row = decode(await Link.collection.findOne({ _id: new ObjectId(id) }, readOptions(session))).exact;
        links.set(id, row);
    }
    need(equal(receipt, { ...businessId(identity, head), portalId, ...commitments(card, links) }));
    return true;
}

function decode(data) {
    need(Buffer.isBuffer(data) && data.length <= MAX_BYTES);
    const bytes = Buffer.from(data);
    const exact = BSON.deserialize(bytes, typed);
    need(BSON.serialize(exact).equals(bytes));
    return { bytes, exact, row: BSON.deserialize(bytes) };
}

function postimage(before, { $set, $unset }) {
    const after = { ...before, ...BSON.deserialize(BSON.serialize($set), typed) };
    for (const key of Object.keys($unset ?? {})) delete after[key];
    return after;
}

function publishLink(link, roles, mainSha256) {
    const epoch = randomBytes(16).toString('hex');
    const kcp = isKcp(link);
    const ingress = roles.get(String(link.portalNode)) === 'portal' && roles.get(String(link.bridgeNode)) === 'relay';
    const exit = ingress ? storedExit(link.rebuildExit) : undefined;
    return {
        $set: {
            ...(isReverse(link) || kcp ? unverified : { status: 'deployed', lastError: '' }),
            rebuildApplied: appliedLink(link), rebuildApplyEpoch: epoch, [MAIN_PIN]: mainSha256, updatedAt: new Date(),
            ...(ingress && { rebuildAppliedExit: exit ? { ...exit, nodeId: new ObjectId(exit.nodeId) } : null }),
            ...(kcp && { rebuildKcpApplied: kcpApplyFingerprint(link, epoch) }),
        },
        $unset: { rebuildReverseObservation: '', rebuildDesiredEdited: '',
            ...(!ingress && { rebuildAppliedExit: '' }), ...(!kcp && { rebuildKcpApplied: '' }) },
    };
}

/**
 * Prepare once inside the original non-stale Apply owner and its full node
 * leases. `stageInput` is the freshly confirmed stock composer input, with
 * the exact observed profile generations and the independently proven prior
 * selector. `verify` is the coordinator's original verifier. `verifyScope`
 * reproves the rest of the admitted estate (other cards, relay state, users,
 * keys and grants). With `{session}` it uses that snapshot for DB-only reads.
 * It must confirm existing follow-relay state rather than requesting a state
 * migration. `invalidate` is the stock node/subscription/topology cache sink.
 *
 * The returned `run` owns the adapter's business callbacks. Its caller joins
 * the original pinned host transports, native reconcile and route proofs.
 * `verifyRelease` checks the original host authority after settlement without
 * consulting the pre-settlement database binding. `verifyCommitConnections`
 * is the synchronous check of the original, non-reconnectable connections.
 */
async function prepareBusiness({ Node, Link, stageInput, verify, retain, verifyScope, invalidate, recovery }, preview) {
    const db = Node?.db;
    const portalId = stageInput?.portalId, inboundTag = stageInput?.inboundTag;
    need(ordinary() && (preview || recovery || cutoverOwner(retain)?.nonStale === true && typeof invalidate === 'function') && db && db === Link?.db &&
        [verify, verifyScope].every(fn => typeof fn === 'function') && id(portalId) && digest(stageInput.admissionSha256) &&
        Array.isArray(stageInput.nodes) && Array.isArray(stageInput.links) && Array.isArray(stageInput.composition?.nodes));
    const verifyWriter = recovery ? verify : applyWriterVerifier(db);
    const nodeIds = stageInput.nodes.map(node => node.id).sort(), members = new Set(nodeIds);
    need(nodeIds.length >= 3 && nodeIds.length <= LIMIT && members.size === nodeIds.length && members.has(portalId) &&
        nodeIds.every(id));
    const owns = nodeIds.map(nodeLockVerifier);
    const held = () => need(ordinary() && owns.every(check => check()));
    const anchor = new ObjectId(portalId), objects = nodeIds.map(id => new ObjectId(id));
    const lockCollection = db.collection(REBUILD_LOCK_COLLECTION);
    const selector = { $or: ['portalNode', 'bridgeNode', 'source', 'target', 'rebuildApplied.listener']
        .map(path => ({ [path]: { $in: objects } })) };
    const readCard = async session => {
        const card = decode(await Node.collection.findOne({ _id: anchor }, readOptions(session)));
        need(card.row._id instanceof ObjectId && String(card.row._id) === portalId);
        return card;
    };
    async function readLinks(session) {
        const cursor = Link.collection.find(selector, { ...readOptions(session), limit: LIMIT + 1, batchSize: 16 });
        const rows = new Map();
        let count = 0, size = 0;
        try {
            for await (const data of cursor) {
                const snapshot = decode(data), { row, bytes } = snapshot;
                need(++count <= LIMIT && (size += bytes.length) <= MAX_BYTES);
                if (row.active === false && !row.rebuildDelete) continue;
                const linkId = String(row._id);
                need([row._id, row.portalNode, row.bridgeNode].every(value => value instanceof ObjectId) &&
                    members.has(String(row.portalNode)) && members.has(String(row.bridgeNode)) && !rows.has(linkId));
                rows.set(linkId, snapshot);
            }
        } finally { await cursor.close(); }
        return rows;
    }
    const scope = async (identity, session) => {
        try {
            held();
            await verifyWriter();
            need(await verify() !== false);
            need(await verifyScope(Object.freeze({ identity, session })) === true);
            held();
        } catch (error) { throw businessFailure(error); }
    };
    await scope();
    const admittedCard = await readCard(), admittedLinks = await readLinks();
    const card = admittedCard.row;
    const inputCards = stageInput.composition.nodes;
    const selectedCard = inputCards.find(row => String(row._id) === portalId);
    // The lean composition can omit the private access-log token. The full
    // persisted card replaces it below and must still compose both estates.
    need(selectedCard && equal(selectedCard.xray?.extraInbounds, card.xray?.extraInbounds) &&
        equal(selectedCard[publicationField], card[publicationField]) &&
        equal(selectedCard[PIN_FIELD], card[PIN_FIELD]) && card.active === true && card.cascadeRole === 'portal' &&
        (card.role == null || card.role === 'portal'));
    const inputLinks = new Map(stageInput.links.map(row => [String(row._id), row]));
    need(inputLinks.size === stageInput.links.length && inputLinks.size === admittedLinks.size && [...admittedLinks].every(([id, { row }]) =>
        inputLinks.has(id) && linkSnapshotBytes(row).equals(linkSnapshotBytes(inputLinks.get(id)))));
    const composition = { ...stageInput.composition, nodes: inputCards.map(row => row === selectedCard ? card : row) };
    // The public confirmation fingerprint may omit fields required for the
    // native CAS. Commit the freshly locked private rows to this plan too.
    const admissionSha256 = sha(JSON.stringify(['ordinary-scoped-business-v1', stageInput.admissionSha256, sha(admittedCard.bytes),
        [...admittedLinks.keys()].sort().map(id => [id, sha(admittedLinks.get(id).bytes)])]));
    const { images, plan } = measure('stage-images', portalId, () => {
        const images = deriveOrdinaryScopedStageImages({ ...stageInput, composition, admissionSha256,
            links: [...admittedLinks.values()].map(({ row }) => row) });
        return { images, plan: images && planOrdinaryScopedActivation(images.plannerInput) };
    }, { success: value => Boolean(value.plan) });
    need(plan);
    const mains = rows => Object.freeze(Object.fromEntries(rows.filter(row => row.profile === 'main')
        .map(({ nodeId, sha256 }) => [nodeId, sha256])));
    const before = mains(images.cas.before), after = mains(images.cas.after);
    const roles = new Map(images.plannerInput.nodes.map(({ id, role }) => [id, role]));
    const direct = new Map(images.plannerInput.nodes.map(node => [node.id, node.direct ?? null]));
    const finalMain = images.plannerInput.after.find(row => row.nodeId === portalId && row.profile === 'main').bytes;
    const change = { nodeId: portalId, added: [], removed: [], edited: [inboundTag] };
    const publication = prepareExtraPublication(card, JSON.parse(finalMain.toString('utf8')), change)?.update?.$set?.[publicationField];
    const publicationSha = publication => sha(linkSnapshotBytes({ publication }));
    need(publication && publicationSha(card[publicationField]) === images.cas.publicationBeforeSha256 &&
        publicationSha(publication) === images.cas.publicationAfterSha256 && sha(finalMain) === after[portalId]);
    const guard = confirmedRelayExitPins(compileRebuildGraph(composition), portalId);
    const cardUpdate = { $set: { [publicationField]: publication, ...(guard.length && { [PIN_FIELD]: guard }) },
        ...(!guard.length && { $unset: { [PIN_FIELD]: '' } }) };
    const admittedCardImage = mainPublicationNodeImage(admittedCard.exact);
    const admittedLinkImages = new Map([...admittedLinks].map(([id, { exact }]) => [id, mainPublicationImage(exact)]));
    const checkPreimages = async session => {
        try {
            const card = await readCard(session);
            need(mainPublicationNodeImage(card.exact).equals(admittedCardImage));
            const links = await readLinks(session);
            need(links.size === admittedLinkImages.size);
            for (const [id, image] of admittedLinkImages) {
                const link = links.get(id);
                need(link && mainPublicationImage(link.exact).equals(image));
            }
            return { card, links };
        } catch (error) { throw businessFailure(error); }
    };
    await checkPreimages();
    await scope();
    if (preview) return Object.freeze({ plan, plannerInput: images.plannerInput });

    function updatesFor(mainPins) {
        return new Map([...admittedLinks].flatMap(([id, { row }]) => {
            const source = String(row.portalNode), next = mainPins[source];
            need(row[MAIN_PIN] === before[source] && next === after[source]);
            return next === before[source] ? [] : [[id, publishLink(row, roles, next)]];
        }));
    }

    function expectedRows(card, links, updates) {
        return {
            card: postimage(card.exact, cardUpdate),
            links: new Map([...links].map(([id, { exact }]) =>
                [id, updates.has(id) ? postimage(exact, updates.get(id)) : exact])),
        };
    }

    async function writeRows(session, card, links, updates, expected) {
        const options = majorityOrSession(session);
        const cardAck = await Node.collection.updateMany(exact(card.exact), cardUpdate, options);
        const cardChanged = !mainPublicationNodeImage(expected.card, true).equals(mainPublicationNodeImage(card.exact, true));
        need(matched(cardAck) && cardAck.modifiedCount === Number(cardChanged));
        for (const [id, update] of updates) {
            const ack = await Link.collection.updateMany(exact(links.get(id).exact), update, options);
            need(matched(ack) && ack.modifiedCount === 1);
        }
        await verifyRows(expected, session);
    }

    async function verifyRows(expected, session) {
        const exact = !!session;
        need(mainPublicationNodeImage((await readCard(session)).exact, exact).equals(mainPublicationNodeImage(expected.card, exact)));
        const rows = await readLinks(session);
        need(rows.size === expected.links.size);
        for (const [id, prior] of expected.links) {
            const current = rows.get(id);
            const image = exact ? row => mainPublicationNodeImage(row, true) : mainPublicationImage;
            need(current && image(current.exact).equals(image(prior)));
        }
    }

    if (recovery) {
        // The historical v4 digest includes a process-local Preview HMAC.
        // On restart, require the sealed step sequence and the complete final
        // estate, plus original publication authority from the majority oplog.
        need(equal(recovery.steps, plan.steps) && equal(recovery.mainPins, after) &&
            await recovery.proveBusiness([...admittedLinks.keys()].sort()) === true);
        const updates = updatesFor(recovery.mainPins);
        return Object.freeze({ async settleBusiness(session) {
            need(session.inTransaction() && session.client === db.getClient());
            await scope(recovery.identity, session);
            const { card, links } = await checkPreimages(session);
            need(await recovery.proveBusiness([...links.keys()].sort()) === true);
            await writeRows(session, card, links, updates, expectedRows(card, links, updates));
            held();
            return true;
        } });
    }
    let started = false;
    return Object.freeze({
        // Expose the immutable plan for host-window admission and keep the
        // profile bytes, private rows and settlement callbacks in this scope.
        plan,
        plannerInput: images.plannerInput,
        cutover: Object.freeze({ before: Object.freeze(images.cutover.before), after: Object.freeze(images.cutover.after),
            routeOnlyChanged: images.cutover.routeOnlyChanged }),
        async run({ journal, artifacts, peers, timeout, readDirectAuthority, openGuardedWindow, verifyReconciled, scopedOperationId,
            proveRoute, verifyRelease, verifyCommitConnections, verifyOpening, readNodes } = {}) {
            need(!started);
            started = true;
            held();
            need(typeof verifyRelease === 'function' && typeof verifyCommitConnections === 'function' &&
                peers instanceof Map && peers.size === direct.size && [...direct].every(([id, pin]) => peers.get(id)?.direct === pin));
            let identity, terminal, committed = false, published = false, expected;
            const checkAuthority = async candidate => {
                identity ??= candidate;
                need(candidate === identity && identity.planDigest === plan.planDigest);
                await scope(identity);
                await checkPreimages();
                held();
                return true;
            };
            function checkTerminal(value) {
                need(value?.identity === identity && (!terminal || terminal === value));
                const expected = value.status === 'applied' ? after : before;
                need(['applied', 'refused', 'rolled-back'].includes(value.status) && equal(value.mainPins, expected));
                const tail = journal.read(identity.scope);
                need(tail?.head === value.head && tail.version === 4 && tail.status === value.status && !tail.pending && tail.terminalProof &&
                    Object.entries(identity).every(([key, pin]) => tail.plan[key] === pin));
                const proof = artifacts.read({ plan: tail.plan, step: { id: 'terminal' } }, 'confirmed', tail.terminalProof);
                const newline = proof.indexOf(10);
                need(newline > 0 && newline + 1 < proof.length);
                const pins = JSON.parse(proof.subarray(0, newline).toString('utf8'));
                need(equal(value.mainPins, Object.fromEntries(Object.entries(pins).filter(([key]) => key.endsWith(':main'))
                    .map(([key, pin]) => [key.slice(0, 24), pin.sha256]))));
                return { phase: value.status === 'applied' ? 'final' : 'restored', pins, evidenceSha256: sha(proof.subarray(newline + 1)) };
            }
            const verifyBusiness = async value => {
                checkTerminal(value);
                terminal ??= value;
                need(value.status === 'applied' ? committed && published : !committed);
                await verifyRows(value.status === 'applied' ? expected : {
                    card: admittedCard.exact,
                    links: new Map([...admittedLinks].map(([id, row]) => [id, row.exact])),
                });
                checkTerminal(value);
                return true;
            };
            const adapter = createOrdinaryScopedAdapter({ plan, journal, peers, timeout, readDirectAuthority, openGuardedWindow,
                verifyReconciled, proveRoute, verifyOpening, readNodes, verifyAuthority: checkAuthority,
                async verifyRelease(candidate, hostTerminal) {
                    held();
                    await verifyWriter();
                    need(candidate === identity && equal(hostTerminal, checkTerminal(terminal)));
                    need(await verifyBusiness(terminal) === true);
                    need(await verifyRelease(candidate, hostTerminal) === true);
                    held();
                    return true;
                },
            });
            return activateOrdinaryScoped({ plan, journal, artifacts, adapter, verify, retain, verifyBusiness, readNodes, operationId: scopedOperationId,
                async settleBusiness(value, check) {
                    need(!terminal && value.status === 'applied');
                    checkTerminal(value);
                    terminal = value;
                    let stage = 'authority';
                    try {
                        await check();
                        const owner = await lockCollection.findOne({ _id: 'apply', cutover: identity }, majority);
                        need(owner?._id === 'apply' && owner.allowStaleUnlock === false && typeof owner.token === 'string' &&
                            owner.heartbeat instanceof Date && Number.isFinite(owner.heartbeat.getTime()) &&
                            equal(owner.cutover, identity) && equal(owner.cutoverNodes, nodeIds) && Object.keys(owner).length === 6);
                        const fenced = { ...owner, heartbeat: new Date(owner.heartbeat.getTime() + 1) };
                        const updates = updatesFor(value.mainPins);
                        const commitFence = () => {
                            held();
                            need(verifyCommitConnections() === true);
                            checkTerminal(value);
                        };
                        await transactOnce(Node, Link, async session => {
                            need(session.inTransaction() && session.client === db.getClient());
                            stage = 'transaction-preimages';
                            await scope(identity, session);
                            const { card, links } = await checkPreimages(session);
                            // Use the exact transaction rows for CAS and readback, including newer telemetry.
                            expected = expectedRows(card, links, updates);
                            stage = 'transaction-authority';
                            await check();
                            checkTerminal(value);
                            const options = majorityOrSession(session);
                            // Join the exact promoted owner to the transaction.
                            // A real write fences it until commit or abort. Restore
                            // its original value before committing the business rows.
                            stage = 'transaction-write';
                            const touch = await lockCollection.updateMany(exact(owner), { $set: { heartbeat: fenced.heartbeat } }, options);
                            need(matched(touch) && touch.modifiedCount === 1);
                            await writeRows(session, card, links, updates, expected);
                            const receipt = { ...businessId(identity, value.head), portalId, ...commitments(expected.card, expected.links) };
                            const receipts = db.collection(BUSINESS_COLLECTION);
                            const written = await receipts.insertOne(receipt, { session, timeoutMS: 5000 });
                            need(written.acknowledged && equal(await receipts.findOne({ _id: receipt._id }, options), receipt));
                            const restore = await lockCollection.updateMany(exact(fenced), { $set: { heartbeat: owner.heartbeat } }, options);
                            need(matched(restore) && restore.modifiedCount === 1);
                            await check();
                            stage = 'transaction-commit';
                        }, commitFence, () => { committed = true; commitFence(); });
                        stage = 'majority-readback';
                        await verifyRows(expected);
                        checkTerminal(value);
                        stage = 'invalidate';
                        await invalidate({ subscriberPublication: true });
                        published = true;
                        return true;
                    } catch {
                        try { require('../utils/logger').warn(JSON.stringify({
                            event: 'rebuild.ordinary_scoped.business_refused', operationId: identity.operationId, stage,
                        })); } catch { /* Preserve the retained outcome. */ }
                        retain();
                        throw failed();
                    }
                },
            });
        },
    });
}

const inspectOrdinaryScopedBusiness = input => prepareBusiness(input ?? {}, true);
const prepareOrdinaryScopedBusiness = input => prepareBusiness(input ?? {}, false);
module.exports = { prepareOrdinaryScopedBusiness, inspectOrdinaryScopedBusiness, verifyPublishedOrdinaryScopedBusiness, BUSINESS_COLLECTION };
