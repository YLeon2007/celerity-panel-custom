'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { PRIVATE_KEY_SELECT } = require('../utils/vlessEncryption');
const { mongo: { BSON }, Types: { ObjectId } } = require('mongoose');
const { withNodes, nodeLockVerifier } = require('./rebuildLocks');
const { componentFor, fingerprintLinks, profilePreview } = require('./rebuildCoordinator');
const { prepareLinks } = require('./rebuildLinkKeys');
const { keyEnvelopeField } = require('./rebuildLinkSnapshot');
const { appliedLink } = require('./rebuildAppliedLink');
const { isKcp, isReverse, unverified } = require('./rebuildReverseLinkHealth');
const { storedExit } = require('./rebuildExit');
const { planSerialScopedTransition } = require('./rebuildTransitActivationPlan');
const { runJournaledMainApply } = require('./rebuildTransitMainApply');
const { logMainFenceCheck, logPreAckPeer, fencePredicateFact, projectPeerFencePredicate } = require('./rebuildMainFenceChecks');
const { transactOnce, AcknowledgedCommitCleanupError } = require('./rebuildRelayInstallTransaction');
const { createMainPublicationEvidence, mainPublicationImage: image, mainTerminalManifest,
    readMainPublicationNode, mainPublicationNodeImage: cardImage } = require('./rebuildMainPublicationEvidence');
const { logTerminalCheck, logTerminalPeer, terminalCheck: check, terminalCheckSync: checkSync } = require('./rebuildMainTerminalChecks');
const { field: accountMapField, hasAccountProfile } = require('./rebuildAccountApply');
const { admitLifecycle } = require('./rebuildClientChanges');
const { prepareExtraPublication } = require('./rebuildExtraInboundPublication');
const { hasObservedScopedTransit } = require('./rebuildPreviewExitImpact');

const MAX = 128;
const inventoryLimit = 2048;
const id = /^[a-f0-9]{24}(?![\s\S])/;
const sha = /^[a-f0-9]{64}(?![\s\S])/;
const isSha = value => typeof value === 'string' && sha.test(value);
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const fail = code => Object.assign(new Error(code), { code });
const need = (ok, code = 'REBUILD_MAIN_AUTHORITY_UNPROVED') => { if (!ok) throw fail(code); };
const changed = 'REBUILD_LINK_CHANGED';
const stale = 'REBUILD_PREVIEW_CHANGED';
const unavailable = 'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE';
const read = session => ({ timeoutMS: 5000, ...(session ? { session } : {
    readPreference: 'primary', readConcern: { level: 'majority' },
}) });
const typed = { promoteValues: false, bsonRegExp: true };
const unpack = (bytes, options) => BSON.deserialize(bytes, options);
const owns = (row, keys) => row && Object.getPrototypeOf(row) === Object.prototype && Reflect.ownKeys(row).length === keys.length &&
    keys.every(key => Object.hasOwn(Object.getOwnPropertyDescriptor(row, key) ?? {}, 'value'));

function selectedTransition(step, lifecycle, ids) {
    need(owns(step, ['id', 'nodeId', 'phase', 'before', 'after', 'agentConfig']) && step.phase === 'prepare' &&
        ids.includes(step.nodeId) && typeof step.id === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}(?![\s\S])/.test(step.id) &&
        owns(lifecycle, ['change', 'binding']) && isSha(lifecycle.binding) && lifecycle.change?.nodeId === step.nodeId, stale);
    const cfg = step.agentConfig;
    need(owns(cfg, ['tag', 'beforeSha256', 'after']) && isSha(cfg.beforeSha256) && Buffer.isBuffer(cfg.after) &&
        cfg.after.length > 0 && cfg.after.length <= 65536, stale);
    return { ...step, before: structuredClone(step.before), after: structuredClone(step.after),
        agentConfig: { ...cfg, after: Buffer.from(cfg.after) } };
}

function checkLifecycle({ step, lifecycle, card, ids, links, before, after }) {
    const slot = rows => rows.find(row => row.nodeId === step.nodeId && row.profile === 'main');
    const prior = slot(before), candidate = slot(after);
    need(prior && candidate && equal(prior.config, step.before) && equal(candidate.config, step.after), stale);
    const proof = admitLifecycle({ request: { nodeSelection: true, nodeId: step.nodeId }, nodes: ids, links,
        preimages: before, candidates: after, card, membershipChanged: true, ordinaryMain: true,
        transit: { blocked: hasObservedScopedTransit(new Map(after.filter(p => p.profile === 'main').map(p => [p.nodeId, p.config])), links) } });
    need(proof?.change && equal(proof, lifecycle) && (proof.change.added[0] ?? proof.change.removed[0]) === step.agentConfig.tag, stale);
    return proof.change;
}

function publication(link, roles, pins) {
    const source = String(link.portalNode), main = pins.get(source);
    need(isSha(main));
    const portalIngress = roles.get(source) === 'portal' && roles.get(String(link.bridgeNode)) === 'relay';
    const exit = storedExit(link.rebuildExit);
    const $set = { ...(isReverse(link) ? unverified : { status: 'deployed', lastError: '' }), rebuildApplied: appliedLink(link),
        rebuildApplyEpoch: randomBytes(16).toString('hex'), rebuildAppliedMainSha256: main, updatedAt: new Date(),
        ...(portalIngress ? { rebuildAppliedExit: exit ? { ...exit, nodeId: new ObjectId(exit.nodeId) } : null } : {}) };
    const $unset = { rebuildReverseObservation: '', rebuildDesiredEdited: '', rebuildKcpApplied: '',
        ...(!portalIngress ? { rebuildAppliedExit: '' } : {}) };
    return { $set, $unset };
}

// In-process seam only. Ordinary Apply joins its already admitted transports;
// untouched peers supply read-only identity and MAIN digests, never a writer.
// The provider proves preserved routes and agent reconciliation on touched MAINs.
// The lifecycle fields travel together. The provider must attest the same
// private agentConfig; no request flags select this branch.
function createSerialApply({ Link, Node, State, env, locks, gate, compose, readStates, publishedKeyMismatch, invalidate, admit, syncNodeUsers, hasStoredAccountExit }) {
    return async (linkId, joined) => {
        gate();
        need(typeof linkId === 'string' && id.test(linkId), 'REBUILD_INVALID_REQUEST');
        need(Link.db && Link.db === Node.db && Link.db === State.db, unavailable);
        const scope = async session => {
            const cursor = Link.collection.find({ $or: [{ active: true }, { rebuildDelete: true }] },
                { ...read(session), raw: true, limit: inventoryLimit + 1, batchSize: 16 });
            const all = [];
            let size = 0;
            for await (const bytes of cursor) {
                size += bytes.length;
                need(all.length < inventoryLimit && size <= 16 * 1024 * 1024, unavailable);
                all.push({ bytes, row: unpack(bytes) });
            }
            const anchor = all.find(({ row }) => String(row._id) === linkId)?.row;
            need(anchor?.active === true && !anchor.rebuildDelete, changed);
            const ids = componentFor(all.map(({ row }) => row), [anchor.portalNode, anchor.bridgeNode]);
            const members = new Set(ids);
            const rows = all.filter(({ row }) => members.has(String(row.portalNode)) && members.has(String(row.bridgeNode)))
                .sort((a, b) => String(a.row._id).localeCompare(String(b.row._id)));
            need(ids.length <= MAX && ids.every(n => id.test(n)) && rows.length <= MAX, unavailable);
            return { ids, rows };
        };
        const own = joined ? joined.run : fn => locks.run(fn, { allowStaleUnlock: false });
        return own(async (verify, retain) => {
            const { ids } = await scope();
            return withNodes(ids, async () => {
                const original = await scope();
                need(equal(original.ids, ids), changed);
                const links = original.rows.map(({ row }) => row);
                const confirmation = joined?.confirmation;
                const lifecycle = confirmation?.lifecycle;
                const selected = joined?.selectedMainTransition;
                const selectedStep = (lifecycle !== undefined || selected !== undefined) && selectedTransition(selected, lifecycle, ids);
                if (confirmation) need(equal(confirmation.ids, ids) &&
                    fingerprintLinks(links) === confirmation.linkVersion, changed);
                // The serial planner is TCP, MAIN-only. Do not
                // combine it with tombstone deletion, new link keys or L2TP
                // route-mode migration; those have different write contracts.
                need(links.every(row => row.active === true && !row.rebuildDelete && !row.lifecycle && !isKcp(row) &&
                    [row._id, row.portalNode, row.bridgeNode].every(value => value instanceof ObjectId)), unavailable);
                const nodes = await Node.find({ _id: { $in: ids } }).select(`+xray.manualKey ${PRIVATE_KEY_SELECT}`).read('primary').readConcern('majority').lean();
                need(nodes.length === ids.length && nodes.every(node => node.active === true && node.type === 'xray' &&
                    !node.useCustomConfig && !publishedKeyMismatch(node)), unavailable);
                const roles = new Map(nodes.map(node => [String(node._id), node.role ?? node.cascadeRole]));
                need(ids.every(node => roles.has(node)), unavailable);
                const states = await readStates(ids);
                need([...states.values()].every(row => row.routingMode === 'follow-relay' && row.routingVersion === 1), unavailable);
                const root = env.ENCRYPTION_KEY;
                const prepared = await prepareLinks(Link, links, { env, privateInventory: true });
                need(prepared.every((link, i) => !Object.hasOwn(link, '_rebuildVless') || Object.hasOwn(links[i], keyEnvelopeField)), unavailable);
                const nodeFences = ids.map(nodeLockVerifier);
                const locked = async note => {
                    let owner;
                    try { owner = await verify(note); }
                    catch (err) { note?.('panel-lock-authority-unavailable'); throw err; }
                    need(fencePredicateFact(note, 'panel-lock-authority', owner !== false) &&
                        fencePredicateFact(note, 'panel-lock-nodes', nodeFences.every(owns => owns())) &&
                        fencePredicateFact(note, 'panel-lock-root', env.ENCRYPTION_KEY === root));
                };
                await locked();
                need(![...states.values()].some(row => Object.hasOwn(row, accountMapField)), 'REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY');
                if (!confirmation) need(typeof hasStoredAccountExit === 'function' && !await hasStoredAccountExit(states, locked),
                    'REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY');
                // Native raw reads deliberately bypass defaults and hidden
                // field projections. A missing receipt is not BSON null.
                const selectedNode = selectedStep ? selectedStep.nodeId : undefined;
                const card = selectedStep && await readMainPublicationNode(Node, selectedNode);
                const cardPreimage = selectedStep && cardImage(card);
                const publicationCard = selectedStep && unpack(BSON.serialize(card));
                if (selectedStep) need(roles.get(selectedNode) === 'portal' && (publicationCard.role ?? publicationCard.cascadeRole) === 'portal' &&
                    !states.has(selectedNode) && !publishedKeyMismatch(publicationCard), unavailable);
                const compositionNodes = selectedStep ? nodes.map(node => String(node._id) === selectedNode ? publicationCard : node) : nodes;
                const copy = row => unpack(BSON.serialize(row));
                // These are private, read-only composition inputs. No host
                // writer may be opened by admit(); that belongs to the adapter.
                const authority = await admit({ ids: Object.freeze([...ids]), nodes: compositionNodes.map(copy),
                    links: links.map(copy), states: new Map([...states].map(([n, row]) => [n, copy(row)])), verify: locked });
                const { before, profiles, peers, journal, artifacts, verifyFence, openWindow, verifySnapshot,
                    verifyAgentEndpoint, readAgentManagedFlows, prove, verifyTerminal, observe } = authority ?? {};
                if (Array.isArray(before)) need(!before.some(row => hasAccountProfile(row.config)), 'REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY');
                need(journal && artifacts && peers instanceof Map && peers.size === ids.length &&
                    ids.every(n => isSha(peers.get(n)?.authoritySha256) && typeof peers.get(n)?.verify === 'function') &&
                    new Set(ids.map(n => peers.get(n).authoritySha256)).size === ids.length &&
                    [verifyFence, openWindow, verifySnapshot, verifyAgentEndpoint, readAgentManagedFlows, syncNodeUsers,
                        prove, verifyTerminal, observe].every(fn => typeof fn === 'function'));
                const pinned = new Map(ids.map(n => {
                    const peer = peers.get(n);
                    return [n, { digest: peer.authoritySha256, verify: peer.verify.bind(peer),
                        managed: Array.isArray(peer.managed) ? [...peer.managed] : undefined,
                    mainConnectionIssue: typeof peer.mainConnectionIssue === 'function' ? peer.mainConnectionIssue.bind(peer) : undefined,
                        readMainSha256: typeof peer.readMainSha256 === 'function' ? peer.readMainSha256.bind(peer) : undefined }];
                }));
                const composition = { ...profiles, nodes: compositionNodes,
                    links: prepared, affectedNodeIds: ids, followRelayStates: [...states.values()] };
                const after = compose(composition);
                need(!after.some(row => hasAccountProfile(row.config)), 'REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY');
                if (confirmation) {
                    const configs = rows => new Map(rows.map(p => [`${p.nodeId}:${p.profile}`, p.config]));
                    need(Array.isArray(before) && Array.isArray(confirmation.before) && Array.isArray(confirmation.after) &&
                        before.length === confirmation.before.length &&
                        after.length === confirmation.after.length && equal(configs(before), configs(confirmation.before)) &&
                        equal(configs(after), configs(confirmation.after)) &&
                        (!confirmation.coreIdentities?.size || equal(authority.coreIdentities, confirmation.coreIdentities)), stale);
                }
                let steps, membership;
                if (selectedStep) {
                    membership = checkLifecycle({ step: selectedStep, lifecycle, card: publicationCard, ids, links, before, after });
                    need(equal(peers.get(selectedNode).agentConfig, selectedStep.agentConfig), stale);
                    steps = [selectedStep];
                } else {
                    steps = planSerialScopedTransition({ before, after, composition, appliedLinks: links, allowMainRestart: true });
                    need(steps.length > 0 && steps.length <= MAX && !after.some(row => profilePreview(
                        before.find(p => p.nodeId === row.nodeId && p.profile === row.profile)?.config, row.config, row.profile, true).protectedChanged), unavailable);
                }
                const transitions = steps.map(step => ({ ...step, authoritySha256: pinned.get(step.nodeId).digest,
                    managed: pinned.get(step.nodeId).managed }));
                const touched = new Set(steps.map(step => step.nodeId));
                const untouched = ids.filter(node => !touched.has(node));
                const untouchedPins = new Map();
                for (const node of untouched) {
                    const peer = pinned.get(node);
                    need(await peer.verify(node, peer.digest) === true);
                    const pin = await peer.readMainSha256?.();
                    need(isSha(pin));
                    untouchedPins.set(node, pin);
                }
                await locked();
                const fenced = async (plan, diagnostic, noteFence) => {
                    const preAck = diagnostic === 'pre-ack';
                    const verify = diagnostic === 'terminal' ? check : diagnostic === 'sync' || preAck ? async (id, fn) => {
                        try { return await fn(); }
                        catch (err) { logMainFenceCheck(preAck ? `pre-ack-${id}` : id); throw err; }
                    } : (_, fn) => fn();
                    await verify('panel-lock-authority', () => locked(noteFence));
                    await verify('panel-provider-authority', async () => {
                        let provider;
                        try { provider = await verifyFence(plan, undefined, noteFence); }
                        catch (err) { noteFence?.('panel-provider-authority-unavailable'); throw err; }
                        need(fencePredicateFact(noteFence, 'panel-provider-authority', provider === true));
                    });
                    await verify('panel-peer-authority', async () => {
                        for (const [node, peer] of pinned) {
                            let predicate;
                            try {
                                const note = diagnostic === 'terminal' ? issue => logTerminalPeer(node, issue)
                                    : preAck || noteFence ? issue => { predicate = issue; } : undefined;
                                let owned;
                                try { owned = await peer.verify(node, peer.digest, plan, note); }
                                catch (err) { noteFence?.(projectPeerFencePredicate(predicate) ?? 'panel-peer-authority-unavailable'); throw err; }
                                need(fencePredicateFact(noteFence, projectPeerFencePredicate(predicate) ?? 'panel-peer-authority', owned === true));
                            } catch (err) {
                                if (preAck) logPreAckPeer(node, predicate);
                                throw err;
                            }
                        }
                    });
                    await verify('panel-lock-authority', () => locked(noteFence));
                    return true;
                };
                const terminalAuthority = plan => fenced(plan, 'terminal');
                const checkCommitConnections = () => checkSync('mongo-commit-peer-authority', () => {
                    let lost = false;
                    for (const [node, peer] of pinned) {
                        const issue = peer.mainConnectionIssue?.();
                        if (issue === undefined) continue;
                        lost = true;
                        logTerminalPeer(node, issue);
                    }
                    need(!lost);
                });
                const warnCommittedPeers = () => {
                    for (const [node, peer] of pinned) {
                        try { logTerminalPeer(node, peer.mainConnectionIssue?.(), true); }
                        catch { /* Advisory only; never perform peer I/O here. */ }
                    }
                };
                const verifyUntouched = async plan => {
                    await terminalAuthority(plan);
                    await check('panel-unchanged-main', async () => {
                        for (const [node, expected] of untouchedPins) need(await pinned.get(node).readMainSha256() === expected);
                    });
                    await check('panel-lock-authority', locked);
                };
                const checkScope = async (expected, session) => {
                    const fresh = await scope(session);
                    need(equal(fresh.ids, ids) && fresh.rows.length === original.rows.length &&
                        fresh.rows.every(({ bytes, row }) => {
                            const pin = expected.get(String(row._id));
                            return pin && image(unpack(bytes, typed), pin.written).equals(pin.bytes);
                        }), changed);
                    return fresh.rows;
                };
                const preimages = new Map(original.rows.map(({ bytes, row }) => {
                    const exact = unpack(bytes, typed);
                    need(BSON.serialize(exact).equals(bytes), changed);
                    return [String(row._id), { bytes: image(exact) }];
                }));
                const checkStates = async session => need(equal(await readStates(ids, session), states), 'REBUILD_L2TP_STATE_TRANSITION');
                // Also recheck admission's DB scope before the adapter can
                // dispatch, but don't touch any business records here.
                await checkScope(preimages);
                await checkStates();
                if (membership) need(cardImage(await readMainPublicationNode(Node, selectedNode)).equals(cardPreimage), changed);
                const publicationEvidence = createMainPublicationEvidence({ Link, Node, State });
                const stateSnapshot = await publicationEvidence.snapshotStates(ids);
                await locked();
                let terminal, publicationIdentity, consumed = false, published = false;
                const progress = joined?.progress;
                const displayNames = progress && new Map(nodes.map(node => [String(node._id), node.name]));
                const result = await runJournaledMainApply({ journal, artifacts, transitions, heldNodeIds: ids, retain, verifyFence: fenced,
                    openWindow, verifySnapshot, verifyAgentEndpoint, readAgentManagedFlows, syncNodeUsers, prove, observe, terminalAuthority, warnCommittedPeers,
                    ...(progress && { progress, displayName: id => displayNames.get(id) }),
                    async verifyTerminal(ctx, latest) {
                        terminal = undefined;
                        await verifyUntouched(ctx.plan);
                        // A verifier gets a copy, not the snapshots the adapter
                        // will hash. Missing unchanged-host evidence is unknown,
                        // not affirmative mismatch or permission to invert.
                        const proof = await check('panel-terminal-observer', () => verifyTerminal(ctx, structuredClone(latest)));
                        if (proof === false) return false;
                        checkSync('panel-terminal-evidence', () => need(Buffer.isBuffer(proof?.evidence) && proof.evidence.length > 0));
                        const unchanged = proof.unchangedMainPins;
                        let confirmed, subscriberUpdate;
                        if (ctx.direction === 'forward') {
                            checkSync('panel-terminal-pin-roster', () => need(unchanged instanceof Map && equal(unchanged, untouchedPins) &&
                                latest.size === touched.size && [...touched].every(n => latest.has(n))));
                            confirmed = new Map([...latest].map(([n, snap]) => [n, digest(Buffer.from(snap.data, 'base64'))]));
                            if (membership) subscriberUpdate = checkSync('panel-terminal-subscriber-publication', () => {
                                // Only the original ACK reopened by the adapter
                                // and independently verified above may publish.
                                const main = JSON.parse(Buffer.from(latest.get(selectedNode).data, 'base64'));
                                const update = prepareExtraPublication(publicationCard, main, membership)?.update;
                                need(update);
                                return update;
                            });
                        }
                        const pins = confirmed && new Map([...confirmed, ...unchanged]);
                        // Bind the panel's exact publication pins (including
                        // untouched MAINs) into the journaled terminal artifact.
                        const manifest = ids.map(n => [n, pinned.get(n).digest, pins?.get(n) ?? null]);
                        const bytes = Buffer.concat([Buffer.from(JSON.stringify(mainTerminalManifest(ctx.direction, manifest, selectedNode)) + '\n'), proof.evidence]);
                        terminal = { ctx, confirmed, pins, subscriberUpdate, digest: digest(bytes) };
                        return bytes;
                    },
                    // The only caller is this invocation's real journaled
                    // adapter, after a durable terminal record and drained writer.
                    async settle(status, changedPins, plan, verifyHolds) {
                        checkSync('panel-settlement-invocation', () => need(!consumed && terminal && equal(terminal.ctx.plan, plan)));
                        consumed = true; // before any await; no settlement replay
                        await verifyUntouched(plan);
                        const final = checkSync('panel-settlement-journal', () => journal.read(plan.scope));
                        const terminalFence = async (all = true) => {
                            if (all) await verifyHolds();
                            else await check('panel-lock-authority', locked);
                            const live = checkSync('panel-settlement-journal', () => {
                                const live = journal.read(plan.scope);
                                need(live && equal(live.plan, plan) && live.status === status && live.head === final?.head &&
                                    !live.pending && live.terminalProof);
                                return live;
                            });
                            if (all) checkSync('panel-settlement-artifact', () =>
                                need(digest(artifacts.read(terminal.ctx, 'confirmed', live.terminalProof)) === terminal.digest));
                        };
                        await terminalFence();
                        if (status === 'rolled-back' && terminal.ctx.direction === 'rollback') return true;
                        checkSync('panel-publication-pins', () => need(status === 'applied' && terminal.ctx.direction === 'forward' &&
                            equal(changedPins, terminal.confirmed)));
                        const updates = checkSync('panel-publication-build', () =>
                            new Map(links.map(link => [String(link._id), publication(link, roles, terminal.pins)])));
                        const postimages = new Map();
                        const business = new Map();
                        let entered = false, committing = false, commitAcknowledged = false, cardBusiness;
                        try {
                            await transactOnce(Link, State, async session => {
                                entered = true;
                                await terminalFence();
                                const fresh = await check('mongo-transaction-preimage', () => checkScope(preimages, session));
                                await check('mongo-transaction-state', () => checkStates(session));
                                const cardBefore = membership && await check('mongo-subscriber-preimage', async () => {
                                    const row = await readMainPublicationNode(Node, selectedNode, session);
                                    need(cardImage(row).equals(cardPreimage), changed);
                                    return row;
                                });
                                for (const { bytes, row } of fresh) {
                                    const expected = checkSync('mongo-publication-cas-image', () => {
                                        const exact = unpack(bytes, typed);
                                        need(BSON.serialize(exact).equals(bytes), changed);
                                        return exact;
                                    });
                                    const update = updates.get(String(row._id));
                                    await terminalFence(false);
                                    await check('mongo-publication-write', async () => {
                                        const ack = await Link.collection.updateMany({ _id: row._id,
                                            $expr: { $eq: ['$$ROOT', { $literal: expected }] } }, update,
                                        { session, collation: { locale: 'simple' } });
                                        need(ack?.acknowledged === true && ack.matchedCount === 1 && ack.modifiedCount === 1, changed);
                                    });
                                    checkSync('mongo-publication-postimage-build', () => {
                                        Object.assign(expected, unpack(BSON.serialize(update.$set), typed));
                                        for (const key of Object.keys(update.$unset)) delete expected[key];
                                        const written = [...Object.keys(update.$set), ...Object.keys(update.$unset)];
                                        postimages.set(String(row._id), { bytes: image(expected, written), written });
                                        business.set(String(row._id), { bytes: image(expected) });
                                    });
                                }
                                await check('mongo-transaction-postimage', () => checkScope(postimages, session));
                                if (membership) {
                                    await terminalFence(false);
                                    await check('mongo-subscriber-write', async () => {
                                        need(terminal.subscriberUpdate);
                                        // Exact typed read in this same snapshot
                                        // precedes the full raw CAS; Mongo also
                                        // rejects concurrent same-row writers.
                                        const ack = await Node.collection.updateMany({ _id: cardBefore._id,
                                            $expr: { $eq: ['$$ROOT', { $literal: cardBefore }] } }, terminal.subscriberUpdate,
                                        { session, collation: { locale: 'simple' }, timeoutMS: 5000 });
                                        need(ack?.acknowledged === true && ack.matchedCount === 1 && ack.modifiedCount === 1, changed);
                                    });
                                    await check('mongo-subscriber-postimage', async () => {
                                        const expected = { ...cardBefore, ...unpack(BSON.serialize(terminal.subscriberUpdate.$set ?? {}), typed) };
                                        for (const key of Object.keys(terminal.subscriberUpdate.$unset ?? {})) delete expected[key];
                                        const actual = await readMainPublicationNode(Node, selectedNode, session);
                                        need(cardImage(actual, true).equals(cardImage(expected, true)), changed);
                                        cardBusiness = cardImage(expected);
                                    });
                                }
                                const staged = { journal, artifacts, plan, head: final.head, linkId, nodeIds: ids };
                                await check('mongo-publication-evidence', () => publicationEvidence.stage({ ...staged, session,
                                    proofSha256: terminal.digest, business, stateSnapshot, cardBusiness }));
                                await terminalFence(); // last await inside the one-shot transaction
                            }, () => {
                                // Close the await gap after the last full fence.
                                checkCommitConnections();
                                committing = true;
                            }, () => {
                                commitAcknowledged = true;
                                // Exact original sockets cannot reconnect in
                                // place. A loss observed at ACK is not an idle
                                // peer failure known to occur after COMMIT.
                                checkCommitConnections();
                            });
                        } catch (err) {
                            if (!entered) logTerminalCheck('mongo-transaction-start');
                            else if (err instanceof AcknowledgedCommitCleanupError) logTerminalCheck('mongo-commit-cleanup');
                            else if (committing && !commitAcknowledged) logTerminalCheck('mongo-commit-ack');
                            throw err;
                        }
                        // The transaction proves all fields we wrote (including
                        // health resets). Once it commits, independent health
                        // writers may legitimately replace those advisory fields.
                        // Prove the same typed business image, not their samples.
                        await check('mongo-majority-postimage', () => checkScope(business));
                        await check('mongo-majority-state', () => checkStates());
                        if (membership) await check('mongo-subscriber-majority-postimage', async () =>
                            need(cardImage(await readMainPublicationNode(Node, selectedNode)).equals(cardBusiness), changed));
                        await check('panel-cache-invalidate', () => membership ? invalidate({ subscriberPublication: true }) : invalidate());
                        publicationIdentity = { identity: plan, journal, artifacts, head: final.head, nodeIds: ids };
                        published = true;
                        return true;
                    },
                    async verifyPublication(status) {
                        if (status === 'applied') {
                            await check('mongo-handback-postimage', () => publicationEvidence.verify(publicationIdentity));
                        }
                    },
                });
                need((result.status !== 'applied' || published) && (result.status !== 'not-dispatched' || !consumed),
                    'REBUILD_MAIN_CUTOVER_UNRESOLVED');
                return result;
            });
        });
    };
}

module.exports = { createSerialApply };
