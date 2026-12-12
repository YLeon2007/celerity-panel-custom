'use strict';

const { isDeepStrictEqual: equal } = require('node:util');
const { mainCardBinding, observeMain } = require('./rebuildMainAuthority');
const { observeProfilePins } = require('./rebuildOrdinaryLifecycle');
const { linkSnapshotBytes, fullLinkRead } = require('./rebuildLinkSnapshot');
const { publicationField, prepareExtraPublication } = require('./rebuildExtraInboundPublication');
const { PRIVATE_KEY_SELECT } = require('../utils/vlessEncryption');
const { PIN_FIELD, planSharedRelayMembership } = require('./rebuildExtraInboundExitStore');
const { compileRebuildGraph } = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { createMembershipResolution, publicationPreimage, digest } = require('./rebuildMembershipResolution');
const { membershipWriterDrained } = require('./rebuildMembershipWriterFence');
const { realityEndpoints } = require('./rebuildRealityFingerprint');
const { legacyMembershipChange } = require('./rebuildLegacyMembershipTarget');
const { componentFor } = require('./rebuildCoordinator');
const { observeAgentHealth } = require('./rebuildAgentHealth');

const fail = code => Object.assign(new Error(code), { code });
const sortEntries = rows => [...rows].sort(([a], [b]) => a.localeCompare(b));
const active = row => row.active === true && !row.rebuildDelete;
const rolesFor = cards => new Map(cards.map(card => [String(card._id),card.role ?? card.cascadeRole]));

function createMembershipRecoveryAdapter({ Link, Node, locks, installedStates, openTransports, usingTransports,
    ordinaryRelayPeers, relayBindingIdentity, verifyTunnelTrust, assertNoRelayAccountIntent, invalidate, settle,
    recomposeLegacy, sync }) {
    const hosts = (bindings, cores) => digest({
        bindings: sortEntries(bindings).map(([id,grant]) => [id,relayBindingIdentity(grant)]), cores: sortEntries(cores),
    });
    function business(cards, links, states, ids) {
        const incident = links.filter(row => ids.includes(String(row.portalNode)) || ids.includes(String(row.bridgeNode)))
            .sort((a,b) => String(a._id).localeCompare(String(b._id)));
        return digest({ cards: sortEntries(cards.map(card => [String(card._id), mainCardBinding(card), card.domain,
            card.port, card.sni, card.groups, card.xray, card[PIN_FIELD], publicationPreimage(card)])),
        links: incident.map(row => linkSnapshotBytes(row)), states: sortEntries(states) });
    }
    async function snapshot(ids, session) {
        const use = query => (session ? query.session(session) : query.read('primary').readConcern('majority')).lean();
        const cards = await use(Node.find({_id:{$in:ids}}).select(`+xray.manualKey ${PRIVATE_KEY_SELECT} +${PIN_FIELD} +${publicationField}`));
        const links = await use(Link.find({}, null, fullLinkRead));
        const states = await installedStates(ids, {session});
        return { cards, links, states, business: business(cards,links,states,ids) };
    }
    async function settleFromEvidence({ e, current, session, applied }) {
        const ids = [e.nodeId,...e.peers.map(([id]) => id)];
        const {business:observed,cards,links} = await snapshot(ids,session);
        if (observed !== e.business) throw fail('REBUILD_LINK_CHANGED');
        if (!applied) return;
        if (!current.update || digest(current.update) !== e.publication.sha256) throw fail('REBUILD_LINK_CHANGED');
        await settle({ links:links.filter(row => active(row) && ids.includes(String(row.bridgeNode))),
            roles:rolesFor(cards), nodeId:e.nodeId, mainSha256:current.mainSha256 ?? e.target.main,
            card:cards.find(row => String(row._id) === e.nodeId), update:current.update, session });
    }
    async function observeLegacy(old, verify) {
        await verify();
        await assertNoRelayAccountIntent();
        // The v1 row has no selector. Only an unambiguous pending ordinary
        // membership change in the saved portal cards can select a component.
        const portals = await Node.find({type:'xray',active:true,cascadeRole:'portal',useCustomConfig:{$ne:true}})
            .select(`xray.inboundTag xray.extraInbounds ip active type cascadeRole +${publicationField}`)
            .read('primary').readConcern('majority').lean();
        const possible = portals.flatMap(card => {
            try { return [legacyMembershipChange(card).nodeId]; } catch { return []; }
        });
        if (possible.length !== 1 || old.preimage && old.preimage.nodeId !== possible[0]) return {reason:'evidence-missing'};
        const [nodeId] = possible;
        const inventory = await Link.find({},null,fullLinkRead).read('primary').readConcern('majority').lean();
        const ids = componentFor(inventory,[nodeId]);
        if (ids.length < 2 || ids.length > 128) return {reason:'evidence-missing'};
        const original = await snapshot(ids);
        const card = original.cards.find(row => String(row._id) === nodeId);
        const transports = new Map(), bindings = new Map();
        return usingTransports(transports, async () => {
            await openTransports(original.cards,original.states,transports,bindings,verify,undefined,true);
            const reader = transports.get(nodeId);
            const compose = current => recomposeLegacy({...current,transports,bindings,verify,nodeId});
            async function sample() {
                await verify();
                const main = await observeMain(reader,card,true,true), pair = await observeProfilePins(reader);
                if (!equal([main.main,main.generation],pair[0])) throw fail('REBUILD_READBACK_MISMATCH');
                const peers = [];
                for (const id of ids) if (id !== nodeId) peers.push([id,await observeProfilePins(transports.get(id))]);
                return {main,pair,peers};
            }
            const target = await compose(original);
            const first = await sample();
            const profiles = await target.compare({reader,pair:first.pair,observed:first.main,peers:first.peers});
            const preimage = old.preimage;
            const before = preimage && preimage.main === first.pair[0][0] && preimage.bridge === first.pair[1][0] &&
                preimage.agent === first.main.agentConfigPin.sha256 && !profiles.includes('peer');
            if (profiles.length && !before) return {reason:'mismatch',profiles};
            if (before && !profiles.length) return {reason:'mismatch'};
            if (!first.main.xrayLoadedMain || !await observeAgentHealth(sync, card, { guard: async () => {
                await verify();
                if (await reader.verifyMainConnection() !== true) throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                await verify();
            } })) return {reason:'unconfirmed'};
            const second = await sample(), current = await snapshot(ids);
            if (!equal(first,second) || current.business !== original.business ||
                (await compose(current)).fingerprint !== target.fingerprint) return {reason:'mismatch'};
            await verify();
            return {status:before ? 'not-dispatched' : 'succeeded',async settle(session) {
                const latest = await snapshot(ids,session);
                if (latest.business !== original.business) throw fail('REBUILD_LINK_CHANGED');
                if (before) return;
                await settle({ links:latest.links.filter(row => active(row) && ids.includes(String(row.bridgeNode))),
                    roles:rolesFor(latest.cards), nodeId, mainSha256:first.pair[0][0],
                    card:latest.cards.find(row => String(row._id) === nodeId), update:target.update, session });
            }};
        });
    }
    const resolution = createMembershipResolution({ Link, Node, locks, invalidate, settle: settleFromEvidence,
        observeLegacy: recomposeLegacy && observeLegacy,
        async observe(e, verify) {
            const ids = [e.nodeId,...e.peers.map(([id]) => id)];
            await verify();
            await assertNoRelayAccountIntent();
            const current = await snapshot(ids);
            if (current.business !== e.business) return { reason:'mismatch' };
            const { cards, links, states } = current;
            const activeLinks = links.filter(row => ids.includes(String(row.portalNode)) && ids.includes(String(row.bridgeNode)) && active(row));
            const card = cards.find(row => String(row._id) === e.nodeId);
            const transports = new Map(), bindings = new Map();
            return usingTransports(transports, async () => {
                await openTransports(cards, states, transports, bindings, verify, undefined, true);
                const cores = new Map();
                const realityIds = new Set(activeLinks.filter(link => link.tunnelSecurity === 'reality')
                    .flatMap(link => Object.values(realityEndpoints(link))));
                for (const [id,host] of transports) {
                    if (!realityIds.has(id)) { await host.requireSupportedCore(); continue; }
                    const {version,buildDigest} = await host.requireSupportedCoreIdentity();
                    cores.set(id, [version,buildDigest]);
                }
                if (!ordinaryRelayPeers(e.nodeId,states,bindings,rolesFor(cards)) || hosts(bindings,cores) !== e.hosts)
                    return { reason:'mismatch' };
                await verifyTunnelTrust(activeLinks, transports);
                const reader = transports.get(e.nodeId);
                async function sample() {
                    await verify();
                    if (!await membershipWriterDrained(reader,e.writerFence)) return null;
                    const main = await observeMain(reader,card,true,true), pair = await observeProfilePins(reader);
                    if (!equal([main.main,main.generation],pair[0])) throw fail('REBUILD_READBACK_MISMATCH');
                    const peers = [];
                    for (const [id] of e.peers) peers.push([id,await observeProfilePins(transports.get(id))]);
                    return { main, pair, peers };
                }
                const first = await sample();
                if (!first) return { reason:'busy' };
                const { main, pair, peers } = first;
                const image = { main:pair[0][0], bridge:pair[1][0], agent:main.agentConfigPin.sha256, flows:digest(main.flows) };
                let update;
                if (equal(image,e.target)) {
                    const config = await reader.readExact('main',e.target.main);
                    const {kind,tag} = e.publication;
                    update = prepareExtraPublication(card,config,{nodeId:e.nodeId,edited:[],
                        added:kind === 'add' ? [tag] : [], removed:kind === 'drop' ? [tag] : []})?.update;
                    if (update && kind === 'add' && card.xray?.extraInbounds?.some(row => row.inboundTag === tag && row.relayExitNodeId != null)) {
                        const graph = compileRebuildGraph({ nodes:cards, links:activeLinks, affectedNodeIds:ids, refuseAmbiguousDefault:true });
                        const relayMembership = planSharedRelayMembership(graph,e.nodeId,tag);
                        if (!relayMembership || !config.routing?.rules?.some(rule => equal(rule,relayMembership.rule))) return { reason:'mismatch' };
                        update.$set[PIN_FIELD] = relayMembership.pins;
                    }
                    if (!update || digest(update) !== e.publication.sha256) return { reason:'mismatch' };
                }
                const second = await sample();
                if (!second) return { reason:'busy' };
                if (!equal(first,second)) return { reason:'mismatch' };
                return { image, peers, xray:digest(main.xray), xrayLoadedMain:main.xrayLoadedMain, update };
            });
        },
    });
    return { ...resolution, snapshot, business, hosts, settleFromEvidence };
}

module.exports = { createMembershipRecoveryAdapter };
