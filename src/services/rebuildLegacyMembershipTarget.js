'use strict';

const { isDeepStrictEqual: equal } = require('node:util');
const { buildAgentConfig } = require('./buildAgentConfig');
const { exactExtraRows, prepareExtraPublication, subscriberTag } = require('./rebuildExtraInboundPublication');
const { publicationDescriptor, digest } = require('./rebuildMembershipResolution');
const { profileBytes, profileSha256 } = require('./rebuildTransport');
const { stockSyncIsNoop } = require('./rebuildTransitMainApply');

const sha = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const unsupported = () => Object.assign(new Error('REBUILD_MEMBERSHIP_LEGACY_UNSUPPORTED'), {
    code: 'REBUILD_MEMBERSHIP_LEGACY_UNSUPPORTED',
});
const need = value => { if (!value) throw unsupported(); };

function legacyMembershipChange(card) {
    const primary = card.xray?.inboundTag || 'vless-in';
    const prior = exactExtraRows(card);
    const desired = card.xray?.extraInbounds ?? [];
    need(prior && Array.isArray(desired) && subscriberTag(primary));
    const before = prior.map(row => row.tag);
    const after = desired.map(row => row?.inboundTag);
    need(after.every(subscriberTag) && !after.includes(primary) && !before.includes(primary) &&
        new Set(after).size === after.length);
    const added = after.filter(tag => !before.includes(tag));
    const removed = before.filter(tag => !after.includes(tag));
    need(added.length + removed.length === 1 &&
        equal(before.filter(tag => !removed.includes(tag)), after.filter(tag => !added.includes(tag))));
    const addition = desired.find(row => row.inboundTag === added[0]);
    need(addition?.exitLinkId == null && addition?.relayExitNodeId == null);
    return {nodeId: String(card._id), added, removed, edited: []};
}

function legacyMembershipTarget({ card, change, candidates, users, accessLogs, transports, links, coreIdentities, verify }) {
    const byNode = new Map();
    for (const {nodeId, profile, config} of candidates) {
        const pair = byNode.get(nodeId) ?? {};
        need(transports.has(nodeId) && ['main','bridge'].includes(profile) && config && !Object.hasOwn(pair,profile));
        pair[profile] = config;
        byNode.set(nodeId,pair);
    }
    need(byNode.size === transports.size && [...byNode.values()].every(pair => pair.main && pair.bridge));
    const {nodeId} = change;
    const {main,bridge} = byNode.get(nodeId);
    const {update} = prepareExtraPublication(card,main,change) ?? {};
    need(update);
    const publication = publicationDescriptor(change,update);

    const {agentToken, agentPort = 62080, agentTls, apiPort = 61000} = card.xray;
    need(typeof agentToken === 'string' && agentToken && Number.isInteger(agentPort) && agentPort > 0 &&
        agentPort <= 65535 && apiPort === 61000 && typeof accessLogs?.enabled === 'boolean');
    const build = logs => buildAgentConfig(card,agentToken,agentPort,apiPort,agentTls !== false,logs);
    const agent = build(accessLogs);
    const flows = agent.inbounds.map(({tag,flow}) => [tag,flow]);
    const tags = flows.map(([tag]) => tag);
    const mainBytes = Buffer.from(profileBytes(main));
    need(tags.length <= 16 && new Set(tags).size === tags.length &&
        equal(main.inbounds.filter(row => subscriberTag(row.tag)).map(row => row.tag),tags) &&
        flows.every(([,flow]) => ['', 'xtls-rprx-vision'].includes(flow)) &&
        stockSyncIsNoop(mainBytes,tags,new Map(flows),users.map(user => ({id:user.xrayUuid,email:user.userId,flow:''}))));

    // Stock Install omits access_logs. Stock Refresh can add the exact disabled
    // block. Both permitted targets are derived entirely from panel inputs.
    const variants = accessLogs.enabled ? [agent] : [agent,build(undefined)];
    const agentHashes = variants.map(config => profileSha256(JSON.stringify(config,null,2)));
    const target = Object.freeze({main:profileSha256(mainBytes),bridge:profileSha256(profileBytes(bridge)),
        agent:Object.freeze(agentHashes),flows:digest(flows)});
    const profiles = [...byNode].sort(([a],[b]) => a.localeCompare(b)).map(([id,pair]) =>
        [id,profileSha256(profileBytes(pair.main)),profileSha256(profileBytes(pair.bridge))]);
    const fingerprint = digest({target,publication,profiles,cores:[...coreIdentities].sort(([a],[b]) => a.localeCompare(b))});

    async function exact(reader, profile, pin, expected) {
        try {
            return sha(pin?.[0]) && equal(await reader.readExact(profile,pin[0]),expected);
        } catch {
            return false;
        }
    }
    return {target,update,publication,fingerprint,async compare({reader,pair,observed,peers}) {
        await verify();
        const mismatches = [];
        // Stock user persistence can reserialize MAIN. Preserve exact JSON
        // values and array order while accepting different whitespace or key order.
        if (reader !== transports.get(nodeId) || !await exact(reader,'main',pair?.[0],main)) mismatches.push('main');
        // BRIDGE has no post-Apply serializer. Require the actual write bytes.
        if (reader !== transports.get(nodeId) || pair?.[1]?.[0] !== target.bridge ||
            !await exact(reader,'bridge',pair[1],bridge)) mismatches.push('bridge');
        if (!agentHashes.includes(observed?.agentConfigPin?.sha256) || !Array.isArray(observed?.flows) ||
            digest(observed.flows) !== target.flows) mismatches.push('agent');
        const expectedPeers = [...byNode.keys()].filter(id => id !== nodeId).sort();
        if (!Array.isArray(peers) || !peers.every(row => Array.isArray(row) && row.length === 2) ||
            !equal(peers.map(([id]) => id).sort(),expectedPeers)) mismatches.push('peer');
        else for (const [id,pins] of peers) {
            const expected = byNode.get(id), host = transports.get(id);
            if (links.some(row => String(row.portalNode) === id && row.rebuildAppliedMainSha256 !== pins?.[0]?.[0]) ||
                !await exact(host,'main',pins?.[0],expected.main) || !await exact(host,'bridge',pins?.[1],expected.bridge)) {
                mismatches.push('peer');
                break;
            }
        }
        await verify();
        return mismatches;
    }};
}

module.exports = { legacyMembershipChange, legacyMembershipTarget, unsupported };
