'use strict';

const { projectSubscriptionExtra } = require('../utils/subscriptionNodeProjection');
const { createHash } = require('node:crypto');
const { linkSnapshotBytes } = require('./rebuildLinkSnapshot');

const publicationField = 'rebuildAppliedExtraInbounds';
const tagOk = tag => typeof tag === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u.test(tag) && tag === tag.trim();
const portOk = port => Number.isInteger(port) && port > 0 && port <= 65535;
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const strings = list => list.every(value => typeof value === 'string');
const scalar = value => typeof value === 'string' || typeof value === 'boolean' || value === null ||
    Array.isArray(value) && strings(value);
const endpointFields = ['ip', 'domain', 'sni', 'tlsSource'];
const pickEndpoint = source => Object.fromEntries(endpointFields.filter(key => typeof source[key] === 'string')
    .map(key => [key, source[key]]));
const extraEndpointForCard = card => pickEndpoint({ip: card.ip, domain: card.domain, sni: card.sni, tlsSource: card.xray?.tlsSource});

function managedInboundSha256(inbound) {
    if (!Array.isArray(inbound.settings?.clients)) return;
    const {clients, ...settings} = inbound.settings;
    return createHash('sha256').update(linkSnapshotBytes({inbound: {...inbound, settings}})).digest('hex');
}

function appliedExtraRows(card) {
    const value = card?.[publicationField];
    if (card?.type !== 'xray' || card.active !== true || !['portal', 'standalone'].includes(card.cascadeRole) ||
        card.useCustomConfig || !record(value) || value.v !== 1 || typeof card.ip !== 'string' || value.ip !== card.ip ||
        !Array.isArray(value.extras) || !value.extras.length) return [];
    const tags = new Set(), rows = [];
    for (const row of value.extras) {
        if (!record(row) || !tagOk(row.tag) || tags.has(row.tag) || !record(row.client) || !portOk(row.client.port) ||
            typeof row.inboundSha256 !== 'string' || !/^[a-f0-9]{64}(?![\s\S])/.test(row.inboundSha256) ||
            !record(row.endpoint) || row.endpoint.ip !== value.ip) return [];
        const client = projectSubscriptionExtra(row.client);
        if (Object.entries(client).some(([key, value]) => key !== 'port' && !scalar(value))) return [];
        rows.push({tag: row.tag, client, endpoint: pickEndpoint(row.endpoint), inboundSha256: row.inboundSha256});
        tags.add(row.tag);
    }
    return rows;
}

function prepareExtraPublication(card, main, change) {
    if (!card || !main || change.nodeId !== String(card._id) || !Array.isArray(main.inbounds) ||
        !['portal', 'standalone'].includes(card.cascadeRole) || typeof card.ip !== 'string' || !card.ip) return;
    const prior = appliedExtraRows(card);
    const desired = Array.isArray(card.xray?.extraInbounds) ? card.xray.extraInbounds : [];
    const tags = new Set([...change.added, ...change.edited]);
    const removed = new Set(change.removed);
    const byTag = new Map(prior.filter(row => !removed.has(row.tag)).map(row => [row.tag, row]));
    const endpoint = extraEndpointForCard(card);
    for (const tag of tags) {
        const source = desired.filter(row => row?.inboundTag === tag);
        const inbound = main.inbounds.filter(row => row?.tag === tag);
        if (!tagOk(tag) || source.length !== 1 || inbound.length !== 1 || inbound[0].protocol !== 'vless' ||
            !portOk(source[0].port) || inbound[0].port !== source[0].port || !record(inbound[0].settings) ||
            tag === (card.xray.inboundTag || 'vless-in')) return;
        const client = projectSubscriptionExtra(source[0]);
        client.security ??= inbound[0].streamSettings?.security;
        byTag.set(tag, {tag, client, endpoint, inboundSha256: managedInboundSha256(inbound[0])});
    }
    // Render in the actual installed inbound order, not reordered draft rows.
    const extras = main.inbounds.flatMap(row => byTag.has(row.tag) ? [byTag.get(row.tag)] : []);
    if (extras.length !== byTag.size || extras.some(row => !main.inbounds.some(i => i.tag === row.tag &&
        i.protocol === 'vless' && i.port === row.client.port))) return;
    const value = {v: 1, ip: card.ip, extras};
    if (extras.length && appliedExtraRows({...card, [publicationField]: value}).length !== extras.length) return;
    if (!extras.length && !Object.hasOwn(card, publicationField)) return {};
    return {update: extras.length ? {$set: {[publicationField]: value}} : {$unset: {[publicationField]: ''}}};
}

// Draft fields (including extras, domain and TLS hints) do not revoke the
// old publication. Only a card identity/owner transition does; an ordinary
// disable/enable filters availability without destroying the receipt.
function revokesExtraPublication(node, updates) {
    return node?.type === 'xray' && ['ip', 'type', 'cascadeRole', 'useCustomConfig'].some(key =>
        Object.hasOwn(updates, key) && (updates[key] == null ? updates[key] : node.schema.path(key).cast(updates[key])) !== node.get(key));
}
const extraPublicationUnset = (node, updates) => revokesExtraPublication(node, updates)
    ? {$unset: {[publicationField]: ''}} : {};

module.exports = {publicationField, appliedExtraRows, prepareExtraPublication, managedInboundSha256,
    extraEndpointForCard, revokesExtraPublication, extraPublicationUnset};
