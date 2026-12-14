'use strict';

const { projectSubscriptionExtra } = require('../utils/subscriptionNodeProjection');
const { createHash } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { linkSnapshotBytes } = require('./rebuildLinkSnapshot');

const publicationField = 'rebuildAppliedExtraInbounds';
const tagOk = tag => typeof tag === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u.test(tag) && tag === tag.trim();
// Subscriber identities are not aliases for management or transport artifacts.
const subscriberTag = tag => tagOk(tag) && !/^(?:API(?:_INBOUND)?$|bridge-conn-|conn-down-|fwd-|tunnel-|cascade-|rebuild-|relay-l2tp-)/i.test(tag);
const primaryTag = card => card.xray?.inboundTag || 'vless-in';
const portOk = port => Number.isInteger(port) && port > 0 && port <= 65535;
const securityOk = value => ['none', 'reality', 'tls'].includes(value);
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const ownsExtras = card => card?.type === 'xray' && card.active === true && ['portal', 'standalone'].includes(card.cascadeRole) &&
    (card.useCustomConfig === undefined || card.useCustomConfig === false) && typeof card.ip === 'string' && !!card.ip;
const strings = list => list.every(value => typeof value === 'string');
const scalar = value => typeof value === 'string' || typeof value === 'boolean' || value === null ||
    Array.isArray(value) && strings(value);
const endpointFields = ['ip', 'domain', 'sni', 'tlsSource'];
const pickEndpoint = source => Object.fromEntries(endpointFields.filter(key => typeof source[key] === 'string')
    .map(key => [key, source[key]]));
const extraEndpointForCard = card => pickEndpoint({ip: card.ip, domain: card.domain, sni: card.sni, tlsSource: card.xray?.tlsSource});

function managedInboundSha256(inbound) {
    if (!Array.isArray(inbound?.settings?.clients)) return;
    const {clients, ...settings} = inbound.settings;
    return createHash('sha256').update(linkSnapshotBytes({inbound: {...inbound, settings}})).digest('hex');
}

function appliedExtraRows(card) {
    const value = card?.[publicationField];
    if (!ownsExtras(card) || !record(value) || value.v !== 1 || value.ip !== card.ip ||
        !Array.isArray(value.extras) || !value.extras.length) return [];
    const tags = new Set(), ports = new Set(), rows = [];
    for (const row of value.extras) {
        if (!record(row) || !subscriberTag(row.tag) || tags.has(row.tag) || !record(row.client) || !portOk(row.client.port) ||
            ports.has(row.client.port) || !securityOk(row.client.security) ||
            typeof row.inboundSha256 !== 'string' || !/^[a-f0-9]{64}(?![\s\S])/.test(row.inboundSha256) ||
            !record(row.endpoint) || row.endpoint.ip !== value.ip) return [];
        const client = projectSubscriptionExtra(row.client);
        if (Object.entries(client).some(([key, value]) => key !== 'port' && !scalar(value))) return [];
        rows.push({tag: row.tag, client, endpoint: pickEndpoint(row.endpoint), inboundSha256: row.inboundSha256});
        tags.add(row.tag);
        ports.add(row.client.port);
    }
    return rows;
}

// Unlike the read projection, malformed-present is not equivalent to absent.
// Writers may neither synthesize Drop authority nor overwrite a bad preimage.
function exactExtraRows(card) {
    const rows = appliedExtraRows(card);
    if (!Object.hasOwn(card, publicationField)) return rows;
    if (rows.length && equal(card[publicationField], {v: 1, ip: card.ip, extras: rows})) return rows;
}

const matchesExtraReceipt = (row, inbound) => inbound?.tag === row.tag && inbound.protocol === 'vless' &&
    inbound.port === row.client.port && inbound.streamSettings?.security === row.client.security &&
    managedInboundSha256(inbound) === row.inboundSha256;

const namingFields = ['label', 'uniqueName', 'flag'];
const extraNaming = row => Object.fromEntries(namingFields.filter(field => row[field] !== undefined)
    .map(field => [field, row[field]]));
const validNaming = row => (row.label == null || typeof row.label === 'string') &&
    (row.uniqueName == null || typeof row.uniqueName === 'boolean') && (row.flag == null || typeof row.flag === 'string');
const displayLabel = value => typeof value === 'string'
    ? [...value.replace(/[\s\p{Cc}\p{Bidi_Control}]+/gu, ' ').trim()].slice(0, 64).join('') : null;
const displayUniqueName = value => typeof value === 'boolean' ? value : null;

function describeExtraNaming(prior, desired) {
    const rows = [];
    for (const {tag, client} of prior) {
        const drafts = desired.filter(row => row?.inboundTag === tag);
        if (drafts.length !== 1) continue;
        const before = extraNaming(client), after = extraNaming(drafts[0]);
        const changes = [];
        if ((before.label ?? '') !== (after.label ?? '')) changes.push({field:'label',
            before:displayLabel(before.label ?? ''), after:displayLabel(after.label ?? '')});
        if ((before.uniqueName ?? false) !== (after.uniqueName ?? false)) changes.push({field:'uniqueName',
            before:displayUniqueName(before.uniqueName ?? false), after:displayUniqueName(after.uniqueName ?? false)});
        if ((before.flag ?? '') !== (after.flag ?? '')) changes.push({field:'flag',
            before:displayLabel(before.flag ?? ''), after:displayLabel(after.flag ?? '')});
        if (changes.length) rows.push({tag, port:client.port, changes, patch:[tag,before,after]});
    }
    return rows;
}

function prepareExtraPublication(card, main, change) {
    if (!ownsExtras(card) || change?.nodeId !== String(card._id) || !Array.isArray(main?.inbounds) ||
        ![change.added, change.edited, change.removed].every(Array.isArray)) return;
    const prior = exactExtraRows(card);
    if (!prior) return;
    const named = change.named ?? [];
    const fingerprints = change.fingerprints ?? [];
    if (!Array.isArray(named) || !Array.isArray(fingerprints) || fingerprints.some(edit => !prior.some(row => row.tag === edit.tag))) return;
    const changed = [...change.added, ...change.edited, ...change.removed, ...named];
    const priorTags = new Set(prior.map(row => row.tag));
    if (new Set(changed).size !== changed.length || changed.some(tag => !subscriberTag(tag) || tag === primaryTag(card)) ||
        change.added.some(tag => priorTags.has(tag)) || [...change.edited, ...change.removed, ...named].some(tag => !priorTags.has(tag)) ||
        change.removed.some(tag => main.inbounds.some(row => row?.tag === tag))) return;
    const desired = Array.isArray(card.xray?.extraInbounds) ? card.xray.extraInbounds : [];
    const tags = new Set([...change.added, ...change.edited]);
    const removed = new Set(change.removed);
    const byTag = new Map(prior.filter(row => !removed.has(row.tag)).map(row => [row.tag, row]));
    for (const tag of named) {
        const source = desired.filter(row => row?.inboundTag === tag);
        if (source.length !== 1 || !validNaming(source[0]) || !validNaming(byTag.get(tag).client)) return;
        const row = byTag.get(tag), client = {...row.client};
        for (const field of namingFields) delete client[field];
        byTag.set(tag, {...row, client:{...client,...extraNaming(source[0])}});
    }
    const endpoint = extraEndpointForCard(card);
    for (const tag of tags) {
        const source = desired.filter(row => row?.inboundTag === tag);
        const inbound = main.inbounds.filter(row => row?.tag === tag);
        if (source.length !== 1 || !validNaming(source[0]) || inbound.length !== 1 || inbound[0].protocol !== 'vless' ||
            !portOk(source[0].port) || inbound[0].port !== source[0].port) return;
        const client = projectSubscriptionExtra(source[0]);
        client.security ??= inbound[0].streamSettings?.security;
        byTag.set(tag, {tag, client, endpoint, inboundSha256: managedInboundSha256(inbound[0])});
    }
    // The membership and naming writers never supply these choices. Keep the
    // existing fingerprint on settled rows unless the Preview includes it.
    for (const tag of change.edited) {
        const row = byTag.get(tag), old = prior.find(item => item.tag === tag).client;
        if (card.cascadeRole !== 'portal' || row.client.security !== 'reality') continue;
        for (const field of ['fingerprint', 'fingerprintPool']) {
            if (Object.hasOwn(old, field)) row.client[field] = old[field];
            else delete row.client[field];
        }
    }
    for (const {tag, choice} of fingerprints) {
        const row = byTag.get(tag);
        if (!row) return;
        byTag.set(tag, {...row, client: {...row.client, ...choice}});
    }
    // Render in the actual installed inbound order, not reordered draft rows.
    const extras = main.inbounds.flatMap(row => byTag.has(row.tag) ? [byTag.get(row.tag)] : []);
    if (extras.length !== byTag.size || extras.some(row => !matchesExtraReceipt(row, main.inbounds.find(i => i.tag === row.tag)))) return;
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
    exactExtraRows, matchesExtraReceipt, subscriberTag, extraEndpointForCard, extraNaming, describeExtraNaming,
    revokesExtraPublication, extraPublicationUnset};
