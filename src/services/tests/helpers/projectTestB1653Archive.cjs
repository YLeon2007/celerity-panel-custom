'use strict';

// Read-only extractor. The public result is an allowlist projection of the
// TEST B BSON and separately captured profile structure. Never print raw rows.
const assert = require('node:assert/strict');
const { readFileSync, readdirSync } = require('node:fs');
const { join } = require('node:path');
const { gunzipSync } = require('node:zlib');
const { mongo: { BSON } } = require('mongoose');
const { componentFor } = require('../../rebuildCoordinator');
const { matchesExtraReceipt, exactExtraRows } = require('../../rebuildExtraInboundPublication');

const archive = process.argv[2];
const dump = join(archive, 'dump', 'c3_rebuild_pp16');
const bsonFiles = readdirSync(dump).filter(name => name.endsWith('.bson.gz'));
assert.equal(bsonFiles.length, 34);
const hasCollection = name => bsonFiles.includes(`${name}.bson.gz`);
const read = name => {
    const bytes = gunzipSync(readFileSync(join(dump, `${name}.bson.gz`)));
    const rows = [];
    for (let offset = 0; offset < bytes.length;) {
        const length = bytes.readInt32LE(offset);
        assert.ok(length >= 5 && offset + length <= bytes.length);
        rows.push(BSON.deserialize(bytes.subarray(offset, offset + length)));
        offset += length;
    }
    return rows;
};
const nodeRows = read('hynodes');
const linkRows = read('cascadelinks');
const stateRows = read('relayl2tpstates');
const operationRows = read('rebuild_operations');
const locks = read('c3_rebuild_locks');
const publications = read('c3_rebuild_main_publications');
const nativeNames = ['c3_rebuild_main_recovery', 'c3_rebuild_membership_operations'];
assert.ok(nativeNames.every(name => !hasCollection(name)));
assert.equal(locks.length, 0);

const portal = nodeRows.find(row => row.cascadeRole === 'portal');
const roster = componentFor(linkRows, [String(portal._id)]);
const makeAliases = (rows, prefix) => new Map([...rows].sort((a, b) => String(a._id).localeCompare(String(b._id)))
    .map(({ _id }, index) => [String(_id), `${prefix}${String(index + 1).padStart(23, '0')}`]));
const nodeIds = makeAliases(nodeRows, 'a');
const linkIds = makeAliases(linkRows, 'b');
const stateIds = makeAliases(stateRows, 'c');
const allIds = new Map([...nodeIds, ...linkIds]);
const alias = value => {
    if (value === null) return null;
    const answer = allIds.get(String(value));
    assert.ok(answer, 'unmapped reference');
    return answer;
};
const pick = (row, keys) => Object.fromEntries(keys.split(' ').filter(key => Object.hasOwn(row, key))
    .map(key => [key, row[key]]));
const mapPresent = (row, key, transform) => Object.hasOwn(row, key) ? { [key]: transform(row[key]) } : {};
const mapExit = exit => exit === null ? null : { ...mapPresent(exit, 'nodeId', alias), ...pick(exit, 'relayGeo') };
const cards = nodeRows.map(row => ({ _id: alias(row._id), ...pick(row, 'type active cascadeRole useCustomConfig status port'),
    xray: { ...pick(row.xray, 'inboundTag security transport flow'),
        ...mapPresent(row.xray, 'extraInbounds', extras => extras.map(extra => ({
            ...pick(extra, 'inboundTag port transport security flow'), ...mapPresent(extra, 'relayExitNodeId', alias),
        }))) },
    ...mapPresent(row, 'rebuildExtraInboundRelayExitPins', pins => pins.map(pin => pin.startsWith('draft:')
        ? `draft:${alias(pin.slice('draft:'.length))}` : alias(pin))),
    ...mapPresent(row, 'rebuildAppliedExtraInbounds', pub => ({ ...pick(pub, 'v'), extras: pub.extras.map(row => ({
        ...pick(row, 'tag'), client: pick(row.client, 'port transport security flow'),
    })) })),
}));
// The compiler needs one real Geo selector per literal. Replace selector
// values consistently while retaining leaf presence, exact order and equality.
const geoAliases = new Map();
function geoAlias(value, kind) {
    const key = `${kind}/${value}`;
    if (!geoAliases.has(key)) {
        const index = geoAliases.size + 1;
        geoAliases.set(key, kind === 'geoip' ? `192.0.2.${index}` : `full:geo-${index}.invalid`);
    }
    return geoAliases.get(key);
}
const links = linkRows.map(row => ({ _id: alias(row._id), portalNode: alias(row.portalNode), bridgeNode: alias(row.bridgeNode),
    ...pick(row, 'active mode status autoDeploy priority tunnelPort tunnelProtocol tunnelSecurity tunnelEncryption tunnelTransport rebuildDelete rebuildDesiredEdited'),
    ...mapPresent(row, 'geoRouting', geo => ({ ...pick(geo, 'enabled'),
        ...mapPresent(geo, 'domains', values => values.map(value => geoAlias(value, 'domains'))),
        ...mapPresent(geo, 'geoip', values => values.map(value => geoAlias(value, 'geoip'))),
    })),
    ...mapPresent(row, 'rebuildApplied', applied => applied === null ? null : ({ ...pick(applied, 'mode protocol port'),
        ...mapPresent(applied, 'listener', alias) })),
    ...mapPresent(row, 'rebuildExit', mapExit), ...mapPresent(row, 'rebuildAppliedExit', mapExit),
}));
// State stores the node ID as its _id for some rows. Keep that identity when
// present and give an independent state ID its own alias otherwise.
const states = stateRows.map(row => ({ _id: nodeIds.get(String(row._id)) ?? stateIds.get(String(row._id)), node: alias(row.node),
    ...pick(row, 'desiredState status routingMode routingVersion routeGroup tproxyPort fwmark routeTable') }));

// Establish the capture aliases from original topology and the listener port
// in BRIDGE B6/B7. Address strings in MAIN and BSON never leave this process.
const ingress = linkRows.find(row => String(row.portalNode) === String(portal._id));
const relay = ingress.bridgeNode;
const downstream = linkRows.find(row => String(row.portalNode) === String(relay) &&
    nodeRows.some(node => String(node._id) === String(row.bridgeNode) && node.cascadeRole === 'relay')).bridgeNode;
const b = linkRows.find(row => String(row.portalNode) === String(downstream)).bridgeNode;
const b7 = portal.xray.extraInbounds[0].relayExitNodeId;
const b6 = roster.find(id => ![portal._id, relay, downstream, b7].some(value => String(value) === id));
assert.ok(String(b) === b6, 'capture bridge alias mismatch');
const observedIds = { p: portal._id, r: relay, b: downstream, b6, b7 };
assert.equal(new Set(Object.values(observedIds).map(String)).size, roster.length);
const hashSuffixes = new Map([...linkIds].map(([id, replacement]) => [id.slice(-8), replacement.slice(-8)]));
const unknownTags = new Map();
function configTag(tag) {
    if (tag.startsWith('relay-l2tp-')) return tag.replace(/[a-f0-9]{24}$/, raw => alias(raw));
    return tag.replace(/^(rebuild-rp-(?:conn|dial|egress|ingress)-|fwd(?:-hop)?-|rebuild-policy-(?:transit|portal)-)([a-f0-9]{8})(?=-|$)/,
        (_, prefix, suffix) => {
            if (hashSuffixes.has(suffix)) return prefix + hashSuffixes.get(suffix);
            if (!unknownTags.has(suffix)) unknownTags.set(suffix, (0xf0000000 + unknownTags.size).toString(16));
            return prefix + unknownTags.get(suffix);
        });
}
function observedConfig(source) {
    return {
        ...mapPresent(source, 'inbounds', rows => rows.map(row => ({ ...pick(row, 'protocol port'), tag: configTag(row.tag),
            ...mapPresent(row, 'streamSettings', value => pick(value, 'network security')) }))),
        ...mapPresent(source, 'outbounds', rows => rows.map(row => ({ ...pick(row, 'protocol'), tag: configTag(row.tag) }))),
        ...mapPresent(source, 'routing', routing => ({ rules: routing.rules.map(rule => ({ ...pick(rule, 'type'),
            ...mapPresent(rule, 'ruleTag', configTag), ...mapPresent(rule, 'outboundTag', configTag),
            ...mapPresent(rule, 'inboundTag', values => values.map(configTag)),
        })) })),
    };
}
const profiles = Object.entries(observedIds).flatMap(([name, id]) => ['main', 'bridge'].map(profile => {
    const config = JSON.parse(readFileSync(join(archive, 'profiles', name, `${profile}.json`), 'utf8'));
    if (name === 'p' && profile === 'main') {
        const receipts = exactExtraRows(portal);
        assert.equal(receipts?.length, 1);
        assert.ok(matchesExtraReceipt(receipts[0], config.inbounds.find(row => row.tag === receipts[0].tag)));
    }
    return { nodeId: alias(id), profile, config: observedConfig(config) };
}));

const operationAlias = index => `00000000-0000-4000-8000-${String(index + 1).padStart(12, '0')}`;
const oldApply = operationRows.find(row => row.kind === 'apply' && row.status === 'succeeded');
const publicationOnly = publications.find(row => !operationRows.some(operation => String(operation._id) === String(row._id)));
const operation = { _id: operationAlias(0), ...pick(oldApply, 'kind status completed total revision') };
assert.ok(publicationOnly);
const publication = { _id: operationAlias(1), ...pick(publicationOnly, 'version') };
const result = {
    db: { hynodes: cards, cascadelinks: links, relayl2tpstates: states, c3_rebuild_locks: locks,
        rebuild_operations: [operation], c3_rebuild_main_publications: [publication] },
    observed: { profiles },
    audit: { collections: bsonFiles.length, advisoryCount: operationRows.length, publicationCount: publications.length,
        absentCollections: nativeNames, portal: alias(portal._id), relay: alias(relay), exit: alias(b7) },
};
process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
