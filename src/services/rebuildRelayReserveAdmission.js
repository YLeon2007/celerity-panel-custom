'use strict';

const { normalizeRebuildExitNodeId } = require('../modules/relay-l2tp/domain/rebuildPortalExit');

const desiredField = 'rebuildRelayReserve';
const appliedField = 'rebuildAppliedRelayReserve';
const ownerField = 'rebuildRelayReserveFor';
const fields = `${desiredField} ${appliedField} ${ownerField}`;
const referenceFields = `portalNode bridgeNode source target active rebuildDelete lifecycle ${fields}`;
const id = value => {
    try { return normalizeRebuildExitNodeId(value); } catch { return undefined; }
};
const endpoints = row => [row.portalNode, row.bridgeNode, row.source, row.target].map(id).filter(Boolean);
const isCurrentLink = row => row.active === true || row.rebuildDelete === true || row.lifecycle != null;
const isReserveRow = row => row[desiredField] != null || row[appliedField] != null || row[ownerField] !== undefined;

function connectedNodes(rows, seeds) {
    const peers = new Map();
    for (const row of rows) {
        const ends = endpoints(row);
        for (const end of ends) {
            const adjacent = peers.get(end) ?? [];
            adjacent.push(...ends);
            peers.set(end, adjacent);
        }
    }
    const visited = new Set(seeds);
    for (const node of visited) for (const peer of peers.get(node) ?? []) visited.add(peer);
    return visited;
}

// Caller already holds the ordinary Rebuild writer fence. Keep protecting a
// persisted reserve when its editor flag is off or the desired marker is clear.
async function assertRelayReserveFree(Link, { nodeIds = [], linkIds = [], session, rows, code = 'REBUILD_EXIT_IN_USE' }) {
    const nodes = nodeIds.map(id).filter(Boolean);
    const links = new Set(linkIds.map(id).filter(Boolean));
    if (!nodes.length && !links.size) return;
    if (!rows) {
        const query = Link.find({ $or: [
            { active: true }, { rebuildDelete: true }, { lifecycle: { $ne: null } },
            { [ownerField]: { $exists: true } }, { [desiredField]: { $ne: null } }, { [appliedField]: { $ne: null } },
        ] }).select(referenceFields);
        rows = await (session ? query.session(session) : query.read('primary').readConcern('majority')).maxTimeMS(5000).lean();
    }
    const protectedRows = rows.filter(isReserveRow);
    if (!protectedRows.length) return;
    const protectedLinks = new Set(), protectedSeeds = [];
    for (const row of protectedRows) {
        protectedLinks.add(id(row._id));
        protectedLinks.add(id(row[ownerField]));
        protectedSeeds.push(...endpoints(row));
        for (const marker of [row[desiredField], row[appliedField]]) {
            if (id(marker?.nodeId)) protectedSeeds.push(id(marker.nodeId));
            protectedLinks.add(id(marker?.inboundLinkId));
            protectedLinks.add(id(marker?.outboundLinkId));
            protectedLinks.add(id(marker?.geoOutboundLinkId));
        }
    }
    const connected = connectedNodes(rows.filter(isCurrentLink), protectedSeeds);
    const conflicts = nodes.some(node => connected.has(node)) || [...links].some(link => protectedLinks.has(link))
        || rows.some(row => links.has(id(row._id)) && isCurrentLink(row) && endpoints(row).some(node => connected.has(node)));
    if (conflicts) throw Object.assign(new Error(code), { code });
}

module.exports = { assertRelayReserveFree, connectedNodes, desiredField, appliedField, ownerField, fields, id };
