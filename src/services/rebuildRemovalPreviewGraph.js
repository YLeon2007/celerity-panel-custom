'use strict';

const { id, plainName } = require('./rebuildExit');

const LIMIT = 128;
const bounded = rows => Array.isArray(rows) && rows.length > 0 && rows.length <= LIMIT;
const byId = (a, b) => a.id.localeCompare(b.id);

// Optional display data only. The caller supplies the checked before-component,
// the stock plan's removed links, and its proven profile changes. Detachment
// does not remove a physical node. Never return a truncated or partial graph.
function removalPreviewGraph({ kind, nodes, links, removedIds, changedIds, nameFor }) {
    try {
        if (!['remove-link', 'remove-reserve'].includes(kind) || !bounded(nodes) || !bounded(links) || !bounded(removedIds)) return;
        const removed = new Set(removedIds), changed = new Set(changedIds);
        const adjacent = new Map(nodes.map(nodeId => [nodeId, []]));
        if (removed.size !== removedIds.length || adjacent.size !== nodes.length ||
            [...changed].some(nodeId => !adjacent.has(nodeId))) return;
        const projectedNodes = nodes.map(nodeId => ({ id: nodeId, label: plainName(nameFor(nodeId)),
            state: changed.has(nodeId) ? 'changed' : 'retained' }));
        if (projectedNodes.some(node => !node.id || id(node.id) !== node.id || !node.label)) return;

        const seenEdges = new Set();
        const removedState = kind === 'remove-reserve' ? 'reserve-removed' : 'removed';
        const edges = [];
        for (const row of links) {
            const edgeId = id(row._id), source = id(row.portalNode), target = id(row.bridgeNode);
            if (!edgeId || seenEdges.has(edgeId) || source === target || !adjacent.has(source) || !adjacent.has(target) ||
                row.source != null && id(row.source) !== source || row.target != null && id(row.target) !== target) return;
            seenEdges.add(edgeId);
            adjacent.get(source).push(target);
            adjacent.get(target).push(source);
            edges.push({ id: edgeId, source, target, state: removed.has(edgeId) ? removedState : 'retained' });
        }
        if ([...removed].some(edgeId => !seenEdges.has(edgeId))) return;
        const connected = new Set([nodes[0]]);
        for (const nodeId of connected) for (const peer of adjacent.get(nodeId)) connected.add(peer);
        if (connected.size !== nodes.length) return;

        return { version: 1, kind, nodes: projectedNodes.sort(byId), edges: edges.sort(byId) };
    } catch { /* Missing display evidence must not change the stock Preview. */ }
}

module.exports = { removalPreviewGraph };
