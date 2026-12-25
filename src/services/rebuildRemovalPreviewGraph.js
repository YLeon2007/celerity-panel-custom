'use strict';

const { id, plainName } = require('./rebuildExit');

const LIMIT = 128;
const bounded = rows => Array.isArray(rows) && rows.length > 0 && rows.length <= LIMIT;
const byId = (a, b) => a.id.localeCompare(b.id);
const roles = new Set(['portal', 'relay', 'bridge', 'standalone', 'cdn']);
const statuses = new Set(['online', 'offline', 'error', 'pending', 'deployed', 'syncing', 'unknown']);
const countryFlag = /^\p{RGI_Emoji_Flag_Sequence}(?![\s\S])/v;

function nodeDisplay(cardFor, nodeId) {
    try {
        const card = cardFor?.(nodeId);
        if (card) {
            const role = card.type === 'cdn' ? 'cdn' : card.role ?? card.cascadeRole;
            const { flag, status } = card;
            return {
                role: roles.has(role) ? role : 'standalone',
                flag: typeof flag === 'string' && countryFlag.test(flag) ? flag : '',
                status: statuses.has(status) ? status : 'unknown',
            };
        }
    } catch { /* Missing display metadata must not suppress an otherwise valid graph. */ }
    return { role: 'standalone', flag: '', status: 'unknown' };
}

// Optional display data only. The caller supplies the checked before-component,
// the stock plan's removed links, and its proven profile changes. Detachment
// does not remove a physical node. Never return a truncated or partial graph.
function removalPreviewGraph({ kind, nodes, links, removedIds, changedIds, nameFor, cardFor }) {
    if (!['remove-link', 'remove-reserve'].includes(kind) || !bounded(links) || !bounded(removedIds)) return;
    return project({ kind, nodes, links, affectedIds: removedIds, changedIds, nameFor, cardFor,
        edgeState: kind === 'remove-reserve' ? 'reserve-removed' : 'removed' });
}

// Display only: the full checked roster and effect sets come from the caller's
// executable branch. In particular, profile differences do not imply restart.
function plannedPreviewGraph({ kind, nodes, links, affectedIds, restartIds, changedIds = [], target, nameFor, cardFor }) {
    const retire = kind === 'retire-node';
    if ((!retire && !['apply', 'add-reserve'].includes(kind)) ||
        (!retire && (!bounded(links) || !bounded(affectedIds))) || (retire && !nodes?.includes(target))) return;
    return project({ kind, nodes, links, affectedIds, changedIds, restartIds, removedNodeId: target, nameFor, cardFor,
        edgeState: retire ? 'removed' : kind === 'add-reserve' ? 'reserve-added' : 'added' });
}

function project({ kind, nodes, links, affectedIds, changedIds, restartIds, removedNodeId, nameFor, cardFor, edgeState }) {
    try {
        if (!bounded(nodes) || !Array.isArray(links) || links.length > LIMIT ||
            !Array.isArray(affectedIds) || affectedIds.length > LIMIT) return;
        const affected = new Set(affectedIds), changed = new Set(changedIds), restart = new Set(restartIds);
        const adjacent = new Map(nodes.map(nodeId => [nodeId, []]));
        if (affected.size !== affectedIds.length || adjacent.size !== nodes.length ||
            [...changed, ...restart].some(nodeId => !adjacent.has(nodeId))) return;
        const projectedNodes = nodes.map(nodeId => ({ id: nodeId, label: plainName(nameFor(nodeId)),
            state: nodeId === removedNodeId ? (restart.has(nodeId) ? 'removed-restarting' : 'removed') :
                restart.has(nodeId) ? 'restarting' : changed.has(nodeId) ? (restartIds ? 'updated' : 'changed') : 'retained',
            ...nodeDisplay(cardFor, nodeId) }));
        if (projectedNodes.some(node => !node.id || id(node.id) !== node.id || !node.label)) return;

        const seenEdges = new Set();
        const edges = [];
        for (const row of links) {
            const edgeId = id(row._id), source = id(row.portalNode), target = id(row.bridgeNode);
            if (!edgeId || seenEdges.has(edgeId) || source === target || !adjacent.has(source) || !adjacent.has(target) ||
                row.source != null && id(row.source) !== source || row.target != null && id(row.target) !== target) return;
            seenEdges.add(edgeId);
            adjacent.get(source).push(target);
            adjacent.get(target).push(source);
            if (removedNodeId !== undefined && affected.has(edgeId) !== (source === removedNodeId || target === removedNodeId)) return;
            edges.push({ id: edgeId, source, target, state: affected.has(edgeId) ? edgeState : 'retained' });
        }
        if ([...affected].some(edgeId => !seenEdges.has(edgeId))) return;
        const connected = new Set([nodes[0]]);
        for (const nodeId of connected) for (const peer of adjacent.get(nodeId)) connected.add(peer);
        if (connected.size !== nodes.length) return;

        return { version: 1, kind, nodes: projectedNodes.sort(byId), edges: edges.sort(byId) };
    } catch { /* Missing display evidence must not change the stock Preview. */ }
}

module.exports = { removalPreviewGraph, plannedPreviewGraph };
