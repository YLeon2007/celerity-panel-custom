'use strict';

const { isDeepStrictEqual } = require('node:util');
const { compileRebuildGraph } = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { reserveMarker } = require('./rebuildRelayReserveTopology');
const { connectedNodes, desiredField, appliedField, ownerField, fields, id } = require('./rebuildRelayReserveAdmission');

const linkSelect = `${fields} source target pathGroup routeId`;
const nodeSelect = 'active role useCustomConfig xray.extraInbounds.exitLinkId xray.extraInbounds.relayExitNodeId';
// Include inactive ownership claims in validation without rendering them.
const linkFilter = { $or: [{ active: true }, { [ownerField]: { $exists: true } }] };
const endpoint = value => id(value?._id ?? value);

function projectRelayReserveMap(nodes, rows) {
    const result = new Map();
    const raw = rows.map(row => ({ ...row, portalNode: endpoint(row.portalNode), bridgeNode: endpoint(row.bridgeNode) }));
    const anchors = raw.filter(row => row[desiredField] != null || row[appliedField] != null);
    if (!anchors.length) return result;
    const current = raw.filter(row => row.active === true && row.rebuildDelete !== true && row.lifecycle == null);
    const checked = new Set();
    for (const anchor of anchors) {
        if (!current.includes(anchor) || checked.has(anchor)) continue;
        const scope = connectedNodes(current, [anchor.portalNode, anchor.bridgeNode]);
        const component = current.filter(row => scope.has(row.portalNode) || scope.has(row.bridgeNode));
        for (const row of component) checked.add(row);
        try {
            const projections = new Map();
            const links = component.map(row => {
                const desired = row[desiredField] == null ? undefined : reserveMarker(row[desiredField]);
                const applied = row[appliedField] == null ? undefined : reserveMarker(row[appliedField]);
                if (desired && applied && !isDeepStrictEqual(desired, applied)) throw Error('Conflicting relay reserve markers');
                const copy = { ...row };
                delete copy[desiredField];
                if (desired || applied) {
                    copy[desiredField] = desired ?? applied;
                    projections.set(id(row._id), {
                        ...(desired && { [desiredField]: desired }),
                        ...(applied && { [appliedField]: applied }),
                    });
                }
                return copy;
            });
            const graph = compileRebuildGraph({ nodes, links, affectedNodeIds: [...scope], refuseAmbiguousDefault: true, allowSimpleFork: true });
            for (const [anchorId, plan] of graph.relayReserves) {
                if (graph.byNodeId.get(plan.portalId).defaultLink?.id !== anchorId) continue;
                if (raw.filter(row => id(row[ownerField]) === anchorId).length !== (plan.reserveGeoExit ? 3 : 2)) continue;
                if ([plan.anchor, plan.primaryExit, plan.reserveIngress, plan.reserveExit,
                    ...(plan.reserveGeoExit ? [plan.primaryGeoExit, plan.reserveGeoExit] : [])]
                    .some(({ link }) => link.source !== undefined || link.target !== undefined)) continue;
                result.set(anchorId, projections.get(anchorId));
            }
        } catch {
            // A malformed component has no public reserve claim. Keep the
            // ordinary health and map data available, including other components.
        }
    }
    return result;
}

module.exports = { projectRelayReserveMap, linkFilter, linkSelect, nodeSelect };
