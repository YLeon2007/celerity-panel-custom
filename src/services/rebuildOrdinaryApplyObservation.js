'use strict';

const { createHash } = require('node:crypto');
const { linkSnapshotBytes } = require('./rebuildLinkSnapshot');

const publishObservers = new WeakMap();
// Internal association; never widen Preview/Apply request shape or derive
// the original identity from post-effect observations.
const applyOperationIds = new WeakMap();
const objectId = value => typeof value === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(value);

function projectObservation(value) {
    const { selector, nodes, target } = value ?? {};
    if (!Array.isArray(nodes) || !nodes.length || nodes.length > 128 || !nodes.every(objectId) ||
        new Set(nodes).size !== nodes.length || typeof target !== 'string' || !/^[a-f0-9]{64}(?![\s\S])/.test(target)) return;
    if (selector?.nodeSelection === true && objectId(selector.nodeId) && nodes.includes(selector.nodeId)) {
        return { selector: { nodeId: selector.nodeId, nodeSelection: true,
            ...(selector.clientConfirmationOnly === true && { clientConfirmationOnly: true }) }, nodes: [...nodes], target };
    }
    if (objectId(selector?.linkId) && selector.nodeSelection === undefined)
        return { selector: { linkId: selector.linkId }, nodes: [...nodes], target };
}

function targetDigest(links, candidates) {
    const profiles = candidates.map(({ nodeId, profile, config }) => ({ nodeId, profile, config }));
    profiles.sort((a, b) => a.nodeId.localeCompare(b.nodeId) || a.profile.localeCompare(b.profile));
    return createHash('sha256').update(linkSnapshotBytes({ links: links.map(link => String(link._id)).sort(), profiles })).digest('hex');
}

module.exports = { publishObservers, applyOperationIds, projectObservation, targetDigest };
