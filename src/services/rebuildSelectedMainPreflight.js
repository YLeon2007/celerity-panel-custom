'use strict';

const { createHash } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { inspectSelectedMainDelta } = require('./rebuildSelectedMainDelta');
const { profileBytes } = require('./rebuildTransport');

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const slot = ({ nodeId, profile }) => `${nodeId}:${profile}`;
const need = ok => { if (!ok) throw new Error('REBUILD_SELECTED_MAIN_PREIMAGE_UNPROVED'); };

// Read-only part of a future membership Apply. The native drain can publish
// a different MAIN (with the frozen accounts). Neither this template proof
// nor the current receiver's DISABLED receipt can authorize a writer or
// settle link pins. `verify` throws if the original owner or estate is lost.
async function inspectSelectedMainPreflight({ nodeId, nodes, links, composition, preimages, candidates, change, reader, verify }) {
    try {
        need(nodes.length >= 2 && nodes.length <= 128 && typeof reader?.observeProfiles === 'function');
        need(change.nodeId === nodeId && change.edited.length === 0 && change.added.length + change.removed.length === 1);
        const scope = new Set(nodes);
        const expected = new Map(preimages.map(row => [slot(row), row.config]));
        need(scope.size === nodes.length && scope.has(nodeId) && preimages.length === 2 * nodes.length && expected.size === preimages.length);
        const target = `${nodeId}:main`;
        const proposed = new Map(candidates.map(row => [slot(row), row.config]));
        need(candidates.length === expected.size && proposed.size === expected.size && [...expected].every(([key, config]) =>
            proposed.has(key) && (key === target || equal(proposed.get(key), config))));
        const template = Buffer.from(profileBytes(proposed.get(target)));
        const operation = change.added.length ? 'add' : 'drop';
        const [tag] = operation === 'add' ? change.added : change.removed;

        async function observe() {
            const rows = await reader.observeProfiles(Object.freeze({ nodeId, nodeIds: Object.freeze([...nodes]) }));
            need(Array.isArray(rows) && rows.length === expected.size);
            const seen = new Set();
            let total = 0;
            return rows.map(({ nodeId, profile, bytes, generation }) => {
                const key = slot({ nodeId, profile });
                need(scope.has(nodeId) && ['main', 'bridge'].includes(profile) && expected.has(key) && !seen.has(key) &&
                    typeof generation === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(generation) &&
                    Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= 8 * 1024 * 1024 && (total += bytes.length) <= 64 * 1024 * 1024);
                seen.add(key);
                const image = Buffer.from(bytes);
                need(equal(JSON.parse(image), expected.get(key)));
                return { nodeId, profile, bytes: image, generation };
            }).sort((a, b) => slot(a).localeCompare(slot(b)));
        }

        await verify();
        const observed = await observe();
        const card = composition.nodes.find(row => String(row._id) === nodeId);
        const previousExtras = operation === 'add' ? (card.xray?.extraInbounds ?? []).filter(row => row.inboundTag !== tag)
            : typeof reader.previousExtras === 'function' && await reader.previousExtras(Object.freeze({
                nodeId, mainSha256: sha(observed.find(row => slot(row) === target).bytes),
            })); // Drop must recover full, ordered descriptors from an independent source.
        const proof = inspectSelectedMainDelta({ nodeId, operation, tag, previousExtras, composition, links, observed,
            candidates: observed.map(row => slot(row) === target ? { ...row, bytes: template } : row) });
        if (!proof) return;
        await verify();
        need(equal(await observe(), observed));
        await verify();
        const { afterMainSha256: templateMainSha256, ...preimage } = proof;
        return Object.freeze({ ...preimage, templateMainSha256, binding: sha(JSON.stringify(['selected-main-preflight-v1', proof.estateSha256,
            observed.map(row => [slot(row), row.generation])])) });
    } catch {
        // No credential-bearing parser errors or evidence leave a refusal.
        return undefined;
    }
}

module.exports = { inspectSelectedMainPreflight };