'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { mongo: { ObjectId } } = require('mongoose');
const { removalPreviewGraph } = require('../rebuildRemovalPreviewGraph');

const id = n => n.toString(16).padStart(24, '0');
const [a, b, c, d, ab, bc, cd] = [1, 2, 3, 4, 10, 11, 12].map(id);
const edge = (_id, portalNode, bridgeNode) => ({ _id: new ObjectId(_id), portalNode: new ObjectId(portalNode),
    bridgeNode: new ObjectId(bridgeNode), tunnelUuid: 'fixture-private-tunnel', raw: { address: '192.0.2.4' } });
const links = [edge(ab, a, b), edge(bc, b, c)];
const input = { kind: 'remove-link', nodes: [a,b,c], links, removedIds: [ab], changedIds: [a],
    nameFor: nodeId => nodeId === a ? '\u202e<Portal>\n' : '邻居'.repeat(70) };

test('removal display is closed, sorted, and keeps a detached physical node', () => {
    const graph = removalPreviewGraph(input);
    assert.deepEqual(graph, removalPreviewGraph({ ...input, nodes: [b,c,a], links: [...links].reverse() }));
    assert.deepEqual(graph, { version: 1, kind: 'remove-link', nodes: [
        { id: a, label: 'Portal', state: 'changed' }, { id: b, label: '邻居'.repeat(60), state: 'retained' },
        { id: c, label: '邻居'.repeat(60), state: 'retained' },
    ], edges: [{ id: ab, source: a, target: b, state: 'removed' }, { id: bc, source: b, target: c, state: 'retained' }] });
});

test('unrepresentable removal data never becomes a partial graph', () => {
    for (const [label, override] of Object.entries({
        'missing endpoint': { nodes: [a,b] },
        'missing removed edge': { removedIds: [cd] },
        'unknown changed node': { changedIds: [d] },
        'conflicting endpoint alias': { links: [links[0], { ...links[1], source: a }] },
        'duplicate edge': { links: [...links, links[0]] },
        'disconnected node': { nodes: [a,b,c,d] },
        'disconnected edge': { nodes: [a,b,c,d], links: [edge(ab,a,b),edge(cd,c,d)] },
        'oversized component': { links: Array.from({ length: 129 }, (_, i) => edge(id(10+i),a,b)) },
        'failed name lookup': { nameFor: () => { throw Error('fixture-private-name-error'); } },
        'missing label': { nameFor: () => '\u202e\n' },
    })) assert.equal(removalPreviewGraph({ ...input, ...override }), undefined, label);
});
