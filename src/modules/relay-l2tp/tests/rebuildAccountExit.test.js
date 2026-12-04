'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { compileRebuildGraph } = require('../domain/rebuildTopologyCompiler');
const { normalizeAccountExit, resolveAccountExit, accountExitChoices } = require('../domain/rebuildAccountExit');

const [relay, peer, direct, terminal, geo, foreign] = 'abcdef'.split('').map(id => id.repeat(24));
const nodes = [relay, peer, direct, terminal, geo, foreign].map((_id, i) => ({ _id, active: true,
    type: 'xray', cascadeRole: i < 2 ? 'relay' : 'bridge' }));
const edge = (id, source, target, more = {}) => ({ id, source, target, active: true,
    tunnelUuid: '00000000-0000-4000-8000-000000000001', tunnelPort: 10086, ...more });
const region = { enabled: true, domains: ['example.test'] };
const links = [edge('direct', relay, direct), edge('to-peer', relay, peer), edge('preferred', peer, geo, { priority: 1 }),
    edge('terminal', peer, terminal), edge('geo', relay, geo, { geoRouting: region })];
const pick = (nodeId, relayGeo = false) => ({ nodeId, relayGeo });
const code = suffix => ({ code: `REBUILD_L2TP_ACCOUNTS_EXIT_${suffix}` });
const chain = { chainApply: true };
const graph = (linksOverride = links, cards = nodes) => compileRebuildGraph({ nodes: cards, links: linksOverride });

test('account exit is closed and does not default missing members or coerce values', () => {
    assert.equal(normalizeAccountExit(null), null);
    assert.deepEqual(normalizeAccountExit(pick(direct, true)), pick(direct, true));
    const accessor = { relayGeo: false, get nodeId() { assert.fail('accessor executed'); } };
    for (const bad of [undefined, {}, [direct, true], { nodeId: direct }, pick(null), pick('127.0.0.1'),
        pick(direct.toUpperCase()), pick(direct + '\n'), pick(direct, 'false'), { ...pick(direct), ip: '10.0.0.2' }, accessor]) {
        assert.throws(() => normalizeAccountExit(bad), code('INVALID'));
    }
});

test('account resolver uses the directed compiler path and exposes the terminal policy', () => {
    const compiled = graph();
    assert.equal(resolveAccountExit(undefined, relay, null), null);
    const chosen = resolveAccountExit(compiled, relay, pick(direct, true));
    assert.equal(chosen.defaultLink, compiled.byLinkId.get('direct'));
    assert.deepEqual(chosen.path, [chosen.defaultLink]);
    assert.deepEqual(chosen.geoLinks.map(edge => edge.id), ['geo']);
    assert.equal(resolveAccountExit(compiled, relay, pick(geo)).defaultLink.id, 'geo');
    assert.throws(() => resolveAccountExit(compiled, relay, pick(terminal)), code('CHAIN_DISABLED'));
    assert.throws(() => resolveAccountExit(compiled, relay, pick(terminal), { chainApply: '1' }), code('CHAIN_DISABLED'));
    assert.throws(() => resolveAccountExit(compiled, relay, pick(terminal), chain),
        { code: 'REBUILD_ACCOUNT_EXIT_PLAIN_CHAIN_UNVERIFIED' });
    for (const options of [{}, chain]) assert.throws(() => resolveAccountExit(compiled, relay, pick(terminal, true), options),
        { code: 'REBUILD_ACCOUNT_EXIT_GEO_CHAIN_UNSUPPORTED' });
    for (const [source, target] of [[peer, direct], [relay, foreign], [relay, peer], [relay, relay]]) {
        assert.throws(() => resolveAccountExit(compiled, source, pick(target), chain), code('UNREACHABLE'));
    }
    assert.throws(() => resolveAccountExit(undefined, relay, pick(terminal), chain), code('GRAPH_INVALID'));
});

test('account resolver refuses absent, foreign, shadowed transit, ambiguous and unsupported graph data', () => {
    const choose = compiled => resolveAccountExit(compiled, relay, pick(terminal), chain);
    for (const override of [{ useCustomConfig: true }, { active: undefined }, { type: undefined }]) {
        assert.throws(() => choose(graph(links, nodes.map(node => node._id === terminal ? { ...node, ...override } : node))), code('UNREACHABLE'));
    }
    const revise = (id, update) => links.map(link => link.id === id ? { ...link, ...update } : link);
    for (const override of [{ rebuildDelete: true }, { lifecycle: { state: 'deleting' } }, { geoRouting: region }]) {
        assert.throws(() => choose(graph(revise('to-peer', override))), code('UNREACHABLE'));
    }

    for (const override of [{ tunnelPort: undefined }, { tunnelUuid: undefined }]) {
        assert.throws(() => resolveAccountExit(graph(revise('direct', override)), relay, pick(direct)), code('GRAPH_INVALID'));
    }
    assert.throws(() => choose(graph([...links, edge('same-priority', relay, peer)])), code('AMBIGUOUS'));
    // Retaining a live geo branch would also cross into another relay.
    const geoTransit = graph(revise('to-peer', { geoRouting: region }));
    assert.throws(() => resolveAccountExit(geoTransit, relay, pick(direct, true), chain), code('UNSUPPORTED'));
    assert.equal(resolveAccountExit(geoTransit, relay, pick(direct)).geoLinks.length, 0);
});

test('selector choices reflect directed reachability and prefer a direct branch to the same bridge', () => {
    const choices = accountExitChoices(graph(), relay, chain);
    assert.deepEqual(choices.filter(row => row.nodeId === direct), [false, true].map(relayGeo => ({
        nodeId: direct, name: direct, relayGeo, reason: null,
    })));
    assert.deepEqual(choices.filter(row => row.nodeId === terminal).map(row => [row.relayGeo, row.reason]), [
        [false, 'accountExitPlainChainUnverified'], [true, 'accountExitGeoChainUnsupported'],
    ]);
    assert.ok(!choices.some(row => row.nodeId === foreign));
    const withDirect = graph([...links, edge('shorter', relay, terminal)]);
    assert.deepEqual(accountExitChoices(withDirect, relay, chain).filter(c => c.nodeId === terminal).map(c => c.reason), [null, null]);
});
