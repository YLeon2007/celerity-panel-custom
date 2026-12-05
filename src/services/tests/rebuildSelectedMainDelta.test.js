'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { createHash } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { appliedLink } = require('../rebuildAppliedLink');
const { matchesMembership } = require('../rebuildClientChanges');
const { prepareExtraPublication } = require('../rebuildExtraInboundPublication');
const { inspectSelectedMainDelta: inspect } = require('../rebuildSelectedMainDelta');

const [P, R, B, E] = ['1', '2', '3', '4'].map(n => n.repeat(24));
const tag = 'extra-fixture';
const extra = { id: 'extra-fixture', inboundTag: tag, port: 45102, transport: 'tcp', security: 'none' };
const ids = ['c1088901', 'd66f78fd', '884bb0f8', 'd66fa2a0', 'eeee0001'].map(s => '0'.repeat(16) + s);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const main = (rows, id = P) => rows.find(row => row.nodeId === id && row.profile === 'main');
const bridge = (rows, id = P) => rows.find(row => row.nodeId === id && row.profile === 'bridge');
const config = row => JSON.parse(row.bytes);
const amend = (row, fn) => { const current = config(row); fn(current); row.bytes = Buffer.from(JSON.stringify(current)); };
const cards = (extras, acl = ['reject(geoip:private)']) => ['portal', 'relay', 'relay', 'bridge'].map((cascadeRole, i) => ({
    _id: [P, R, B, E][i], name: cascadeRole, type: 'xray', active: true, cascadeRole, ip: `192.0.2.${i + 1}`, port: 18443,
    aclRules: i === 0 ? acl : [],
    xray: { inboundTag: 'vless-in', security: 'none', extraInbounds: i === 0 ? extras : [] },
}));
const toBytes = (rows, pretty) => rows.map(({ config, ...id }) => ({ ...id,
    bytes: Buffer.from(JSON.stringify(config, null, pretty ? 2 : 0) + (pretty ? '\n' : '')) }));

function fixture(operation = 'add', { directlyConnected = false, forward = false, acl } = {}) {
    const links = [[P, R, 41000], [R, B, 41011], [B, E, 41009], [B, E, 41012], [P, E, 45101]]
        .slice(0, directlyConnected || ['split', 'clear'].includes(operation) ? 5 : 4)
        .map(([portalNode, bridgeNode, tunnelPort], i) => ({ _id: ids[i], portalNode, bridgeNode, active: true, status: 'deployed',
            mode: forward && i === 4 ? 'forward' : 'reverse', tunnelProtocol: 'vless', tunnelTransport: 'tcp',
            tunnelSecurity: 'none', tunnelEncryption: 'none', tunnelPort, priority: i < 3 ? 100 : i === 3 ? 110 : 200,
            tunnelUuid: `00000000-0000-4000-8000-${String(i + 1).padStart(12, '0')}` }));
    links[0].rebuildExit = links[0].rebuildAppliedExit = { nodeId: E, relayGeo: false };
    links[3].geoRouting = { enabled: true, domains: ['domain:geo.fixture.invalid'], geoip: ['ru'] };
    const selected = { ...extra, exitLinkId: ids[4] };
    const previousExtras = operation === 'add' ? [] : [operation === 'clear' ? selected : extra];
    const desired = operation === 'drop' ? [] : [operation === 'split' ? selected : extra];
    for (const link of links) link.rebuildApplied = appliedLink(link);
    // Model prepareLinks' private projection, not its database I/O.
    const prepare = () => links.map(({ rebuildApplied, rebuildAppliedExit, ...row }) => row);
    const before = composeRebuildProfiles({ nodes: cards(previousExtras, acl), links: prepare() });
    const observed = toBytes(before, true);
    const nodes = cards(desired, acl);
    if (previousExtras.length) {
        const publication = prepareExtraPublication(cards(previousExtras)[0], main(before).config,
            { nodeId: P, added: [tag], removed: [], edited: [] });
        Object.assign(nodes[0], publication.update.$set);
    }
    for (const row of links) {
        row.rebuildAppliedMainSha256 = sha(main(observed, row.portalNode).bytes);
        row.rebuildApplyEpoch = 'a'.repeat(32);
    }
    const composition = { nodes, links: prepare() };
    const after = toBytes(composeRebuildProfiles(composition));
    // A MAIN-only writer does not serialize/stage any other observed file.
    const candidates = observed.map(row => ({ ...row, bytes: row === main(observed)
        ? main(after).bytes : Buffer.from(row.bytes) }));
    return { nodeId: P, operation, tag, previousExtras, composition, links, observed, candidates };
}

function repinFixture(input) {
    for (const row of [...input.links, ...input.composition.links]) {
        row.rebuildAppliedMainSha256 = sha(main(input.observed, row.portalNode).bytes);
    }
}

function expectEligible(operation, options) {
    const input = fixture(operation, options);
    const result = inspect(input);
    assert.ok(result, 'expected exact stock operation to be eligible');
    assert.deepEqual(Object.keys(result).sort(), ['afterMainSha256', 'beforeMainSha256', 'estateSha256', 'nodeId', 'operation', 'tag']);
    assert.deepEqual([result.nodeId, result.operation, result.tag], [P, operation, tag]);
    assert.equal(result.beforeMainSha256, sha(main(input.observed).bytes));
    assert.equal(result.afterMainSha256, sha(main(input.candidates).bytes));
    assert.equal(Object.isFrozen(result), true);
    return { input, result };
}

for (const operation of ['add', 'drop', 'split', 'clear']) {
    test(`real composer: ${operation} is exact selected MAIN eligibility, not an activation scope`, () => {
        const { input } = expectEligible(operation);
        assert.ok(config(main(input.observed, B)).routing.rules.some(rule => rule.ruleTag?.startsWith('rebuild-policy-transit-')));
        if (['split', 'clear'].includes(operation)) expectEligible(operation, { forward: true });
    });
}

test('real composer: same-shape foreign ACL (including a copied rule tag) is not owned', () => {
    for (const ruleTag of [undefined, 'rebuild-policy-default']) {
        const input = fixture();
        for (const [rows, tags] of [[input.observed, ['vless-in']], [input.candidates, ['vless-in', tag]]]) {
            amend(main(rows), c => c.routing.rules.splice(-1, 0, { type: 'field', ruleTag, inboundTag: tags,
                outboundTag: 'block', port: '9999' }));
        }
        repinFixture(input);
        const before = config(main(input.observed)), after = config(main(input.candidates));
        assert.ok(matchesMembership(before, after, config(bridge(input.observed)), { kind: 'added', tag,
            inbound: after.inbounds.find(row => row.tag === tag) }, 'vless-in'));
        assert.equal(inspect(input), undefined);
    }
});

test('all raw preimages are bound and no peer or BRIDGE can differ by even one byte', () => {
    const { input, result } = expectEligible('add');
    for (const row of input.candidates.filter(row => row !== main(input.candidates))) {
        const original = row.bytes;
        row.bytes = Buffer.concat([original, Buffer.from(' ')]);
        assert.equal(inspect(input), undefined);
        row.bytes = original;
    }
    // BRIDGE has no source link pin; the independent estate digest must still change.
    bridge(input.observed, E).bytes = Buffer.concat([bridge(input.observed, E).bytes, Buffer.from(' ')]);
    bridge(input.candidates, E).bytes = bridge(input.observed, E).bytes;
    assert.notEqual(inspect(input)?.estateSha256, result.estateSha256);
    assert.ok(inspect(input));
    input.observed.push(input.observed[0]);
    assert.equal(inspect(input), undefined);
});

test('raw source pins, applied tuples, selectors, epochs and complete link state are mandatory', () => {
    for (const edit of [
        f => { f.links[1].rebuildAppliedMainSha256 = f.links[0].rebuildAppliedMainSha256; },
        f => { delete f.links[1].rebuildApplyEpoch; },
        f => { f.links[0].rebuildAppliedExit = null; },
        f => { f.links[0].rebuildExit = null; },
        f => { f.links[4].rebuildApplied = null; },
        f => { f.links[4].rebuildApplied.port++; },
        f => { f.links[4].rebuildApplied.listener = E; },
        f => { f.links[4].status = 'staged'; },
        f => { f.links[4].priority++; },
        f => { for (const row of [f.links[4], f.composition.links[4]]) row.tunnelTransport = 'kcp'; },
        f => { f.links[4].rebuildDelete = true; },
        f => { f.composition.links.pop(); },
        f => { f.links.pop(); },
        f => { amend(bridge(f.observed, E), c => { c.outbounds.pop(); }); bridge(f.candidates, E).bytes = bridge(f.observed, E).bytes; },
        f => { amend(main(f.observed), c => { c.inbounds.pop(); }); repinFixture(f); },
    ]) {
        const input = fixture('split');
        edit(input);
        assert.equal(inspect(input), undefined);
    }
    const { input, result } = expectEligible('split');
    input.links[4].rebuildApplyEpoch = 'b'.repeat(32);
    input.composition.links[4].rebuildApplyEpoch = input.links[4].rebuildApplyEpoch;
    assert.ok(inspect(input) && inspect(input).estateSha256 !== result.estateSha256);
});

test('no no-op, unknown/ambiguous bytes, route-only drift, or mixed operation', () => {
    for (const edit of [
        f => { f.candidates = f.observed; },
        f => { main(f.observed).bytes = Buffer.from('{"inbounds":[],"inbounds":[]}'); },
        f => { main(f.observed).bytes = Buffer.from(configTextWithDuplicate(main(f.observed).bytes));
            repinFixture(f); },
        f => { f.observed.pop(); },
        f => { f.nodeId = R; },
        f => { f.operation = 'withdraw'; },
        f => { f.remove = true; },
        f => { f.composition.nodes[0].xray.extraInbounds[0] = { ...extra, vlessEncryption: true }; },
        f => { amend(main(f.candidates), c => { const { sniffing } = c.inbounds.find(i => i.tag === tag);
            sniffing.routeOnly = !sniffing.routeOnly; }); },
        f => { amend(main(f.candidates), c => { c.routing.rules.at(-1).outboundTag = 'block'; }); },
    ]) {
        const input = fixture();
        edit(input);
        assert.equal(inspect(input), undefined);
    }
});
const configTextWithDuplicate = bytes => bytes.toString().replace('"inbounds":', '"inbounds":[], "inbounds":');

test('Drop requires the exact applied inlet receipt; prior routeOnly change is not normalized', () => {
    const input = fixture('drop');
    const receipt = input.composition.nodes[0].rebuildAppliedExtraInbounds;
    delete input.composition.nodes[0].rebuildAppliedExtraInbounds;
    assert.equal(inspect(input), undefined);
    input.composition.nodes[0].rebuildAppliedExtraInbounds = receipt;
    const withdrawn = fixture('drop');
    delete withdrawn.composition.links[0].rebuildExit;
    const changedInbound = main(composeRebuildProfiles({ ...withdrawn.composition, nodes: cards([extra]) })).config.inbounds.find(row => row.tag === tag);
    const prior = config(main(input.observed)).inbounds.find(row => row.tag === tag);
    assert.notEqual(changedInbound.sniffing.routeOnly, prior.sniffing.routeOnly);
    amend(main(input.observed), c => { c.inbounds.find(row => row.tag === tag).sniffing.routeOnly = changedInbound.sniffing.routeOnly; });
    repinFixture(input);
    assert.equal(inspect(input), undefined);
});

// Optional private replay: stdin is the hash-checked historical archive
// projection, with the exact raw MAIN/BRIDGE member bytes encoded as base64.
// Profiles are never included in an assertion diff or written by this test.
if (process.env.C3_SELECTED_MAIN_ARCHIVE === '1') {
    test('archive: the composer default delta projects onto p, but projection is not an exact estate', () => {
        const archived = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
        const input = fixture('add', { acl: [] });
        assert.ok(inspect(input), 'exact composer reference must qualify');
        const stockBefore = config(main(input.observed)), stockAfter = config(main(input.candidates));
        const roster = ['p', 'r', 'b', 'b6'].flatMap((alias, i) => ['main', 'bridge'].map(profile => ({
            nodeId: [P, R, B, E][i], profile, bytes: Buffer.from(archived[alias][profile], 'base64'),
        })));
        const projected = config(main(roster)), before = structuredClone(projected);
        const defaultRule = stockBefore.routing.rules.at(-1);
        assert.ok(equal(before.routing.rules.at(-1), defaultRule), 'archived p default identity');
        const index = projected.inbounds.findIndex(row => row.tag === 'vless-in');
        const inlet = stockAfter.inbounds.find(row => row.tag === tag);
        assert.ok(index >= 0 && before.inbounds[index].sniffing.routeOnly === inlet.sniffing.routeOnly, 'scope sniffer shape');
        projected.inbounds.splice(index + 1, 0, inlet);
        projected.routing.rules.splice(-1, 1, stockAfter.routing.rules.at(-1));
        const changed = Buffer.from(JSON.stringify(projected));
        const projectedRoster = roster.map(row => row === main(roster) ? { ...row, bytes: changed } : row);
        assert.ok(matchesMembership(before, projected, config(bridge(roster)), { kind: 'added', tag, inbound: inlet }, 'vless-in'));
        assert.ok(matchesMembership(projected, before, config(bridge(roster)), { kind: 'removed', tag, inbound: inlet }, 'vless-in'));
        assert.ok(config(main(roster, B)).routing.rules.some(rule => rule.ruleTag?.startsWith('rebuild-policy-transit-')));
        for (const [kind, observed, candidates] of [['add', roster, projectedRoster], ['drop', projectedRoster, roster]]) {
            const trial = fixture(kind, { acl: [] });
            trial.observed = observed;
            trial.candidates = candidates;
            repinFixture(trial);
            assert.equal(inspect(trial), undefined, 'a relative projection cannot replace exact full composer proof');
        }
    });
}
