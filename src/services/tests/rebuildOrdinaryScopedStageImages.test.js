'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { ingressTag, egressTag } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { compileRebuildGraph } = require('../../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { buildTransitChannels } = require('../../modules/relay-l2tp/services/rebuildTransitChannels');
const { planOrdinaryScopedActivation } = require('../rebuildOrdinaryScopedApply');
const { deriveOrdinaryScopedStageImages: derive } = require('../rebuildOrdinaryScopedStageImages');
const { stockFixture: fixture, id, P, Q, R, S, WEST, EAST, THIRD, LOCAL, FIRST, MIDDLE, EAST_EDGE, THIRD_EDGE, GEO_EDGE,
    tag, sha, row, conf } = require('./helpers/stockOrdinaryScoped');

const amend = (row, fn) => { const config = JSON.parse(row.bytes); fn(config); row.bytes = Buffer.from(JSON.stringify(config)); };
const route = (config, inbound, extra = {}) => config.routing.rules.find(rule => rule.inboundTag?.includes(inbound)
    && (!rule.domain || rule.domain.includes(extra.domain)) && (!rule.ip || rule.ip.includes(extra.ip)))?.outboundTag;
const wireArtifact = (rows, nodeId, wire, listener) => {
    const reverse = wire.mode === 'reverse';
    const tag = listener ? (reverse ? `rebuild-rp-conn-${wire.id.slice(-8)}` : ingressTag(wire))
        : (reverse ? `rebuild-rp-dial-${wire.id.slice(-8)}` : egressTag(wire));
    return conf(rows, nodeId)[listener ? 'inbounds' : 'outbounds'].find(row => row.tag === tag);
};
const stockChannels = composition => buildTransitChannels(compileRebuildGraph(composition));

function deriveInput(input) {
    const result = derive(input);
    assert.ok(result, 'expected exact stock transition');
    return result;
}

for (const first of ['forward', 'reverse']) for (const middle of ['forward', 'reverse']) {
    test(`${first}/${middle}: receiver/suffix first, exact portal cutover, N=0→1 and real inverse images`, () => {
        const input = fixture(null, EAST, { first, middle, terminalTransport: 'grpc' });
        const { plannerInput: stages, cas } = deriveInput(input);
        const wires = stockChannels(input.composition).artifacts;
        const firstWire = wires.find(w => w.physicalId === FIRST), suffix = wires.find(w => w.physicalId === MIDDLE);
        assert.ok(firstWire && suffix);
        assert.deepEqual(stages.prepareOrder, first === 'forward' ? [S, R] : [S, R, P]);
        assert.deepEqual(stages.retireOrder, []);
        assert.equal(wireArtifact(stages.prepared, R, firstWire, first === 'forward') !== undefined, true);
        assert.equal(wireArtifact(stages.prepared, P, firstWire, first === 'reverse') !== undefined, first === 'reverse');
        assert.equal(route(conf(stages.prepared, P), tag), egressTag({ id: FIRST, mode: first }));
        assert.equal(route(conf(stages.switched, P), tag), egressTag(firstWire));
        assert.equal(route(conf(stages.switched, P), tag, { domain: 'full:portal.invalid' }), 'fwd-0000006d');
        assert.equal(route(conf(stages.switched, P), tag, { domain: 'full:blocked.invalid' }), 'block');
        assert.equal(route(conf(stages.switched, S), ingressTag(suffix), { ip: 'geoip:ru' }), egressTag({ id: GEO_EDGE, mode: 'forward' }));
        assert.equal(route(conf(stages.switched, S), ingressTag(suffix)), egressTag({ id: EAST_EDGE, mode: 'reverse' }));
        for (const wire of wires) {
            const reverse = wire.mode === 'reverse';
            const inlet = wireArtifact(stages.switched, reverse ? wire.source : wire.target, wire, true);
            const outlet = wireArtifact(stages.switched, reverse ? wire.target : wire.source, wire, false);
            const dial = reverse ? outlet.settings : outlet.settings.vnext[0];
            assert.equal(dial.address, input.composition.nodes.find(n => n._id === (reverse ? wire.source : wire.target)).ip);
            assert.equal(dial.port, inlet.port);
            assert.equal((reverse ? dial.id : dial.users[0].id) === inlet.settings.clients[0].id, true);
            assert.equal(outlet.protocol, inlet.protocol);
        }
        assert.deepEqual(cas.before, stages.before.map(file => input.before.find(p => p.nodeId === file.nodeId && p.profile === file.profile)));
        assert.deepEqual(cas.after, stages.after.map(({ nodeId, profile, bytes }) => ({ nodeId, profile, sha256: sha(bytes) })));
        assert.ok(planOrdinaryScopedActivation(stages), 'admit the stock addition');
        for (const set of [stages.before, stages.prepared, stages.switched, stages.after]) {
            assert.equal(set.length, input.current.length);
            assert.equal(set.filter(f => f.profile === 'bridge' || f.nodeId === Q).every(f => f.bytes.equals(row(input.current, f.nodeId, f.profile).bytes)), true);
        }
        for (const f of stages.after) {
            const original = row(stages.before, f.nodeId, f.profile);
            if (!f.bytes.equals(original.bytes)) assert.equal(f.bytes.equals(row(input.target, f.nodeId, f.profile).bytes), true);
        }
        assert.deepEqual(conf(stages.after, P), conf(input.target, P));
        const undo = deriveInput(fixture(EAST, null, { first, middle, terminalTransport: 'grpc' })).plannerInput;
        assert.deepEqual(undo.prepareOrder, []);
        assert.deepEqual(undo.retireOrder, [P, R, S]);
        assert.equal(route(conf(undo.switched, P), tag), egressTag({ id: FIRST, mode: first }));
        assert.ok(wireArtifact(undo.switched, R, firstWire, first === 'forward'));
        assert.equal(wireArtifact(undo.after, R, firstWire, first === 'forward'), undefined);
        assert.deepEqual(conf(undo.after, P), conf(stages.before, P));
        assert.ok(planOrdinaryScopedActivation(undo), 'admit the stock withdrawal');
    });
}

test('change retains both scoped suffixes through switch, and retires no channel shared by a sibling', () => {
    for (const sharedFirst of [undefined, EAST]) {
        const input = fixture(EAST, THIRD, { sharedFirst });
        const { plannerInput: s } = deriveInput(input);
        const oldOut = route(conf(s.before, P), tag), nextOut = route(conf(s.after, P), tag);
        assert.notEqual(oldOut, nextOut);
        assert.deepEqual(s.prepareOrder, [S, R]);
        assert.equal(route(conf(s.prepared, P), tag), oldOut);
        assert.equal(route(conf(s.switched, P), tag), nextOut);
        assert.equal(conf(s.switched, P).outbounds.some(out => out.tag === oldOut), true);
        assert.equal(conf(s.after, P).outbounds.some(out => out.tag === oldOut), !!sharedFirst);
        assert.equal(route(conf(s.after, P), 'Other-Extra'), route(conf(s.before, P), 'Other-Extra'));
        assert.deepEqual(s.retireOrder, sharedFirst ? [] : [P, R, S]);
        assert.ok(planOrdinaryScopedActivation(s));
    }
});

test('legacy carrier and shared/PPP rules remain exact; selected routeOnly changes at cutover, not prepare', () => {
    const input = fixture(null, EAST, { legacy: true, first: 'forward', middle: 'reverse' });
    const { plannerInput: s, cas } = deriveInput(input);
    assert.notEqual(cas.publicationBeforeSha256, cas.publicationAfterSha256);
    const selected = image => conf(image, P).inbounds.find(row => row.tag === tag).sniffing.routeOnly;
    assert.deepEqual([s.before, s.prepared, s.switched, s.after].map(selected), [true, true, false, false]);
    const legacy = stockChannels({ ...input.composition, nodes: input.composition.nodes.map(node => node._id === P
        ? { ...node, xray: { ...node.xray, extraInbounds: input.previousExtras } } : node) }).artifacts;
    assert.equal(legacy.length, 1);
    for (const images of [s.prepared, s.switched, s.after]) {
        assert.deepEqual(wireArtifact(images, R, legacy[0], true), wireArtifact(s.before, R, legacy[0], true));
        assert.deepEqual(wireArtifact(images, S, legacy[0], false), wireArtifact(s.before, S, legacy[0], false));
        assert.equal(route(conf(images, P), 'main-0'), route(conf(s.before, P), 'main-0'));
        assert.equal(route(conf(images, S), 'rebuild-relay-ingress', { ip: 'geoip:ru' }), route(conf(s.before, S), 'rebuild-relay-ingress', { ip: 'geoip:ru' }));
    }
    assert.equal(s.ownership.find(row => row.id === S).rules.length, 3);
    assert.ok(planOrdinaryScopedActivation(s));
    const reverse = deriveInput(fixture(EAST, null, { legacy: true, first: 'forward', middle: 'reverse' })).plannerInput;
    assert.deepEqual([reverse.before, reverse.prepared, reverse.switched, reverse.after].map(selected), [false, false, true, true]);
});

test('a legacy carrier shared with the new selector is reused and not retired on inverse', () => {
    const edit = ({ links }) => { links[0].rebuildExit.relayGeo = true; };
    for (const [prior, desired] of [[null, EAST], [EAST, null]]) {
        const { plannerInput: s, cutover } = deriveInput(fixture(prior, desired, { legacy: true, middle: 'reverse', edit }));
        assert.deepEqual(s.prepareOrder, []);
        assert.deepEqual(s.retireOrder, []);
        assert.equal(cutover.before.outboundTag, cutover.after.outboundTag);
        assert.deepEqual(s.ownership, [{ id: P, inbounds: [], outbounds: [], rules: ['rebuild-extra-inbound-0-default'] }]);
        assert.equal(s.after.filter(file => !file.bytes.equals(row(s.before, file.nodeId, file.profile).bytes)).length, 1);
        assert.deepEqual(planOrdinaryScopedActivation(s)?.steps.map(step => step.phase), ['cutover']);
    }
});

test('withdrawal refuses tied defaults before staging and otherwise inherits the preferred receiver', () => {
    const edit = ({ links }) => { links.find(row => row._id === id(108)).priority = links[0].priority; };
    assert.throws(() => fixture(EAST, null, { edit }), { code: 'REBUILD_DEFAULT_EXIT_AMBIGUOUS' });
    const { plannerInput: stages, cutover } = deriveInput(fixture(EAST, null));
    assert.deepEqual(cutover.after, { receiverId: R, outboundTag: 'fwd-00000065' });
    assert.equal(stages.receiverId, R);
    assert.deepEqual(stages.prepareOrder, []);
    assert.deepEqual(stages.retireOrder, [P, R, S]);
    assert.equal(route(conf(stages.switched, P), tag), cutover.after.outboundTag);
    assert.equal(route(conf(stages.switched, P), tag, { domain: 'full:blocked.invalid' }), 'block');
    assert.equal(route(conf(stages.switched, P), tag, { domain: 'full:portal.invalid' }), 'fwd-0000006d');
    assert.ok(planOrdinaryScopedActivation(stages));
});

test('withdrawal can inherit an existing direct bridge default', () => {
    const edit = ({ links }) => { links.find(row => row._id === id(108)).priority = 1; links[0].priority = 2; };
    const { plannerInput: stages, cutover } = deriveInput(fixture(EAST, null, { edit }));
    assert.deepEqual(cutover.after, { receiverId: LOCAL, outboundTag: 'rebuild-rp-egress-0000006c' });
    assert.equal(route(conf(stages.switched, P), tag), cutover.after.outboundTag);
    assert.equal(stages.prepareOrder.length, 0);
    assert.ok(planOrdinaryScopedActivation(stages));
});

test('coexistence-only listener collision is refused despite two valid stock endpoints', () => {
    const input = fixture(EAST, THIRD, { edit: ({ links }) => { links.find(row => row._id === THIRD_EDGE)._id = id(2491); } });
    const first = conf(input.current, S).inbounds.find(row => row.port === 26111);
    const second = conf(input.target, S).inbounds.find(row => row.port === 26111);
    assert.ok(first && second);
    assert.notEqual(first.tag, second.tag);
    assert.equal(derive(input), undefined);
});

test('reuse of stock non-TCP incoming or suffix tuple needs no invented prepare write', t => {
    const original = process.env.ENCRYPTION_KEY;
    t.after(() => {
        if (original === undefined) delete process.env.ENCRYPTION_KEY;
        else process.env.ENCRYPTION_KEY = original;
    });
    process.env.ENCRYPTION_KEY = 'fixture-only-mkcp-material-not-a-secret';
    const input = fixture(null, WEST, { terminalTransport: 'kcp', edit: ({ links }) => { links[0].tunnelTransport = 'kcp'; } });
    const { plannerInput: s } = deriveInput(input);
    assert.deepEqual(s.prepareOrder, []);
    assert.deepEqual(s.retireOrder, []);
    assert.deepEqual(s.ownership, [{ id: P, inbounds: [], outbounds: [], rules: ['rebuild-extra-inbound-0-default'] }]);
    assert.equal(route(conf(s.after, P), tag), egressTag({ id: FIRST, mode: 'forward' }));
    assert.ok(planOrdinaryScopedActivation(s));
    input.links[0].rebuildKcpApplied = input.composition.links[0].rebuildKcpApplied = sha('stale transport stamp');
    assert.equal(derive(input), undefined);
});

test('bound digest is stable for reordered input and changes for another verified generation', () => {
    const input = fixture(null, EAST);
    const original = deriveInput(input).plannerInput.admissionSha256;
    for (const key of ['before', 'current', 'target', 'nodes', 'links']) input[key].reverse();
    for (const key of ['nodes', 'links']) input.composition[key].reverse();
    assert.equal(deriveInput(input).plannerInput.admissionSha256, original);
    row(input.before, Q).generation = row(input.current, Q).generation = 'synthetic-replacement';
    assert.notEqual(deriveInput(input).plannerInput.admissionSha256, original);
});

test('ordinary evidence requires an absent flag, not a present false-like value', t => {
    const original = process.env.C3_REBUILD_CHAIN_APPLY;
    t.after(() => {
        if (original === undefined) delete process.env.C3_REBUILD_CHAIN_APPLY;
        else process.env.C3_REBUILD_CHAIN_APPLY = original;
    });
    const input = fixture(null, EAST);
    for (const flag of ['0', '', '1']) {
        process.env.C3_REBUILD_CHAIN_APPLY = flag;
        assert.equal(derive(input), undefined);
    }
    delete process.env.C3_REBUILD_CHAIN_APPLY;
    deriveInput(input);
});

test('refuses stale or incomplete CAS, graph or profile provenance, unrelated delta, and unproved DIRECT', () => {
    for (const [name, mutate] of [
        ['same bytes new generation', f => { row(f.current, Q).generation += ':other'; }],
        ['wrong approved digest', f => { row(f.before, Q).sha256 = sha('other'); }],
        ['missing bridge', f => { f.current.pop(); }],
        ['copied slot', f => { f.target[0] = f.target[1]; }],
        ['invalid JSON including duplicate', f => { row(f.current, Q).bytes = Buffer.from('{"x":1,"x":2}'); repin(f, Q); }],
        ['retained UUID change', f => { amend(row(f.current, R), p => { p.inbounds.find(i => i.tag === 'fwd-hop-00000065').settings.clients[0].id = 'other'; }); repin(f, R); }],
        ['prepared wire transport edit', f => { f.composition.links[0].tunnelTransport = 'grpc'; }],
        ['physical applied tuple edit', f => { f.links[0].rebuildApplied.port++; }],
        ['source MAIN stamp edit', f => { f.links[0].rebuildAppliedMainSha256 = sha('other'); }],
        ['legacy addition', f => { f.links[0].rebuildExit = f.composition.links[0].rebuildExit = { nodeId: THIRD, relayGeo: false }; }],
        ['legacy removal / shared scope conversion', f => {
            f.links[0].rebuildAppliedExit = { nodeId: THIRD, relayGeo: false };
        }],
        ['BRIDGE change', f => { amend(row(f.target, EAST, 'bridge'), p => { p.log.loglevel = 'info'; }); }],
        ['Geo precedence edit', f => { amend(row(f.target, P), p => { const i = p.routing.rules.findIndex(r => r.ruleTag === 'rebuild-extra-inbound-0-default');
            p.routing.rules.unshift(...p.routing.rules.splice(i, 1)); }); }],
        ['foreign PPP scope change', f => { amend(row(f.target, S), p => { p.routing.rules.find(r => r.ruleTag === 'rebuild-policy-default').inboundTag.pop(); }); }],
        ['selected subscriber port edit', f => { f.composition.nodes[0].xray.extraInbounds[0].port++; }],
        ['missing original publication', f => { delete f.composition.nodes[0].rebuildAppliedExtraInbounds; }],
        ['wrong published subscriber field', f => { f.composition.nodes[0].rebuildAppliedExtraInbounds.extras[0].client.transport = 'grpc'; }],
        ['occupied foreign port', f => {
            const wire = stockChannels(f.composition).artifacts.find(w => w.physicalId === FIRST);
            f.composition.occupiedPortsByNode = new Map([[R, [wire.link.tunnelPort]]]);
        }],
        ['missing DIRECT evidence', f => { delete f.nodes.find(n => n.id === R).direct; }],
        ['unknown account scope', f => { f.composition.accountExitsByRelay = new Map(); }],
    ]) {
        const input = fixture(null, EAST);
        mutate(input);
        assert.equal(derive(input), undefined, name);
    }
    function repin(f, id) {
        row(f.before, id).sha256 = row(f.current, id).sha256 = sha(row(f.current, id).bytes);
        for (const link of [...f.links, ...f.composition.links]) if (link.portalNode === id) link.rebuildAppliedMainSha256 = row(f.before, id).sha256;
    }
});
