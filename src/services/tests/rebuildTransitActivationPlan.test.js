'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { composeRebuildProfiles, egressTag, ingressTag } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { appliedLink } = require('../rebuildAppliedLink');
const { planAdditiveScopedTransition, planSerialScopedTransition } = require('../rebuildTransitActivationPlan');

const id = n => n.toString(16).padStart(24, '0');
const row = (n, cascadeRole) => ({ _id: id(n), cascadeRole, type: 'xray', active: true,
    ip: `192.0.2.${n}`, port: 22100 + n, xray: { security: 'none', apiPort: 23100 + n } });
const link = (n, from, to, opts) => ({ _id: id(100 + n), portalNode: id(from), bridgeNode: id(to), active: true,
    priority: n, mode: 'reverse', tunnelProtocol: 'vless', tunnelTransport: 'tcp', tunnelPort: 24100 + n,
    tunnelUuid: `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`, tunnelEncryption: 'none', ...opts });
const config = (profiles, node, profile = 'main') => profiles.find(p => p.nodeId === id(node) && p.profile === profile).config;

function fixture() {
    const nodes = [row(1, 'portal'), row(2, 'portal'), row(3, 'relay'), row(4, 'relay'), row(5, 'relay'), row(6, 'bridge'), row(7, 'bridge')];
    const links = [link(1, 1, 3, { rebuildExit: { nodeId: id(7), relayGeo: false } }),
        link(2, 2, 3), link(3, 3, 4, { mode: 'forward' }), link(4, 4, 5), link(5, 5, 6), link(6, 5, 7)];
    const before = composeRebuildProfiles({ nodes, links: links.map(({ rebuildExit, ...edge }) => edge) });
    const after = composeRebuildProfiles({ nodes, links });
    return { before, after, composition: { nodes, links } };
}

const refused = reason => ({ code: 'REBUILD_SCOPE_STAGE_UNPROVED', reason });

test('orders listeners by downstream delivery, not the direction of reverse TCP dialing', () => {
    const f = fixture();
    const snapshot = structuredClone(f);
    const plan = planAdditiveScopedTransition(f);
    // The downstream reverse listener lives on 4, while the upstream forward
    // listener also lives on 4. Their dialers distinguish the two channels.
    assert.deepEqual(plan.listeners.map(x => x.nodeId), [id(4), id(4)]);
    assert.deepEqual(plan.dialers.map(x => x.nodeId), [id(5), id(3)]);
    assert.deepEqual(plan.listeners.map(x => x.channelId), plan.dialers.map(x => x.channelId));
    assert.match(plan.listeners[0].tag, /^rebuild-rp-conn-/);
    assert.match(plan.listeners[1].tag, /^fwd-hop-/);
    assert.deepEqual(plan.transit.map(x => x.nodeId), [id(5), id(4)]);
    assert.deepEqual(plan.ingress.map(x => x.nodeId), [id(3)]);
    for (const [node, phase] of [[5, 'transit'], [4, 'transit'], [3, 'ingress']]) {
        const op = plan[phase].find(p => p.nodeId === id(node));
        assert.deepEqual(op.before, config(f.before, node).routing);
        assert.deepEqual(op.after, config(f.after, node).routing);
        if (phase === 'transit') assert.deepEqual(op.append,
            op.after.rules.filter(r => r.ruleTag?.startsWith('rebuild-policy-transit-')));
    }
    assert.deepEqual(f, snapshot);
});

test('refuses nonadditive changes on every node, including existing portal listener and bridge sidecar', () => {
    const f = fixture();
    config(f.after, 2).inbounds.find(i => i.tag === 'vless-in').sniffing.routeOnly = false;
    assert.throws(() => planAdditiveScopedTransition(f), refused('existing_inbounds_changed'));
    const g = fixture();
    config(g.after, 6, 'bridge').log.loglevel = 'debug';
    assert.throws(() => planAdditiveScopedTransition(g), refused('bridge_changed'));
});

test('requires opt-in for a portal sniffing restart and leaves its old routes intact', () => {
    const f = fixture();
    const prev = config(f.before, 2), next = config(f.after, 2);
    prev.inbounds.find(i => i.tag === 'vless-in').sniffing.routeOnly =
        !next.inbounds.find(i => i.tag === 'vless-in').sniffing.routeOnly;
    assert.throws(() => planAdditiveScopedTransition(f), refused('existing_inbounds_changed'));
    const plan = planAdditiveScopedTransition({ ...f, allowMainRestart: true });
    assert.deepEqual(plan.preparation, []);
    assert.deepEqual(plan.portals, [{ nodeId: id(2), before: prev, after: next, tags: ['vless-in'] }]);
    assert.deepEqual(plan.portals[0].before.routing, plan.portals[0].after.routing);

    prev.inbounds.find(i => i.tag === 'vless-in').port++;
    assert.throws(() => planAdditiveScopedTransition({ ...f, allowMainRestart: true }), refused('existing_inbounds_changed'));
});

test('refuses a preceding unscoped route, an altered old route, and an incomplete ingress policy', () => {
    const f = fixture();
    const broad = { type: 'field', network: 'tcp', outboundTag: 'block' };
    config(f.before, 5).routing.rules.unshift(broad);
    config(f.after, 5).routing.rules.unshift(broad);
    assert.throws(() => planAdditiveScopedTransition(f), refused('scoped_rule_shadowed'));
    const append = fixture();
    config(append.before, 5).routing.rules.push(broad);
    config(append.after, 5).routing.rules.push(broad);
    assert.throws(() => planAdditiveScopedTransition(append), refused('transit_append_not_disjoint'));
    const g = fixture();
    config(g.after, 4).routing.rules.find(r => r.ruleTag === 'rebuild-policy-default').outboundTag = 'block';
    assert.throws(() => planAdditiveScopedTransition(g), refused('existing_rules_changed'));
    const h = fixture();
    const gateway = config(h.after, 3);
    gateway.routing.rules = gateway.routing.rules.filter(r => !r.ruleTag?.startsWith('rebuild-policy-portal-'));
    assert.throws(() => planAdditiveScopedTransition(h), refused('portal_default'));
});

test('refuses a second deployment over already-present scoped handlers and a conflicting bridge socket', () => {
    const f = fixture();
    assert.throws(() => planAdditiveScopedTransition({ ...f, before: f.after }), refused('channel_conflict'));
    const op = planAdditiveScopedTransition(f).listeners[0];
    const bridge = config(f.before, 4, 'bridge');
    bridge.inbounds.push({ ...op.config, tag: 'other-port-owner' });
    assert.throws(() => planAdditiveScopedTransition(f), refused('channel_conflict'));
});

test('accepts a candidate only if it exactly matches the composed policy and handlers', () => {
    const f = fixture();
    const transit = config(f.after, 5).routing.rules.find(r => r.ruleTag?.startsWith('rebuild-policy-transit-'));
    transit.outboundTag = 'block';
    assert.throws(() => planAdditiveScopedTransition(f), refused('desired_image_mismatch'));
    const g = fixture();
    const tag = planAdditiveScopedTransition(g).dialers[0].tag;
    config(g.after, 5).outbounds.find(r => r.tag === tag).streamSettings.security = 'tls';
    assert.throws(() => planAdditiveScopedTransition(g), refused('desired_image_mismatch'));
});

test('serial MAIN plan has an exact image chain and inverse, with portal restarts last', () => {
    const f = fixture();
    const previous = config(f.before, 2).inbounds.find(row => row.tag === 'vless-in');
    previous.sniffing.routeOnly = !config(f.after, 2).inbounds.find(row => row.tag === previous.tag).sniffing.routeOnly;
    const copy = structuredClone(f);
    assert.throws(() => planSerialScopedTransition(f), refused('serial_restart_not_approved'));
    const steps = planSerialScopedTransition({ ...f, allowMainRestart: true });
    assert.deepEqual(steps.map(({ nodeId, phase, kind }) => [nodeId, phase, kind]), [
        [id(4), 'prepare', 'listeners'],
        [id(5), 'prepare', 'dialers'], [id(3), 'prepare', 'dialers'],
        [id(5), 'prepare', 'transit'], [id(4), 'prepare', 'transit'],
        [id(3), 'selector', 'selector'], [id(2), 'portal', 'portal'],
    ]);
    assert.equal(new Set(steps.map(step => step.id)).size, steps.length);
    const main = roster => new Map(roster.filter(row => row.profile === 'main').map(row => [row.nodeId, row.config]));
    const states = main(f.before);
    for (const step of steps) {
        assert.deepEqual(states.get(step.nodeId), step.before);
        assert.notDeepEqual(step.before, step.after);
        states.set(step.nodeId, step.after);
        if (step.kind === 'listeners') {
            assert.deepEqual(step.before.outbounds, step.after.outbounds);
            assert.deepEqual(step.before.routing, step.after.routing);
            assert.equal(step.after.inbounds.length, step.before.inbounds.length + 2);
        }
        if (step.kind === 'dialers') {
            assert.deepEqual(states.get(id(4)).inbounds, steps[0].after.inbounds);
            assert.deepEqual(step.before.inbounds, step.after.inbounds);
            assert.deepEqual(step.before.routing, step.after.routing);
        }
        if (step.kind === 'transit') {
            assert.deepEqual(step.before.inbounds, step.after.inbounds);
            assert.deepEqual(step.before.outbounds, step.after.outbounds);
        }
        if (step.phase === 'prepare') assert.deepEqual(states.get(id(3)).routing, config(f.before, 3).routing);
    }
    assert.deepEqual(states, main(f.after));
    for (const step of steps.toReversed()) {
        assert.deepEqual(states.get(step.nodeId), step.after);
        states.set(step.nodeId, step.before);
    }
    assert.deepEqual(states, main(f.before));
    assert.deepEqual(f, copy);
});

test('serial planning preserves the conflict and old policy guards', () => {
    const f = fixture();
    const [listener] = planAdditiveScopedTransition(f).listeners;
    config(f.before, 4, 'bridge').inbounds.push({ ...listener.config, tag: 'foreign-listener' });
    assert.throws(() => planSerialScopedTransition({ ...f, allowMainRestart: true }), refused('channel_conflict'));
    const g = fixture();
    config(g.after, 3).routing.rules.find(r => r.ruleTag === 'rebuild-policy-default').outboundTag = 'block';
    assert.throws(() => planSerialScopedTransition({ ...g, allowMainRestart: true }), refused('existing_rules_changed'));
});

// The same physical exit has distinct normal and RU edges. The portal's
// installed override bypasses RU, but the relay's own PPP routing never does.
function retirementFixture() {
    const nodes = [row(1, 'portal'), row(2, 'relay'), row(3, 'relay'), row(6, 'bridge')];
    const stock = [link(1, 1, 2), link(2, 2, 3, { mode: 'forward' }), link(3, 3, 6),
        link(4, 3, 6, { mode: 'forward', geoRouting: { enabled: true, domains: ['category-ru'], geoip: ['ru'] } })];
    const common = { nodes, followRelayStates: [{ node: id(2), status: 'installed', desiredState: 'installed',
        routingMode: 'follow-relay', routingVersion: 1, clientCidr: '198.51.100.0/24',
        tproxyPort: 20443, fwmark: 120, routeTable: 120, secretRevision: 1 }], controlPlaneAddresses: nodes.map(node => node.ip) };
    const override = { nodeId: id(6), relayGeo: false };
    const addition = { ...common, links: [{ ...stock[0], rebuildExit: override }, ...stock.slice(1)] };
    const composition = { ...common, links: stock.map((edge, i) => ({ ...edge, rebuildApplied: appliedLink(edge),
        ...(i === 0 && { rebuildAppliedExit: override, rebuildExit: null }) })) };
    return { before: composeRebuildProfiles(addition), after: composeRebuildProfiles(composition), composition, addition };
}

test('clearing an applied scoped override reverses the actual serial addition and preserves shared RU and PPP', () => {
    const { addition, ...removal } = retirementFixture();
    const add = planSerialScopedTransition({ before: removal.after, after: removal.before, composition: addition, allowMainRestart: true });
    const remove = planSerialScopedTransition({ ...removal, allowMainRestart: true });
    const payloads = steps => steps.map(({ before, after, nodeId, kind }) => ({ nodeId, kind, before, after }));
    assert.deepEqual(payloads(remove), payloads(add).toReversed().map(({ before, after, ...step }) => ({ ...step, before: after, after: before })));
    assert.deepEqual(remove.map(step => step.phase), [
        'withdraw-portal', 'withdraw-selector', 'withdraw-transit', 'withdraw-dialers', 'withdraw-listeners',
    ]);
    const edge = i => ({ id: removal.composition.links[i]._id, mode: removal.composition.links[i].mode });
    const route = (cfg, inbound) => cfg.routing.rules.filter(rule => rule.inboundTag?.includes(inbound)
        && rule.ruleTag?.startsWith('rebuild-policy-'));
    const sharedExit = cfg => route(cfg, ingressTag(edge(1))).map(rule => [rule.domain ?? rule.ip, rule.outboundTag]);
    assert.deepEqual(sharedExit(config(removal.after, 3)), [[['geosite:category-ru'], egressTag(edge(3))],
        [['geoip:ru'], egressTag(edge(3))], [undefined, egressTag(edge(2))]]);
    const states = new Map(removal.before.filter(row => row.profile === 'main').map(row => [row.nodeId, row.config]));
    const pppTag = `relay-l2tp-${id(2)}`;
    const ppp = [states.get(id(2)).inbounds.find(row => row.tag === pppTag), route(states.get(id(2)), pppTag)];
    const assertPreserved = () => {
        assert.deepEqual([states.get(id(2)).inbounds.find(row => row.tag === pppTag), route(states.get(id(2)), pppTag)], ppp);
        assert.deepEqual(sharedExit(states.get(id(3))), sharedExit(config(removal.after, 3)));
    };
    for (const step of remove) {
        assert.deepEqual(states.get(step.nodeId), step.before);
        states.set(step.nodeId, step.after);
        assertPreserved();
        if (step.phase === 'withdraw-selector') {
            assert.deepEqual(route(states.get(id(2)), ingressTag(edge(0))), route(config(removal.after, 2), ingressTag(edge(0))));
            assert.deepEqual(states.get(id(3)), config(removal.before, 3)); // Pair still installed at barrier.
        }
    }
    for (const step of remove.toReversed()) {
        assert.deepEqual(states.get(step.nodeId), step.after);
        states.set(step.nodeId, step.before);
        assertPreserved();
    }
    for (const row of removal.before.filter(row => row.profile === 'main')) assert.deepEqual(states.get(row.nodeId), row.config);
});

test('subtraction refuses unknown or modified scoped artifacts and stale applied data', () => {
    for (const corrupt of [
        f => { config(f.before, 3).inbounds.find(i => i.port >= 26000).settings.clients[0].level = 2; },
        f => { config(f.before, 3).routing.rules.find(rule => rule.ruleTag?.startsWith('rebuild-policy-transit-')).outboundTag = 'block'; },
        f => { config(f.before, 2).routing.rules.push({ ruleTag: 'rebuild-policy-transit-12345678-default',
            type: 'field', inboundTag: ['fwd-hop-12345678'], outboundTag: 'block' }); },
        f => { delete f.composition.links[0].rebuildAppliedExit; },
        f => { f.composition.links[1].rebuildApplied.port++; },
        f => { config(f.before, 6, 'bridge').log.loglevel = 'debug'; },
        f => { config(f.after, 3).routing.rules.find(rule => rule.ruleTag === 'rebuild-policy-default').outboundTag = 'block'; },
    ]) {
        const f = retirementFixture();
        corrupt(f);
        assert.throws(() => planSerialScopedTransition({ ...f, allowMainRestart: true }), { code: 'REBUILD_SCOPE_STAGE_UNPROVED' });
    }
});
