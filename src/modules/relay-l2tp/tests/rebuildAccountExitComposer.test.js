'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const test = require('node:test');
const { composeRebuildProfiles, composeRebuildProfilesWithAccountExits } = require('./helpers/rebuildComposerFixture');

const id = n => n.toString(16).padStart(24, '0');
const node = (n, cascadeRole, extra) => ({ _id: id(n), cascadeRole, type: 'xray', active: true,
    ip: `192.0.2.${n}`, port: 23000 + n, xray: { security: 'none', transport: 'tcp', inboundTag: `client-${n}` }, ...extra });
const edge = (n, source, target, extra) => ({ _id: id(n), portalNode: id(source), bridgeNode: id(target), active: true,
    tunnelPort: 13000 + n, tunnelUuid: `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`, tunnelEncryption: 'none', ...extra });
const geo = (domain, geoip = []) => ({ geoRouting: { enabled: true, domains: [domain], geoip } });
const pick = (n, relayGeo = true) => ({ nodeId: id(n), relayGeo });
const installed = (n, tproxyPort = 12345) => ({ node: id(n), desiredState: 'installed', status: 'installed',
    routingMode: 'follow-relay', routingVersion: 1, secretRevision: 1, tproxyPort });
function freeze(value) {
    for (const child of Object.values(value)) if (child && typeof child === 'object') freeze(child);
    return Object.freeze(value);
}
const source = freeze({
    nodes: [node(1, 'portal'), node(2, 'portal'), node(3, 'relay', { aclRules: ['reject(denied.invalid)'] }),
        node(4, 'relay'), node(5, 'bridge'), node(6, 'bridge'), node(7, 'bridge'), node(8, 'bridge'),
        node(9, 'bridge'), node(10, 'relay')],
    links: [edge(11, 1, 3, { mode: 'forward', rebuildExit: pick(8) }), edge(12, 3, 4, { priority: 50 }),
        edge(13, 3, 5), edge(14, 3, 6, { mode: 'forward', ...geo('full:local.invalid', ['ru']) }),
        edge(15, 4, 7), edge(16, 4, 8, { mode: 'forward', priority: 200 }),
        edge(17, 4, 9, geo('full:tail.invalid', ['us'])), edge(18, 2, 3),
        edge(19, 3, 10, geo('full:closed.invalid')), edge(20, 4, 10, geo('full:tail-closed.invalid'))],
    followRelayStates: [installed(3), installed(4)],
    controlPlaneAddresses: ['panel.invalid', '192.0.2.100'],
});

// Policy resolution is the caller's domain seam; these fixture selections name
// explicit compiled edges, not a second domain resolver implementation.
function resolveAccountExit(graph, relayId, exit, { chainApply }) {
    assert.equal(relayId, id(3));
    const ids = { [id(5)]: [13], [id(6)]: [14], [id(7)]: [12, 15], [id(8)]: [12, 16],
        [id(42)]: [21], [id(43)]: [22] }[exit.nodeId];
    assert.ok(ids);
    if (ids.length > 1 && chainApply !== true) {
        throw Object.assign(new Error('fixture gate'), { code: 'REBUILD_L2TP_ACCOUNTS_EXIT_CHAIN_DISABLED' });
    }
    const path = ids.map(n => graph.byLinkId.get(id(n)));
    const defaultLink = path.at(-1);
    return { path, defaultLink, geoLinks: exit.relayGeo === false ? [] : graph.byNodeId.get(defaultLink.source).geoLinks };
}

const row = (n, exit) => ({ ipAddress: `10.255.16.${n}`, exit });
const make = (rows, options = {}) => composeRebuildProfilesWithAccountExits({ ...source,
    accountExitsByRelay: { [id(3)]: freeze(rows) }, resolveAccountExit, ...options });
const cfg = (profiles, n, profile = 'main') => profiles.find(p => p.nodeId === id(n) && p.profile === profile).config;
const tag = n => `relay-l2tp-x-${id(n)}`;
const accountInbounds = config => config.inbounds.filter(i => i.tag.startsWith('relay-l2tp-x-'));
const route = (config, ingress, ...selectors) => config.routing.rules.find(rule => rule.inboundTag?.includes(ingress)
    && (!rule.domain || rule.domain.some(value => selectors.includes(value)))
    && (!rule.ip || rule.ip.some(value => selectors.includes(value))))?.outboundTag ?? config.outbounds[0].tag;
const digest = profiles => createHash('sha256').update(JSON.stringify(profiles)).digest('hex');

// The same fixture is run against the frozen release source to obtain this
// witness. Assert exact array/config bytes, not just the transparent suffix.
const v1647Digest = '388a175bf6d20d31b8271183ca63e344f9b8346be53157a246bbffe151648447';

test('frozen v1.6.47 source profile witness', () => {
    const got = digest(composeRebuildProfiles(source));
    assert.equal(got, v1647Digest);
});

test('inherited accounts produce no projection and the original exact profiles', () => {
    const result = make([row(30), row(31, null)], { resolveAccountExit: undefined });
    assert.equal(digest(result.profiles), v1647Digest);
    assert.deepEqual(result.accountPortMapByRelay, new Map());
    assert.deepEqual(make([]), result);
});

test('mixed same-relay account pins union by exit and keep the inherited geo/default and deny paths', () => {
    const rows = [row(30, pick(6, false)), row(21, pick(5)), row(2, pick(5, true)), row(80, null)];
    const { profiles, accountPortMapByRelay } = make(rows);
    const main = cfg(profiles, 3);
    const inbounds = accountInbounds(main);
    assert.deepEqual(inbounds.map(i => i.tag), [tag(5), tag(6)]);
    for (const inlet of inbounds) {
        assert.equal(inlet.listen, '0.0.0.0');
        assert.equal(inlet.protocol, 'dokodemo-door');
        assert.deepEqual(inlet.settings, { network: 'tcp,udp', followRedirect: true });
        assert.deepEqual(inlet.streamSettings, { sockopt: { tproxy: 'tproxy' } });
        assert.equal(inlet.sniffing.routeOnly, true);
    }
    assert.deepEqual(accountPortMapByRelay, new Map([[id(3), [
        { ipAddress: '10.255.16.2', port: inbounds[0].port },
        { ipAddress: '10.255.16.21', port: inbounds[0].port },
        { ipAddress: '10.255.16.30', port: inbounds[1].port },
    ]]]));
    for (const inboundTag of [tag(5), tag(6)]) {
        assert.equal(route(main, inboundTag, 'geoip:private', 'full:local.invalid'), 'rebuild-l2tp-block');
        assert.equal(route(main, inboundTag, '192.0.2.100'), 'rebuild-l2tp-block');
        assert.equal(route(main, inboundTag, 'full:panel.invalid'), 'rebuild-l2tp-block');
        assert.equal(route(main, inboundTag, 'full:denied.invalid'), 'block');
    }
    assert.equal(route(main, tag(5), 'full:closed.invalid'), 'block');
    assert.equal(route(main, tag(5), 'full:local.invalid'), 'fwd-0000000e');
    assert.equal(route(main, tag(5), 'geoip:ru'), 'fwd-0000000e');
    assert.equal(route(main, tag(5)), 'rebuild-rp-egress-0000000d');
    assert.equal(route(main, tag(6), 'full:closed.invalid'), 'fwd-0000000e');
    assert.equal(route(main, 'rebuild-relay-ingress', 'full:local.invalid'), 'fwd-0000000e');
    assert.equal(route(main, 'rebuild-relay-ingress'), 'rebuild-rp-egress-0000000c');
    assert.equal(route(main, `relay-l2tp-${id(3)}`), 'rebuild-l2tp-handoff');
    assert.equal(route(main, 'API_INBOUND'), 'API');
    assert.equal(route(cfg(profiles, 6, 'bridge'), 'fwd-hop-0000000e', 'geoip:private'), 'block');
    for (const { ipAddress } of rows) assert.ok(!JSON.stringify(profiles).includes(ipAddress));
    const untouched = p => p.nodeId !== id(3) || p.profile !== 'main';
    assert.deepEqual(profiles.filter(untouched), composeRebuildProfiles(source).filter(untouched));
    assert.deepEqual(composeRebuildProfiles({ ...source, accountExitsByRelay: new Map([[id(3), rows]]), resolveAccountExit }), profiles);
});

test('a selected relay branch requires the flag and reuses an existing portal channel with the same terminal policy', () => {
    assert.throws(() => make([row(20, pick(8))]), { code: 'REBUILD_L2TP_ACCOUNTS_EXIT_CHAIN_DISABLED' });
    const existing = composeRebuildProfiles(source);
    const { profiles } = make([row(20, pick(8))], { chainApply: true });
    const head = cfg(profiles, 3);
    const fromPortal = route(head, 'fwd-hop-0000000b');
    assert.match(fromPortal, /^rebuild-rp-egress-/);
    assert.notEqual(fromPortal, 'rebuild-rp-egress-0000000c');
    assert.equal(route(head, tag(8)), fromPortal);
    assert.equal(accountInbounds(head)[0].sniffing.routeOnly, false, 'carry domain across the reverse hop');
    const tailIngress = fromPortal.replace('-egress-', '-ingress-');
    const tail = cfg(profiles, 4);
    assert.equal(route(tail, tailIngress, 'full:tail.invalid'), 'rebuild-rp-egress-00000011');
    assert.equal(route(tail, tailIngress, 'geoip:us'), 'rebuild-rp-egress-00000011');
    assert.equal(route(tail, tailIngress, 'full:tail-closed.invalid'), 'block');
    assert.equal(route(tail, tailIngress), 'fwd-00000010');
    assert.deepEqual(tail, cfg(existing, 4));
    assert.equal(head.inbounds.length, cfg(existing, 3).inbounds.length + 1);
});

test('a new selected branch uses a dedicated channel only for a divergent suffix', () => {
    const { profiles } = make([row(20, pick(8, false)), row(21, pick(7, true))], { chainApply: true });
    const head = cfg(profiles, 3);
    const tail = cfg(profiles, 4);
    assert.equal(route(head, tag(7)), 'rebuild-rp-egress-0000000c');
    const portal = route(head, 'fwd-hop-0000000b');
    const account = route(head, tag(8));
    assert.notEqual(account, portal);
    assert.notEqual(account, 'rebuild-rp-egress-0000000c');
    assert.equal(route(tail, account.replace('-egress-', '-ingress-'), 'full:tail.invalid'), 'fwd-00000010');
    assert.equal(route(tail, portal.replace('-egress-', '-ingress-'), 'full:tail.invalid'), 'rebuild-rp-egress-00000011');
});

test('same exit keeps separate geo and no-geo policy, with only the source map changing when accounts move', () => {
    const base = tag(5), noGeo = `${base}-no-geo`;
    const { profiles, accountPortMapByRelay } = make([row(31, pick(5, false)), row(30, pick(5)), row(10, pick(5, false))]);
    const main = cfg(profiles, 3);
    const [primary, alternate] = accountInbounds(main);
    assert.deepEqual([primary.tag, alternate.tag], [base, noGeo]);
    assert.notEqual(primary.port, alternate.port);
    for (const flag of [true, false]) {
        assert.deepEqual(accountInbounds(cfg(make([row(30, pick(5, flag))]).profiles, 3)), [primary]);
    }
    assert.deepEqual(accountPortMapByRelay.get(id(3)), [
        { ipAddress: '10.255.16.10', port: alternate.port },
        { ipAddress: '10.255.16.30', port: primary.port },
        { ipAddress: '10.255.16.31', port: alternate.port },
    ]);
    const allPolicyRules = main.routing.rules.filter(r => r.inboundTag?.some(t => t === base || t === noGeo));
    assert.equal(new Set(allPolicyRules.map(r => r.ruleTag)).size, allPolicyRules.length);
    for (const listener of [base, noGeo]) {
        assert.equal(route(main, listener, 'geoip:private', 'full:local.invalid'), 'rebuild-l2tp-block');
        assert.equal(route(main, listener, '192.0.2.100'), 'rebuild-l2tp-block');
        assert.equal(route(main, listener, 'full:panel.invalid'), 'rebuild-l2tp-block');
        assert.equal(route(main, listener, 'full:denied.invalid'), 'block');
        assert.equal(route(main, listener), 'rebuild-rp-egress-0000000d');
    }
    assert.equal(route(main, base, 'full:local.invalid'), 'fwd-0000000e');
    assert.equal(route(main, base, 'geoip:ru'), 'fwd-0000000e');
    assert.equal(route(main, base, 'full:closed.invalid'), 'block');
    for (const selector of ['full:local.invalid', 'geoip:ru', 'full:closed.invalid']) {
        assert.equal(route(main, noGeo, selector), 'rebuild-rp-egress-0000000d');
    }
    const moved = make([row(32, pick(5)), row(31, pick(5)), row(30, pick(5, false)), row(10, null)]);
    assert.equal(JSON.stringify(moved.profiles), JSON.stringify(profiles));
    assert.deepEqual(moved.accountPortMapByRelay.get(id(3)), [
        { ipAddress: '10.255.16.30', port: alternate.port },
        { ipAddress: '10.255.16.31', port: primary.port },
        { ipAddress: '10.255.16.32', port: primary.port },
    ]);
});

test('same chained exit splits terminal policy without replacing an equivalent portal channel', () => {
    const rows = [row(70, pick(8, false)), row(71, pick(8))];
    assert.throws(() => make(rows), { code: 'REBUILD_L2TP_ACCOUNTS_EXIT_CHAIN_DISABLED' });
    const { profiles } = make(rows, { chainApply: true });
    const head = cfg(profiles, 3), tail = cfg(profiles, 4);
    const [primary, alternate] = accountInbounds(head);
    assert.deepEqual([primary.tag, alternate.tag], [tag(8), `${tag(8)}-no-geo`]);
    const geoWire = route(head, primary.tag), plainWire = route(head, alternate.tag);
    assert.equal(geoWire, route(head, 'fwd-hop-0000000b'));
    assert.notEqual(plainWire, geoWire);
    assert.equal(primary.sniffing.routeOnly, false);
    assert.equal(alternate.sniffing.routeOnly, true);
    const geoIngress = geoWire.replace('-egress-', '-ingress-');
    const plainIngress = plainWire.replace('-egress-', '-ingress-');
    assert.equal(route(tail, geoIngress, 'full:tail.invalid'), 'rebuild-rp-egress-00000011');
    assert.equal(route(tail, geoIngress, 'full:tail-closed.invalid'), 'block');
    for (const selector of ['full:tail.invalid', 'geoip:us', 'full:tail-closed.invalid']) {
        assert.equal(route(tail, plainIngress, selector), 'fwd-00000010');
    }
});

test('equivalent same-exit choices share the canonical inlet even when every account toggles relayGeo', () => {
    const options = { links: source.links.filter(l => ![id(14), id(19)].includes(l._id)) };
    const geoOn = make([row(30, pick(5))], options);
    assert.deepEqual(make([row(30, pick(5, false))], options), geoOn);
    const mixed = make([row(40, pick(5, false)), row(30, pick(5))], options);
    assert.equal(JSON.stringify(mixed.profiles), JSON.stringify(geoOn.profiles));
    const [inlet] = accountInbounds(cfg(mixed.profiles, 3));
    assert.equal(inlet.tag, tag(5));
    assert.deepEqual(mixed.accountPortMapByRelay.get(id(3)), [
        { ipAddress: '10.255.16.30', port: inlet.port }, { ipAddress: '10.255.16.40', port: inlet.port },
    ]);
});

test('additional no-geo listeners cannot displace canonical ports under collisions', () => {
    const rows = [row(21, pick(5)), row(22, pick(6))];
    const selected = [...rows, row(20, pick(5, false))];
    const inventoryExcept = (...free) => ({ [id(3)]: Array.from({ length: 768 }, (_, i) => 32000 + i)
        .filter(port => !free.includes(port)) });
    const options = { occupiedPortsByNode: inventoryExcept(32000, 32001, 32002) };
    const baseline = accountInbounds(cfg(make(rows, options).profiles, 3));
    const [first, second, third] = accountInbounds(cfg(make(selected, options).profiles, 3));
    assert.deepEqual([first, second], baseline);
    assert.deepEqual([first.port, second.port, third.port], [32000, 32001, 32002]);
    assert.equal(third.tag, `${tag(5)}-no-geo`);
    assert.throws(() => make(selected, { occupiedPortsByNode: inventoryExcept(32000, 32001) }),
        { code: 'REBUILD_ACCOUNT_EXIT_PORT_EXHAUSTED' });
});

test('ports avoid physical transit, API, extra, installed and supplied runtime reservations', () => {
    const rows = [row(30, pick(5, false))];
    const first = make(rows);
    const [port] = first.accountPortMapByRelay.get(id(3)).map(r => r.port);
    const nodes = source.nodes.map(n => n._id === id(3) ? { ...n, port, xray: { ...n.xray, apiPort: port + 1,
        extraInbounds: [{ port: port + 2, inboundTag: 'extra-fixture', security: 'none' }] } } : n);
    const followRelayStates = [installed(3, port + 3), installed(4)];
    const links = source.links.map(l => l._id === id(12) ? { ...l, tunnelPort: port + 4 } : l);
    const options = { nodes, links, followRelayStates, occupiedPortsByNode: new Map([[id(3), [port + 5]], [id(4), [port + 6]]]) };
    const colliding = make(rows, options);
    const inlet = accountInbounds(cfg(colliding.profiles, 3))[0];
    assert.equal(inlet.port, port + 6, 'reservations on other nodes do not occupy this relay');
    assert.equal(inlet.port, colliding.accountPortMapByRelay.get(id(3))[0].port);
    const many = make([row(30, pick(5, false)), row(40, pick(6, false))], options);
    const shuffled = make([row(50, pick(6, false)), row(40, pick(5, false)), row(10, pick(5, false))], {
        ...options, nodes: nodes.slice().reverse(), links: links.slice().reverse(), followRelayStates: followRelayStates.slice().reverse(),
    });
    assert.equal(JSON.stringify(many.profiles), JSON.stringify(shuffled.profiles), 'changing assignment only requires a map update');
    assert.notDeepEqual(many.accountPortMapByRelay, shuffled.accountPortMapByRelay);
    const targetPorts = accountInbounds(cfg(many.profiles, 3)).map(i => i.port);
    assert.equal(new Set(targetPorts).size, 2);
});

test('colliding account ports probe in exit-ID order and an exhausted range refuses', () => {
    const nodes = [...source.nodes, node(42, 'bridge'), node(43, 'bridge')];
    const links = [...source.links, edge(21, 3, 42, { priority: 200 }), edge(22, 3, 43, { priority: 201 })];
    const options = { nodes, links };
    const pick42 = row(60, pick(42, false)), pick43 = row(30, pick(43, false));
    const alone = selected => make([selected], options).accountPortMapByRelay.get(id(3))[0].port;
    assert.equal(alone(pick42), alone(pick43), 'fixture genuinely collides');
    const ports = accountInbounds(cfg(make([pick43, pick42], options).profiles, 3));
    assert.deepEqual(ports.map(i => [i.tag, i.port]), [[tag(42), alone(pick42)], [tag(43), alone(pick42) + 1]]);
    assert.deepEqual(make([pick43, pick42], options), make([pick42, pick43], options));
    assert.throws(() => make([pick42], { ...options,
        occupiedPortsByNode: { [id(3)]: Array.from({ length: 768 }, (_, i) => 32000 + i) },
    }), { code: 'REBUILD_ACCOUNT_EXIT_PORT_EXHAUSTED' });
});

test('rejects duplicate IPs and explicit choices without a matching installed fallback', () => {
    assert.throws(() => make([row(30), row(30, pick(5))]), { code: 'REBUILD_INVALID_ACCOUNT_EXIT_ROWS' });
    assert.throws(() => make([row(30, pick(5))], { resolveAccountExit: undefined }), { code: 'REBUILD_ACCOUNT_EXIT_RESOLVER_REQUIRED' });
    assert.throws(() => make([row(30, pick(5))], { followRelayStates: [installed(4)] }),
        { code: 'REBUILD_ACCOUNT_EXIT_NOT_INSTALLED' });
});

test('a resolver cannot attach geo to a no-geo selection or disagree on the path to the same exit', () => {
    const withGeo = (graph, relayId, exit, options) => resolveAccountExit(graph, relayId, { ...exit, relayGeo: true }, options);
    assert.throws(() => make([row(30, pick(5, false))], { resolveAccountExit: withGeo }),
        { code: 'REBUILD_INVALID_ACCOUNT_EXIT_POLICY' });
    const conflicting = (graph, relayId, exit, options) => {
        if (exit.relayGeo) return resolveAccountExit(graph, relayId, exit, options);
        const defaultLink = graph.byLinkId.get(id(23));
        return { defaultLink, path: [defaultLink], geoLinks: [] };
    };
    assert.throws(() => make([row(30, pick(5)), row(31, pick(5, false))], {
        links: [...source.links, edge(23, 3, 5, { priority: 200 })], resolveAccountExit: conflicting,
    }), { code: 'REBUILD_ACCOUNT_EXIT_POLICY_CONFLICT' });
});
