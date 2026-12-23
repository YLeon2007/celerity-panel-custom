'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { mkdtempSync, readlinkSync, realpathSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const test = require('node:test');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/tests/helpers/rebuildComposerFixture');
const { composeSimpleForkReserveProfiles } = require('../rebuildSimpleForkReserveProfiles');
const { planPathController } = require('../rebuildPathController');
const { ingressTag, egressTag } = require('../rebuildPathProfiles');
const { createHash } = require('node:crypto');
const { appliedLink } = require('../rebuildAppliedLink');
const { createAppliedLinkScopeSnapshot } = require('../rebuildShortLinkScope');
const { planRelayReserveScope, relayReserveOpening } = require('../rebuildRelayReserveScope');

const id = n => n.toString(16).padStart(24, '0');
const [P, R1, R2, A, B, ANCHOR, PA, PB, RESERVE, RA, RB] = [1, 2, 3, 4, 5, 10, 11, 12, 13, 14, 15].map(id);
const inTag = id => ingressTag({ id, mode: 'reverse' });
const outTag = id => egressTag({ id, mode: 'reverse' });
const refusal = { code: 'REBUILD_SIMPLE_FORK_PROFILE_UNPROVED' };
const probeRefusal = { code: 'REBUILD_SIMPLE_FORK_PROBE_UNPROVED' };
const bytes = cfg => JSON.stringify(cfg);
const get = (rows, nodeId, profile = 'main') => rows.find(row => row.nodeId === nodeId && row.profile === profile).config;
const sha = value => createHash('sha256').update(value).digest('hex');
const absentController = { bootId: '12345678-1234-4321-abcd-123456789abc', generation: null,
    config: null, running: false, enabled: false, release: null };

function fixture() {
    const node = (n, cascadeRole) => ({ _id: id(n), cascadeRole, type: 'xray', active: true, ip: `127.0.0.${n}`,
        port: 18000 + n, xray: { inboundTag: `client-${n}`, apiPort: 19000 + n, security: 'none' } });
    const link = (_id, portalNode, bridgeNode, extra) => ({ _id, portalNode, bridgeNode, active: true, mode: 'reverse',
        tunnelPort: 17000 + Number.parseInt(_id, 16), tunnelUuid: `129a0000-0000-4000-8000-${_id.slice(-12)}`,
        tunnelSecurity: 'none', tunnelEncryption: 'none', tunnelTransport: 'tcp', priority: 10, ...extra });
    const nodes = [node(1, 'portal'), node(2, 'relay'), node(3, 'relay'), node(4, 'bridge'), node(5, 'bridge')];
    nodes[0].aclRules = ['reject(blocked.invalid)'];
    nodes[0].xray.extraInbounds = [{ port: 18100, inboundTag: 'portal-extra', security: 'none' }];
    const anchor = link(ANCHOR, P, R1, { returnDelaySec: 14 });
    const primaryA = link(PA, R1, A, { geoRouting: { enabled: true, domains: ['full:probe-a.fixture.invalid'], geoip: ['198.51.100.42/32'] } });
    const primaryB = link(PB, R1, B);
    const reserveLinks = [link(RB, R2, B), link(RESERVE, P, R2, { priority: 20 }),
        link(RA, R2, A, { priority: 20, geoRouting: structuredClone(primaryA.geoRouting) })];
    return { stock: { nodes, links: [primaryB, anchor, primaryA], usersByNode: { [P]: [
        { userId: 'fixture', xrayUuid: '129a0000-0000-4000-8000-111111111111' },
    ] } }, reserveLinks, probeTargets: {
        [A]: { host: 'probe-a.fixture.invalid' },
        [B]: { host: 'probe-b.fixture.invalid', address: '198.51.100.43' },
    } };
}

const [OWN_PORTAL, OWN_DEFAULT, OWN_GEO, OWN_IN, OWN_OUT, OWN_GEO_OUT] = [6, 7, 8, 20, 21, 22].map(id);
const pair = (rows, nodeId) => Object.fromEntries(['main', 'bridge'].map(profile =>
    [profile, Buffer.from(bytes(get(rows, nodeId, profile)))]));
function readback(images, nodeId = R2) {
    const observed = Object.entries(images).map(([profile, data], i) => ({ nodeId, profile, bytes: Buffer.from(data),
        generation: ['1', String(10 + i), '100'] }));
    const pins = observed.map(({ bytes, generation, ...slot }) => ({ ...slot, sha256: sha(bytes), generation: [...generation] }));
    return { pins, observed };
}

function busyFixture({ forkIp = true, ownIp = false, managed = true, ownV6 = false, reserveV6 = false, nodeId = R2 } = {}) {
    const input = fixture();
    const relay = input.stock.nodes.find(node => node._id === R2);
    relay._id = nodeId;
    input.stock.controlPlaneAddresses = ['panel.fixture.invalid', '192.0.2.7'];
    input.probeTargets[B].address = '198.51.100.43';
    const primaryGeo = input.stock.links.find(row => row._id === PA);
    if (!forkIp) delete primaryGeo.geoRouting.geoip;
    for (const row of input.reserveLinks) {
        if (row.bridgeNode === R2) row.bridgeNode = nodeId;
        if (row.portalNode === R2) row.portalNode = nodeId;
        if (row._id === RA) row.geoRouting = structuredClone(primaryGeo.geoRouting);
    }
    if (reserveV6) {
        relay.ipv6 = '2001:db8::3';
        primaryGeo.ipVersion = input.reserveLinks.find(row => row._id === RA).ipVersion = 6;
        input.stock.nodes.find(row => row._id === R1).ipv6 = '2001:db8::2';
    }
    if (ownV6) relay.ipv6 = '2001:db8::3';
    const card = (_id, cascadeRole, n) => ({ _id, cascadeRole, type: 'xray', active: true, ip: `127.0.0.${n}`,
        port: 18000 + n, xray: { inboundTag: `client-${n}`, apiPort: 19000 + n, security: 'none' } });
    const link = (_id, portalNode, bridgeNode, extra) => ({ ...input.stock.links.find(row => row._id === ANCHOR),
        _id, portalNode, bridgeNode, tunnelPort: 17000 + Number.parseInt(_id, 16),
        tunnelUuid: `129a0000-0000-4000-8000-${_id.slice(-12)}`, ...extra });
    const stock = { nodes: [card(OWN_PORTAL, 'portal', 6), relay, card(OWN_DEFAULT, 'bridge', 7), card(OWN_GEO, 'bridge', 8)],
        links: [link(OWN_IN, OWN_PORTAL, nodeId), link(OWN_OUT, nodeId, OWN_DEFAULT, ownV6 ? { ipVersion: 6 } : {}),
            link(OWN_GEO_OUT, nodeId, OWN_GEO, { geoRouting: { enabled: true, domains: ['full:own.fixture.invalid'],
                ...(ownIp && { geoip: ['198.51.100.44/32'] }) } })],
        followRelayStates: managed ? [{ node: nodeId, status: 'installed', desiredState: 'installed', routingMode: 'follow-relay',
            routingVersion: 1, secretRevision: 1, tproxyPort: 12456 }] : [],
        controlPlaneAddresses: input.stock.controlPlaneAddresses };
    const detached = pair(composeRebuildProfiles(stock), nodeId);
    input.busyReserve = { stock, detached, direction: 'add', ...readback(detached, nodeId) };
    return input;
}

test('busy R2 overlays only IPv4 fork artifacts, keeps its PPP egress, and proves the exact inverse', () => {
    for (const [forkIp, ownIp] of [[false, false], [true, false], [false, true], [true, true]]) {
        const input = busyFixture({ forkIp, ownIp });
        const add = composeSimpleForkReserveProfiles(input);
        const { busyReserve, ...idle } = input;
        const vacant = composeSimpleForkReserveProfiles(idle);
        assert.deepEqual(add.changes, vacant.changes);
        assert.deepEqual(add.probes, vacant.probes);
        assert.deepEqual(add.controllerConfigs, vacant.controllerConfigs);
        for (const side of ['previousProfiles', 'profiles']) {
            assert.deepEqual(add[side].filter(row => row.nodeId !== R2), vacant[side].filter(row => row.nodeId !== R2));
        }
        assert.deepEqual(pair(add.previousProfiles, R2), busyReserve.detached);
        const before = get(add.previousProfiles, R2), after = get(add.profiles, R2);
        assert.equal(after.routing.domainStrategy, forkIp || ownIp ? 'IPOnDemand' : 'IPIfNonMatch');
        assert.equal(before.routing.domainStrategy, ownIp ? 'IPOnDemand' : 'IPIfNonMatch');
        const classify = after.routing.rules.slice(before.routing.rules.length);
        assert.deepEqual(classify.map(row => row.inboundTag), classify.map(() => [inTag(RESERVE)]));
        assert.deepEqual(classify.map(row => row.outboundTag), [...Array(forkIp ? 2 : 1).fill(outTag(RA)), outTag(RB)]);
        assert.deepEqual(after.inbounds.slice(before.inbounds.length).map(row => row.listen), ['0.0.0.0', '0.0.0.0']);
        const ppp = config => config.routing.rules.filter(row => row.inboundTag.includes('relay-l2tp-' + R2) ||
            row.inboundTag.includes('rebuild-relay-ingress'));
        assert.ok(ppp(before).some(row => row.ip?.includes('geoip:private') && row.outboundTag === 'rebuild-l2tp-block'));
        assert.equal(ppp(before).find(row => row.ruleTag === 'rebuild-policy-default').outboundTag, outTag(OWN_OUT));
        assert.deepEqual(ppp(after), ppp(before));
        const retained = { ...after, inbounds: after.inbounds.slice(0, -2), outbounds: after.outbounds.slice(0, -1),
            routing: { ...after.routing, domainStrategy: before.routing.domainStrategy, rules: after.routing.rules.slice(0, before.routing.rules.length) } };
        assert.equal(bytes(retained), bytes(before));
        assert.ok(pair(add.profiles, R2).bridge.equals(busyReserve.detached.bridge));
        const remove = composeSimpleForkReserveProfiles({ ...input, busyReserve: { ...busyReserve, direction: 'remove',
            ...readback(pair(add.profiles, R2)) } });
        assert.deepEqual(remove, add);
    }
});

test('busy R2 refuses stale, foreign, ambiguous or noncanonical detached and attached evidence', () => {
    for (const [label, mutate] of Object.entries({
        missingPin: ({ busyReserve }) => { busyReserve.pins.pop(); },
        duplicateReadback: ({ busyReserve }) => { busyReserve.observed[1] = busyReserve.observed[0]; },
        foreignIdentity: ({ busyReserve }) => { busyReserve.observed[0].nodeId = R1; },
        wrongPin: ({ busyReserve }) => { busyReserve.pins[0].sha256 = '0'.repeat(64); },
        staleGeneration: ({ busyReserve }) => { busyReserve.observed[0].generation[1] = '11'; },
        noncanonicalBridge: ({ busyReserve }) => {
            const altered = { ...busyReserve.detached, bridge: Buffer.concat([busyReserve.detached.bridge, Buffer.from('\n')]) };
            Object.assign(busyReserve, { detached: altered, ...readback(altered) });
        },
        repinnedForeignMain: ({ busyReserve }) => {
            const main = JSON.parse(busyReserve.detached.main);
            main.routing.rules.find(row => row.ruleTag === 'rebuild-policy-default').outboundTag = 'block';
            const altered = { ...busyReserve.detached, main: Buffer.from(bytes(main)) };
            Object.assign(busyReserve, { detached: altered, ...readback(altered) });
        },
        detachedInsteadOfAttached: ({ busyReserve }) => { busyReserve.direction = 'remove'; },
    })) {
        const input = busyFixture();
        mutate(input);
        assert.throws(() => composeSimpleForkReserveProfiles(input), refusal, label);
    }
    const input = busyFixture();
    const add = composeSimpleForkReserveProfiles(input);
    const attached = pair(add.profiles, R2);
    const main = JSON.parse(attached.main);
    main.routing.rules.at(-1).inboundTag.push('rebuild-relay-ingress');
    input.busyReserve.direction = 'remove';
    Object.assign(input.busyReserve, readback({ ...attached, main: Buffer.from(bytes(main)) }));
    assert.throws(() => composeSimpleForkReserveProfiles(input), refusal, 'repinned attached ingress scope');
});

test('busy R2 refuses reused listener ports, link suffixes, overlapping graphs and IPv6 without rewriting them', () => {
    for (const [label, mutate] of Object.entries({
        ownListener: input => { input.reserveLinks.find(row => row._id === RA).tunnelPort = 17021; },
        pppListener: input => { input.reserveLinks.find(row => row._id === RA).tunnelPort = 12456; },
        ownReservation: input => { input.busyReserve.stock.occupiedPortsByNode = { [R2]: [17014] }; },
        suffix: input => { input.reserveLinks.find(row => row._id === RA)._id = `a${OWN_OUT.slice(1)}`; },
        overlap: input => {
            input.busyReserve.stock.nodes = input.busyReserve.stock.nodes.map(row => row._id === OWN_DEFAULT
                ? input.stock.nodes.find(node => node._id === A) : row);
            input.busyReserve.stock.links.find(row => row._id === OWN_OUT).bridgeNode = A;
        },
        cardDrift: input => {
            input.busyReserve.stock.nodes = input.busyReserve.stock.nodes.map(row => row._id === R2 ? { ...row, port: 17055 } : row);
        },
    })) {
        const input = busyFixture();
        mutate(input);
        assert.throws(() => composeSimpleForkReserveProfiles(input), refusal, label);
    }
    const input = busyFixture({ reserveV6: true });
    const { busyReserve, ...idle } = input;
    const vacant = composeSimpleForkReserveProfiles(idle);
    assert.equal(get(vacant.profiles, R2).inbounds.find(row => row.port === 17014).listen, '2001:db8::3');
    assert.throws(() => composeSimpleForkReserveProfiles(input), refusal, 'busy reserve fixed IPv6');
    assert.throws(() => composeSimpleForkReserveProfiles(busyFixture({ ownV6: true })), refusal, 'retained managed fixed IPv6');
    assert.throws(() => composeSimpleForkReserveProfiles(busyFixture({ managed: false })), refusal, 'no stock busy unmanaged writer');
    assert.equal(input.reserveLinks.find(row => row._id === RA).ipVersion, 6);
});

test('stock DIRECT receiver settles busy IPv4 pairs and exact inverses without writing VPN state', { timeout: 30000 }, t => {
    const fixtureNode = 'c'.repeat(24);
    for (const [forkIp, ownIp] of [[false, false], [true, false], [false, true]]) {
        const input = busyFixture({ forkIp, ownIp, nodeId: fixtureNode });
        const result = composeSimpleForkReserveProfiles(input);
        const strings = rows => Object.fromEntries(Object.entries(pair(rows, fixtureNode)).map(([key, data]) => [key, data.toString()]));
        const detached = strings(result.previousProfiles), exact = strings(result.profiles);
        const changed = mutate => {
            const main = JSON.parse(exact.main);
            mutate(main);
            return { ...exact, main: bytes(main) };
        };
        const simple = changed(main => { main.inbounds = main.inbounds.filter(row => !row.tag.startsWith('relay-l2tp-')); });
        const foreign = changed(main => {
            main.routing.rules.find(row => row.ruleTag === 'rebuild-policy-default').ruleTag = 'fixture-wrong-own-default';
        });
        const host = spawnSync('/usr/bin/python3', ['-B', join(__dirname, 'rebuildSimpleForkDirectHost.py')], {
            cwd: tmpdir(), env: { PATH: '/usr/bin:/usr/sbin', LC_ALL: 'C', TMPDIR: tmpdir() },
            timeout: 12000, encoding: 'utf8', input: bytes({ detached, exact, simple, foreign, ordinary: exact }),
        });
        assert.ifError(host.error);
        assert.equal(host.status, 0, host.stderr);
        assert.match(host.stdout, /^DIRECT: exact managed fork and ordinary inverses accepted/);
        t.diagnostic(`${forkIp}/${ownIp}: stock DIRECT dispatch/readback with modeled manager, Xray API and sockets`);
    }
});

test('stock scope binds Add and Remove to four changed slots while excluding R1', () => {
    const { stock, reserveLinks, probeTargets } = fixture();
    for (const [i, row] of stock.nodes.entries()) {
        row.machineId = String(i + 1).repeat(32);
        row.sshHostKeySha256 = String(i + 1).repeat(64);
    }
    const marker = { nodeId: R2, inboundLinkId: RESERVE, outboundLinkId: RB, geoOutboundLinkId: RA };
    const pins = rows => rows.map(({nodeId, profile, config}) => ({nodeId, profile,
        sha256:createHash('sha256').update(bytes(config)).digest('hex')}));
    const before = pins(composeRebuildProfiles(stock));
    const settle = (row, roster) => ({ ...row, rebuildApplied: appliedLink(row), status:'deployed',
        rebuildApplyEpoch: 'a'.repeat(32), rebuildAppliedMainSha256: roster.find(pin=>pin.nodeId===row.portalNode && pin.profile==='main').sha256 });
    const primary = stock.links.map(row => settle(row, before));
    const snapshotNodes = stock.nodes.filter(row=>row._id!==R2);
    const snapshot = createAppliedLinkScopeSnapshot({ nodes:snapshotNodes, links:primary, composition:stock,
        observed:before.filter(row=>row.nodeId!==R2) });
    const links = [...primary.map(row=>row._id===ANCHOR?{ ...row,rebuildRelayReserve:marker,status:'pending',rebuildDesiredEdited:true }:row),
        ...reserveLinks.map(row=>({ ...row,rebuildRelayReserveFor:ANCHOR,status:'pending',rebuildApplied:null }))];
    const prepared = raw => raw.map(({ rebuildApplied, ...row }) => {
        if (rebuildApplied===null) Object.defineProperty(row,'rebuildApplied',{value:null});
        return row;
    });
    const inventory = { nodes:stock.nodes, linkId:ANCHOR, links, snapshot, probeTargets,
        composition:{ ...stock,links:prepared(links) }, idlePins:before.filter(row=>row.nodeId===R2).map(row=>
            ({ ...row,generation:['1',row.profile==='main'?'10':'11','100'] })) };
    assert.equal(relayReserveOpening(inventory).roles.has(R1), false);
    const add = planRelayReserveScope(inventory);
    assert.deepEqual(add.startup.map(row=>row.nodeId),[R2,B,A,P]);
    assert.deepEqual(add.ownedLinkIds,[RESERVE,RB,RA]);
    assert.equal(add.replacementScope('gateway','add',A).gatewayId,A);
    assert.throws(()=>add.changedProfileBytes(R1,'main'));
    assert.ok(add.profiles.filter(row=>row.nodeId===R1).every(row=>row.beforeSha256===row.afterSha256));
    const after = add.profiles.map(({nodeId,profile,afterSha256:sha256})=>({nodeId,profile,sha256}));
    const attached = links.map(raw=>{
        if (raw.portalNode===R1) return raw;
        const {rebuildDesiredEdited,...row}=raw;
        return settle(row._id===ANCHOR?{...row,rebuildAppliedRelayReserve:marker}:row, after);
    });
    const applied = add.successorSnapshot(attached,after);
    assert.deepEqual(applied.simpleForkProbeTargets,probeTargets);
    const removing = attached.map(row=>{
        if (row._id!==ANCHOR) return row;
        const {rebuildRelayReserve,...copy}=row;
        return {...copy,status:'pending',rebuildDesiredEdited:true};
    });
    const remove = planRelayReserveScope({...inventory,links:removing,composition:{ ...stock,links:prepared(removing) },
        snapshot:applied,idlePins:undefined,probeTargets:undefined});
    assert.deepEqual(remove.startup.map(row=>row.nodeId),[P,A,B,R2]);
    assert.equal(remove.controller.prior.groups[0].paths[0].probePorts.length,2);
    for (const step of remove.startup) {
        const after = remove.changedProfileBytes(step.nodeId,step.profile).after;
        assert.ok(after.equals(add.changedProfileBytes(step.nodeId,step.profile).before));
    }
});

test('clones just the four changed stock slots and maps ordered Geo/default to reserve ingress', () => {
    const input = fixture();
    const before = composeRebuildProfiles(input.stock);
    const { previousProfiles, profiles, changes } = composeSimpleForkReserveProfiles(input);
    assert.deepEqual(previousProfiles, before);
    assert.deepEqual(changes, [
        { nodeId: P, profile: 'main' }, { nodeId: R2, profile: 'main' },
        { nodeId: A, profile: 'bridge' }, { nodeId: B, profile: 'bridge' },
    ]);
    for (const [nodeId, profile] of [[R1, 'main'], [R1, 'bridge'], [P, 'bridge'], [R2, 'bridge'], [A, 'main'], [B, 'main']]) {
        assert.equal(bytes(get(profiles, nodeId, profile)), bytes(get(before, nodeId, profile)));
    }
    const original = get(before, R1).routing;
    const r2 = get(profiles, R2);
    const oldR2 = get(before, R2);
    assert.equal(r2.routing.domainStrategy, original.domainStrategy);
    assert.deepEqual(r2.routing.rules.filter(r => r.inboundTag.includes(inTag(RESERVE))).map(({ ruleTag, ...rule }) => rule), [
        { type: 'field', inboundTag: [inTag(RESERVE)], outboundTag: outTag(RA), domain: ['full:probe-a.fixture.invalid'] },
        { type: 'field', inboundTag: [inTag(RESERVE)], outboundTag: outTag(RA), ip: ['198.51.100.42/32'] },
        { type: 'field', inboundTag: [inTag(RESERVE)], outboundTag: outTag(RB) },
    ]);
    assert.deepEqual(r2.routing.rules.slice(0, oldR2.routing.rules.length), oldR2.routing.rules);
    assert.equal(r2.routing.rules.find(r => r.ruleTag === 'rebuild-policy-default').outboundTag, 'block');
    for (const [node, edge] of [[A, RA], [B, RB]]) {
        const after = get(profiles, node, 'bridge'), prior = get(before, node, 'bridge');
        assert.deepEqual(after.routing.rules.slice(0, prior.routing.rules.length), prior.routing.rules);
        assert.deepEqual(after.routing.rules.slice(prior.routing.rules.length), [
            { type: 'field', ip: ['geoip:private'], inboundTag: [inTag(edge)], outboundTag: 'block' },
            { type: 'field', inboundTag: [inTag(edge)], outboundTag: 'freedom' },
        ]);
        assert.deepEqual(after.outbounds.filter(row => row.settings?.reverse?.tag !== inTag(edge)), prior.outbounds);
    }
});

test('exposes exactly one primary-first balancer and four isolated loopback probe sockets', () => {
    const { profiles, probes, controllerConfigs, previousProfiles } = composeSimpleForkReserveProfiles(fixture());
    const p = get(profiles, P), prior = get(previousProfiles, P);
    assert.equal(controllerConfigs.size, 1);
    const { groups, apiPort, version } = controllerConfigs.get(P);
    assert.equal(apiPort, 19001);
    assert.equal(version, 1);
    const [group] = groups;
    assert.equal(groups.length, 1);
    assert.equal(group.groupId, ANCHOR);
    assert.equal(group.returnDelaySec, 14);
    assert.deepEqual(group.probeHosts, ['probe-a.fixture.invalid', 'probe-b.fixture.invalid']);
    assert.deepEqual(planPathController(absentController, controllerConfigs.get(P)).config, controllerConfigs.get(P));
    assert.deepEqual(p.routing.balancers, [{ tag: group.balancerTag, selector: [outTag(ANCHOR)], strategy: { type: 'random' } }]);
    assert.deepEqual(group.paths.map(({ probePorts, ...row }) => row), [
        { pathId: 'primary', family: 4, tag: outTag(ANCHOR), priority: 0 },
        { pathId: 'reserve', family: 4, tag: outTag(RESERVE), priority: 1 },
    ]);
    assert.equal(new Set(group.paths.flatMap(row => row.probePorts)).size, 4);
    assert.equal(probes.length, 4);
    for (const path of group.paths) {
        const rows = probes.filter(row => row.pathId === path.pathId);
        assert.deepEqual(rows.map(row => row.gatewayId), [A, B]);
        assert.deepEqual(rows.map(row => row.probePort), path.probePorts);
        assert.deepEqual(rows.map(row => row.host), group.probeHosts);
        for (const { probePort, address, host } of rows) {
            const inbound = p.inbounds.find(row => row.port === probePort);
            assert.deepEqual(inbound, { tag: inbound.tag, listen: '127.0.0.1', port: probePort, protocol: 'dokodemo-door',
                settings: { address, port: 443, network: 'tcp' } });
            assert.equal(host, address === '198.51.100.43' ? 'probe-b.fixture.invalid' : 'probe-a.fixture.invalid');
            assert.deepEqual(p.routing.rules.filter(row => row.inboundTag.includes(inbound.tag)), [
                { type: 'field', ruleTag: inbound.tag, inboundTag: [inbound.tag], outboundTag: path.tag },
            ]);
        }
    }
    assert.deepEqual(p.routing.rules[0], prior.routing.rules[0]);
    assert.deepEqual(p.routing.rules.slice(5, -1), prior.routing.rules.slice(1, -1));
    assert.deepEqual(p.routing.rules.at(-1), { type: 'field', ruleTag: 'rebuild-policy-default',
        inboundTag: ['client-1', 'portal-extra'], balancerTag: group.balancerTag });
    assert.deepEqual(p.inbounds.slice(0, prior.inbounds.length), prior.inbounds);
});

test('the profile never allocates the stock health destination as a new probe listener', () => {
    const input = fixture();
    const anchor = input.stock.links.find(row => row._id === ANCHOR);
    anchor._id = '000000000000000000002478'; // First primary Geo candidate hashes to 25400.
    const { probes } = composeSimpleForkReserveProfiles(input);
    assert.equal(probes[0].probePort, 25401);
    assert.ok(probes.every(row => row.probePort !== 25400));
});

test('refuses to treat a successful HTTPS connection as evidence when untouched R1 may select another exit', () => {
    const wrong = fixture();
    wrong.probeTargets[B].address = '198.51.100.42'; // GeoIP wins ahead of B's default.
    assert.throws(() => composeSimpleForkReserveProfiles(wrong), probeRefusal);
    const unknown = fixture();
    delete unknown.probeTargets[B].address; // DNS could hit the first IP rule under IPOnDemand.
    assert.throws(() => composeSimpleForkReserveProfiles(unknown), probeRefusal);
    const wrongHost = fixture();
    wrongHost.probeTargets[A].host = 'not-a-match.fixture.invalid';
    assert.throws(() => composeSimpleForkReserveProfiles(wrongHost), probeRefusal);
    const malformed = fixture();
    malformed.probeTargets[A].host = 'https://probe-a.fixture.invalid';
    assert.throws(() => composeSimpleForkReserveProfiles(malformed), probeRefusal);
    const noGeo = fixture();
    delete noGeo.stock.links.find(row => row._id === PA).geoRouting;
    noGeo.stock.links.find(row => row._id === PA).priority = 11;
    assert.throws(() => composeSimpleForkReserveProfiles(noGeo), refusal);
});

test('leaves unsupported ownership, topology, and reservation to the caller without projecting a mixed profile', () => {
    const wrongOwner = fixture();
    wrongOwner.reserveLinks[0].portalNode = R1;
    assert.throws(() => composeSimpleForkReserveProfiles(wrongOwner), refusal);
    const account = fixture();
    account.stock.nodes.find(n => n._id === R2).xray.extraInbounds = [{ port: 18100, inboundTag: 'extra-r2', security: 'none' }];
    // Detached subscriber inbounds stay closed; an existing reserve-follow owner cannot be copied over.
    account.stock.followRelayStates = [{ node: R2 }];
    assert.throws(() => composeSimpleForkReserveProfiles(account), refusal);
    const reserved = fixture();
    reserved.stock.occupiedPortsByNode = { [P]: [reserved.reserveLinks.find(row => row._id === RESERVE).tunnelPort] };
    assert.throws(() => composeSimpleForkReserveProfiles(reserved), refusal);
});

test('projection is invariant to node/link/target order and does not mutate supplied inputs', () => {
    const input = fixture();
    const copy = structuredClone(input);
    const before = composeSimpleForkReserveProfiles(input);
    assert.deepEqual(input, copy);
    copy.stock.nodes.reverse();
    copy.stock.links.reverse();
    copy.reserveLinks.reverse();
    copy.probeTargets = { [B]: copy.probeTargets[B], [A]: copy.probeTargets[A] };
    assert.deepEqual(composeSimpleForkReserveProfiles(copy), before);
});

test('orders each pair by Geo/default even when the Geo gateway has the larger node ID', () => {
    const input = fixture();
    const [geo, other] = [PA, PB].map(id => input.stock.links.find(row => row._id === id));
    other.geoRouting = geo.geoRouting;
    delete geo.geoRouting;
    input.reserveLinks.find(row => row._id === RB).geoRouting = structuredClone(other.geoRouting);
    delete input.reserveLinks.find(row => row._id === RA).geoRouting;
    [input.probeTargets[A], input.probeTargets[B]] = [input.probeTargets[B], input.probeTargets[A]];
    const { probes, controllerConfigs } = composeSimpleForkReserveProfiles(input);
    const { paths, probeHosts } = controllerConfigs.get(P).groups[0];
    for (const { pathId, probePorts } of paths) {
        const pair = probes.filter(probe => probe.pathId === pathId);
        assert.deepEqual(pair.map(probe => probe.gatewayId), [B, A]);
        assert.deepEqual(pair.map(probe => probe.probePort), probePorts);
        assert.deepEqual(pair.map(probe => probe.host), probeHosts);
    }
});

test('retains the live-shaped PPP ingress and prepared wire descriptors', () => {
    const input = fixture();
    input.stock.controlPlaneAddresses = ['panel.fixture.invalid', '192.0.2.1'];
    input.stock.followRelayStates = [{ node: R1, routingMode: 'follow-relay', routingVersion: 1,
        status: 'installed', desiredState: 'installed', routeGroup: 'retained', secretRevision: 2, tproxyPort: 32120 }];
    for (const row of input.reserveLinks) {
        row.priority = 10; // May be tied in storage: only wire artifacts are rendered from these rows.
        row.tunnelEncryption = 'vless-enc';
        Object.defineProperty(row, '_rebuildVless', { value: { encryption: 'test-encryption', decryption: 'test-decryption' } });
    }
    const { profiles, previousProfiles } = composeSimpleForkReserveProfiles(input);
    assert.ok(get(previousProfiles, R1).inbounds.some(row => row.tag === 'relay-l2tp-retained'));
    assert.equal(bytes(get(profiles, R1)), bytes(get(previousProfiles, R1)));
    assert.equal(bytes(get(profiles, R1, 'bridge')), bytes(get(previousProfiles, R1, 'bridge')));
    assert.equal(get(profiles, A, 'bridge').outbounds.find(row => row.settings?.reverse?.tag === inTag(RA)).settings.encryption,
        'test-encryption');
    assert.ok(input.reserveLinks.every(row => row.priority === 10));
});

// Explicit opt-in: C3_FORK_STOCK_XRAY=/absolute/path/to/pinned/xray node --test <this file>
for (const [name, makeInput] of [
    ['the installed controller selects one stock override after any of the three primary connections fails', fixture],
    ['the same native failover and return works through busy R2 MAIN', () => busyFixture({ ownIp: true })],
]) test(name,
    { skip: !process.env.C3_FORK_STOCK_XRAY }, t => {
        const input = makeInput();
        input.stock.links.find(link => link._id === ANCHOR).returnDelaySec = 3;
        const { profiles, previousProfiles, controllerConfigs, probes } = composeSimpleForkReserveProfiles(input);
        const plan = planPathController(absentController, controllerConfigs.get(P));
        assert.equal(plan.action, 'install');
        const scratch = mkdtempSync(join(tmpdir(), 'c3-simple-fork-controller-'));
        t.after(() => rmSync(scratch, { recursive: true, force: true }));
        const native = spawnSync('bwrap', ['--unshare-user', '--unshare-net', '--unshare-pid', '--die-with-parent',
            '--uid', '0', '--gid', '0', '--cap-add', 'CAP_NET_ADMIN', '--cap-add', 'CAP_NET_BIND_SERVICE',
            '--cap-add', 'CAP_SETFCAP', '--dir', '/tmp', // Nested root UID mappings, no host writable mount except scratch.
            '--ro-bind', '/usr', '/usr', '--symlink', 'usr/bin', '/bin',
            '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64', '--dev', '/dev', '--proc', '/proc',
            '--ro-bind', '/etc/ssl/openssl.cnf', '/etc/ssl/openssl.cnf',
            '--bind', scratch, '/fixture', '--ro-bind', realpathSync(process.env.C3_FORK_STOCK_XRAY), '/xray',
            '--ro-bind', join(__dirname, '..', 'rebuildPathControllerRuntime.py'), '/controller.py',
            '--ro-bind', join(__dirname, 'rebuildPathControllerNative.py'), '/native.py',
            '--clearenv', '--setenv', 'PATH', '/usr/bin:/usr/sbin', '--setenv', 'LC_ALL', 'C', '--',
            '/usr/bin/python3', '-I', '-B', '-S', '/native.py', readlinkSync('/proc/self/ns/net')], {
            encoding: 'utf8', timeout: 90000,
            input: JSON.stringify({ controller: plan.config, profiles, previousProfiles, probes, ids: { P, R1, R2, A, B },
                primaryExitTags: [outTag(PA), outTag(PB)] }),
        });
        assert.ifError(native.error);
        assert.equal(native.status, 0, native.stdout + native.stderr);
        t.diagnostic(native.stdout.trim());
    });
