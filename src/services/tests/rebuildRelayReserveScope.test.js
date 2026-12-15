'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { createHash } = require('node:crypto');
const { mongo: { BSON } } = require('mongoose');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { appliedLink } = require('../rebuildAppliedLink');
const { createAppliedLinkScopeSnapshot } = require('../rebuildShortLinkScope');
const { planRelayReserveScope, relayReserveOpening } = require('../rebuildRelayReserveScope');

const id = n => n.toString(16).padStart(24, '0');
const [portal, primary, reserve, gateway, neighbor, neighborExit, neighborPortal] = [1, 2, 3, 4, 5, 6, 7].map(id);
// The newly owned ID deliberately sorts before the anchor's snapshot key.
const [inbound, outbound, anchor, primaryExit, sibling, siblingExit] = [9, 10, 11, 12, 13, 14].map(id);
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const sha = config => digest(JSON.stringify(config));
const slot = ({ nodeId, profile }) => `${nodeId}:${profile}`;
const pins = profiles => profiles.map(({ nodeId, profile, config }) => ({ nodeId, profile, sha256: sha(config) }));
const config = (profiles, nodeId, profile) => profiles.find(row => row.nodeId === nodeId && row.profile === profile).config;
const refusal = { code: 'REBUILD_SHORT_LINK_SCOPE_UNPROVED' };

function fixture({ removing = false, legacyNull = false, installedBytes = false, withdrawnNeighbor = false, detachedProbe = false,
    dualNeighbor = false, sharedPortal = dualNeighbor, sharedGateway = false } = {}) {
    const card = (n, cascadeRole) => ({ _id: id(n), cascadeRole, type: 'xray', active: true,
        ip: `192.0.2.${n}`, port: 24000 + n, machineId: String(n).repeat(32), sshHostKeySha256: String(n).repeat(64),
        ...(dualNeighbor && { ipv6: `2001:db8::${n}` }),
        xray: { inboundTag: `subscriber-${n}`, transport: 'tcp', security: 'none', apiPort: 23000 + n } });
    const sharing = sharedPortal || sharedGateway;
    const nodes = [card(1, 'portal'), card(2, 'relay'), card(3, 'relay'), card(4, 'bridge')];
    if (sharing) nodes.push(card(5, 'relay'));
    if (sharing && !sharedGateway) nodes.push(card(6, 'bridge'));
    if (sharing && !sharedPortal) nodes.push(card(7, 'portal'));
    const marker = { nodeId: reserve, inboundLinkId: inbound, outboundLinkId: outbound };
    const edge = (_id, source, target, settings) => ({ _id, portalNode: source, bridgeNode: target, active: true,
        status: 'deployed', mode: 'reverse', tunnelTransport: 'tcp', tunnelProtocol: 'vless', tunnelEncryption: 'none',
        tunnelPort: 13000 + parseInt(_id, 16), tunnelUuid: `00000000-0000-4000-8000-${_id.slice(-12)}`, ...settings });
    const core = [edge(anchor, portal, primary, { priority: 10, ...(legacyNull && { rebuildAppliedRelayReserve: null }),
        ...(detachedProbe && { rebuildRelayPrimaryProbe: primaryExit }) }),
        edge(primaryExit, primary, gateway)];
    if (sharing) core.push(
        edge(sibling, sharedPortal ? portal : neighborPortal, neighbor, { geoRouting: { enabled: true, domains: ['domain:neighbor.invalid'] },
            ...(dualNeighbor && { dualStack: true }),
            ...(withdrawnNeighbor && { rebuildAppliedRelayReserve: null, rebuildRelayReserve: null }) }),
        edge(siblingExit, neighbor, sharedGateway ? gateway : neighborExit));
    const branch = [edge(inbound, portal, reserve, { priority: 20, rebuildRelayReserveFor: anchor }),
        edge(outbound, reserve, gateway, { rebuildRelayReserveFor: anchor })];
    const state = { node: neighbor, status: 'installed', desiredState: 'installed', routingMode: 'follow-relay',
        routingVersion: 1, tproxyPort: 39000, secretRevision: 1, routeGroup: null, activePathKey: null };
    const stock = { nodes, dialerVersions: new Map(), bridgesWithClientInbound: new Set(), followRelayStates: sharing ? [state] : [],
        usersByNode: {}, controlPlaneAddresses: nodes.map(node => node.ip) };
    const withBranch = rows => rows.map(row => row._id === anchor ? { ...row, rebuildRelayReserve: marker } : row).concat(branch);
    const before = composeRebuildProfiles({ ...stock, links: removing ? withBranch(core) : core });
    const afterLinks = removing ? core.map(row => row._id === anchor ? { ...row, rebuildRelayPrimaryProbe: primaryExit } : row) : withBranch(core);
    const after = composeRebuildProfiles({ ...stock, links: afterLinks });
    const snapshotNodes = removing ? nodes : nodes.filter(node => node._id !== reserve);
    const snapshotComposition = { ...stock, nodes: snapshotNodes, links: removing ? withBranch(core) : core };
    const rawNeighbor = installedBytes && config(before, neighbor, 'main');
    const installBase = installedBytes && config(composeRebuildProfiles({ ...snapshotComposition, followRelayStates: [] }), neighbor, 'main');
    const settled = snapshotComposition.links.map((row, index) => ({ ...row, rebuildApplied: appliedLink(row),
        rebuildAppliedMainSha256: sha(installedBytes && row.portalNode === neighbor ? installBase : config(before, row.portalNode, 'main')),
        rebuildApplyEpoch: String(index + 1).repeat(32),
        ...(removing && row._id === anchor && { rebuildAppliedRelayReserve: marker }) }));
    const observed = pins(before).filter(pin => removing || pin.nodeId !== reserve).map(pin =>
        installedBytes && slot(pin) === `${neighbor}:main` ? { ...pin, sha256: digest(JSON.stringify(rawNeighbor) + '\n') } : pin);
    const snapshot = createAppliedLinkScopeSnapshot({ nodes: snapshotNodes, links: settled, observed,
        composition: snapshotComposition, candidates: before.filter(row => removing || row.nodeId !== reserve) });
    const links = settled.map(row => {
        if (row._id !== anchor) return row;
        const draft = { ...row, status: 'pending', rebuildDesiredEdited: true };
        if (removing) delete draft.rebuildRelayReserve;
        else draft.rebuildRelayReserve = marker;
        return draft;
    });
    if (!removing) links.push(...branch.map(row => ({ ...row, status: 'pending', rebuildApplied: null })));
    const prepare = ({ rebuildApplied, ...row }) => {
        if (rebuildApplied === null) Object.defineProperty(row, 'rebuildApplied', { value: null });
        return row;
    };
    const composition = { ...stock, links: links.map(prepare) };
    const idlePins = removing ? undefined : pins(before).filter(pin => pin.nodeId === reserve)
        .map((pin, index) => ({ ...pin, generation: ['1', String(index + 10), '100'] }));
    return { linkId: anchor, nodes, links, composition, snapshot, idlePins, before, after };
}

function plan(input) {
    assert.equal(typeof planRelayReserveScope, 'function', 'the relay reserve planner must be exported');
    return planRelayReserveScope(input);
}

function check(input, expectedDirection, startupSlots) {
    const result = plan(input);
    assert.equal(result.direction, expectedDirection);
    assert.deepEqual(result.nodeIds, [portal, reserve, gateway]);
    assert.deepEqual(result.changedProfiles.map(slot), [`${portal}:main`, `${reserve}:main`, `${gateway}:bridge`]);
    assert.deepEqual(result.startup.map(slot), startupSlots);
    assert.deepEqual(result.rollback.map(slot), startupSlots.slice().reverse());
    assert.deepEqual(result.ownedLinkIds, [inbound, outbound]);
    assert.equal(result.snapshotId, input.snapshot._id);
    assert.match(result.binding, /^[a-f0-9]{64}$/);
    for (const pin of result.profiles) {
        const old = input.snapshot.profiles.find(row => slot(row) === slot(pin)) ?? input.idlePins?.find(row => slot(row) === slot(pin));
        assert.equal(pin.beforeSha256, old.sha256);
        const next = result.changedProfiles.some(row => slot(row) === slot(pin)) ? sha(config(input.after, pin.nodeId, pin.profile)) : old.sha256;
        assert.equal(pin.afterSha256, next);
    }
    const inverse = new Map(result.rollback.map(step => [slot(step), step]));
    for (const step of result.startup) {
        assert.equal(step.beforeSha256, inverse.get(slot(step)).afterSha256);
        assert.equal(step.afterSha256, inverse.get(slot(step)).beforeSha256);
        const { before, after } = result.changedProfileBytes(step.nodeId, step.profile);
        assert.equal(digest(before), step.beforeSha256);
        assert.equal(digest(after), step.afterSha256);
        after.fill(0);
        assert.equal(digest(result.changedProfileBytes(step.nodeId, step.profile).after), step.afterSha256);
    }
    assert.throws(() => result.changedProfileBytes(neighbor, 'main'), refusal);
    assert.ok(!Object.keys(result).includes('changedProfileBytes'));
    return result;
}

test('add composes the absent predecessor and proves both independent idle pins with legacy null or absence', () => {
    for (const legacyNull of [true, false]) {
        const input = fixture({ legacyNull });
        const result = check(input, 'add', [`${gateway}:bridge`, `${reserve}:main`, `${portal}:main`]);
        assert.equal(result.snapshotId, anchor);
        assert.deepEqual(result.idlePins, input.idlePins);
        assert.ok(Object.isFrozen(result.startup) && result.startup.every(Object.isFrozen));
        const snapshot = BSON.deserialize(BSON.serialize(input.snapshot));
        assert.equal(plan({ ...input, snapshot }).binding, result.binding);
        const changedGeneration = input.idlePins.map(pin => ({ ...pin, generation: [...pin.generation.slice(0, 2), '101'] }));
        assert.notEqual(plan({ ...input, idlePins: changedGeneration }).binding, result.binding);
    }
});

test('a cleared reserve marker does not admit an unrelated chain on the same MAIN', () => {
    const input = fixture({ withdrawnNeighbor: true, sharedPortal: true });
    assert.throws(() => plan(input), refusal);
});

test('refuses Add and Remove before writes when the portal controller owns an unrelated dual group', () => {
    for (const removing of [false, true]) {
        const input = fixture({ removing, dualNeighbor: true });
        const portalMain = config(removing ? input.after : input.before, portal, 'main');
        assert.ok(portalMain.routing.balancers.some(row => row.tag === `rebuild-path-group-${sibling}`));
        assert.throws(() => plan(input), refusal);
    }
});

test('refuses an independent reverse chain sharing a restarted MAIN or BRIDGE', () => {
    for (const removing of [false, true]) {
        for (const shared of [{ sharedPortal: true }, { sharedGateway: true }]) {
            const input = fixture({ removing, ...shared });
            assert.throws(() => relayReserveOpening(input), refusal);
            assert.throws(() => plan(input), refusal);
        }
    }
});

test('remove keeps the primary probe and produces the predecessor for reattaching the same reserve', () => {
    const add = fixture({ detachedProbe: true });
    const remove = fixture({ removing: true });
    assert.deepEqual(add.before, remove.after);
    assert.deepEqual(add.after, remove.before);
    const forward = plan(add);
    const inverse = check(remove, 'remove', [`${portal}:main`, `${reserve}:main`, `${gateway}:bridge`]);
    assert.deepEqual(inverse.startup, forward.rollback);
    assert.equal(inverse.primaryCarriers.find(row => row.direction === 'listener').healthPort,
        config(remove.after, portal, 'main').inbounds.find(row => row.tag === `rebuild-path-probe-${anchor}-primary`).port);
    assert.notEqual(inverse.binding, forward.binding);
    assert.equal(inverse.profiles.find(row => slot(row) === `${reserve}:bridge`).afterSha256, sha(config(add.before, reserve, 'bridge')));
});

test('an installed DIRECT neighbor sharing the selected portal is not admitted', () => {
    for (const removing of [false, true]) {
        const input = fixture({ removing, installedBytes: true, sharedPortal: true });
        const main = input.snapshot.profiles.find(row => slot(row) === `${neighbor}:main`);
        assert.ok(config(input.before, neighbor, 'main').inbounds.some(row => row.tag.startsWith('relay-l2tp-')));
        assert.equal(main.sha256, digest(JSON.stringify(config(input.before, neighbor, 'main')) + '\n'));
        assert.throws(() => plan(input), refusal);
    }
});

test('refuses missing or substituted old pins, missing idle generations, and an unproved remove receipt', () => {
    const drift = [
        input => { input.snapshot.profiles.pop(); },
        input => { input.snapshot.profiles.find(row => slot(row) === `${primary}:bridge`).sha256 = 'b'.repeat(64); },
        input => { input.idlePins = undefined; },
        input => { input.idlePins[0].sha256 = sha(config(input.after, reserve, 'main')); },
        input => { input.idlePins[1].generation = null; },
        input => { input.idlePins[1] = input.idlePins[0]; },
        input => { input.snapshot.links[0][4] = 'a'.repeat(64); },
    ];
    for (const change of drift) {
        const input = fixture();
        change(input);
        assert.throws(() => plan(input), refusal);
    }
    const remove = fixture({ removing: true });
    for (const rows of [remove.links, remove.composition.links]) delete rows[0].rebuildAppliedRelayReserve;
    assert.throws(() => plan(remove), refusal);
});

test('refuses unknown business drift, a default-route switch, and a second draft', () => {
    for (const change of [
        input => { input.links[0].unknown = { changed: true }; input.composition.links[0].unknown = { changed: true }; },
        input => { input.links[1].rebuildApplyEpoch = 'a'.repeat(32); },
        input => { input.links.find(row => row._id === primaryExit).rebuildDesiredEdited = true; },
        input => { input.nodes.find(row => row._id === reserve).machineId = input.nodes[0].machineId; },
        input => { input.links.find(row => row._id === inbound).priority = 0; input.composition.links.find(row => row._id === inbound).priority = 0; },
        input => { input.links.find(row => row._id === outbound).rebuildApplied = { stale: true }; },
        input => { input.links.find(row => row._id === outbound).rebuildRelayReserveFor = primaryExit; },
        input => { input.composition.links.pop(); },
    ]) {
        const input = fixture();
        change(input);
        assert.throws(() => plan(input), refusal);
    }
});

test('opening selects the actual old snapshot inventory in each direction', () => {
    for (const removing of [false, true]) {
        const input = fixture({ removing });
        const opening = relayReserveOpening(input);
        assert.equal(opening.reserveId, reserve);
        assert.equal(opening.needsIdlePins, !removing);
        assert.equal(opening.snapshotNodes.some(row => row._id === reserve), removing);
        assert.deepEqual(opening.snapshotLinks.map(row => row._id).sort(), input.snapshot.links.map(([key]) => key));
        assert.equal(opening.snapshotLinks.some(row => row._id === inbound), removing);
        assert.equal(opening.snapshotLinks.some(row => row._id === outbound), removing);
    }
});

test('refuses to change the reserve subscriber default when it has assigned clients', () => {
    const input = fixture();
    input.composition.usersByNode[reserve] = [{ userId: 'fixture-reserve-client', xrayUuid: '00000000-0000-4000-8000-000000000003' }];
    const detached = composeRebuildProfiles({ ...input.composition, links: relayReserveOpening(input).snapshotLinks });
    input.idlePins = pins(detached).filter(pin => pin.nodeId === reserve).map((pin, index) => ({
        ...pin, generation: input.idlePins[index].generation,
    }));
    delete input.before;
    delete input.after;
    assert.throws(() => plan(input), refusal);
});

test('refuses caller-provided target drift even in the authorized slots and rebinds a real wire change', () => {
    const input = fixture();
    const baseline = plan(input);
    config(input.after, portal, 'main').outbounds.unshift({ tag: 'unrelated', protocol: 'freedom' });
    assert.throws(() => plan(input), refusal);
    const edited = fixture();
    for (const rows of [edited.links, edited.composition.links]) rows.find(row => row._id === inbound).tunnelPort++;
    delete edited.after;
    assert.notEqual(plan(edited).binding, baseline.binding);
});
