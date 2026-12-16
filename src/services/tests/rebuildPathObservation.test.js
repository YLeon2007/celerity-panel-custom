'use strict';

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const test = require('node:test');
const ejs = require('ejs');
const LinkModel = require('../../models/cascadeLinkModel');
const { pathGroupFor } = require('../rebuildPathGroup');
const { projectLinkHealth, createReverseObserver } = require('../rebuildReverseLinkHealth');
const pathStatus = require('../rebuildPathStatus');
const NodeSSH = require('../nodeSSH');
const sshPool = require('../sshPoolService');
const { createPathObservationSweep, pathObservationSubject } = require('../rebuildPathObservation');
const { linkSnapshotBytes } = require('../rebuildLinkSnapshot');
const linkState = require('../../../public/js/network-link-state');

test.after(() => sshPool.closeAll());

const id = n => n.toString(16).padStart(24, '0');
const source = id(31), gateway = id(32);
const row = (n, nodeId = source) => {
    const link = { _id: id(n), portalNode: nodeId, bridgeNode: gateway, active: true, status: 'deployed', mode: 'reverse',
        dualStack: true, rebuildApplyEpoch: 'a'.repeat(32), rebuildReverseObservation: { legacy: true } };
    link.rebuildAppliedPathGroup = { ...pathGroupFor(link), returnDelaySec: 10 };
    return link;
};
const paths = (v6, v4) => [{ pathId: 'v6', family: 6, ok: v6 }, { pathId: 'v4', family: 4, ok: v4 }];

test('projects only current controller evidence and keeps the observation private', () => {
    const link = row(1);
    const now = Date.now();
    const sample = { version: 1, generation: pathObservationSubject(link).generation, observedAt: new Date(now),
        controller: 'running', activePathId: 'v6', activeFamily: 6, paths: paths(true, false) };
    const projected = (fields = {}, business = {}) => projectLinkHealth({ ...link, ...business,
        rebuildPathObservation: { ...sample, ...fields } }, true, now);
    for (const [fields, expected, business] of [
        [{}, ['online', 'up', 6]],
        [{ activePathId: 'v4', activeFamily: 4, paths: paths(false, true) }, ['online', 'up', 4]],
        [{ activePathId: null, activeFamily: null, paths: paths(false, false) }, ['offline', 'down', undefined]],
        [{ paths: paths(false, true) }, ['deployed', 'unknown', undefined]],
        [{ paths: paths(false, null) }, ['deployed', 'unknown', undefined]],
        [{ paths: paths(false, false).slice(0, 1) }, ['deployed', 'unknown', undefined]],
        [{ observedAt: new Date(now - 89_999) }, ['online', 'up', 6]],
        [{ observedAt: new Date(now - 90_000) }, ['deployed', 'unknown', undefined]],
        [{ generation: '0'.repeat(64) }, ['deployed', 'unknown', undefined]],
        [{}, ['deployed', 'unknown', undefined], { rebuildApplyEpoch: 'b'.repeat(32) }],
        [{}, ['deployed', 'unknown', undefined], { rebuildAppliedPathGroup: { ...link.rebuildAppliedPathGroup, returnDelaySec: 17 } }],
        [{ controller: 'stopped' }, ['deployed', 'unknown', undefined]],
        [{}, ['online', 'up', 6], { dualStack: false }],
        [{}, ['pending', 'unknown', undefined], { rebuildApplied: null, rebuildAppliedPathGroup: undefined }],
    ]) {
        const dto = projected(fields, business);
        assert.deepEqual([dto.status, dto.tunnelState, dto.activeFamily], expected);
        assert.equal(dto.latencyMs, null);
        assert.ok(!Object.hasOwn(dto, 'rebuildPathObservation') && !Object.hasOwn(dto, 'rebuildReverseObservation'));
    }
    assert.deepEqual(linkSnapshotBytes(link), linkSnapshotBytes({ ...link, rebuildPathObservation: sample }));
    const detached = projectLinkHealth({ ...link, rebuildAppliedPathGroup: undefined, dualStack: false, rebuildPathObservation: sample }, true, now);
    assert.equal(detached.status, 'deployed');
    assert.ok(!Object.hasOwn(detached, 'rebuildPathObservation'));
});

test('the link list keeps an applied dual link applied when both channels fail', async () => {
    const { readLinkSnapshot } = require('../../routes/cascadeLinks');
    const link = { ...row(1), rebuildApplied: { mode: 'reverse' } };
    link.rebuildPathObservation = { version: 1, generation: pathObservationSubject(link).generation,
        observedAt: new Date(), controller: 'running', activePathId: null, activeFamily: null, paths: paths(false, false) };
    const query = { select() { return this; }, populate() { return this; }, sort() { return this; }, async lean() { return [link]; } };
    const { links: [dto] } = await readLinkSnapshot({ Link: { find: () => query }, rebuild: true,
        revisions: { revision: 1, deployedRevision: 1 } });
    assert.equal(dto.status, 'offline');
    assert.equal(dto.applicationState, 'applied');
    assert.equal(dto.tunnelState, 'disconnected');
    assert.ok(Number.isSafeInteger(dto.observationExpiresAt));
    assert.ok(!Object.hasOwn(dto, 'rebuildPathObservation'));
});

test('reverse sweep shares one pinned controller session per source and publishes only fenced path observations', async t => {
    const docs = [row(1), row(2), row(3, id(33)), row(4), row(5)];
    docs[4].rebuildAppliedPathGroup = undefined;
    const now = new Date(Date.now() - 500);
    const card = nodeId => ({ _id: nodeId, active: true, type: 'xray', cascadeRole: 'relay', ip: '192.0.2.2',
        ssh: { hostKeySha256: '1'.repeat(64), machineId: '2'.repeat(32), username: 'synthetic', password: 'synthetic' } });
    const calls = [], writes = [];
    const asyncQuery = get => ({ select() { return this; }, setOptions() { return this; }, lean: async () => get() });
    const Node = { findById(nodeId) { return asyncQuery(() => card(nodeId)); } };
    const Link = { validate: LinkModel.validate.bind(LinkModel), find() {
        return { sort() { return this; }, select() { return this; }, limit() { return this; },
            maxTimeMS() { return this; }, async lean() { return []; } };
    }, collection: {
        find(filter, options) {
            assert.ok(filter['rebuildAppliedPathGroup.version'] === 1);
            assert.equal(options.projection.rebuildReverseObservation, undefined);
            return { toArray: async () => docs };
        },
        async updateOne(filter, update) {
            assert.deepEqual(Object.keys(update.$set), ['rebuildPathObservation']);
            const { _id, rebuildApplyEpoch, rebuildAppliedPathGroup } = filter;
            assert.equal(rebuildApplyEpoch, 'a'.repeat(32));
            assert.deepEqual(rebuildAppliedPathGroup, docs.find(doc => doc._id === _id).rebuildAppliedPathGroup);
            assert.ok(filter.$or.some(part => part['rebuildPathObservation.observedAt']?.$lt instanceof Date));
            writes.push([_id, update.$set.rebuildPathObservation]);
        },
    } };
    t.mock.method(NodeSSH.prototype, 'connectDirectOnce', async function(timeout, allow) {
        assert.equal(this.usePool, false);
        assert.equal(timeout, 2500);
        assert.equal(await allow(), true);
        const node = this.node;
        const exec = async (command, options, verify) => {
            assert.match(command, /^exec \/usr\/bin\/timeout -k 2s 4s /);
            assert.ok(options.timeout > 0 && options.timeout <= 6000);
            assert.ok(await verify());
            const frame = JSON.parse(options.stdin);
            const { groupId } = frame;
            assert.deepEqual(frame, { op: 'observe-status', groupId, machineId: '2'.repeat(32) });
            calls.push(['status', groupId]);
            if (groupId === id(3)) throw new Error('private transport error');
            const controller = groupId === id(2) ? 'stopped' : groupId === id(4) ? 'unknown' : 'running';
            const sampled = controller === 'running';
            const status = { controller, lastSwitchAt: null,
                observedAt: sampled ? now.toISOString() : null, activeFamily: sampled ? 4 : null,
                paths: [{ family: 6, ok: sampled ? false : null }, { family: 4, ok: sampled ? true : null }] };
            return { code: 0, stderr: '', stdout: JSON.stringify({ groupId, status }) + '\n' };
        };
        exec.dispose = async () => { calls.push(['close', node._id]); };
        return exec;
    });
    const sweepPaths = createPathObservationSweep({ Link, withIdleSource: (_node, read) => read(() => true),
        readSource: (nodeId, subjects, allowed) => pathStatus.readPathSource({ Node, sourceNodeId: nodeId, subjects, allowed }) });
    const observer = createReverseObserver({ Link, Node, sweepPaths, request() { assert.fail('single-family probe'); } });
    await observer.sweep();
    assert.deepEqual(calls.filter(([name]) => name === 'close').map(([, key]) => key).sort(), [source, id(33)]);
    assert.deepEqual(calls.filter(([name]) => name === 'status').map(([, key]) => key).sort(), [id(1), id(2), id(3), id(4)]);
    assert.equal(calls.filter(([name]) => name === 'close').length, 2);
    assert.deepEqual(writes.map(([key]) => key), [id(1), id(2), id(4)]);
    assert.deepEqual(writes[0][1], { version: 1, generation: pathObservationSubject(docs[0]).generation,
        observedAt: now, controller: 'running', activePathId: 'v4', activeFamily: 4, paths: paths(false, true) });
    assert.equal(writes[1][1].controller, 'stopped');
    assert.equal(writes[1][1].activeFamily, null);
    assert.equal(writes[2][1].controller, 'unknown');
    assert.equal(projectLinkHealth({ ...docs[3], rebuildPathObservation: writes[2][1] }, true).status, 'deployed');
});

test('the link table and map show the localized active family until the observation expires', () => {
    const filename = resolve(__dirname, '../../../views/partials/node-form/management.ejs');
    const template = readFileSync(filename, 'utf8');
    const start = template.indexOf('<% cascadeLinks.forEach(link => {');
    const end = template.indexOf('<% }); %>', start) + '<% }); %>'.length;
    assert.ok(start >= 0 && end > start);
    const now = Date.now();
    for (const [lang, prefix] of [['en', 'Online'], ['ru', 'В сети'], ['zh-CN', '在线']]) {
        const labels = require(`../../locales/${lang}.json`).network;
        const t = key => key.split('.').slice(1).reduce((data, part) => data?.[part], labels) ?? key;
        for (const family of [4, 6]) {
            const link = { name: 'dual', status: 'online', tunnelState: 'up', activeFamily: family,
                observationExpiresAt: now + 75_000, tunnelPort: 25001 };
            const expected = `${prefix} · IPv${family}`;
            const html = ejs.render(template.slice(start, end), { cascadeLinks: [link], locals: { c3Rebuild: true }, t });
            assert.ok(html.includes(`>${expected}</span>`));
            const key = linkState.pathOnlineKey(link, now);
            assert.equal(labels[key], expected);
            assert.equal(linkState.describe(link, { ...labels.linkState, [key]: labels[key] }, null, null, { now }).text, expected);
            assert.equal(linkState.pathOnlineKey(link, link.observationExpiresAt), undefined);
        }
    }
    assert.equal(linkState.pathOnlineKey({ status: 'online', observationExpiresAt: now + 500 }, now), undefined);
});
