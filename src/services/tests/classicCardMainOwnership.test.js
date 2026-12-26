'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const sift = require('sift').default;
const { fixture, withEnv, node, link, MAIN, BRIDGE } = require('./cascadeLegacyWriterFixture');
const { buildL2tpXrayFragment } = require('../../modules/relay-l2tp/services/l2tpXrayFragmentProvider');
const { applyClassicL2tpPathIngress, finishClassicConfigRouting } = require('../classicL2tpConfigComposition');

const copy = structuredClone;
const extra = { id: 'extra', inboundTag: 'extra-in', port: 8443, transport: 'tcp', security: 'none' };
const proxy = { name: 'px', type: 'socks5', addr: '192.0.2.100:1080', username: 'test-user', password: 'test-pass' };
const legacyRule = { type: 'field', domain: ['full:manual.invalid'], outboundTag: 'direct' };
const isCatchAll = rule => rule.ruleTag === 'acl-catch-all';
const cardRules = (f, n) => JSON.parse(f.generator.generateXrayConfigWithApi(n, f.users)).routing.rules.slice(1);

function storage(events, fault) {
    const docs = new Map(), read = (filter, options) => {
        assert.equal(options.readConcern.level, 'majority');
        assert.equal(options.readPreference, 'primary');
        events.push('read');
        fault?.('read');
        return copy(docs.get(filter._id) ?? null);
    };
    function save(doc, options, ack) {
        assert.equal(options.writeConcern.w, 'majority');
        events.push('save');
        docs.set(doc._id, copy(doc));
        return fault?.('save') ?? { acknowledged: true, ...ack };
    }
    return { docs, async findOne(filter, options) { return read(filter, options); },
        async insertOne(doc, options) {
            assert.equal(docs.has(doc._id), false);
            return save(doc, options, { insertedId: doc._id });
        },
        async replaceOne(filter, doc, options) {
            if (!sift(filter)(docs.get(filter._id))) return { acknowledged: true, matchedCount: 0 };
            return save(doc, options, { matchedCount: 1, modifiedCount: 1 });
        } };
}

function rig(options = {}) {
    const events = [], cardStore = storage(events, options.storeFault);
    const f = fixture({ links: [], ...options, cardStore, onUpload(effect) {
        if (effect.file === MAIN) events.push('upload');
        return options.onUpload?.(effect);
    } });
    const target = f.nodes[0], key = f.key(target._id, MAIN);
    return { f, target, cardStore, events, main: () => JSON.parse(f.files.get(key)), put(config) {
        f.files.set(key, JSON.stringify(config));
    }, sync: () => f.sync.updateXrayNodeConfig(target), cascade: opts => f.cascade._deployPortalConfig(target, opts) };
}

for (const writer of ['sync', 'cascade']) {
    test(`${writer} removes only published card rows, removes extra clients and refreshes the surviving inbound`, async () => withEnv({}, async () => {
        const r = rig(), { f, target } = r;
        target.xray.extraInbounds = [extra];
        target.outbounds = [proxy];
        target.aclRules = ['px(all)', 'reject(old.invalid)'];
        const card = cardRules(f, target);
        assert.equal(await r[writer](), true);
        const seeded = r.main();
        assert.equal(seeded.inbounds.find(row => row.tag === extra.inboundTag).settings.clients.length, 1);
        const foreign = { ...copy(seeded.inbounds.find(row => row.tag === extra.inboundTag)), tag: 'foreign', port: 8444 };
        seeded.inbounds.push(foreign);
        seeded.outbounds.push({ tag: 'foreign-proxy', protocol: 'http', settings: { servers: [{ address: '192.0.2.101', port: 8080 }] } });
        seeded.routing.rules.unshift(legacyRule);
        r.put(seeded);
        f.files.set(f.key(target._id, BRIDGE), 'other profile bytes');
        f.users[0].xrayUuid = '22222222-2222-4222-8222-222222222222';
        target.xray.extraInbounds = [];
        target.outbounds = [];
        target.aclRules = [];
        assert.equal(await r[writer](), true);
        const after = r.main();
        assert.equal(after.inbounds.some(row => row.port === 8443), false, 'revoked card listener and its clients remain');
        assert.equal(after.outbounds.some(row => row.tag === proxy.name), false);
        for (const rule of card) assert.ok(!after.routing.rules.some(row => JSON.stringify(row) === JSON.stringify(rule)));
        assert.deepEqual(after.inbounds.find(row => row.tag === foreign.tag), foreign);
        assert.equal(after.inbounds.find(row => row.tag === 'clients').settings.clients[0].id, f.users[0].xrayUuid);
        assert.deepEqual(after.outbounds.find(row => row.tag === 'foreign-proxy'), seeded.outbounds.at(-1));
        assert.deepEqual(after.routing.rules[0], legacyRule);
        assert.equal(f.files.get(f.key(target._id, BRIDGE)), 'other profile bytes');
        assert.doesNotMatch(JSON.stringify([...r.cardStore.docs.values()]), /test-user|test-pass|old\.invalid|preserved-user|11111111/);
    }));
}

test('first Sync drops only the marked legacy catch-all, then emits the entire ordered card ACL below the guard', async () => withEnv({}, async () => {
    const warnings = [], r = rig({ onWarn: message => warnings.push(message) });
    const { f, target } = r;
    const seeded = r.main();
    const legacyOther = { type: 'field', domain: ['full:unknown.invalid'], outboundTag: 'block' };
    seeded.routing.rules.push(legacyOther, { type: 'field', inboundTag: ['clients'], outboundTag: 'direct', ruleTag: 'acl-catch-all' });
    r.put(seeded);
    target.aclRules = ['reject(all)', 'direct(example.org)', 'direct(example.org)'];
    const expected = cardRules(f, target);
    assert.equal(await r.sync(), true);
    const { rules } = r.main().routing;
    assert.deepEqual(rules.filter(isCatchAll), [expected[0]], 'stale legacy catch-all still shadows the card');
    const start = rules.findIndex(isCatchAll);
    assert.deepEqual(rules.slice(start, start + expected.length), expected, 'ACL must be one ordered block including duplicates');
    assert.ok(rules.findIndex(row => row.ip?.includes('geoip:private')) < start);
    assert.ok(rules.findIndex(row => row.domain?.includes('full:unknown.invalid')) < start);
    assert.ok(warnings.length);
    target.aclRules = ['direct(all)'];
    assert.equal(await r.sync(), true);
    assert.deepEqual(r.main().routing.rules.at(-1), cardRules(f, target)[0]);
    assert.ok(!r.main().routing.rules.some(row => row.domain?.includes('full:example.org')));
}));

test('storage read or unacknowledged pre-save uses stock MAIN; uncertain upload does not narrow the prepared union', async () => withEnv({}, async () => {
    let fault, loseUpload;
    const r = rig({ storeFault(step) {
        if (fault === step && step === 'read') throw new Error('fixture read failure');
        if (fault === step && step === 'save') return { acknowledged: false };
    }, onUpload() { if (loseUpload) throw new Error('fixture lost CLOSE'); } });
    const { target } = r;
    target.xray.extraInbounds = [extra];
    assert.equal(await r.sync(), true);
    const doc = () => JSON.stringify([...r.cardStore.docs.values()]);
    assert.deepEqual(r.events, ['read', 'save', 'read', 'upload', 'save', 'read']);
    const previous = doc();
    target.xray.extraInbounds = [];
    fault = 'read';
    assert.equal(await r.sync(), true);
    assert.equal(doc(), previous);
    assert.ok(r.main().inbounds.some(row => row.port === 8443));
    fault = 'save';
    assert.equal(await r.sync(), true);
    assert.ok(r.main().inbounds.some(row => row.port === 8443));
    fault = undefined;
    const start = r.events.length;
    target.outbounds = [proxy];
    loseUpload = true;
    assert.equal(await r.sync(), false);
    assert.deepEqual(r.events.slice(start), ['read', 'save', 'read', 'upload']);
    assert.notEqual(doc(), previous);
    const prepared = [...r.cardStore.docs.values()][0];
    assert.equal(prepared.roster.inbounds.length, 1, 'pending union retains the old listener');
    assert.equal(prepared.roster.outbounds.length, 1, 'pending union also covers the new proxy');
    assert.ok(!r.main().inbounds.some(row => row.port === 8443));
}));

test('Setup publisher replaces legacy residue atomically; short stdin does not change MAIN', t => {
    const { writeConfigCommand } = require('../xraySetupRuntime');
    const { f, target } = rig();
    target.xray.extraInbounds = [extra];
    target.outbounds = [proxy];
    target.aclRules = ['px(all)', 'reject(old.invalid)'];
    const legacy = f.generator.generateXrayConfigWithApi(target, f.users);
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'classic-card-setup-'));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    fs.chmodSync(root, 0o750);
    // Real stock shell, relocated to a disposable directory. Namespace root
    // exercises the actual owner check; a plain non-root unit run models UID.
    const configPath = path.join(root, 'config.json');
    fs.writeFileSync(configPath, legacy, { mode: 0o640 });
    const oldInode = fs.statSync(configPath).ino;
    target.xray.extraInbounds = [];
    target.outbounds = [];
    target.aclRules = [];
    const clean = f.generator.generateXrayConfigWithApi(target, f.users);
    const publish = writeConfigCommand(process.getgid(), Buffer.byteLength(clean)).replaceAll('/usr/local/etc/xray', root);
    let execPath = '/usr/bin:/bin';
    if (process.getuid() !== 0) {
        fs.writeFileSync(path.join(root, 'stat'), '#!/bin/sh\nif [ "$2" = "%u:%a" ]; then exec /usr/bin/stat -c "0:%a" -- "$4"; fi\nexec /usr/bin/stat "$@"\n', { mode: 0o700 });
        execPath = `${root}:${execPath}`;
    }
    const exec = input => spawnSync('/bin/bash', ['-c', publish], { input, env: { PATH: execPath } }).status;
    assert.equal(exec(clean.slice(0, -1)), 35);
    assert.equal(fs.readFileSync(configPath, 'utf8'), legacy);
    assert.equal(fs.statSync(configPath).ino, oldInode);
    assert.equal(exec(clean), 0);
    assert.equal(fs.readFileSync(configPath, 'utf8'), clean);
    assert.notEqual(fs.statSync(configPath).ino, oldInode);
    const after = JSON.parse(clean);
    assert.deepEqual(after.inbounds.map(row => row.tag), ['API_INBOUND', 'clients']);
    assert.deepEqual(after.outbounds.map(row => row.tag), ['direct', 'block']);
    assert.equal(after.routing.rules.length, 1);
    assert.equal(after.inbounds[1].settings.clients[0].id, f.users[0].xrayUuid);
});

test('Sync removes only card ACL/outbound beside exact forward, reverse, PPP and non-panel routes', async () => withEnv({}, async () => {
    const nodes = [node(1, 'relay'), node(2, 'bridge'), node(3, 'bridge')];
    const links = [link(20, nodes[0], nodes[1], { mode: 'forward' }), link(21, nodes[0], nodes[2])];
    const r = rig({ nodes, links, installedL2tp: true }), { f, target } = r;
    const forward = { ...links[0], bridgeNode: nodes[1] }, reverse = { ...links[1], bridgeNode: nodes[2] };
    const fragment = buildL2tpXrayFragment({ plan: { relay: { controlPlaneIps: [target.ip] }, group: { id: 'modeled-group' },
        paths: [{ pathKey: 'main', healthy: true, outboundTag: 'cascade-main' }], selectedPathKey: 'main' },
    tags: { inbound: 'relay-l2tp-modeled', blockOutbound: 'block' }, tproxyPort: 12345 });
    const initial = JSON.parse(f.generator.generateXrayConfigWithApi(target, f.users, { fragments: [fragment] }));
    f.generator.applyReversePortal(initial, [reverse], ['clients']);
    f.generator.applyForwardChain(initial, [forward], ['clients']);
    applyClassicL2tpPathIngress(initial, { nodeId: target._id, mode: 'forward', links: [forward],
        groups: [{ _id: 'modeled-group', mode: 'forward', paths: [{ pathKey: 'main', linkIds: [forward._id], enabled: true }] }] });
    initial.routing.rules.unshift(legacyRule);
    finishClassicConfigRouting(initial);
    r.put(initial);
    target.outbounds = [proxy]; target.aclRules = ['px(all)', 'reject(old.invalid)'];
    assert.equal(await r.sync(), true);
    const before = r.main(), card = cardRules(f, target);
    target.outbounds = []; target.aclRules = [];
    assert.equal(await r.sync(), true);
    const after = r.main();
    assert.deepEqual(after.inbounds, before.inbounds);
    assert.deepEqual(after.outbounds, before.outbounds.filter(row => row.tag !== proxy.name));
    assert.deepEqual(after.reverse, before.reverse);
    assert.deepEqual(after.routing.rules, before.routing.rules.filter(rule =>
        !card.some(row => JSON.stringify(row) === JSON.stringify(rule))));
    const ppp = after.routing.rules.filter(row => row.inboundTag?.includes('relay-l2tp-modeled'));
    assert.equal(ppp[0].outboundTag, 'block');
    assert.ok(ppp.some(row => row.outboundTag === 'cascade-main'));
    const first = rules => rules.find(row => row.inboundTag?.includes('clients') && !row.domain && !row.ip);
    assert.deepEqual(first(after.routing.rules), first(before.routing.rules));
    assert.match(first(before.routing.rules).outboundTag, /^(fwd-|portal-)/);
}));

test('Sync keeps materially edited and referenced rows, but never claims an equal legacy ACL', async () => withEnv({}, async () => {
    const r = rig(), { target } = r;
    let before = r.main();
    before.routing.rules.unshift(legacyRule);
    r.put(before);
    target.outbounds = [proxy]; target.xray.extraInbounds = [extra]; target.aclRules = ['direct(manual.invalid)'];
    assert.equal(await r.sync(), true);
    before = r.main();
    const changed = before.inbounds.find(row => row.tag === extra.inboundTag);
    changed.port = 9443;
    const ref = { type: 'field', domain: ['full:uses-px.invalid'], outboundTag: proxy.name };
    before.routing.rules.unshift(ref);
    r.put(before);
    target.outbounds = []; target.xray.extraInbounds = []; target.aclRules = [];
    assert.equal(await r.sync(), true);
    assert.ok(r.main().outbounds.some(row => row.tag === proxy.name));
    assert.deepEqual(r.main().inbounds.find(row => row.tag === extra.inboundTag), changed);
    before = r.main();
    before.routing.rules.shift(); r.put(before);
    assert.equal(await r.sync(), true);
    assert.ok(!r.main().outbounds.some(row => row.tag === proxy.name));
    assert.ok(r.main().routing.rules.some(row => row.domain?.includes('full:manual.invalid')));
}));

test('with Classic admission dormant, Cascade cannot read or publish over a pending Sync WRITE+CLOSE', async () => withEnv({ L2TP_EXECUTION_ENABLED: 'false' }, async () => {
    let enter, release;
    const started = new Promise(resolve => { enter = resolve; });
    const gate = new Promise(resolve => { release = resolve; });
    let uploads = 0;
    const r = rig({ onUpload: async () => { if (++uploads === 1) { enter(); await gate; } } });
    const { f, target } = r;
    target.xray.extraInbounds = [extra];
    const first = r.sync();
    await started;
    target.xray.extraInbounds = [];
    const marker = f.events.length;
    const second = r.cascade();
    try {
        await new Promise(resolve => setImmediate(resolve));
        assert.deepEqual(f.events.slice(marker), []);
        assert.equal(r.events.at(-1), 'upload', 'the pending ACK has not narrowed the union');
    } finally { release(); await Promise.all([first, second]); }
    assert.deepEqual(await Promise.all([first, second]), [true, true]);
    assert.ok(!r.main().inbounds.some(row => row.port === 8443));
    assert.equal(f.events.filter(row => row.kind === 'exec' && row.command.includes(`cat ${MAIN}`)).length, 2);
    assert.equal(f.events.filter(row => row.kind === 'connect').length, 4, 'unchanged stock SSH lifecycle');
    assert.equal(f.events.filter(row => row.kind === 'acquire').length, 0);
}));

test('post-ACK metadata failure does not send a second MAIN or cause a restart retry; roster-only never touches ownership', async () => withEnv({}, async () => {
    let saves = 0;
    const r = rig({ storeFault(step) {
        if (step === 'save' && ++saves === 2) throw new Error('fixture lost post-ACK metadata reply');
    } });
    const { f, target } = r;
    target.outbounds = [proxy];
    assert.equal(await r.sync(), true);
    assert.equal(r.events.filter(event => event === 'upload').length, 1);
    assert.equal(f.events.filter(row => row.kind === 'exec' && row.command.includes('systemctl restart xray')).length, 1);
    target.xray.agentToken = 'fixture';
    f.sync._topologyManagesNode = async () => true;
    f.sync._agentRequest = async (_node, method, route) => assert.deepEqual([method, route], ['POST', '/sync']);
    const marker = r.events.length;
    assert.equal(await r.sync(), true);
    assert.equal(r.events.length, marker);
}));

test('first Sync remains a legacy bootstrap if its prewrite committed but its ACK was lost', async () => withEnv({}, async () => {
    let lose = true;
    const r = rig({ storeFault: step => step === 'save' && lose ? { acknowledged: false } : undefined });
    const seeded = r.main();
    seeded.routing.rules.push(legacyRule, { type: 'field', inboundTag: ['clients'], outboundTag: 'block', ruleTag: 'acl-catch-all' });
    r.put(seeded);
    assert.equal(await r.sync(), true);
    assert.ok(r.main().routing.rules.some(isCatchAll));
    lose = false;
    assert.equal(await r.sync(), true);
    assert.ok(!r.main().routing.rules.some(isCatchAll));
    assert.ok(r.main().routing.rules.some(rule => rule.domain?.includes('full:manual.invalid')));
}));

test('card replacement does not reorder manual priority around the published ACL', async () => withEnv({}, async () => {
    const r = rig(), { f, target } = r;
    target.aclRules = ['reject(all)', 'direct(a.invalid)'];
    assert.equal(await r.sync(), true);
    const seeded = r.main();
    const privateManual = { type: 'field', ip: ['geoip:private'], outboundTag: 'direct', port: '12345' };
    seeded.routing.rules.splice(1, 0, privateManual);
    seeded.routing.rules.push(legacyRule);
    r.put(seeded);
    target.aclRules = ['reject(all)', 'direct(b.invalid)'];
    assert.equal(await r.sync(), true);
    const rules = r.main().routing.rules;
    const guard = rules.findIndex(rule => rule.outboundTag === 'block' && rule.ip?.includes('geoip:private'));
    assert.deepEqual(rules[1], privateManual);
    assert.deepEqual(rules.slice(guard + 1, guard + 3), cardRules(f, target));
    assert.deepEqual(rules.at(-1), legacyRule);
}));

test('a cascade change cannot silently move the card ACL behind a surviving manual rule', async () => withEnv({}, async () => {
    const nodes = [node(1, 'relay'), node(2, 'bridge')];
    const forward = link(20, nodes[0], nodes[1], { mode: 'forward' });
    const r = rig({ nodes, links: [forward] }), { f, target } = r;
    target.aclRules = ['reject(old.invalid)'];
    assert.equal(await r.sync(), true);
    const baseline = r.main();
    baseline.routing.rules.push(legacyRule);
    r.put(baseline);
    target.aclRules = ['reject(new.invalid)'];
    await assert.rejects(f.cascade._deployPortalConfig(target, { excludeLinkIds: [forward._id] }),
        { code: 'CLASSIC_APPLIED_CARD_CONFLICT' });
    assert.deepEqual(r.main(), baseline);
}));

test('changing the subscriber-tag set on a verified installed cascade retains the stock refusal', async () => withEnv({}, async () => {
    const nodes = [node(1), node(2, 'bridge')];
    const reverse = link(20, nodes[0], nodes[1]);
    const r = rig({ nodes, links: [reverse] });
    r.target.xray.extraInbounds = [extra];
    const seed = JSON.parse(r.f.generator.generateXrayConfigWithApi(r.target, r.f.users));
    r.f.generator.applyReversePortal(seed, [{ ...reverse, bridgeNode: nodes[1] }], ['clients', extra.inboundTag]);
    finishClassicConfigRouting(seed);
    r.put(seed);
    assert.equal(await r.sync(), true);
    const before = r.main();
    r.target.xray.extraInbounds = [];
    const operations = r.events.length;
    await assert.rejects(r.sync(), { code: 'CLASSIC_APPLIED_ROUTING_MISMATCH' });
    assert.equal(r.events.length, operations);
    assert.deepEqual(r.main(), before);
}));

const duplicateAcl = 'reject(duplicate.invalid)';
const countAcl = (r, domain) => r.main().routing.rules.filter(row => row.domain?.includes(`full:${domain}`)).length;
const countMainReads = r => r.f.events.filter(row => row.command?.includes(`cat ${MAIN}`)).length;
const record = r => [...r.cardStore.docs.values()][0];

for (const restart of ['checked', 'lost', 'checked SSH']) {
    test(`HOLD: Cascade ACL count 2→1 with ${restart} restart ACK`, async () => withEnv({ L2TP_EXECUTION_ENABLED: 'false' }, async () => {
        const r = rig({ nodeSetup: { reloadCcAgent: async () => true } });
        const { f, target } = r;
        target.aclRules = [duplicateAcl, duplicateAcl, 'reject(retired.invalid)'];
        assert.equal(await r.sync(), true);
        assert.equal(countAcl(r, 'duplicate.invalid'), 2);
        assert.equal(record(r).roster.rules.length, 3);
        const preimage = r.main();
        preimage.routing.rules.unshift(legacyRule);
        r.put(preimage);
        target.xray.agentToken = 'local-fixture';
        const lostRestart = restart === 'lost';
        let lose = lostRestart;
        f.sync._agentRequest = async (_node, method, route) => {
            f.events.push({ kind: 'wire', method, route });
            if (route === '/restart' && lose) throw new Error('fixture lost restart ACK');
            return { status: 200 };
        };
        target.aclRules = [duplicateAcl, 'reject(retired.invalid)'];
        const before = countMainReads(r);
        if (lostRestart) await assert.rejects(r.cascade(), /fixture lost restart ACK/);
        else assert.equal(await r.cascade(restart === 'checked SSH' ? { requireCompletion: true } : undefined), true);
        lose = false;
        assert.equal(countMainReads(r) - before, lostRestart ? 1 : 2);
        assert.equal(f.events.filter(row => row.kind === 'wire' && row.route === '/restart').length, restart === 'checked SSH' ? 0 : 1);
        assert.equal(f.events.filter(row => row.command?.includes('systemctl restart xray')).length, restart === 'checked SSH' ? 2 : 1);
        assert.equal(countAcl(r, 'duplicate.invalid'), 1);
        assert.equal(record(r).roster.rules.length, lostRestart ? 3 : 2);
        target.aclRules = [];
        assert.equal(await r.sync(), true);
        assert.equal(await r.sync(), true);
        assert.equal(countAcl(r, 'duplicate.invalid'), lostRestart ? 1 : 0, 'do not infer ownership from a bare count');
        assert.equal(countAcl(r, 'retired.invalid'), 0, 'a pending rule must not block subsequent Sync of proven ACL');
        assert.deepEqual(r.main().routing.rules[0], legacyRule);
    }));
}

test('HOLD: byte-equivalent legacy reject(all) adds no external observation or restart', async () => withEnv({}, async () => {
    let reloads = 0;
    const r = rig({ nodeSetup: { async reloadCcAgent() { reloads++; return true; } } });
    const { f, target } = r;
    target.aclRules = ['reject(all)'];
    target.xray.agentToken = 'local-fixture';
    const current = r.main();
    current.routing.rules.push(cardRules(f, target)[0]);
    r.put(current);
    const wire = [];
    f.sync._agentRequest = async (_node, method, route) => { wire.push([method, route]); return { status: 200 }; };
    assert.equal(await r.sync(), true);
    assert.deepEqual(r.main(), current);
    assert.equal(countMainReads(r), 1);
    assert.equal(r.events.filter(event => event === 'upload').length, 1);
    assert.equal(reloads, 1);
    assert.deepEqual(wire, [['POST', '/restart'], ['POST', '/sync']]);
}));

for (const lostUpload of [false, true]) {
    test(`HOLD: Sync cannot claim an identical ACL copy ${lostUpload ? 'on a lost upload ACK' : 'added outside the card'}`, async () =>
        withEnv({ L2TP_EXECUTION_ENABLED: 'false' }, async () => {
            let lose = false;
            const r = rig({ onUpload() { if (lose) throw new Error('fixture lost upload ACK'); } });
            r.target.aclRules = [duplicateAcl, 'reject(retired.invalid)'];
            assert.equal(await r.sync(), true);
            if (lostUpload) {
                // Candidate bytes reached MAIN, but no checked publication
                // authorizes the second occurrence; the live count is the union count.
                lose = true;
                r.target.aclRules.unshift(duplicateAcl);
                assert.equal(await r.sync(), false);
                lose = false;
            } else {
                const main = r.main();
                const rule = main.routing.rules.find(row => row.domain?.includes('full:duplicate.invalid'));
                main.routing.rules.push(copy(rule));
                r.put(main);
            }
            assert.equal(countAcl(r, 'duplicate.invalid'), 2);
            r.target.aclRules = [];
            assert.equal(await r.sync(), true);
            assert.equal(countAcl(r, 'duplicate.invalid'), 2);
            assert.equal(countAcl(r, 'retired.invalid'), 0);
        }));
}

for (const lost of [true, false]) {
    test(`FIX2 ACL: delete only retired across ${lost ? 'lost restart ACK' : 'foreign duplicate'}`, async () =>
        withEnv({ L2TP_EXECUTION_ENABLED: 'false' }, async () => {
            const r = rig({ nodeSetup: { reloadCcAgent: async () => true } });
            const { f, target } = r;
            const keep = 'reject(keep.invalid)', stay = 'direct(stay.invalid)', retired = 'reject(retired.invalid)';
            target.aclRules = [keep, duplicateAcl, ...(lost ? [duplicateAcl] : []), stay, retired];
            assert.equal(await r.sync(), true);
            if (lost) {
                target.xray.agentToken = 'local-fixture';
                f.sync._agentRequest = async () => { throw new Error('fixture lost restart ACK'); };
                target.aclRules.splice(2, 1);
                await assert.rejects(r.cascade(), /fixture lost restart ACK/);
                assert.equal(record(r).uncertainRules.length, 1);
                f.sync._agentRequest = async () => ({ status: 200 });
            }
            const installed = r.main();
            const i = installed.routing.rules.findIndex(rule => rule.domain?.includes('full:duplicate.invalid'));
            assert.ok(i >= 0);
            installed.routing.rules.splice(i, 0, legacyRule);
            if (!lost) installed.routing.rules.splice(i + 2, 0, copy(installed.routing.rules[i + 1]));
            r.put(installed);
            const expected = installed.routing.rules.filter(rule => !rule.domain?.includes('full:retired.invalid'));

            const writes = () => r.events.filter(e => e === 'upload').length;
            const before = writes();
            target.aclRules = [keep, stay];
            assert.equal(await r.sync(), true);
            assert.equal(writes(), before + 1);
            assert.deepEqual(r.main().routing.rules, expected);
            assert.equal(countAcl(r, 'duplicate.invalid'), lost ? 1 : 2);
            assert.equal(record(r).roster.rules.length, lost ? 4 : 3, 'ambiguous ownership budget cannot grow');
            assert.equal(record(r).uncertainRules.length, 1);

            const beforeConflict = writes();
            for (const order of [[stay, keep], [duplicateAcl, keep, stay]]) {
                target.aclRules = order;
                await assert.rejects(r.sync(), { code: 'CLASSIC_APPLIED_CARD_CONFLICT' });
                assert.equal(writes(), beforeConflict);
                assert.deepEqual(r.main().routing.rules, expected);
            }
        }));
}

test('a stale cc-agent flush after SFTP ACK leaves the union until changed MAIN survives stock agent reload', async () => withEnv({}, async () => {
    let stale;
    const r = rig({ nodeSetup: { async reloadCcAgent() {
        if (stale) r.put(stale); // modeled old Go process's last whole-file rename
        return true;
    } } });
    const { f, target } = r;
    target.outbounds = [proxy];
    assert.equal(await r.sync(), true);
    stale = r.main();
    target.xray.agentToken = 'local-fixture';
    f.sync._agentRequest = async () => ({ status: 200 });
    target.outbounds = [];
    const record = () => [...r.cardStore.docs.values()][0];
    assert.equal(await r.sync(), true);
    const pendingCount = record()?.roster.outbounds.length;
    assert.ok(r.main().outbounds.some(row => row.tag === proxy.name));
    stale = undefined;
    // The failed settlement can also leave clean bytes visible, e.g. when
    // only the readback failed. A checked next Sync still closes that union.
    const alreadyClean = r.main();
    alreadyClean.outbounds = alreadyClean.outbounds.filter(row => row.tag !== proxy.name);
    r.put(alreadyClean);
    assert.equal(await r.sync(), true);
    assert.equal(pendingCount, 1, 'SFTP ACK cannot forget a restored old proxy');
    assert.equal(record().roster.outbounds.length, 0);
    assert.ok(!r.main().outbounds.some(row => row.tag === proxy.name));
    const reads = () => f.events.filter(event => event.command?.includes(`cat ${MAIN}`)).length;
    assert.equal(reads(), 5, 'three stock reads and two changed-profile readbacks');
    assert.equal(await r.sync(), true);
    assert.equal(reads(), 6, 'no extra MAIN observation for the unchanged card');
}));