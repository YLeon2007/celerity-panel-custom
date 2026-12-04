'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const fs = require('node:fs');
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { join } = require('node:path');
const { composeRebuildProfiles } = require('../../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { resolveAccountExit } = require('../../../modules/relay-l2tp/domain/rebuildAccountExit');
const { composeRebuildProfilesWithAccountExits } = require('../../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { planAccountApply, field } = require('../../rebuildAccountApply');
const { previewForError } = require('../../rebuildCoordinator');
const { createTransport } = require('../../rebuildTransport');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const read = path => fs.readFileSync(path, 'utf8');
const native = (argv, options = {}) => execFileSync(argv[0], argv.slice(1), { timeout: 8000, encoding: 'utf8', ...options });

module.exports = api => test('joined offline account lifecycle', async t => {
    const { fixture, sessionFixture, accountIntentFixture, id, oid, machineId } = api;
    const scope = JSON.parse(read('/fixture/scope.json'));
    assert.equal(scope.lifecycle, true);
    assert.equal(typeof scope.expectApplyRefusal, 'boolean');
    assert.notEqual(fs.readlinkSync('/proc/self/ns/net'), scope.parentNet);
    assert.deepEqual(JSON.parse(native(['/usr/sbin/ip', '-j', 'link'])).map(r => r.ifname), ['lo']);
    assert.equal(process.geteuid(), 0);
    const f = fixture(t);
    t.after(() => require('../../sshPoolService').closeAll());
    const { events: commits } = sessionFixture(t, f, { graph: true });
    const intent = accountIntentFixture(t, f);
    const User = require('../../../modules/relay-l2tp/models/l2tpUserModel');
    const modelCollection = User.db.collection.bind(User.db);
    t.mock.method(User.db, 'collection', (name, ...args) => name === User.collection.name ? {
        // Enter the same BSON-backed collection model without Mongoose casts
        // or defaults, retaining the driver's inclusion projection and limit.
        findOne(filter, options) {
            assert.ok(f.lockHeld);
            assert.deepEqual(options.projection, { _id: 1 });
            return User.collection.findOne(filter, options);
        },
        find(filter, options) {
            assert.ok(f.lockHeld);
            assert.ok(Number.isSafeInteger(options.limit) && options.limit > 0);
            return User.collection.find(filter, options);
        },
        updateMany(filter, update, options) {
            return User.collection.updateMany(filter, update, options);
        },
    } : modelCollection(name, ...args));
    const seed = require('./rebuildRelayInstallJoined')({ ...api, seedOnly: true });
    const root = '/tmp/account-relay';
    const host = seed(t, f, f.nodes[0], machineId, 'ppp-ready', { cohort: true, lifecycle: true,
        lifecycleStand: { root, topology(relay, a, link) {
            Object.assign(relay, { ip: '127.0.0.4', ssh: { port: scope.port, username: 'root', privateKey: read('/fixture/client') } });
            a.ip = '127.0.0.5';
            link.priority = 30;
            const b = { ...a, _id: oid('9'.repeat(24)), ip: '127.0.0.6' };
            f.nodes.push(b);
            f.links.push({ ...link, _id: oid('8'.repeat(24)), bridgeNode: b._id, priority: 10,
                tunnelPort: link.tunnelPort + 1, tunnelUuid: '0e5f37c9-ca32-4fb4-9db3-d3841db9b2cb' });
        } } });
    // Distinct graph addresses; relay's pinned server endpoint must be the same.
    const pin = sha(Buffer.from(read('/fixture/host.pub').split(' ')[1], 'base64'));
    f.env.C3_REBUILD_L2TP_RELAYS_JSON = JSON.stringify([{ nodeId: id, host: host.relay.ip, port: scope.port,
        username: 'root', sshHostKeySha256: pin, machineId }]);
    t.mock.method(require('../../configGenerator'), 'buildPanelInlineCertificate', () => null);
    const service = f.create({ createRelayDirect: undefined, assertNoRelayAccountIntent: undefined,
        sync: { _getUsersForNode: async () => [] }, cache: { invalidateAllSubscriptions: async () => {} },
        connect(node) {
            // Peer command seam; the bound relay never uses this connector.
            assert.notEqual(String(node._id), id);
            const run = host.applyHandlers.get(node.ip);
            assert.ok(run);
            class Peer {
                async connect() {}
                disconnect() {}
                async exec(command, options) {
                    const { status: code, stdout, stderr } = run(command, options?.stdin);
                    return { code, stdout, stderr };
                }
            }
            return createTransport(node, Peer);
        } });
    const main = () => read(host.mpath);
    const policyPath = join(root, 'etc/celerity-rebuild-l2tp/ingress.nft');
    const table = 'celerity_rebuild_l2tp';
    const readOptional = path => fs.existsSync(path) ? read(path) : null;
    const state = () => f.states[0];
    const traces = () => host.records().lifecycleFrames ?? [];
    const nativeControl = action => native(['/usr/bin/python3', '-IB', '/app/src/services/tests/helpers/rebuildJoinedAccountNative.py', action]);
    const paths = [host.mpath, host.bpath, ...['peer', 'peer2'].flatMap(prefix =>
        [join(root, prefix, host.mainPath), join(root, prefix, host.bridgePath)])];
    const rowsInTable = nft => nft.flatMap(row => row.map?.name === 'acct' ? (row.map.elem ?? []).map(([ipAddress, port]) => ({ ipAddress, port })) : []);
    const sortRows = rows => rows.slice().sort((a, b) => Buffer.compare(Buffer.from(a.ipAddress.split('.').map(Number)), Buffer.from(b.ipAddress.split('.').map(Number))));
    assert.equal(typeof scope.modeledNetwork, 'boolean');
    const sample = (phase, emit = true) => {
        const profiles = paths.map(readOptional);
        const manager = host.records();
        assert.deepEqual(manager.faults ?? [], [], 'closed receiver seam');
        const liveNft = JSON.parse(native(['/usr/sbin/nft', '-j', '-s', 'list', 'ruleset'])).nftables.filter(r => !r.metainfo);
        if (scope.modeledNetwork) assert.deepEqual(liveNft, [], 'network model never writes the kernel');
        const nft = scope.modeledNetwork ? null : liveNft;
        const rows = nft === null ? null : sortRows(rowsInTable(nft));
        const ss = native(['/usr/bin/ss', '-H', '-lntup']);
        const inlets = JSON.parse(profiles[0]).inbounds.filter(i => i.tag.startsWith('relay-l2tp-x-'));
        const xray = JSON.parse(nativeControl('observe'));
        const disk = readOptional(policyPath);
        const image = { profiles, nft, disk, rows, modeledTable: scope.modeledNetwork ? manager.nft : null,
            inlets, xray, effects: manager.effects, applied: state()?.[field] ?? [] };
        assert.equal(xray.digest, sha(profiles[0]), 'live child must have loaded the exact MAIN bytes');
        for (const { port } of inlets) for (const proto of ['tcp', 'udp']) {
            const matches = ss.split('\n').filter(r => r.startsWith(proto) && r.split(/\s+/)[4]?.endsWith(`:${port}`));
            assert.equal(matches.length, 1);
            assert.deepEqual([...matches[0].matchAll(/pid=(\d+)/g)].map(m => +m[1]), [xray.pid]);
        }
        if (emit) console.log(`# account-fixture phase=${phase} mainSha256=${sha(profiles[0])}` +
            ` xrayPid=${xray.pid} accountPorts=${inlets.length} appliedRows=${image.applied.length} dbCommits=${commits.length}`);
        return image;
    };
    const legacyCompose = require('/legacy/src/modules/relay-l2tp/services/rebuildTopologyComposer').composeRebuildProfiles;
    const composition = installed => ({ nodes: f.nodes, links: f.links, usersByNode: new Map(),
        controlPlaneAddresses: [...new Set([f.env.PANEL_DOMAIN, ...f.nodes.flatMap(n => [n.ip, n.domain]).filter(Boolean)])],
        followRelayStates: installed ? [state()] : [] });
    const legacyProfiles = installed => legacyCompose(composition(installed));
    const legacyNft = () => native(['/usr/bin/python3', '-IB', '-c',
        'import json,runpy,sys; d,t=json.load(sys.stdin); sys.stdout.buffer.write(runpy.run_path("/legacy/src/services/rebuildRelayDirectHost.py")["managed_nft_bytes"](d,t))'],
        { input: JSON.stringify([Object.fromEntries(['clientCidr', 'routeTable', 'fwmark', 'tproxyPort'].map(k => [k, state()[k]])), state().backupId]) });
    function parity(obs, installWriter = false) {
        const profiles = legacyProfiles(true);
        assert.deepEqual(composeRebuildProfiles(composition(true)), profiles);
        const expected = [id, ...f.nodes.slice(1).map(n => String(n._id))].flatMap(nodeId => ['main', 'bridge']
            .map(profile => JSON.stringify(profiles.find(r => r.nodeId === nodeId && r.profile === profile).config)));
        // v1.6.47 Install's patch writer appends LF (ordinary Apply does not).
        if (installWriter) expected[0] += '\n';
        assert.deepEqual(obs.profiles.map(sha), expected.map(sha), 'exact v1.6.47 serialization');
        assert.equal(obs.disk, legacyNft());
        if (scope.modeledNetwork) assert.equal(obs.modeledTable, state().backupId);
        else {
            assert.deepEqual(obs.rows, []);
            assert.ok(obs.nft.some(r => r.table?.name === table));
        }
        assert.deepEqual([obs.inlets, obs.applied], [[], []]);
    }
    nativeControl('restart'); // only stock N=0 pre-install MAIN is seeded
    const stock = sample('stock');
    assert.deepEqual(stock.nft, scope.modeledNetwork ? null : []);
    assert.deepEqual(f.users, []);
    assert.deepEqual(f.states, []);
    const installed = await service.installRelay(id).catch(e => e);
    const boot = host.records().netBoot;
    if (installed.status !== 'installed') {
        if (typeof installed.code === 'string' && /^REBUILD_[A-Z0-9_]+$/.test(installed.code)) {
            console.log(`# account-fixture install-refused=${installed.code}`);
        }
        if (!scope.modeledNetwork && boot?.numericL4Proto) {
            console.log('# account-fixture native-net-blocker=NFT_NUMERIC_L4PROTO_6_17');
        }
    }
    assert.equal(installed.status ?? installed.code, 'installed', 'ordinary Install result');
    const installedImage = sample('install');
    parity(installedImage, true);
    console.log('# account-fixture stock-parity=v1.6.47');
    const [a, b] = f.nodes.slice(1).map(n => ({ nodeId: String(n._id), relayGeo: false }));
    const login = 'switch-account';
    const create = async login => {
        const at = traces().length;
        const answer = await service.createRelayAccount({ login, password: 'fixture-only-account-value' }).catch(e => e);
        if (/^REBUILD_[A-Z0-9_]+$/.test(answer.code ?? '')) {
            console.log(`# account-fixture create-refused=${answer.code}`);
            for (const { action, exit, refusal } of traces().slice(at)) {
                if (/^[a-z-]+$/.test(action) && Number.isInteger(exit)) {
                    console.log(`# account-fixture rpc=${action} exit=${exit} refusal=${Array.isArray(refusal) ? refusal[0] : 'none'}`);
                    if (Array.isArray(refusal) && /^[a-z_]+$/.test(refusal[1]) && Number.isSafeInteger(refusal[2])) {
                        console.log(`# account-fixture refusal-site=${refusal[1]}:${refusal[2]}`);
                    }
                }
            }
        }
        assert.equal(answer.status ?? answer.code, 'created', 'ordinary Create result');
        assert.equal(intent.pending, undefined);
    };
    const save = async (login, exit) => assert.equal((await service.setRelayAccountExit({ relayId: id, login, exit })).status, 'saved');
    const entry = name => f.users.find(r => r.login === name);
    await create(login);
    await save(login, a);
    assert.equal(entry(login).syncStatus, 'synced');
    assert.deepEqual(entry(login).rebuildExit, a);
    const afterSave = sample('create-and-save-A');
    assert.deepEqual(afterSave, installedImage, 'Create + desired exit edit must not publish MAIN or nft');
    const removalControls = async phase => {
        const n = commits.length, before = sample(`${phase}-before`, false);
        const cursor = traces().length;
        await assert.rejects(service.previewRemoveRelay(id), { code: 'REBUILD_ACCOUNT_EXIT_ASSIGNED' });
        await assert.rejects(service.removeRelay(id), { code: 'REBUILD_ACCOUNT_EXIT_ASSIGNED' });
        assert.equal(commits.length, n);
        assert.deepEqual(traces().slice(cursor), []);
        assert.deepEqual(sample(`${phase}-refused`), before);
    };
    await removalControls('remove-while-assigned');
    function desired() {
        const accounts = f.users.filter(r => r.enabled).map(r => ({ ipAddress: r.ip, exit: r.rebuildExit ?? null, enabled: true }));
        const c = composition(true);
        const d = composeRebuildProfilesWithAccountExits({ ...c, resolveAccountExit, accountExitsByRelay: new Map([[id, accounts]]) });
        return { profiles: d.profiles, rows: sortRows(d.accountPortMapByRelay.get(id) ?? []) };
    }
    function asProfiles(image) {
        return [id, ...f.nodes.slice(1).map(n => String(n._id))].flatMap((nodeId, i) => ['main', 'bridge'].map((profile, j) =>
            ({ nodeId, profile, config: JSON.parse(image.profiles[2 * i + j]) })));
    }
    const input = { linkId: String(f.links[0]._id) };
    async function apply(phase, kind, grow = 0) {
        const before = sample(`${phase}-before`, false), expected = desired();
        const businessBefore = JSON.stringify([f.states, f.users, f.links, intent.pending, intent.writes, commits]);
        const previewCursor = traces().length;
        const plan = planAccountApply(asProfiles(before), expected.profiles, new Map([[id, { before: before.applied, after: expected.rows }]]));
        assert.equal(plan?.kind, kind, phase);
        const preview = await service.execute({ ...input, preview: true });
        assert.match(preview.previewId, /^[0-9a-f]{128}$/);
        const confirmCursor = traces().length;
        let answer;
        try { answer = await service.execute({ ...input, expectedPreview: preview.previewId }); }
        catch (error) {
            for (const { action, exit, refusal } of traces().slice(previewCursor)) {
                if (/^[a-z-]+$/.test(action) && Number.isInteger(exit) && (refusal === null || /^[A-Z0-9_]+$/.test(refusal))) {
                    console.log(`# account-fixture rpc=${action} exit=${exit} refusal=${refusal ?? 'none'}`);
                }
            }
            const after = sample(`${phase}-refused`);
            if (error.code === 'REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY') {
                assert.equal(preview.allowed, false);
                assert.equal(preview.accountExitPreviewOnly, true);
                assert.equal(previewForError(error)?.previewId, preview.previewId);
                assert.deepEqual(after, before);
                assert.equal(JSON.stringify([f.states, f.users, f.links, intent.pending, intent.writes, commits]), businessBefore);
                assert.equal(f.lockHeld, false);
                assert.deepEqual(traces().slice(previewCursor, confirmCursor), [
                    { action: 'check-apply-network', exit: 0, refusal: null },
                ], 'only the read-only DIRECT network probe during Preview');
                assert.deepEqual(traces().slice(confirmCursor), [], 'no DIRECT receiver dispatch during confirmation');
                console.log('# account-fixture confirm=REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY noWrite=true');
                if (scope.expectApplyRefusal && phase === 'ordinary-first-A') return;
            }
            throw error; // actual RED; never advance a refused generation
        }
        assert.equal(scope.expectApplyRefusal, false, 'ordinary Apply unexpectedly succeeded');
        assert.equal(answer.allowed, true, phase);
        assert.equal(scope.modeledNetwork, false, 'a profile/map write needs the native observer for acceptance');
        const after = sample(phase);
        assert.deepEqual(after.rows, expected.rows);
        assert.deepEqual(after.applied, expected.rows);
        const indexProfiles = roster => new Map(roster.map(row => [`${row.nodeId}/${row.profile}`, row.config]));
        const actualProfiles = indexProfiles(asProfiles(after));
        assert.equal(actualProfiles.size, expected.profiles.length);
        for (const [key, config] of indexProfiles(expected.profiles)) {
            assert.deepEqual(actualProfiles.get(key), config, `${phase}: ${key}`);
        }
        assert.equal(after.inlets.length, before.inlets.length + grow);
        if (kind === 'map-only') {
            assert.deepEqual(after.profiles, before.profiles);
            assert.deepEqual(after.xray, before.xray);
            assert.deepEqual(after.effects, before.effects);
        } else assert.notEqual(after.xray.pid, before.xray.pid);
        return after;
    }
    await apply('ordinary-first-A', 'profiles', 1);
    if (scope.expectApplyRefusal) return;
    await create('anchor-A');
    await save('anchor-A', a);
    await apply('map-prepare-anchor-A', 'map-only');
    await create('anchor-B');
    await save('anchor-B', b);
    await apply('ordinary-prepare-B', 'profiles', 1);
    await save(login, b);
    await apply('map-A-to-B', 'map-only');
    await save(login, null);
    await apply('map-B-to-inherit', 'map-only');
    await save('anchor-B', null);
    await apply('ordinary-withdraw-B', 'profiles', -1);
    await save('anchor-A', null);
    const withdrawn = await apply('ordinary-last-withdrawal', 'profiles', -1);
    parity(withdrawn);
    // Native nft JSON includes table-local allocation handles even with -s.
    // After an atomic table replacement compare every other field and order.
    const layout = nft => nft.map(row => {
        const [[kind, { handle, ...definition }]] = Object.entries(row);
        assert.equal(Object.keys(row).length, 1);
        assert.ok(Number.isSafeInteger(handle) && handle > 0);
        return { [kind]: definition };
    });
    if (!scope.modeledNetwork) assert.deepEqual(layout(withdrawn.nft), layout(installedImage.nft), 'N=0 live stock nft layout');
    console.log('# account-fixture stock-parity=v1.6.47');
    // Compare the effect of Remove after Apply, not a restore of the
    // pre-Install file. The stock current-Apply branch serializes MAIN anew.
    const legacyRemovedMain = native(['/usr/bin/python3', '-IB', '-c',
        'import json,runpy,sys; m,b,n,p=json.load(sys.stdin); h=runpy.run_path("/legacy/src/services/rebuildRelayDirectHost.py"); r,_,_=h["removal_profiles"](h["entry"](m.encode()),h["entry"](b.encode()),n,p,{"currentApply":True},{},None,None); sys.stdout.buffer.write(h["raw"](r["main"]))'],
        { input: JSON.stringify([...withdrawn.profiles.slice(0, 2), id, state().tproxyPort]) });
    assert.deepEqual(JSON.parse(legacyRemovedMain), JSON.parse(stock.profiles[0]), 'stock Remove preserves the pre-Install MAIN configuration');
    const preview = await service.previewRemoveRelay(id);
    assert.equal(preview.confirmable, true);
    assert.equal((await service.confirmRemoveRelay(id, preview)).status, 'not_installed');
    const removed = sample('remove');
    assert.equal(sha(removed.profiles[0]), sha(legacyRemovedMain), 'exact v1.6.47 Remove MAIN serialization');
    assert.deepEqual(removed.profiles.slice(1), stock.profiles.slice(1), 'Remove leaves all peer and BRIDGE bytes unchanged');
    assert.deepEqual(removed.nft, stock.nft);
    assert.equal(removed.disk, null);
    assert.deepEqual(f.users, []);
    console.log('# account-fixture remove-parity=v1.6.47');
});
