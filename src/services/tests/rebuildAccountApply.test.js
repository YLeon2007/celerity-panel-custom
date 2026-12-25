'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { planAccountApply, observedAccountMap, applyAccountMapOnce, prepareAccountMapSettlement, field } = require('../rebuildAccountApply');
const { runRebuild } = require('../rebuildCoordinator');
const { composeRebuildProfiles, composeRebuildProfilesWithAccountExits } = require('../../modules/relay-l2tp/tests/helpers/rebuildComposerFixture');
const { resolveAccountExit } = require('../../modules/relay-l2tp/domain/rebuildAccountExit');

const relay = '1'.repeat(24), peer = '2'.repeat(24);
const a = 'a'.repeat(24), b = 'b'.repeat(24);
const portA = 32001, portB = 32002, ip1 = '10.91.0.2', ip2 = '10.91.0.3', ip3 = '10.91.0.4';
const row = (ipAddress, port) => ({ ipAddress, port });
const tag = key => `relay-l2tp-x-${key}`;
const inlet = (key, port) => ({ tag: tag(key), listen: '0.0.0.0', port, protocol: 'dokodemo-door',
    settings: { network: 'tcp,udp', followRedirect: true }, streamSettings: { sockopt: { tproxy: 'tproxy' } },
    sniffing: { enabled: true, destOverride: ['http', 'tls', 'quic'], routeOnly: true } });
const rule = (key, suffix, outboundTag, selector = {}) => ({ type: 'field', inboundTag: [tag(key)], outboundTag,
    ...selector, ruleTag: `rebuild-account-exit-${key}-${suffix}` });
const main = (entrances = []) => ({ inbounds: [{ tag: `relay-l2tp-${relay}`, port: 31111 }, ...entrances.map(e => inlet(...e))],
    outbounds: [{ tag: 'exit', protocol: 'vless' }, { tag: 'rebuild-l2tp-block', protocol: 'blackhole' }],
    routing: { rules: [...entrances.flatMap(([key]) => [rule(key,'guard-0','rebuild-l2tp-block',{ ip: ['geoip:private'] }),
        rule(key,'default','exit')]), { type: 'field', outboundTag: 'exit' }] } });
const bridge = () => ({ inbounds: [], outbounds: [], routing: { rules: [] } });
const all = mainConfig => [{ nodeId: relay, profile: 'main', config: mainConfig },
    { nodeId: relay, profile: 'bridge', config: bridge() },
    { nodeId: peer, profile: 'main', config: bridge() }, { nodeId: peer, profile: 'bridge', config: bridge() }];
const entry = (before, after) => new Map([[relay, { before, after }]]);
const plan = (beforeRows, afterRows, before, after) => planAccountApply(all(main(before)), all(main(after)), entry(beforeRows, afterRows));
const prepared = [[a,portA],[b,portB]];
const original = [row(ip1,portA),row(ip2,portA),row(ip3,portB)];
const switched = [row(ip1,portB),row(ip2,portA),row(ip3,portB)];
const backupId = 'b'.repeat(32);
const predecessor = 'a'.repeat(64), successor = 'b'.repeat(64);
const receipt = (rows, profileSha256, generation = predecessor) => ({ ok:true, backupId, profileSha256, rows, generation });

test('switch between two prepared entrances is map-only; withdrawal with an anchor is map-only', () => {
    const move = plan(original, switched, prepared, prepared);
    assert.equal(move.kind, 'map-only');
    assert.deepEqual(move.before, original);
    assert.deepEqual(move.after, switched);
    assert.equal(move.beforeMainSha256, move.afterMainSha256);
    assert.equal(plan(switched, switched.slice(1), prepared, prepared).kind, 'map-only');
    assert.equal(plan(switched, switched, prepared, prepared).kind, 'unchanged');
});

test('first/additional and last entrance change only the owning MAIN; removals are staged ahead of profile removal', () => {
    const first = plan([], [row(ip1,portA)], [], [[a,portA]]);
    assert.equal(first.kind, 'profiles');
    assert.deepEqual(first.addedPorts, [portA]);
    assert.deepEqual(first.beforeProfileMap, []);
    const add = plan([row(ip1,portA)], [row(ip1,portA),row(ip2,portB)], [[a,portA]], prepared);
    assert.deepEqual(add.beforeProfileMap, [row(ip1,portA)]);
    assert.deepEqual(add.addedPorts, [portB]);
    const last = plan([row(ip1,portA)], [], [[a,portA]], []);
    assert.equal(last.kind, 'profiles');
    assert.deepEqual(last.removedPorts, [portA]);
    assert.deepEqual(last.beforeProfileMap, []);
});

test('refuse orphan listeners, wrong ports, reordered receipts, mixed add/remove and unrelated profile or retained rule changes', () => {
    assert.equal(plan([], switched, prepared, prepared), undefined);
    assert.equal(plan(original, [row(ip1,portA+9)], prepared, prepared), undefined);
    assert.equal(plan([...original].reverse(), switched, prepared, prepared), undefined);
    assert.equal(plan([row(ip1,portA)], [row(ip1,portB)], [[a,portA]], [[b,portB]]), undefined);
    for (const mutate of [profiles => profiles[3].config.outbounds.push({ tag: 'drift' }),
        profiles => profiles[0].config.routing.rules[0].ip.push('1.0.0.0/8'),
        profiles => { profiles[0].config.inbounds[1] = { ...profiles[0].config.inbounds[1], listen: '127.0.0.1' }; },
        profiles => { profiles[0].config.routing.rules.at(-1).inboundTag = [tag(a), 'other']; }]) {
        const after = all(main(prepared));
        mutate(after);
        assert.equal(planAccountApply(all(main(prepared)), after, entry(original, switched)), undefined);
    }
});

test('only a complete ordered own receipt with both independently supplied pins is accepted', () => {
    const move = plan(original,switched,prepared,prepared), profile = move.beforeMainSha256;
    const proof = receipt(original,profile);
    assert.equal(observedAccountMap(proof,original,profile,backupId),true);
    for (const bad of [{...proof,rows:original.slice(1)}, {...proof,rows:[...original].reverse()},
        {...proof,ok:1}, {...proof,backupId:'0'.repeat(32)}, {...proof,profileSha256:'0'.repeat(64)},
        {...proof,generation:undefined}, {...proof,generation:`${predecessor}\n`}, {...proof,extra:true}, Object.create(proof),
        {...proof,rows:[Object.create(original[0]),...original.slice(1)]}]) {
        assert.equal(observedAccountMap(bad,original,profile,backupId),false);
    }
    assert.equal(plan(original,[switched[0],row(ip2,portB),row(ip3,portA)],prepared,prepared),undefined);
});

test('lost write ACK retains the fence; neither a visible preimage nor after-image settles it', async () => {
    for (const visible of [original,switched]) {
        const trace = [], move = plan(original,switched,prepared,prepared);
        let host = original;
        await assert.rejects(applyAccountMapOnce({ plan: move, backupId, proof: receipt(original,move.beforeMainSha256),
            async verify() { trace.push('verify'); }, retain() { trace.push('retain'); },
            async mutate() { trace.push('write'); host = visible; throw new Error('lost ack'); },
            async observe() { trace.push('observe'); return receipt(host,move.afterMainSha256); },
            async settle(apply) { await apply(); assert.fail('lost ACK cannot authorize DB settlement'); },
            async dispose() { assert.fail('not a success handback'); },
        }), { code: 'REBUILD_L2TP_APPLY_NETWORK_OUTCOME_UNKNOWN', remoteOutcomeUncertain: true, retryAllowed: false });
        assert.deepEqual(trace, ['verify','write','retain']);
        assert.equal(host,visible);
    }
});

const hex = n => n.toString(16).padStart(24, '0');
const node = (n,cascadeRole) => ({ _id: hex(n), cascadeRole, active: true, type: 'xray', ip: `192.0.2.${n}`,
    port: 23000 + n, xray: {security: 'none', transport: 'tcp', inboundTag: `client-${n}`} });
const link = (n,from,to,priority) => ({ _id: hex(n), portalNode: hex(from), bridgeNode: hex(to), priority, active: true, mode: 'forward',
    tunnelPort: 12000 + n, tunnelUuid: `00000000-0000-4000-8000-${String(n).padStart(12,'0')}`, tunnelEncryption: 'none' });
const source = { nodes: [node(1,'relay'),node(2,'bridge'),node(3,'bridge')], links: [link(20,1,2,100),link(21,1,3,110)],
    followRelayStates: [{ node: hex(1), desiredState: 'installed', status: 'installed', routingMode: 'follow-relay',
        routingVersion: 1, secretRevision: 1, tproxyPort: 12345 }], controlPlaneAddresses: ['192.0.2.100'] };
const compose = (...exits) => composeRebuildProfilesWithAccountExits({ ...source, resolveAccountExit,
    accountExitsByRelay: { [hex(1)]: exits.map((exit,i) => ({ ipAddress: `10.255.16.${2+i}`,
        exit: exit ? { nodeId: hex(exit), relayGeo: false } : null })) } });
const ordered = image => image.accountPortMapByRelay.get(hex(1)) ?? [];
const actualPlan = (before,after) => planAccountApply(before.profiles,after.profiles,new Map([[hex(1),{before:ordered(before),after:ordered(after)}]]));

test('account overrides cannot hide two implicit default priorities on the same relay', () => {
    const links = source.links.map(({ priority, ...row }) => row);
    assert.throws(() => composeRebuildProfilesWithAccountExits({ ...source, links, resolveAccountExit,
        accountExitsByRelay: { [hex(1)]: [{ ipAddress: '10.255.16.2', exit: { nodeId: hex(3), relayGeo: false } }] } }),
    { code: 'REBUILD_DEFAULT_EXIT_AMBIGUOUS' });
});

test('real composer: prepare two direct bridges, move a third account, return to inherited, remove both', () => {
    const stock = compose(0,0,0), aOnly = compose(2,0,2), both = compose(2,3,2),
        moved = compose(2,3,3), inherited = compose(2,3,0), removeB = compose(2,0,0);
    assert.equal(JSON.stringify(stock.profiles), JSON.stringify(composeRebuildProfiles(source)));
    for (const [from,to,kind] of [[stock,aOnly,'profiles'],[aOnly,both,'profiles'],[both,moved,'map-only'],
        [moved,inherited,'map-only'],[inherited,removeB,'profiles'],[removeB,stock,'profiles']]) {
        const transition = actualPlan(from,to);
        assert.equal(transition?.kind, kind);
        if (kind === 'map-only') assert.equal(JSON.stringify(from.profiles), JSON.stringify(to.profiles));
        else assert.equal(transition.addedPorts.length + transition.removedPorts.length, 1);
    }
});

for (const mode of ['reverse', 'forward']) test(`real composer and coordinator: ${mode} exit with a non-dialing anchor`, async () => {
    const links = [{ ...source.links[0], mode }, source.links[1]];
    const account = (i, selected) => ({ ipAddress: `10.255.16.${2+i}`,
        exit: selected ? { nodeId: hex(2), relayGeo: false } : null });
    // A switches; B holds the ingress; C never has an override.
    const render = (A, B) => composeRebuildProfilesWithAccountExits({ ...source, links, resolveAccountExit,
        accountExitsByRelay: { [hex(1)]: [account(0,A), account(1,B), account(2,false)] } });
    const stock = render(false,false), anchor = render(false,true), both = render(true,true);
    const owner = image => image.profiles.find(p => p.nodeId === hex(1) && p.profile === 'main').config;
    const config = owner(anchor);
    const target = config.routing.rules.find(r => r.ruleTag?.startsWith('rebuild-account-exit-') && r.ruleTag.endsWith('-default')).outboundTag;
    assert.equal(config.outbounds.some(o => o.tag === target), mode === 'forward');
    assert.equal(config.inbounds.some(i => i.protocol === 'vless' && i.port === links[0].tunnelPort &&
        i.settings.clients?.some(c => c.reverse?.tag === target)), mode === 'reverse');
    assert.deepEqual(ordered(anchor).map(e => e.ipAddress), [account(1).ipAddress]);
    assert.deepEqual(ordered(both).map(e => e.ipAddress), [account(0).ipAddress, account(1).ipAddress]);
    const never = () => assert.fail('no legacy or serial scoped writer');
    for (const [before, after, kind] of [[stock,anchor,'profiles'],[anchor,both,'map-only'],[both,anchor,'map-only'],
        [anchor,both,'map-only'],[both,anchor,'map-only'],[anchor,stock,'profiles']]) {
        const admissions = [], activations = [];
        const deps = {
            global: fn => fn(async () => {}), withNodes: (_ids,fn) => fn(), links: async () => links,
            read: async (id,profile) => before.profiles.find(p => p.nodeId === id && p.profile === profile).config,
            build: async () => ({ candidates: after.profiles,
                accountMaps: new Map([[hex(1), { before: ordered(before), after: ordered(after) }]]) }),
            async admitAccountApply({plan}) {
                admissions.push(plan);
                return {generation: predecessor, async activate() { activations.push(plan); }};
            },
            stagePair: never, prepareActivation: never, persistKeys: never, putPair: never, finish: never, activateSerial: never,
        };
        const req = { nodeId: hex(1) };
        const byNode = { ...req, nodeSelection: true };
        const nodePreview = await runRebuild(deps, { ...byNode, preview: true });
        assert.equal(nodePreview.allowed, false);
        await assert.rejects(runRebuild(deps, { ...byNode, expectedPreview: nodePreview.previewId }),
            { code: 'REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY' });
        assert.deepEqual(admissions, []);
        const preview = await runRebuild(deps,{...req,preview:true});
        assert.equal(preview.allowed, true, `${mode} ${kind} must be admitted`);
        assert.deepEqual(activations, []);
        await runRebuild(deps,{...req,expectedPreview:preview.previewId});
        const transition = actualPlan(before,after);
        assert.equal(transition.kind, kind);
        assert.deepEqual(admissions, [transition,transition]);
        assert.deepEqual(activations, [transition]);
        assert.equal(transition.beforeMainSha256 === transition.afterMainSha256, kind === 'map-only');
        assert.equal(transition.addedPorts.length + transition.removedPorts.length, Number(kind === 'profiles'));
        if (kind === 'map-only') assert.equal(JSON.stringify(before.profiles), JSON.stringify(after.profiles));
        else assert.deepEqual(transition.beforeProfileMap, []);
    }
    if (mode === 'reverse') {
        for (const mutate of [i => { delete i.settings.clients[0].reverse; }, i => { i.protocol = 'vmess'; },
            i => { i.settings.clients = { 0: i.settings.clients[0] }; }]) {
            const alteredStock = structuredClone(stock), alteredAnchor = structuredClone(anchor);
            for (const image of [alteredStock,alteredAnchor]) mutate(owner(image).inbounds.find(i => i.port === links[0].tunnelPort));
            assert.equal(actualPlan(alteredStock,alteredAnchor), undefined);
        }
    }
});

test('coordinator: no receiver or stale generation cannot dispatch; map-only bypasses every legacy writer', async () => {
    const old = compose(2,3,2), next = compose(2,3,3), trace = [];
    let desired = next, generation;
    const never = () => assert.fail('no legacy profile/persistence effects');
    const d = {
        global: fn => fn(async () => {}), withNodes: (_ids,fn) => fn(), links: async () => source.links,
        async build() { return { candidates: desired.profiles,
            accountMaps: new Map([[hex(1),{ before: ordered(old), after: ordered(desired) }]]) }; },
        read: async (id,profile) => old.profiles.find(p => p.nodeId === id && p.profile === profile).config,
        async admitAccountApply({plan}) {
            if (generation && plan.kind === 'map-only') return {generation, async activate() { trace.push(plan); }};
        },
        stagePair: never, prepareActivation: never, persistKeys: never, putPair: never, finish: never, activateSerial: never,
    };
    const req = { linkId: hex(20) };
    const blocked = await runRebuild(d,{...req,preview:true});
    assert.equal(blocked.accountExitPreviewOnly,true);
    assert.equal(blocked.nodes.find(n => n.nodeId === hex(1)).accountExitChange,undefined);
    await assert.rejects(runRebuild(d,{...req,expectedPreview:blocked.previewId}),{code:'REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY'});
    generation = 'a'.repeat(64);
    const admitted = await runRebuild(d,{...req,preview:true});
    assert.equal(admitted.allowed,true);
    assert.equal(admitted.nodes.find(n => n.nodeId === hex(1)).accountExitChange,'xray-unchanged');
    assert.ok(!JSON.stringify(admitted).includes('10.255.16.'));
    await assert.rejects(runRebuild(d,req),{code:'REBUILD_PREVIEW_REQUIRED'});
    generation = 'b'.repeat(64);
    await assert.rejects(runRebuild(d,{...req,expectedPreview:admitted.previewId}),{code:'REBUILD_PREVIEW_CHANGED'});
    assert.deepEqual(trace,[]);
    const fresh = await runRebuild(d,{...req,preview:true});
    await runRebuild(d,{...req,expectedPreview:fresh.previewId});
    assert.deepEqual(trace,[actualPlan(old,next)]);
    desired = compose(2,0,0);
    const withdrawal = await runRebuild(d,{...req,preview:true});
    assert.equal(withdrawal.accountExitPreviewOnly,true);
    await assert.rejects(runRebuild(d,{...req,expectedPreview:withdrawal.previewId}),{code:'REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY'});
    assert.equal(trace.length,1);
});

test('one-shot transaction joins exact map CAS only after host ACK and independent observation', async t => {
    const mongoose = require('mongoose');
    const { BSON } = mongoose.mongo;
    const entry = new mongoose.Schema({ipAddress: String, port: Number}, {_id:false});
    const validator = mongoose.model('AccountApplyStateFixture',new mongoose.Schema({
        [field]: { type:[entry], default:undefined },
    }));
    const move = plan(original,switched,prepared,prepared);
    const first = receipt(original,move.beforeMainSha256), next = receipt(switched,move.afterMainSha256,successor);
    for (const cut of ['none','transaction unavailable','lost DB ACK','wrong observed digest','wrong observed generation','lost owner after readback']) await t.test(cut,async()=>{
        const state = { _id: new mongoose.Types.ObjectId(), [field]: original, unrelated: 'untouched' };
        const trace = [];
        let durable = BSON.serialize(state), pending, active;
        const session = { transaction: { transition(state) { assert.equal(state,'TRANSACTION_COMMITTED'); active=false; } },
            startTransaction(options) { assert.equal(options.readConcern.level,'snapshot'); active=true; trace.push('begin'); },
            inTransaction: () => active,
            async abortTransaction() { active=false; trace.push('abort'); },
            async endSession() { assert.equal(active,false); trace.push('end'); },
        };
        const State = { schema: validator.schema, hydrate: row => validator.hydrate(row),
            db: { async startSession() { return session; }, getClient: () => ({ db: name => ({
                async command(command,options) {
                    assert.equal(name,'admin'); assert.equal(options.session,session);
                    assert.equal(command.commitTransaction,1); assert.equal(command.writeConcern.w,'majority');
                    durable=pending; trace.push('commit');
                    if(cut==='lost DB ACK') throw Error('lost DB ACK');
                    return {ok:1};
                },
            })}) },
            collection: {
                async findOne(selector,options) {
                    assert.deepEqual(selector,{_id: state._id}); assert.equal(options.raw,true);
                    if(options.session){
                        assert.equal(options.session,session); assert.equal(active,true); trace.push('read/session');
                        if(cut==='transaction unavailable')throw Error('transaction unavailable');
                        return pending??durable;
                    }
                    assert.equal(options.readConcern.level,'majority'); trace.push('read/majority'); return durable;
                },
                async updateMany(selector,update,options) {
                    assert.equal(options.session,session); assert.equal(active,true);
                    assert.deepEqual(selector._id,state._id);
                    assert.equal(selector.$expr.$eq[0],'$$ROOT');
                    assert.deepEqual(BSON.serialize(selector.$expr.$eq[1].$literal),durable);
                    assert.deepEqual(update,{$set:{[field]:switched}});
                    pending=BSON.serialize({...BSON.deserialize(durable),[field]:switched}); trace.push('DB write');
                    return {acknowledged:true,matchedCount:1,modifiedCount:1};
                },
            },
        };
        const publish=await prepareAccountMapSettlement(State,state,switched);
        let observed = false;
        const execute=applyAccountMapOnce({plan:move,backupId,proof:first,
            verify:async()=>!(observed&&cut==='lost owner after readback'),retain:()=>trace.push('retain'),
            async mutate(input){
                assert.deepEqual(input,{profileSha256:move.beforeMainSha256,before:original,after:switched,generation:predecessor});
                trace.push('host write'); return next;
            },
            async observe(input){
                assert.deepEqual(input,{profileSha256:move.afterMainSha256,rows:switched});
                observed=true; trace.push('host observe');
                if(cut==='wrong observed digest')return {...next,profileSha256:'0'.repeat(64)};
                if(cut==='wrong observed generation')return {...next,generation:'0'.repeat(64)};
                return next;
            },
            settle:apply=>publish(async()=>{},apply), dispose:async()=>trace.push('dispose'),
        });
        if(cut==='none')await execute;
        else if(cut==='transaction unavailable')await assert.rejects(execute,/transaction unavailable/);
        else await assert.rejects(execute,{code:'REBUILD_L2TP_APPLY_NETWORK_OUTCOME_UNKNOWN',retryAllowed:false});
        await assert.rejects(publish(async()=>{},async()=>assert.fail('no retry')),{code:'REBUILD_L2TP_STATE_TRANSITION'});
        const complete=['read/majority','begin','read/session','host write','host observe','DB write','read/session','commit','end','read/majority'];
        const refused=['read/majority','begin','read/session','host write','host observe','abort','end','read/majority','retain'];
        const expected={none:[...complete,'dispose'],'lost DB ACK':[...complete,'retain'],
            'transaction unavailable':['read/majority','begin','read/session','abort','end','read/majority'],
            'wrong observed digest':refused,'wrong observed generation':refused,'lost owner after readback':refused};
        assert.deepEqual(trace,expected[cut]);
        assert.deepEqual(BSON.deserialize(durable),{...state,[field]:trace.includes('commit')?switched:original});
    });
});

// Real service, coordinator, composer and singleton lock. Model only the
// enrollment/inventory reads, State transaction and remote peer transport.
async function serviceMapFixture(t, desired) {
    const Module = require('node:module'), { readFileSync } = require('node:fs');
    const { appliedLink } = require('../rebuildAppliedLink');
    const { makeLocks } = require('../rebuildLocks');
    const { profileBytes, profileSha256 } = require('../rebuildTransport');
    const build = values => composeRebuildProfilesWithAccountExits({...source,resolveAccountExit,
        controlPlaneAddresses:[...source.controlPlaneAddresses,...source.nodes.map(node=>node.ip)],
        accountExitsByRelay:{[hex(1)]:values.map((exit,i)=>({ipAddress:`10.255.16.${2+i}`,
            exit:exit ? {nodeId:hex(exit),relayGeo:false} : null}))}});
    const before = build([2,3,0]), after = build(desired), transition = actualPlan(before,after);
    assert.ok(transition);
    const owner = hex(1), rows = ordered(before), next = ordered(after);
    const pre = { ...source.followRelayStates[0], backupId, rebuildMachineId:'a'.repeat(32),
        clientCidr:'10.255.16.0/24', fwmark:77, routeTable:177, [field]:rows };
    const links = source.links.map(row => ({...row,rebuildApplied:appliedLink(row)}));
    const exits = new Map([[owner,desired.map((exit,i) => ({ipAddress:`10.255.16.${2+i}`,
        exit:exit ? {nodeId:hex(exit),relayGeo:false} : null}))]]);
    const query = value => ({select(){return this;},read(){return this;},readConcern(){return this;}, lean:async()=>value});
    let generation = predecessor, current = before, live = rows, lockRow, recheckGeneration, exactMainReadbacks=0;
    const events = [], lockOptions = [];
    const locks = makeLocks({
        async insertOne(row) { assert.equal(lockRow,undefined); lockOptions.push(row.allowStaleUnlock); lockRow=row; return {acknowledged:true}; },
        async findOne(filter) { return lockRow && (filter.token===undefined||filter.token===lockRow.token) ? {...lockRow} : null; },
        async deleteMany(filter) { assert.equal(filter.token,lockRow.token); lockRow=undefined; return {acknowledged:true,deletedCount:1}; },
    });
    const bound = { listMode:true, binding:{machineId:pre.rebuildMachineId}, async check(){} };
    const never = () => assert.fail('unexpected legacy or remote writer');
    const overrides = {
        './rebuildTransport': {...require('../rebuildTransport'), hasAccountMapReceiver:()=>true},
        './rebuildRelayEffectAuthority': {...require('../rebuildRelayEffectAuthority'),
            readRelayAuthority:async()=>({}), captureRelayEffect:(_env,_store,_snapshot,id)=>id===owner?bound:undefined},
        './rebuildRelayAccountInventory': {...require('../rebuildRelayAccountInventory'), readRelayAccountExits:async()=>exits},
        './configGenerator': {buildPanelInlineCertificate:()=>null},
        './rebuildAccountApply': {...require('../rebuildAccountApply'), async prepareAccountMapSettlement(_state,previous,desiredRows) {
            assert.deepEqual(previous,pre);
            assert.deepEqual(desiredRows,next);
            return async (verify,dispatch) => {
                await verify();
                if(recheckGeneration)generation=recheckGeneration;
                await dispatch();
                events.push('settled');
            };
        }},
    };
    const file = require.resolve('../rebuildService'), m = new Module(file,module);
    m.filename=file;
    m.paths=module.paths;
    const load = m.require.bind(m);
    m.require = name => Object.hasOwn(overrides,name) ? overrides[name] : load(name);
    m._compile(readFileSync(file,'utf8'),file);
    const peer = id => {
        const read = async profile => current.profiles.find(p=>p.nodeId===id&&p.profile===profile).config;
        return {read, async readExact(profile,digest) {
            const config=await read(profile);
            assert.equal(profileSha256(profileBytes(config)),digest);
            if(current===after&&id===owner&&profile==='main')exactMainReadbacks++;
            return config;
        }, async requireSupportedCore(){return '26.3.27';}, async close(){}, stagePair:never,putPair:never,
        async checkActivation(input){assert.equal(input.reattestRuntime,false);} };
    };
    let afterAckDrift = false;
    const db = {};
    const service = m.exports.createRebuildService({
        Link:{db,find:()=>query(links)}, Node:{find:()=>query(source.nodes)},
        State:{db,find:()=>query([pre]),schema:{path:key=>key===field}},L2tpUser:{}, locks, cache:{},
        sync:{_getUsersForNode:async()=>[]}, env:{C3_REBUILD_ENABLED:'true',PANEL_DOMAIN:'192.0.2.100'},
        assertNoRelayAccountIntent:async()=>{assert.ok(lockRow);}, createRelayDirect:never,
        connect:async node=>peer(String(node._id)),
        connectBoundRelay:(_node,_binding,verify)=>({...peer(owner),async attest(){await verify();},
            async checkAccountNetwork(){await verify();return 'e'.repeat(64);},
            async observeAccountPorts(){return {code:0,stderr:'',stdout:''};},
            async observeApplyAccountMap({rows,profileSha256}){
                await verify(); assert.deepEqual(rows,live);
                assert.equal(profileSha256,current===before?transition.beforeMainSha256:transition.afterMainSha256);
                events.push('read'); return receipt(live,profileSha256,generation);
            },
            async applyAccountMap(input){
                await verify(); assert.deepEqual(input,{before:rows,after:transition.kind==='profiles'?transition.beforeProfileMap:next,
                    profileSha256:transition.beforeMainSha256,generation});
                events.push('map-write'); live=input.after;
                generation=afterAckDrift?'f'.repeat(64):successor;
                return receipt(live,input.profileSha256,successor);
            },
            async applyAccountProfiles(pair,input){
                await verify(); assert.equal(transition.kind,'profiles');
                assert.deepEqual(input,{before:transition.beforeProfileMap,after:next,proof:'e'.repeat(64)});
                assert.deepEqual(pair,after.profiles.filter(row=>row.nodeId===owner));
                current=after; live=next; events.push('profiles');
            },
        }),
    });
    const req = {linkId:hex(20)};
    t.after(()=>{assert.ok(lockOptions.every(value=>value===true),'ordinary stock stale-unlock options');});
    return {service,events,lockOptions,preview:()=>service.execute({...req,preview:true}),
        confirm:(preview,verify)=>service.execute({...req,expectedPreview:preview.previewId},verify),
        replaceGeneration:value=>{generation=value;}, driftAfterAck:()=>{afterAckDrift=true;},
        driftInSettlement:value=>{recheckGeneration=value;},exactMainReadbacks:()=>exactMainReadbacks};
}

test('service: ordinary accounts use stock lock options, bind the map generation and refuse held Full Sync',async t=>{
    const f=await serviceMapFixture(t,[2,3,3]);
    const preview=await f.preview();
    assert.equal(preview.allowed,true);
    // Same original map rows and network proof after an external A -> B -> A.
    f.replaceGeneration('c'.repeat(64));
    await assert.rejects(f.confirm(preview),{code:'REBUILD_PREVIEW_CHANGED'});
    assert.equal(f.lockOptions[1],true);
    assert.ok(f.events.every(event=>event==='read'));
    const fresh=await f.preview();
    await assert.rejects(f.service.locks.run(verify=>f.confirm(fresh,verify)),{code:'REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY'});
    assert.ok(f.events.every(event=>event==='read'));
    f.driftInSettlement('d'.repeat(64));
    await assert.rejects(f.confirm(fresh),{code:'REBUILD_PREVIEW_CHANGED'});
    assert.ok(f.events.every(event=>event==='read'));
    await f.confirm(await f.preview());
    assert.deepEqual(f.events.slice(-3),['map-write','read','settled']);
});

test('service: ordinary withdrawal stages only after matching independent map-generation readback',async t=>{
    for(const bad of [false,true])await t.test(bad?'ABA after ACK':'exact successor',async t=>{
        const f=await serviceMapFixture(t,[2,0,0]);
        const preview=await f.preview();
        assert.equal(preview.allowed,true);
        if(bad){
            f.driftAfterAck();
            await assert.rejects(f.confirm(preview),{code:'REBUILD_L2TP_APPLY_NETWORK_OUTCOME_UNKNOWN',retryAllowed:false});
            assert.deepEqual(f.events.slice(-2),['map-write','read']);
        }else{
            await f.confirm(preview);
            assert.deepEqual(f.events.slice(-5),['map-write','read','profiles','read','settled']);
        }
    });
});

test('service: ordinary DIRECT account pair refuses a lost MAIN mark ACK before writing the map or profiles',async t=>{
    const f=await serviceMapFixture(t,[2,0,0]);
    const {configureMainDrift}=require('../mainDrift');
    const attempts=[];
    configureMainDrift({collection(){return {
        async findOne(){return null;},
        async updateMany(filter,{$set},options){
            assert.equal(options.writeConcern.w,'majority');
            assert.equal($set.source,'apply');
            attempts.push(filter._id);
            throw new Error('private fixture details');
        },
    };}},{enabled:true});
    t.after(()=>configureMainDrift(undefined,{enabled:false}));
    const preview=await f.preview();
    assert.equal(preview.allowed,true);
    assert.deepEqual(attempts,[]);
    await assert.rejects(f.confirm(preview),{
        code:'C3_MAIN_DRIFT_MARK_UNCONFIRMED',message:'C3_MAIN_DRIFT_MARK_UNCONFIRMED',
    });
    assert.equal(attempts.length,1);
    assert.ok(f.events.every(event=>event==='read'));
});

test('service: ordinary DIRECT account pair confirms only after the exact MAIN readback',async t=>{
    const f=await serviceMapFixture(t,[2,0,0]);
    const {configureMainDrift}=require('../mainDrift');
    const writes=[];
    configureMainDrift({collection(){return {
        async findOne(){return null;},
        async updateMany(query,{$set},options){
            writes.push({query,set:$set,upsert:options.upsert,readbacks:f.exactMainReadbacks()});
            if(options.upsert)return {acknowledged:true,matchedCount:0,modifiedCount:0,upsertedCount:1,upsertedId:query._id};
            return {acknowledged:true,matchedCount:1,modifiedCount:1};
        },
    };}},{enabled:true});
    t.after(()=>configureMainDrift());
    const preview=await f.preview();
    assert.equal((await f.confirm(preview)).allowed,true);
    assert.equal(writes.length,2);
    const [mark,confirmation]=writes;
    assert.equal(mark.upsert,true);
    assert.equal(mark.query._id,hex(1));
    assert.equal(mark.readbacks,0);
    assert.equal(confirmation.upsert,false);
    assert.equal(confirmation.query._id,hex(1));
    assert.equal(confirmation.query.$expr.$eq[1].$literal,mark.set.revision);
    assert.equal(confirmation.set.basis,'readback');
    assert.equal(confirmation.set.status,'awaiting');
    assert.equal(confirmation.readbacks,1);
    assert.equal(f.events.at(-1),'settled');
});
