'use strict';
// Fixture only: actual route registrations, guards and renderers. No VM entry point.
const fs = require('node:fs');
const net = require('node:net');
const cp = require('node:child_process');
const assert = require('node:assert/strict');
const path = require('node:path');
const { createRequire } = require('node:module');
const { spawnSync } = cp;
const root = path.resolve(process.env.FIVE_APP || path.join(__dirname, '../..'));
const product = createRequire(path.join(root, 'index.js'));
const get = id => product('./' + id);
const node = 'a'.repeat(24), adminId = 'e'.repeat(24), link = '9'.repeat(24);
const stage = process.env.FIVE_STATE;
const hostCounts = process.env.FIVE_HOST_COUNTS ? JSON.parse(process.env.FIVE_HOST_COUNTS) : null;
const insertTrace = process.env.FIVE_INSERT_TRACE === '1';
assert.ok(!(hostCounts && insertTrace));
if (hostCounts) {
    assert.deepEqual(Object.keys(hostCounts).sort(),['active','after','before','ipsecBusy','ipsecIdle','unavailable']);
    assert.ok(Object.entries(hostCounts).every(([phase,count])=>phase==='unavailable' ? count===null : Number.isSafeInteger(count) && count>=0));
    assert.notEqual(process.env.FIVE_DIAGNOSTICS,'1','retained output must stay value-free');
}
assert.ok(stage && fs.statSync(stage).isDirectory(), 'private FIVE_STATE required');
assert.notEqual(fs.readlinkSync('/proc/self/ns/net'), process.env.FIVE_OUTER_NET);
assert.ok(process.env.FIVE_OUTER_NET && /^net:\[\d+\]$/.test(process.env.FIVE_OUTER_NET));
assert.deepEqual(Object.keys(require('node:os').networkInterfaces()), ['lo']);
for (const family of ['-4','-6']) {
    const result = spawnSync('ip', [family, 'route', 'show'], { encoding: 'utf8' });
    assert.equal(result.status, 0);
    assert.equal(result.stdout, '');
}
assert.equal(fs.realpathSync(path.join(root,'node_modules')), '/home/leon/c3-1677-fork-simple/node_modules');
assert.match(process.version, /^v(?:20|22)\./);
Object.assign(process.env, { NODE_ENV: 'production', C3_REBUILD_ENABLED: 'true', C3_REBUILD_RELAY_RESERVE: '1',
    PANEL_DOMAIN: '127.0.0.1', ACME_EMAIL: 'offline@example.invalid', ENCRYPTION_KEY: 'fixture-only-secret-'.repeat(2),
    SESSION_SECRET: 'fixture-only-session-signing', PANEL_IP_WHITELIST: '127.0.0.1' });
if (insertTrace) process.env.C3_REBUILD_L2TP_RELAYS_JSON='[]';
// No outbound connect (even to namespace-local port), and no application subprocess.
const unavailable = (code = 'FIXTURE_BACKEND_UNAVAILABLE') => Object.assign(new Error(code), { code });
let externalAttempts = 0;
const forbid = () => { externalAttempts++; throw unavailable('FIXTURE_UNEXPECTED_EFFECT'); };
net.Socket.prototype.connect = forbid;
for (const method of ['spawn', 'exec', 'execFile', 'fork', 'spawnSync', 'execFileSync', 'execSync']) cp[method] = forbid;
function inject(rel, exports) {
    const filename = product.resolve('./' + rel);
    assert.ok(!require.cache[filename], `already loaded: ${rel}`);
    require.cache[filename] = { id: filename, filename, loaded: true, exports };
}
const noop = () => {};
const nothing = async () => null;
const effects = Object.create(null);
const hit = key => { effects[key] = (effects[key] || 0) + 1; };
const diagnostic = [];
const logger = new Proxy({}, {get: (_o,k) => k === 'info' || k === 'debug' ? noop : (...args) => {
    if (process.env.FIVE_DIAGNOSTICS === '1') diagnostic.push(String(args[0]).slice(0, 300));
}});
inject('src/utils/logger', logger);
inject('src/classicSettings', { stateDirectory: stage, logDirectory: stage });
const cache = new Proxy({ redis: null, getActiveNodes: nothing, setActiveNodes: nothing, getSubscription: nothing,
    setSubscription: nothing, isConnected: () => false }, { get: (o, k) => o[k] ?? nothing });
inject('src/services/cacheService', cache);
inject('src/services/webhookService', { EVENTS: { USER_CREATED: 'fixture-user-created' }, emit: noop });
inject('src/services/uaStatsService', { track: noop });

const replica = new Map(), groups = new Map(), subscribers = new Map(), links = new Map(), batches = new Map();
const settings = { deployment: { completed: true }, subscription: {}, loadBalancing: { hideOffline: false } };
const same = (a,b) => a == null || b == null ? a == null && b == null : String(a) === String(b);
const { isDeepStrictEqual } = require('node:util');
const matches = (value, filter) => Object.entries(filter).every(([key,x]) => {
    if (key === '$or') return x.some(f => matches(value,f));
    if (key === '$expr') {
        assert.deepEqual(x.$eq?.[0], '$$ROOT');
        return isDeepStrictEqual(value,x.$eq[1].$literal);
    }
    const v = key.split('.').reduce((cur,k)=>cur?.[k],value);
    if (x && Object.hasOwn(x,'$exists') && (v !== undefined) !== x.$exists) return false;
    if (x && Object.hasOwn(x,'$eq')) return isDeepStrictEqual(v,x.$eq);
    if (x && Object.hasOwn(x,'$exists')) return true;
    if (x && Object.hasOwn(x,'$ne')) return !same(v,x.$ne);
    if (x && Object.hasOwn(x,'$in')) return x.$in.some(item=>same(v,item));
    return same(v,x);
});
const find = (data, filter = {}) => [...data.values()].filter(value => matches(value,filter));
function query(read) {
    let asPlain = false, populateGroups = false;
    const resolve = () => {
        const data = read();
        if (data == null) return data;
        function materialize(value) {
            if (!value?.toObject) return value;
            const row = value.toObject({ transform: false });
            if (populateGroups) row.groups = row.groups?.map(id => groups.get(String(id))?.toObject() ?? id);
            if (!asPlain) {
                const doc = value.constructor.hydrate(value.toObject({ transform: false }));
                if (populateGroups) {
                    // The model normally marks populated paths itself; expose the exact modeled roster.
                    const original = doc.toObject.bind(doc);
                    doc.toObject = opts => ({ ...original(opts), groups: row.groups });
                }
                return doc;
            }
            return row;
        }
        return Array.isArray(data) ? data.map(materialize) : materialize(data);
    };
    const q = { async exec() { return resolve(); }, then(y,n) { return this.exec().then(y,n); },
        lean() { asPlain = true; return this; }, populate(field) { populateGroups ||= field === 'groups'; return this; } };
    for (const k of ['select','sort','read','readConcern','setOptions','maxTimeMS','collation','session','limit']) q[k] = () => q;
    return q;
}
const mongoose = product('mongoose');
mongoose.set('bufferCommands', false);
const Settings = get('src/models/settingsModel');
Settings.get = async () => settings;
Settings.findById = () => query(() => settings);
const Admin = get('src/models/adminModel');
Admin.findById = id => query(() => String(id) === adminId ? { _id: adminId, username: 'fixture-admin', authVersion: 1 } : null);
Admin.findOne = () => query(() => null);
const Node = get('src/models/hyNodeModel');
const Group = get('src/models/serverGroupModel');
const User = get('src/models/hyUserModel');
const Link = get('src/models/cascadeLinkModel');
const State = get('src/modules/relay-l2tp/models/relayL2tpStateModel');
const roles = new Map([['P','b'.repeat(24)], ['R1',node], ['R2','c'.repeat(24)], ['A','d'.repeat(24)], ['B','f'.repeat(24)]]);
for (const [Model, map] of [[Node, replica], [Group, groups], [User, subscribers]]) {
    Model.find = f => query(() => find(map, f));
    Model.findById = id => query(() => map.get(String(id)) ?? null);
    Model.findOne = f => query(() => find(map, f)[0] ?? null);
    Model.countDocuments = f => query(() => find(map, f).length);
    Model.prototype.save = async function () {
        if (Model === Node && roles.has(this.name)) this._id = roles.get(this.name);
        if (Model === User) {
            this.xrayUuid ||= 'd1b11000-1111-4111-8111-123456789abc';
            this.subscriptionToken ||= '1234567890abcdef';
        }
        await this.validate();
        map.set(String(this._id), this);
        hit(`${Model.modelName}:save`);
        return this;
    };
}
Node.findByIdAndUpdate = (id, update) => query(() => {
    const doc = replica.get(String(id));
    if (doc) { for (const [k, v] of Object.entries(update.$set || update)) doc.set(k, v); hit('node:update'); }
    return doc;
});
Link.find = f => query(() => find(links,f));
Link.findOne = f => query(() => find(links,f)[0] ?? null);
Link.prototype.save = async function () {
    await this.validate();
    if (links.size === 0) this._id=link;
    links.set(String(this._id),insertTrace ? Link.hydrate(this.toObject({transform:false})) : this);
    hit('link:modeled-save');
    if (insertTrace) writeInsertModel();
    return this;
};
const { BSON }=mongoose.mongo;
function records(map,filter,{ raw }={}) {
    let max=Infinity;
    const cursor={ limit(n){max=n;return cursor;}, async *[Symbol.asyncIterator](){ yield* await cursor.toArray(); }, async toArray(){
        return find(map,filter).slice(0,max).map(doc=>{
            const value=doc.toObject({transform:false}); return raw?BSON.serialize(value):value;
        });
    }};
    return cursor;
}
Node.collection.find = (filter,opts) => records(replica,filter,opts);
Link.collection.find = (filter,opts) => records(links,filter,opts);
Link.collection.countDocuments = async filter => find(links,filter).length;
const db = Link.db;
const batchCollection = {
    async findOne(filter) { return find(batches,filter)[0] ?? null; },
    async insertOne(row) { assert.ok(!batches.has(row._id)); batches.set(row._id,row); return { acknowledged:true, insertedId:row._id }; },
};
const accountCollectionName = get('src/services/rebuildRelayDirectory').collectionName;
const noOwner = {
    async findOne(filter, options) {
        if (filter._id === 'directory') {
            if (!options.session) assert.equal(options.readConcern.level,'majority');
            else assert.ok(options.session.inTransaction());
            return structuredClone(directory);
        }
        assert.ok(['apply','pending'].includes(filter._id));
        assert.equal(options.readPreference, 'primary'); assert.equal(options.readConcern.level, 'majority');
        return null;
    },
};
const deleteLocks = { async findOne(filter, options) {
    if (filter._id === 'apply') return noOwner.findOne(filter,options);
    assert.deepEqual(filter, { $expr: { $ne: [{ $ifNull: ['$healthOnly', false] }, true] } });
    assert.equal(options.readPreference, 'primary'); assert.equal(options.readConcern.level, 'majority');
    hit('delete-precheck:modeled-lock-read');
    return null;
} };
// Absent optional inventory in this synthetic opening. Unknown collection
// names still fail closed; the stock dependency scanner decides coverage.
const emptyInsertCensus = new Set([accountCollectionName,'cascaderoutegroups','relayl2tpstates','l2tpusers',
    'cascadetopologystates','topologycreateintents','topologyoperations','l2tpoperations','remoteadmissions',
    'topologyconfigowners','nodeoperationlocks']);
db.db = { collection(name) {
    if (name==='c3_rebuild_chain_drafts') return batchCollection;
    if (hostCounts && name===accountCollectionName) return noOwner;
    if (insertTrace && emptyInsertCensus.has(name)) return {
        ...(name===accountCollectionName&&noOwner),
        find(_filter,options) {
            assert.ok(options.raw && options.readPreference==='primary' && options.readConcern.level==='majority');
            hit('insert:modeled-empty-census-read');
            return records(new Map(),{},options);
        },
    };
    if ((hostCounts || insertTrace) && name==='c3_rebuild_locks') return deleteLocks;
    if ((hostCounts || insertTrace) && name==='hynodes') return Node.collection;
    if ((hostCounts || insertTrace) && name==='cascadelinks') return Link.collection;
    throw unavailable();
} };
db.startSession = async () => {
    let active=false;
    return { startTransaction(){assert.ok(!active);active=true;}, inTransaction:()=>active,
        async endSession(){active=false;}, async abortTransaction(){active=false;},
        transaction:{ transition(next){assert.equal(next,'TRANSACTION_COMMITTED');active=false;} } };
};
db.getClient = () => ({ db(name){ assert.equal(name,'admin'); return { async command(command,{session}){
    assert.equal(command.commitTransaction,1); assert.ok(session.inTransaction());
    hit(installed && disabled ? 'remove:modeled-commit' : 'chain:modeled-commit'); return {ok:1};
} }; } });
// Model only the lock and seal effects for the stock draft planner/transaction.
const fakeRetain = () => { throw unavailable(); };
get('src/services/rebuildLocks').applyWriterVerifier = connection => {
    assert.equal(connection,db); return async ()=>{};
};
get('src/services/rebuildMongoOnlyLocks').mongoOnlyWriter = retain => {
    assert.equal(retain,fakeRetain);
    return { async seal(connection,session){ assert.equal(connection,db); assert.ok(session.inTransaction()); hit('chain:modeled-seal'); }, committed:noop };
};
const roleGuard = get('src/services/rebuildRelayRoleGuard');
roleGuard.withNodeWrite = async (id, fn) => {
    hit('node-write:modeled-fence');
    return fn({}, replica.get(String(id)), async () => {}, {});
};
const userCreation = get('src/services/hyUserCreation');
userCreation.withUserCreation = async fn => fn();
userCreation.assertNewUserId = async () => {};
const sync = get('src/services/syncService');
sync.addUserToAllXrayNodes = async () => hit('subscriber-publication:modeled');
sync.updateNodeConfig = async (_card, opts) => { hit('managed-sync:modeled'); opts?.onStarted?.(); };
sync.finishXraySetup = async card => {
    hit('setup:modeled-finish'); card.status = 'online'; card.agentVersion = '1.5.1';
    return { success: true, logs: [], xray_status: 'online' };
};
const xray = get('src/services/xrayNodeAutoSetup');
const setupMains = new Map();
if (hostCounts) {
    const nodeSetup = get('src/services/nodeSetup');
    const { generateXrayConfigWithApi } = get('src/services/configGenerator');
    const bridgeSeed = get('src/services/xraySetupRuntime').seedBridgeMainCommand;
    const seeds = [...bridgeSeed.matchAll(/\{"inbounds":\[\],"outbounds":\[\{"tag":"block","protocol":"blackhole"\}\],"routing":\{"rules":\[\]\}\}/g)];
    assert.equal(seeds.length,1);
    const setupRail = (card, options, bridge) => {
        assert.equal(xray.isXrayBridge(card), bridge);
        assert.equal(options.restartService, !bridge);
        assert.equal(options.exitOnly === true, bridge);
        if (!bridge) {
            const users = card.name === 'P' ? find(subscribers, { enabled:true }) : [];
            setupMains.set(String(card._id), JSON.parse(generateXrayConfigWithApi(card, users)));
        } else setupMains.set(String(card._id), JSON.parse(seeds[0][0]));
        hit(bridge ? 'setup:stock-role/modeled-host-exit-only' : 'setup:stock-role/generated-main/modeled-host');
        return { success:true, logs:[] };
    };
    nodeSetup.setupXrayNode = async (card, options) => setupRail(card, options, true);
    nodeSetup.setupXrayNodeWithAgent = async (card, options) => setupRail(card, options, false);
} else {
    xray.setupXrayForRole = async () => { hit('setup:modeled-exec'); return { success: true, logs: [] }; };
}
const setupId = get('src/services/nodeSetupIdentity');
setupId.withSetupIdentity = async (_card, fn) => fn();
setupId.verifySetupIdentity = async () => {};
const ident = get('src/services/rebuildPortalIdentity');
const pinned = new Map();
const fp = 'SHA256:' + 'A'.repeat(43), tag = '"' + 'e'.repeat(64) + '"';
const intent = id => ({ nodeId:id, endpoint:{host:replica.get(id).ip,port:22,username:'root'}, endpointTag:tag,
    status:pinned.has(id)?'pinned':'unbound', pinnedFingerprint:pinned.get(id) ?? null });
ident.readPortalIdentity = async id => intent(id);
ident.probePortalIdentity = async id => ({ nodeId:id, endpointTag:tag, fingerprint:fp, pinnedFingerprint:pinned.get(id) ?? null, changed:false });
ident.enrollPortalIdentity = async (id, match, body) => {
    assert.equal(match, tag); assert.equal(body.sshHostKeySha256, fp);
    hit('identity:modeled-pin'); pinned.set(id,fp);
    const card=replica.get(id);
    card.machineId=(String([...roles.values()].indexOf(id)+1)).repeat(32);
    card.sshHostKeySha256='b'.repeat(64);
    return { nodeId:id, status:'pinned' };
};
get('src/models/realityGuardPolicy').isGloballyEnabled = async () => false;

let granted = false, installed = false, account = false, disabled = false;
const login = 'testb-fork-lac', machineId = 'd'.repeat(32), pin = 'b'.repeat(64);
const challenge1 = '1'.repeat(64), challenge2 = '2'.repeat(64), continuation = '4'.repeat(64);
const privateSentinel = 'fixture-private-do-not-project';
const admission = {
    async perform({ action, nodeId, actor, sessionId, challenge, installContinuation }) {
        assert.equal(nodeId,node); assert.equal(actor,'fixture-admin'); assert.equal(sessionId,'fixture-session');
        hit('admission-' + action);
        if (challenge === 'f'.repeat(64)) throw Object.assign(unavailable('REBUILD_L2TP_GRANT_OUTCOME_UNKNOWN'), { outcome:'unknown', retryAllowed:false, privateSentinel });
        if (action !== 'probe') assert.equal(challenge, action === 'verify' ? challenge1 : challenge2);
        if (action === 'confirm') granted = true;
        return { nodeId, host:replica.get(node).ip, port:22, username:'root', sshHostKeySha256:pin, machineId,
            challenge:action === 'probe' ? challenge1 : challenge2, sshHostKeyType:'ssh-ed25519',
            ...(installContinuation && { continuationTicket:continuation }), privateSentinel };
    },
    consumeInstallContinuation(value) { assert.equal(value.continuationTicket, continuation); hit('continuation:modeled'); return { modeled:true }; },
};
const installedState = { _id:'7'.repeat(24), node, status:'installed', desiredState:'installed', routingMode:'follow-relay',
    routingVersion:1, secretRevision:1, backupId:'6'.repeat(32), rebuildMachineId:machineId,
    rebuildInstallToken:'77777777-1111-4111-8111-000000000001', installedAt:new Date('2026-01-01T00:00:00Z'),
    clientCidr:'10.253.64.0/24', tproxyPort:25080, fwmark:410, routeTable:411,
    localAddress:'10.253.64.1',poolStart:'10.253.64.10',poolEnd:'10.253.64.250',pskEncrypted:'fixture-psk-envelope' };
const estimate = { nodeId:node, confirmable:true, activeSessions:0, activeIpsec:0, accountCount:1 };
State.findOne = () => query(() => installed ? { status:'installed', desiredState:'installed' } : null);
State.find = () => query(() => []);
const census = get('src/routes/panel/rebuildL2tpSessionCensus');
const L2tpUser = get('src/modules/relay-l2tp/models/l2tpUserModel');
const relayUsers = new Map();
let directory, censusCount = 0, removal, accounts;
function modelAccount(name, password, offset) {
    const passwordEncrypted=get('src/modules/relay-l2tp/services/secretBoxService').encrypt(password,process.env.ENCRYPTION_KEY);
    const row={_id:String(offset).padStart(24,'0'), relayNode:node, login:name, ip:`10.253.64.${offset}`,
        enabled:true, passwordEncrypted, desiredRevision:1, appliedRevision:1, syncStatus:'synced'};
    relayUsers.set(row._id,row);
    directory.accounts.push(get('src/services/rebuildRelayDirectory').logicalAccount(row));
}
if (hostCounts) {
    // Keep stock observer, authority validator, stable rereads and count decoder.
    // The bounded remote ACK and registry backing are modeled; no DIRECT host writes.
    const registry = get('src/services/rebuildRelayGrantStore');
    registry.createRelayGrantStore = ({db:connection,env}) => {
        assert.equal(connection,db);
        return {async snapshot({nodeIds}={}) {
            if (nodeIds) assert.deepEqual(nodeIds,[node]);
            const { ip:host, ssh:{port,username} }=replica.get(node);
            const binding={nodeId:node,host,port,username,machineId,sshHostKeySha256:pin};
            return {env:{...env,C3_REBUILD_L2TP_INSTALL_ENABLED:'true',C3_REBUILD_L2TP_RELAYS_JSON:JSON.stringify([binding])},
                sourceFor:id=>id===node&&granted?'env':null};
        }};
    };
    get('src/services/rebuildRelayDirect').createRelayDirect = ({fence}) => ({
        async readSessionCount(input, verify) {
            assert.equal(verify, undefined, 'census must not acquire a writer');
            assert.equal(input.nodeId,node); assert.equal(input.backupId,installedState.backupId);
            assert.ok(installed && account && !disabled);
            assert.equal(input.currentUsers.length,2);
            await fence.check();
            const phases=['before','active','after','unavailable'];
            const phase=phases[censusCount++];
            assert.ok(phase);
            hit('census:host-parser/modeled-ssh-'+phase);
            const activeSessions=hostCounts[phase], activeIpsec=hostCounts[phase==='active'?'ipsecBusy':'ipsecIdle'];
            return {activeSessions,activeIpsec,census:activeSessions===null?null:'5'.repeat(64)};
        },
        async close(){hit('census:modeled-close');},
    });
    State.findOne = filter => query(() => installed && matches(installedState,filter) ? structuredClone(installedState) : null);
    State.find = filter => query(() => installed && matches(installedState,filter) ? [structuredClone(installedState)] : []);
    State.collection.findOne = async (filter, options) => {
        assert.ok(options.session?.inTransaction() || options.readConcern.level === 'majority');
        assert.ok(filter.node.$in.some(id=>String(id)===node));
        assert.ok(!Object.hasOwn(installedState,get('src/services/rebuildAccountExitGuard').APPLIED_ACCOUNT_MAP));
        return null;
    };
    L2tpUser.collection.findOne = async (filter, options) => {
        assert.ok(options.session?.inTransaction() || options.readConcern.level === 'majority');
        assert.ok(filter.relayNode.$in.some(id=>String(id)===node));
        assert.ok([...relayUsers.values()].every(row=>row.rebuildExit==null));
        return null;
    };
    L2tpUser.find = filter => query(() => structuredClone(find(relayUsers,filter)));
    L2tpUser.countDocuments = filter => query(() => find(relayUsers,filter).length);
    L2tpUser.deleteMany = async (filter,{session}) => {
        assert.ok(session.inTransaction());
        const rows=find(relayUsers,filter);
        assert.equal(rows.length,1);
        relayUsers.delete(rows[0]._id); hit('remove:modeled-account-delete');
        return {acknowledged:true, deletedCount:1};
    };
    State.updateMany = async (filter, update, {session}) => {
        assert.ok(session.inTransaction());
        assert.ok(matches(installedState,filter));
        Object.assign(installedState,update.$set);
        for (const key of Object.keys(update.$unset ?? {})) delete installedState[key];
        hit('remove:modeled-state-cas');
        return {acknowledged:true, matchedCount:1};
    };
    const relayGrantStore=registry.createRelayGrantStore({db,env:process.env});
    const locks={async run(fn){return fn(async()=>true,fakeRetain);}};
    let pending=null;
    accounts=get('src/services/rebuildRelayAccounts').createRebuildRelayAccounts({Link,Node,State,L2tpUser,
        env:process.env,relayGrantStore,locks,resolveRelayBinding:get('src/services/rebuildRelayAuthorization').resolveRelayBinding,
        store:{
            async pending(){return structuredClone(pending);},
            async assertNoPending(){assert.equal(pending,null);},
            async states(_session,includeApplied){
                assert.ok(installed); const states=[structuredClone(installedState)];
                return includeApplied?{states,appliedAccountIps:new Set()}:states;
            },
            async inventory(ids, target){
                assert.deepEqual(ids,[node]); assert.equal(target,login);
                return {nodes:[replica.get(node).toObject({transform:false})],
                    users:structuredClone([...relayUsers.values()]),directory:structuredClone(directory)};
            },
            async begin(intent){
                assert.equal(pending,null); assert.equal(intent.login,login);
                pending=structuredClone({_id:'pending',...intent}); hit('accounts:modeled-intent');
            },
            async verifyIntent(id,intent){assert.ok(id===pending?.intentId && isDeepStrictEqual(intent,pending));},
            async publish({intentId,intent,action,changes,recheck,verifyAuthority,directory:before}){
                await recheck(); await verifyAuthority();
                assert.ok(intentId===pending?.intentId && isDeepStrictEqual(intent,pending) && isDeepStrictEqual(before,directory));
                assert.equal(changes.length,1);
                const [{before:prior,after}]=changes;
                const id=prior?._id ?? '11'.padStart(24,'0');
                const logical=get('src/services/rebuildRelayDirectory').logicalAccount;
                if (action==='create') {
                    assert.ok(!relayUsers.has(id) && after.login===login && after.relayNode===node && after.enabled && !account);
                    account=true;
                } else {
                    assert.equal(action,'disable');
                    assert.ok(isDeepStrictEqual(relayUsers.get(id),prior) && prior.login===login && prior.relayNode===node && !after.enabled && !disabled);
                    disabled=true;
                }
                const row={_id:id,...prior,...after};
                relayUsers.set(id,row);
                directory.accounts=[...relayUsers.values()].map(logical);
                pending=null; hit(`accounts:stock-${action}/modeled-publish`);
            },
        },
        async createRelayDirect({fence}) {
            const check = async (installation,current,desired,verify,revoke) => {
                assert.equal(installation.nodeId,node); assert.equal(installation.backupId,installedState.backupId);
                assert.equal(current.length,account?2:1); assert.equal(desired.length,2);
                assert.equal(revoke,account?login:undefined);
                assert.equal(desired.find(row=>row.login===login)?.enabled,!account);
                await fence.check(); await verify();
            };
            return {
                async checkChap(...args){await check(...args); hit('accounts:modeled-ssh-check'); return {changed:true};},
                async syncChap(...args){await check(...args); hit('accounts:modeled-ssh-sync');
                    return account?{changed:true,complete:true,sessionsTerminated:hostCounts.after}:{changed:true};},
                async close(){hit('accounts:modeled-ssh-close');},
            };
        },
    });
    removal=get('src/services/rebuildRelayRemove').createRebuildRelayRemove({Link,Node,State,L2tpUser,
        env:process.env,relayGrantStore,locks,
        async createRelayDirect({fence}) {
            const plan=Object.freeze({fixture:true});
            const verifyInput = input => {
                assert.equal(input.nodeId,node); assert.equal(input.backupId,installedState.backupId);
                assert.equal(input.transit.length,2);
                assert.deepEqual(input.currentUsers.map(row=>[row.login,row.enabled]),[['relay-bootstrap',true],[login,!disabled]]);
            };
            return {
                async readSessionCount(input, verify){
                    verifyInput(input); await fence.check(); await verify(); hit('remove:modeled-ssh-census');
                    const busy=!disabled;
                    return {activeSessions:hostCounts[busy?'active':'after'], activeIpsec:hostCounts[busy?'ipsecBusy':'ipsecIdle'], census:'5'.repeat(64)};
                },
                async prepareRemove(input, verify){
                    assert.ok(disabled); verifyInput(input); assert.equal(input.expectedCensus,'5'.repeat(64));
                    await verify(); hit('remove:stock-planner/modeled-ssh-prepare'); return plan;
                },
                async remove(input, verify){
                    assert.equal(input,plan); assert.equal(installedState.status,'removing');
                    await verify(); hit('remove:modeled-ssh-effect'); return true;
                },
                async close(){hit('remove:modeled-ssh-close');},
            };
        },
    });
} else {
    census.observeRelaySessions = async (id, checkSession) => {
        assert.equal(id,node); assert.ok(installed && account && await checkSession());
        assert.ok(censusCount < 4);
        hit('census:modeled-host-count'); return [0, 1, 0, null][censusCount++];
    };
}
let composed;
async function aboutProfiles(ids) {
    const { compileRebuildGraph } = get('src/modules/relay-l2tp/domain/rebuildTopologyCompiler');
    const { composeRebuildProfiles, egressTag } = get('src/modules/relay-l2tp/services/rebuildTopologyComposer');
    const { profilePreview } = get('src/services/rebuildCoordinator');
    const { prepareLinks } = get('src/services/rebuildLinkKeys');
    const cards=ids.map(id=>replica.get(id).toObject({transform:false}));
    const roster=[...links.values()].map(row=>row.toObject({transform:false}));
    const graph=compileRebuildGraph({nodes:cards,links:roster,affectedNodeIds:ids,refuseAmbiguousDefault:true});
    const p=graph.byNodeId.get(roles.get('P')), r=graph.byNodeId.get(node);
    assert.equal(p.defaultLink.target,node);
    assert.equal(r.defaultLink.target,roles.get('B'));
    assert.equal(r.geoLinks.length,1);
    assert.equal(r.geoLinks[0].target,roles.get('A'));
    assert.deepEqual(r.geoLinks[0].domains,['full:geo.example.invalid']);
    const users=[...subscribers.values()].map(row=>row.toObject({transform:false}));
    const prepared=await prepareLinks(Link, roster);
    const profiles=composeRebuildProfiles({nodes:cards,links:prepared,affectedNodeIds:ids,
        usersByNode:{[roles.get('P')]:users}});
    const image=(id,profile)=>profiles.find(row=>row.nodeId===id&&row.profile===profile).config;
    const main=image(roles.get('P'),'main');
    assert.ok(main.inbounds.some(inbound=>inbound.port===443 && inbound.settings?.clients?.some(c=>c.id===users[0].xrayUuid)));
    assert.equal(main.routing.rules.find(rule=>rule.ruleTag==='rebuild-policy-default')?.outboundTag,egressTag(p.defaultLink));
    const relay=image(node,'main');
    const selectors=relay.routing.rules.filter(rule=>['rebuild-policy-geo-0-domain','rebuild-policy-default'].includes(rule.ruleTag));
    assert.deepEqual(selectors.map(rule=>rule.ruleTag),['rebuild-policy-geo-0-domain','rebuild-policy-default']);
    assert.deepEqual(selectors.map(rule=>rule.outboundTag),[egressTag(r.geoLinks[0]),egressTag(r.defaultLink)]);
    assert.deepEqual(selectors[0].domain,['full:geo.example.invalid']);
    assert.equal(image(roles.get('A'),'bridge').outbounds.some(out=>out.protocol==='freedom'),true);
    assert.equal(image(roles.get('B'),'bridge').outbounds.some(out=>out.protocol==='freedom'),true);
    hit('fork:stock-compiler-composer-main-geo');
    return ids.map(nodeId=>({nodeId, profiles:['main','bridge'].map(profile=>profilePreview(
        profile==='main'?setupMains.get(nodeId)??null:null,image(nodeId,profile),profile))}));
}
const service = {
    locks:{ async run(fn) { return fn(async()=>{},fakeRetain); } },
    async installRelay(id, options) {
        assert.equal(id,node); assert.equal(options?.actor,'fixture-admin'); assert.ok(granted && !installed);
        installed=true;
        if (hostCounts) {
            directory={_id:'directory', version:1, generation:'11111111-1111-4111-8111-000000000001',accounts:[]};
            modelAccount('relay-bootstrap','fixture-bootstrap-password',10);
        }
        hit('install:modeled'); return { nodeId:id,status:'installed',privateSentinel };
    },
    async createRelayAccount(input) {
        if (accounts) return accounts.create(input);
        assert.equal(input.login,login); assert.ok(installed && !account); account=true; hit('account-create:modeled');
        return { executionMode:'rebuild',status:'created',login,relayCount:1,privateSentinel }; },
    async disableRelayAccount(input) {
        if (accounts) return accounts.disable(input);
        assert.equal(input.login,login); assert.ok(account && !disabled); disabled=true; hit('account-disable:modeled');
        return { executionMode:'rebuild',status:'disabled',login,relayCount:1,sessionsTerminated:0,privateSentinel }; },
    async previewRemoveRelay(id) {
        if (removal) {
            const snapshot=await removal.previewRemoveRelay(id);
            assert.deepEqual(snapshot,{nodeId:node, accountCount:2, activeSessions:hostCounts[disabled?'after':'active'],
                activeIpsec:hostCounts[disabled?'ipsecIdle':'ipsecBusy'],confirmable:disabled});
            hit(disabled?'remove:stock-preview-idle':'remove:stock-preview-busy');
            return snapshot;
        }
        assert.equal(id,node); assert.ok(installed && disabled); hit('remove-preview:modeled'); return estimate;
    },
    async confirmRemoveRelay(id, prior) {
        if (removal) {
            const result=await removal.confirmRemoveRelay(id,prior);
            assert.deepEqual([installedState.status,installedState.desiredState,relayUsers.size],['not_installed','absent',0]);
            assert.equal(directory.accounts.length,2);
            hit('remove:verified-modeled-postimage');
            return result;
        }
        assert.equal(id,node); assert.equal(prior,estimate); assert.ok(disabled && installed); installed=false; hit('remove:modeled');
        return { nodeId:id, status:'not_installed', privateSentinel }; },
    async execute(input) {
        hit(input.preview ? 'rebuild-preview:modeled' : 'rebuild-apply:modeled');
        const previewId = '8'.repeat(128);
        const ids = input.nodeId ? [input.nodeId] : ['P','R1','A','B'].map(k=>roles.get(k));
        if (!input.preview) assert.equal(input.expectedPreview,previewId);
        if (hostCounts) {
            assert.equal(input.linkId,link); assert.equal(input.nodeId,undefined);
            let rows;
            try { rows=await aboutProfiles(ids); }
            catch (error) {
                const locus=error.stack?.match(/mounted_five_wire\.cjs:(\d+):\d+/)?.[1] ?? 'unknown';
                console.error('fork-compose-refused', /^REBUILD_[A-Z_]+$/.test(error.code) ? error.code : error.name, locus);
                throw error;
            }
            if (input.preview) composed=rows;
            else {
                assert.deepEqual(rows,composed);
                const { appliedLink }=get('src/services/rebuildAppliedLink');
                for (const row of links.values()) {
                    row.set('rebuildApplied',appliedLink(row)); row.set('status','deployed');
                }
                hit('fork:modeled-applied-descriptors');
            }
            return {allowed:true,previewId,nodes:rows};
        }
        return { allowed:true, previewId, nodes:ids.map(nodeId=>({ nodeId, profiles:['main','bridge'].map(profile=>({profile,change:'replace',protectedChanged:false})) })) };
    },
    async prepareAppliedProfileSnapshot(id) { assert.equal(id,link); hit('snapshot:modeled'); return { status:'prepared' }; },
};
// Five-insert begins from a settled synthetic inventory. Store and native
// effects are modeled; draft, coordinator and response DTO are stock.
const insertProfiles = new Map();
const sha = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const cardBson = insertTrace && product('mongodb').BSON;
const projectCard = insertTrace && new Function('BSON','createHash',
    process.env.FIVE_INSERT_CARD_SOURCE+'\nreturn insertCardEntry;')(cardBson,require('node:crypto').createHash);
function checkCardProjection() {
    const { Int32, Long, Double, BSONRegExp } = cardBson;
    const base = {_id:new cardBson.ObjectId('1234567890abcdef12345678'),maxOnlineUsers:0,traffic:{tx:new Long(0)},
        xray:{accessLogs:{enabled:false,appliedFingerprint:'modelled',ingestTokenHash:'fixture-private-token'}},
        unknown:{amount:new Int32(1)}};
    const pin = value => {
        const [id,pins] = projectCard(cardBson.serialize(value));
        assert.equal(id,String(value._id));
        return pins;
    };
    const before = pin(base);
    const timed = pin({...base,updatedAt:new Date(1),traffic:{tx:new Long(1)},xray:{accessLogs:{
        ...base.xray.accessLogs,lastBatchAt:new Date(2),lastReconcileAt:new Date(3),lastError:'fixture-private-error'}}});
    assert.equal(timed.settingsSha256,before.settingsSha256);
    assert.notEqual(timed.telemetrySha256,before.telemetrySha256);
    assert.deepEqual(Object.keys(timed.telemetry).sort(),['traffic.tx','updatedAt','xray.accessLogs.lastBatchAt',
        'xray.accessLogs.lastError','xray.accessLogs.lastReconcileAt']);
    assert.doesNotMatch(JSON.stringify(timed),/fixture-private/);
    for (const [field,value] of [
        ['maxOnlineUsers',{...base,maxOnlineUsers:200}],
        ['traffic.futureKey',{...base,traffic:{...base.traffic,futureKey:1}}],
        ['xray.accessLogs.appliedFingerprint',{...base,xray:{accessLogs:{...base.xray.accessLogs,appliedFingerprint:'changed'}}}],
        ['unknown',{...base,unknown:{amount:new Double(1)}}],
        ['unknown',{...base,unknown:{amount:new Long(1)}}],
        ['xray.accessLogs.$other',{...base,xray:{accessLogs:{...base.xray.accessLogs,'awkward.key':true}}}],
    ]) {
        const after = pin(value);
        assert.notEqual(after.settingsSha256,before.settingsSha256,field);
        assert.notEqual(after.settings[field],before.settings[field],field);
    }
    const minimal = {_id:base._id,xray:{}};
    assert.notEqual(pin({...minimal,traffic:{}}).settingsSha256,pin(minimal).settingsSha256,'empty traffic');
    assert.notEqual(pin({...minimal,xray:{accessLogs:{}}}).settingsSha256,pin(minimal).settingsSha256,'empty accessLogs');
    const regex = (source,flags) => pin({...minimal, unknownRegex:new BSONRegExp(source,flags)}).settings.unknownRegex;
    assert.notEqual(regex('a b','x'),regex('a b',''),'BSON regex option');
    assert.ok(regex('(?i:a)',''),'BSON regex syntax outside JS');
    assert.equal(pin({unknown:base.unknown,xray:base.xray,traffic:base.traffic,maxOnlineUsers:0,_id:base._id})
        .settingsSha256,before.settingsSha256);
}
function writeInsertModel() {
    const cards=Object.fromEntries(roles);
    const snapshot={cards, cardEffects, cardPins:Object.fromEntries([...replica].map(([id,card])=>{
        const entry=projectCard(cardBson.serialize(card.toObject({transform:false})));
        assert.equal(entry[0],id);
        return entry;
    })),
        links:[...links].map(([id,link])=>({id,source:String(link.portalNode),target:String(link.bridgeNode),
            port:link.tunnelPort,priority:link.priority,epoch:link.rebuildApplyEpoch??null,
            businessSha256:sha(link.toObject({transform:false}))})),
        profiles:Object.fromEntries([...roles].map(([role,id])=>[role,sha(insertProfiles.get(id)??null)]))};
    const file=path.join(stage,'insert-model.json');
    fs.writeFileSync(file+'.tmp',JSON.stringify(snapshot),{mode:0o600});
    fs.renameSync(file+'.tmp',file);
}
async function seedInsertModel() {
    checkCardProjection();
    const { appliedLink }=get('src/services/rebuildAppliedLink');
    const { prepareLinks }=get('src/services/rebuildLinkKeys');
    const { composeRebuildProfiles }=get('src/modules/relay-l2tp/services/rebuildTopologyComposer');
    const group=await new Group({name:'insert-synthetic'}).save();
    const user=await new User({userId:'insert-synthetic',password:'fixture-only',groups:[group._id],enabled:true}).save();
    for (const [i,[name,id]] of [...roles].entries()) {
        const card=new Node({_id:id,name,type:'xray',active:true,cascadeRole:i===0?'portal':i<3?'relay':'bridge',
            ip:`192.0.2.${i+2}`,port:443,groups:i===0?[group._id]:[],
            xray:{transport:'tcp',security:'none',flow:'',inboundTag:'vless-in',apiPort:61000}});
        const initial = card.toObject({transform:false});
        assert.ok(Object.hasOwn(initial.traffic,'tx') && Object.hasOwn(initial.xray.accessLogs,'lastBatchAt'));
        replica.set(id,card);
    }
    for (const [i,[a,b,port]] of [['P','R1',25101],['R1','B',25102],['R1','A',25103]].entries()) {
        const id=String(i+1).repeat(24);
        const row=new Link({_id:id,name:`${a}-${b}`,portalNode:roles.get(a),bridgeNode:roles.get(b),tunnelPort:port,
            mode:'reverse',active:true,autoDeploy:false,ipVersion:4,tunnelProtocol:'vless',tunnelTransport:'tcp',
            tunnelSecurity:'none',tunnelEncryption:'vless-enc',status:'deployed',priority:b==='A'?100:50,
            tunnelUuid:`12345678-1234-4123-8123-123456789ab${i}`,
            ...(b==='A'&&{geoRouting:{enabled:true,domains:['full:geo.example.invalid'],geoip:[]}})});
        row.set('rebuildApplied',appliedLink(row));
        await row.validate();
        row.set('rebuildApplyEpoch',String(i+1).repeat(32));
        links.set(id,Link.hydrate(row.toObject({transform:false})));
    }
    const nodes=[...replica.values()].map(row=>row.toObject({transform:false}));
    const rows=await prepareLinks(Link,[...links.values()].map(row=>row.toObject({transform:false})));
    const profiles=composeRebuildProfiles({nodes,links:rows,affectedNodeIds:nodes.map(row=>String(row._id)),
        usersByNode:{[roles.get('P')]:[user.toObject({transform:false})]}});
    for (const {nodeId,profile,config} of profiles) {
        if (!insertProfiles.has(nodeId)) insertProfiles.set(nodeId,{});
        insertProfiles.get(nodeId)[profile]=config;
    }
    writeInsertModel();
    return {token:user.subscriptionToken,uuid:user.xrayUuid};
}
const rebuildService = get('src/services/rebuildService');
if (!insertTrace) rebuildService.createRebuildService = () => service;
if (insertTrace) {
    Link.findById = id => query(() => links.get(String(id)) ?? null);
    let txn;
    db.startSession = async () => {
        let before;
        const session = {
            startTransaction(options) {
                assert.equal(txn,undefined);
                assert.deepEqual(options,{readConcern:{level:'snapshot'},writeConcern:{w:'majority'},readPreference:'primary'});
                before=new Map(links); txn=session;
            },
            inTransaction:()=>txn===session,
            async abortTransaction() {
                assert.equal(txn,session);
                links.clear(); for (const [id,row] of before) links.set(id,row);
                txn=undefined;
                hit('insert:modeled-db-abort');
            },
            async endSession() { assert.notEqual(txn,session); },
            transaction:{ transition(next) {
                assert.equal(next,'TRANSACTION_COMMITTED'); assert.equal(txn,session);
                txn=undefined; writeInsertModel();
                hit('insert:modeled-db-exact-commit');
            } },
        };
        return session;
    };
    db.transaction = async fn => {
        assert.equal(txn,undefined);
        const old=new Map(links);
        txn=Object.freeze({inTransaction:()=>true});
        try { await fn(txn); hit('insert:modeled-db-commit'); }
        catch (error) {
            links.clear();
            for (const [id,row] of old) links.set(id,row);
            throw error;
        } finally { txn=undefined; }
        writeInsertModel();
    };
    Link.updateOne = async (filter,update,{session}={}) => {
        assert.ok(session && session===txn);
        const id=String(filter._id), prev=links.get(id);
        if (!prev || !matches(prev,filter)) return {acknowledged:true,matchedCount:0,modifiedCount:0};
        const doc=Link.hydrate(prev.toObject({transform:false}));
        doc.set(update.$set??{});
        for (const key of Object.keys(update.$unset??{})) doc.set(key,undefined);
        await doc.validate();
        links.set(id,doc);
        hit('insert:modeled-db-link-update');
        return {acknowledged:true,matchedCount:1,modifiedCount:1};
    };
    Link.deleteMany = async (filter,{session}={}) => {
        assert.ok(session && session===txn);
        assert.deepEqual(Object.keys(filter),['_id']);
        assert.equal(filter._id.$in.length,1);
        const id=String(filter._id.$in[0]);
        const deleted = links.delete(id);
        hit('insert:modeled-db-link-delete');
        return {acknowledged:true,deletedCount:Number(deleted)};
    };
}
let insertLockRetained = false;
const insertService = insertTrace && rebuildService.createRebuildService({locks:{ async run(fn) {
    assert.equal(insertLockRetained,false);
    return fn(async()=>assert.equal(insertLockRetained,false),()=>{
        assert.equal(insertLockRetained,false);
        insertLockRetained=true;
        hit('insert:modeled-lock-retained');
    });
}},
    grantDb:{collection(name){
        assert.equal(name,get('src/services/rebuildRelayGrantStore').GRANTS);
        return {find(filter,options){
            assert.deepEqual(filter,{});
            assert.equal(options.readConcern.level,'majority');
            return records(new Map(),filter,options);
        }};
    }},
    sync:{async _getUsersForNode(card){return card.name==='P' ? find(subscribers,{enabled:true}).map(row=>row.toObject({transform:false})) : [];}},
    async connect(card) {
        const id=String(card._id);
        hit('insert:modeled-native-connect');
        let staged;
        return {async requireSupportedCore(){return '26.2.6';},
            async read(profile){hit('insert:modeled-native-profile-read'); return structuredClone(insertProfiles.get(id)?.[profile]??null);},
            async stagePair(pair){
                assert.deepEqual(pair.map(row=>[row.nodeId,row.profile]).sort(),[[id,'bridge'],[id,'main']]);
                staged=structuredClone(pair); hit('insert:modeled-native-stage');
            },
            async putPair(pair){
                assert.deepEqual(pair,staged); staged=undefined;
                insertProfiles.set(id,Object.fromEntries(pair.map(row=>[row.profile,structuredClone(row.config)])));
                writeInsertModel(); hit('insert:modeled-native-publish');
            },
            async close(){hit('insert:modeled-native-close');}};
    },
});
let cardWrite = 0;
const cardEffects = [];
function backgroundCardWrite(kind, side) {
    const seq = ++cardWrite;
    const now = new Date(1700000000000 + seq * 1000);
    for (const role of ['P','R1']) {
        const row = replica.get(roles.get(role));
        // Same persisted fields as accessLogsIngest.touchNode and
        // syncService.checkXrayAgentHealth / collectXrayTrafficStats; no agent I/O.
        row.set('xray.accessLogs.lastBatchAt', now);
        row.set('xray.accessLogs.status', 'active');
        row.set('agentStatus', 'online');
        row.set('agentLastSeen', now);
        row.set('healthFailures', 0);
        row.set('status', 'online');
        row.set('lastError', '');
        row.set('lastSync', now);
        row.set('xrayVersion', '26.1.'+seq);
        row.set('agentVersion', '1.6.'+seq);
        row.set('traffic.tx', (row.get('traffic.tx') ?? 0) + 101);
        row.set('traffic.rx', (row.get('traffic.rx') ?? 0) + 97);
        row.set('traffic.lastUpdate', now);
        row.set('updatedAt', now);
    }
    cardEffects.push({seq,kind,side});
    writeInsertModel();
}
const insertRouterService = insertTrace && {...insertService, async execute(input) {
    const applies = input.preview !== true;
    const kind = input.remove ? 'delete' : 'apply';
    try {
        if (applies) backgroundCardWrite(kind, 'before');
        const result = await insertService.execute(input);
        if (applies && result.allowed === true) backgroundCardWrite(kind, 'after');
        return result;
    }
    catch (error) {
        // Keep the stock reply unchanged; the fixture log contains only the
        // error class/code and stock source locations, not the error message.
        const locations=String(error?.stack??'').split('\n').slice(1)
            .map(line=>line.match(/\/(src|scripts)\/[-a-zA-Z0-9_.\/]+:\d+:\d+/)?.[0]).filter(Boolean).slice(0,6);
        console.error('insert-service-refusal',JSON.stringify({remove:input.remove===true,
            class:typeof error?.name==='string'&&/^[A-Za-z]+$/.test(error.name)?error.name:null,
            code:typeof error?.code==='string'&&/^[A-Z_]{1,80}$/.test(error.code)?error.code:null,locations}));
        throw error;
    }
}};
const adminAdmission = get('src/services/panelAdminAdmission');
// Keep request validation, auth, CSRF and responding code; do not open the app's operation/lock backend.
adminAdmission.runPanelOperation = async (_req, _kind, _target, fn) => { hit('panel-admission:modeled'); return fn(); };
adminAdmission.startPanelOperation = async (_req,_kind,_target,claim) => {
    hit('panel-admission:modeled'); return { finish:noop, claimed:await claim?.(noop) };
};

// Real journal producer, tracker and DTO projection with a process-local
// collection double. No Mongo transaction/durability is claimed.
const journalRows = new Map();
// One terminal model-store write waits for its first stock journal GET.
// No sleep/clock override: this forces one repeat at Window's own cadence.
let firstDraft, releaseFirstJournal;
const firstJournalRead = insertTrace && new Promise(resolve=>{releaseFirstJournal=resolve;});
const journal = {
    collectionName:'fixture_journal',
    async findOne(filter) {
        const row=find(journalRows,filter)[0];
        const reply=structuredClone(row??null);
        if (row && row._id===firstDraft) releaseFirstJournal();
        return reply;
    },
    find() { const cursor = { sort:()=>cursor, skip:()=>cursor, limit:()=>cursor, toArray:async()=>[] }; return cursor; },
    async updateMany(filter, update) {
        const row=journalRows.get(filter._id);
        if (row && row._id===firstDraft && update.$set.status==='succeeded') await firstJournalRead;
        if (!row || row.binding!==filter.binding || row.status!==filter.status || row.revision>=filter.revision.$lt) return { acknowledged:true, matchedCount:0 };
        Object.assign(row,structuredClone(update.$set));
        return { acknowledged:true, matchedCount:1 };
    },
};
const journalDb = { async command(input) {
    assert.equal(input.insert,journal.collectionName); assert.equal(input.documents.length,1);
    const [item]=input.documents;
    if (journalRows.has(item._id)) return {ok:1,n:0};
    if (insertTrace && item.kind==='link-draft') firstDraft ??= item._id;
    journalRows.set(item._id,structuredClone(item));
    return {ok:1,n:1};
} };
const operations = get('src/services/rebuildOperationStore').createRebuildOperationStore({ connect:()=>({ db:journalDb, collection:journal }) });

const express = product('express'), app = express(), compression = product('compression');
const { createHash } = require('node:crypto');
const source = fs.readFileSync(path.join(root,'index.js'),'utf8');
function mountIndex(start, end, vars) {
    const a = source.indexOf(start), b = source.indexOf(end, a);
    assert.ok(a >= 0 && b >= 0 && source.indexOf(start, a+1) === -1);
    const bytes = source.slice(a,b);
    assert.ok(bytes.trimEnd().endsWith(');') || bytes.trimEnd().endsWith('});'));
    console.error('stock index slice sha256', createHash('sha256').update(bytes).digest('hex'));
    Function('app','require',...Object.keys(vars),bytes)(app, product, ...Object.values(vars));
}
app.disable('x-powered-by');
app.set('view engine','ejs'); app.set('views',path.join(root,'views'));
const l2tp = get('src/routes/panel/rebuildL2tp');
if (hostCounts || insertTrace) {
    app.set('trust proxy',1);
    mountIndex('app.use(helmet({', '\n\n// Access-logs ingest', { helmet:product('helmet'), compression,
        rebuildEnabled:true, cascadeTopologyClients:get('src/routes/cascadeTopologyClients'), cors:product('cors'),
        config:{ BASE_URL:'http://fixture.invalid' } });
} else {
    mountIndex('app.use(compression({', '\n\nif (rebuildEnabled)', { compression });
    app.use(l2tp.rebuildL2tpIngress);
}
app.use(express.json(), get('src/middleware/mcpJsonLimitError'), express.urlencoded({ extended:true }));
const session = product('express-session'), store = new session.MemoryStore(), secret = process.env.SESSION_SECRET;
const signed = product('cookie-signature').sign('fixture-session',secret);
const csrf = 'a'.repeat(43);
store.set('fixture-session', { cookie:{ path:'/', httpOnly:true }, sessionStartedAt:Date.now(), authenticated:true,
    adminId,adminUsername:'fixture-admin',authVersion:1,panelCsrfToken:csrf });
const sessions = get('src/services/panelAdminSessions');
app.use(session({ store, secret, resave:false, saveUninitialized:false }));
app.use(l2tp.rebuildL2tpSessionCensus, sessions.validatePanelSession, product('cookie-parser')());
if (hostCounts || insertTrace) get('src/routes/panel/deletePrecheck').mount(app);
app.use(get('src/middleware/i18n').i18nMiddleware);
app.use((_req,res,next) => { Object.assign(res.locals,{ c3Rebuild:true, appVersion:get('package.json').version }); next(); });
mountIndex('app.use((req, res, next) => {\n    const originalJson', '\n\napp.set(\'view engine\'', {});
// One fixture-only framing negative on a read-only stock journal response.
// The unmarked positive routes below retain the panel's original framing.
let chunkedJournal = false, settingsChanged = false;
if (insertTrace) app.use((req,res,next) => {
    const journalGet = req.method==='GET' && /^\/api\/cascade\/rebuild\/operations\/[a-f0-9-]{36}\/journal$/.test(req.path);
    if (journalGet && req.get('X-Fixture-Card')==='settings-drift') {
        assert.equal(settingsChanged,false);
        settingsChanged = true;
        const card = replica.get(roles.get('R1'));
        card.set('xray.accessLogs.enabled', !card.get('xray.accessLogs.enabled'));
        writeInsertModel();
    }
    if (journalGet && req.get('X-Fixture-Framing')==='chunked-journal') {
        assert.equal(chunkedJournal,false);
        chunkedJournal = true;
        const json = res.json.bind(res);
        res.json = value => {
            if (res.statusCode!==200) return json(value);
            res.type('application/json');
            res.write(JSON.stringify(value));
            return res.end();
        };
    }
    next();
});
const auth = get('src/middleware/auth');
const subscriptionRoutes = get('src/routes/subscription');
if (hostCounts || insertTrace) {
    const { subscriptionLimiter, applyRateLimits, getRateLimitState } = get('src/utils/rateLimiters');
    if (hostCounts) applyRateLimits({rateLimit:{subscriptionPerMinute:2}}); // existing retained control only
    if (insertTrace) assert.equal(getRateLimitState().subscriptionPerMinute,100);
    mountIndex("app.use('/api/files', subscriptionLimiter)", '\n\n// Marzban legacy-link compatibility', { subscriptionLimiter, subscriptionRoutes });
} else app.use('/api', subscriptionRoutes);
app.use('/api/nodes', auth, get('src/routes/nodes'));
app.use('/api/groups', auth, get('src/routes/groups'));
app.use('/api/users', auth, get('src/routes/users'));
app.use('/api/cascade',auth,get('src/routes/cascadeRebuild').routerForRebuild({service:insertRouterService || service,operations}));
const panel = get('src/routes/panel');
app.use('/panel',panel.createPanelRouter({ rebuildRelayAdmission:admission, rebuildL2tpOverview:{async revealPsk(id){
    assert.equal(id,node); assert.ok(account && installed); hit('psk:modeled'); return 's'.repeat(32);
}} }));
app.use((err,_req,res,_next) => {
    if (process.env.FIVE_DIAGNOSTICS === '1') console.error(String(err.stack).split('\n').slice(0,6).join('\n'));
    res.status(500).end();
});
let server;
async function listen() {
    const subscriber = insertTrace && await seedInsertModel();
    server = app.listen(0,'127.0.0.1',() => {
        const output = { port:server.address().port, cookie:'connect.sid='+encodeURIComponent('s:'+signed), csrf, node, link,
            nodeVersion:process.version, ...(insertTrace&&{subscriber}) };
        process.stdout.write(JSON.stringify(output)+'\n');
    });
    server.on('error', err => { console.error(err.name,err.code); process.exitCode=1; });
}
function close() {
    server.close(() => {
        const requiredEffects={
            'delete-precheck:modeled-lock-read':2, 'fork:stock-compiler-composer-main-geo':2,
            'admission-confirm':1,
            'census:modeled-close':4, 'accounts:modeled-ssh-sync':2, 'accounts:modeled-ssh-close':2,
            'accounts:stock-create/modeled-publish':1, 'accounts:stock-disable/modeled-publish':1,
            'remove:stock-preview-busy':1, 'remove:stock-preview-idle':1, 'remove:modeled-ssh-census':3,
            'remove:modeled-ssh-close':3, 'remove:modeled-state-cas':2, 'remove:modeled-commit':2,
            'remove:stock-planner/modeled-ssh-prepare':1, 'remove:modeled-ssh-effect':1,
            'remove:verified-modeled-postimage':1,
        };
        const countsMatch=!hostCounts || (censusCount===4 && Object.entries(requiredEffects).every(([key,n])=>effects[key]===n));
        console.error(JSON.stringify({effects,externalAttempts,countsMatch,...(process.env.FIVE_DIAGNOSTICS === '1'&&{diagnostic})}));
        process.exit(externalAttempts || !countsMatch ? 1 : 0);
    });
    server.closeAllConnections();
}
listen().then(() => {
    process.once('SIGTERM',close);
    process.stdin.once('end',close);
    process.stdin.resume();
}).catch(err => { console.error(err.name,err.code,err.stack?.split('\n').slice(1,4).join('\n')); process.exitCode=1; });
