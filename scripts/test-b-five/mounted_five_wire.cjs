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
assert.ok(stage && fs.statSync(stage).isDirectory(), 'private FIVE_STATE required');
assert.notEqual(fs.readlinkSync('/proc/self/ns/net'), process.env.FIVE_OUTER_NET);
assert.ok(process.env.FIVE_OUTER_NET && /^net:\[\d+\]$/.test(process.env.FIVE_OUTER_NET));
assert.deepEqual(Object.keys(require('node:os').networkInterfaces()), ['lo']);
assert.equal(spawnSync('ip', ['route', 'show', 'default'], { encoding: 'utf8' }).stdout, '');
assert.equal(spawnSync('ip', ['-6', 'route', 'show', 'default'], { encoding: 'utf8' }).stdout, '');
assert.equal(fs.realpathSync(path.join(root,'node_modules')), '/home/leon/c3-1677-fork-simple/node_modules');
assert.match(process.version, /^v(?:20|22)\./);
Object.assign(process.env, { NODE_ENV: 'production', C3_REBUILD_ENABLED: 'true', C3_REBUILD_RELAY_RESERVE: '1',
    PANEL_DOMAIN: '127.0.0.1', ACME_EMAIL: 'offline@example.invalid', ENCRYPTION_KEY: 'fixture-only-secret-'.repeat(2),
    SESSION_SECRET: 'fixture-only-session-signing', PANEL_IP_WHITELIST: '127.0.0.1' });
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
const matches = (value, filter) => Object.entries(filter).every(([key,x]) => {
    if (key === '$or') return x.some(f => matches(value,f));
    const v = key.split('.').reduce((cur,k)=>cur?.[k],value);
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
    links.set(String(this._id),this);
    hit('link:modeled-save');
    return this;
};
const { BSON }=mongoose.mongo;
function records(map,filter,{ raw }={}) {
    let max=Infinity;
    const cursor={ limit(n){max=n;return cursor;}, async toArray(){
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
db.db = { collection(name) {
    if (name==='c3_rebuild_chain_drafts') return batchCollection;
    throw unavailable();
} };
db.startSession = async () => {
    let active=false;
    return { startTransaction(){assert.ok(!active);active=true;}, inTransaction:()=>active,
        async endSession(){active=false;}, async abortTransaction(){active=false;},
        transaction:{ transition(next){assert.equal(next,'TRANSACTION_COMMITTED');active=false;} } };
};
db.getClient = () => ({ db(name){ assert.equal(name,'admin'); return { async command(command,{session}){
    assert.equal(command.commitTransaction,1); assert.ok(session.inTransaction()); hit('chain:modeled-commit'); return {ok:1};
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
xray.setupXrayForRole = async () => { hit('setup:modeled-exec'); return { success: true, logs: [] }; };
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
const estimate = { nodeId:node, confirmable:true, activeSessions:0, activeIpsec:0, accountCount:1 };
State.findOne = () => query(() => installed ? { status:'installed', desiredState:'installed' } : null);
State.find = () => query(() => []);
const census = get('src/routes/panel/rebuildL2tpSessionCensus');
let censusCount = 0;
census.observeRelaySessions = async (id, checkSession) => {
    assert.equal(id,node); assert.ok(installed && account && await checkSession());
    assert.ok(censusCount < 4);
    hit('census:modeled-host-count'); return [0, 1, 0, null][censusCount++];
};
const service = {
    locks:{ async run(fn) { return fn(async()=>{},fakeRetain); } },
    async installRelay(id, options) {
        assert.equal(id,node); assert.equal(options?.actor,'fixture-admin'); assert.ok(granted && !installed);
        installed=true; hit('install:modeled'); return { nodeId:id,status:'installed',privateSentinel };
    },
    async createRelayAccount(input) { assert.equal(input.login,login); assert.ok(installed && !account); account=true; hit('account-create:modeled');
        return { executionMode:'rebuild',status:'created',login,relayCount:1,privateSentinel }; },
    async disableRelayAccount(input) { assert.equal(input.login,login); assert.ok(account && !disabled); disabled=true; hit('account-disable:modeled');
        return { executionMode:'rebuild',status:'disabled',login,relayCount:1,sessionsTerminated:0,privateSentinel }; },
    async previewRemoveRelay(id) { assert.equal(id,node); assert.ok(installed && disabled); hit('remove-preview:modeled'); return estimate; },
    async confirmRemoveRelay(id, prior) { assert.equal(id,node); assert.equal(prior,estimate); assert.ok(disabled && installed); installed=false; hit('remove:modeled');
        return { nodeId:id, status:'not_installed', privateSentinel }; },
    async execute(input) {
        hit(input.preview ? 'rebuild-preview:modeled' : 'rebuild-apply:modeled');
        const previewId = '8'.repeat(128);
        const ids = input.nodeId ? [input.nodeId] : ['P','R1','A','B'].map(k=>roles.get(k));
        if (!input.preview) assert.equal(input.expectedPreview,previewId);
        return { allowed:true, previewId, nodes:ids.map(nodeId=>({ nodeId, profiles:['main','bridge'].map(profile=>({profile,change:'replace',protectedChanged:false})) })) };
    },
    async prepareAppliedProfileSnapshot(id) { assert.equal(id,link); hit('snapshot:modeled'); return { status:'prepared' }; },
};
get('src/services/rebuildService').createRebuildService = () => service;
const adminAdmission = get('src/services/panelAdminAdmission');
// Keep request validation, auth, CSRF and responding code; do not open the app's operation/lock backend.
adminAdmission.runPanelOperation = async (_req, _kind, _target, fn) => { hit('panel-admission:modeled'); return fn(); };
adminAdmission.startPanelOperation = async (_req,_kind,_target,claim) => {
    hit('panel-admission:modeled'); return { finish:noop, claimed:await claim?.(noop) };
};

// Real journal producer, tracker and DTO projection with a process-local
// collection double. No Mongo transaction/durability is claimed.
const journalRows = new Map();
const journal = {
    collectionName:'fixture_journal',
    async findOne(filter) { return find(journalRows,filter)[0] ?? null; },
    find() { const cursor = { sort:()=>cursor, skip:()=>cursor, limit:()=>cursor, toArray:async()=>[] }; return cursor; },
    async updateMany(filter, update) {
        const row=journalRows.get(filter._id);
        if (!row || row.binding!==filter.binding || row.status!==filter.status || row.revision>=filter.revision.$lt) return { acknowledged:true, matchedCount:0 };
        Object.assign(row,structuredClone(update.$set));
        return { acknowledged:true, matchedCount:1 };
    },
};
const journalDb = { async command(input) {
    assert.equal(input.insert,journal.collectionName); assert.equal(input.documents.length,1);
    const [item]=input.documents;
    if (journalRows.has(item._id)) return {ok:1,n:0};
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
    assert.ok(bytes.trimEnd().endsWith('});') || bytes.trimEnd().endsWith('}));'));
    console.error('stock index slice sha256', createHash('sha256').update(bytes).digest('hex'));
    Function('app','require',...Object.keys(vars),bytes)(app, product, ...Object.values(vars));
}
app.disable('x-powered-by');
app.set('view engine','ejs'); app.set('views',path.join(root,'views'));
mountIndex('app.use(compression({', '\n\nif (rebuildEnabled)', { compression });
const l2tp = get('src/routes/panel/rebuildL2tp');
app.use(l2tp.rebuildL2tpIngress, express.json(), get('src/middleware/mcpJsonLimitError'), express.urlencoded({ extended:true }));
const session = product('express-session'), store = new session.MemoryStore(), secret = process.env.SESSION_SECRET;
const signed = product('cookie-signature').sign('fixture-session',secret);
const csrf = 'a'.repeat(43);
store.set('fixture-session', { cookie:{ path:'/', httpOnly:true }, sessionStartedAt:Date.now(), authenticated:true,
    adminId,adminUsername:'fixture-admin',authVersion:1,panelCsrfToken:csrf });
const sessions = get('src/services/panelAdminSessions');
app.use(session({ store, secret, resave:false, saveUninitialized:false }));
app.use(l2tp.rebuildL2tpSessionCensus, sessions.validatePanelSession, product('cookie-parser')(), get('src/middleware/i18n').i18nMiddleware);
app.use((_req,res,next) => { Object.assign(res.locals,{ c3Rebuild:true, appVersion:get('package.json').version }); next(); });
mountIndex('app.use((req, res, next) => {\n    const originalJson', '\n\napp.set(\'view engine\'', {});
const auth = get('src/middleware/auth');
app.use('/api', get('src/routes/subscription'));
app.use('/api/nodes', auth, get('src/routes/nodes'));
app.use('/api/groups', auth, get('src/routes/groups'));
app.use('/api/users', auth, get('src/routes/users'));
app.use('/api/cascade',auth,get('src/routes/cascadeRebuild').routerForRebuild({service,operations}));
const panel = get('src/routes/panel');
app.use('/panel',panel.createPanelRouter({ rebuildRelayAdmission:admission, rebuildL2tpOverview:{async revealPsk(id){
    assert.equal(id,node); assert.ok(account && installed); hit('psk:modeled'); return 's'.repeat(32);
}} }));
app.use((err,_req,res,_next) => {
    if (process.env.FIVE_DIAGNOSTICS === '1') console.error(String(err.stack).split('\n').slice(0,6).join('\n'));
    res.status(500).end();
});
const server = app.listen(0,'127.0.0.1',() => {
    const output = { port:server.address().port, cookie:'connect.sid='+encodeURIComponent('s:'+signed), csrf, node, link,
        nodeVersion:process.version };
    process.stdout.write(JSON.stringify(output)+'\n');
});
server.on('error', err => { console.error(err.name,err.code); process.exitCode=1; });
function close() {
    server.close(() => {
        console.error(JSON.stringify({effects,externalAttempts,...(process.env.FIVE_DIAGNOSTICS === '1'&&{diagnostic})}));
        process.exit(externalAttempts ? 1 : 0);
    });
    server.closeAllConnections();
}
process.once('SIGTERM',close);
process.stdin.once('end',close);
process.stdin.resume();
