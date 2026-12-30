'use strict';
const { randomUUID, createHash, createHmac, timingSafeEqual } = require('node:crypto');
const { AsyncLocalStorage } = require('node:async_hooks');
const { isDeepStrictEqual } = require('node:util');
const { createFileCutoverJournal, readMainCutover, readScopedNoDispatch, readRecoverableCutover, readCutoverStatus, MAIN_CUTOVER_JOURNAL_DIR } = require('./rebuildTransitCutoverJournal');
const { projectFencePredicate } = require('./rebuildMainFenceChecks');
const { logTerminalCheck, terminalCheck: check, terminalCheckSync: checkSync } = require('./rebuildMainTerminalChecks');
const { legacyOwner, proveLegacyOwner } = require('./rebuildLegacyMembershipJournal');
const { proveMainCutoverOwner, proveUnchangedCutoverBusiness } = require('./rebuildMainCutoverOwnerHistory');
const { transactOnce } = require('./rebuildRelayInstallTransaction');
const { createMongoOnlyLocks } = require('./rebuildMongoOnlyLocks');
const inFlight = require('./rebuildInFlight');
const {processPin,processGone,validIntent,sameProcess,unproved}=require('./rebuildOnlineDeleteRecovery');
const {waitForPanelLifetime}=require('./rebuildDeletePanelLifetime');
const deleteOwners=new WeakMap(), recoveringDeletes=new Set();
const onlineDeleteOwner=retain=>deleteOwners.get(retain);
const error = code => Object.assign(new Error(code), {code});
const installOwners = new WeakMap();
const installOwner = retain => installOwners.get(retain);
const cutoverOwners = new WeakMap();
const cutoverOwner = retain => cutoverOwners.get(retain);
const membershipOwners = new WeakMap(), recoveringMembership = new Set(), activeMembership = new Set();
const membershipOwner = retain => membershipOwners.get(retain);
const unreachableOwners = new WeakMap();
const persistUnreachableIntent = async (retain, record) => {
    const writer = unreachableOwners.get(retain);
    if (!writer) throw error('REBUILD_LOCK_LOST');
    return writer(record);
};
const noDispatchHandbacks = new WeakSet();
const noDispatchHandedBack = result => noDispatchHandbacks.has(result);
const lockName = 'c3_rebuild_locks';
const majority = { writeConcern: { w: 'majority' }, timeoutMS: 5000 };
const lockRead = { readPreference: 'primary', readConcern: { level: 'majority' }, timeoutMS: 5000 };
const collation = { locale: 'simple' };
const cutoverWrite = { ...majority, collation }, cutoverRead = { ...lockRead, collation };
const exactLock = row => ({ _id: rowId, token: row.token, $expr: { $eq: ['$$ROOT', { $literal: row }] } });
const one = (reply, field) => reply?.acknowledged === true && reply[field] === 1;
const ownerDigest = token => createHash('sha256').update(token).digest('hex');
const generation = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const validGeneration = value => typeof value === 'string' && value.length === 36 && generation.test(value);
const heldOperationKinds = new Set(['main-reattest', 'draft-save', 'draft-cancel', 'node-delete',
    'db-restore', 'node-setup', 'wizard', 'binary-update', 'remove-unreachable']);
// Display metadata only. It is never an owner, recovery selector or ticket.
function copyHeldOperation(value, token) {
    if (!value || Object.getPrototypeOf(value) !== Object.prototype || Reflect.ownKeys(value).length !== 2) return;
    const kind = Object.getOwnPropertyDescriptor(value, 'kind')?.value;
    const operationId = Object.getOwnPropertyDescriptor(value, 'operationId')?.value;
    if (heldOperationKinds.has(kind) && validGeneration(operationId) && operationId !== token) return { kind, operationId };
}
const retryableClaim = value => value && Object.getPrototypeOf(value) === Object.prototype
    && Object.keys(value).length === 2 && validGeneration(value.id) && value.phase === 'retryable';
// Only the nonsecret identity of the file journal's plan, never the plan itself.
const journalUuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const journalIdentityFields = Object.entries({
    scope: /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,95}$/,
    operationId: journalUuid,
    fenceId: journalUuid,
    planDigest: /^[a-f0-9]{64}$/,
});
function journalIdentity(input) {
    if (!input || Object.getPrototypeOf(input) !== Object.prototype || Reflect.ownKeys(input).length !== journalIdentityFields.length)
        throw error('REBUILD_LOCK_LOST');
    return Object.fromEntries(journalIdentityFields.map(([key, syntax]) => {
        const value = Object.getOwnPropertyDescriptor(input, key)?.value;
        if (typeof value !== 'string' || !syntax.test(value) || /\s/.test(value)) throw error('REBUILD_LOCK_LOST');
        return [key, value];
    }));
}
const cutoverNodeId = /^[a-f0-9]{24}(?![\s\S])/;
function writerRoster(ids) {
    if (!Array.isArray(ids) || ids.length === 0 || ids.length > 128 || new Set(ids).size !== ids.length ||
        ids.some(id => typeof id !== 'string' || !cutoverNodeId.test(id))) throw error('REBUILD_LOCK_LOST');
    return [...ids].sort();
}
const journalPhases = new Set(['interrupted', 'unknown', 'blocked', 'applied', 'rolled-back', 'not-dispatched']);
const journalCheckpoints = new Set(['agent-stop', 'main-publication', 'xray-restart', 'agent-start', 'agent-reconcile']);
const ticketSyntax = /^[a-f0-9]{64}(?![\s\S])/;
function mainRowIdentity(row) {
    const keys = ['_id', 'token', 'heartbeat', 'allowStaleUnlock', 'cutover'];
    if (Object.hasOwn(row, 'cutoverNodes')) {
        const roster = writerRoster(row.cutoverNodes);
        if (roster.some((id, i) => id !== row.cutoverNodes[i])) throw error('REBUILD_LOCK_LOST');
        keys.push('cutoverNodes');
    }
    if (Object.getPrototypeOf(row) !== Object.prototype || Reflect.ownKeys(row).length !== keys.length ||
        !keys.every(key => Object.hasOwn(row, key)) || row._id !== rowId || !validGeneration(row.token) ||
        !(row.heartbeat instanceof Date) || !Number.isFinite(row.heartbeat.getTime()) || row.allowStaleUnlock !== false)
        throw error('REBUILD_LOCK_LOST');
    const identity = journalIdentity(row.cutover);
    if (!validGeneration(identity.operationId) || !validGeneration(identity.fenceId)) throw error('REBUILD_LOCK_LOST');
    return identity;
}
// An opaque confirmation of what the operator inspected, not an unlock token.
// It conveys no lock or journal identifiers and cannot select a different row.
const releaseTicket = (row, head) => createHmac('sha256', row.token)
    .update(JSON.stringify(['rebuild-main-release-v1', row, head])).digest('hex');
const queues = new Map(), held = new AsyncLocalStorage();
const nodeKey = id => {
    const value = String(id);
    // Match ObjectId casting at the model boundary, including route IDs.
    return cutoverNodeId.test(value.toLowerCase()) ? value.toLowerCase() : value;
};
function nodeLockVerifier(nodeId) {
    const key = nodeKey(nodeId), lease = held.getStore()?.get(key);
    return () => lease?.active === true && held.getStore()?.get(key) === lease;
}
async function enqueueNode(key, fn) {
    const prev=queues.get(key), ticket=(prev?.ticket??0)+1;
    let release;
    const done={ticket,wait:new Promise(resolve=>{release=resolve;})};
    queues.set(key,done);
    const result=await prev?.wait;
    const cutover=result&&ticket<=result.last ? result : undefined;
    const lease = { active: true, token: Object.freeze({}) };
    try {
        if (cutover?.released === false) throw error('REBUILD_AGENT_WRITER_BLOCKED');
        return await held.run(new Map([...(held.getStore()||[]),[key,lease]]),()=>fn(lease.token,cutover?.released===true));
    } finally {
        lease.active = false;
        // The owner's terminal proof runs outside this AsyncLocalStorage
        // lease. Keep the existing queue closed, not the callback alive.
        const finish = allowed => {
            release(allowed);
            if (queues.get(key)===done) queues.delete(key);
        };
        if (lease.handback) void lease.handback.then(released=>finish({released,last:queues.get(key)?.ticket??ticket}));
        else finish(cutover);
    }
}
async function withNode(nodeId, fn, { join = true } = {}) {
    const key = nodeKey(nodeId);
    // Existing joined Rebuild orchestration (coordinator -> serial Apply).
    if (join && nodeLockVerifier(key)()) return fn(held.getStore().get(key).token);
    return enqueueNode(key, token=>fn(token));
}
function withNodes(ids, fn) {
    const keys=[...new Set(ids.map(nodeKey))].sort();
    const tokens = new Map();
    const take = n => n === keys.length ? fn(id => tokens.get(nodeKey(id))) : withNode(keys[n], token => {
        tokens.set(keys[n], token);
        return take(n + 1);
    });
    return take(0);
}

// Try the actual queues, not an advisory DB status or a second mutex. Every
// missing queue is reserved synchronously before yielding to any contender.
async function withIdleNodes(ids, fn) {
    const keys = writerRoster(ids), existing = new Map(held.getStore() || []);
    const missing = keys.filter(key => !existing.get(key)?.active);
    if (missing.some(key => queues.has(key))) throw error('REBUILD_BUSY');
    let release;
    const done = new Promise(resolve => { release = resolve; });
    const admissions = missing.map(key => {
        let joined;
        const ready = new Promise(resolve => { joined = resolve; });
        const wait = enqueueNode(key, () => { joined([key, held.getStore().get(key)]); return done; });
        return { ready, wait };
    });
    try {
        const fresh = await Promise.all(admissions.map(({ ready, wait }) => Promise.race([ready, wait])));
        return await held.run(new Map([...existing, ...fresh]), fn);
    } finally {
        release();
        await Promise.allSettled(admissions.map(({ wait }) => wait));
    }
}

// Classic entrypoints always join the queue unless an awaited, in-lock caller
// explicitly supplies its original, live lease. Inheriting an async context
// (e.g. a setImmediate or an unjoined agent request) grants no write authority.
async function withClassicAgentWriter(nodeId, fn, nodeLock) {
    if (!require('./rebuildMode').isRebuildEnabled()) return fn();
    if (nodeId == null || !String(nodeId)) throw error('REBUILD_AGENT_WRITER_BLOCKED');
    const key = nodeKey(nodeId);
    const write = async (token, afterCutover = false) => {
        const ownsNode = nodeLockVerifier(key);
        await assertAgentWriterAllowed(key);
        if (!ownsNode()) throw error('REBUILD_AGENT_WRITER_BLOCKED');
        return fn(token, afterCutover);
    };
    if (nodeLock === undefined) return enqueueNode(key, write);
    const lease = held.getStore()?.get(key);
    if (!lease?.active || lease.token !== nodeLock) throw error('REBUILD_AGENT_WRITER_BLOCKED');
    return write(nodeLock);
}
// Single active panel. No TTL index. The sole automatic orphan exception is
// the exact, aged telemetry-only row, never an ordinary writer reservation.
const active=new Set(), releasingCutovers=new Set(), rowId='apply', staleMs=120000;
const releasingHealth=new Set(), healthPublication=Symbol('link-health publication');
// This panel is the sole Apply writer. Announce Apply before its Mongo insert
// so an already-open status session can close before any writer is dispatched.
const pathReaders = new Set();
let writerAdmissions = 0;
const ordinaryRecoveryReaders = new Set();
let healthAdmissions = 0;
async function afterPathReaders(fn) {
    const flight = inFlight.begin('singleton-writer');
    writerAdmissions++;
    try {
        if (pathReaders.size) await Promise.allSettled(pathReaders);
        return await fn();
    } finally { writerAdmissions--; flight?.finish(); }
}
// Bind internal observers to the existing writer generation; never acquire,
// transfer or export its token for an observation.
const applyWriter = new AsyncLocalStorage();
function applyWriterVerifier(db, { requireNonStale = false } = {}) {
    const owner = applyWriter.getStore();
    if (!owner || !owner.sameDb(db)) throw error('REBUILD_LOCK_LOST');
    const verify = async () => {
        if (applyWriter.getStore() !== owner) throw error('REBUILD_LOCK_LOST');
        if (requireNonStale) await owner.verify(lockRead, undefined, true);
        else await owner.verify(lockRead);
    };
    // The last node observation must not be followed by another Mongo query.
    // Check only this live, already verified generation at that boundary.
    verify.assertHeld = () => {
        if (applyWriter.getStore() !== owner || !owner.isHeld?.(requireNonStale)) throw error('REBUILD_LOCK_LOST');
    };
    return verify;
}
function mongoStore(){return require('mongoose').connection.collection(lockName);}
function makeLocks(store=mongoStore(), clock=Date.now, {cutoverJournalDirectory=MAIN_CUTOVER_JOURNAL_DIR}={}) {
    const sameDb = db => db?.collection(lockName) === store;
    const mongoOnlyLocks = createMongoOnlyLocks({ store, sameDb, releaseOrphanHealth,
        wrapWriter: (verify, work) => applyWriter.run({ sameDb, verify }, work) });
    const ordinaryRecoveryScope = new AsyncLocalStorage();
    async function withPathSource(nodeId, read, recovery = false) {
        const key = nodeKey(nodeId);
        if (writerAdmissions || queues.has(key) || (recovery && healthAdmissions)) return;
        const reader = enqueueNode(key, async () => {
            const owns = nodeLockVerifier(key);
            // Writers drain this reader before they can enter. Waiting bars
            // fresh readers but must not revoke an admitted recovery lease.
            const allowed = recovery ? owns : () => writerAdmissions === 0 && owns() && queues.get(key) === ticket;
            if (!allowed()) return;
            const owner = await store.findOne({ _id: rowId, ...(!recovery && { healthOnly: { $ne: true } }) },
                { ...lockRead, projection: { _id: 1 } });
            if (owner !== null || !allowed()) return;
            return recovery ? ordinaryRecoveryScope.run(allowed, () => read(allowed)) : read(allowed);
        });
        const ticket = queues.get(key);
        pathReaders.add(reader);
        try { return await reader; }
        finally { pathReaders.delete(reader); }
    }
    const validDelete = (row, id) => row?._id===rowId && validGeneration(row.token) && row.allowStaleUnlock===false &&
        Object.keys(row).length===5 && row.heartbeat instanceof Date && Number.isFinite(+row.heartbeat) &&
        row.onlineDelete?.operationId===id && validIntent(row.onlineDelete);
    const writeDelete = async (prior, intent, session) => {
        const options=session?{session,collation}:cutoverWrite;
        const reply=await store.updateMany(exactLock(prior),{$set:{onlineDelete:intent}},options);
        if(!one(reply,'matchedCount')||reply.modifiedCount!==1)throw unproved();
        const row={...prior,onlineDelete:intent};
        if(!session&&!await store.findOne(exactLock(row),cutoverRead))throw unproved();
        return row;
    };
    async function withOnlineDeleteRecovery(db,id,mutate,work){
        if(!sameDb(db)||!validGeneration(id))throw unproved();
        const first=await store.findOne({_id:rowId},cutoverRead);
        if(!validDelete(first,id))return null;
        const {token,onlineDelete:intent}=first;
        const busy=()=>error('REBUILD_BUSY');
        if(active.has(token)||recoveringDeletes.has(token))throw busy();
        const here=processPin();
        const requireExited=owner=>{
            if(!owner.lifetime)throw error('DELETE_PANEL_UNGUARDED');
            if(owner.boot!==here.boot)throw error('DELETE_PANEL_BOOT_CHANGED');
            if(!processGone(owner))throw error('DELETE_PANEL_LIFETIME_UNPROVED');
        };
        if(!intent.drained)requireExited(intent.writer);
        if(intent.recoverer&&!sameProcess(intent.recoverer,here))requireExited(intent.recoverer);
        recoveringDeletes.add(token);
        try{
            return await withIdleNodes(intent.nodes.map(row=>row.nodeId),async()=>{
                let row=first;
                const owns=intent.nodes.map(node=>nodeLockVerifier(node.nodeId));
                let live=true;
                const now=()=>live&&owns.every(check=>check())&&!active.has(token);
                const verify=async session=>{
                    if(!now()||!await store.findOne(exactLock(row),session?{session,collation}:cutoverRead)||!now())throw busy();
                };
                try{
                    await verify();
                    return await work({generation:token,intent,verify,now,async claim(current){
                        if(!mutate||!now()||current?.()!==true)throw unproved();
                        await verify();
                        if(current()!==true)throw unproved();
                        if(!sameProcess(row.onlineDelete.recoverer,here))
                            row=await writeDelete(row,{...row.onlineDelete,recoverer:here});
                        await verify();
                        if(current()!==true)throw unproved();
                    },async fenceCommit(current){
                        if(!mutate||row.onlineDelete.db!=='committing'||row.onlineDelete.drained||
                            !now()||current?.()!==true)throw unproved();
                        // DELETE's transaction must write committed into this
                        // exact singleton document. A majority-acknowledged
                        // opposing write either wins the write conflict or
                        // does not match a committed winner. Never infer abort
                        // from a read of committing or from a timed-out write.
                        await verify();
                        if(current()!==true)throw unproved();
                        row=await writeDelete(row,{...row.onlineDelete,db:'commit-fenced',recoverer:here});
                        await verify();
                        if(current()!==true)throw unproved();
                    },async remove(session){
                        if(!mutate||!sameProcess(row.onlineDelete.recoverer,here)||!session?.inTransaction()||
                            row.onlineDelete.db==='committing'&&!row.onlineDelete.drained)throw unproved();
                        await verify(session);
                        if(!one(await store.deleteMany(exactLock(row),{session,collation}),'deletedCount'))throw unproved();
                    }});
                }finally{live=false;}
            });
        }finally{recoveringDeletes.delete(token);}
    }
    const exactMembership = (row, id) => row?._id === rowId && validGeneration(row.token) &&
        row.allowStaleUnlock === false && row.membershipOperation === id &&
        Object.keys(row).length === 6 && row.heartbeat instanceof Date && Number.isFinite(+row.heartbeat) &&
        isDeepStrictEqual(row.membershipNodes, writerRoster(row.membershipNodes));
    const membershipFence = row => {
        const filter = exactLock(row);
        return Object.freeze({
            ownerDigest: ownerDigest(row.token), nodes: row.membershipNodes,
            async verify(session) {
                if (!await store.findOne(filter, session ? { session, collation } : cutoverRead)) throw error('REBUILD_LOCK_LOST');
                return true;
            },
            async release(session) {
                if (!session?.inTransaction() || !one(await store.deleteMany(filter, { session, collation }), 'deletedCount'))
                    throw error('REBUILD_LOCK_LOST');
            },
        });
    };
    async function withMembershipRecovery(db, id, recover, legacy) {
        if (!sameDb(db) || !validGeneration(id)) throw error('REBUILD_LOCK_LOST');
        const row = await store.findOne({ _id: rowId }, lockRead);
        const bound = exactMembership(row, id);
        if (!bound && !(legacy?._id === id && legacyOwner(row))) return 'evidence-missing';
        if (active.has(row.token) || recoveringMembership.has(row.token)) return 'busy';
        recoveringMembership.add(row.token);
        try {
            if (!bound) {
                const reason = await proveLegacyOwner(db.db, legacy, row, new Date(clock()));
                if (reason) return reason;
            } else if (legacy) return 'evidence-missing';
            const fence = membershipFence(row);
            await fence.verify();
            return await recover(fence);
        }
        finally { recoveringMembership.delete(row.token); }
    }
    // Internal restart recovery of the exact promoted owner. The application
    // supplies its durable terminal proof and handles reads of completed work.
    async function withMainCutoverRecovery(db, id, recover) {
        const lost = () => error('REBUILD_LOCK_LOST');
        if (!validGeneration(id) || typeof recover !== 'function' || typeof db?.collection !== 'function' ||
            !db.db || !sameDb(db)) throw lost();
        if ([...(held.getStore()?.values() ?? [])].some(lease => lease.active)) throw lost();
        let row, identity, roster;
        try {
            row = await store.findOne({ _id: rowId }, cutoverRead);
            if (row !== null) {
                identity = Object.freeze(mainRowIdentity(row));
                if (identity.scope !== id || identity.operationId !== id) throw lost();
                roster = Object.freeze(writerRoster(row.cutoverNodes));
            }
        } catch { throw lost(); }
        if (row === null) throw error('REBUILD_MAIN_CUTOVER_NOT_RETAINED');
        if (active.has(row.token) || releasingCutovers.has(row.token)) throw error('REBUILD_BUSY');
        releasingCutovers.add(row.token);
        try {
            return await withNodes(roster, async () => {
                const leases = roster.map(id => held.getStore()?.get(id));
                if (leases.some(lease => !lease?.active || lease.handback)) throw lost();
                let handBack;
                const settled = new Promise(resolve => { handBack = resolve; });
                for (const lease of leases) lease.handback = settled;

                const filter = exactLock(row);
                let live = true, phase = 'open', released = false, checks = 0, pendingRelease, deleting = false, journal, head, appliedHead, businessHistory;
                const owns = () => live && releasingCutovers.has(row.token) && !active.has(row.token) &&
                    roster.every((id, i) => leases[i].active && held.getStore()?.get(id) === leases[i]);
                const check = async (durable = false) => {
                    if (!owns() || !['open', 'proving'].includes(phase)) throw lost();
                    checks++;
                    try {
                        const history = await proveMainCutoverOwner(db.db, lockName, row, appliedHead);
                        if (!history || (businessHistory && businessHistory !== history)) throw lost();
                        businessHistory = history;
                        const exact = await store.findOne(filter, cutoverRead);
                        if (!owns() || !exact || !isDeepStrictEqual(exact, row) ||
                            !['open', 'proving'].includes(phase) || readRecoverableCutover(journal, identity, durable).head !== head) throw lost();
                        return true;
                    } catch {
                        phase = 'closed';
                        throw lost();
                    } finally { checks--; }
                };
                const verify = () => check();
                async function releaseExact(prove) {
                    try {
                        await verify();
                        if (await prove() !== true) throw lost();
                        await check(true);
                        if (!owns() || phase !== 'proving' || checks) throw lost();
                    } catch {
                        phase = 'closed';
                        throw lost();
                    }
                    phase = 'closed';
                    deleting = true;
                    const unconfirmed = () => error('REBUILD_MAIN_CUTOVER_RELEASE_UNCONFIRMED');
                    let ack;
                    try {
                        // The exact singleton preimage permits at most one
                        // deletion. deleteMany has no retryable-write replay.
                        ack = await store.deleteMany(filter, cutoverWrite);
                    } catch { throw unconfirmed(); }
                    if (ack?.acknowledged === true && ack.deletedCount === 0) throw lost();
                    if (!one(ack, 'deletedCount')) throw unconfirmed();
                    try { if (await store.findOne({ _id: rowId, token: row.token }, cutoverRead) !== null) throw unconfirmed(); }
                    catch { throw unconfirmed(); }
                    released = true;
                    return true;
                }
                function release(prove) {
                    if (!owns() || phase !== 'open' || checks || typeof prove !== 'function') return Promise.reject(lost());
                    phase = 'proving';
                    pendingRelease = releaseExact(prove);
                    void pendingRelease.catch(() => {});
                    return pendingRelease;
                }
                function commitApplied(work) {
                    if (!owns() || phase !== 'open' || checks || typeof work !== 'function' ||
                        readRecoverableCutover(journal, identity, true).status !== 'applied') throw lost();
                    phase = 'proving';
                    deleting = true;
                    pendingRelease = (async () => {
                        try {
                            await check(true);
                            await transactOnce({ db }, { db }, async session => {
                                const options = { session, collation, timeoutMS: 5000 };
                                if (!isDeepStrictEqual(await store.findOne(filter, options), row)) throw lost();
                                await work(session);
                                if (!one(await store.deleteMany(filter, options), 'deletedCount')) throw lost();
                                await check(true);
                            }, () => {
                                if (!owns() || phase !== 'proving' || checks) throw lost();
                            });
                        } finally {
                            phase = 'closed';
                            // Read after the session has joined, including an ambiguous commit ACK.
                            released = await store.findOne({ _id: rowId, token: row.token }, cutoverRead) === null;
                        }
                        if (!released) throw error('REBUILD_MAIN_CUTOVER_RELEASE_UNCONFIRMED');
                        return true;
                    })();
                    void pendingRelease.catch(() => {});
                    return pendingRelease;
                }
                try {
                    try {
                        journal = createFileCutoverJournal({ directory: cutoverJournalDirectory });
                        const state = readRecoverableCutover(journal, identity, true);
                        head = state.head;
                        if (state.status === 'applied') appliedHead = head;
                    } catch { throw lost(); }
                    await check(true);
                    const proveBusiness = async scope => {
                        await check(true);
                        if (readRecoverableCutover(journal, identity, true).status !== 'applied' ||
                            !await proveUnchangedCutoverBusiness(db.db, lockName, row, scope)) return false;
                        return check(true);
                    };
                    return await recover(Object.freeze({ identity, roster, verify, release, commitApplied, proveBusiness,
                        businessPublished: businessHistory === 'published' }));
                } finally {
                    live = false;
                    // Keep the leases until an already-started delete settles.
                    if (deleting) await pendingRelease.catch(() => {});
                    handBack(released);
                }
            });
        } finally { releasingCutovers.delete(row.token); }
    }
    async function releaseOrphanHealth() {
        const prior=await store.findOne({_id:rowId,healthOnly:true},cutoverRead);
        const keys=['_id','token','heartbeat','allowStaleUnlock','healthOnly'];
        if (!prior || Object.getPrototypeOf(prior)!==Object.prototype || Reflect.ownKeys(prior).length!==keys.length ||
            !keys.every(key=>Object.hasOwn(prior,key)) || prior._id!==rowId || prior.healthOnly!==true ||
            prior.allowStaleUnlock!==false || !validGeneration(prior.token) || !(prior.heartbeat instanceof Date) ||
            !(prior.heartbeat.getTime()<=clock()-staleMs) || active.has(prior.token) || releasingHealth.has(prior.token)) return false;
        // Single-panel writer model: a local active owner (including one
        // awaiting its insert ACK) is never an orphan. An old unmarked row,
        // cutover or reservation is never adopted, even if it is aged.
        releasingHealth.add(prior.token);
        try {
            const ack=await store.deleteMany(exactLock(prior),cutoverWrite);
            if (ack?.acknowledged===true && ack.deletedCount===0) return false;
            if (!one(ack,'deletedCount')) throw error('REBUILD_LOCK_RELEASE_UNCONFIRMED');
            return true;
        } catch { throw error('REBUILD_LOCK_RELEASE_UNCONFIRMED'); }
        finally { releasingHealth.delete(prior.token); }
    }
    // DB restore is another writer of the same singleton, not a check of its
    // status. Its namespace must be physically absent from the child's input.
    // This owner never expires, has no heartbeat to drain, and cannot be
    // claimed by stale unlock, Install recovery, or cutover handback.
    async function runRestore(restore) {
        const token = randomUUID();
        const heldOperation = copyHeldOperation({ kind: 'db-restore', operationId: randomUUID() }, token);
        const unknown = () => error('BACKUP_RESTORE_UNCONFIRMED');
        if (!heldOperation) throw unknown();
        const row = { _id: rowId, token, heartbeat: new Date(clock()), allowStaleUnlock: false, restore: true, heldOperation };
        try {
            if ((await store.insertOne(row, majority))?.acknowledged !== true) throw unknown();
        } catch (e) {
            if (e?.code === 11000) throw error('REBUILD_BUSY');
            throw unknown();
        }
        const filter = exactLock(row);
        const notStarted = Symbol('restore child did not spawn');
        let result;
        try {
            if (!await store.findOne(filter, cutoverRead)) throw unknown();
            result = await restore(notStarted);
            if (!await store.findOne(filter, cutoverRead)) throw unknown();
            // Only after confirmed child success or a known no-spawn, and
            // exact owner readback in either case.
            // A lost delete reply can mean it committed. Do not retry it,
            // recreate the owner, or turn a later absence into success.
            if (!one(await store.deleteMany(filter, cutoverWrite), 'deletedCount')) throw unknown();
        } catch {
            throw unknown();
        }
        if (result === notStarted) throw error('BACKUP_RESTORE_NOT_STARTED');
    }
    const run=async (fn,{allowStaleUnlock=true,ordinaryMembership=false,reclaimHealthOrphan=true,binaryUpdate=false,heldOperation,mongoOnly=false,onlineDelete=false}={},kind)=>{
        const token=randomUUID(), beat=()=>new Date(clock());
        // Stamp this generation at acquisition, before any Install reservation or dispatch.
        // Marking it only on retain() would leave a crash window after the first write.
        const health=kind===healthPublication;
        const row={_id:rowId,token,heartbeat:beat(),allowStaleUnlock:!health&&allowStaleUnlock===true,...(health&&{healthOnly:true})};
        if (heldOperation !== undefined) {
            const metadata = copyHeldOperation(heldOperation, token);
            if (!metadata || allowStaleUnlock !== false || health || ordinaryMembership || metadata.kind === 'db-restore'
                || binaryUpdate !== (metadata.kind === 'binary-update')) throw error('REBUILD_LOCK_LOST');
            row.heldOperation = metadata;
        }
        if (mongoOnly) {
            if (!row.heldOperation || row.allowStaleUnlock || health || ordinaryMembership || binaryUpdate) throw error('REBUILD_LOCK_LOST');
            return mongoOnlyLocks.run(row, fn, reclaimHealthOrphan);
        }
        const insert=async()=>{
            if(row.allowStaleUnlock)await store.insertOne(row);
            else if ((await store.insertOne(row,majority))?.acknowledged!==true)throw error('REBUILD_LOCK_LOST');
        };
        if(health)active.add(token);
        try {
            try { await insert(); }
            catch (e) {
                if (e?.code!==11000)throw e;
                if (!reclaimHealthOrphan||!await releaseOrphanHealth())throw e;
                await insert(); // first insert was a confirmed duplicate; never replay deletion
            }
        } catch(e) { if(health)active.delete(token); if(e?.code===11000)throw error('REBUILD_BUSY'); throw e; }
        active.add(token);let lost=false, heartbeat, reservation, handedBack=false;
        let live=true, lastBeat=row.heartbeat, cutoverPhase, cutoverFilter, checks=0, drainFailed=false;
        let membershipOperation, membershipReleased=false, binaryPin, deletePin, openingDelete;
        const canVerifyCutover = () => live && !lost && (cutoverPhase === 'promoted' || cutoverPhase === 'settling');
        const verifyCutover = async note => {
            if (!canVerifyCutover()) {
                note?.('lock-cutover-reservation');
                throw error('REBUILD_LOCK_LOST');
            }
            checks++;
            try {
                let observed;
                try { observed = await store.findOne(cutoverFilter, cutoverRead); }
                catch (err) { note?.('lock-cutover-reservation-unavailable'); throw err; }
                if (!observed || !canVerifyCutover()) {
                    note?.('lock-cutover-reservation');
                    throw error('REBUILD_LOCK_LOST');
                }
                return true;
            } catch {
                lost=true;
                throw error('REBUILD_LOCK_LOST');
            } finally { checks--; }
        };
        const verifyCurrent=async (options,note,requireNonStale=false)=>{
            if(requireNonStale && (row.allowStaleUnlock || cutoverPhase))throw error('REBUILD_LOCK_LOST');
            if(cutoverPhase)return verifyCutover(note);
            if(!live || lost)throw error('REBUILD_LOCK_LOST');
            const current=await store.findOne({_id:rowId,token,...(health&&{healthOnly:true,allowStaleUnlock:false})},health||binaryUpdate?cutoverRead:options);
            // Mongo scalar equality also matches array elements; the bounded
            // observer must prove the exact original scalar generation.
            if(!current || (requireNonStale && current.allowStaleUnlock!==false) || ((options||health||binaryUpdate) && (current._id!==rowId || current.token!==token)) ||
                (binaryUpdate && (current.allowStaleUnlock !== false || !isDeepStrictEqual(current.binaryUpdate,binaryPin))) ||
                (health && (current.healthOnly!==true || current.allowStaleUnlock!==false || Reflect.ownKeys(current).length!==5)) ||
                !live || lost || cutoverPhase)
                throw error('REBUILD_LOCK_LOST');
        };
        const verify=note=>verifyCurrent(undefined,typeof note==='function'?note:undefined);
        const timer=setInterval(()=>{
            if (!heartbeat && !cutoverPhase && !membershipOperation && !openingDelete) {
                const nextBeat=beat();
                heartbeat=store.updateOne({_id:rowId,token},{$set:{heartbeat:nextBeat}})
                    .then(x=>{if(x.matchedCount!==1)lost=true;else lastBeat=nextBeat;},()=>{lost=true;})
                    .finally(()=>{heartbeat=undefined;});
            }
        },15000);timer.unref();
        let completed=false, retained=false, callbackResult, noDispatchProof, terminalProof, unreachableRecord, releaseNodeQueues;
        const retain=()=>{retained=true;};
        if(onlineDelete===true&&!row.allowStaleUnlock&&!health)deleteOwners.set(retain,async(db,input)=>{
            if(!sameDb(db)||!live||lost||retained||openingDelete||releaseNodeQueues||!validIntent(input)||!sameProcess(input.writer,processPin())||
                input.drained||input.db!=='open'||input.recoverer||input.nodes.some(node=>node.phase!=='ready'))throw unproved();
            const owns=input.nodes.map(node=>nodeLockVerifier(node.nodeId));
            const leases=input.nodes.map(node=>held.getStore()?.get(node.nodeId));
            const assert=()=>{if(!live||lost||retained||!owns.every(check=>check()))throw unproved();};
            assert();
            if(leases.some(lease=>lease.handback))throw unproved();
            openingDelete=true;
            clearInterval(timer);
            // End the local leases with their callbacks, but keep the queues
            // closed until this owner receives the exact singleton delete ACK.
            const handback=new Promise(resolve=>{releaseNodeQueues=resolve;});
            for(const lease of leases)lease.handback=handback;
            try{
                await waitForPanelLifetime();
                await heartbeat;
                assert();
                deletePin=await writeDelete({...row,heartbeat:lastBeat},{...input,writer:processPin()});
                assert();
            }catch(error){retain();throw error;}
            const change=async(next,session)=>{
                assert();
                const pin=await writeDelete(deletePin,next,session);
                assert();
                if(!session)deletePin=pin;
            };
            return Object.freeze({
                async step(id,from,to,peerAfter){
                    const intent=deletePin.onlineDelete;
                    const node=intent.nodes.find(node=>node.nodeId===id);
                    if(intent.db!=='open'||node?.phase!==from||
                        !['ready:staging','staging:staged','sending:done',...(node.bound?
                            ['staged:preparing','preparing:prepared','prepared:sending']:['staged:sending'])].includes(`${from}:${to}`))throw unproved();
                    const next={...intent,nodes:intent.nodes.map(node=>node.nodeId===id?{...node,phase:to,
                        ...(peerAfter!==undefined&&{peerAfter})}:node)};
                    if(!validIntent(next))throw unproved();
                    await change(next);
                },
                async arm(){
                    const intent=deletePin.onlineDelete;
                    if(intent.db!=='open'||intent.nodes.some(node=>node.phase!=='done'))throw unproved();
                    await change({...intent,db:'committing'});
                },
                async commit(session){
                    const intent=deletePin.onlineDelete;
                    if(!session?.inTransaction()||intent.db!=='committing')throw unproved();
                    await change({...intent,db:'committed'},session);
                },
            });
        });
        // Agent writers normally need only their node queue. Publish the
        // exact component in the same non-expiring singleton before SSH so
        // those writers remain fenced on panel/transport loss.
        const pinBinaryUpdate = async (operationId, nodes) => {
            const ids = writerRoster(nodes), leases = ids.map(id => held.getStore()?.get(id));
            const owns = ids.map(nodeLockVerifier);
            if (!binaryUpdate || row.allowStaleUnlock || !validGeneration(operationId) ||
                !owns.every(check => check()) || leases.some(lease => lease.handback) || retained || releaseNodeQueues)
                throw error('REBUILD_LOCK_LOST');
            await verifyCurrent(lockRead);
            if (!live || lost || retained || releaseNodeQueues || !owns.every(check => check()) || leases.some(lease => lease.handback))
                throw error('REBUILD_LOCK_LOST');
            // End the async lease with its callback, but keep these queues
            // closed through the exact singleton delete and absence read.
            const handback = new Promise(resolve => { releaseNodeQueues = resolve; });
            for (const lease of leases) lease.handback = handback;
            const filter = {_id:rowId, token, allowStaleUnlock:false, binaryUpdate:{$exists:false}};
            const value = { operationId, nodes:ids };
            try {
                if (!one(await store.updateMany(filter, {$set:{binaryUpdate:value}}, cutoverWrite), 'matchedCount'))
                    throw error('REBUILD_LOCK_LOST');
                const readback = await store.findOne({_id:rowId, token}, cutoverRead);
                if (!live || lost || !owns.every(check => check()) || readback?._id !== rowId || readback.token !== token ||
                    readback.allowStaleUnlock !== false || !isDeepStrictEqual(readback.binaryUpdate, value))
                    throw error('REBUILD_LOCK_LOST');
                binaryPin = value;
            } catch (e) { retain(); throw e; }
        };
        if (ordinaryMembership === true && !row.allowStaleUnlock) membershipOwners.set(retain, {
            async pin(db, id, nodes, persist) {
                if (!live || lost || membershipOperation || retained || cutoverPhase || reservation ||
                    !sameDb(db) || !validGeneration(id)) throw error('REBUILD_LOCK_LOST');
                const membershipNodes = writerRoster(nodes);
                const leases = membershipNodes.map(node => held.getStore()?.get(node));
                if (leases.some(lease => !lease?.active || lease.handback)) throw error('REBUILD_LOCK_LOST');
                membershipOperation = id; // suppress ordinary delete even after a lost COMMIT reply
                activeMembership.add(id);
                clearInterval(timer);
                const handback = new Promise(resolve => { releaseNodeQueues = resolve; });
                for (const lease of leases) lease.handback = handback;
                await heartbeat;
                if (!live || lost) throw error('REBUILD_LOCK_LOST');
                const prior = {...row, heartbeat: lastBeat};
                const change = { membershipNodes, membershipOperation: id };
                await persist(ownerDigest(token), async session => {
                    if (!session?.inTransaction() || !one(await store.updateMany(exactLock(prior),
                        { $set: change }, { session, collation }), 'matchedCount')) throw error('REBUILD_LOCK_LOST');
                });
                const current = await store.findOne({_id:rowId,token},cutoverRead);
                if (!isDeepStrictEqual(current,{...prior,...change})) throw error('REBUILD_LOCK_LOST');
                return membershipFence(current);
            },
            released() { if (membershipOperation) membershipReleased = true; },
        });
        if (!row.allowStaleUnlock && !health) {
            let writing = false;
            const phases = { 'apply-intent': ['settlement-intent'], 'settlement-intent': ['settled', 'refused'] };
            unreachableOwners.set(retain, async record => {
                if (!live || lost || writing || retained || cutoverPhase || reservation || handedBack ||
                    !validGeneration(record?.operationId) || record.action !== 'remove-unreachable' ||
                    (unreachableRecord ? unreachableRecord.operationId !== record.operationId || !phases[unreachableRecord.phase]?.includes(record.phase)
                        : record.phase !== (record.mode === 'one-side' ? 'apply-intent' : 'settlement-intent'))) {
                    throw error('REBUILD_LOCK_LOST');
                }
                writing = true;
                try {
                    await verify();
                    const selector = { _id: rowId, token, allowStaleUnlock: false, cutover: { $exists: false },
                        installRecovery: { $exists: false }, installRecoveryClaim: { $exists: false },
                        removeUnreachable: unreachableRecord === undefined ? { $exists: false } : unreachableRecord };
                    const ack = await store.updateMany(selector, { $set: { removeUnreachable: record } }, majority);
                    if (!one(ack, 'matchedCount') || ack.modifiedCount !== 1) throw error('REBUILD_LOCK_LOST');
                    unreachableRecord = record;
                    if (!await store.findOne({ ...selector, removeUnreachable: record }, lockRead)) throw error('REBUILD_LOCK_LOST');
                    await verify();
                    return true;
                } catch {
                    retain();
                    throw error('REBUILD_LOCK_LOST');
                } finally { writing = false; }
            });
        }
        // Use the retain from the original run, including on already-held paths.
        // promote() is one-shot; only its acknowledged exact readback grants
        // verify(). settle(prove) takes a trusted original-writer proof callback:
        // return true only after exact terminal journal, writer drain and any
        // business settlement proofs. It revokes verify and permits deletion
        // only on successful outer return. Neither method can adopt an old row.
        if (!health) cutoverOwners.set(retain, Object.freeze({
            nonStale: !row.allowStaleUnlock,
            async promote(identity, nodeIds) {
                if (!live || lost || cutoverPhase || retained || reservation || handedBack) throw error('REBUILD_LOCK_LOST');
                cutoverPhase='promoting'; // suppress ordinary cleanup before any await
                clearInterval(timer);
                try {
                    const cutover=journalIdentity(identity);
                    const roster=nodeIds === undefined ? {} : { cutoverNodes: writerRoster(nodeIds) };
                    const leases = roster.cutoverNodes?.map(id => held.getStore()?.get(id)).filter(lease => lease?.active) ?? [];
                    if (leases.length) {
                        if (leases.some(lease => lease.handback)) throw error('REBUILD_LOCK_LOST');
                        const handback = new Promise(resolve => { releaseNodeQueues = resolve; });
                        for (const lease of leases) lease.handback = handback;
                    }
                    await heartbeat;
                    if (!live || lost || retained) throw error('REBUILD_LOCK_LOST');
                    const before={...row, heartbeat:lastBeat};
                    const change={allowStaleUnlock:false, cutover, ...roster};
                    const ack=await store.updateMany(exactLock(before), { $set: change }, cutoverWrite);
                    if (!live || lost || retained || !one(ack,'matchedCount') || ack.modifiedCount!==1)
                        throw error('REBUILD_LOCK_LOST');
                    cutoverFilter=exactLock({...before, ...change});
                    if (!await store.findOne(cutoverFilter, cutoverRead) || !live || lost || retained) throw error('REBUILD_LOCK_LOST');
                    cutoverPhase='promoted';
                    async function settle(prove, recheck, noDispatch = false) {
                        checkSync('lock-settlement-admission', () => {
                            if (!live || lost || retained || cutoverPhase!=='promoted') throw error('REBUILD_LOCK_LOST');
                        });
                        cutoverPhase='settling';
                        try {
                            checkSync('lock-settlement-quiescence', () => {
                                if (checks || typeof prove!=='function') throw error('REBUILD_LOCK_LOST');
                            });
                            await check('lock-before-settlement-proof', verifyCutover);
                            checkSync('lock-settlement-authority', () => {
                                if (!canVerifyCutover() || retained) throw error('REBUILD_LOCK_LOST');
                            });
                            if (await prove()!==true) {
                                logTerminalCheck('lock-settlement-proof-result');
                                throw error('REBUILD_LOCK_LOST');
                            }
                            await check('lock-after-settlement-proof', verifyCutover);
                            checkSync('lock-settlement-completion', () => {
                                if (!canVerifyCutover() || retained || checks) throw error('REBUILD_LOCK_LOST');
                            });
                            if (noDispatch) noDispatchProof=recheck;
                            else terminalProof=recheck;
                            cutoverPhase='settled';
                        } catch {
                            lost=true;
                            throw error('REBUILD_LOCK_LOST');
                        }
                    }
                    return Object.freeze({verify:verifyCutover, settle: (prove, recheck) => settle(prove, recheck), blockHandback() { drainFailed=true; lost=true; },
                        async settleNoDispatch(journal, head, drain, assertScopedTail) {
                            const check = () => {
                                if (assertScopedTail) {
                                    assertScopedTail();
                                    return readScopedNoDispatch(journal, cutover) === head;
                                }
                                const proof = readMainCutover(journal, cutover, true);
                                return proof.noDispatch && proof.head === head;
                            };
                            await settle(async () => await drain() === true && check(), check, true);
                        },
                    });
                } catch {
                    lost=true;
                    throw error('REBUILD_LOCK_LOST');
                }
            },
        }));
        if (!row.allowStaleUnlock && !health) installOwners.set(retain, {
            async bind(db, session, receipt) {
                if (cutoverPhase || reservation || !session?.inTransaction() || !active.has(token) || !sameDb(db)) throw error('REBUILD_LOCK_LOST');
                reservation = { ...receipt, ownerDigest: ownerDigest(token), phase: 'installing' };
                const bound = await store.updateMany({ _id: rowId, token, allowStaleUnlock: false,
                    installRecovery: { $exists: false } }, { $set: { installRecovery: reservation } }, { session });
                if (!one(bound, 'matchedCount')) throw error('REBUILD_LOCK_LOST');
            },
            // Called by Install only after its original DIRECT transport closes.
            handBack() { handedBack=true; },
        });
        try {
            // A lifecycle with unconfirmed settlement must not delete its
            // exclusion record on unwind. The token is never transferred.
            const isHeld = nonStale => live && !lost && !retained && (!nonStale || !row.allowStaleUnlock && !cutoverPhase);
            callbackResult=await applyWriter.run({sameDb,verify:verifyCurrent,isHeld},()=>fn(verify,retain,binaryUpdate ? pinBinaryUpdate : undefined));
            completed=true;
            return callbackResult;
        } finally {
            live=false;
            clearInterval(timer);
            cutoverOwners.delete(retain);
            installOwners.delete(retain);
            unreachableOwners.delete(retain);
            membershipOwners.delete(retain);
            deleteOwners.delete(retain);
            let released=false;
            try {
                // The exact singleton predicate matches at most one row. Use
                // the non-retryable MongoDB delete form even on retryWrites clients.
                if (cutoverPhase) {
                    // Readers may still close after settlement. Reconfirm
                    // publication and the durable tail at the owning handback.
                    if (completed && cutoverPhase==='settled' && !lost && !retained &&
                        (noDispatchProof ? noDispatchProof() : callbackResult?.status!=='not-dispatched' &&
                            (!terminalProof || await terminalProof()===true)) && !lost && !retained) {
                        const ack=await check('lock-delete-reply', () => store.deleteMany(cutoverFilter, cutoverWrite));
                        released=one(ack,'deletedCount');
                        if (!released) logTerminalCheck(ack?.acknowledged===true && ack.deletedCount===0
                            ? 'lock-delete-exact-row' : 'lock-delete-ack');
                    }
                } else if(openingDelete){
                    if(deletePin){
                        const current=await store.findOne({_id:rowId,token},cutoverRead);
                        const expected=deletePin.onlineDelete, seen=current?.onlineDelete;
                        if(validDelete(current,expected.operationId)&&!seen.recoverer&&
                            (isDeepStrictEqual(seen,expected)||expected.db==='committing'&&isDeepStrictEqual(seen,{...expected,db:'committed'}))){
                            if(!retained&&!lost&&(completed&&seen.db==='committed'||seen.nodes.every(node=>node.phase==='ready')))
                                released=one(await store.deleteMany(exactLock(current),cutoverWrite),'deletedCount');
                            else await writeDelete(current,{...seen,drained:true});
                        }
                    }
                } else if (membershipOperation) {
                    released = membershipReleased;
                } else if (retained && reservation && handedBack) {
                    await heartbeat;
                    if (!lost) await store.updateMany({ _id: rowId, token, allowStaleUnlock: false,
                        installRecovery: reservation }, { $set: { 'installRecovery.phase': 'ready' } }, majority);
                } else if (!retained && unreachableRecord) {
                    if (completed && !lost && ['settled', 'refused'].includes(unreachableRecord.phase)) {
                        const result = await store.deleteMany({ _id: rowId, token, allowStaleUnlock: false,
                            removeUnreachable: unreachableRecord }, majority);
                        released = one(result, 'deletedCount');
                    }
                } else if(binaryUpdate && !retained && !lost){
                    await heartbeat;
                    if (!lost) {
                        const filter = {_id:rowId,token,allowStaleUnlock:false,
                            binaryUpdate:binaryPin ?? {$exists:false}};
                        const ack = await store.deleteMany(filter,cutoverWrite);
                        released = one(ack,'deletedCount') && await store.findOne({_id:rowId,token},cutoverRead) === null;
                    }
                } else if(!binaryUpdate && !retained){
                    if(health)await heartbeat;
                    const result=health ? await store.deleteMany(exactLock({...row,heartbeat:lastBeat}),cutoverWrite)
                        : ordinaryMembership===true&&!row.allowStaleUnlock
                        ? await store.deleteMany({_id:rowId,token,allowStaleUnlock:false,cutover:{$exists:false}},cutoverWrite)
                        : await store.deleteMany({_id:rowId,token});
                    released=result?.acknowledged===true && result.deletedCount===1;
                }
            } catch {
                // Do not expose DB details or replace a primary callback refusal.
            } finally {
                // An unconfirmed local drain cannot hand back a live owner.
                if(!drainFailed)active.delete(token);
                if(membershipOperation)activeMembership.delete(membershipOperation);
                // A missing row is not an ACK: a waiter submitted under this
                // cutover must not proceed on ambiguous or retained release.
                releaseNodeQueues?.(released);
            }
            if(completed&&!released){
                const failure=error('REBUILD_LOCK_RELEASE_UNCONFIRMED');
                if(cutoverPhase==='settled')failure.settledMain=true;
                const fencePredicate=noDispatchProof&&projectFencePredicate(callbackResult?.fencePredicate);
                if(fencePredicate)failure.fencePredicate=fencePredicate;
                throw failure;
            }
            if(released&&(noDispatchProof||completed&&ordinaryMembership===true&&!row.allowStaleUnlock&&!lost&&!cutoverPhase)
                &&callbackResult?.status==='not-dispatched')noDispatchHandbacks.add(callbackResult);
        }
    };
    const status=async({inspectCutover=false,inspectMembership=false,inspectHeldOperation=false}={})=>{
        const row=await store.findOne({_id:rowId},inspectCutover||inspectMembership||inspectHeldOperation ? cutoverRead : undefined);
        if(!row)return {locked:false};
        const eligible=row.allowStaleUnlock===true&&!Object.hasOwn(row,'cutover')&&!Object.hasOwn(row,'membershipOperation')&&!Object.hasOwn(row,'binaryUpdate');
        if(inspectCutover&&Object.hasOwn(row,'cutover')){
            let cutover={phase:'unavailable'};
            try {
                const identity=mainRowIdentity(row);
                const journal=createFileCutoverJournal({directory:cutoverJournalDirectory});
                const proof=readCutoverStatus(journal,identity,row.cutoverNodes);
                if(journalPhases.has(proof?.phase))cutover={phase:proof.phase,
                    ...(proof.operationId&&{operationId:proof.operationId}),
                    ...(journalCheckpoints.has(proof.checkpoint)&&{checkpoint:proof.checkpoint}),
                    ...(proof.fencePredicate&&{fencePredicate:proof.fencePredicate}),
                    ...(proof.detail&&{detail:proof.detail})};
                if(proof?.noDispatch&&!active.has(row.token)&&!releasingCutovers.has(row.token)){
                    const durable=readMainCutover(journal,identity,true);
                    if(durable.noDispatch&&durable.head===proof.head)cutover.releaseTicket=releaseTicket(row,proof.head);
                }
            } catch { /* Missing/unreadable/unmatched is not a disposition. */ }
            return {locked:true,stale:false,cutover};
        }
        if(inspectMembership && validGeneration(row.membershipOperation) && !active.has(row.token)) {
            try {
                if(exactMembership(row,row.membershipOperation))
                    return {locked:true,stale:false,membershipOperation:{operationId:row.membershipOperation}};
            } catch { /* A malformed roster still holds the lock, without a recovery action. */ }
        }
        const heldOperation = inspectHeldOperation && row.allowStaleUnlock === false &&
            !['cutover', 'membershipOperation', 'healthOnly', 'installRecovery', 'installRecoveryClaim'].some(key => Object.hasOwn(row, key))
            ? copyHeldOperation(row.heldOperation, row.token) : undefined;
        return {locked:true,...(eligible&&{token:row.token}),
            stale:eligible&&!active.has(row.token)&&new Date(row.heartbeat).getTime()<=clock()-staleMs,
            ...(heldOperation&&{heldOperation: {...heldOperation, ...(mongoOnlyLocks.inspect(row)&&{resolveAvailable:true})}})};
    };
    async function releaseCutover(ticket) {
        const blocked=()=>error('REBUILD_MAIN_CUTOVER_RELEASE_BLOCKED');
        if(typeof ticket!=='string'||!ticketSyntax.test(ticket))throw blocked();
        let row;
        try {
            row=await store.findOne({_id:rowId},cutoverRead);
            // This panel has a single live process (the same assumption as
            // stale-lock admission). The live owner remains active through
            // the joined local drain. After restart only the journal proves
            // no handoff; process absence alone is never sufficient.
            if(!row||active.has(row.token)||releasingCutovers.has(row.token))throw blocked();
            const identity=mainRowIdentity(row);
            const journal=createFileCutoverJournal({directory:cutoverJournalDirectory});
            const proof=readMainCutover(journal,identity);
            if(!proof.noDispatch||!timingSafeEqual(Buffer.from(ticket,'hex'),Buffer.from(releaseTicket(row,proof.head),'hex')))
                throw blocked();
            const durable=readMainCutover(journal,identity,true);
            if(!durable.noDispatch||durable.head!==proof.head)throw blocked();
        } catch { throw blocked(); }
        let ack;
        try {
            releasingCutovers.add(row.token);
            // One non-retryable majority delete, even when retryWrites is on.
            // At most one row can match; include the entire observed preimage.
            ack=await store.deleteMany(exactLock(row),cutoverWrite);
        } catch {
            // Later absence is not acknowledgement. Never retry or recreate.
            throw error('REBUILD_MAIN_CUTOVER_RELEASE_UNCONFIRMED');
        } finally { releasingCutovers.delete(row.token); }
        if(ack?.acknowledged===true&&ack.deletedCount===0)throw blocked();
        if(!one(ack,'deletedCount'))throw error('REBUILD_MAIN_CUTOVER_RELEASE_UNCONFIRMED');
        return {locked:false,outcome:'not-dispatched',retryAllowed:false};
    }
    const unlock=async token=>{
        if(typeof token!=='string'||active.has(token))throw error('REBUILD_LOCK_NOT_STALE');
        // Check eligibility inside the delete. An unmarked legacy row could be an unresolved Install.
        const res=await store.deleteOne({_id:rowId,token,heartbeat:{$lte:new Date(clock()-staleMs)},cutover:{$exists:false},
            membershipOperation:{$exists:false},binaryUpdate:{$exists:false},
            $expr:{$eq:['$allowStaleUnlock',true]}});
        if(res?.acknowledged!==true||res.deletedCount!==1)throw error('REBUILD_LOCK_NOT_STALE');
        return {locked:false};
    };
    // A dedicated claimant for Install; not an unlock/takeover API. The atomic
    // settlement caller supplies the same session as its state and copy CASes.
    async function readInstallRecovery(db, nodeId, actor) {
        const blocked = () => error('REBUILD_L2TP_INSTALL_RECOVERY_BLOCKED');
        if (!sameDb(db)) throw blocked();
        const row = await store.findOne({ _id: rowId }, lockRead);
        if (row === null) return null;
        const receipt = row?.installRecovery;
        const prior = row?.installRecoveryClaim;
        // 8a56425 and pre-handoff crashes have no durable proof the original
        // writer has exited. Neither age nor an empty local active set suffices.
        if (row?._id !== rowId || row.allowStaleUnlock !== false || !validGeneration(row.token) || Object.hasOwn(row, 'cutover')
            || active.has(row.token) || ![1, 2].includes(receipt?.version)
            || receipt.phase !== 'ready' || receipt.nodeId !== nodeId || receipt.actor !== actor
            || receipt.ownerDigest !== ownerDigest(row.token)) throw blocked();
        // A legacy UUID cannot distinguish a host refusal from an unknown
        // settlement COMMIT. Only the positively published retryable state
        // permits rotation, even after a panel restart.
        const hadClaim = Object.hasOwn(row, 'installRecoveryClaim');
        if (hadClaim && !retryableClaim(prior)) throw blocked();
        const filter = exactLock(row);
        return { receipt, async claim(session) {
            if (!session?.inTransaction() || active.has(row.token)) throw blocked();
            const value = { id: randomUUID(), phase: 'active' };
            if (!one(await store.updateMany(filter, { $set: { installRecoveryClaim: value } }, { session }), 'matchedCount')) throw blocked();
            const actual = await store.findOne({ _id: rowId, token: row.token, installRecoveryClaim: value }, { session });
            if (!actual) throw blocked();
            const claimed = exactLock(actual);
            return {
                async verify(session) {
                    if (!await store.findOne(claimed, session ? { session } : lockRead)) throw blocked();
                },
                async releaseClaim() {
                    const update = hadClaim ? { $set: { installRecoveryClaim: prior } } : { $unset: { installRecoveryClaim: '' } };
                    if (!one(await store.updateMany(claimed, update, majority), 'matchedCount')) throw blocked();
                },
                async allowRecheck() {
                    if (!one(await store.updateMany(claimed,
                        { $set: { installRecoveryClaim: { id: value.id, phase: 'retryable' } } }, majority), 'matchedCount')) throw blocked();
                },
                async settle(session) {
                    if (!session?.inTransaction() || !one(await store.deleteMany(claimed, { session }), 'deletedCount')) throw blocked();
                },
            };
        } };
    }
    async function assertAgentWriterAllowed(nodeId) {
        // Check inside the same local queue, never before taking the lease.
        const ownsNode = nodeLockVerifier(nodeId);
        const blocked = () => error('REBUILD_AGENT_WRITER_BLOCKED');
        if (!ownsNode()) throw blocked();
        try {
            const row = await store.findOne({ _id: rowId, $or: [{cutover: {$exists: true}}, {membershipOperation: {$exists: true}}, {binaryUpdate: {$exists: true}}, {onlineDelete: {$exists: true}}] },
                { ...lockRead, projection: { _id: 0, cutoverNodes: 1, membershipNodes: 1, binaryUpdate: 1, onlineDelete:1 } });
            const nodes = row && (Object.hasOwn(row,'onlineDelete') ? (validIntent(row.onlineDelete)?row.onlineDelete.nodes.map(node=>node.nodeId):null)
                : Object.hasOwn(row,'binaryUpdate') ? row.binaryUpdate?.nodes : row.membershipNodes ?? row.cutoverNodes);
            if (!ownsNode() || (row !== null && (!Array.isArray(nodes) || writerRoster(nodes).includes(nodeKey(nodeId))))) throw blocked();
        } catch { throw blocked(); }
    }
    const recoveryLocallyIdle=nodeId=>writerAdmissions===0&&healthAdmissions===0&&(nodeId===undefined||!queues.has(nodeKey(nodeId)));
    // Keep stock writer admission behind this node's entire recovery call.
    // No singleton write: the path-reader gate and node queue are process-local,
    // and DIRECT rechecks the same stage under its exclusive host flock.
    async function withOrdinaryRecoveryNode(ids, work){
        const [id]=writerRoster(ids);
        if(ids.length!==1)throw error('REBUILD_BUSY');
        const reader=withPathSource(id,work,true);
        ordinaryRecoveryReaders.add(reader);
        try {
            const result=await reader;
            if(result===undefined)throw error('REBUILD_BUSY');
            return result;
        } finally { ordinaryRecoveryReaders.delete(reader); }
    }
    return {run:(fn,options)=>afterPathReaders(()=>run(fn,options)),async runLinkHealth(fn){
        // Unlike topology writers, health can overlap other path readers.
        // Drain only ordinary recovery before publishing a health sample.
        healthAdmissions++;
        try {
            if(ordinaryRecoveryReaders.size)await Promise.allSettled(ordinaryRecoveryReaders);
            return await run(fn,undefined,healthPublication);
        } finally { healthAdmissions--; }
    },
        async ordinaryRecoveryIdle(nodeId){
            // The unscoped checks in the active recovery round-trip still
            // require exact Mongo absence and the original live node lease.
            const allowed = (nodeId === undefined && ordinaryRecoveryScope.getStore()) || (() => recoveryLocallyIdle(nodeId));
            return allowed()&&await store.findOne({_id:rowId},{...lockRead,projection:{_id:1}})===null&&allowed();
        },
        withOrdinaryRecoveryNode,
        async ordinaryRecoveryBlock(){
            if(!recoveryLocallyIdle())return {reason:'WRITER_BUSY'};
            const row=await store.findOne({_id:rowId},lockRead);
            if(!recoveryLocallyIdle())return {reason:'WRITER_BUSY'};
            if(row===null)return null;
            if(row?._id===rowId&&active.has(row.token))return {reason:'WRITER_BUSY'};
            if(row?._id===rowId&&row.allowStaleUnlock===true&&validGeneration(row.token)&&
                row.heartbeat instanceof Date&&Number.isFinite(+row.heartbeat)&&Reflect.ownKeys(row).length===4)
                return {reason:'STALE_UNLOCK_REQUIRED',unlockAt:+row.heartbeat+staleMs};
            return {reason:'RETAINED_LOCK'};
        },
        runRestore:fn=>afterPathReaders(()=>runRestore(fn)),withIdlePathSource:(id,read)=>withPathSource(id,read),status,unlock,releaseCutover,readInstallRecovery,assertAgentWriterAllowed,
        withMainCutoverRecovery,withMembershipRecovery,withOnlineDeleteRecovery,membershipActive:id=>activeMembership.has(id), resolveMongoOnly:mongoOnlyLocks.resolve};
}
const assertAgentWriterAllowed = async nodeId => makeLocks().assertAgentWriterAllowed(nodeId);
module.exports={withNode,withNodes,withIdleNodes,withClassicAgentWriter,nodeLockVerifier,applyWriterVerifier,makeLocks,installOwner,cutoverOwner,membershipOwner,onlineDeleteOwner,noDispatchHandedBack,assertAgentWriterAllowed,persistUnreachableIntent,REBUILD_LOCK_COLLECTION:lockName};
