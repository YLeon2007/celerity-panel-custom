'use strict';
const {isDeepStrictEqual}=require('node:util');
const {isRebuildEnabled,scopedMode,scopedModeIssue}=require('./rebuildMode');
const {runRebuild,runRetireGraph,retirementScope,componentFor,fingerprintLinks,hasProtectedClientInbound,profilePreview,
    isOrdinaryMembershipConsent,isOrdinaryScopedPreview,isCascadePublicationPreview,exactRemovalRequest,isRelayReservePreview}=require('./rebuildCoordinator');
const { removalPreviewGraph, plannedPreviewGraph } = require('./rebuildRemovalPreviewGraph');
const {cascadePublicationField,configuredForPublication,captureCascadePublication,preflightCascadePublication,
    settleCascadePublication,verifyCascadePublication}=require('./rebuildCascadePublicationSettlement');
const {ordinaryScopedReasons:scopedReason,portalIdentityRequired,peerIdentityRequired,pythonStdlibMissing,activationNotDispatched,scopeFailureDetail,verifyScopedConnection}=require('./rebuildOrdinaryScopedRefusals');
const {nativeDetailForError,projectNativeDetail}=require('./rebuildOrdinaryScopedNativeDiagnostics');
const {createOrdinaryScopedReadBatch}=require('./rebuildOrdinaryScopedReadBatch');
const {checkNeighborRefusal,componentPreviewSshRefusal}=require('./rebuildNeighborRefusal');
const {operationSshFailureForError,markIncidentLink}=require('./rebuildOperationErrors');
const {withNodes,makeLocks,cutoverOwner,membershipOwner,onlineDeleteOwner,nodeLockVerifier,persistUnreachableIntent,applyWriterVerifier}=require('./rebuildLocks');
const {composeRebuildProfiles,composeRebuildProfilesWithAccountExits,EXTRA_INBOUND_RULE_PREFIX,REBUILD_POLICY_RULE_PREFIX,
    egressTag,emptyRebuildBridgeProfile}=require('../modules/relay-l2tp/services/rebuildTopologyComposer');
const {resolveAccountExit}=require('../modules/relay-l2tp/domain/rebuildAccountExit');
const {readRelayAccountExits,hasStoredAccountExit,RELAY_ACCOUNT_EXIT_STATE_FIELDS}=require('./rebuildRelayAccountInventory');
const {renderNetworkCandidate}=require('./rebuildRelayNetworkPreview');
const {checkAccountPorts}=require('./rebuildAccountPortPreview');
const {ACCOUNT_EXIT_LAYOUT_LEGACY}=require('./rebuildRelayDirect');
const {field:accountMapField,validatedAccountMap,observedAccountMap,singleAccountMapChange,applyAccountMapOnce,publishAccountMap,applyAccountOnce,prepareAccountMapSettlement}=require('./rebuildAccountApply');
const {compileRebuildGraph}=require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const {isDefaultExitRefusal}=require('../modules/relay-l2tp/domain/rebuildDefaultExit');
const {buildTransitChannels}=require('../modules/relay-l2tp/services/rebuildTransitChannels');
const {planSerialScopedTransition}=require('./rebuildTransitActivationPlan');
const {beginMainWrite,confirmMainWrite,readMainForDrift,MARK_UNCONFIRMED}=require('./mainDrift');
const {createTransport,createBoundRelayTransport,createMainApplyTransport,profileBytes,profileSha256,hasAccountMapReceiver,
    prepareOrdinaryScopedNative}=require('./rebuildTransport');
const {verifyTunnelTrust}=require('./rebuildTunnelTls');
const {assertRealityFingerprint,realityEndpoints}=require('./rebuildRealityFingerprint');
const {readKcpAdmission,kcpListenerId,hasDirectLifecycle,assertKcpVersionsUnchanged}=require('./rebuildKcpAdmission');
const {prepareLinks}=require('./rebuildLinkKeys');
const {fullLinkRead,keyEnvelopeField,linkSnapshotBytes}=require('./rebuildLinkSnapshot');
const { createAppliedLinkScopeSnapshot, createLinkScopeSnapshotStore, appliedPortPredecessor,
    reserveSnapshotRefusalFor, reserveSnapshotMissing, snapshotProfileMismatch, snapshotAccountState, snapshotRefusal,
    snapshotWriteUnknown, isSnapshotWriteUnknown } = require('./rebuildShortLinkScope');
const {isIpv6Link}=require('../utils/cascadeTransport');
const {physicalHostConflict}=require('./rebuildRelayReserveHostIsolation');
const {planIpv6Pairs,ipv6AddressRefusal,inspectIpv6Admission}=require('./rebuildIpv6Admission');
const {createRebuildRelayBackend}=require('./rebuildRelayBackend');
const {createRebuildRelayRemove}=require('./rebuildRelayRemove');
const {createRebuildRelayRetire}=require('./rebuildRelayRetire');
const {createRebuildRelayAccounts}=require('./rebuildRelayAccounts');
const {assertNoPendingRelayAccounts}=require('./rebuildRelayAccountsStore');
const {resolveRelayBinding,relayInstallEnabled}=require('./rebuildRelayAuthorization');
const {readRelayAuthority,captureRelayEffect,identityChanged}=require('./rebuildRelayEffectAuthority');
const {appliedLink}=require('./rebuildAppliedLink');
const {assertExitsUnused,assertObservedExtraInboundExitsUnused,storedExit,plainName}=require('./rebuildExit');
const {PIN_FIELD:extraRelayPinField,hasPossiblyAppliedRelayExitPins,matchesConfirmedRelayExitPins,
    planSharedRelayMembership}=require('./rebuildExtraInboundExitStore');
const {isReverse,isKcp,kcpApplyFingerprint,unverified}=require('./rebuildReverseLinkHealth');
const {transactOnce,AcknowledgedCommitCleanupError}=require('./rebuildRelayInstallTransaction');
const {randomBytes,randomUUID,hkdfSync,createHash}=require('node:crypto');
const {applyOperationIds}=require('./rebuildOrdinaryApplyObservation');
const {uuid,stageWriters,digestBinding,stateFor,createOrdinaryRecoveryPanel}=require('./rebuildOrdinaryRecovery');
const {deleteRecoveryWriters,cardDigest,profileDigest,stageDigest,linksDigest,processPin,deleteReleaseTickets,observeDeletePeer,unproved}=require('./rebuildOnlineDeleteRecovery');
const {publicFromPrivate}=require('./rebuildClientChanges');
const {publicationField,appliedExtraRows,prepareExtraPublication,managedInboundSha256,extraEndpointForCard,
    extraNaming,describeExtraNaming,matchesExtraReceipt}=require('./rebuildExtraInboundPublication');
const {draftField:subscriberFingerprintDraft, isPortal:subscriberPortal, fingerprintAllowed, fingerprintValues,
    planSubscriberFingerprints, subscriberFingerprintUpdate}=require('./rebuildSubscriberFingerprint');
const {PRIVATE_KEY_SELECT}=require('../utils/vlessEncryption');
const {createMembershipRecoveryAdapter}=require('./rebuildMembershipRecoveryAdapter');
const {profileEvidence,publicationDescriptor,digest:membershipDigest}=require('./rebuildMembershipResolution');
const {membershipWriterDrained}=require('./rebuildMembershipWriterFence');
const {measure}=require('./rebuildOperationTiming');
const scopedDigest=bytes=>createHash('sha256').update(bytes).digest('hex');
const scopedPreviewRouteLimit=64;

const pythonStdlibProbe="exec /usr/bin/timeout -k 1s 5s /usr/bin/env -i LC_ALL=C /usr/bin/python3 -IB -c 'import lzma,hashlib,json,select'";

// The stock pair writer does not install a service for an empty BRIDGE.
const idleBridgeUnit='exec /usr/bin/timeout -k 1s 5s /usr/bin/systemctl show --all '
    +'-p Id -p LoadState -p ActiveState -p SubState -p MainPID -p Job -p FragmentPath -p DropInPaths -- xray-bridge.service';
async function idleRelayBridgeInactive(transport){
    if(await transport.verifyMainConnection()!==true)return false;
    const reply=await transport.observeMain(idleBridgeUnit);
    if(reply?.code!==0||reply.stderr!==''||typeof reply.stdout!=='string'||reply.stdout.length>1024)return false;
    const rows=reply.stdout.trimEnd().split('\n').map(row=>row.split('='));
    const unit=Object.fromEntries(rows);
    return rows.length===8&&Object.keys(unit).length===8&&rows.every(row=>row.length===2)&&
        unit.Id==='xray-bridge.service'&&unit.LoadState==='not-found'&&unit.ActiveState==='inactive'&&unit.SubState==='dead'&&
        unit.MainPID==='0'&&(unit.Job===''||unit.Job==='0')&&unit.FragmentPath===''&&unit.DropInPaths==='';
}

// Admit only the exact stock Setup -> detached Rebuild transition, not an
// arbitrary routing replacement. The latter image defaults to blackhole.
function idleRelayMainNormalization(card,users,panelTls,before,after){
    if(card.aclRules?.length||card.outbounds?.length)return false;
    const expected=JSON.parse(require('./configGenerator').generateXrayConfigWithApi(card,users,{panelTls}));
    if(!isDeepStrictEqual(before,expected))return false;
    const tags=expected.inbounds.filter(row=>row.tag!=='API_INBOUND').map(row=>row.tag);
    expected.outbounds=expected.outbounds.filter(row=>row.tag==='block');
    expected.routing.rules.push({type:'field',ruleTag:`${REBUILD_POLICY_RULE_PREFIX}default`,inboundTag:tags,outboundTag:'block'});
    return isDeepStrictEqual(after,expected);
}

// The publication intentionally has no selector. Infer a predecessor from
// the single changed composer rule, then require the stock builder to prove
// the entire old and new estates. A tag suffix alone grants no authority.
function ordinarySelectorPredecessors(composition, preimages, candidates, selectedNode) {
    const changes=[];
    for(const card of composition.nodes){
        const portalId=String(card._id), extras=card.xray?.extraInbounds;
        if(card.cascadeRole!=='portal'||!Array.isArray(extras)||!extras.length)continue;
        const overrides=rows=>rows.find(row=>row.nodeId===portalId&&row.profile==='main')?.config?.routing?.rules
            ?.filter(rule=>rule.ruleTag?.startsWith(EXTRA_INBOUND_RULE_PREFIX))??[];
        const before=overrides(preimages), after=overrides(candidates);
        for(const [index,extra] of extras.entries()){
            const name=`${EXTRA_INBOUND_RULE_PREFIX}${index}-default`;
            const old=before.find(rule=>rule.ruleTag===name), next=after.find(rule=>rule.ruleTag===name);
            if(!isDeepStrictEqual(old,next))changes.push({card,portalId,extras,index,extra,old});
        }
    }
    if(changes.length!==1)return;
    const {card,portalId,extras,index,extra,old}=changes[0];
    if(selectedNode&&selectedNode!==portalId||extra.exitLinkId!=null)return;
    // For a node-selected exit edit, reconstruct the previous display fields
    // from the same receipt that the stage planner must prove in full.
    const published=selectedNode&&appliedExtraRows(card).find(row=>row.tag===extra.inboundTag)?.client;
    const choices=old?composition.nodes.filter(node=>(node.role??node.cascadeRole)==='bridge').map(node=>String(node._id)):[null];
    const prior=[];
    for(const choice of choices){
        if(choice===(extra.relayExitNodeId??null))continue;
        const {relayExitNodeId,...unchanged}=extra;
        if(published){
            for(const key of Object.keys(extraNaming(unchanged)))delete unchanged[key];
            Object.assign(unchanged,extraNaming(published));
        }
        const previousExtras=extras.map((row,i)=>i===index?{...unchanged,...(choice&&{relayExitNodeId:choice})}:row);
        if(old){
            try{
                const graph=compileRebuildGraph({...composition,nodes:composition.nodes.map(node=>node===card
                    ? {...card,xray:{...card.xray,extraInbounds:previousExtras}}:node)});
                const edge=buildTransitChannels(graph).extraInbounds.get(portalId)?.get(index)?.edge;
                if(!edge||edge.target==null||egressTag(edge)!==old.outboundTag)continue;
            }catch{continue;}
        }
        prior.push(previousExtras);
    }
    if(prior.length)return {portalId,inboundTag:extra.inboundTag,prior};
}
const fail=code=>Object.assign(new Error(code),{code});
const cleanupStores=new WeakMap();
const pendingMainMarkRefusals=new WeakMap(), handedBackMainMarkRefusals=new WeakMap();
// The consumer must call this outside the original owning locks.run().
function mainMarkRefusalAfterHandback(result,request){
    const refusal=pendingMainMarkRefusals.get(result);
    if(refusal&&refusal.request===request){
        pendingMainMarkRefusals.delete(result);
        handedBackMainMarkRefusals.set(refusal.error,request);
        return refusal.error;
    }
}
const mainMarkRefusedBeforeDispatch=(error,request)=>!!request&&handedBackMainMarkRefusals.get(error)===request;
async function cleanupConsentFor(db){
    if(!db) throw fail('REBUILD_L2TP_CLEANUP_CONSENT_UNAVAILABLE');
    if(!cleanupStores.has(db)) {
        const store=require('./rebuildRelayCleanupConsentMongo').createRelayCleanupConsentStore({db});
        const pending=store.ensureIndexes().then(()=>store);
        cleanupStores.set(db,pending);
        void pending.catch(()=>{ if(cleanupStores.get(db)===pending) cleanupStores.delete(db); });
    }
    return cleanupStores.get(db);
}
const networkErrors=new Set(['ECONNREFUSED','ECONNRESET','ETIMEDOUT','EHOSTUNREACH','ENETUNREACH','ENOTFOUND','EAI_AGAIN']);
// A no-install retirement must not adopt or overwrite unexplained PPP or
// handoff ownership, including an orphan reference in either profile.
function hasRetiredIngress(value){
    if(typeof value==='string')return /^(?:relay-l2tp-|rebuild-l2tp-|rebuild-relay-ingress$)/.test(value);
    if(Array.isArray(value))return value.some(hasRetiredIngress);
    return value!==null&&typeof value==='object'&&Object.entries(value).some(([k,v])=>hasRetiredIngress(k)||hasRetiredIngress(v));
}
// Subscriptions publish a separate X25519 public key. It never appears in
// the server JSON, so comparing MAIN before/after cannot catch a DB-only edit.
function inconsistentKeyTags(node){
    const xray=node.xray||{};
    const mismatched=inbound=>{
        if((inbound.security||'reality')!=='reality')return false;
        const derived=publicFromPrivate(inbound.realityPrivateKey);
        return !derived||derived!==inbound.realityPublicKey;
    };
    return [xray,...(xray.extraInbounds||[])].flatMap((inbound,i)=>mismatched(inbound)
        ? [i ? inbound.inboundTag : (inbound.inboundTag||'vless-in')] : []);
}
const inconsistentPublishedKey=node=>node.cascadeRole==='portal'&&inconsistentKeyTags(node).length>0;
function createRebuildService({Link=require('../models/cascadeLinkModel'),Node=require('../models/hyNodeModel'),
    State=require('../modules/relay-l2tp/models/relayL2tpStateModel'),sync=require('./syncService'),locks=makeLocks(),connect=createTransport,
    connectBoundRelay=createBoundRelayTransport,
    compose=composeRebuildProfiles,env=process.env,cache=require('./cacheService'),
    L2tpUser=require('../modules/relay-l2tp/models/l2tpUserModel'),
    createRelayDirect=options=>require('./rebuildRelayDirect').createRelayDirect(options),
    assertNoRelayAccountIntent=()=>assertNoPendingRelayAccounts(L2tpUser.db),
    serialMainAuthority,selectedMainReader,proveIpv6Pair,
    grantDb=env===process.env?L2tpUser.db:undefined,
    relayGrantStore=grantDb&&{snapshot:()=>require('./rebuildRelayGrantStore').createRelayGrantStore({db:grantDb,env}).snapshot()}}={}){
    const gate=()=>{if(!isRebuildEnabled(env))throw fail('REBUILD_DISABLED');};
    const scopedPreviewRoutes=new Map();
    const checked = async (verify, fn) => {
        if (typeof verify !== 'function' || await verify() === false) throw fail('REBUILD_LOCK_LOST');
        await assertNoRelayAccountIntent();
        if (await verify() === false) throw fail('REBUILD_LOCK_LOST');
        return fn(verify);
    };
    // Reentry must use the active verifier issued by this service, not an
    // arbitrary callback passed to execute().
    const heldVerifiers=new WeakMap();
    const invalidateTopology = () => require('./cascadeService')._invalidateTopologyCache();
    const invalidateUnreachable = async () => {
        try { await cache.invalidateAllSubscriptions(); }
        finally { invalidateTopology(); }
    };
    const invalidateResolvedMongo = async kind => {
        switch (kind) {
        case 'draft-save': case 'draft-cancel': return invalidateTopology();
        case 'node-delete': return require('../utils/helpers').invalidateNodesCache();
        case 'remove-unreachable': return invalidateUnreachable();
        }
    };
    const guardedLocks = { ...locks,
        resolveMongoOnly: id => locks.resolveMongoOnly?.(id, invalidateResolvedMongo),
        run: (fn,options) => locks.run((raw,retain)=>checked(raw,async()=>{
        const verify=async note=>{
            const scope=heldVerifiers.get(verify);
            if(!scope||await raw(note)===false||heldVerifiers.get(verify)!==scope)throw fail('REBUILD_LOCK_LOST');
            if(scope.fence){
                await scope.fence();
                if(await raw(note)===false||heldVerifiers.get(verify)!==scope)throw fail('REBUILD_LOCK_LOST');
            }
        };
        heldVerifiers.set(verify,{retain});
        try{
            // Attribute entry only to this async request, after the prelude.
            require('./rebuildInFlight').noteWriterStarted();
            return await fn(verify,retain);
        }finally{heldVerifiers.delete(verify);}
    }),options) };
    const withHeldLock=(verify,retain,fn)=>{
        const scope=heldVerifiers.get(verify);
        if(!scope||typeof retain!=='function'||scope.retain!==retain)throw fail('REBUILD_LOCK_LOST');
        return checked(verify,()=>fn(verify,retain));
    };
    const guardRetireRemove=(verify,retain,fence,fn)=>withHeldLock(verify,retain,async()=>{
        const scope=heldVerifiers.get(verify);
        if(!scope||scope.fence)throw fail('REBUILD_LOCK_LOST');
        scope.fence=fence;
        try{return await fn();}finally{delete scope.fence;}
    });
    const underApply=(alreadyHeld,fn,options)=>alreadyHeld===undefined?guardedLocks.run(fn,options):
        checked(heldVerifiers.has(alreadyHeld)?alreadyHeld:undefined,verify=>fn(verify,heldVerifiers.get(verify)?.retain));
    const panelTLS=()=>{const cert=require('./configGenerator').buildPanelInlineCertificate();return {...cert,serverName:cert?.domain||env.PANEL_DOMAIN};};
    async function installedStates(ids, readOptions){
        const states=new Map(), seen=new Set();
        const visible=RELAY_ACCOUNT_EXIT_STATE_FIELDS.replace(' rebuildMachineId rebuildInstallToken','');
        const query=State.find({node:{$in:ids}}).select(`${visible} tproxyPort fwmark routeTable ${accountMapField} +rebuildMachineId +rebuildInstallToken`);
        if(readOptions){
            if(readOptions.session)query.session(readOptions.session);
            else query.read('primary').readConcern('majority');
        }
        const records=await query.lean();
        for(const row of records){
            const id=String(row.node);
            if(seen.has(id))throw fail('REBUILD_L2TP_STATE_TRANSITION');
            seen.add(id);
            if(row.status==='not_installed'&&row.desiredState!=='installed')continue;
            if(row.status!=='installed'||row.desiredState!=='installed')throw fail('REBUILD_L2TP_STATE_TRANSITION');
            if(row.routingMode && !['follow-relay','route-group'].includes(row.routingMode))throw fail('REBUILD_L2TP_MODE');
            if(Object.hasOwn(row,accountMapField)&&!validatedAccountMap(row[accountMapField]))throw fail('REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY');
            states.set(id,row);
        }
        return states;
    }
    const relayBindingIdentity = grant => [grant.binding, grant.listMode, grant.source ?? null, grant.generation ?? null];
    const recoveryState=(id,state,binding)=>state&&binding?.binding.nodeId===id&&String(state.node)===id&&
        state.routingMode==='follow-relay'&&state.routingVersion===1&&state.routeGroup==null&&
        !Object.hasOwn(state,accountMapField)&&state.rebuildMachineId===binding.binding.machineId&&
        /^[a-f0-9]{32}(?![\s\S])/.test(state.backupId)&&uuid(state.rebuildInstallToken);
    function ordinaryRecoveryPanel(readStages,claimDispatch,control){
        const unlocked=async nodeId=>{
            gate();
            if(nodeId!==undefined)await assertNoRelayAccountIntent();
            if(control)return control.unlocked(nodeId);
            return await locks.ordinaryRecoveryIdle?.(nodeId)===true;
        };
        const roundTrip=async(operationId,row,action,verifyStage,onSend,reserve,allowedNow)=>{
            gate();
            const id=row.nodeId, owns=nodeLockVerifier(id), mutating=action!=='observe';
            const readAuthority=async()=>{
                if(mutating){
                    if(!owns()||allowedNow?.()!==true||!await unlocked())throw fail('REBUILD_BUSY');
                    await verifyStage();
                    await assertNoRelayAccountIntent();
                }
                const node=await Node.findOne({_id:id,active:true,type:'xray'}).select('ip ssh useCustomConfig cascadeRole')
                    .read('primary').readConcern('majority').maxTimeMS(5000).lean();
                if(String(node?._id)!==id||node.useCustomConfig||node.cascadeRole!=='relay')throw fail('REBUILD_ORDINARY_RECOVERY_UNPROVED');
                const state=(await installedStates([id],{})).get(id);
                const snapshot=await readRelayAuthority(env,relayGrantStore);
                const binding=captureRelayEffect(env,relayGrantStore,snapshot,id,node);
                if(!recoveryState(id,state,binding)||digestBinding(binding,state)!==row.authority)
                    throw fail('REBUILD_ORDINARY_RECOVERY_UNPROVED');
                if(mutating&&(!owns()||!await unlocked()||allowedNow?.()!==true))throw fail('REBUILD_BUSY');
                return {node,state,binding};
            };
            const {node,state,binding}=await readAuthority();
            const verify=async()=>{await readAuthority();return true;};
            const transport=connectBoundRelay(node,binding,verify,state,()=>true);
            return usingTransports(new Map([[id,transport]]),async()=>{
                await transport.attest();
                if(mutating){
                    const seen=await transport.ordinaryRecovery('observe',operationId,row.stageId);
                    if(`${seen.state}:${seen.reason}`!==stateFor(action))return seen;
                    await verifyStage();
                    if(!await reserve())return {state:'stop',reason:'ACTION_ALREADY_CLAIMED'};
                }
                return transport.ordinaryRecovery(action,operationId,row.stageId,mutating?()=>{
                    if(!owns()||allowedNow?.()!==true)throw fail('REBUILD_BUSY');
                    onSend();
                }:undefined);
            });
        };
        return createOrdinaryRecoveryPanel({readStages,claimDispatch,unlocked,idle:control?.idle??((ids,work)=>locks.withOrdinaryRecoveryNode(ids,work)),
            block:()=>{gate();return control?Promise.resolve(null):locks.ordinaryRecoveryBlock();},
            probe:(operationId,row)=>roundTrip(operationId,row,'observe'),run:roundTrip});
    }

    function onlineDeleteRecoveryPanel(readStages,claimDispatch,recordRelease){
        const {AsyncLocalStorage}=require('node:async_hooks');
        const scope=new AsyncLocalStorage();
        const locked=(id,mutate,work)=>{
            gate();
            return locks.withOnlineDeleteRecovery(Link.db,id,mutate,work);
        };
        const panel=ordinaryRecoveryPanel(readStages,async(id,row,action,current)=>{
            const fence=scope.getStore();
            await fence.claim(current);
            if(!current())throw unproved();
            return claimDispatch(id,row,action);
        },{
            async unlocked(id){
                const fence=scope.getStore();
                if(fence?.intent.db!=='open'||fence.outcome!=='not-committed'||
                    id!==undefined&&!fence.intent.nodes.some(node=>node.nodeId===id&&node.phase==='sending'))return false;
                await fence.verify();
                return fence.now();
            },
            async idle(ids,work){
                const fence=scope.getStore();
                if(!fence||ids.length!==1||!fence.intent.nodes.some(node=>node.nodeId===ids[0]&&node.bound&&node.phase==='sending'))throw unproved();
                return work(fence.now);
            },
        });
        const fromRecord=(id,record)=>({operationId:id,kind:'delete',status:record.status,updatedAt:record.updatedAt});
        const blocked=(id,record,reason)=>({...fromRecord(id,record),linkState:'unproved',
            nodes:record.nodes.map(({nodeId})=>({nodeId,state:'stop',reason}))});
        const recoveryReason=(error,fallback)=>error.code==='REBUILD_BUSY'?'WRITER_BUSY':
            ['DELETE_PANEL_LIFETIME_UNPROVED','DELETE_PANEL_UNGUARDED','DELETE_PANEL_BOOT_CHANGED'].includes(error.code)?error.code:fallback;
        async function database(intent,session){
            // If the writer died after arming but before a proved drain,
            // a Mongo commit can still be in flight. Absence of the marker
            // alone is not evidence of an abort. An exact majority write of
            // commit-fenced in the same row excludes a later original COMMIT.
            if(intent.db==='committing'&&!intent.drained)return null;
            if(intent.db==='committed'){
                const query=Link.findById(intent.linkId).select('_id').read('primary').maxTimeMS(5000);
                return await (session?query.session(session):query.readConcern('majority')).lean()?null:'committed';
            }
            const rows=(await observedLinks(session)).filter(row=>row.active===true||row.rebuildDelete===true);
            const link=rows.find(row=>String(row._id)===intent.linkId);
            if(!link)return null;
            const ids=componentFor(rows,[String(link.portalNode),String(link.bridgeNode)]);
            if(!isDeepStrictEqual([...ids].sort(),intent.nodes.map(row=>row.nodeId).sort()))return null;
            const scope=new Set(ids);
            return linksDigest(rows.filter(row=>scope.has(String(row.portalNode))&&scope.has(String(row.bridgeNode))),env.ENCRYPTION_KEY)===intent.linkVersion
                ? 'not-committed':null;
        }
        function assertSelector(record,intent){
            if(!record||record.deleteRelease||stageDigest(record.nodes)!==intent.stageDigest||!isDeepStrictEqual(record.nodes.map(row=>row.nodeId).sort(),
                intent.nodes.filter(row=>row.bound).map(row=>row.nodeId).sort()))throw unproved();
        }
        async function census(id,record,fence,binding){
            const {intent,verify}=fence;
            assertSelector(record,intent);
            await assertNoRelayAccountIntent();
            const outcome=await database(intent).catch(()=>null);
            const result=await scope.run({...fence,outcome},()=>panel.inspect(id,binding));
            if(!result)return null;
            const roster=intent.nodes.map(row=>row.nodeId);
            const cards=await Node.find({_id:{$in:roster}}).select('ip ssh active type cascadeRole role useCustomConfig machineId sshHostKeySha256 xray.agentPort xray.agentTls xray.agentToken')
                .read('primary').readConcern('majority').maxTimeMS(5000).lean();
            const currentStates=await installedStates(roster,{});
            const observed=new Map(result.nodes.map(row=>[row.nodeId,row]));
            const hints=[];
            for(const row of intent.nodes){
                const {nodeId,bound,phase}=row, view=observed.get(nodeId);
                const card=cards.find(node=>String(node._id)===nodeId);
                let terminal, peerProof;
                if(card&&card.active===true&&card.type==='xray'&&!card.useCustomConfig&&cardDigest(card)===row.card&&currentStates.has(nodeId)===bound){
                    if(bound){
                        if(['done','sending'].includes(phase)&&view?.state==='completed'&&view.reason==='APPLIED_LOCALLY')terminal='after';
                        if(phase==='sending'&&view?.state==='completed'&&view.reason==='RETURNED_LOCALLY')terminal='before';
                        if(['ready','staged','prepared'].includes(phase)&&view?.state==='stop'&&
                            ['NO_BOUND_OUTCOME','FOREIGN_TERMINAL_RECEIPT'].includes(view.reason))terminal='before';
                    }else if(['ready','staged','sending','done'].includes(phase))terminal=phase==='done'?'after':'before';
                    if(terminal){
                        const transports=new Map(), bindings=new Map();
                        try{
                            await usingTransports(transports,async()=>{
                                if(!bound){
                                    await openDeletePeer(card,transports,verify);
                                    const transport=transports.get(nodeId);
                                    if(phase==='sending'){
                                        // No ACK pin exists yet. BEFORE must reproduce the original
                                        // full witness; AFTER needs the stock runtime/chronology proof
                                        // of the exact target. Neither observation may replay a send.
                                        peerProof=await observeDeletePeer(transport,row.before,'before').catch(()=>undefined);
                                        if(peerProof!==row.peerBefore){
                                            terminal='after';
                                            peerProof=await observeDeletePeer(transport,row.after,'after');
                                        }
                                    }else{
                                        peerProof=await observeDeletePeer(transport,row[terminal],terminal);
                                        if(peerProof!==(terminal==='after'?row.peerAfter:row.peerBefore))throw unproved();
                                    }
                                    await verify();
                                    return;
                                }
                                const check=await openTransports([card],currentStates.has(nodeId)?new Map([[nodeId,currentStates.get(nodeId)]]):new Map(),
                                    transports,bindings,verify);
                                if(digestBinding(bindings.get(nodeId),currentStates.get(nodeId))!==
                                    record.nodes.find(stage=>stage.nodeId===nodeId)?.authority)throw unproved();
                                const transport=transports.get(nodeId);
                                if(typeof transport.checkActivation!=='function')throw unproved();
                                await transport.verifyIdentity?.();
                                await transport.checkActivation({readOnly:true,reattestRuntime:false});
                                const main=await transport.read('main'), bridge=await transport.read('bridge');
                                if(!main||profileDigest(main,bridge)!==row[terminal])throw unproved();
                                await check(nodeId,bindings.get(nodeId));
                                await verify();
                            });
                        }catch{terminal=undefined;}
                    }
                }
                hints.push({node:{...(view??{nodeId,state:'stop',reason:terminal==='after'?'DELETE_PEER_AFTER':
                    terminal==='before'?'DELETE_PEER_BEFORE':'DELETE_PEER_UNPROVED'}),...(terminal&&{profileState:terminal})},terminal,peerProof});
            }
            await verify();
            const known=outcome&&await database(intent).catch(()=>null)===outcome;
            const fencePending=!known&&intent.db==='committing'&&!intent.drained;
            const proof=fencePending?{fenceCommit:true,generation:fence.generation,stageDigest:intent.stageDigest,linkId:intent.linkId}:
                known&&hints.every(row=>row.terminal&&(outcome!=='committed'||row.terminal==='after'))?{outcome,linkId:intent.linkId,generation:fence.generation,
                    stageDigest:intent.stageDigest,profiles:hints.map(row=>[row.node.nodeId,row.terminal,row.peerProof??null])}:null;
            return {...fromRecord(id,record),nodes:hints.map(({node})=>{
                if(known)return node;
                const {action,confirmation,...shown}=node;
                return shown;
            }),linkState:known?outcome:'unproved',linkId:intent.linkId,...(fencePending&&{fencePending}),proof};
        }
        const tickets=deleteReleaseTickets({
            async inspect(id,binding){
                const record=await readStages(id);
                if(!record)return null;
                if(record.deleteRelease)return {...fromRecord(id,record),nodes:[],linkState:record.deleteRelease,released:true};
                try{return await locked(id,false,fence=>census(id,record,fence,binding))??blocked(id,record,'RETAINED_LOCK');}
                catch(error){return blocked(id,record,recoveryReason(error,'OBSERVATION_UNPROVED'));}
            },
            async release(id,proof,current,isCurrent,binding){
                let commitAttempted=false,fenceAttempted=false;
                try{
                    return await locked(id,true,async fence=>{
                        const record=await readStages(id);
                        if(!record||!await current())throw unproved();
                        const fresh=await census(id,record,fence,binding);
                        if(!fresh||!isDeepStrictEqual(fresh.proof,proof)||!await current())throw unproved();
                        if(proof.fenceCommit===true){
                            fenceAttempted=true;
                            await fence.fenceCommit(isCurrent);
                            return {state:'commit-fenced'};
                        }
                        await fence.claim(isCurrent);
                        await transactOnce(Link,Node,async session=>{
                            await fence.verify(session);
                            if(await database(fence.intent,session)!==proof.outcome||!fence.now()||!isCurrent())throw unproved();
                            if(!await recordRelease(id,proof.outcome,session,Link.db))throw unproved();
                            await fence.remove(session);
                        },()=>{if(!fence.now()||!isCurrent())throw unproved();commitAttempted=true;});
                        if((await readStages(id))?.deleteRelease!==proof.outcome)throw unproved();
                        return {state:'released',linkState:proof.outcome};
                    })??{state:'stop',reason:'RETAINED_LOCK'};
                }catch(error){return commitAttempted?{state:'unknown',reason:'DELETE_RELEASE_UNKNOWN'}:
                    fenceAttempted?{state:'unknown',reason:'DELETE_COMMIT_FENCE_UNKNOWN'}:
                    {state:'stop',reason:recoveryReason(error,'DELETE_RELEASE_UNPROVED')};}
            },
        });
        return {inspect:tickets.inspect,release:tickets.act,async act(id,binding,nodeId,action,confirmation,current,isCurrent){
            try{return await locked(id,true,async fence=>{
                assertSelector(await readStages(id),fence.intent);
                if(fence.intent.db!=='open'||await database(fence.intent)!=='not-committed'||!await current())throw unproved();
                return scope.run({...fence,outcome:'not-committed'},()=>panel.act(id,binding,nodeId,action,confirmation,current,isCurrent));
            });}catch(error){return {operationId:id,nodeId,state:'stop',reason:recoveryReason(error,'OBSERVATION_UNPROVED')};}
        }};
    }
    const ordinaryRelayPeers = (id, states, bindings, roles) => !states.has(id) && !bindings.has(id) &&
        states.size === bindings.size && [...states].every(([peer, state]) => roles.get(peer) === 'relay' &&
            hasDirectLifecycle(state) && state.routeGroup == null && state.routingMode === 'follow-relay' &&
            state.routingVersion === 1 && !Object.hasOwn(state, accountMapField) &&
            state.rebuildMachineId != null && state.rebuildMachineId === bindings.get(peer)?.binding.machineId);

    async function observeCompositionCores({ids,links,roles,transports,preflight=(_,fn)=>fn(),anchor,appliedVersions}){
        const realityLinks=links.filter(link=>link.tunnelSecurity==='reality');
        const realityIds=new Set(realityLinks.flatMap(link=>Object.values(realityEndpoints(link))));
        const coreIdentities=new Map(), endpointVersions=new Map(appliedVersions), subscriberVersions=new Map();
        for(const id of ids){
            const transport=transports.get(id);
            if(!realityIds.has(id)){
                subscriberVersions.set(id,await preflight(id,()=>transport.requireSupportedCore(),anchor));
                continue;
            }
            const identity=await preflight(id,()=>transport.requireSupportedCoreIdentity?.(),anchor);
            if(typeof identity?.buildDigest!=='string'||!/^[a-f0-9]{64}(?![\s\S])/.test(identity.buildDigest))throw fail('REBUILD_XRAY_VERSION_UNKNOWN');
            coreIdentities.set(id,[identity.version,identity.buildDigest]);
            endpointVersions.set(id,identity.version);
            subscriberVersions.set(id,identity.version);
        }
        for(const link of realityLinks)assertRealityFingerprint(link,endpointVersions,roles);
        return {coreIdentities,endpointVersions,subscriberVersions};
    }

    const controlPlaneFor = nodes => [...new Set([env.PANEL_DOMAIN,...nodes.flatMap(n=>[n.ip,n.domain])].filter(Boolean))];

    async function prepareComposition({nodes,links,ids,states,appliedRelayStates,endpointVersions,readBridgeMain,appliedBridgeClients,keyStore=Link,projectPrepared}){
        const followRelayStates=appliedRelayStates??[...states.values()].map(row=>({...row,routingMode:'follow-relay',routingVersion:1}));
        const panelTls=panelTLS(), usersByNode=new Map();
        // _getUsersForNode merges explicit and group assignments using only
        // lean reads. The same membership feeds Preview, Apply and recovery.
        for(const node of nodes){
            const users=await sync._getUsersForNode(node);
            usersByNode.set(String(node._id),users.filter(u=>u.xrayUuid));
        }
        const controlPlaneAddresses=controlPlaneFor(nodes);
        const prepared=await prepareLinks(keyStore,links,{env,privateInventory:true});
        // A bridge can serve its managed client interface with no assigned users.
        // Pass its presence to the generator without copying observed parameters.
        const bridgesWithClientInbound=appliedBridgeClients??new Set();
        for(const node of appliedBridgeClients?[]:nodes){
            const id=String(node._id);
            if(node.cascadeRole!=='bridge'||usersByNode.get(id).length)continue;
            const main=await readBridgeMain(id);
            if(hasProtectedClientInbound(main,node.xray?.inboundTag||'vless-in'))bridgesWithClientInbound.add(id);
        }
        return {nodes,links:projectPrepared ? projectPrepared(prepared) : prepared,dialerVersions:endpointVersions,affectedNodeIds:ids,usersByNode,
            bridgesWithClientInbound,panelTls,followRelayStates,controlPlaneAddresses};
    }

    async function readMembershipAgentOptions(card){
        const {readAgentRefreshOptions}=require('./rebuildOrdinaryLifecycle');
        const fresh=await Node.findOne({_id:card._id,active:true,type:'xray'})
            .select('xray.accessLogs.ingestTokenHash +xray.accessLogs.ingestTokenEncrypted')
            .read('primary').readConcern('majority').lean();
        if(!fresh)throw fail('REBUILD_PREVIEW_CHANGED');
        return readAgentRefreshOptions({...card,xray:{...card.xray,accessLogs:fresh.xray?.accessLogs}});
    }

    async function recomposeLegacy({cards,links,states,transports,bindings,verify,nodeId}){
        const {legacyMembershipChange,legacyMembershipTarget,unsupported}=require('./rebuildLegacyMembershipTarget');
        const {hasAccountProfile}=require('./rebuildAccountApply');
        const {hasObservedScopedTransit}=require('./rebuildPreviewExitImpact');
        gate();
        const root=env.ENCRYPTION_KEY;
        const requireFence=async()=>{
            if(typeof verify!=='function'||await verify()===false)throw fail('REBUILD_LOCK_LOST');
            if(env.ENCRYPTION_KEY!==root||env.C3_REBUILD_CHAIN_APPLY!==undefined)throw unsupported();
        };
        await requireFence();
        if(!stockSerialAvailable||connectBoundRelay!==createBoundRelayTransport||compose!==composeRebuildProfiles||
            typeof root!=='string'||root.trim().length<32||typeof nodeId!=='string'||
            !/^[a-f0-9]{24}(?![\s\S])/.test(nodeId))throw unsupported();
        const ids=cards.map(card=>String(card._id)).sort(), scope=new Set(ids);
        const card=cards.find(row=>String(row._id)===nodeId);
        const roles=new Map(cards.map(row=>[String(row._id),row.role??row.cascadeRole]));
        if(card?.cascadeRole!=='portal'||roles.get(nodeId)!=='portal'||ids.length<2||ids.length>128||
            !isDeepStrictEqual(ids,componentFor(links,[nodeId]))||transports.size!==ids.length||!ids.every(id=>transports.has(id))||
            cards.some(row=>row.type!=='xray'||row.active!==true||(row.useCustomConfig!==undefined&&row.useCustomConfig!==false)||
                row.xray?.extraInbounds?.some(inbound=>inbound?.relayExitNodeId!=null)||
                hasPossiblyAppliedRelayExitPins(row[extraRelayPinField]))||
            !ordinaryRelayPeers(nodeId,states,bindings,roles))throw unsupported();
        const change=legacyMembershipChange(card);
        const conflictingInactive=links.some(row=>row.active===false&&
            [row.portalNode,row.bridgeNode,row.source,row.target,row.rebuildApplied?.listener].some(id=>scope.has(String(id)))&&
            (row.rebuildApplied!==null||row.lifecycle||row.rebuildDelete||row.rebuildApplyEpoch||
                row.rebuildAppliedMainSha256||row.rebuildKcpApplied||row.rebuildAppliedExit));
        if(conflictingInactive)throw unsupported();
        // Use the same component and desired-row ordering as the coordinator.
        const desired=links.filter(row=>scope.has(String(row.portalNode))&&scope.has(String(row.bridgeNode))&&row.active!==false);
        if(!desired.some(row=>row.active===true&&String(row.portalNode)===nodeId)||desired.some(row=>
            row.active!==true||row.lifecycle||row.rebuildDelete||isKcp(row)||
            !/^[a-f0-9]{32}(?![\s\S])/.test(row.rebuildApplyEpoch??'')||
            !/^[a-f0-9]{64}(?![\s\S])/.test(row.rebuildAppliedMainSha256??'')||
            !isDeepStrictEqual(row.rebuildApplied,appliedLink(row))||
            !isDeepStrictEqual(storedExit(row.rebuildExit)??null,storedExit(row.rebuildAppliedExit)??null)))throw unsupported();
        if((await readRelayAccountExits(L2tpUser,{states,bindings,verifyLock:requireFence})).size)throw unsupported();
        const {coreIdentities,endpointVersions}=await observeCompositionCores({ids,links:desired,roles,transports});
        const composition=await prepareComposition({nodes:cards,links:desired,ids,states,endpointVersions,
            readBridgeMain:id=>transports.get(id).read('main')});
        if(composition.links.some((link,i)=>Object.hasOwn(link,'_rebuildVless')&&!Object.hasOwn(desired[i],keyEnvelopeField)))throw unsupported();
        if(buildTransitChannels(compileRebuildGraph(composition)).artifacts.length)throw unsupported();
        const candidates=compose(composition);
        const mains=new Map(candidates.filter(row=>row.profile==='main').map(row=>[row.nodeId,row.config]));
        if(candidates.some(row=>hasAccountProfile(row.config))||hasObservedScopedTransit(mains,desired)||
            cards.some(row=>inconsistentKeyTags(row).some(tag=>
                mains.get(String(row._id))?.inbounds.some(inbound=>inbound.tag===tag&&inbound.protocol==='vless'))))throw unsupported();
        await verifyTunnelTrust(composition.links,composition.panelTls,transports);
        const accessLogs=await readMembershipAgentOptions(card);
        await requireFence();
        return legacyMembershipTarget({card,change,candidates,users:composition.usersByNode.get(nodeId),
            accessLogs,transports,links:desired,coreIdentities,verify:requireFence});
    }
    async function openTransports(nodes,states,transports,bindings,verifyLock,preflight=(_,fn)=>fn(),mainApply=false,admission,reuseScopedAttestation=false,{ boundRelayRefusal, allowOnlyBoundRelay }={}){
        await verifyLock();
        const cards=mainApply?require('./rebuildMainAuthority'):undefined;
        const readMainCard=id=>Node.findOne({_id:id,active:true,type:'xray'}).select(cards.MAIN_CARD_SELECT)
            .read('primary').readConcern('majority').lean();
        const cardCheck=node=>{
            const id=String(node._id), original=cards.mainCardBinding(node);
            return async()=>{
                await verifyLock();
                const fresh=await readMainCard(id);
                if(!fresh||!isDeepStrictEqual(cards.mainCardBinding(fresh),original))throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                await verifyLock();
            };
        };
        // Resolve the whole component before choosing a transport. The Install
        // flag can deny use of a grant, but cannot prove a relay has no grant.
        const effectStore=states.size || nodes.some(node=>node.cascadeRole==='relay')
            ? relayGrantStore : undefined;
        const snapshot=await readRelayAuthority(env,effectStore);
        for(const node of nodes){
            const id=String(node._id), state=states.get(id);
            const binding=captureRelayEffect(env,effectStore,snapshot,id,node,{optional:!state});
            if(!binding)continue;
            // Historical route-group state may predate a rebuild receipt.
            // When a receipt exists it must agree with the operator binding.
            if(state?.rebuildMachineId!=null && state.rebuildMachineId!==binding.binding.machineId){
                throw binding.merged?identityChanged():fail('REBUILD_L2TP_BINDING_MISMATCH');
            }
            if(cards){
                const {machineId}=cards.mainCardIdentity(node);
                if(machineId!==null&&machineId!==binding.binding.machineId)throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
            }
            bindings.set(id,binding);
        }
        if(boundRelayRefusal && (allowOnlyBoundRelay === undefined ? bindings.size !== 0 :
            bindings.size !== 1 || !bindings.has(allowOnlyBoundRelay) || !states.has(allowOnlyBoundRelay)))throw fail(boundRelayRefusal);
        const verifyBinding=async(id,binding,snapshot)=>{
            if(!binding.merged)return binding.check();
            const node=await Node.findOne({_id:id,active:true,type:'xray'}).select('ip ssh useCustomConfig cascadeRole').lean();
            if(!node || node.useCustomConfig)throw identityChanged();
            await binding.check(node,snapshot);
            await verifyLock();
        };
        for(const node of nodes){
            const id=String(node._id), binding=bindings.get(id);
            if(!binding)continue;
            // The general-purpose connector is only for ordinary Xray nodes;
            // it cannot supply or replace a bound relay's attested writer.
            const state=states.get(id);
            // Old route-group rows without a DIRECT receipt are not eligible
            // for the owned-unit transition. Keep their existing Apply path.
            const direct=hasDirectLifecycle(state);
            const checkCard=cards&&cardCheck(node);
            const transport=connectBoundRelay(node,binding,verifyLock,direct?state:undefined,async()=>{
                await checkCard?.();
                return verifyBinding(id,binding);
            },mainApply,reuseScopedAttestation);
            transports.set(id,transport);
            await preflight(id,()=>transport.attest(admission));
        }
        for(const node of nodes){
            const id=String(node._id);
            if(bindings.has(id))continue;
            if(!mainApply){transports.set(id,await preflight(id,()=>connect(node)));continue;}
            const transport=createMainApplyTransport(node,cards.mainCardIdentity(node),cardCheck(node),reuseScopedAttestation);
            transports.set(id,transport);
            await preflight(id,()=>transport.attest(admission));
        }
        return verifyBinding;
    }
    async function openDeletePeer(card,transports,verify){
        const {mainCardIdentity}=require('./rebuildMainAuthority');
        const {machineId,sshHostKeySha256}=mainCardIdentity(card);
        if(!machineId||!sshHostKeySha256)throw unproved();
        await openTransports([card],new Map(),transports,new Map(),verify,undefined,true,undefined,false,
            {boundRelayRefusal:'REBUILD_DELETE_RECOVERY_UNPROVED'});
    }
    async function usingTransports(transports,fn){
        let failed=false;
        try{return await fn();}
        catch(error){failed=true;throw error;}
        finally{
            try{await closeTransports(transports);}catch(error){if(!failed)throw error;}
        }
    }
    async function closeTransports(transports){
        const results=await Promise.allSettled([...transports.values()].map(async t=>t.close()));
        transports.clear();
        if(results.some(x=>x.status==='rejected'))throw fail('REBUILD_TRANSPORT_CLEANUP_FAILED');
    }
    async function mainRecovery(id, readOnly, report) {
        const db=Link.db;
        if(!stockSerialAvailable||!db?.db||db!==Node.db||db!==State.db||
            typeof locks.withMainCutoverRecovery!=='function'||!isRebuildEnabled(env))return null;
        const {PATHS}=require('./rebuildMainStorage');
        const {createFileCutoverJournal,readRecoverableCutover}=require('./rebuildTransitCutoverJournal');
        const {createCutoverArtifactStore}=require('./rebuildTransitCutoverArtifacts');
        const {createMainCutoverResolution,collectionName,forwardEntries}=require('./rebuildMainCutoverResolution');
        const {COLLECTION:publications,withoutNodeTelemetry}=require('./rebuildMainPublicationEvidence');
        const {mainCardIdentity,observeMain}=require('./rebuildMainAuthority');
        const {bindLegacyMainPlan}=require('./rebuildMainResolvePlan');
        const {createMainRecoveryBridge}=require('./rebuildMainRecoveryBridge');
        const {recoveryRefusal,recoveryFailure,recoveryPhase}=require('./rebuildMainRecoveryDiagnostics');
        const read={readPreference:'primary',readConcern:{level:'majority'},timeoutMS:5000};
        const rows=db.db.collection(collectionName);
        const retained=await db.collection('c3_rebuild_locks').findOne({_id:'apply'},read);
        const identity=retained?.cutover;
        const active=identity?.scope===id&&identity?.operationId===id;
        const terminal=await rows.findOne({_id:id},read);
        if(!active&&!terminal)return null;
        const journal=createFileCutoverJournal({directory:PATHS.journal});
        const root=env.ENCRYPTION_KEY;
        const artifacts=typeof root==='string'&&root.trim().length>=32&&createCutoverArtifactStore({directory:PATHS.artifacts,
            key:Buffer.from(hkdfSync('sha256',root,'celerity/rebuild/main/v1','artifacts',32))});
        const need=(ok)=>{if(!ok)throw fail('REBUILD_MAIN_PLAN_UNPROVED');};
        async function prepareRecovery({identity,roster,verify,state,evidence,proveBusiness,businessPublished}) {
            // Both dialects can recover before business publication. Paired
            // agent-config transitions require their separate proof protocol.
            if(!artifacts)throw recoveryRefusal('prepare:artifact-key');
            const scoped=state.version===4;
            if(scoped ? (state.status==='applied')!==!!evidence : state.status!=='unknown'||state.terminalProof)
                throw recoveryRefusal('prepare:state');
            const transports=new Map(),bindings=new Map();
            const inRoster=new Set(roster);
            const readCards=session=>{
                const query=Node.find({_id:{$in:roster}}).select(`+xray.manualKey ${PRIVATE_KEY_SELECT} +${publicationField} +${extraRelayPinField}`).read('primary');
                return (session?query.session(session):query.readConcern('majority')).lean();
            };
            const ordered=rows=>[...rows].sort((a,b)=>String(a._id).localeCompare(String(b._id)));
            const scope=async session=>{
                const all=await observedLinks(session);
                const inventory=all.filter(row=>row.active===true||row.rebuildDelete);
                need(inventory.length<=2048&&isDeepStrictEqual(componentFor(inventory,[roster[0]]),roster));
                const links=ordered(inventory.filter(row=>inRoster.has(String(row.portalNode))&&inRoster.has(String(row.bridgeNode))));
                need(links.length&&links.length<=128&&links.every(row=>row.active===true&&!row.rebuildDelete&&!row.lifecycle&&!isKcp(row)));
                if(scoped){
                    const opening=new Map();
                    for(const step of state.plan.steps)if(!opening.has(step.nodeId))opening.set(step.nodeId,step.beforeSha256);
                    need(!all.some(row=>row.active!==true&&row.rebuildApplied!=null&&
                        (inRoster.has(String(row.portalNode))||inRoster.has(String(row.bridgeNode)))));
                    need(links.every(row=>!opening.has(String(row.portalNode))||row.rebuildApplied!=null&&
                        row.rebuildAppliedMainSha256===(businessPublished
                            ? evidence.pins[`${row.portalNode}:main`].sha256 : opening.get(String(row.portalNode)))));
                }
                return links;
            };
            const panelPublication=()=>db.db.collection(publications).findOne({_id:id},read);
            let phase='prepare:cards';
            try {
                await verify();
                const cards=ordered(await readCards());
                const links=await recoveryPhase('prepare:scope',scope);
                const states=await recoveryPhase('prepare:direct',()=>installedStates(roster,{}));
                need(cards.length===roster.length&&cards.every(node=>node.active===true&&node.type==='xray'&&!node.useCustomConfig&&
                    !inconsistentPublishedKey(node))&&await panelPublication()===null);
                const cardPins=cards.map(withoutNodeTelemetry),linkPins=links.map(linkSnapshotBytes);
                const dbFence=({session}={})=>recoveryPhase('prepare:db-fence',async()=>{
                    await verify();
                    need(env.ENCRYPTION_KEY===root&&isDeepStrictEqual(ordered(await readCards(session)).map(withoutNodeTelemetry),cardPins)&&
                        isDeepStrictEqual((await scope(session)).map(linkSnapshotBytes),linkPins)&&
                        isDeepStrictEqual(await installedStates(roster,{session}),states)&&await panelPublication()===null);
                    await assertNoRelayAccountIntent();
                    return verify();
                });
                await dbFence();
                phase='prepare:transports';
                const checkBinding=await openTransports(cards,states,transports,bindings,verify,undefined,true);
                const verifyAuthority=()=>recoveryPhase('prepare:authority',async()=>{
                    await dbFence();
                    for(const [peer,binding] of bindings)await checkBinding(peer,binding);
                    return verify();
                });
                phase='prepare:accounts';
                need(!(await readRelayAccountExits(L2tpUser,{states,bindings,verifyLock:verify})).size);
                const roles=new Map(cards.map(node=>[String(node._id),node.role??node.cascadeRole]));
                const directStatesFor=touchedNodes=>{
                    const directStates=new Map();
                    for(const peer of touchedNodes){
                        const relay=states.get(peer);
                        if(!relay)continue;
                        need(roles.get(peer)==='relay'&&hasDirectLifecycle(relay)&&relay.routeGroup==null&&
                            relay.routingMode==='follow-relay'&&relay.routingVersion===1&&!Object.hasOwn(relay,accountMapField)&&
                            relay.rebuildMachineId===bindings.get(peer)?.binding.machineId);
                        directStates.set(peer,relay);
                    }
                    return directStates;
                };
                if(scoped){
                    // V4 already binds node IDs and exact image hashes in the
                    // retained plan. Recomposition would read today's draft.
                    phase='prepare:plan';
                    const stepNodes=Object.fromEntries(state.plan.steps.map(step=>[step.id,step.nodeId]));
                    const touchedNodes=new Set(Object.values(stepNodes));
                    need([...touchedNodes].every(peer=>inRoster.has(peer)));
                    phase='prepare:direct';
                    const directStates=directStatesFor(touchedNodes);
                    if(evidence){
                        phase='prepare:applied';
                        const {observeProfilePins}=require('./rebuildOrdinaryLifecycle');
                        const {prepareOrdinaryScopedBusiness,verifyPublishedOrdinaryScopedBusiness}=require('./rebuildOrdinaryScopedBusiness');
                        const portalId=state.plan.steps.find(step=>step.phase==='cutover').nodeId;
                        need(scopedMode(env)&&ordinaryRelayPeers(portalId,states,bindings,roles));
                        const byId=new Map(cards.map(card=>[String(card._id),card]));
                        const readPair=async nodeId=>{
                            const transport=transports.get(nodeId);
                            const pair=await observeProfilePins(transport);
                            const [main,bridge]=pair.map(([sha256,generation])=>({sha256,generation:generation.join(':')}));
                            const mainBytes=await transport.readOrdinaryScopedProfile('main',main.sha256);
                            if(!isDeepStrictEqual(main,evidence.pins[`${nodeId}:main`])||
                                !isDeepStrictEqual(bridge,evidence.pins[`${nodeId}:bridge`]))
                                return {main,bridge,mainBytes};
                            let live;
                            if(touchedNodes.has(nodeId)){
                                live=await observeMain(transport,byId.get(nodeId),false,false,true);
                                need(live.main===main.sha256&&live.generation.join(':')===main.generation&&live.agent!==null);
                            }else need(await transport.checkMainRoutingService(JSON.parse(mainBytes))===true);
                            need(isDeepStrictEqual(await observeProfilePins(transport),pair));
                            return {main,bridge,mainBytes,live};
                        };
                        let business;
                        return {
                            observe:readPair,
                            async confirm(samples){
                                await verifyAuthority();
                                if(businessPublished){
                                    const observed={Node,Link,identity,head:state.head,portalId,linkIds:links.map(link=>String(link._id))};
                                    need(await verifyPublishedOrdinaryScopedBusiness(observed));
                                    business={async settleBusiness(session){
                                        await dbFence({session});
                                        return verifyPublishedOrdinaryScopedBusiness({...observed,session});
                                    }};
                                }else{
                                    const {endpointVersions}=await observeCompositionCores({ids:roster,links,roles,transports});
                                    const composition=await prepareComposition({nodes:cards,links,ids:roster,states,endpointVersions,
                                        readBridgeMain:peer=>JSON.parse(samples.get(peer).mainBytes)});
                                    need(composition.links.every((link,i)=>!Object.hasOwn(link,'_rebuildVless')||Object.hasOwn(links[i],keyEnvelopeField)));
                                    await verifyTunnelTrust(composition.links,composition.panelTls,transports);
                                    const before=[],current=[];
                                    for(const nodeId of roster){
                                        const sample=samples.get(nodeId), first=evidence.chains.get(nodeId)?.images[0];
                                        const transport=transports.get(nodeId);
                                        const bridgeBytes=await transport.readOrdinaryScopedProfile('bridge',sample.bridge.sha256);
                                        const originalMain=first ? {sha256:scopedDigest(first.bytes),generation:first.generation} : sample.main;
                                        for(const [profile,pin,bytes] of [['main',originalMain,first?.bytes??sample.mainBytes],['bridge',sample.bridge,bridgeBytes]]){
                                            before.push({nodeId,profile,...pin});
                                            current.push({nodeId,profile,...pin,bytes});
                                        }
                                    }
                                    const candidates=compose(composition);
                                    const selected=ordinarySelectorPredecessors(composition,
                                        current.map(({nodeId,profile,bytes})=>({nodeId,profile,config:JSON.parse(bytes)})),candidates,portalId);
                                    if(!selected)throw recoveryRefusal('business:preimage');
                                    const {inboundTag,prior}=selected;
                                    const nodes=[];
                                    for(const card of composition.nodes){
                                        const id=String(card._id), transport=transports.get(id);
                                        const direct=states.has(id)?await transport.readOrdinaryScopedDirectAuthority():null;
                                        need(!states.has(id)||typeof direct==='string'&&/^[a-f0-9]{64}$/.test(direct));
                                        nodes.push({id,role:roles.get(id),...(direct&&{direct})});
                                    }
                                    const target=candidates.map(({nodeId,profile,config})=>({nodeId,profile,bytes:Buffer.from(profileBytes(config))}));
                                    const mainPins=Object.fromEntries(roster.map(id=>[id,evidence.pins[`${id}:main`].sha256]));
                                    const admissionSha256=identity.planDigest;
                                    const proveOriginal=ids=>proveBusiness([
                                        {collection:Node.collection.name,ids:roster},
                                        {collection:Link.collection.name,ids},
                                    ]);
                                    const matches=[];
                                    for(const previousExtras of prior){
                                        const stageInput={portalId,inboundTag,previousExtras,admissionSha256,composition,links,nodes,before,current,target};
                                        try {
                                            matches.push(await prepareOrdinaryScopedBusiness({Node,Link,stageInput,verify,
                                                verifyScope:dbFence,recovery:{identity,steps:state.plan.steps,mainPins,proveBusiness:proveOriginal}}));
                                        } catch { /* Only the original business plan may match. */ }
                                    }
                                    if(matches.length!==1)throw recoveryRefusal('business:preimage');
                                    business=matches[0];
                                }
                                for(const [nodeId,sample] of samples){
                                    if(!isDeepStrictEqual(await readPair(nodeId),sample))
                                        throw recoveryRefusal('mismatch',[{nodeId,label:'main'}]);
                                }
                                await verifyAuthority();
                            },
                            async settle({complete}){
                                need(business);
                                try { return await complete(session=>business.settleBusiness(session)); }
                                finally {
                                    await cache.invalidateNodes();
                                    await cache.invalidateAllSubscriptions();
                                    require('./cascadeService')._invalidateTopologyCache();
                                }
                            },
                            async close(){ await closeTransports(transports); return true; },
                        };
                    }
                    const managedByNode=new Map(cards.filter(card=>touchedNodes.has(String(card._id))).map(card=>
                        [String(card._id),[card.xray?.inboundTag||'vless-in',...appliedExtraRows(card).map(row=>row.tag)].sort()]));
                    await verifyAuthority();
                    phase='prepare:bridge';
                    return createMainRecoveryBridge({stepNodes,touchedNodes,managedByNode,nodes:cards,transports,bindings,directStates,
                        verify,verifyAuthority,closeTransports,sync,scopedIdentity:identity});
                }
                phase='prepare:core-versions';
                const {endpointVersions}=await observeCompositionCores({ids:roster,links,roles,transports});
                phase='prepare:composition';
                const composition=await prepareComposition({nodes:cards,links,ids:roster,states,endpointVersions,
                    readBridgeMain:peer=>transports.get(peer).read('main')});
                need(composition.links.every((link,i)=>!Object.hasOwn(link,'_rebuildVless')||Object.hasOwn(links[i],keyEnvelopeField)));
                composition.followRelayStates=[...states.values()];
                phase='prepare:tunnel-trust';
                await verifyTunnelTrust(composition.links,composition.panelTls,transports);
                phase='prepare:profiles';
                const before=[],peers=new Map();
                const {hasAccountProfile}=require('./rebuildAccountApply');
                for(const card of cards){
                    const peer=String(card._id),transport=transports.get(peer),binding=bindings.get(peer)?.binding;
                    const host=binding??mainCardIdentity(card);
                    const authoritySha256=scopedDigest(JSON.stringify(['rebuild-main-apply-peer-v1',peer,binding?.host??card.ip,
                        binding?.port??card.ssh?.port??22,binding?.username??card.ssh?.username??'root',host.machineId,host.sshHostKeySha256]));
                    for(const profile of ['main','bridge']){
                        const config=await transport.read(profile)??{inbounds:[]};
                        need(!hasAccountProfile(config));
                        before.push({nodeId:peer,profile,config});
                    }
                    // Replay candidate pins from the published card. Only the
                    // original manifest digest can bind them to a legacy step.
                    // The recovery bridge then proves live managed tags on each writer.
                    const managed=[card.xray?.inboundTag||'vless-in',...appliedExtraRows(card).map(row=>row.tag)].sort();
                    peers.set(peer,{authoritySha256,managed});
                }
                phase='prepare:plan';
                const {stepNodes}=bindLegacyMainPlan({journal,artifacts,identity,head:state.head,heldNodeIds:roster,
                    composition,appliedLinks:links,before,peers});
                const touchedNodes=new Set(forwardEntries(state).map(({step})=>stepNodes[step.id]));
                phase='prepare:direct';
                const directStates=directStatesFor(touchedNodes);
                await verifyAuthority();
                phase='prepare:bridge';
                const managedByNode=new Map([...touchedNodes].map(peer=>[peer,peers.get(peer).managed]));
                return createMainRecoveryBridge({stepNodes,touchedNodes,managedByNode,nodes:cards,transports,bindings,directStates,
                    verify,verifyAuthority,closeTransports,sync});
            }catch(error){
                try { await closeTransports(transports); }
                finally { throw recoveryFailure(error,phase); }
            }
        }
        const resolver=createMainCutoverResolution({db,locks,journal,artifacts,prepare:prepareRecovery,prepareApplied:prepareRecovery});
        if(!readOnly)return resolver.resolve(id,report);
        const state=active?readRecoverableCutover(journal,identity):undefined;
        const result=terminal?await resolver.getTerminal(id):{operationId:id,status:'unknown',applyOutcome:'unknown',
            ...(state?.failure?.detail&&{detail:state.failure.detail})};
        return {...result,kind:'apply',recovery:'main-cutover'};
    }
    const draftNodes=(ids,session)=>{
        const query=Node.find({_id:{$in:ids},active:true,type:'xray'});
        return (session?query.session(session).maxTimeMS(5000):query).lean();
    };
    async function verifyDraftKcp(link,nodes,alreadyHeld,session){
        gate();
        return underApply(alreadyHeld,async verify=>{
            const listener=kcpListenerId(link);
            const installed=nodes.some(n=>String(n._id)===listener&&n.cascadeRole==='relay')
                ?await installedStates([listener],session?{session}:undefined):undefined;
            await readKcpAdmission(Node,[link],nodes,installed,session);
            await verify();
        });
    }
    async function verifyDraftTls(link,alreadyHeld,session){
        gate();const ids=[link.portalNode,link.bridgeNode];
        return underApply(alreadyHeld,verify=>withNodes(ids,async()=>{
            const transports=new Map();
            return usingTransports(transports,async()=>{
                const nodes=await draftNodes(ids,session);
                if(nodes.length!==2)throw fail('REBUILD_NODE_UNSUPPORTED');
                await openTransports(nodes,await installedStates(ids,session?{session}:undefined),transports,new Map(),verify);
                await verifyTunnelTrust([link],panelTLS(),transports);
            });
        }));
    }
    async function verifyDraftRealityFingerprint(link,alreadyHeld,session){
        gate();
        if(!['forward','reverse'].includes(link.mode))throw fail('REBUILD_INVALID_REQUEST');
        const ids=Object.values(realityEndpoints(link));
        return underApply(alreadyHeld,verify=>withNodes(ids,async()=>{
            const transports=new Map(),bindings=new Map();
            return usingTransports(transports,async()=>{
                const nodes=await draftNodes(ids,session);
                if(nodes.length!==2||nodes.some(n=>n.useCustomConfig))throw fail('REBUILD_NODE_UNSUPPORTED');
                const verifyBinding=await openTransports(nodes,await installedStates(ids,session?{session}:undefined),transports,bindings,verify);
                const versions=new Map(),roles=new Map(nodes.map(n=>[String(n._id),n.role??n.cascadeRole]));
                for(const id of ids)versions.set(id,await transports.get(id).requireSupportedCore());
                await verify();
                for(const [id,binding] of bindings)await verifyBinding(id,binding);
                return assertRealityFingerprint(link,versions,roles);
            });
        }));
    }
    const execute=(req,alreadyHeld)=>runGraph(req,alreadyHeld);
    const prepareAppliedProfileSnapshot = (linkId, progress) => {
        if (typeof linkId !== 'string' || !/^[a-f0-9]{24}$/i.test(linkId) || linkId.length !== 24)
            throw fail('REBUILD_INVALID_REQUEST');
        return runGraph({ linkId: linkId.toLowerCase(), preview: true, captureAppliedProfileScope: true, ...(progress && { progress }) });
    };
    const targetBridges=new WeakMap();
    const emptyBridge={inbounds:[]};
    const sameProtectedTarget=(before,after)=>targetBridges.has(before)&&targetBridges.has(after)
        &&!profilePreview(targetBridges.get(before),targetBridges.get(after),'main').protectedChanged;
    const observedLinks=session=>{
        const query=Link.find({},null,fullLinkRead).read('primary');
        return (session?query.session(session):query.readConcern('majority')).lean();
    };
    async function checkLinksSettled(links,session,priorPortLinkId){
        // fullLinkRead excludes the edit badge. A matching set of profiles
        // does not prove settlement of a saved link edit with no profile delta.
        const ids=new Set(links.map(link=>String(link._id)));
        const query=Link.find({_id:{$in:[...ids]}}).select('_id status +rebuildDesiredEdited').read('primary').maxTimeMS(5000);
        const rows=await (session?query.session(session):query.readConcern('majority')).lean();
        if(rows.length!==ids.size||!rows.every(row=>ids.delete(String(row._id))&&
            (String(row._id)===priorPortLinkId ? row.rebuildDesiredEdited===true &&
                ['pending','deployed','online','offline'].includes(row.status) : ['deployed','online','offline'].includes(row.status)&&
                (row.rebuildDesiredEdited===undefined||row.rebuildDesiredEdited===false))))throw fail('REBUILD_LINK_CHANGED');
    }
    const snapshotError = () => fail('REBUILD_SHORT_LINK_SCOPE_UNPROVED');
    const snapshotStep = 'applied-profile-snapshot';
    const servedSnapshotKeyMismatches = (node, config) => inconsistentKeyTags(node)
        .filter(tag => config.inbounds.some(inbound => inbound.tag === tag && inbound.protocol === 'vless'));

    // Shared stock capture; automatic capture inserts only, never refreshes.
    async function captureScope({ nodes, links, composition, candidates, transports, verify, check,
        progress, insertOnly = false, readOnly = false, priorPortLinkId, qualify, verifySession = verify, beforeStage }) {
        const snapshots = createLinkScopeSnapshotStore({ Link });
        await check();
        await assertNoRelayAccountIntent();
        if (!insertOnly) progress?.advance?.('profiles');
        const { observeProfilePins } = require('./rebuildOrdinaryLifecycle');
        const observe = async () => {
            const observed = [];
            for (const nodeId of nodes.map(node => String(node._id)).sort()) {
                await verify();
                const transport = transports.get(nodeId);
                if (await verifyScopedConnection(transport, nodeId) !== true) throw snapshotError();
                const pins = await observeProfilePins(transport);
                for (const [index, profile] of ['main', 'bridge'].entries()) {
                    const [sha256, generation] = pins[index];
                    observed.push({ nodeId, profile, sha256, generation });
                }
            }
            return observed;
        };
        const observed = await observe();
        if (!isDeepStrictEqual(observed, await observe())) throw snapshotError();
        if (insertOnly) {
            const candidate = createAppliedLinkScopeSnapshot({ nodes, links, observed, composition, candidates,
                priorPortLinkId, diagnoseMismatch: true });
            await qualify?.(candidate);
            if (readOnly) {
                await verify();
                await check();
                await checkLinksSettled(links, undefined, priorPortLinkId);
                await verify();
                return candidate;
            }
        }
        let preparedSnapshot, commitAttempted = false;
        try {
            await transactOnce(Link, Node, async session => {
                await verifySession({ session });
                await check(session);
                await checkLinksSettled(links, session, priorPortLinkId);
                await beforeStage?.(session);
                if (!insertOnly) progress?.advance?.('settle');
                preparedSnapshot = await snapshots.stage({ nodes, links, observed, composition, candidates, session,
                    insertOnly, priorPortLinkId });
                await verifySession({ session });
            }, () => { commitAttempted = true; });
            if (!insertOnly) progress?.advance?.('verify');
            await verify();
            await check();
            if (!isDeepStrictEqual(preparedSnapshot, await snapshots.read({ nodes, links }))) throw snapshotError();
            await verify();
        } catch (error) {
            if (insertOnly && commitAttempted) throw snapshotWriteUnknown();
            throw error;
        }
        if (!insertOnly) progress?.advance?.('finish');
        return preparedSnapshot;
    }

    // Borrow the original owner. Compose only the detached or reconstructed
    // applied inputs and close these read channels before the caller proceeds.
    async function captureMissingStock({ nodes: selected, links, sourceLinks = links, verify, check, progress, priorPortLinkId, qualify, readOnly = false }) {
        gate();
        if (!scopedMode(env) || !stockSerialAvailable || typeof prepareOrdinaryScopedNative !== 'function' ||
            connectBoundRelay !== createBoundRelayTransport || compose !== composeRebuildProfiles ||
            typeof env.ENCRYPTION_KEY !== 'string' || env.ENCRYPTION_KEY.trim().length < 32 ||
            Link.db !== Node.db || Link.db !== State.db || !links.length || links.some(isKcp)) throw snapshotError();
        const ids = selected.map(card => String(card._id)).sort();
        const readCards = session => {
            const query = Node.find({ _id: { $in: ids } }).select(`+xray.manualKey ${PRIVATE_KEY_SELECT} +${extraRelayPinField} +${cascadePublicationField} +${publicationField}`)
                .read('primary').maxTimeMS(5000);
            return (session ? query.session(session) : query.readConcern('majority')).lean();
        };
        const root = env.ENCRYPTION_KEY;
        const owner = applyWriterVerifier(Link.db);
        const ownsNodes = ids.map(nodeLockVerifier);
        const transports = new Map(), bindings = new Map();
        const verifyOwner = async note => {
            if (env.ENCRYPTION_KEY !== root || !scopedMode(env) || !ownsNodes.every(owns => owns())) throw snapshotError();
            await verify(note);
            await owner();
        };
        let writeConfirmed = false;
        try {
            return await usingTransports(transports, async () => {
                progress?.advance?.(snapshotStep);
                await verifyOwner();
                await check();
                await checkLinksSettled(sourceLinks, undefined, priorPortLinkId);
                await assertNoRelayAccountIntent();
                const nodes = await readCards();
                const { mainCardIdentity } = require('./rebuildMainAuthority');
                if (nodes.length !== ids.length || nodes.some(node => {
                    const pin = mainCardIdentity(node);
                    const card = selected.find(row => String(row._id) === String(node._id));
                    return !pin.machineId || !pin.sshHostKeySha256 || !card || !isDeepStrictEqual(mainCardIdentity(card), pin) ||
                        card.ip !== node.ip || card.ipv6 !== node.ipv6 || card.ssh?.port !== node.ssh?.port ||
                        card.ssh?.username !== node.ssh?.username || card.active !== node.active || card.type !== node.type ||
                        card.useCustomConfig !== node.useCustomConfig || card.cascadeRole !== node.cascadeRole || card.role !== node.role;
                })) throw snapshotError();
                const appliedLinks = priorPortLinkId === undefined ? links : appliedPortPredecessor(links, priorPortLinkId);
                if (captureCascadePublication(nodes, appliedLinks)?.changes.length) throw snapshotError();
                const { withoutNodeTelemetry } = require('./rebuildMainPublicationEvidence');
                const cardEvidence = rows => rows.map(withoutNodeTelemetry).sort((a,b)=>String(a._id).localeCompare(String(b._id)));
                const initialCards = cardEvidence(nodes);
                const states = await installedStates(ids, {});
                const assertAccounts = async active => {
                    if ([...active.values()].some(row => Object.hasOwn(row, accountMapField)) ||
                        await hasStoredAccountExit(L2tpUser, active, verifyOwner)) throw snapshotRefusal(snapshotAccountState);
                };
                await assertAccounts(states);
                const verifyBinding = await openTransports(nodes, states, transports, bindings, verifyOwner,
                    undefined, true, undefined, true);
                const verifyCapture = async note => {
                    await verifyOwner(note);
                    if (bindings.size) {
                        const authority = await readRelayAuthority(env, [...bindings.values()].some(binding => binding.merged) ? relayGrantStore : undefined);
                        for (const [id, binding] of bindings) await verifyBinding(id, binding, authority);
                    }
                };
                if ((await readRelayAccountExits(L2tpUser, { states, bindings, verifyLock: verifyCapture })).size)
                    throw snapshotRefusal(snapshotAccountState);
                const roles = new Map(nodes.map(node => [String(node._id), node.role ?? node.cascadeRole]));
                const { endpointVersions } = await observeCompositionCores({ ids, links: appliedLinks, roles, transports,
                    preflight: (_, read) => read() });
                // Verify the key envelopes against the actual rows, then
                // project only the independently admitted stock topology.
                const projection = new Map(appliedLinks.map(row => [String(row._id), row]));
                const composition = await prepareComposition({ nodes, links: sourceLinks, ids, states, endpointVersions,
                    readBridgeMain: id => transports.get(id).read('main'), projectPrepared: prepared => prepared.map(row => {
                        const { rebuildApplied, rebuildAppliedExit, classicLifecycleGrant, [keyEnvelopeField]: envelope, ...copy } =
                            projection.get(String(row._id));
                        if (row._rebuildVless) Object.defineProperty(copy, '_rebuildVless', { value: row._rebuildVless });
                        return copy;
                    }) });
                const candidates = compose(composition);
                await verifyTunnelTrust(composition.links, composition.panelTls, transports);
                if (candidates.some(p => p.profile === 'main' && servedSnapshotKeyMismatches(nodes.find(n => String(n._id) === p.nodeId), p.config).length))
                    throw snapshotRefusal(snapshotProfileMismatch);
                const snapshot = await captureScope({ nodes, links, candidates, composition, transports,
                    verify: verifyCapture, progress, insertOnly: true, readOnly, priorPortLinkId,
                    qualify: candidate => qualify?.({ candidate, composition, candidates }), async check(session) {
                        await check(session);
                        if (!isDeepStrictEqual(cardEvidence(await readCards(session)), initialCards)) throw snapshotError();
                        const current = await installedStates(ids, { session });
                        if (!isDeepStrictEqual(current, states)) throw snapshotError();
                        await assertAccounts(current);
                        await assertNoRelayAccountIntent();
                        const credentials = rows => rows.filter(u=>u.xrayUuid).map(u=>[u.userId,u.xrayUuid])
                            .sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)));
                        for (const node of nodes) if (!isDeepStrictEqual(credentials(await sync._getUsersForNode(node)),
                            credentials(composition.usersByNode.get(String(node._id))))) throw snapshotError();
                    } });
                writeConfirmed = !readOnly;
                return snapshot;
            });
        } catch (error) {
            if (writeConfirmed) throw snapshotWriteUnknown();
            if (isSnapshotWriteUnknown(error) || reserveSnapshotRefusalFor(error)) throw error;
            throw snapshotError();
        }
    }

    async function captureMissingReserveStock({ nodes, links, reserveId, verify, check, progress }, continuation) {
        if (env.C3_REBUILD_RELAY_RESERVE !== '1' || !heldVerifiers.has(verify)) throw snapshotError();
        return withNodes([...nodes.map(node => String(node._id)), reserveId], async () => {
            const ownsReserve = nodeLockVerifier(reserveId);
            await captureMissingStock({ nodes, links, verify, progress, async check(session) {
                if (!ownsReserve() || env.C3_REBUILD_RELAY_RESERVE !== '1') throw snapshotError();
                await check(session);
            } });
            return continuation();
        });
    }

    async function settleMembership({links,roles,nodeId,mainSha256,card,update,session}){
        const pins=update.$set?.[extraRelayPinField];
        if(pins)await checkLinksSettled(links,session);
        for(const link of links){
            if(String(link.portalNode)!==nodeId)continue;
            const portalIngress=roles.get(nodeId)==='portal'&&roles.get(String(link.bridgeNode))==='relay';
            const patch={$set:{...(isReverse(link)?unverified:{status:'deployed',lastError:''}),rebuildApplied:appliedLink(link),
                rebuildApplyEpoch:randomBytes(16).toString('hex'),rebuildAppliedMainSha256:mainSha256,
                ...(portalIngress&&{rebuildAppliedExit:storedExit(link.rebuildExit)??null})},
            $unset:{rebuildReverseObservation:'',rebuildDesiredEdited:'',rebuildKcpApplied:'',
                ...(!portalIngress&&Object.hasOwn(link,'rebuildAppliedExit')?{rebuildAppliedExit:''}:{})}};
            const result=await Link.updateOne({_id:link._id,active:{$ne:false},rebuildDelete:{$ne:true},lifecycle:null,
                rebuildApplyEpoch:link.rebuildApplyEpoch,rebuildAppliedMainSha256:link.rebuildAppliedMainSha256},patch,{session,runValidators:true});
            if(result.acknowledged!==true||result.matchedCount!==1)throw fail('REBUILD_LINK_CHANGED');
        }
        const prior=Object.hasOwn(card,publicationField)?{$eq:card[publicationField],$exists:true}:{$exists:false};
        const pinsCAS=pins&&{[extraRelayPinField]:{$eq:card[extraRelayPinField],$exists:true}};
        const result=await Node.updateOne({_id:card._id,active:true,type:'xray',ip:card.ip,cascadeRole:card.cascadeRole,
            useCustomConfig:{$ne:true},[publicationField]:prior,...pinsCAS},update,{session,timestamps:false});
        if(result.acknowledged!==true||result.matchedCount!==1)throw fail('REBUILD_LINK_CHANGED');
        if(pins){
            // Read our own transaction write before it can finalize the
            // journal and release the owner. A missed pin aborts all three.
            const saved=await Node.findOne({_id:card._id}).select(`+${extraRelayPinField} +${publicationField}`)
                .session(session).maxTimeMS(5000).lean();
            if(!isDeepStrictEqual(saved?.[extraRelayPinField],pins)||
                !isDeepStrictEqual(saved?.[publicationField],update.$set[publicationField]))throw fail('REBUILD_LINK_CHANGED');
        }
    }
    const membershipRecovery=createMembershipRecoveryAdapter({Link,Node,locks,installedStates,openTransports,usingTransports,
        ordinaryRelayPeers,relayBindingIdentity,assertNoRelayAccountIntent,settle:settleMembership,recomposeLegacy,sync,
        verifyTunnelTrust:(links,transports)=>verifyTunnelTrust(links,panelTLS(),transports),
        async invalidate(){
            await cache.invalidateNodes?.();await cache.invalidateAllSubscriptions();require('./cascadeService')._invalidateTopologyCache();
        },
    });
    const verifyRetireLinks=async(nodeId,version,session)=>{
        const fresh=retirementScope(await observedLinks(session),nodeId);
        if(!version.startsWith(fingerprintLinks(fresh.links)))throw fail('REBUILD_LINK_CHANGED');
    };
    const checkExitRemoval=(removedIds,retiredNodeId)=>assertExitsUnused({Link,Node,removedIds,retiredNodeId});
    // Check before reachability classification; the coordinator also protects direct calls.
    const checkRetireExits=(nodeId,verify)=>underApply(verify,async()=>{
        const {incident}=retirementScope(await observedLinks(),nodeId);
        await checkExitRemoval(incident.map(row=>row._id),nodeId);
    });
    // Orchestration only. Compare survivorPreview across online L2TP Remove,
    // then confirm with the new full previewId, never with survivorPreview.
    async function retireGraph(input,heldVerify){
        gate();
        if(!heldVerifiers.has(heldVerify))throw fail('REBUILD_LOCK_LOST');
        const {nodeId,mode,preview,expectedPreview,finish,beforeEffects,onEffect,onCommit}=input??{};
        if(typeof nodeId!=='string'||!/^[a-f0-9]{24}$/.test(nodeId)||!['online','abandon'].includes(mode)
            ||typeof preview!=='boolean'||[finish,beforeEffects,onEffect,onCommit].some(fn=>fn!==undefined&&typeof fn!=='function')
            ||(expectedPreview!==undefined&&(typeof expectedPreview!=='string'||!/^[a-f0-9]{128}$/.test(expectedPreview)))){
            throw fail('REBUILD_INVALID_REQUEST');
        }
        return runGraph({nodeId,mode,preview,expectedPreview,finish,beforeEffects,onEffect,onCommit},heldVerify,true);
    }
    async function runGraph(req,alreadyHeld,retire=false,settledRelay){
        if(req.installLinkObservation===true && (req.preview!==true||retire||req.remove||req.nodeSelection||
            !req.linkId||req.incidentNodeId===undefined))throw fail('REBUILD_INVALID_REQUEST');
        gate();const transports=new Map(), bindings=new Map(), roles=new Map();let prepared,states,verifyLock,verifyBinding,settlementSession,retainApply;
        const reserveEnabled = env.C3_REBUILD_RELAY_RESERVE === '1';
        const reserveConfirmation = isRelayReservePreview(req);
        let reserveCommitted = false;
        const nodeSelected=!retire&&req.nodeSelection===true;
        const incidentPreview=req.incidentNodeId!==undefined;
        const advisoryLinkPreview=incidentPreview||req.ownLinkNodeId!==undefined;
        const exactRemoval=!retire&&exactRemovalRequest(req);
        // MCP and headerless API DELETE keep the original writer. A requested
        // journal is different from no journal, even if its save later fails.
        const onlineDeleteRequest=exactRemoval&&!req.preview&&!req.acceptClientChanges?deleteRecoveryWriters.get(req):undefined;
        let applyOperationId=applyOperationIds.get(req);
        const publicationConfirmed=!retire&&!req.preview&&isCascadePublicationPreview(req);
        let cascadePlan, publicationEffects=false, publicationCommitted=false;
        if(exactRemoval&&(alreadyHeld!==undefined||settledRelay))throw fail('REBUILD_INVALID_REQUEST');
        let removalProjection, removalCards, removalComposition, removalAttempted=false, mainMarkRefusal, priorPairEffects=false;
        let deleteWriter, deleteId, deleteStages;
        const deletePeers=new Map();
        const noteMainMarkRefusal=error=>{mainMarkRefusal=error;};
        const removalUnknown=()=>Object.assign(fail('REBUILD_DELETE_OUTCOME_UNKNOWN'),{remoteOutcomeUncertain:true,retryAllowed:false});
        // Both graph and membership inspection precede the first stage/intent.
        // Recovery and nested operations can already own effects; keep them one-shot.
        const admission=!req.preview&&!retire&&!req.remove&&!settledRelay&&alreadyHeld===undefined&&req.expectedPreview?.length===128
            ? {retryInitialConnect:true} : undefined;
        const removedBySource=new Map();
        const checkObservedExitRemoval=(id,p,config)=>{
            if(p!=='main')return;
            if(removalProjection)return removalProjection.verifyObserved(id,config);
            if(removedBySource.has(id))return assertObservedExtraInboundExitsUnused(Node,removedBySource.get(id),config);
        };
        // Scoped serial and account paths still require an explicit link.
        // The separate ordinary lifecycle hook gets only a proved anchor.
        const serialEligible=env.C3_REBUILD_CHAIN_APPLY==='1'&&(!!serial||stockSerialAvailable)&&!retire&&!nodeSelected&&!req.remove&&(req.preview===true||req.expectedPreview?.length===128);
        let stockInputs, accountPorts, accountExits, checkClientAuthority, selectedMainComposition, ordinaryMainComposition, ordinaryMainAdmission;
        let observeIdleRelayPreparation;
        let ipv6Admission;
        let scopedInputs, scopedInputRefusal, shortScope, priorProfiles, snapshotInput;
        const canStoreLinkSnapshot=typeof Link.db?.getClient==='function'&&typeof Link.db?.collection==='function';
        const linkSnapshots=canStoreLinkSnapshot&&require('./rebuildShortLinkScope').createLinkScopeSnapshotStore({Link});
        const captureAppliedProfileScope = req.captureAppliedProfileScope === true;
        let captureSnapshot;
        let completedPreviewRoute;
        const scopedOutcomes=new WeakSet();
        const modeIssue=scopedModeIssue(env);
        const scopedNamingConfirmed=!req.preview&&isOrdinaryScopedPreview(req,true);
        const eligibilityRefusal=(()=>{
            if(modeIssue)return scopedReason.MODE;
            if(alreadyHeld!==undefined||retire||req.remove||settledRelay||(!nodeSelected&&!req.linkId)||
                Object.hasOwn(req,'acceptClientChanges')&&!scopedNamingConfirmed)return scopedReason.REQUEST;
            if(!stockSerialAvailable||connectBoundRelay!==createBoundRelayTransport||compose!==composeRebuildProfiles)
                return scopedReason.STOCK_DEPENDENCIES;
            if(typeof env.ENCRYPTION_KEY!=='string'||env.ENCRYPTION_KEY.trim().length<32)return scopedReason.ENCRYPTION_KEY;
        })();
        const scopedConfirmed=!eligibilityRefusal&&!req.preview&&(scopedNamingConfirmed||isOrdinaryScopedPreview(req));
        const scopedReadRefusal=eligibilityRefusal??(typeof prepareOrdinaryScopedNative!=='function' ? scopedReason.NATIVE_READER
            : req.preview===true||scopedConfirmed ? undefined : scopedReason.CONFIRMATION_REQUIRED);
        const scopedRead=!req.ordinaryObservation&&scopedReadRefusal===undefined;
        if (captureAppliedProfileScope && (!scopedRead || !linkSnapshots || Link.db !== Node.db || Link.db !== State.db))
            throw fail('REBUILD_SHORT_LINK_SCOPE_UNPROVED');
        const ordinaryEligible=nodeSelected&&!settledRelay&&!req.remove&&alreadyHeld===undefined&&
            env.C3_REBUILD_CHAIN_APPLY==='1'&&stockSerialAvailable&&connectBoundRelay===createBoundRelayTransport&&
            compose===composeRebuildProfiles&&typeof env.ENCRYPTION_KEY==='string'&&env.ENCRYPTION_KEY.trim().length>=32;
        const membershipEligible=nodeSelected&&!settledRelay&&!req.remove&&alreadyHeld===undefined&&
            env.C3_REBUILD_CHAIN_APPLY===undefined&&stockSerialAvailable&&connectBoundRelay===createBoundRelayTransport&&
            compose===composeRebuildProfiles&&typeof env.ENCRYPTION_KEY==='string'&&env.ENCRYPTION_KEY.trim().length>=32;
        const consentRequested=req.preview!==true&&
            /^[a-f0-9]{128}(?![\s\S])/.test(req.expectedPreview??'')&&/^[a-f0-9]{64}(?![\s\S])/.test(req.acceptClientChanges??'');
        const ordinaryConfirmed=ordinaryEligible&&consentRequested;
        // Select the protected owner from the original opaque Preview/consent,
        // without extra inventory reads or changing unrelated lock options.
        const membershipConfirmed=membershipEligible&&consentRequested&&req.linkId===undefined&&
            isOrdinaryMembershipConsent(req);
        const ordinaryTransports=new Map();
        let clientPublicationCard, clientPublicationMain, extraEditPreimage, editedExtraPublication, preparedClientPublication;
        let subscriberFingerprints, observedSubscriberVersion;
        const assertSubscriberFingerprintVersion=async()=>{
            if(!subscriberFingerprints?.applied.length)return;
            const version=await transports.get(req.nodeId).requireSupportedCore();
            if(version!==observedSubscriberVersion||subscriberFingerprints.blocked)throw fail('REBUILD_PREVIEW_CHANGED');
        };
        const settleExtraPublication=async(publication,session)=>{
            const card=clientPublicationCard;
            const prior=Object.hasOwn(card,publicationField)
                ? {$eq:card[publicationField],$exists:true} : {$exists:false};
            const draftCAS=subscriberFingerprints?.applied.length
                ? {[subscriberFingerprintDraft]:{$eq:card[subscriberFingerprintDraft],$exists:true}} : {};
            const result=await Node.updateOne({_id:card._id,active:true,type:'xray',ip:card.ip,
                cascadeRole:card.cascadeRole,useCustomConfig:{$ne:true},[publicationField]:prior,...draftCAS},
            publication.update,{session,timestamps:false});
            if(result.acknowledged!==true||result.matchedCount!==1)throw fail('REBUILD_LINK_CHANGED');
        };
        const invalidateExtraPublication=async()=>{
            await cache.invalidateNodes?.();
            await cache.invalidateAllSubscriptions();
        };
        const accountNetworkProofs=new Map();
        const readAccountNetwork=async transport=>{
            const proof=await transport.checkAccountNetwork();
            if(typeof proof!=='string'||!/^[a-f0-9]{64}(?![\s\S])$/.test(proof))throw fail('REBUILD_L2TP_APPLY_NETWORK_REFUSED');
            return proof;
        };
        // Account transitions use ordinary Apply's owner, not the already-held
        // Full Sync path or a new global stale-unlock policy.
        const accountAuthority=alreadyHeld===undefined&&!retire&&!nodeSelected&&!req.remove&&!settledRelay&&hasAccountMapReceiver()&&
            Boolean(State.schema?.path(accountMapField))&&(req.preview===true||req.expectedPreview?.length===128);
        const baseline=new Map(), inventoryNames=new Map(), previewCards=new Map();
        let kcpAdmission;
        const keyRoot=retire||exactRemoval?env.ENCRYPTION_KEY:undefined;
        // Keep the existing preparation/validation and envelope format. Join
        // missing-envelope writes to the final retirement, delete, or publication settlement
        // instead of opening a second transaction. A missing seed is already
        // deterministically bound to the unchanged root and link ID.
        const keyStore=retire||exactRemoval||publicationConfirmed?{
            find:(...args)=>{
                const query=Link.find(...args);
                return publicationConfirmed&&settlementSession?query.session(settlementSession):query;
            }, updateOne:(...args)=>Link.updateOne(...args),
            db:{transaction:async work=>{
                if(!settlementSession?.inTransaction())throw fail('REBUILD_LINK_KEY_STORE_FAILED');
                return work(settlementSession);
            }},
        }:Link;
        const preflight=async(id,fn,anchor)=>{
            try{return await fn();}
            catch(error){
                if(nodeSelected&&req.preview===true&&id!==req.nodeId&&operationSshFailureForError(error)?.nodeId===id){
                    throw componentPreviewSshRefusal(id);
                }
                if(anchor&&req.preview===true&&!retire)markIncidentLink(error,anchor);
                if(retire&&id!==req.nodeId&&(networkErrors.has(error?.code)||error?.code==='REBUILD_L2TP_SSH_CONNECT_FAILED')){
                    throw Object.assign(fail('REBUILD_NEIGHBOR_UNAVAILABLE'),{nodeId:id,
                        detail:error.code==='REBUILD_L2TP_SSH_CONNECT_FAILED'?'REBUILD_L2TP_SSH_CONNECT_FAILED':'REBUILD_TRANSPORT_UNREACHABLE'});
                }
                throw error;
            }
        };
        const readProfile=async(id,p,expectedMainSha256,observeMain=false)=>{
            const sample=()=>transports.get(id).read(p,expectedMainSha256);
            // Observe the bytes actually read before applying business validation.
            const current=await (observeMain&&p==='main'?readMainForDrift(id,sample):sample());
            if(retire&&id===req.nodeId&&!states.has(id)&&current&&hasRetiredIngress(current)){
                throw fail('REBUILD_L2TP_BASELINE_MISMATCH');
            }
            if(p==='main'){
                const installed=states.get(id);const ingress=(current?.inbounds||[]).filter(i=>i.tag?.startsWith('relay-l2tp-')
                    &&(!installed||!i.tag?.startsWith('relay-l2tp-x-')));
                if(ingress.length || installed){if(ingress.length!==1 || !installed || ingress[0].port!==installed.tproxyPort || ingress[0].tag!==`relay-l2tp-${installed.routeGroup||id}` || ingress[0].protocol!=='dokodemo-door' || ingress[0].settings?.followRedirect!==true || ingress[0].streamSettings?.sockopt?.tproxy!=='tproxy')throw fail('REBUILD_L2TP_BASELINE_MISMATCH');}
            }
            return current;
        };
        const verifyApply=async note=>{
            await verifyLock(note);
            // Recheck all captured grants before the coordinator effects,
            // including persistence and writes to non-L2TP members.
            if(bindings.size){
                const snapshot=await readRelayAuthority(env,[...bindings.values()].some(binding=>binding.merged)?relayGrantStore:undefined);
                for(const [id,binding] of bindings)await verifyBinding(id,binding,snapshot);
            }
            if((retire||exactRemoval)&&env.ENCRYPTION_KEY!==keyRoot)throw fail('REBUILD_LINK_KEY_UNAVAILABLE');
        };
        const checkLinks=(retirement,session)=>verifyRetireLinks(req.nodeId,retirement.version,session);
        const result=await (retire?runRetireGraph:runRebuild)({global:fn=>underApply(alreadyHeld,async(verify,retain)=>{
            verifyLock=verify;
            retainApply=retain;
            if(exactRemoval&&!req.preview){
                try {
                    const result=await fn(verifyApply);
                    if(result?.status==='unknown')throw removalUnknown();
                    return result;
                } catch(error){
                    if(!removalAttempted&&!error?.remoteOutcomeUncertain&&error?.code!=='REBUILD_DELETE_OUTCOME_UNKNOWN')throw error;
                    retain?.();
                    throw removalUnknown();
                }
            }
            try {
                return !retire&&!req.preview&&!req.remove
                    ? await require('./rebuildLinkHealthPublication').duringHealthApply(()=>fn(verifyApply))
                    : await fn(verifyApply);
            } catch(error) {
                if(reserveCommitted){
                    retain();
                    throw Object.assign(fail('REBUILD_GRAPH_COMMITTED_CLEANUP_FAILED'),{retryAllowed:false});
                }
                if(!publicationEffects)throw error;
                retain();
                const outcome=publicationCommitted?fail('REBUILD_GRAPH_COMMITTED_CLEANUP_FAILED'):
                    error?.code==='REBUILD_PUBLICATION_STALE'?fail('REBUILD_READBACK_MISMATCH'):error;
                throw Object.assign(outcome,{remoteOutcomeUncertain:!publicationCommitted,retryAllowed:false});
            }
        },reserveConfirmation?{reclaimHealthOrphan:false,allowStaleUnlock:false,ordinaryMembership:true}:
            req.reserveProposal!==undefined?{reclaimHealthOrphan:false,allowStaleUnlock:false}:
            req.ordinaryObservation||captureAppliedProfileScope||advisoryLinkPreview?{reclaimHealthOrphan:false,allowStaleUnlock:false}:(publicationConfirmed||membershipConfirmed||scopedConfirmed||exactRemoval&&!req.preview)?{allowStaleUnlock:false,ordinaryMembership:true,
                ...(onlineDeleteRequest&&{onlineDelete:true})}:
            (serialEligible&&!req.preview)||ordinaryConfirmed?{allowStaleUnlock:false}:undefined),withNodes:(ids,fn)=>withNodes(ids,()=>{
                require('./rebuildInFlight').noteNodes(ids);
                return usingTransports(ordinaryTransports,()=>usingTransports(transports,fn));
            }),
            ...(!req.preview&&Link.db?.db?.collection&&{protectChainDraftsFromCancellation: rows =>
                require('./rebuildChainDraft').protectChainDraftsFromCancellation(Link, rows)}),
            noteMainMarkRefusal,
            notePairMarkRefusal(error){
                // Staged files are disposable, unlike DIRECT preparation or
                // a borrowed retirement that may already have removed PPP.
                if(retire||settledRelay||priorPairEffects||publicationEffects||removalAttempted)return false;
                noteMainMarkRefusal(error);
                return true;
            },
            ...(captureAppliedProfileScope && { captureAppliedProfileScope: check => captureSnapshot(check) }),
            ...(reserveEnabled && { proposeRelayReserve:(links,linkId,nodeId)=>
                require('./rebuildRelayReserveDraft').proposeRelayReserveDraft({Link,Node,State},linkId,nodeId,links),
                async relayReserve({rows, ids, req, verify, originalInventory}) {
                const { relayReserveOpening, planRelayReserveScope, isSimpleForkDirectState, provePreparedBusyReserve,
                    busyReserveInstallOnlyLink, firstApplyRefusal } = require('./rebuildRelayReserveScope');
                const { requireReserveAddress, reserveMarker } = require('./rebuildRelayReserveTopology');
                const { readReserveProfilePins, prepareRelayReserveActivation } = require('./rebuildRelayReserveActivation');
                const { captureBusyReserveSnapshots, matchesBusyReserveBeforeDispatch, settleRelayReserve, sameReserveLinkRows } =
                    require('./rebuildRelayReserveSettlement');
                const { linkScopeCompositionHints, reserveIdentityRefusal, UNPROVED } = require('./rebuildShortLinkScope');
                const { withoutNodeTelemetry } = require('./rebuildMainPublicationEvidence');
                const { mainCardIdentity } = require('./rebuildMainAuthority');
                const requireProof = (condition, code = UNPROVED) => { if (!condition) throw fail(code); };
                const root = env.ENCRYPTION_KEY;
                requireProof(scopedMode(env) && alreadyHeld === undefined && !settledRelay && stockSerialAvailable &&
                    compose === composeRebuildProfiles && connectBoundRelay === createBoundRelayTransport && linkSnapshots &&
                    Link.db === Node.db && Link.db === State.db && typeof root === 'string' && root.trim().length >= 32);
                requireProof(req.preview || cutoverOwner(retainApply)?.nonStale === true, 'REBUILD_LOCK_LOST');
                const majorityOwner = applyWriterVerifier(Link.db);
                const ownsNodes = ids.map(nodeLockVerifier);
                const verifyOwner = async () => {
                    requireProof(env.C3_REBUILD_RELAY_RESERVE === '1' && scopedMode(env) && root === env.ENCRYPTION_KEY &&
                        ownsNodes.every(owns => owns()), 'REBUILD_LOCK_LOST');
                    await verify();
                    await majorityOwner();
                    return true;
                };
                const primaryRead = (query, session) => (session ? query.read('primary').session(session) :
                    query.read('primary').readConcern('majority')).maxTimeMS(5000).lean();
                const readCards = session => primaryRead(Node.find({_id:{$in:ids}},null,{schemaLevelProjections:false}),session);
                const readLinks = session => primaryRead(Link.find({},null,{schemaLevelProjections:false}),session);
                const scope = new Set(ids);
                const inScope = row =>
                    [row.portalNode,row.bridgeNode,row.source,row.target,row.rebuildApplied?.listener].some(value => scope.has(String(value)));
                const originalRows = originalInventory?.filter(inScope);
                const readScope = async session => {
                    const current = (await readLinks(session)).filter(inScope);
                    if (!originalRows) return current;
                    requireProof(sameReserveLinkRows(current,originalRows),'REBUILD_PREVIEW_CHANGED');
                    return rows;
                };
                req.progress?.advance?.('servers');
                const nodes = (await readCards()).sort((a,b)=>String(a._id).localeCompare(String(b._id)));
                requireProof(nodes.length === ids.length && sameReserveLinkRows(await readScope(),rows));
                const input = {nodes, links:rows, linkId:req.linkId};
                // Check a persisted Add before a snapshot capture or host contact.
                // An existing reserve Remove never depends on this admission.
                const selected = rows.find(row => String(row._id) === req.linkId);
                if (selected?.rebuildRelayReserve && selected.rebuildAppliedRelayReserve == null) {
                    const { nodeId:reserveId, inboundLinkId, outboundLinkId, geoOutboundLinkId } = reserveMarker(selected.rebuildRelayReserve);
                    const owned = new Set([inboundLinkId,outboundLinkId,geoOutboundLinkId].filter(Boolean));
                    const family = rows.filter(row => owned.has(String(row._id))).map(row => row.ipVersion ?? 4);
                    if (family.includes(6)) {
                        const states = await primaryRead(State.find({node:reserveId},null,{schemaLevelProjections:false}));
                        require('./rebuildRelayReserveDraft').requireBusyDirectIpv4(rows,reserveId,owned,family,states);
                    }
                }
                const opening = relayReserveOpening(input);
                const liveIds = [...opening.roles.keys()];
                const liveCards = nodes.filter(row => opening.roles.has(String(row._id)));
                const snapshotInput = { nodes: opening.snapshotNodes, links: opening.snapshotLinks };
                const machineId = card => {
                    try { return mainCardIdentity(card).machineId; } catch { return null; }
                };
                const machineIds = nodes.map(machineId);
                // A withdrawal consumes an applied reserve receipt, not a
                // detached stock snapshot the operator can prepare here.
                const diagnoseStock = req.preview && opening.needsIdlePins && !opening.busy;
                const proveReserveStock = async cards => {
                    const knownMachines = machineIds.filter(Boolean);
                    requireProof(new Set(knownMachines).size === knownMachines.length && new Set(nodes.map(card =>
                        card.ip.toLowerCase().replace(/\.$/, ''))).size === nodes.length);
                    for (const card of nodes) {
                        if (cards.has(String(card._id))) continue; // The snapshot inventory classified this card.
                        const pin = mainCardIdentity(card);
                        requireProof(pin.machineId && pin.sshHostKeySha256);
                    }
                    checkStockOpening();
                    const { activeStates } = await checkStockStates(true);
                    return [...activeStates.values()].filter(row => cards.has(String(row.node)));
                };
                if (diagnoseStock && !machineIds.every(Boolean)) throw await reserveIdentityRefusal(snapshotInput, proveReserveStock);
                requireProof(machineIds.every(Boolean) && new Set(machineIds).size === nodes.length);
                const uniquePhysicalHosts = async session => {
                    // Text filters cannot find DNS aliases or all spellings of an IP address.
                    const cards = await primaryRead(Node.find({},
                        { _id: 1, ip: 1, ipv6: 1, machineId: 1, 'ssh.machineId': 1 }), session);
                    const conflict = await physicalHostConflict(nodes, machineIds, cards.filter(card => !scope.has(String(card._id))));
                    if (!conflict) return;
                    require('../utils/logger').warn(JSON.stringify({ event: 'rebuild.reserve.host_isolation.refused', ...conflict }));
                    requireProof(false);
                };
                await uniquePhysicalHosts();
                let snapshot;
                try { snapshot = await linkSnapshots.read({ ...snapshotInput, ...(diagnoseStock && { proveReserveStock }) }); }
                catch (error) {
                    if (!diagnoseStock || reserveSnapshotRefusalFor(error)?.code !== reserveSnapshotMissing) throw error;
                    const { rawStates: beforeStates, activeStates } = await checkStockStates(true);
                    const evidence = cards => cards.sort((a,b)=>String(a._id).localeCompare(String(b._id))).map(withoutNodeTelemetry);
                    const admittedCards = evidence(nodes.slice());
                    const sourceLinks = snapshotInput.links.map(link => (originalRows ?? rows).find(row => String(row._id) === String(link._id)));
                    snapshot = await captureMissingStock({ ...snapshotInput, sourceLinks, readOnly: Boolean(originalRows),
                        verify: verifyOwner, progress: req.progress, async check(session) {
                            requireProof(isDeepStrictEqual(evidence(await readCards(session)), admittedCards) &&
                                isDeepStrictEqual(await readStates(session), beforeStates) &&
                                sameReserveLinkRows(await readScope(session), rows), 'REBUILD_PREVIEW_CHANGED');
                            await uniquePhysicalHosts(session);
                            if (await hasStoredAccountExit(L2tpUser, activeStates, verifyOwner)) throw snapshotRefusal(snapshotAccountState);
                        } });
                    req.progress?.advance?.('profiles');
                }
                requireProof(snapshot);
                if (Object.hasOwn(snapshot, 'coreIdentities')) await require('./rebuildCoreReattestation')
                    .verifyPublishedCoreSnapshot(snapshot, snapshotInput.nodes, verifyOwner, Link.db);
                const additionalInput = opening.needsIdlePins && opening.busy ? {
                    nodes:opening.busy.nodes,links:opening.busy.links,
                } : undefined;
                const additionalPredecessor = additionalInput && await linkSnapshots.read(additionalInput);
                if (additionalInput) {
                    requireProof(additionalPredecessor && additionalPredecessor._id !== snapshot._id);
                    if (Object.hasOwn(additionalPredecessor, 'coreIdentities')) await require('./rebuildCoreReattestation')
                        .verifyPublishedCoreSnapshot(additionalPredecessor, additionalInput.nodes, verifyOwner, Link.db);
                }
                const snapshotCapture = !req.preview && opening.busy ? await captureBusyReserveSnapshots({
                    Link, snapshot, additionalPredecessor, verify: verifyOwner,
                }) : undefined;
                const hints = linkScopeCompositionHints(snapshot);
                if (additionalPredecessor) {
                    const own = linkScopeCompositionHints(additionalPredecessor);
                    for (const [id,version] of own.dialerVersions) {
                        requireProof(!hints.dialerVersions.has(id));
                        hints.dialerVersions.set(id,version);
                    }
                    for (const id of own.bridgesWithClientInbound) hints.bridgesWithClientInbound.add(id);
                }
                const owned = checkStockOpening();
                function checkStockOpening() {
                    const draft = rows.find(row=>String(row._id)===req.linkId);
                    const marker = draft.rebuildRelayReserve ?? draft.rebuildAppliedRelayReserve;
                    const ownedIds = new Set([marker.inboundLinkId,marker.outboundLinkId,marker.geoOutboundLinkId].filter(Boolean).map(String));
                    const owned = rows.filter(row=>ownedIds.has(String(row._id)));
                    const changingEdges = rows.filter(row => String(row._id)===req.linkId || owned.includes(row) ||
                        String(row.portalNode)===String(draft.bridgeNode));
                    requireProof(changingEdges.length === (opening.simple ? 6 : 4) && owned.length === (opening.simple ? 3 : 2) &&
                        changingEdges.every(row => !isKcp(row)));
                    const primary = changingEdges.filter(row => !owned.includes(row));
                    requireProof(primary.every(row => ['none', 'tls', 'reality'].includes(row.tunnelSecurity ?? 'none')) &&
                        owned.every(row => (row.tunnelSecurity ?? 'none') === 'none'));
                    if (opening.needsIdlePins) for (const row of owned) {
                        requireReserveAddress(row.ipVersion ?? 4, ...[row.portalNode, row.bridgeNode]
                            .map(id => liveCards.find(card => String(card._id) === String(id))));
                    }
                    requireProof(!captureCascadePublication(nodes,rows) && nodes.every(row=>!inconsistentPublishedKey(row)));
                    return owned;
                }
                async function readStates(session) {
                    return (await primaryRead(State.find({node:{$in:ids}},null,{schemaLevelProjections:false}),session))
                        .sort((a,b)=>String(a.node).localeCompare(String(b.node)));
                }
                async function checkStockStates(diagnoseAccounts = false) {
                    const rawStates = await readStates();
                    const activeStates = await installedStates(ids, {});
                    const rawR2 = rawStates.find(row=>String(row.node)===opening.reserveId);
                    const directState = opening.simple && isSimpleForkDirectState(rawR2) ? activeStates.get(opening.reserveId) : undefined;
                    const absent = row =>
                        row.status==='not_installed' && row.desiredState==='absent' && !row.operationId && !row.routeGroup &&
                        !row.installedAt && !row.backupId && !row.activePathKey && row.rebuildInstallToken===undefined &&
                        row.rebuildMachineId===undefined && row[accountMapField]===undefined;
                    if ((originalRows || req.reserveAddExpected !== undefined) && rawR2 && !absent(rawR2) && !directState) {
                        throw fail('REBUILD_RELAY_RESERVE_R2_NOT_IDLE');
                    }
                    requireProof(rawStates.length === new Set(rawStates.map(row=>String(row.node))).size && rawStates.every(row=>
                        absent(row) ||
                        row===rawR2 && directState && isSimpleForkDirectState(directState) &&
                        Object.keys(directState).every(field=>isDeepStrictEqual(directState[field],rawR2[field])) &&
                        directState.rebuildMachineId===machineId(liveCards.find(card=>String(card._id)===opening.reserveId)) ||
                        (!opening.roles.has(String(row.node)) || opening.roles.get(String(row.node))==='preserved') &&
                        row.status==='installed' && row.desiredState==='installed' &&
                        row.routingMode==='follow-relay' && row.routingVersion===1 && row.routeGroup==null && row.activePathKey==null));
                    if (opening.busy) requireProof(directState);
                    if ([...activeStates.values()].some(row => Object.hasOwn(row, accountMapField)) ||
                        await hasStoredAccountExit(L2tpUser,activeStates,verifyOwner)) {
                        if (diagnoseAccounts) throw snapshotRefusal(snapshotAccountState);
                        requireProof(false);
                    }
                    return { rawStates, activeStates, directState };
                }
                const { rawStates, activeStates, directState } = await checkStockStates();
                const compositionInput = {nodes, links:rows, ids, states:activeStates, endpointVersions:hints.dialerVersions,
                    appliedBridgeClients:hints.bridgesWithClientInbound};
                // Proposed links have no persisted key rows. This observation
                // cannot issue an Add token; full composition follows Save.
                const composition = originalRows ? opening.busy && await prepareComposition({ ...compositionInput,links:originalRows }) :
                    await prepareComposition(compositionInput);
                const rosters = opening.busy && { own:controlPlaneFor(opening.busy.nodes), portal:controlPlaneFor(opening.busy.portalNodes) };
                const sortCards = cards => cards.sort((a,b)=>String(a._id).localeCompare(String(b._id))).map(withoutNodeTelemetry);
                const cardPreimage = sortCards(nodes.slice());
                const checkedRows = async session => {
                    await verifyOwner();
                    requireProof(isDeepStrictEqual(sortCards(await readCards(session)),cardPreimage) &&
                        isDeepStrictEqual(await readStates(session),rawStates),'REBUILD_PREVIEW_CHANGED');
                    await uniquePhysicalHosts(session);
                    return readScope(session);
                };
                // Do not register these grants with the ordinary coordinator's
                // verifyApply callback: their transport already uses this lane's
                // verifyOwner, and the parent callback would recurse into it.
                const reserveBindings = new Map();
                const directStates = directState ? new Map([[opening.reserveId,directState]]) : new Map();
                const checkReserveBinding = await openTransports(liveCards,directStates,transports,reserveBindings,verifyOwner,preflight,true,undefined,false,
                    { boundRelayRefusal:req.preview?'REBUILD_RELAY_RESERVE_L2TP_GRANT_PRESENT':UNPROVED,
                        ...(directState && { allowOnlyBoundRelay:opening.reserveId }) });
                requireProof(transports.size===opening.roles.size);
                const directBinding = directState && reserveBindings.get(opening.reserveId);
                const recheckReserveBindings = async () => {
                    if(!directBinding)return;
                    const evidence = await readRelayAuthority(env,relayGrantStore);
                    await checkReserveBinding(opening.reserveId,directBinding,evidence);
                    for(const card of liveCards)if(String(card._id)!==opening.reserveId)
                        requireProof(!captureRelayEffect(env,relayGrantStore,evidence,String(card._id),card,{optional:true}),'REBUILD_PREVIEW_CHANGED');
                };
                const readCore = async id => {
                    const core = await transports.get(id).requireSupportedCoreIdentity();
                    requireProof(typeof core?.version==='string' && /^\d{1,4}\.\d{1,4}\.\d{1,4}(?![\s\S])/.test(core.version) &&
                        typeof core.buildDigest==='string' && /^[a-f0-9]{64}(?![\s\S])/.test(core.buildDigest));
                    return [id,core.version,core.buildDigest];
                };
                const readCores = async () => {
                    const observed = [];
                    for (const id of liveIds) observed.push(await readCore(id));
                    return observed;
                };
                const cores = await readCores();
                let refreshedPortalVersion;
                for (const [id,version] of cores) {
                    if (!hints.dialerVersions.has(id) || hints.dialerVersions.get(id)===version) continue;
                    requireProof(!opening.simple && !opening.needsIdlePins && opening.roles.get(id)==='portal');
                    refreshedPortalVersion = version;
                }
                const checkCores = async () => requireProof(isDeepStrictEqual(await readCores(),cores),'REBUILD_PREVIEW_CHANGED');
                req.progress?.advance?.('profiles');
                const pinOptions = { complete:!!opening.busy };
                const pins = await readReserveProfilePins(transports,opening.roles,{...pinOptions,needsIdlePins:opening.needsIdlePins,preview:req.preview}).catch(async error=>{
                    if (originalRows && error?.code==='REBUILD_RELAY_RESERVE_BRIDGE_MISSING') {
                        await checkedRows();
                        await verifyOwner();
                        if (rawStates.some(row => String(row.node) === opening.reserveId)) {
                            throw fail('REBUILD_RELAY_RESERVE_R2_NOT_IDLE');
                        }
                    }
                    throw error;
                });
                const idlePins = opening.needsIdlePins && !opening.busy ? pins.filter(pin=>pin.nodeId===opening.reserveId) : undefined;
                const readDirectProfiles = async () => {
                    if(!directBinding)return;
                    await recheckReserveBindings();
                    const transport = transports.get(opening.reserveId);
                    const paired = await readReserveProfilePins(transports,new Map([[opening.reserveId,'reserve']]));
                    const bytes = {};
                    for(const pin of paired){
                        bytes[pin.profile] = await transport.readOrdinaryScopedProfile(pin.profile,pin.sha256);
                        // Keep the existing installed-profile reader in the
                        // path, including its stock decoder and exact hash.
                        requireProof(isDeepStrictEqual(await transport.readExact(pin.profile,pin.sha256),JSON.parse(bytes[pin.profile])));
                    }
                    return { paired, bytes };
                };
                const checkDirectPins = paired => requireProof(isDeepStrictEqual(paired,
                    pins.filter(pin=>pin.nodeId===opening.reserveId)),'REBUILD_PREVIEW_CHANGED');
                const readDirect = async () => {
                    if(!directBinding)return;
                    const { paired, bytes } = await readDirectProfiles();
                    const authority = await transports.get(opening.reserveId).readOrdinaryScopedDirectAuthority(Boolean(opening.busy));
                    checkDirectPins(paired);
                    return {state:directState,bytes,pins:paired,authority};
                };
                const snapshotsUnchanged = async () => isDeepStrictEqual(await linkSnapshots.read(snapshotInput),snapshot) &&
                    (!additionalInput || isDeepStrictEqual(await linkSnapshots.read(additionalInput),additionalPredecessor));
                const checkSnapshots = async () => requireProof(await snapshotsUnchanged(),'REBUILD_PREVIEW_CHANGED');
                if (req.preview === true && directBinding && opening.needsIdlePins) {
                    const ownLinkId = busyReserveInstallOnlyLink({ opening, composition, snapshot, additionalPredecessor,
                        pins, rosters, linkId:req.linkId });
                    if (ownLinkId) {
                        // Install may not have currentApply yet. Only a refusal
                        // can stop before the native settled-authority reader.
                        checkDirectPins((await readDirectProfiles()).paired);
                        await checkCores();
                        requireProof(isDeepStrictEqual(pins, await readReserveProfilePins(transports,opening.roles,pinOptions)),
                            'REBUILD_PREVIEW_CHANGED');
                        await checkedRows();
                        await checkSnapshots();
                        await recheckReserveBindings();
                        await verifyOwner();
                        throw firstApplyRefusal(req, { kind:'reserve-first-apply', anchorLinkId:req.linkId,
                            reserveNodeId:opening.reserveId, linkId:ownLinkId });
                    }
                }
                if (originalRows) {
                    await checkedRows();
                    if (opening.busy) {
                        const direct = await readDirect();
                        provePreparedBusyReserve({opening,composition,snapshot,additionalPredecessor,pins,direct,rosters,linkId:req.linkId});
                        const proof = await transports.get(opening.reserveId).checkActivation({readOnly:true});
                        requireProof(typeof proof === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(proof));
                        requireProof((await readDirect())?.authority === direct.authority,'REBUILD_PREVIEW_CHANGED');
                        await checkSnapshots();
                        await checkCores();
                    } else if (!directState) {
                        const bridge = pins.find(pin=>pin.nodeId===opening.reserveId&&pin.profile==='bridge');
                        requireProof(bridge?.sha256===profileSha256(profileBytes(emptyRebuildBridgeProfile())) &&
                            await idleRelayBridgeInactive(transports.get(opening.reserveId)));
                    }
                    requireProof(isDeepStrictEqual(pins, await readReserveProfilePins(transports,opening.roles,pinOptions)),'REBUILD_PREVIEW_CHANGED');
                    await checkedRows();
                    await verifyOwner();
                    return;
                }
                const readProbeTargets = () => {
                    if (!opening.simple || !opening.needsIdlePins) return undefined;
                    const raw = env.C3_REBUILD_SIMPLE_FORK_PROBES;
                    try {
                        requireProof(typeof raw === 'string' && raw.length > 0 && raw.length <= 2048);
                        const value = JSON.parse(raw);
                        requireProof(value && Object.getPrototypeOf(value) === Object.prototype &&
                            Object.keys(value).length === 2 && Object.hasOwn(value,'geo') && Object.hasOwn(value,'default'));
                        return {[opening.geoGatewayId]:value.geo,[opening.gatewayId]:value.default};
                    } catch { throw fail('REBUILD_SIMPLE_FORK_PROBE_UNPROVED'); }
                };
                const direct = await readDirect();
                const planInput = {...input,snapshot,idlePins,direct,probeTargets:readProbeTargets(),refreshedPortalVersion,additionalPredecessor,rosters,
                    controlPlaneWithoutReserve:controlPlaneFor(nodes.filter(row=>String(row._id)!==opening.reserveId))};
                const plan = planRelayReserveScope({...planInput,composition});
                requireProof(pins.every(pin=>plan.profiles.some(row=>row.nodeId===pin.nodeId && row.profile===pin.profile &&
                    row.beforeSha256===pin.sha256)));
                if (opening.needsIdlePins && owned.some(isIpv6Link)) {
                    const selected = new Set(owned.filter(isIpv6Link).map(row => String(row._id)));
                    // Account exits were excluded above. Plan the physical pairs in the full graph,
                    // then probe only the newly owned fixed-family edges.
                    const pairs = planIpv6Pairs({ ...composition, allowSimpleFork: opening.simple === true }, { accountExitsByRelay: {} })
                        .filter(pair => selected.has(pair.check.linkId));
                    requireProof(pairs.length === selected.size);
                    const images = field => plan.changedProfiles.map(({ nodeId, profile }) => ({ nodeId, profile,
                        config: JSON.parse(plan.changedProfileBytes(nodeId, profile)[field]) }));
                    const admission = inspectIpv6Admission({ pairs, candidates: images('after'), preimages: images('before'),
                        transports, prove: proveIpv6Pair });
                    req.progress?.advance?.('traffic');
                    const result = await admission.probe(verifyOwner);
                    if (result.code) throw fail(result.code);
                }
                let snapshotChangedBeforeDispatch;
                const snapshotChanged = () => (snapshotChangedBeforeDispatch ??= fail('REBUILD_PREVIEW_CHANGED'));
                const snapshotRefusalResult = error => {
                    if(!snapshotChangedBeforeDispatch || error!==snapshotChangedBeforeDispatch)throw error;
                    // Return through the owning callback; only its
                    // acknowledged lock release makes this public.
                    return {status:'not-dispatched',allowed:false,retryAllowed:false};
                };
                const recheck = async () => {
                    requireProof(sameReserveLinkRows(await checkedRows(),rows),'REBUILD_PREVIEW_CHANGED');
                    if (snapshotCapture === null || !await snapshotsUnchanged()) {
                        if (!req.preview && plan.snapshotTransition) {
                            await verifyOwner();
                            throw snapshotChanged();
                        }
                        throw fail('REBUILD_PREVIEW_CHANGED');
                    }
                    const next = await prepareComposition(compositionInput);
                    const freshDirect = await readDirect();
                    requireProof(freshDirect?.authority===direct?.authority &&
                        planRelayReserveScope({...planInput,direct:freshDirect,probeTargets:readProbeTargets(),composition:next}).binding===plan.binding &&
                        !await hasStoredAccountExit(L2tpUser,activeStates,verifyOwner),
                    'REBUILD_PREVIEW_CHANGED');
                    await checkCores();
                };
                const portalCore = cores.find(([id]) => id === plan.controller.nodeId);
                const portalVersion = portalCore?.[1];
                const lane = await prepareRelayReserveActivation({plan,pins,roles:opening.roles,transports,portalVersion,verify:verifyOwner,
                    directAuthority:direct?.authority, preview:req.preview,retain:retainApply,recheck,progress:req.progress,
                    ...(!req.preview && plan.snapshotTransition && { async verifyBusySnapshotBeforeDispatch(){
                        if(!await matchesBusyReserveBeforeDispatch({Link,plan,snapshot,snapshotCapture,rows,
                            ownLinks:opening.busy.links,verify:verifyOwner})){
                            throw snapshotChanged();
                        }
                    } }),
                    displayName:id=>nodes.find(node=>String(node._id)===id)?.name,async settle(observed,beforeCommit,checkBeforeCommit){
                        await settleRelayReserve({Link,Node,plan,snapshot,snapshotCapture,rows,observed,verify:verifyOwner,readScope:checkedRows,
                            beforeCommit,checkBeforeCommit:directBinding || refreshedPortalVersion!==undefined ? async()=>{
                                if (directBinding) await recheckReserveBindings();
                                // Leave the fresh carrier check as the last remote witness before commit.
                                if (refreshedPortalVersion!==undefined) requireProof(
                                    isDeepStrictEqual(await readCore(plan.controller.nodeId),portalCore),'REBUILD_PREVIEW_CHANGED');
                                await checkBeforeCommit?.();
                            } : checkBeforeCommit});
                            }});
                req.progress?.advance?.('recheck');
                if(req.preview)req.progress?.plan?.(['recheck','finish']);
                // Preserve the normal Preview/consent validation before
                // returning a proven preparation refusal from activate().
                await recheck().catch(snapshotRefusalResult);
                const reserveRestart = plan.simple ? { nodes:plan.startup.filter(row=>row.nodeId!==plan.controller.nodeId||lane.portalRestart)
                    .map(({nodeId,profile})=>({nodeId,profile,estimatedSeconds:[5,10],ppp:nodeId===plan.directNodeId})) } : undefined;
                // The settled opening still contains the owned branch. The
                // startup roster alone omits untouched primary and sibling nodes.
                const cardFor = id=>nodes.find(node=>String(node._id)===id);
                const changedIds = plan.changedProfiles.map(row=>row.nodeId);
                const nameFor = id=>cardFor(id)?.name;
                const previewGraph = !req.preview ? undefined : plan.direction==='remove'
                    ? removalPreviewGraph({kind:'remove-reserve',nodes:opening.snapshotNodes.map(row=>String(row._id)),
                        links:opening.snapshotLinks,removedIds:plan.ownedLinkIds,changedIds,nameFor,cardFor})
                    : plannedPreviewGraph({kind:'add-reserve',nodes:nodes.map(row=>String(row._id)),links:plan.addGraphLinks,
                        affectedIds:plan.ownedLinkIds,restartIds:lane.previewMainRestarts,changedIds,nameFor,cardFor});
                return {binding:scopedDigest(linkSnapshotBytes({wire:lane.binding,cores,states:rawStates,reserveRestart,
                    ...(directBinding && { directBinding:relayBindingIdentity(directBinding) })})),
                    portalRestart:plan.simple?undefined:lane.portalRestart,reserveRestart,previewGraph,
                    ...(plan.reserveDnsStrategy && { reserveDnsStrategy:plan.reserveDnsStrategy }),
                    nodes:plan.startup.map(step=>{
                        const {before,after}=plan.changedProfileBytes(step.nodeId,step.profile);
                        return {nodeId:step.nodeId,name:plainName(nodes.find(row=>String(row._id)===step.nodeId).name),
                            profiles:[profilePreview(JSON.parse(before),JSON.parse(after),step.profile,false,req.linkId,
                                plan.simple&&step.nodeId===plan.controller.nodeId?plan.probeInbounds:undefined)]};
                    }),
                    async activate(){
                        if(snapshotChangedBeforeDispatch)return snapshotRefusalResult(snapshotChangedBeforeDispatch);
                        const result=await lane.activate().catch(snapshotRefusalResult);
                        if(result.status==='applied'){
                            reserveCommitted=true;
                            await cache.invalidateAllSubscriptions();
                            require('./cascadeService')._invalidateTopologyCache();
                        }
                        return result;
                    }};
            } }),
            ...(req.installLinkObservation && { readInstallDraftEndpoints: ids => Node.find({_id:{$in:ids}})
                .select('type active useCustomConfig cascadeRole').read('primary').readConcern('majority').maxTimeMS(5000).lean() }),
            links:retire?observedLinks:(session,ipv6,capture)=>{
                if(reserveEnabled||reserveConfirmation||req.installLinkObservation){
                    const query=Link.find({},null,{schemaLevelProjections:false}).read('primary');
                    return (session?query.session(session):query.readConcern('majority')).lean();
                }
                const projection=scopedRead?{schemaLevelProjections:false}:fullLinkRead;
                const query=Link.find(capture||nodeSelected||req.ordinaryObservation||captureAppliedProfileScope?{}:{$or:[{active:true},{rebuildDelete:true}]},null,projection);
                return (session?query.read('primary').session(session):
                    nodeSelected||scopedRead||req.ordinaryObservation||exactRemoval||publicationConfirmed||ipv6?query.read('primary').readConcern('majority'):query).lean();
            },
            async clearRevertedDraft(link){
                // The coordinator proved the whole component matches the live profiles.
                // Only clear the confirmed link's UI marker, not another draft or health.
                const receipt=link.rebuildApplied;
                if(!receipt||Object.keys(receipt).length!==5||!Number.isFinite(link.updatedAt?.getTime?.()))return;
                const applied=appliedLink(link);
                if(!isDeepStrictEqual({...receipt,listener:String(receipt.listener)},
                    {...applied,listener:String(applied.listener)}))return;
                if(!isDeepStrictEqual(storedExit(link.rebuildExit)??null,storedExit(link.rebuildAppliedExit)??null))return;
                // The marker is excluded from the full inventory and Preview token.
                // Read just the marker under the existing locks; no marker means no write.
                const [badge]=await Link.find({_id:{$in:[link._id]}}).select('_id rebuildDesiredEdited').lean();
                if(badge?.rebuildDesiredEdited!==true)return;
                await verifyApply();
                const selector=key=>Object.hasOwn(link,key)?{$eq:link[key],$exists:true}:{$exists:false};
                const result=await Link.updateOne({_id:link._id,active:true,rebuildDelete:{$ne:true},lifecycle:null,
                    rebuildExit:selector('rebuildExit'),rebuildAppliedExit:selector('rebuildAppliedExit'),
                    updatedAt:link.updatedAt,rebuildDesiredEdited:true},{$set:{rebuildDesiredEdited:false}},{timestamps:false});
                if(result.acknowledged!==true||result.matchedCount!==1)throw fail('REBUILD_LINK_CHANGED');
            },
            async assertExitsUnused(ids,retiredNodeId){
                // A missing active anchor can still have a saved reference on its card.
                if(exactRemoval)return require('./rebuildRemovalPlan').planRemoval({Node,Link,removedIds:ids});
                const rows=await checkExitRemoval(ids,retiredNodeId);
                for(const row of rows??[]){
                    const source=String(row.portalNode);
                    if(!removedBySource.has(source))removedBySource.set(source,[]);
                    removedBySource.get(source).push(row);
                }
            },
            async installedDirectSingleton(id){
                const state=(await installedStates([id],{})).get(id);
                return hasDirectLifecycle(state)&&state.routeGroup==null&&state.routingMode==='follow-relay'&&state.routingVersion===1;
            },
            async checkDefaultExitConflict(ids,links){
                try {
                    const nodes=await Node.find({_id:{$in:ids}}).select('_id role cascadeRole active type useCustomConfig').lean();
                    compileRebuildGraph({nodes,links,affectedNodeIds:ids,refuseAmbiguousDefault:true});
                } catch(error) {
                    // Without proof of a current tie retain the stale refusal.
                    if(isDefaultExitRefusal(error))throw error;
                }
            },
            async build(ids,links,retirement,singleton,anchor,removalPlan,removed,isolatedRelaySelection,checkCapture){
                const needsIpv6=links.some(row=>row.dualStack===true||isIpv6Link(row));
                const readNodes=(majority,session)=>{
                    const query=Node.find({_id:{$in:ids}}).select(`+xray.manualKey ${PRIVATE_KEY_SELECT} +${extraRelayPinField} +${cascadePublicationField}${exactRemoval||!retire&&!req.remove?` +${publicationField}`:''}${nodeSelected&&!retire&&!req.remove?` +${subscriberFingerprintDraft}`:''}`);
                    return (session?query.session(session):majority?query.read('primary').readConcern('majority'):query).lean();
                };
                const nodes=ids.length?await readNodes(scopedRead||exactRemoval||publicationConfirmed||needsIpv6||isolatedRelaySelection):[];
                if(nodes.length!==ids.length||nodes.some(n=>n.type!=='xray'||!n.active||n.useCustomConfig))throw fail('REBUILD_NODE_UNSUPPORTED');
                const idleCard=isolatedRelaySelection&&!links.length&&!removed.length&&!settledRelay&&alreadyHeld===undefined&&
                    connect===createTransport&&compose===composeRebuildProfiles&&nodes.length===1&&nodes[0].cascadeRole==='relay'&&
                    (nodes[0].role??'relay')==='relay' ? nodes[0] : undefined;
                if (captureAppliedProfileScope) {
                    if (removed.length || !links.length || links.some(isKcp))
                        throw fail('REBUILD_SHORT_LINK_SCOPE_UNPROVED');
                    await checkLinksSettled(links);
                }
                let plan;
                try { plan=captureCascadePublication(nodes,links,{removing:retire||req.remove||removed.length>0}); }
                catch(error){
                    if(publicationConfirmed&&error?.code==='REBUILD_PUBLICATION_INVALID')throw fail('REBUILD_PUBLICATION_STALE');
                    throw error;
                }
                if(plan){
                    const enabled=alreadyHeld===undefined&&!settledRelay&&compose===composeRebuildProfiles&&
                        Link.db&&Link.db===Node.db&&typeof Link.db.startSession==='function'&&
                        Node.schema?.path(cascadePublicationField)&&typeof Node.collection?.updateOne==='function';
                    cascadePlan={...plan,enabled:!!enabled,
                        async recheck(session,freshLinks){
                            const fresh=await readNodes(true,session);
                            let current;
                            try { current=captureCascadePublication(fresh,freshLinks); }
                            catch(error){
                                if(!['REBUILD_PUBLICATION_INVALID','REBUILD_PUBLICATION_UNSUPPORTED'].includes(error?.code))throw error;
                            }
                            if(!isDeepStrictEqual(plan.binding,current?.binding))throw fail('REBUILD_PUBLICATION_STALE');
                        },
                        async preflight(inspect){
                            if(!enabled||!publicationConfirmed||cutoverOwner(retainApply)?.nonStale!==true||
                                states.size&&Link.db!==State.db)throw fail('REBUILD_PUBLICATION_UNSUPPORTED');
                            await preflightCascadePublication(Link.db,inspect);
                        },
                    };
                }
                for(const node of nodes){
                    const id=String(node._id);
                    inventoryNames.set(id,node.name);
                    if(req.preview)previewCards.set(id,node);
                }
                if(retire){
                    // Abandon only reads the target card identity/role. No
                    // target credentials, state, binding or profiles are needed.
                    const target=req.mode==='online'?nodes.find(n=>String(n._id)===req.nodeId):
                        (await Node.find({_id:{$in:[req.nodeId]}}).select(`_id type active cascadeRole role useCustomConfig ip${req.preview?' name flag status':''}`).lean())[0];
                    if(String(target?._id)!==req.nodeId||target.type!=='xray'||target.cascadeRole!=='relay'
                        ||(target.role??'relay')!=='relay'||target.useCustomConfig)throw fail('REBUILD_NODE_UNSUPPORTED');
                    const cards=new Map([...nodes,target].map(n=>[String(n._id),n]));
                    if(req.preview){
                        previewCards.set(req.nodeId,target);
                        inventoryNames.set(req.nodeId,target.name);
                    }
                    if(cards.size!==retirement.nodes.length||retirement.nodes.some(id=>!cards.has(id)))throw fail('REBUILD_NODE_UNSUPPORTED');
                    const addresses=[...cards.values()].filter(n=>typeof n.ip==='string'&&n.ip)
                        .map(n=>n.ip.toLowerCase().replace(/\.$/,''));
                    if(new Set(addresses).size!==addresses.length)throw fail('REBUILD_NODE_UNSUPPORTED');
                    for(const row of retirement.links){
                        const source=cards.get(String(row.portalNode)),target=cards.get(String(row.bridgeNode));
                        if(!['portal','relay'].includes(source.role??source.cascadeRole)
                            ||!['relay','bridge'].includes(target.role??target.cascadeRole))throw fail('REBUILD_INVALID_EDGE_ROLE');
                    }
                    if(!ids.length){states=new Map();return {candidates:[]};}
                }
                for(const node of nodes)roles.set(String(node._id),node.role??node.cascadeRole);
                if(exactRemoval){
                    if(!removalPlan)throw fail('REBUILD_DELETE_SETTLEMENT_UNAVAILABLE');
                    removalCards=nodes;
                    removalProjection=await removalPlan.project(nodes,links);
                }
                const composedNodes=removalProjection?.nodes??nodes;
                // Route edits on other rows can invalidate a saved pick. Refuse
                // from the fresh desired scope before opening host transports.
                let transit;
                const extraRelayDesired=composedNodes.some(node=>node.xray?.extraInbounds?.some(inbound=>inbound?.relayExitNodeId!=null));
                const extraRelayApplied=composedNodes.some(node=>hasPossiblyAppliedRelayExitPins(node[extraRelayPinField]));
                const graph=compileRebuildGraph({nodes:composedNodes,links,affectedNodeIds:ids,refuseAmbiguousDefault:true});
                if(req.ownLinkNodeId!==undefined){
                    const relay=graph.byNodeId.get(req.ownLinkNodeId);
                    if(roles.get(req.ownLinkNodeId)!=='relay'||relay?.defaultLink?.id!==req.linkId)
                        throw fail('REBUILD_LINK_CHANGED');
                }
                const survivingExits=new Set(graph.nodeIds.filter(id=>graph.byNodeId.get(id).hasExit));
                let extraRelayPaths;
                if(extraRelayDesired||links.some(link=>link.rebuildExit!=null)){
                    if(extraRelayDesired){
                        extraRelayPaths=[];
                        for(const [nodeId,entry] of graph.byNodeId) for(const [index,{path}] of entry.extraInboundRelayExits??[]){
                            const inboundTag=entry.node.xray.extraInbounds[index].inboundTag;
                            extraRelayPaths.push({nodeId,inboundTag,path:path.map(({target})=>({nodeId:target,
                                name:plainName(inventoryNames.get(target))}))});
                        }
                    }
                    if([...graph.byLinkId.values()].some(edge=>edge.portalExit?.path.length>1)){
                        const after=buildTransitChannels(graph).artifacts.map(({id,source,target,mode})=>({id,source,target,mode}));
                        // A multi-hop route over the shared policy does not
                        // require installing a scoped listener/dialer pair.
                        transit={multiHop:true,blocked:after.length>0,after};
                    }
                }
                // Desired channels may be empty precisely because this draft
                // clears the last override. The applied selector is only an
                // admission hint; the serial planner must prove the full image.
                let withdrawal=false;
                if(!retire&&!req.remove&&links.some(link=>link.rebuildAppliedExit?.nodeId!=null&&link.rebuildExit?.nodeId==null)){
                    // A clear of a shared-policy preference is still an ordinary Apply.
                    try {
                        const applied=links.map(link=>({...link,rebuildExit:link.rebuildAppliedExit??null}));
                        withdrawal=buildTransitChannels(compileRebuildGraph({nodes,links:applied,affectedNodeIds:ids})).artifacts.length>0;
                    } catch(error) {
                        // An invalid predecessor cannot arm a planner. Observed
                        // scoped artifacts still veto an ordinary write below.
                        if(typeof error?.code!=='string'||!error.code.startsWith('REBUILD_'))throw error;
                    }
                }
                if(withdrawal)transit??={after:[]};
                if(!req.preview&&!serialEligible&&transit?.blocked&&req.expectedPreview?.length!==128)
                    throw fail('REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE');
                const stockMain=(transit?.blocked||withdrawal)&&serialEligible&&!serial;
                const pathScope=links.some(row=>row.dualStack===true||row.rebuildAppliedPathGroup!==undefined);
                const pathPlanner=pathScope&&require('./rebuildPathCutover');
                const pathCutover=pathPlanner&&pathPlanner.needsCutover(links,anchor);
                const nodeControllerRead=pathPlanner&&nodeSelected&&pathPlanner.pathMaintenanceAnchor(links,req.nodeId);
                const extraRelayScoped=extraRelayDesired||extraRelayApplied||pathCutover;
                const scopedMainRefusal=scopedReadRefusal??(!extraRelayScoped&&!nodeControllerRead ? scopedReason.SCOPE_MISSING
                    : singleton||ids.length<(pathScope?2:3)||ids.length>128||!links.length||links.length>128 ? scopedReason.COMPONENT_SCOPE : undefined);
                const scopedMain=scopedMainRefusal===undefined;
                let admittedProfileSnapshot, linkScopeBinding;
                const stageLinkSnapshot=async(session,observed)=>{
                    const fresh=await Link.find({_id:{$in:links.map(row=>row._id)}},null,fullLinkRead)
                        .read('primary').session(session).lean();
                    await linkSnapshots.stage({nodes,links:fresh,observed,composition:snapshotInput,
                        candidates:compose(snapshotInput),session,appliedPredecessor:admittedProfileSnapshot});
                };
                const linkSnapshotCandidate=linkSnapshots&&scopedMain&&!nodeSelected&&!exactRemoval&&!plan&&
                    !retire&&!req.remove&&!removed.length&&!transit?.blocked&&anchor?.rebuildDesiredEdited===true&&
                    anchor.mode==='reverse'&&roles.get(String(anchor.bridgeNode))==='bridge'&&
                    links.every(row=>!isKcp(row)&&row.tunnelSecurity!=='tls');
                if(linkSnapshotCandidate){
                    const {linkScopeCompositionHints,priorLinkScopeComposition,planShortLinkScope,shortLinkScopeReason}=require('./rebuildShortLinkScope');
                    const linkId = String(anchor._id);
                    let snapshot=await linkSnapshots.read({nodes,links});
                    if(snapshot&&Object.hasOwn(snapshot,'coreIdentities'))await require('./rebuildCoreReattestation')
                        .verifyPublishedCoreSnapshot(snapshot,nodes,verifyLock,Link.db);
                    // Missing sparse evidence only supports the independently
                    // recorded old port. Other edits still use the guarded
                    // live predecessor lane; they cannot seed a snapshot here.
                    if (snapshot === null && req.preview === true && !req.ordinaryObservation && !captureAppliedProfileScope && !plan?.changes.length &&
                        anchor.rebuildApplied?.port != null && anchor.rebuildApplied.port !== anchor.tunnelPort) {
                        // A navigation hint cannot authorize Preview's legacy
                        // insert-only predecessor capture. Leave it untouched.
                        if(advisoryLinkPreview)throw fail('REBUILD_SHORT_LINK_SCOPE_UNPROVED');
                        snapshot = await captureMissingStock({ nodes, links, verify: verifyLock, check: checkCapture,
                            progress: req.progress, priorPortLinkId: linkId, async qualify({ candidate, composition: previous, candidates: before }) {
                                const { links: prepared } = previous;
                                // The only restored input is the old port; the
                                // key material was checked on the real row.
                                const current = { ...previous, links: prepared.map(row => {
                                    if (String(row._id) !== linkId) return row;
                                    const next = { ...row, tunnelPort: anchor.tunnelPort };
                                    if (row._rebuildVless) Object.defineProperty(next, '_rebuildVless', { value: row._rebuildVless });
                                    return next;
                                }) };
                                const after = compose(current);
                                const transition = require('./rebuildPinnedFamily').planPinnedFamily({ composition: current, anchor, links,
                                    preimages: before, candidates: after, pathMode: pathCutover });
                                planShortLinkScope({ nodes, links, linkId, previous, current, before, after, snapshot: candidate, transition });
                            } });
                    }
                    if(snapshot){
                        let changesProfiles=false;
                        try {
                            const {dialerVersions,bridgesWithClientInbound,followRelayStates}=linkScopeCompositionHints(snapshot);
                            const current=await prepareComposition({nodes:composedNodes,links,ids,keyStore,
                                endpointVersions:dialerVersions,appliedBridgeClients:bridgesWithClientInbound,
                                appliedRelayStates:followRelayStates});
                            const previous=priorLinkScopeComposition({snapshot,composition:current,linkId:String(anchor._id)});
                            const before=compose(previous),after=compose(current);
                            changesProfiles=!isDeepStrictEqual(before.map(row=>row.config),after.map(row=>row.config));
                            const transition=require('./rebuildPinnedFamily').planPinnedFamily({composition:current,anchor,links,
                                preimages:before,candidates:after,pathMode:pathCutover});
                            const proved = planShortLinkScope({nodes,links,linkId,previous,current,before,after,snapshot,transition});
                            if (Object.hasOwn(snapshot, 'capturedPredecessor') && snapshot.capturedPredecessor !== true) throw snapshotError();
                            if (snapshot.capturedPredecessor !== true) {
                                shortScope=proved;
                                priorProfiles=new Map(before.map(row=>[`${row.nodeId}:${row.profile}`,row.config]));
                                snapshotInput=current;
                            }
                            // A seed from this edit must not change its
                            // original full-component live read/fingerprint
                            // into a short read that misses peer drift.
                            admittedProfileSnapshot=snapshot;
                            linkScopeBinding=proved.binding;
                        }catch(error){
                            // Keep controller-only maintenance on its existing path.
                            // A profile edit with an unproven snapshot stops before host reads.
                            if(!['REBUILD_SHORT_LINK_SCOPE_UNPROVED','REBUILD_PATH_GROUP_INVALID','REBUILD_PREVIEW_CHANGED'].includes(error?.code))throw error;
                            if(changesProfiles)throw shortLinkScopeReason(error)?error:fail('REBUILD_SHORT_LINK_SCOPE_UNPROVED');
                        }
                    }
                }
                const liveIds=shortScope?.nodeIds??ids;
                const liveCards=shortScope?nodes.filter(node=>liveIds.includes(String(node._id))):nodes;
                states=await installedStates(liveIds,{});
                const liveStates=states;
                if(shortScope&&liveStates.size)throw fail('REBUILD_L2TP_STATE_TRANSITION');
                const liveLinks=shortScope?links.filter(link=>String(link._id)===String(anchor._id)):links;
                const recheckProfileSnapshot=async session=>{
                    if(admittedProfileSnapshot&&!isDeepStrictEqual(await linkSnapshots.read({nodes,links,session}),admittedProfileSnapshot))
                        throw fail('REBUILD_SHORT_LINK_SCOPE_UNPROVED');
                };

                const kcpLinks=links.filter(link=>link.tunnelTransport==='kcp');
                let kcpVersions;
                if(kcpLinks.length){
                    const observe=()=>readKcpAdmission(Node,kcpLinks,nodes,states);
                    kcpVersions=await observe();
                    kcpAdmission=async()=>assertKcpVersionsUnchanged(kcpVersions,
                        await readKcpAdmission(Node,kcpLinks,nodes,await installedStates(ids)));
                }
                if(retire&&!req.preview&&states.has(req.nodeId))throw fail('REBUILD_L2TP_STATE_TRANSITION');
                verifyBinding=await openTransports(liveCards,liveStates,transports,bindings,verifyLock,preflight,
                    captureAppliedProfileScope||stockMain||scopedMain||pathScope&&connect===createTransport||!!idleCard&&!states.size,admission,
                    captureAppliedProfileScope||scopedMain);
                if(shortScope&&bindings.size)throw fail('REBUILD_L2TP_STATE_TRANSITION');
                const accountExitsByRelay=await readRelayAccountExits(L2tpUser,{states:liveStates,bindings,verifyLock});
                accountExits=accountExitsByRelay;
                if(accountExitsByRelay.size)await verifyApply();
                // Read peers before the core helper (which deliberately
                // collapses execution errors and malformed banners together).
                if(retire)for(const id of ids){
                    const main=await preflight(id,()=>readProfile(id,'main'));
                    const bridge=await preflight(id,()=>readProfile(id,'bridge'));
                    baseline.set(id,{main,bridge});
                }
                // `links` is the complete desired component, excluding both
                // the requested removal and any retained deletion tombstones.
                const {coreIdentities,endpointVersions,subscriberVersions}=await observeCompositionCores({ids:liveIds,links:liveLinks,
                    roles,transports,preflight,anchor,appliedVersions:snapshotInput?.dialerVersions});
                if(shortScope&&[...endpointVersions].some(([id,version])=>snapshotInput.dialerVersions.get(id)!==version))
                    throw fail('REBUILD_PREVIEW_CHANGED');
                const composition=snapshotInput??await prepareComposition({nodes:composedNodes,links,ids,states,endpointVersions,keyStore,
                    readBridgeMain:id=>retire?baseline.get(id).main:transports.get(id).read('main')});
                if(linkSnapshotCandidate&&[...states.values()].every(state=>!Object.hasOwn(state,accountMapField)))snapshotInput=composition;
                const {links:preparedLinks,panelTls,usersByNode}=composition;
                prepared=preparedLinks;
                const hasAccountExits=[...accountExitsByRelay.values()].some(rows=>rows.some(row=>row.exit!==null));
                const accountOptions={accountExitsByRelay:hasAccountExits?accountExitsByRelay:{},resolveAccountExit,
                    chainApply:env.C3_REBUILD_CHAIN_APPLY==='1'};
                const ipv6Pairs=needsIpv6?planIpv6Pairs(composition,accountOptions).filter(pair=>!shortScope||
                    pair.check.linkId===String(anchor._id)&&liveIds.includes(pair.check.listenerId)&&liveIds.includes(pair.check.dialerId)):[];
                const addressRefusal=ipv6AddressRefusal(ipv6Pairs);
                if(addressRefusal&&!req.ordinaryObservation)return {ipv6Refusal:addressRefusal,cascadePublication:cascadePlan};
                // This constructor seam supplies an independent read census only.
                // Never borrow the already-held Full Sync path or a custom composer.
                if(typeof selectedMainReader?.observeProfiles==='function'&&compose===composeRebuildProfiles&&
                    alreadyHeld===undefined&&nodeSelected&&!singleton&&!settledRelay&&roles.get(req.nodeId)==='portal'&&
                    !states.size&&!accountExitsByRelay.size)selectedMainComposition=composition;
                if(stockMain&&!req.preview)stockInputs={env,transports,bindings,composition,admittedNodes:nodes,admittedStates:states,verifyApply};
                let candidates,accountNetwork;
                accountPorts=new Map();
                if(hasAccountExits){
                    const result=composeRebuildProfilesWithAccountExits({...composition,...accountOptions});
                    candidates=result.profiles;
                    accountPorts=result.accountPortMapByRelay;
                    accountNetwork=new Map();
                    for(const [id,accountMap] of result.accountPortMapByRelay){
                        const {clientCidr,tproxyPort,fwmark,routeTable,backupId}=states.get(id);
                        const input={network:{clientCidr,tproxyPort,fwmark,routeTable},backupId,accountMap};
                        const direct=renderNetworkCandidate(input), split=renderNetworkCandidate({...input,sidecar:true});
                        accountNetwork.set(id,[direct.accountMapCount,direct.nftSha256,direct.netSha256,split.netSha256]);
                    }
                }else candidates=compose(composition);
                const accountMaps=new Map();
                for(const [id,state] of states){
                    const before=state[accountMapField]??[], after=accountPorts.get(id)??[];
                    if(Object.hasOwn(state,accountMapField)||after.length)accountMaps.set(id,{before,after});
                }
                // Check every account relay before Preview's listener census or
                // any Apply admission, even when no account writer can be armed.
                if(!retire&&!req.remove&&!settledRelay)for(const [id] of accountMaps){
                    const transport=transports.get(id);
                    if(typeof transport?.checkAccountNetwork!=='function')continue;
                    try{accountNetworkProofs.set(id,await readAccountNetwork(transport));}
                    catch(error){
                        if(error?.code===ACCOUNT_EXIT_LAYOUT_LEGACY)throw error;
                        // Unconfirmed is not legacy. Without a proof this relay
                        // cannot acquire account Apply authority.
                    }
                }
                if(settledRelay){
                    const ownMain=candidates.filter(p=>p.nodeId===settledRelay.id&&p.profile==='main');
                    if(ownMain.length!==1||profileSha256(profileBytes(ownMain[0].config))!==settledRelay.appliedMain)
                        throw fail('REBUILD_L2TP_TOPOLOGY_NOT_APPLIED');
                }
                if(retire&&candidates.some(p=>p.profile==='bridge'
                    &&profilePreview(baseline.get(p.nodeId).bridge??emptyBridge,p.config,'main').protectedChanged)){
                    throw fail('REBUILD_CLIENT_CHANGE');
                }
                await verifyTunnelTrust(shortScope?prepared.filter(row=>String(row._id)===String(anchor._id)):prepared,panelTls,transports);
                if((ipv6Pairs.length||shortScope&&needsIpv6)&&!req.ordinaryObservation){
                    const {withoutNodeTelemetry}=require('./rebuildMainPublicationEvidence');
                    const pins=rows=>linkSnapshotBytes({cards:rows.map(withoutNodeTelemetry)
                        .sort((a,b)=>String(a._id).localeCompare(String(b._id)))});
                    const cardPins=pins(nodes);
                    const statePins=roster=>linkSnapshotBytes({states:roster.map(id=>states.get(id)??null),
                        bindings:roster.map(id=>bindings.has(id)?relayBindingIdentity(bindings.get(id)):null),
                        accountExits:roster.map(id=>accountExitsByRelay.get(id)??null)});
                    ipv6Admission={binding:[cardPins,statePins(ids)],
                        ...(retire&&{survivorBinding:[pins(nodes.filter(node=>String(node._id)!==req.nodeId)),
                            statePins(ids.filter(id=>id!==req.nodeId))]}),
                        inspect:preimages=>inspectIpv6Admission({pairs:ipv6Pairs,candidates,preimages,transports,prove:proveIpv6Pair}),
                        async recheck(){
                            const fresh=await readNodes(true);
                            if(!pins(fresh).equals(cardPins))throw fail('REBUILD_PREVIEW_CHANGED');
                            await recheckProfileSnapshot();
                            const current=await installedStates(liveIds,{});
                            if(!isDeepStrictEqual(current,states)||!isDeepStrictEqual(await readRelayAccountExits(L2tpUser,
                                {states:shortScope?liveStates:current,bindings,verifyLock}),accountExitsByRelay))throw fail('REBUILD_L2TP_STATE_TRANSITION');
                        }};
                }
                const mismatched=new Map(nodes.map(n=>[String(n._id),inconsistentKeyTags(n)]));
                const servedKeyMismatches=({nodeId,config})=>mismatched.get(nodeId)
                    .filter(tag=>config.inbounds.some(inbound=>inbound.tag===tag&&inbound.protocol==='vless'));
                // Health and stats jobs update observation timestamps and node
                // counters independently of client configuration. Compare every
                // other field, including card revision, health state, agent/core
                // identity and credentials, in this repeated authority check.
                const sortNodes=rows=>rows.sort((a,b)=>String(a._id).localeCompare(String(b._id)));
                const selectedNodes=rows=>sortNodes(rows.map(({agentLastSeen,updatedAt,onlineUsers,traffic,...node})=>node));
                const admittedClientNodes=selectedNodes(nodes);
                // The membership window deliberately takes the agent offline.
                // Keep all non-telemetry card fields in that comparison, and
                // leave all other Apply lanes on the existing strict check.
                const membershipNodes=rows=>sortNodes(rows.map(require('./rebuildMainPublicationEvidence').withoutNodeTelemetry));
                const admittedMembershipNodes=membershipEligible||scopedMain||exactRemoval||captureAppliedProfileScope?membershipNodes(nodes):undefined;
                checkClientAuthority=async(majority,{membershipWindow=false,session}={})=>{
                    const fresh=await readNodes(majority,session);
                    if(!isDeepStrictEqual(membershipWindow?membershipNodes(fresh):selectedNodes(fresh),
                        membershipWindow?admittedMembershipNodes:admittedClientNodes))throw fail('REBUILD_PREVIEW_CHANGED');
                    await recheckProfileSnapshot(session);
                    const current=await installedStates(liveIds,{session});
                    if(!isDeepStrictEqual(current,states)||!isDeepStrictEqual(await readRelayAccountExits(L2tpUser,
                        {states:shortScope?liveStates:current,bindings,verifyLock}),accountExitsByRelay))throw fail('REBUILD_L2TP_STATE_TRANSITION');
                    for(const node of nodes){
                        const users=(await sync._getUsersForNode(node)).filter(u=>u.xrayUuid);
                        const credentials=rows=>rows.map(u=>[u.userId,u.xrayUuid]).sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)));
                        if(!isDeepStrictEqual(credentials(users),credentials(usersByNode.get(String(node._id)))))throw fail('REBUILD_PREVIEW_CHANGED');
                    }
                };
                if(idleCard&&!states.size&&!bindings.size)observeIdleRelayPreparation=async(id,{before,after})=>{
                    const transport=transports.get(id);
                    const normalizeMain=!isDeepStrictEqual(before,after);
                    if(id!==String(idleCard._id)||normalizeMain&&
                        !idleRelayMainNormalization(idleCard,usersByNode.get(id),panelTls,before,after))return null;
                    await verifyApply();
                    // A stale or not_installed row is outside this lane too.
                    const stored=await State.findOne({node:id}).select('_id').read('primary').readConcern('majority').lean();
                    if(stored||captureRelayEffect(env,relayGrantStore,await readRelayAuthority(env,relayGrantStore),id,idleCard,{optional:true}))return null;
                    const {observeMainPreimage,observeSelectedProfilePins}=require('./rebuildOrdinaryLifecycle');
                    const pin=await observeMainPreimage(transport);
                    if(!isDeepStrictEqual(await transport.readExact('main',pin.sha256),before))return null;
                    try {
                        await observeSelectedProfilePins(transport,['main','bridge']);
                        return null; // BRIDGE is present.
                    } catch(error) {
                        if(error.code!=='REBUILD_MAIN_AUTHORITY_UNPROVED'||error.detail!=='STEP:profile-pins-bridge-missing')throw error;
                    }
                    if(!await idleRelayBridgeInactive(transport)||!isDeepStrictEqual(await observeMainPreimage(transport),pin))return null;
                    await checkClientAuthority(true);
                    await verifyApply();
                    return {mainSha256:pin.sha256,mainGeneration:pin.generation,normalizeMain};
                };
                const clientAuthority=[...states.values()].every(state=>hasDirectLifecycle(state)&&state.routeGroup==null&&
                    state.routingMode==='follow-relay'&&state.routingVersion===1) && (!singleton||states.size===1)
                    ? ids.map(id=>[id,states.get(id)??null,bindings.get(id)?.generation??null,bindings.get(id)?.binding??null]) : false;
                if (captureAppliedProfileScope) {
                    // A stock exit-only bridge has no subscriber inbound. The
                    // candidate must still match its independently read bytes.
                    if (accountMaps.size || accountExitsByRelay.size ||
                        candidates.some(p=>p.profile==='main'&&servedKeyMismatches(p).length))
                        throw fail('REBUILD_SHORT_LINK_SCOPE_UNPROVED');
                    captureSnapshot = async check => {
                        await captureScope({ nodes, links, composition, candidates, transports, verify: verifyApply,
                            progress: req.progress, check, verifySession: verifyLock,
                            beforeStage: session => checkClientAuthority(true, { membershipWindow: true, session }) });
                        return { status: 'prepared' };
                    };
                }
                if(!scopedMain)scopedInputRefusal=scopedMainRefusal;
                else if(accountExitsByRelay.size)scopedInputRefusal=scopedReason.ACCOUNT_EXITS;
                else if(accountMaps.size)scopedInputRefusal=scopedReason.ACCOUNT_MAPS;
                else if(clientAuthority===false)scopedInputRefusal=scopedReason.CLIENT_AUTHORITY;
                else if(!Link.db||Link.db!==Node.db||Link.db!==State.db)scopedInputRefusal=scopedReason.DATABASE;
                else if(!prepared.every((row,i)=>!Object.hasOwn(row,'_rebuildVless')||Object.hasOwn(links[i],keyEnvelopeField)))
                    scopedInputRefusal=scopedReason.LINK_KEYS;
                else scopedInputs={composition,coreIdentities,liveCards,liveLinks,liveIds,
                    ...(snapshotInput&&{stageLinkSnapshot})};
                if(transit?.blocked||withdrawal){
                    const keysSettled=prepared.every((link,i)=>!Object.hasOwn(link,'_rebuildVless')||Object.hasOwn(links[i],keyEnvelopeField));
                    transit.serial=serialEligible&&keysSettled;
                    if(!retire&&!req.remove)transit.planRestarts=before=>{
                        try {
                            return planSerialScopedTransition({before,after:candidates,composition,appliedLinks:links,allowMainRestart:true});
                        } catch(error) {
                            // This describes a plan, not live/boot attestation. Unsupported
                            // transitions must not invent a schedule or weaken the refusal.
                            if(error.code==='REBUILD_SCOPE_STAGE_UNPROVED')return [];
                            throw error;
                        }
                    };
                }
                let extraClientRoster, extraNamingChanges, publicationAuthority=clientAuthority;
                const card=nodeSelected&&nodes.find(n=>String(n._id)===req.nodeId);
                let relayMembership;
                if(card&&membershipEligible&&scopedMode(env)&&extraRelayDesired){
                    const appliedTags=new Set(appliedExtraRows(card).map(row=>row.tag));
                    const additions=(card.xray?.extraInbounds??[]).filter(row=>!appliedTags.has(row.inboundTag));
                    if(additions.length===1&&additions[0].relayExitNodeId!=null)
                        relayMembership=planSharedRelayMembership(graph,req.nodeId,additions[0].inboundTag);
                }
                // Account for every applied extra-exit pin, permitting only
                // the selected portal's separately proved draft-to-applied delta.
                const mayPreserveScopedMembership=membershipEligible&&scopedMode(env)&&(!extraRelayScoped||
                    nodes.every(node=>(node===card&&!!relayMembership)||matchesConfirmedRelayExitPins(graph,String(node._id),node[extraRelayPinField])));
                if((ordinaryEligible||membershipEligible)&&card?.cascadeRole==='portal'&&!singleton&&ordinaryRelayPeers(req.nodeId,states,bindings,roles)&&
                    !accountExitsByRelay.size&&!kcpLinks.length&&(!transit?.blocked||mayPreserveScopedMembership)&&!withdrawal&&
                    (req.preview===true||ordinaryConfirmed||membershipConfirmed)&&typeof retainApply==='function'&&
                    Link.db&&Link.db===Node.db&&Link.db===State.db&&
                    prepared.every((link,i)=>!Object.hasOwn(link,'_rebuildVless')||Object.hasOwn(links[i],keyEnvelopeField))){
                    ordinaryMainComposition={composition,card,coreIdentities};
                }
                const changedRows=(rows,main)=>rows.filter(row=>{
                    const next=main?.inbounds?.find(i=>i.tag===row.tag&&i.protocol==='vless');
                    return next&&managedInboundSha256(next)!==row.inboundSha256;
                });
                // The ordinary client exception may cover several nodes. A
                // link or another node's Apply cannot change an already
                // published listener without updating its scoped receipt.
                if(nodes.some(peer=>peer!==card&&changedRows(appliedExtraRows(peer),
                    candidates.find(p=>p.nodeId===String(peer._id)&&p.profile==='main')?.config).length))publicationAuthority=false;
                if(card&&['portal','standalone'].includes(card.cascadeRole)){
                    clientPublicationCard=card;
                    clientPublicationMain=candidates.find(p=>p.nodeId===req.nodeId&&p.profile==='main')?.config;
                    const extras=appliedExtraRows(card);
                    extraClientRoster={nodeId:req.nodeId,primaryTag:card.xray?.inboundTag||'vless-in',ip:card.ip,
                        endpoint:extraEndpointForCard(card),
                        desired:Array.isArray(card.xray?.extraInbounds)?card.xray.extraInbounds:[],
                        applied:extras.length?{v:1,ip:card.ip,extras}:undefined};
                    extraNamingChanges=describeExtraNaming(extras,extraClientRoster.desired);
                    if(subscriberPortal(card)){
                        observedSubscriberVersion=subscriberVersions.get(req.nodeId);
                        extraEditPreimage=await readProfile(req.nodeId,'main');
                        subscriberFingerprints=planSubscriberFingerprints(card,extraEditPreimage,clientPublicationMain,observedSubscriberVersion);
                    }
                    const changed=changedRows(extras,clientPublicationMain);
                    const edited=changed.map(row=>row.tag);
                    const named=extraNamingChanges.map(row=>row.tag).filter(tag=>!edited.includes(tag));
                    const fingerprints=subscriberFingerprints?.applied.filter(row=>subscriberFingerprints.edited.includes(row.tag))??[];
                    if(publicationAuthority!==false&&(edited.length||named.length||subscriberFingerprints?.applied.length)){
                        extraEditPreimage??=await readProfile(req.nodeId,'main');
                        const proven=extras.filter(row=>edited.includes(row.tag)||named.includes(row.tag)||fingerprints.some(edit=>edit.tag===row.tag)).every(row=>{
                            const old=extraEditPreimage?.inbounds?.filter(i=>i.tag===row.tag&&i.protocol==='vless');
                            return old?.length===1&&matchesExtraReceipt(row,old[0]);
                        });
                        editedExtraPublication=proven&&prepareExtraPublication(card,clientPublicationMain,
                            {nodeId:req.nodeId,added:[],removed:[],edited,named,fingerprints});
                        if(editedExtraPublication&&subscriberFingerprints?.applied.length){
                            const update=subscriberFingerprintUpdate(card,subscriberFingerprints);
                            editedExtraPublication.update={
                                $set:{...editedExtraPublication.update?.$set,...update.$set},
                                ...(update.$unset&&{$unset:update.$unset}),
                            };
                        }
                        publicationAuthority=editedExtraPublication
                            ? {clientAuthority,extraEdit:{before:extraClientRoster.applied,after:editedExtraPublication.update}} : false;
                    }
                }
                if(exactRemoval)removalComposition={composition,accountMaps};
                return {coreIdentities,kcpVersions,transit,extraRelayScoped,extraRelayPaths,scopedInputRefusal,survivingExits,ipv6Admission,
                    cascadePublication:cascadePlan,
                    ...(exactRemoval&&{removal:removalProjection}),
                    accountNetwork,accountMaps,clientAuthority:publicationAuthority,extraClientRoster,extraNamingChanges,subscriberFingerprints,
                    ...(linkScopeBinding&&{shortLinkScope:linkScopeBinding}),
                    ...(ordinaryMainComposition&&{ordinaryMain:true,lifecycleCard:card,...(membershipEligible&&{ordinaryMembership:true,mayPreserveScopedMembership,relayMembership})}),candidates:candidates.map(p=>{
                    if(p.profile!=='main')return p;
                    const tags=servedKeyMismatches(p);
                    return tags.length?{...p,publishedKeyMismatchTags:tags}:p;
                })};
            },
            async inspectRemovalMembership(input){
                const {composition,accountMaps}=removalComposition??{};
                const nodeId=input.memberships[0]?.nodeId;
                if(!exactRemoval||!composition||!stockSerialAvailable||compose!==composeRebuildProfiles||
                    connectBoundRelay!==createBoundRelayTransport||accountExits.size||accountMaps.size||
                    typeof retainApply!=='function'||Link.db!==State.db||input.links.some(isKcp)||
                    !ordinaryRelayPeers(nodeId,states,bindings,roles))return;
                const held=input.nodes.map(nodeLockVerifier);
                const verifyOwner=async()=>{
                    const owned=()=>held.every(check=>check())&&(req.preview||cutoverOwner(retainApply)?.nonStale===true);
                    if(!owned())throw fail('REBUILD_LOCK_LOST');
                    await verifyLock();
                    if(!owned())throw fail('REBUILD_LOCK_LOST');
                    return true;
                };
                const verify=async()=>{
                    await verifyOwner();
                    await verifyApply();
                    // The coordinator's full snapshot check is joined by
                    // activate(). Its consent state isn't initialized here.
                    await removalProjection.recheck();
                    await checkClientAuthority(true,{membershipWindow:true});
                    await assertNoRelayAccountIntent();
                    return verifyOwner();
                };
                try {
                    const {mainCardIdentity,mainCardBinding}=require('./rebuildMainAuthority');
                    for(const card of removalCards){
                        if(bindings.has(String(card._id)))continue;
                        const {machineId,sshHostKeySha256}=mainCardIdentity(card);
                        if(!machineId||!sshHostKeySha256)return;
                    }
                    await verify();
                    // Independent read-only sessions stay available through peer
                    // activation and acknowledged transaction readback.
                    const freshBindings=new Map();
                    await openTransports(removalCards,states,ordinaryTransports,freshBindings,verifyLock,preflight,true);
                    if(freshBindings.size!==bindings.size||[...bindings].some(([id,grant])=>!freshBindings.has(id)||
                        !isDeepStrictEqual(relayBindingIdentity(grant),relayBindingIdentity(freshBindings.get(id)))))return;
                    const coreInput={ids:input.nodes,links:input.links,roles,preflight};
                    const {coreIdentities,endpointVersions}=await observeCompositionCores({...coreInput,transports});
                    const withdrawn=await prepareLinks(keyStore,input.removed,{env,privateInventory:true});
                    const preparedById=new Map([...prepared,...withdrawn].map(link=>[String(link._id),link]));
                    const linked=input.links.map(link=>preparedById.get(String(link._id)));
                    if(linked.some(link=>!link)||linked.length!==preparedById.size)return;
                    for(const [id,version] of composition.dialerVersions)if(endpointVersions.get(id)!==version)return;
                    const linkedCandidates=composeRebuildProfiles({...composition,nodes:removalCards,links:linked,
                        dialerVersions:endpointVersions});
                    const verifyTrust=async()=>{
                        const currentTls=panelTLS();
                        if(!isDeepStrictEqual(currentTls,composition.panelTls))throw fail('REBUILD_PREVIEW_CHANGED');
                        for(const reader of ordinaryTransports.values())if(await reader.verifyMainConnection()!==true)
                            throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                        const observed=await observeCompositionCores({...coreInput,transports:ordinaryTransports});
                        if(!isDeepStrictEqual(coreIdentities,observed.coreIdentities))throw fail('REBUILD_PREVIEW_CHANGED');
                        await verifyTunnelTrust(linked,currentTls,ordinaryTransports);
                        await verifyOwner();
                        return true;
                    };
                    const authority=scopedDigest(linkSnapshotBytes({cores:[...coreIdentities],
                        hosts:input.nodes.map(id=>[id,mainCardBinding(removalCards.find(card=>String(card._id)===id)),
                            freshBindings.has(id)?relayBindingIdentity(freshBindings.get(id)):null])}));
                    const {prepareRemovalMembership}=require('./rebuildRemovalMembership');
                    return await prepareRemovalMembership({...input,removal:removalProjection,nodes:removalCards,linkedCandidates,transports,
                        readers:ordinaryTransports,Node,Link,verify,retain:retainApply,env,bindings,states,roles,req,sync,
                        authority,verifyOwner,verifyTrust,readAgentOptions:readMembershipAgentOptions});
                }catch{return undefined;}
            },
            checkRemoval:()=>removalProjection.recheck(),
            removalPeersAttempted:()=>removalAttempted,
            async activateRemoval({publishPeers,finish}){
                if(!exactRemoval||typeof retainApply!=='function')throw fail('REBUILD_LOCK_LOST');
                await publishPeers();
                await finish();
                return {status:'applied'};
            },
            async inspectOrdinaryScoped({nodes,links,preimages,candidates,anchor,linkVersion,checkSnapshot,naming,controllerMaintenance}){
                if(!scopedInputs)return scopedInputRefusal??scopedReason.INSPECTION;
                if(!anchor)return scopedReason.ANCHOR;
                const {composition,coreIdentities,liveCards,liveLinks,liveIds,stageLinkSnapshot}=scopedInputs;
                const root=env.ENCRYPTION_KEY, owns=nodes.map(nodeLockVerifier);
                const held=()=>scopedMode(env)&&root===env.ENCRYPTION_KEY&&owns.every(check=>check());
                const verifyOwner=async()=>{
                    if(!held())throw fail('REBUILD_LOCK_LOST');
                    await verifyLock();
                    if(!held())throw fail('REBUILD_LOCK_LOST');
                };
                const verifyHostAuthority=async()=>{
                    await verifyOwner();
                    await verifyApply();
                    const effectStore=(!shortScope&&states.size)||liveCards.some(node=>node.cascadeRole==='relay')?relayGrantStore:undefined;
                    const snapshot=await readRelayAuthority(env,effectStore);
                    // Reprove absence as well as the grants that were captured.
                    for(const node of liveCards){
                        const id=String(node._id);
                        const current=captureRelayEffect(env,effectStore,snapshot,id,node,{optional:!states.has(id)});
                        const original=bindings.get(id);
                        if(!!current!==!!original||current&&!isDeepStrictEqual(relayBindingIdentity(current),relayBindingIdentity(original)))
                            throw fail('REBUILD_PREVIEW_CHANGED');
                        if(await verifyScopedConnection(transports.get(id),id)!==true)throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                    }
                    await verifyOwner();
                    return true;
                };
                const verify=async({session}={})=>{
                    await verifyOwner();
                    if(!session)await checkSnapshot(); // business joins its exact link census to the original session
                    else await kcpAdmission?.();
                    await assertNoRelayAccountIntent();
                    await checkClientAuthority(true,{membershipWindow:true,session});
                    return verifyHostAuthority();
                };
                let observation=scopedReason.PREDECESSOR;
                try {
                    const pathMode=links.some(row=>row.dualStack===true||row.rebuildAppliedPathGroup!==undefined)&&
                        require('./rebuildPathCutover').needsCutover(links,anchor);
                    const selection=!shortScope&&!pathMode&&ordinarySelectorPredecessors(composition,preimages,candidates,nodeSelected?req.nodeId:undefined);
                    if(!selection){
                        if(naming)return observation;
                        if(nodeSelected ? !controllerMaintenance||!pathMode||String(anchor.portalNode)!==req.nodeId
                            : !req.linkId||String(anchor._id)!==req.linkId)return observation;
                        return await require('./rebuildPinnedFamily').inspectPinnedFamily({
                            composition,anchor,links,candidates,preimages,Node,Link,transports,linkVersion,coreIdentities,pathMode,controllerMaintenance,
                            verify,verifyOwner,checkSnapshot,retain:retainApply,preview:req.preview===true,
                            shortScope,stageSnapshot:stageLinkSnapshot,
                            canInspectPinnedScope({familyRestarts,checks,path,listener,linkEdit}){
                                if(shortScope)return !bindings.size&&liveIds.every(id=>!states.has(id));
                                if(!states.size&&!bindings.size)return true;
                                if(nodeSelected)return false;
                                const activity=new Set([...familyRestarts,...checks].map(row=>row.nodeId));
                                activity.add(listener);
                                if(path)for(const id of new Set([...path.prior.keys(),...path.desired.keys()])){
                                    if(!linkEdit||!isDeepStrictEqual(path.prior.get(id),path.desired.get(id)))activity.add(id);
                                }
                                return [...activity].every(id=>ordinaryRelayPeers(id,states,bindings,roles));
                            },
                            async recheckCores(){
                                const fresh=await observeCompositionCores({ids:liveIds,links:liveLinks,roles,transports,anchor,
                                    appliedVersions:shortScope?composition.dialerVersions:undefined});
                                if(!isDeepStrictEqual(coreIdentities,fresh.coreIdentities)||!isDeepStrictEqual(panelTLS(),composition.panelTls))
                                    throw fail('REBUILD_PREVIEW_CHANGED');
                                await verifyTunnelTrust(shortScope?composition.links.filter(row=>String(row._id)===String(anchor._id)):composition.links,
                                    composition.panelTls,transports);
                            },
                            async invalidate(){
                                await cache.invalidateAllSubscriptions();
                                require('./cascadeService')._invalidateTopologyCache();
                            },
                        });
                    }
                    observation=scopedReason.RELAY_PEERS;
                    if(!ordinaryRelayPeers(selection.portalId,states,bindings,roles))return observation;
                    const {portalId,inboundTag,prior}=selection;
                    if(naming?.length&&(!nodeSelected||naming.length!==1||naming[0].tag!==inboundTag))return scopedReason.PROTECTED_CLIENTS;
                    observation=scopedReason.BUSINESS_READINESS;
                    const {observeProfilePins}=require('./rebuildOrdinaryLifecycle');
                    const {mainCardIdentity,mainCardBinding}=require('./rebuildMainAuthority');
                    const {deriveOrdinaryScopedStageImages}=require('./rebuildOrdinaryScopedStageImages');
                    const {planOrdinaryScopedActivation,withOrdinaryScopedProgress}=require('./rebuildOrdinaryScopedApply');
                    const { planOrdinaryScopedPathObservations, createOrdinaryScopedPathObserver }=require('./rebuildOrdinaryScopedPathProof');
                    const { prepareOrdinaryScopedBusiness,inspectOrdinaryScopedBusiness }=require('./rebuildOrdinaryScopedBusiness');
                    if(typeof prepareOrdinaryScopedBusiness!=='function'||typeof inspectOrdinaryScopedBusiness!=='function')return observation;
                    observation=scopedReason.AUTHORITY_OBSERVATION;
                    await verify();
                    const unpinned=composition.nodes.filter(node=>{
                        if(bindings.has(String(node._id)))return false;
                        const {machineId,sshHostKeySha256}=mainCardIdentity(node);
                        return !machineId||!sshHostKeySha256;
                    });
                    if(unpinned.some(node=>String(node._id)===portalId))return portalIdentityRequired;
                    if(unpinned.length)return peerIdentityRequired;
                    const readNodes=createOrdinaryScopedReadBatch(composition.nodes,transports,bindings);
                    const ids=composition.nodes.map(node=>String(node._id));
                    const refusals=new WeakMap();
                    const readRefusal=reason=>{
                        const error=fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                        refusals.set(error,reason);
                        return error;
                    };
                    try {
                        await readNodes(ids,async nodeId=>{
                            const reply=await measure('python-probe',nodeId,()=>transports.get(nodeId).observeMain(pythonStdlibProbe),
                                {success:reply=>reply?.code===0&&reply.stdout===''&&reply.stderr===''});
                            if([1,127].includes(reply?.code)&&reply.stdout==='')
                                throw readRefusal({code:pythonStdlibMissing,detail:{code:pythonStdlibMissing,nodeId}});
                            if(reply?.code!==0||reply.stdout!==''||reply.stderr!=='')throw readRefusal(observation);
                        });
                    }catch(error){return refusals.get(error)??observation;}
                    const peers=new Map(), roster=[], before=[], current=[];
                    const readDirectAuthority=async(id,transport)=>{
                        if(transport!==transports.get(id))throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                        if(!states.has(id))return null; // `verify` separately rechecks absence.
                        const pin=await transport.readOrdinaryScopedDirectAuthority();
                        if(typeof pin!=='string'||!/^[a-f0-9]{64}(?![\s\S])/.test(pin))throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                        return pin;
                    };
                    let opening;
                    try {
                        opening=await readNodes(ids,async id=>{
                            const transport=transports.get(id);
                            let reason=scopedReason.DIRECT_AUTHORITY;
                            try {
                                const direct=await readDirectAuthority(id,transport);
                                reason=scopedReason.PROFILE_PINS;
                                const pins=await observeProfilePins(transport), profiles=[];
                                reason=scopedReason.PROFILE_PREIMAGE;
                                for(const [i,profile] of ['main','bridge'].entries()){
                                    const [sha256,generation]=pins[i];
                                    const sample=async()=>{
                                        const bytes=await transport.readOrdinaryScopedProfile(profile,sha256);
                                        if(!Buffer.isBuffer(bytes)||!bytes.length||bytes.length>(8<<20)||scopedDigest(bytes)!==sha256||
                                            !isDeepStrictEqual(JSON.parse(bytes.toString('utf8')),preimages.find(row=>row.nodeId===id&&row.profile===profile)?.config))
                                            throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                                        return bytes;
                                    };
                                    const bytes=await (profile==='main'?readMainForDrift(id,sample):sample());
                                    profiles.push({pin:{nodeId:id,profile,sha256,generation:generation.join(':')},bytes});
                                }
                                reason=scopedReason.PROFILE_GENERATION;
                                if(!isDeepStrictEqual(await observeProfilePins(transport),pins))throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                                return {id,transport,direct,profiles};
                            }catch{throw readRefusal(reason);}
                        });
                    }catch(error){return refusals.get(error)??observation;}
                    for(const {id,transport,direct,profiles} of opening){
                        peers.set(id,{transport,direct});
                        roster.push({id,role:roles.get(id),...(direct&&{direct})});
                        for(const {pin,bytes} of profiles){
                            before.push(pin);
                            current.push({...pin,bytes});
                        }
                    }
                    observation=scopedReason.STAGE_IMAGES;
                    const target=candidates.map(({nodeId,profile,config})=>({nodeId,profile,bytes:Buffer.from(profileBytes(config))}));
                    const admissionSha256=scopedDigest(linkSnapshotBytes({linkVersion,anchor:String(anchor._id),portalId,inboundTag,
                        cards:composition.nodes.map(node=>[String(node._id),mainCardBinding(node)]).sort(),
                        authority:roster.map(({id})=>[id,states.get(id)??null,bindings.has(id)?relayBindingIdentity(bindings.get(id)):null]),
                        cores:[...coreIdentities]}));
                    const qualified=measure('stage-images',portalId,()=>prior.flatMap(previousExtras=>{
                        const stageInput={portalId,inboundTag,previousExtras,admissionSha256,composition,links,nodes:roster,before,current,target};
                        const images=deriveOrdinaryScopedStageImages(stageInput), plan=images&&planOrdinaryScopedActivation(images.plannerInput);
                        return plan?[{stageInput,images,plan}]:[];
                    }),{success:rows=>rows.length===1});
                    if(qualified.length!==1)return observation;
                    const [{stageInput,images,plan}]=qualified;
                    const timeout=30*60*1000;
                    observation=scopedReason.NATIVE_READINESS;
                    // The HMAC authenticates this selector's Preview ID. The
                    // coordinator still compares the complete freshly derived ID
                    // and any client consent before entering activate().
                    const previewAdmissionRouteSha256=scopedConfirmed?scopedPreviewRoutes.get(req.expectedPreview):undefined;
                    if(previewAdmissionRouteSha256!==undefined)scopedPreviewRoutes.delete(req.expectedPreview);
                    const native=await measure('native-readiness',portalId,()=>prepareOrdinaryScopedNative({images,plan,composition,links,portalId,inboundTag,peers,transports,
                        states,bindings,sync,verify,verifyOwner,timeout,readDirectAuthority,readNodes,previewAdmissionRouteSha256}),{success:Boolean});
                    if(!native||typeof native.binding!=='string'||!/^[a-f0-9]{64}(?![\s\S])/.test(native.binding)||
                        !(native.bootstraps instanceof Map)||
                        !['readHost','testMain','verifyReconciled','verifyOpening','verifyPreviewOpening'].every(method=>typeof native[method]==='function'))
                        return {code:observation,detail:projectNativeDetail({code:'NATIVE_RESULT',nodeId:portalId})};
                    observation=scopedReason.PATH_READINESS;
                    const previewPath=planOrdinaryScopedPathObservations(images.plannerInput,native.addresses);
                    if(previewPath.planDigest!==plan.planDigest)return observation;
                    observation=scopedReason.WINDOW_READINESS;
                    const touched=new Set(plan.steps.map(step=>step.nodeId));
                    if(native.bootstraps.size!==touched.size||[...touched].some(id=>!native.bootstraps.has(id)||
                        typeof transports.get(id)?.openOrdinaryScopedMainWindow!=='function'))return observation;
                    for(const id of touched)peers.get(id).bootstrap=native.bootstraps.get(id);
                    const verifyBusinessPath=business=>{
                        const path=planOrdinaryScopedPathObservations(business.plannerInput,native.addresses);
                        const phases=['prepared','cutover','final','restored'];
                        if(path.planDigest!==business.plan.planDigest||!isDeepStrictEqual(business.plan.steps,plan.steps)||
                            phases.some(phase=>!isDeepStrictEqual(path[phase],previewPath[phase])))
                            throw fail('REBUILD_PREVIEW_CHANGED');
                        return path;
                    };
                    let previewRouteSha256;
                    if(req.preview===true){
                        observation=scopedReason.BUSINESS_READINESS;
                        require('./rebuildMainStorage').inspectRebuildMainStorage();
                        const business=await inspectOrdinaryScopedBusiness({Node,Link,stageInput,verify:verifyOwner,verifyScope:verify});
                        observation=scopedReason.PATH_READINESS;
                        const businessPath=verifyBusinessPath(business);
                        observation=scopedReason.NATIVE_READINESS;
                        req.progress?.advance?.('traffic');
                        previewRouteSha256=await measure('native-readiness',portalId,()=>native.verifyPreviewOpening(businessPath));
                    }
                    observation=scopedReason.AUTHORITY_OBSERVATION;
                    await verify();
                    const binding=scopedDigest(JSON.stringify(['ordinary-scoped-mounted-v1',previewPath,native.binding]));
                    if(typeof previewRouteSha256==='string'&&/^[a-f0-9]{64}(?![\s\S])$/.test(previewRouteSha256))
                        completedPreviewRoute={sha256:previewRouteSha256,naming:!!naming};
                    return {binding,steps:plan.steps,async activate(input,owner){
                        if(owner!==verifyApply||!scopedConfirmed||cutoverOwner(retainApply)?.nonStale!==true||input.removed.length||input.retirement)
                            throw fail('REBUILD_LOCK_LOST');
                        let business,path,observer,journal,artifacts;
                        let step='SCOPE:AUTHORITY';
                        try {
                            await verify();
                            step='BUSINESS';
                            const {PATHS,initializeRebuildMainStorage}=require('./rebuildMainStorage');
                            initializeRebuildMainStorage();
                            journal=require('./rebuildTransitCutoverJournal').createFileCutoverJournal({directory:PATHS.journal});
                            artifacts=require('./rebuildTransitCutoverArtifacts').createCutoverArtifactStore({directory:PATHS.artifacts,
                                key:Buffer.from(hkdfSync('sha256',root,'celerity/rebuild/main/v1','artifacts',32))});
                            business=await prepareOrdinaryScopedBusiness({Node,Link,stageInput,verify:verifyOwner,retain:retainApply,
                                verifyScope:verify,async invalidate(){
                                    await cache.invalidateNodes();
                                    await cache.invalidateAllSubscriptions();
                                    require('./cascadeService')._invalidateTopologyCache();
                                    }});
                                    // The business helper joins raw Mongo admission to the composer proof.
                            step='PREVIEW_CHANGED';
                            path=verifyBusinessPath(business);
                            step='PATH_PLAN';
                            observer=createOrdinaryScopedPathObserver({plan:path,deadline:performance.now()+timeout,
                                verify:()=>verify(),readHost:request=>native.readHost(request),testMain:request=>native.testMain(request)});
                        } catch(error) {
                            // Hand back only while the owning Apply is still verified.
                            await verify();
                            return activationNotDispatched(scopeFailureDetail(error)??{code:step});
                        }
                        const verifyCommitConnections=()=>held()&&[...transports.values()].every(transport=>
                            typeof transport.mainConnectionIssue==='function'&&transport.mainConnectionIssue()===undefined);
                        const outcome=await withOrdinaryScopedProgress(req.progress,id=>inventoryNames.get(id),()=>
                            business.run({journal,artifacts,peers,timeout,readDirectAuthority,readNodes,
                            scopedOperationId:req.scopedOperationId,
                            openGuardedWindow(id,transport,options){
                                if(transport!==peers.get(id)?.transport||!touched.has(id))throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                                return transport.openOrdinaryScopedMainWindow(options);
                            },verifyReconciled:(...args)=>native.verifyReconciled(...args),
                            verifyOpening:identity=>native.verifyOpening(path,identity),
                            async proveRoute(phase,identity,pins){
                                const {hosts,...route}=await observer.observePath(phase,identity,pins);
                                return Buffer.from(JSON.stringify({...route,hosts:hosts.map(host=>[host.nodeId,scopedDigest(JSON.stringify(host))])}));
                            },verifyCommitConnections,
                            async verifyRelease(){
                                await verifyHostAuthority();
                                for(const [id,{transport,direct}] of peers)
                                    if(await readDirectAuthority(id,transport)!==direct)return false;
                                return verifyCommitConnections();
                            }}));
                        if(!['applied','refused','rolled-back','not-dispatched'].includes(outcome?.status)||outcome.retryAllowed!==false){
                            retainApply();
                            throw fail('REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN');
                        }
                        scopedOutcomes.add(outcome);
                        return outcome;
                    }};
                }catch(error){
                    if(observation===scopedReason.NATIVE_READINESS){
                        const opening=scopeFailureDetail(error);
                        if(opening)return {code:scopedReason.WINDOW_READINESS,detail:opening};
                        const detail=nativeDetailForError(error);
                        if(detail)return {code:observation,detail};
                    }
                    return observation;
                }
            },
            async inspectOrdinaryLifecycle({nodes,links,preimages,candidates,lifecycle,anchor,singleton,checkSnapshot}){
                if(!ordinaryMainComposition||ordinaryMainAdmission||ordinaryTransports.size||singleton||!anchor||!lifecycle?.change)return;
                const {composition,card,coreIdentities}=ordinaryMainComposition;
                const {change,binding:cardBinding}=lifecycle, id=req.nodeId;
                if(lifecycle.relayMembership&&!req.preview&&!req.membershipRecovery)return;
                const anchorId=String(anchor._id);
                const anchorFor=rows=>rows.filter(row=>row.active===true&&!row.rebuildDelete)
                    .map(row=>String(row._id)).sort((a,b)=>a.localeCompare(b))[0];
                if(change.nodeId!==id||typeof cardBinding!=='string'||!/^[a-f0-9]{64}(?![\s\S])/.test(cardBinding)||
                    !links.length||links.length>128||nodes.length<2||nodes.length>128||
                    !/^[a-f0-9]{24}(?![\s\S])/.test(anchorId)||anchorFor(links)!==anchorId||
                    links.some(row=>row.active!==true||row.rebuildDelete||row.lifecycle||isKcp(row)))return;
                const held=nodes.map(nodeLockVerifier), root=env.ENCRYPTION_KEY;
                const owned=()=>env.C3_REBUILD_CHAIN_APPLY===(membershipEligible?undefined:'1')&&
                    (!lifecycle.preservesScoped||scopedMode(env))&&
                    env.ENCRYPTION_KEY===root&&held.every(check=>check());
                const verifyOwner=async()=>{
                    if(!owned())throw fail('REBUILD_LOCK_LOST');
                    await verifyLock();
                    if(!owned())throw fail('REBUILD_LOCK_LOST');
                };
                const verify=async()=>{
                    if(!owned())throw fail('REBUILD_LOCK_LOST');
                    await verifyApply();
                    if(await checkSnapshot()===false)throw fail('REBUILD_PREVIEW_CHANGED');
                    await checkClientAuthority(true,{membershipWindow:membershipEligible});
                    if(lifecycle.relayMembership)await checkLinksSettled(links);
                    await verifyApply();
                    if(!owned())throw fail('REBUILD_LOCK_LOST');
                };
                try {
                    const {observeMain,mainCardIdentity,mainCardBinding,deriveRoutes}=require('./rebuildMainAuthority');
                    const {agentConfigSuccessor,observeProfilePins,digest}=require('./rebuildOrdinaryLifecycle');
                    await verify();
                    const freshBindings=new Map();
                    await openTransports(composition.nodes,states,ordinaryTransports,freshBindings,verifyLock,preflight,true,admission);
                    if(!ordinaryRelayPeers(id,states,freshBindings,roles)||[...bindings].some(([peer,grant])=>
                        !isDeepStrictEqual(relayBindingIdentity(grant),relayBindingIdentity(freshBindings.get(peer)))))return;
                    const transport=ordinaryTransports.get(id), before=preimages.find(row=>row.nodeId===id&&row.profile==='main')?.config,
                        after=candidates.find(row=>row.nodeId===id&&row.profile==='main')?.config;
                    if(!before||!after||!transport)return;
                    const writer=membershipEligible&&transports.get(id);
                    // A scoped Preview may have acquired a pinned MAIN reader.
                    // Only an Apply carrying membership consent selects the
                    // ordinary writer, never the scoped window on that reader.
                    const scopedPreviewReader=req.preview===true&&lifecycle.preservesScoped&&scopedInputs;
                    if(membershipEligible&&((!scopedPreviewReader&&['stopMembershipAgent','stagePair','putPair','putMembershipAgentConfig','startMembershipAgent','restoreMembershipAgent']
                        .some(method=>typeof writer?.[method]!=='function'))||typeof sync._sendAgentRequest!=='function'||
                        typeof sync.syncRebuildNodeUsersAfterResume!=='function'))return;
                    const verifyTrust=async()=>{
                        await verifyTunnelTrust(composition.links,composition.panelTls,ordinaryTransports);
                        for(const [peerId,[version,buildDigest]] of coreIdentities){
                            const core=await ordinaryTransports.get(peerId).requireSupportedCoreIdentity();
                            if(core.version!==version||core.buildDigest!==buildDigest)throw fail('REBUILD_PREVIEW_CHANGED');
                        }
                        if(await transport.checkMainRoutingService(before)!==true)throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                    };
                    await verifyTrust();
                    const pins=new Map();
                    for(const peerId of nodes){
                        const peer=ordinaryTransports.get(peerId), pair=await observeProfilePins(peer);
                        for(const [index,profile] of ['main','bridge'].entries()){
                            const row=preimages.find(row=>row.nodeId===peerId&&row.profile===profile);
                            if(!row?.config||!isDeepStrictEqual(await peer.readExact(profile,pair[index][0]),row.config))return;
                        }
                        pins.set(peerId,pair);
                    }
                    // Serial still requires the historic source pin. The
                    // ordinary portal's cc-agent may have persisted new
                    // users since settlement; here the freshly observed MAIN
                    // and applied listener receipt bind the new Preview.
                    if(links.some(row=>typeof row.rebuildApplyEpoch!=='string'||!/^[a-f0-9]{32}(?![\s\S])/.test(row.rebuildApplyEpoch)||
                        (membershipEligible&&String(row.portalNode)===id
                            ? !/^[a-f0-9]{64}(?![\s\S])/.test(row.rebuildAppliedMainSha256??'')
                            : row.rebuildAppliedMainSha256!==pins.get(String(row.portalNode))?.[0][0])))return;
                    if(membershipEligible&&links.some(row=>!isDeepStrictEqual(row.rebuildApplied,appliedLink(row))||
                        !isDeepStrictEqual(storedExit(row.rebuildExit)??null,storedExit(row.rebuildAppliedExit)??null)))return;
                    const observed=await observeMain(transport,card,true);
                    if(!isDeepStrictEqual([observed.main,observed.generation],pins.get(id)[0]))return;
                    const readOptions=()=>readMembershipAgentOptions(card);
                    const agentConfig=agentConfigSuccessor(card,change,observed,await readOptions());
                    if(!agentConfig)return;
                    const proposed=JSON.parse(agentConfig.after).inbounds;
                    const managed=rows=>rows.map(([tag])=>tag);
                    const validFlows=(rows,image)=>rows.every(([tag,flow])=>{
                        const inbound=image.inbounds.find(row=>row.tag===tag&&row.protocol==='vless');
                        return Array.isArray(inbound?.settings?.clients)&&inbound.settings.clients.every(client=>(client.flow??'')===flow);
                    });
                    const successor=proposed.map(({tag,flow})=>[tag,flow]);
                    if(!validFlows(observed.flows,before)||!validFlows(successor,after))return;
                    deriveRoutes([before],managed(observed.flows));
                    deriveRoutes([after],managed(successor));
                    const verifyProfiles=async includeSelectedMain=>{
                        for(const [peerId,pair] of pins){
                            const bridgeOnly=peerId===id&&!includeSelectedMain;
                            if(!isDeepStrictEqual(await observeProfilePins(ordinaryTransports.get(peerId),bridgeOnly),
                                bridgeOnly?pair.slice(1):pair))throw fail('REBUILD_PREVIEW_CHANGED');
                        }
                    };
                    const verifyOptions=async()=>{
                        const current=agentConfigSuccessor(card,change,observed,await readOptions());
                        if(!current?.after.equals(agentConfig.after))throw fail('REBUILD_PREVIEW_CHANGED');
                    };
                    await verify();
                    await verifyProfiles(true);
                    if(!isDeepStrictEqual(await observeMain(transport,card,true),observed))return;
                    await verifyOptions();
                    await verify();
                    const transition=Object.freeze({id:'portal-inbound-membership-1',nodeId:id,phase:'prepare',before,after,agentConfig});
                    const binding=digest(JSON.stringify(['rebuild-ordinary-main-lifecycle-v1',anchorId,cardBinding,[...pins].sort(),
                        composition.nodes.map(node=>[String(node._id),mainCardIdentity(node),digest(JSON.stringify(mainCardBinding(node)))]).sort(),
                        [...freshBindings].sort(([a],[b])=>a.localeCompare(b)).map(([peer,grant])=>[peer,relayBindingIdentity(grant)]),
                        observed,digest(agentConfig.after)]));
                    if(membershipEligible){
                        const pair=candidates.filter(row=>row.nodeId===id);
                        const peerIds=nodes.filter(peer=>peer!==id);
                        const {activateOrdinaryMembership}=require('./rebuildOrdinaryMembershipApply');
                        const target={nodeId:id,ip:card.ip,agentTls:card.xray.agentTls!==false,agentPort:card.xray.agentPort??62080};
                        return {binding,async activateMembership(input,finish){
                          let journal, evidence, writerFence, closeFence;
                          const recovery=req.membershipRecovery;
                          const update=preparedClientPublication?.update;
                          const complete=(status,mainSha256)=>journal.finish(status,session=>membershipRecovery.settleFromEvidence({
                              e:evidence,current:{update,mainSha256},session,applied:status==='succeeded',
                          }));
                          const closeReaders=async()=>{
                              if(writerFence)await (closeFence??=(async()=>{
                                  await writerFence.close();
                                  if(!await membershipWriterDrained(transport,writerFence.fence))throw fail('REBUILD_MEMBERSHIP_WRITER_UNCONFIRMED');
                              })());
                              await closeTransports(ordinaryTransports);
                          };
                          try{
                            const status=await activateOrdinaryMembership({
                            writer,reader:transport,pair,before,observed,agentConfig,successor,card,target,sync,
                            verify,verifyOwner,owned,verifyBindings:verifyApply,verifyTrust,verifyOptions,verifyProfiles,observeMain,observeProfilePins,
                            readMain:()=>readProfile(id,'main'),retain:retainApply,
                            operationId:recovery?.id,onMarkRefusal:noteMainMarkRefusal,
                            verifyPeers:async()=>{
                                for(const peer of peerIds)if(!isDeepStrictEqual(await observeProfilePins(ordinaryTransports.get(peer)),pins.get(peer)))
                                    throw fail('REBUILD_PREVIEW_CHANGED');
                            },
                            closeWriter:()=>closeTransports(transports),closeReaders,
                            ...(recovery&&{async beforeStop(){
                                const owner=membershipOwner(retainApply);
                                if(!owner)throw fail('REBUILD_LOCK_LOST');
                                const snapshot=await membershipRecovery.snapshot(nodes);
                                // Match the composition and all incident drafts at the
                                // original confirmed boundary before persisting intent.
                                if(snapshot.business!==membershipRecovery.business(composition.nodes,snapshot.links,states,nodes))
                                    throw fail('REBUILD_PREVIEW_CHANGED');
                                writerFence=await transport.openMembershipWriterFence(verifyOwner);
                                evidence={version:1,nodeId:id,preview:membershipDigest(req.expectedPreview),business:snapshot.business,
                                    hosts:membershipRecovery.hosts(freshBindings,coreIdentities),writerFence:writerFence.fence,
                                    publication:publicationDescriptor(change,update),...profileEvidence({pair,pins,nodeId:id,observed,agentConfig,successor})};
                                journal=await membershipRecovery.open(owner,recovery,evidence);
                                await verify();
                                await verifyProfiles(true);
                                if(!isDeepStrictEqual(await observeMain(transport,card,true),observed))throw fail('REBUILD_PREVIEW_CHANGED');
                                writer.bindMembershipWriterFence(writerFence.fence,journal.verify);
                            },settledByFinish:true}),
                            async finish(membership){
                                if(!journal)return finish({...input,membership});
                                // The original acknowledged writer already proved full
                                // readback. It may settle with its witnessed runtime SHA.
                                // A later resolver must use only the predicated byte SHA.
                                await complete('succeeded',membership.mainSha256);
                            },progress:req.progress,
                            });
                            if(status==='not-dispatched'&&journal)await complete(status);
                            return status;
                          }finally{
                            // On unknown, retire writer commands before closing the
                            // original holder. The resolver independently proves drain.
                            if(writerFence){
                                try{await closeTransports(transports);}catch{/* retained writer */}
                                try{await closeReaders();}catch{/* retained writer */}
                            }
                          }
                        }};
                    }
                    if(!req.preview){
                        stockInputs={env,transports:ordinaryTransports,bindings:freshBindings,composition,
                            admittedNodes:composition.nodes,admittedStates:states,verifyApply,
                            selectedMainReadFence:{observed,verifyProfiles,async verifyBefore(){
                                await verify();await verifyTrust();await verifyOptions();await verify();
                            }}};
                        ordinaryMainAdmission={transition,anchorId,cardBinding};
                    }
                    return {binding,transition};
                }catch{
                    // No parser output, node credentials, or native evidence
                    // is part of a refusal. Do not fall back to another writer.
                    return undefined;
                }
            },
            ...(selectedMainReader&&{async inspectSelectedMain({nodes,links,preimages,candidates,change,checkSnapshot}){
                if(!selectedMainComposition)return;
                const {inspectSelectedMainPreflight}=require('./rebuildSelectedMainPreflight');
                const held=nodes.map(nodeLockVerifier);
                return inspectSelectedMainPreflight({nodeId:req.nodeId,nodes,links,composition:selectedMainComposition,
                    preimages,candidates,change,reader:selectedMainReader,async verify(){
                        if(!held.every(check=>check()))throw fail('REBUILD_LOCK_LOST');
                        await verifyApply();
                        await checkSnapshot();
                        await checkClientAuthority();
                        await verifyApply();
                        if(!held.every(check=>check()))throw fail('REBUILD_LOCK_LOST');
                    }});
            }}),
            async checkAccountPorts(plan){
                if(settledRelay)return;
                for(const [id,rows] of accountPorts??[]){
                    const pending=plan?.nodeId===id?rows.filter(row=>plan.addedPorts.includes(row.port)):rows;
                    if(pending.length)await checkAccountPorts(pending,transports.get(id));
                }
            },
            async admitAccountApply({plan,links,nodes,linkVersion,preimages,candidates}){
                if(!accountAuthority||typeof retainApply!=='function'||!State.db||State.db!==Link.db)return;
                const {nodeId,before,after,beforeMainSha256,afterMainSha256,beforeProfileMap}=plan;
                const transport=transports.get(nodeId), state=states.get(nodeId);
                if(!hasDirectLifecycle(state)||state.routingMode!=='follow-relay'||state.routingVersion!==1||
                    bindings.get(nodeId)?.listMode!==true||roles.get(nodeId)!=='relay'||
                    typeof transport?.observeApplyAccountMap!=='function'||typeof transport?.applyAccountMap!=='function'||
                    typeof transport?.checkAccountNetwork!=='function')return;
                const {backupId}=state, profiles=plan.kind==='profiles';
                const pair=candidates.filter(row=>row.nodeId===nodeId);
                if(profiles){
                    const side=pair.find(row=>row.profile==='bridge')?.config;
                    if(typeof transport.applyAccountProfiles!=='function'||!side||side.inbounds.length||
                        side.outbounds.some(o=>o.protocol==='vless'&&o.settings?.reverse?.tag)||
                        plan.addedPorts.length+plan.removedPorts.length!==1||!singleAccountMapChange(before,after)||
                        (plan.removedPorts.length&&!singleAccountMapChange(before,beforeProfileMap)))return;
                }
                // An empty, explicitly stored field is not a stock installation.
                if(!before.length&&Object.hasOwn(state,accountMapField))return;
                if(!links.every((row,i)=>{
                    const applied=row.rebuildApplied;
                    return row.active===true&&applied&&isDeepStrictEqual({...applied,listener:String(applied.listener)},
                        {...appliedLink(row),listener:String(appliedLink(row).listener)})&&
                        isDeepStrictEqual(storedExit(row.rebuildExit)??null,storedExit(row.rebuildAppliedExit)??null)&&
                        (!Object.hasOwn(prepared[i], '_rebuildVless')||Object.hasOwn(row,keyEnvelopeField));
                }))return;
                const nodesHeld=nodes.map(nodeLockVerifier);
                const verify=async()=>{
                    if(!nodesHeld.every(held=>held()))throw fail('REBUILD_LOCK_LOST');
                    await verifyApply();
                    if(!nodesHeld.every(held=>held()))throw fail('REBUILD_LOCK_LOST');
                };
                const observe=input=>transport.observeApplyAccountMap(input);
                const checkMap=async(rows,profileSha256)=>{
                    const proof=await observe({rows,profileSha256});
                    if(!observedAccountMap(proof,rows,profileSha256,backupId))throw fail('REBUILD_L2TP_APPLY_NETWORK_REFUSED');
                    return proof;
                };
                const checkNetwork=()=>readAccountNetwork(transport);
                const firstAccountProfile=profiles&&!before.length;
                let stockMainSha256;
                const checkProfiles=async(roster=preimages,observePreimage=false)=>{
                    let installedMain;
                    for(const row of roster){
                        const {nodeId:peerId,profile,config}=row;
                        const peer=transports.get(peerId);
                        if(config===null||typeof peer?.readExact!=='function')throw fail('REBUILD_PREVIEW_CHANGED');
                        const isMain=profile==='main';
                        if(firstAccountProfile&&roster===preimages&&peerId===nodeId&&profile==='main'){
                            // The stock Install writer appends exactly one LF.
                            const sample=()=>peer.readStockAccountMain(config);
                            const {observed,sha}=await (observePreimage?readMainForDrift(peerId,sample,result=>result.observed):sample());
                            if(!isDeepStrictEqual(observed,config)||
                                (stockMainSha256!==undefined&&stockMainSha256!==sha))throw fail('REBUILD_PREVIEW_CHANGED');
                            stockMainSha256=sha;
                        }else{
                            const sample=()=>peer.readExact(profile,profileSha256(profileBytes(config)));
                            const observed=await (observePreimage&&isMain?readMainForDrift(peerId,sample):sample());
                            if(!isDeepStrictEqual(observed,config))throw fail('REBUILD_PREVIEW_CHANGED');
                            if(peerId===nodeId&&isMain)installedMain=observed;
                        }
                    }
                    return installedMain;
                };
                const snapshot=async()=>{
                    await verify();
                    const all=await observedLinks();
                    const anchor=all.find(row=>String(row._id)===req.linkId&&row.active===true);
                    if(!anchor||!isDeepStrictEqual(componentFor(all,[anchor.portalNode,anchor.bridgeNode]),nodes)||
                        fingerprintLinks(all.filter(row=>(row.active===true||row.rebuildDelete===true)&&
                            [row.portalNode,row.bridgeNode].every(id=>nodes.includes(String(id)))))!==linkVersion)throw fail('REBUILD_LINK_CHANGED');
                    const fresh=await installedStates(nodes,{});
                    if(!isDeepStrictEqual(fresh,states)||!isDeepStrictEqual(
                        await readRelayAccountExits(L2tpUser,{states:fresh,bindings,verifyLock}),accountExits))
                        throw fail('REBUILD_L2TP_STATE_TRANSITION');
                    await verify();
                };
                let proof;
                const networkProof=accountNetworkProofs.get(nodeId);
                if(!networkProof)return;
                try{
                    await snapshot();
                    await checkProfiles();
                    if(await checkNetwork()!==networkProof)return;
                    // No map observer on stock. Its exact network, MAIN and
                    // original listener owner are requalified by publication.
                    if(before.length){
                        proof=await checkMap(before,beforeMainSha256);
                        if(await checkNetwork()!==networkProof)return;
                    }
                    await verify();
                }catch(error){if(error?.code===ACCOUNT_EXIT_LAYOUT_LEGACY)throw error;return;}
                let used=false;
                const authority=nodes.map(id=>{
                    const bound=bindings.get(id);
                    return [id,states.get(id)??null,bound?.binding??null,bound?.generation??null,accountExits.get(id)??null];
                });
                return {generation:[backupId,networkProof,stockMainSha256??null,proof?.generation??null,authority],async activate(){
                    if(used)throw fail('REBUILD_L2TP_APPLY_NETWORK_REFUSED');
                    used=true;
                    await snapshot();
                    const publish=await prepareAccountMapSettlement(State,state,after);
                    const boundary={retain:retainApply,verify,
                        settle:apply=>publish(snapshot,async()=>{
                            await checkProfiles(preimages,true);
                            if(proof&&(await checkMap(before,beforeMainSha256)).generation!==proof.generation)
                                throw fail('REBUILD_PREVIEW_CHANGED');
                            if(await checkNetwork()!==networkProof)throw fail('REBUILD_PREVIEW_CHANGED');
                            if(profiles&&plan.addedPorts.length)await checkAccountPorts(after.filter(row=>plan.addedPorts.includes(row.port)),transport);
                            // This DIRECT pair bypasses runGraph's putPair loop.
                            // Mark before the optional withdrawal map write too,
                            // so a refusal leaves no partial account activation.
                            const driftTicket=profiles?await beginMainWrite([nodeId],{source:'apply'}):null;
                            await apply();
                            const installedMain=await checkProfiles(profiles?candidates:preimages);
                            if(driftTicket)await confirmMainWrite(driftTicket,nodeId,installedMain,'readback');
                        }),
                        // Disposal is inside the retained effect region;
                        // a failure cannot unwind the unresolved owner lock.
                        dispose:()=>closeTransports(transports),
                    };
                    if(!profiles)return applyAccountMapOnce({...boundary,plan,proof,backupId,
                        mutate:input=>transport.applyAccountMap(input),observe});
                    await applyAccountOnce({...boundary,async dispatch(assertActive){
                        let preparedProof=networkProof;
                        if(plan.removedPorts.length){
                            await publishAccountMap({before,after:beforeProfileMap,profileSha256:beforeMainSha256,
                                proof,backupId,mutate:input=>transport.applyAccountMap(input),observe,assertActive});
                            await checkProfiles();
                            preparedProof=await checkNetwork();
                            await snapshot();
                        }
                        await assertActive();
                        await transport.applyAccountProfiles(pair,{before:beforeProfileMap,after,proof:preparedProof});
                        await assertActive();
                        if(after.length)await checkMap(after,afterMainSha256);
                        else await checkNetwork(); // exact stock layout after last withdrawal
                    }});
                }};
            },
            nodeRole:id=>roles.get(id),
            nodeName:id=>plainName(inventoryNames.get(id)),
            plannedPreviewCard:id=>previewCards.get(id),
            removalPreviewCard:id=>removalCards?.find(card=>String(card._id)===id),
            observeIdleRelayPreparation:(id,main)=>observeIdleRelayPreparation?.(id,main),
            async checkIdleRelayBridgeInactive(id){
                if(!await idleRelayBridgeInactive(transports.get(id)))throw fail('REBUILD_READBACK_MISMATCH');
            },
            progressNodeName:id=>inventoryNames.get(id),
            async read(id,p,before,expected){
                if(shortScope&&!shortScope.changedProfiles.some(row=>row.nodeId===id&&row.profile===p)){
                    if(!before)throw fail('REBUILD_SHORT_LINK_SCOPE_UNPROVED');
                    return priorProfiles.get(`${id}:${p}`);
                }
                // Only existing independent remote MAIN preimages are drift
                // observations, not priorProfiles or our own verification reads.
                const read=()=>readProfile(id,p,p==='main'&&expected?profileSha256(profileBytes(expected)):undefined,before);
                if(!retire||!before){
                    const current=await read();
                    // Standard Preview and execution share this existing MAIN
                    // preimage read, before activation checks or staging. A
                    // saved clear/retarget is not a withdrawal from MAIN.
                    if(before){
                        if(id===req.nodeId&&p==='main'&&extraEditPreimage&&!isDeepStrictEqual(current,extraEditPreimage))
                            throw fail('REBUILD_PREVIEW_CHANGED');
                        await checkObservedExitRemoval(id,p,current);
                    }
                    return current;
                }
                // The early read established reachability and drove bridge
                // client-inbound inference. Do not confirm a stale baseline
                // if it changed while preparing the full set of candidates.
                const current=await preflight(id,read);
                if(!isDeepStrictEqual(current,baseline.get(id)[p]))throw fail('REBUILD_PREVIEW_CHANGED');
                await checkObservedExitRemoval(id,p,current);
                return current;
            },
            persistKeys:retire?undefined:verify=>prepareLinks(Link,prepared,{env,persist:true,verify}),
            markDelete:async id=>{if(bindings.size)await verifyApply();const result=await Link.updateOne({_id:id,rebuildDelete:{$ne:true}},{$set:{rebuildDelete:true}});if(result.matchedCount!==1)throw fail('REBUILD_LINK_CHANGED');},
            checkKcpAdmission:()=>kcpAdmission(),
            ...(env.C3_REBUILD_CHAIN_APPLY==='1'&&!retire&&!req.remove&&{async checkSerialRouting(before,after,steps){
                const planned=new Set(steps.map(step=>step.nodeId)), missing=[];
                for(const row of before){
                    if(row.profile!=='main')continue;
                    const candidate=after.find(p=>p.nodeId===row.nodeId&&p.profile==='main')?.config;
                    // The additive planner rejects changes to API settings.
                    // Compare the non-API image only to identify nodes for
                    // migration when that difference prevents a schedule.
                    const withoutApi=({api,...profile}={})=>profile;
                    if(!planned.has(row.nodeId)&&(planned.size||!candidate||!row.config||
                        isDeepStrictEqual(withoutApi(row.config),withoutApi(candidate))))continue;
                    await verifyApply();
                    if(await transports.get(row.nodeId).checkMainRoutingService?.(row.config)!==true)missing.push(row.nodeId);
                }
                await verifyApply();
                return missing;
            }}),
            async activateSerial(confirmation,verify){
                const {selectedMainTransition,anchorId,lifecycle}=confirmation;
                if(verify!==verifyApply||typeof retainApply!=='function')throw fail('REBUILD_LOCK_LOST');
                const joined={confirmation,...(req.progress&&{progress:req.progress}),run:fn=>withHeldLock(verifyLock,retainApply,()=>fn(verify,retainApply))};
                if(selectedMainTransition!==undefined){
                    if(!ordinaryMainAdmission||ordinaryMainAdmission.transition!==selectedMainTransition||
                        ordinaryMainAdmission.anchorId!==anchorId||ordinaryMainAdmission.cardBinding!==lifecycle?.binding)
                        throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                    await closeTransports(transports);
                    const provider=require('./rebuildMainAuthority').createSerialMainAuthority({...stockInputs,confirmation,selectedMainTransition});
                    return makeSerial(provider)(anchorId,{...joined,selectedMainTransition});
                }
                if(!serialEligible)throw fail('REBUILD_LOCK_LOST');
                if(serial){
                    // The explicit constructor seam supplies its own readers.
                    await closeTransports(transports);
                    return serial(req.linkId,joined);
                }
                if(!stockInputs)throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                const provider=require('./rebuildMainAuthority').createSerialMainAuthority({...stockInputs,confirmation});
                return makeSerial(provider)(req.linkId,joined);
            },
            async checkClientAuthority(){
                await checkClientAuthority(exactRemoval,{membershipWindow:exactRemoval});
                await assertSubscriberFingerprintVersion();
            },
            allowsExtraClientPublication(change){
                if(!subscriberPortal(clientPublicationCard))return true;
                const rows=clientPublicationCard.xray?.extraInbounds??[];
                return change.added.every(tag=>{
                    const row=rows.find(inbound=>inbound.inboundTag===tag);
                    return !!row&&((row.security??'reality')!=='reality'||fingerprintAllowed(fingerprintValues(row),observedSubscriberVersion));
                });
            },
            async prepareExtraClientPublication(change,relayMembership){
                if(subscriberPortal(clientPublicationCard)&&change.added.length){
                    const version=await transports.get(req.nodeId).requireSupportedCore();
                    if(version!==observedSubscriberVersion)throw fail('REBUILD_PREVIEW_CHANGED');
                }
                const publication=prepareExtraPublication(clientPublicationCard,clientPublicationMain,change);
                if(!publication)throw fail('REBUILD_PREVIEW_CHANGED');
                if(relayMembership)publication.update.$set[extraRelayPinField]=relayMembership.pins;
                preparedClientPublication=publication;
            },
            async publishExtraNaming(verify){
                if(!editedExtraPublication?.update||Link.db!==Node.db)throw fail('REBUILD_PREVIEW_CHANGED');
                await Link.db.transaction(async session=>{
                    await checkClientAuthority(true,subscriberFingerprints?.applied.length?{session}:undefined);
                    await verify();
                    await assertSubscriberFingerprintVersion();
                    await settleExtraPublication(editedExtraPublication,session);
                },{writeConcern:{w:'majority'}});
                await invalidateExtraPublication();
            },
            // Full Sync selects its component under the same already-held Apply lock.
            ...(!settledRelay&&stageWriters.has(req)&&{async bindOrdinaryRecoveryStages(pairs){
                const nodes=[];
                for(const [nodeId,pair] of pairs){
                    const state=states.get(nodeId), binding=bindings.get(nodeId);
                    if(!recoveryState(nodeId,state,binding)||roles.get(nodeId)!=='relay')continue;
                    const stageId=transports.get(nodeId).ordinaryRecoveryStage?.(pair);
                    if(stageId!==undefined)nodes.push({nodeId,stageId,authority:digestBinding(binding,state)});
                }
                if(!nodes.length)return;
                let saved=false;
                try{saved=await stageWriters.get(req)(nodes)===true;}catch{}
                if(!saved)throw fail('REBUILD_ORDINARY_RECOVERY_BINDING_UNSAVED');
            }}),
            ...(onlineDeleteRequest&&{async bindOnlineDelete({pairs,preimages,links}){
                if(!states.size||states.size!==bindings.size||[...states].some(([id,state])=>roles.get(id)!=='relay'||
                    !recoveryState(id,state,bindings.get(id))||!hasDirectLifecycle(state)))return;
                const stages=[], nodes=[];
                for(const [nodeId,pair] of pairs){
                    const before=preimages.filter(row=>row.nodeId===nodeId);
                    const bridge=rows=>rows.find(row=>row.profile==='bridge').config;
                    const digest=rows=>profileDigest(rows.find(row=>row.profile==='main').config,bridge(rows));
                    if(states.has(nodeId)){
                        const transport=transports.get(nodeId);
                        if(typeof transport.putOrdinaryPair!=='function'||typeof transport.ordinaryRecoveryStage!=='function')throw unproved();
                        const stageId=transport.ordinaryRecoveryStage(pair);
                        if(stageId===undefined||bridge(before)!==null&&transport.ordinaryRecoveryStage(before)!==stageId)return;
                        stages.push({nodeId,stageId,authority:digestBinding(bindings.get(nodeId),states.get(nodeId))});
                    }
                    nodes.push({nodeId,before:digest(before),after:digest(pair),bound:states.has(nodeId),phase:'ready',
                        card:cardDigest(removalCards.find(card=>String(card._id)===nodeId))});
                }
                if(!stages.length)return;
                // Ordinary neighbors use their original persisted pins for
                // witness and writes. Refuse before staging if a later census
                // would have no verified stock predecessor on one of them.
                const peers=new Map();
                await usingTransports(peers,async()=>{
                    for(const entry of nodes){
                        const {nodeId,bound,before}=entry;
                        if(bound)continue;
                        const card=removalCards.find(card=>String(card._id)===nodeId);
                        await openDeletePeer(card,peers,verifyApply);
                        entry.peerBefore=await observeDeletePeer(peers.get(nodeId),before,'before');
                        deletePeers.set(nodeId,{expected:entry.after});
                    }
                    for(const [nodeId,transport] of peers){
                        await transports.get(nodeId).close();
                        transports.set(nodeId,transport);
                        peers.delete(nodeId);
                    }
                });
                if(nodes.some(({nodeId})=>typeof transports.get(nodeId).stageOnlineDeletePair!=='function'))throw unproved();
                const pin=onlineDeleteOwner(retainApply);
                let saved=false;
                try{saved=!!pin&&uuid(onlineDeleteRequest.operationId)&&pairs.size<=16&&await onlineDeleteRequest.save(stages)===true;}catch{}
                if(!saved)throw fail('REBUILD_ORDINARY_RECOVERY_BINDING_UNSAVED');
                deleteId=onlineDeleteRequest.operationId;
                deleteStages=new Set(stages.map(stage=>stage.nodeId));
                deleteWriter=await pin(Link.db,{operationId:deleteId,linkId:req.linkId,
                    linkVersion:linksDigest(links.filter(row=>row.active===true||row.rebuildDelete===true),keyRoot),
                    stageDigest:stageDigest(stages),nodes,writer:processPin(),drained:false,db:'open'});
            }}),
            async checkActivation(ids,retirement,{transitBlocked=false,accountExitPreviewOnly=false,clientConsentPreview=false,clientAccepted=false}={}){
                if(exactRemoval&&!req.preview&&(!Link.db||Link.db!==Node.db||states.size&&Link.db!==State.db||
                    typeof Link.db.startSession!=='function'))throw fail('REBUILD_DELETE_SETTLEMENT_UNAVAILABLE');
                if(retire)await checkLinks(retirement);
                for(const id of ids)await preflight(id,()=>transports.get(id).verifyIdentity?.());
                for(const id of ids){
                    // Only the explicit, locked MAIN-reattest witness skips
                    // target activation. The target still has both profiles
                    // read/compared above and must pass the host's strict
                    // under-flock reattestation; keep checks on every peer.
                    if(settledRelay?.id===id)continue;
                    // Node, advisory-link and consent previews have no repair authority.
                    // Preserve legacy repair for unrelated eligible link previews.
                    const options={
                        readOnly:!!req.preview||exactRemoval||nodeSelected||clientAccepted||!!kcpAdmission||!!ipv6Admission,
                        reattestRuntime:!advisoryLinkPreview&&!req.ordinaryObservation&&!exactRemoval&&!nodeSelected&&!clientConsentPreview&&!clientAccepted&&!settledRelay&&!kcpAdmission&&!ipv6Admission&&!transitBlocked&&!accountExitPreviewOnly,
                    };
                    const transport=transports.get(id);
                    // This check can reattest DIRECT runtime metadata.
                    if((!options.readOnly||options.reattestRuntime)&&typeof transport.checkActivation==='function')priorPairEffects=true;
                    try{await preflight(id,()=>transport.checkActivation?.(options));}
                    catch(error){
                        if(req.preview&&(!retire||id!==req.nodeId)&&inventoryNames.has(id)){
                            throw checkNeighborRefusal(error,inventoryNames.get(id));
                        }
                        throw error;
                    }
                }
                if(!req.preview&&retire)await req.beforeEffects?.();
            },
            async prepareActivation(ids){
                // Staging can take time. Recheck the original store and graph
                // before any prepared network or live profile is activated.
                if(retire)await req.beforeEffects?.();
                for(const id of ids){
                    const transport=transports.get(id);
                    const protectedPrepare=deleteWriter&&deleteStages.has(id);
                    if(protectedPrepare)await deleteWriter.step(id,'staged','preparing');
                    if(typeof transport.prepareActivation==='function'){
                        priorPairEffects=true;
                        if(exactRemoval)removalAttempted=true;
                        if(publicationConfirmed)publicationEffects=true;
                    }
                    await transport.prepareActivation?.();
                    if(protectedPrepare)await deleteWriter.step(id,'preparing','prepared');
                }
            },
            async stagePair(id,pair){
                if(retire)req.onEffect?.();
                const transport=transports.get(id);
                if(!deleteWriter)return transport.stagePair(pair);
                await deleteWriter.step(id,'ready','staging');
                await transport.stageOnlineDeletePair(pair);
                await deleteWriter.step(id,'staging','staged');
            },
            putPair:async(id,pair)=>{
                if(exactRemoval)removalAttempted=true;
                if(publicationConfirmed)publicationEffects=true;
                const transport=transports.get(id);
                if(deleteWriter){
                    const bound=deleteStages.has(id);
                    await deleteWriter.step(id,bound?'prepared':'staged','sending');
                    await verifyApply();
                    await (bound?transport.putOrdinaryPair(pair,deleteId):transport.putPair(pair));
                    const peer=deletePeers.get(id);
                    if(peer)peer.proof=await observeDeletePeer(transport,peer.expected,'after');
                    await deleteWriter.step(id,'sending','done',peer?.proof);
                    return;
                }
                if(!req.preview&&!req.remove&&!retire&&!exactRemoval&&transport.putOrdinaryPair)
                    return transport.putOrdinaryPair(pair,applyOperationId??=randomUUID());
                return transport.putPair(pair);
            },
            async inspectPairControllers(input){
                return require('./rebuildPathCutover').preparePairControllers({...input,transports,
                    verify:verifyApply,retain:retainApply,progress:req.progress});
            },
            async checkOrdinarySettlement({desired,candidates}){
                if([...states.values()].some(state=>state.routingMode!=='follow-relay'||state.routingVersion!==1))return false;
                if(!desired.length)return true;
                await checkLinksSettled(desired);
                const pins=new Map(candidates.filter(p=>p.profile==='main').map(p=>[p.nodeId,profileSha256(profileBytes(p.config))]));
                return desired.every(row=>{
                    const applied=row.rebuildApplied, expected=appliedLink(row);
                    return row.active===true&&applied&&isDeepStrictEqual({...applied,listener:String(applied.listener)},
                        {...expected,listener:String(expected.listener)})&&
                        row.rebuildAppliedMainSha256===pins.get(String(row.portalNode))&&
                        isDeepStrictEqual(storedExit(row.rebuildExit)??null,storedExit(row.rebuildAppliedExit)??null)&&
                        (!isKcp(row)||row.rebuildKcpApplied===kcpApplyFingerprint(row,row.rebuildApplyEpoch));
                });
            },
            async finish({desired,removed,retirement,candidates,clientAccepted,membership,removal,removalMembership,
                memberId,mainSha256,checkRemovalSnapshot,publicationAccepted,checkPublicationSnapshot}){
                const publication=clientAccepted&&(preparedClientPublication??editedExtraPublication);
                if(membership&&(!publication?.update||retire||removed.length))throw fail('REBUILD_LINK_CHANGED');
                // Membership sync may reformat MAIN; its independent final
                // digest belongs only to links sourced by the selected portal.
                const mainPins=membership?new Map([[req.nodeId,membership.mainSha256]]):new Map(candidates.filter(p=>p.profile==='main').map(p=>[p.nodeId,
                    profileSha256(profileBytes(p.config))]));
                if(removalMembership)mainPins.set(memberId,mainSha256);
                const settledSources=new Map();
                // Close while the target card and grant still exist: bound
                // teardown may need both, and custom finish may delete either.
                if(retire)await closeTransports(transports);
                const settle=async session=>{
                    if(retire){
                        await verifyApply();
                        await checkLinks(retirement,session);
                        req.onEffect?.();
                        settlementSession=session;
                        try{if(prepared)await prepareLinks(keyStore,prepared,{env,persist:true,verify:verifyApply});}
                        finally{settlementSession=undefined;}
                    }else if(exactRemoval){
                        await verifyApply();
                        await checkRemovalSnapshot(session);
                        await checkClientAuthority(true,{membershipWindow:true,session});
                        await removal.recheck(session);
                        settlementSession=session;
                        try{await prepareLinks(keyStore,prepared,{env,persist:true,verify:verifyApply});}
                        finally{settlementSession=undefined;}
                        await removal.settle(session,removalMembership);
                        await removalMembership?.settle(session);
                    }else if(publicationAccepted){
                        await verifyApply();
                        await checkPublicationSnapshot(session);
                        settlementSession=session;
                        try{await prepareLinks(keyStore,prepared,{env,persist:true,verify:verifyApply});}
                        finally{settlementSession=undefined;}
                    }else if(membership)await membership.verify();
                    else if(bindings.size)await verifyApply();
                    for(const state of membership?[]:states.values()){
                        const result=await State.updateOne({_id:state._id,status:'installed',desiredState:'installed',secretRevision:state.secretRevision,tproxyPort:state.tproxyPort,routeGroup:state.routeGroup??null},{$set:{routingMode:'follow-relay',routingVersion:1}},{session});if(result.matchedCount!==1||(retire||exactRemoval)&&result.acknowledged!==true)throw fail('REBUILD_L2TP_STATE_TRANSITION');
                    }
                    for(const link of desired){
                        if(membership&&String(link.portalNode)!==req.nodeId)continue;
                        if(membership)await membership.verifyOwner();
                        const epoch=randomBytes(16).toString('hex'),kcp=isKcp(link);
                        const portalIngress=roles.get(String(link.portalNode))==='portal'&&roles.get(String(link.bridgeNode))==='relay';
                        const exit=portalIngress?storedExit(link.rebuildExit)??null:undefined;
                        const result=await Link.updateOne({_id:link._id,active:{$ne:false},rebuildDelete:{$ne:true},
                            ...(membership&&{lifecycle:null,rebuildApplyEpoch:link.rebuildApplyEpoch,
                                rebuildAppliedMainSha256:link.rebuildAppliedMainSha256})},
                            {$set:{...(isReverse(link)||kcp?unverified:{status:'deployed',lastError:''}),rebuildApplied:appliedLink(link),
                                rebuildApplyEpoch:epoch,rebuildAppliedMainSha256:mainPins.get(String(link.portalNode)),
                                ...(link.dualStack===true&&{rebuildAppliedPathGroup:require('./rebuildPathCutover').groupReceipt(link)}),
                                ...(exit!==undefined?{rebuildAppliedExit:exit}:{}),
                                 ...(kcp?{rebuildKcpApplied:kcpApplyFingerprint(link,epoch)}:{})},
                            $unset:{rebuildReverseObservation:'',rebuildDesiredEdited:'',
                                 ...(!portalIngress&&Object.hasOwn(link,'rebuildAppliedExit')?{rebuildAppliedExit:''}:{}),
                                 ...(!kcp?{rebuildKcpApplied:''}:{})}},{session,runValidators:true});
                        if(result.acknowledged!==true||result.matchedCount!==1)throw fail('REBUILD_LINK_CHANGED');
                        if(membership||exactRemoval)settledSources.set(String(link._id),{epoch,applied:appliedLink(link),exit,
                            mainSha256:mainPins.get(String(link.portalNode)),source:String(link.portalNode)});
                    }
                    if(removed.length){
                        const result=await Link.deleteMany({_id:{$in:removed.map(l=>l._id)},
                            ...(!retire&&!exactRemoval&&{rebuildDelete:true})},{session});
                        if(result.deletedCount!==removed.length||(retire||exactRemoval)&&result.acknowledged!==true)throw fail('REBUILD_LINK_CHANGED');
                    }
                    if(exactRemoval)await verifyApply();
                    if(retire){await req.finish?.(session);await verifyApply();}
                    if(publication?.update){
                        if(membership)await membership.verify();
                        if(subscriberFingerprints?.applied.length){
                            await checkClientAuthority(true,{session});
                            await assertSubscriberFingerprintVersion();
                        }
                        await settleExtraPublication(publication,session);
                    }
                    if(publicationAccepted){
                        await settleCascadePublication(Node,cascadePlan.changes,session);
                        await verifyApply();
                    }
                    if(membership)await membership.verifyOwner();
                };
                if(retire){
                    try{await transactOnce(Link,State,settle);}
                    catch(error){if(error instanceof AcknowledgedCommitCleanupError){req.onCommit?.();throw fail('REBUILD_GRAPH_COMMITTED_CLEANUP_FAILED');}throw error;}
                    req.onCommit?.();
                }else if(exactRemoval){
                    if(deleteWriter){
                        for(const [id,peer] of deletePeers){
                            if(await observeDeletePeer(transports.get(id),peer.expected,'after')!==peer.proof)throw unproved();
                        }
                        await deleteWriter.arm();
                    }
                    await transactOnce(Link,Node,async session=>{
                        await settle(session);
                        await deleteWriter?.commit(session);
                    });
                    await verifyApply();
                    const rows=await observedLinks();
                    if(rows.some(row=>String(row._id)===req.linkId))throw fail('REBUILD_LINK_CHANGED');
                    for(const [id,expected] of settledSources){
                        const row=rows.find(link=>String(link._id)===id);
                        if(!row||String(row.portalNode)!==expected.source||row.rebuildApplyEpoch!==expected.epoch||
                            row.rebuildAppliedMainSha256!==expected.mainSha256||
                            !isDeepStrictEqual({...row.rebuildApplied,listener:String(row.rebuildApplied?.listener)},
                                {...expected.applied,listener:String(expected.applied.listener)}))throw fail('REBUILD_LINK_CHANGED');
                    }
                    await removal.verifySettled?.();
                    await removalMembership?.verifySettled?.();
                }else if(membership){
                    await transactOnce(Link,Node,settle);
                    await membership.verifyOwner();
                    const rows=await observedLinks();
                    for(const [id,expected] of settledSources){
                        const row=rows.find(link=>String(link._id)===id);
                        if(!row||String(row.portalNode)!==req.nodeId||row.rebuildApplyEpoch!==expected.epoch||
                            row.rebuildAppliedMainSha256!==membership.mainSha256||!isDeepStrictEqual(row.rebuildApplied,expected.applied)||
                            (expected.exit===undefined?Object.hasOwn(row,'rebuildAppliedExit'):
                                expected.exit===null?row.rebuildAppliedExit!==null:
                                !isDeepStrictEqual(storedExit(row.rebuildAppliedExit),expected.exit)))throw fail('REBUILD_LINK_CHANGED');
                    }
                    const readback=await Node.findOne({_id:clientPublicationCard._id,active:true,type:'xray'})
                        .select(`+${publicationField}`).read('primary').readConcern('majority').lean();
                    const next=publication.update.$set?.[publicationField];
                    if(!readback||(next===undefined?Object.hasOwn(readback,publicationField):
                        !isDeepStrictEqual(readback[publicationField],next)))throw fail('REBUILD_LINK_CHANGED');
                    await membership.verifyOwner();
                }else if(publicationAccepted){
                    await transactOnce(Link,Node,settle,undefined,()=>{publicationCommitted=true;});
                    await verifyApply();
                    await verifyCascadePublication(Node,cascadePlan.changes);
                    await verifyApply();
                }else if(publication?.update)await Link.db.transaction(settle,{writeConcern:{w:'majority'}});
                else await Link.db.transaction(settle);
                try{
                    // Grouped subscriptions also use the cached node roster.
                    if(clientAccepted||exactRemoval)await invalidateExtraPublication();
                    else await cache.invalidateAllSubscriptions();
                    require('./cascadeService')._invalidateTopologyCache();
                }
                catch(error){if(retire)throw fail('REBUILD_GRAPH_COMMITTED_CLEANUP_FAILED');throw error;}
            }
        },req);
        // Return normally through transport disposal, any membership journal,
        // and the original lock callback. The owning lock may still fail release.
        if(mainMarkRefusal&&result?.status==='not-dispatched'){
            pendingMainMarkRefusals.set(result,{request:req,error:mainMarkRefusal});
            if(alreadyHeld===undefined)throw mainMarkRefusalAfterHandback(result,req);
        }
        // A borrowed serial owner still has to return normally through its
        // outer lock callback. Let that caller settle the typed no-dispatch result.
        if(alreadyHeld===undefined&&result?.status==='not-dispatched'&&result.failure?.reason===MARK_UNCONFIRMED)
            throw fail(MARK_UNCONFIRMED);
        if(!incidentPreview&&completedPreviewRoute&&result.transitBlocked!==true&&(result.allowed===true||result.clientChangesConfirmable===true)&&
            isOrdinaryScopedPreview({...req,expectedPreview:result.previewId},completedPreviewRoute.naming)){
            const {previewId}=result;
            scopedPreviewRoutes.delete(previewId);
            scopedPreviewRoutes.set(previewId,completedPreviewRoute.sha256);
            if(scopedPreviewRoutes.size>scopedPreviewRouteLimit)scopedPreviewRoutes.delete(scopedPreviewRoutes.keys().next().value);
        }
        // The existing route has no projection for a native STOP refusal.
        // A STOP was submitted, so it cannot carry the no-dispatch brand.
        if(scopedOutcomes.has(result)&&result.status==='refused')throw fail('REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE');
        if(req.preview&&modeIssue&&result?.transitRefusal===scopedReason.MODE)result.scopedModeIssue=modeIssue;
        if(retire&&req.preview&&req.mode==='online')targetBridges.set(result,baseline.get(req.nodeId).bridge??emptyBridge);
        return result;
    }
    const installDeps={Link,Node,State,L2tpUser,locks:guardedLocks,env,relayGrantStore,createRelayDirect,
        getCleanupConsent: grantDb && (()=>cleanupConsentFor(grantDb.db))};
    const installRelay=createRebuildRelayBackend(installDeps);
    const reattestRelayMain=id=>{
        gate();
        const previewSettled=(linkId,verify,appliedMain)=>runGraph({linkId,preview:true},verify,false,{id,appliedMain});
        return require('./rebuildRelayMainReattest').reattestRelayMain({...installDeps,assertNoRelayAccountIntent,previewSettled},id);
    };
    const recoverRelayInstall=async (id,{actor}={})=>{
        if(!relayInstallEnabled(env))throw fail('REBUILD_L2TP_INSTALL_DISABLED');
        // Only this explicit entry loads the recovery backend. It owns live
        // role/grant checks and cleanup; never fall back to Install.
        const {createRebuildRelayInstallRecovery}=require('./rebuildRelayInstallRecovery');
        return createRebuildRelayInstallRecovery({...installDeps,actor})(id);
    };
    const relayRemoval=createRebuildRelayRemove({Link,Node,State,L2tpUser,locks:guardedLocks,withHeldLock,env,relayGrantStore,createRelayDirect});
    const relayRetire=createRebuildRelayRetire({Link,Node,State,L2tpUser,env,sync,relayGrantStore,locks:guardedLocks,gate,
        retireGraph,checkRetireExits,verifyLinks:verifyRetireLinks,sameProtectedTarget,removal:relayRemoval,guard:guardRetireRemove});
    const relayAccounts=()=>createRebuildRelayAccounts({Link,Node,State,L2tpUser,locks,env,relayGrantStore,resolveRelayBinding,createRelayDirect});
    // The stock provider only joins a confirmed ordinary Apply and does not
    // register a separate public dispatcher. The env opt-in gates runGraph.
    const stockSerialAvailable=serialMainAuthority===undefined&&connect===createTransport;
    const makeSerial=admit=>require('./rebuildSerialApply').createSerialApply({
        Link,Node,State,env,locks:guardedLocks,gate,compose,readStates:(ids,session)=>installedStates(ids,{session}),
        hasStoredAccountExit:(states,verify)=>hasStoredAccountExit(L2tpUser,states,verify),
        syncNodeUsers:(id,options)=>sync.syncRebuildNodeUsersAfterResume(id,options),
        publishedKeyMismatch:inconsistentPublishedKey,admit,
        async invalidate({subscriberPublication=false}={}){
            if(subscriberPublication)await cache.invalidateNodes();
            await cache.invalidateAllSubscriptions();
            require('./cascadeService')._invalidateTopologyCache();
        },
    });
    const serial=typeof serialMainAuthority==='function'&&makeSerial(serialMainAuthority);
    let unreachable;
    const unreachableRemoval=()=>{
        gate();
        // Until the remaining MAIN/node-removal paths are qualified, the
        // explicit operator action is off by default, not a Remove fallback.
        if(env.C3_REBUILD_REMOVE_UNREACHABLE!=='1')throw fail('REBUILD_UNREACHABLE_DISABLED');
        if(!unreachable){
            const {createUnreachableFlow}=require('./rebuildUnreachableFlow');
            const {createUnreachableSnapshot}=require('./rebuildUnreachableSnapshot');
            const {probeUnreachableEndpoint}=require('./rebuildUnreachableProbe');
            const {createUnreachableDependencies}=require('./rebuildUnreachableDependencies');
            const {createUnreachableSettlement}=require('./rebuildUnreachableSettlement');
            const capture=createUnreachableSnapshot({Link,Node});
            unreachable=createUnreachableFlow({locks:guardedLocks,
                gate:()=>{gate();if(env.C3_REBUILD_REMOVE_UNREACHABLE!=='1')throw fail('REBUILD_UNREACHABLE_DISABLED');},
                async snapshot(linkId,{session}={}){
                    const view=await capture(linkId,{session});
                    const query=Node.find({_id:{$in:view.nodeIds}}).select(`_id cascadePortal +${cascadePublicationField}`)
                        .read('primary').maxTimeMS(5000);
                    const cards=await (session?query.session(session):query.readConcern('majority')).lean();
                    if(cards.length!==view.nodeIds.length||cards.some(configuredForPublication))
                        throw fail('REBUILD_UNREACHABLE_SCOPE_UNPROVED');
                    return view;
                },probe:probeUnreachableEndpoint,
                getDependencies:createUnreachableDependencies({Link,Node,State,L2tpUser,env}).inspectLinkRemoval,
                // No host adapter: Confirm settles panel rows only. Any stock
                // Preview/Apply on a reachable node is a separate action.
                settle:createUnreachableSettlement({Link}),
                mongoOnlyPanel:true,
                persistIntent:(record,{retain})=>persistUnreachableIntent(retain,record),
                invalidate:invalidateUnreachable,
            });
        }
        return unreachable;
    };
    return {execute,ordinaryRecoveryPanel,onlineDeleteRecoveryPanel,prepareAppliedProfileSnapshot,captureMissingReserveStock,recomposeLegacy,retireGraph,verifyDraftKcp,verifyDraftTls,verifyDraftRealityFingerprint,locks:guardedLocks,installRelay,recoverRelayInstall,reattestRelayMain,...relayRemoval,...relayRetire,
        observeOrdinaryApply:observation=>runGraph({...observation.selector,preview:true,ordinaryObservation:observation}),
        resolveMainCutover:(id,report)=>mainRecovery(id,false,report),getMainCutover:id=>mainRecovery(id,true),
        resolveMembershipOperation:(id,binding)=>{gate();return membershipRecovery.resolve(id,binding);},
        getMembershipOperation:(id,binding)=>membershipRecovery.get(id,binding),
        previewUnreachableLink:(linkId,principal,progress)=>unreachableRemoval().preview(linkId,principal,progress),
        confirmUnreachableLink:(linkId,principal,progress)=>unreachableRemoval().confirm(linkId,principal,progress),
        ...(serial&&{applySerialMain:linkId=>serial(linkId)}),
        createRelayAccount: input=>relayAccounts().create(input),
        disableRelayAccount: input=>relayAccounts().disable(input),
        deleteRelayAccount: input=>relayAccounts().delete(input),
        setRelayAccountExit: input=>relayAccounts().setExit(input),
        // Reconciliation must acquire the account writer's lock itself; the
        // general mutation guard intentionally refuses a pending account fence.
        reconcileRelayAccounts: ()=>relayAccounts().reconcile()};
}
module.exports={createRebuildService,mainMarkRefusalAfterHandback,mainMarkRefusedBeforeDispatch};
