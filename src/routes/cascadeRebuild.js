'use strict';
const express=require('express');
const {requireScope}=require('../middleware/auth');
const {issuePanelCsrfToken, originMatchesHost, requirePanelCsrf}=require('./panel/csrf');
const {createRebuildService,mainMarkRefusalAfterHandback,mainMarkRefusedBeforeDispatch}=require('../services/rebuildService');
const {stageWriters,nodeId:recoveryNodeId}=require('../services/rebuildOrdinaryRecovery');
const {deleteRecoveryWriters}=require('../services/rebuildOnlineDeleteRecovery');
const {removalRefusalForError}=require('../services/rebuildRemovalPlan');
const {deletionApplied}=require('../services/rebuildDeletionReceipt');
const {noDispatchHandedBack}=require('../services/rebuildLocks');
const {resolveChecks}=require('../services/rebuildMongoOnlyLocks');
const inFlight=require('../services/rebuildInFlight');
const { startPanelOperation, adminAdmissionStatus }=require('../services/panelAdminAdmission');
const {componentFor,previewForError,deleteRefusedBeforeDispatch,liveScopedTransitionUnavailable,guardedTransitRefusal,
    isOrdinaryScopedPreview,defaultExitRefusedBeforeDispatch,incidentLinkHintForError,exactScopedPreview}=require('../services/rebuildCoordinator');
const {formatDefaultExitRefusal}=require('../modules/relay-l2tp/domain/rebuildDefaultExit');
const {isOrdinaryScopedRefusal,portalIdentityRequired,peerIdentityRequired,pythonStdlibMissing,projectNativeTransitRefusal,projectTransitRefusal,
    projectOperationTransitRefusal,activationRefusalCode,scopedUnknownCode,scopedUnknownRefusalForError}=require('../services/rebuildOrdinaryScopedRefusals');
const {projectCutoverFailureDetail,projectRuntimeReadDetail}=require('../services/rebuildOrdinaryScopedNativeDiagnostics');
const {lifecycleScopedRefusal}=require('../services/rebuildClientChanges');
const {projectAgentHealthReason}=require('../services/rebuildAgentHealth');
const {neighborRefusalForError,componentSshUnavailable}=require('../services/rebuildNeighborRefusal');
const {operationRefusalForError}=require('../services/rebuildKcpAdmission');
const {firstApplyRefusalFor}=require('../services/rebuildRelayReserveScope');
const {operationSshFailureForError,publicOperationErrorCode,operationErrorMessage,projectMainDriftRefusal}=require('../services/rebuildOperationErrors');
const {reserveSnapshotRefusalFor,reserveSnapshotMissing,snapshotProfileMismatch,snapshotAccountState,
    isSnapshotWriteUnknown,shortLinkScopeReason,predecessorProfileMismatch}=require('../services/rebuildShortLinkScope');
const { CORE_SNAPSHOT_UNSUPPORTED, CORE_SNAPSHOT_MISMATCH, CORE_SNAPSHOT_UNKNOWN } = require('../services/rebuildCoreSnapshotStatus');
const snapshotMessages = Object.freeze({
    [reserveSnapshotMissing]: 'network.relayReserve.snapshotRequired',
    [snapshotProfileMismatch]: 'network.relayReserve.snapshotProfileMismatch',
    [snapshotAccountState]: 'network.relayReserve.snapshotAccountState',
    ...Object.fromEntries([CORE_SNAPSHOT_UNSUPPORTED, CORE_SNAPSHOT_MISMATCH, CORE_SNAPSHOT_UNKNOWN]
        .map(code => [code, `network.rebuildPreview.operationErrors.${code}`])),
});
const {detectLanguage,t}=require('../middleware/i18n');
const {sessionBinding,resolveSteps,unit}=require('../services/rebuildOperationProgress');
const {createRebuildOperationStore}=require('../services/rebuildOperationStore');
const {publishObservers,applyOperationIds}=require('../services/rebuildOrdinaryApplyObservation');
const {randomUUID}=require('node:crypto');
const {listenerCollisionCode,listenerCollisionForError}=require('../modules/relay-l2tp/domain/rebuildListenerCollision');
function formatListenerCollision(req,res,error){
    const {port,nodeName,inboundTag}=listenerCollisionForError(error)??{};
    const lang=res.locals.lang||detectLanguage(req);
    const code=listenerCollisionCode;
    if(Number.isInteger(port)&&port>0&&port<=65535&&typeof nodeName==='string'&&nodeName.length<=160
        &&nodeName.trim()===nodeName&&/^[\p{L}\p{M}\p{N} ._()#–—-]+(?![\s\S])/u.test(nodeName)
        &&typeof inboundTag==='string'&&/^[a-zA-Z0-9_.-]{1,64}(?![\s\S])/.test(inboundTag)){
        const listenerCollision={port,nodeName,inboundTag};
        const message=t('network.rebuildPreview.listenerCollisionNamed',lang)
            .replace(/\{(port|nodeName|inboundTag)\}/g,(_,key)=>listenerCollision[key]);
        return {code,message,listenerCollision};
    }
    return {code,message:t('network.rebuildPreview.listenerCollision',lang)};
}
const {INVALID_KCP_LINK_SETTINGS}=require('../services/cascadeDraftTransport');
const {saveRebuildDraft}=require('../services/rebuildDraftLink');
const {saveRebuildChainDraft,readRebuildChainDraft,cancelRebuildChainDraft,chainDraftCodes}=require('../services/rebuildChainDraft');
const {checkChainPort,parseChainPortCheck}=require('../services/rebuildChainPortCheck');
const {chainApplyWitness,mountRebuildChainSubscriptionCheck}=require('./rebuildChainSubscriptionCheck');
const publicChainDraftCodes=new Set([...Object.values(chainDraftCodes),'REBUILD_INVALID_REQUEST','REBUILD_INVALID_GEO']);
const {readPublicationDraft,savePublicationDraft,INVALID:publicationInvalid,
    UNSUPPORTED:publicationUnsupported,STALE:publicationStale}=require('../services/rebuildPublicationDraft');
const {readRelayReserveDraft,saveRelayReserveDraft}=require('../services/rebuildRelayReserveDraft');
const {isRebuildEnabled,isRelayReserveEnabled}=require('../services/rebuildMode');
const publicationCodes=new Set([publicationInvalid,publicationUnsupported,publicationStale]);
const {exitRefusalForError,PORTAL_EXIT_INVALID}=require('../services/rebuildExit');
const {authorityReason,projectManagerChecks}=require('../services/rebuildMainManagerChecks');
const {reconcileReason,projectReconcileCheck}=require('../services/rebuildMainReconcileChecks');
const {projectFencePredicate}=require('../services/rebuildMainFenceChecks');
const {projectRecoveryReason,recoveryUnknown}=require('../services/rebuildMainRecoveryDiagnostics');
const {portRefusalForError}=require('../services/rebuildAccountPortPreview');
const {ACCOUNT_EXIT_LAYOUT_LEGACY}=require('../services/rebuildRelayDirect');
const {GEO_CHAIN_UNSUPPORTED,PLAIN_CHAIN_UNVERIFIED,accountExitReason}=require('../modules/relay-l2tp/domain/rebuildAccountExit');
const fail=code=>Object.assign(new Error(code),{code});
const errorField=(error,key)=>{try{return error?.[key];}catch{return undefined;}};
function ownValue(obj,key){
    try{return Object.getOwnPropertyDescriptor(obj,key)?.value;}
    catch{return undefined;}
}
const settledMain=error=>{try{return ownValue(error,'settledMain')===true;}catch{return false;}};
const {observePanelOperation}=require('../services/panelOperationObserver');
const applyId=id=>typeof id==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])$/.test(id);
const applySession=req=>!req.apiKey&&req.session?.authenticated===true&&typeof req.sessionID==='string'&&!!req.sessionID
    &&typeof req.session.adminUsername==='string'&&!!req.session.adminUsername&&originMatchesHost(req)&&[undefined,'same-origin'].includes(req.get('Sec-Fetch-Site'));
const applyStatusLimit=512, applyStatusTtl=inFlight.localReceiptTtl;
const objectId=id=>typeof id==='string'&&/^[a-f\d]{24}(?![\s\S])/i.test(id);
const signedPreview=value=>typeof value==='string'&&/^[a-f0-9]{128}(?![\s\S])/.test(value);
const legacyPreview=value=>typeof value==='string'&&/^[a-f0-9]{64}(?![\s\S])/.test(value);
const portalRestartRequired='REBUILD_RELAY_RESERVE_PORTAL_RESTART_CONFIRMATION_REQUIRED';
const portalCoreUnsupported='REBUILD_RELAY_RESERVE_PORTAL_CORE_UNSUPPORTED';
const portalRestartFields=new Set(['linkId','expectedPreview','acceptPortalRestart']);
function formatPortalCoreRefusal(error,lang){
    const core=ownValue(error,'portalCore');
    const nodeId=ownValue(core,'nodeId'),version=ownValue(core,'version');
    if(!objectId(nodeId)||typeof version!=='string'||!/^\d{1,4}\.\d{1,4}\.\d{1,4}(?![\s\S])/.test(version)){
        return {code:portalCoreUnsupported,message:operationErrorMessage(portalCoreUnsupported,lang)};
    }
    const portalCore={nodeId,version};
    const message=t('network.rebuildPreview.portalRestart.unsupportedCore',lang)
        .replace(/\{(nodeId|version)\}/g,(_,key)=>portalCore[key]);
    return {code:portalCoreUnsupported,message,portalCore};
}
const deleteUnknownCode='REBUILD_DELETE_OUTCOME_UNKNOWN';
const removalPreviewFields=new Set(['linkId','remove']);
const deleteFields=new Set(['linkId','domainLinkId','expectedPreview','acceptClientChanges','expectedTopologyRevision']);
const removalRefusalCodes=new Set([
    'REBUILD_EXIT_IN_USE','REBUILD_LINK_CHANGED','REBUILD_CONFLICTING_LINK_LIFECYCLE','REBUILD_CLIENT_CHANGE',
    'REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY','REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE','REBUILD_MAIN_ROUTING_SERVICE_REQUIRED',
]);
function removalInput(req,preview,operation){
    const body=req.body;
    const linkId=preview?body?.linkId:req.params.id;
    const keys=preview?removalPreviewFields:deleteFields;
    if((preview&&ownValue(body,'remove')!==true)||!objectId(linkId)||body!==undefined&&(!body||Object.getPrototypeOf(body)!==Object.prototype||
        Reflect.ownKeys(body).some(key=>!keys.has(key))))throw fail('REBUILD_INVALID_REQUEST');
    if(!req.is('application/json')&&(req.get('Content-Type')!==undefined||body&&Object.keys(body).length))
        throw fail('REBUILD_INVALID_REQUEST');
    const input={linkId:linkId.toLowerCase(),preview,remove:true,expectedPreview:body?.expectedPreview};
    if(preview)return input;

    for(const key of ['linkId','domainLinkId']){
        if(body&&Object.hasOwn(body,key)&&(!objectId(body[key])||body[key].toLowerCase()!==input.linkId))
            throw fail('REBUILD_INVALID_REQUEST');
    }
    // The older map includes the Classic revision. The Rebuild Preview is still required.
    const revision=body?.expectedTopologyRevision;
    if(revision!==undefined&&revision!==null&&(!Number.isSafeInteger(revision)||revision<0))throw fail('REBUILD_INVALID_REQUEST');
    if(body&&Object.hasOwn(body,'acceptClientChanges')){
        if(!operation||!signedPreview(input.expectedPreview)||!legacyPreview(body.acceptClientChanges))throw fail('REBUILD_INVALID_REQUEST');
        input.acceptClientChanges=body.acceptClientChanges;
    }else{
        if(input.expectedPreview===undefined)throw fail('REBUILD_PREVIEW_REQUIRED');
        if(!signedPreview(input.expectedPreview)&&!legacyPreview(input.expectedPreview))throw fail('REBUILD_INVALID_REQUEST');
    }
    return input;
}
function publicRemovalLabel(value){
    return typeof value==='string'&&value.length<=160&&value.trim()===value&&
        /^[\p{L}\p{M}\p{N}\p{Extended_Pictographic} ._()#–—-]+(?![\s\S])/u.test(value)&&
        !/[a-f0-9]{24,}|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}/i.test(value)?value:undefined;
}
function projectRemovalRefusal(value,linkId){
    const code=ownValue(value,'code');
    if(!removalRefusalCodes.has(code))return;
    const rawNodeId=ownValue(value,'nodeId');
    const nodeId=objectId(rawNodeId)&&rawNodeId.toLowerCase()!==linkId?.toLowerCase()?rawNodeId:undefined;
    const nodeName=publicRemovalLabel(ownValue(value,'nodeName'));
    return {code,...(nodeId&&{nodeId}),...(nodeName&&{nodeName})};
}
function removalReport(result,linkId){
    const {removalFallbacks,removalRefusal,...report}=result;
    report.removal=true;
    if(Object.hasOwn(result,'removalRefusal')){
        const refusal=projectRemovalRefusal(removalRefusal,linkId);
        // An unrecognized or contradictory refusal cannot become approval.
        if(!refusal)return {allowed:false,nodes:[],removal:true};
        report.allowed=false;
        delete report.previewId;
        delete report.clientChangesConfirmable;
        delete report.acceptClientChanges;
        report.removalRefusal=refusal;
    }
    if(Array.isArray(removalFallbacks)&&removalFallbacks.length<=128){
        const rows=removalFallbacks.flatMap(row=>{
            const nodeId=ownValue(row,'nodeId'), tag=ownValue(row,'tag');
            if(!objectId(nodeId)||typeof tag!=='string'||!/^[a-zA-Z0-9_.-]{1,64}(?![\s\S])/.test(tag)||!publicRemovalLabel(tag))return [];
            const nodeName=publicRemovalLabel(ownValue(row,'nodeName')), label=publicRemovalLabel(ownValue(row,'label'));
            return [{nodeId,nodeName:nodeName??'',tag,label:label??''}];
        });
        if(rows.length)report.removalFallbacks=rows;
    }
    return report;
}
function returnedRemovalRefusal(result,linkId){
    // The service's explicit, effect-free refusal result is distinct from a
    // writer outcome. In particular an unknown/rollback must never be cleared.
    const nodes=ownValue(result,'nodes');
    if(ownValue(result,'allowed')!==false||ownValue(result,'removal')!==true||!Array.isArray(nodes)||nodes.length!==0||
        Reflect.ownKeys(result).some(key=>!['allowed','removal','nodes','removalRefusal'].includes(key)))return;
    return projectRemovalRefusal(ownValue(result,'removalRefusal'),linkId);
}
function projectMainRecovery(id, result, journal=false){
    if(!result||ownValue(result,'operationId')!==id||
        (journal&&(ownValue(result,'kind')!=='apply'||ownValue(result,'recovery')!=='main-cutover')))return;
    const status=ownValue(result,'status'), applyOutcome=ownValue(result,'applyOutcome');
    if(!(status==='succeeded'&&applyOutcome==='applied')&&
        (!['unknown','rolled-back','not-dispatched'].includes(status)||applyOutcome!==status))return;
    const reply={operationId:id,status,applyOutcome};
    if(journal)Object.assign(reply,{kind:'apply',recovery:'main-cutover'});
    const reason=ownValue(result,'reason');
    if(!journal&&status==='unknown')reply.reason=projectRecoveryReason(reason)??'resolve:projection';
    const detail=projectCutoverFailureDetail(ownValue(result,'detail'));
    if(status==='unknown'&&detail)reply.detail=detail;

    // MAIN profiles are a closed inventory projection. Never serialize the source rows.
    const profiles=ownValue(result,'profiles');
    if(Array.isArray(profiles)&&profiles.length>0&&profiles.length<=128){
        const projected=[];
        for(let i=0;i<profiles.length;i++){
            const profile=ownValue(profiles,i);
            const nodeId=profile&&ownValue(profile,'nodeId');
            if(typeof nodeId!=='string'||!/^[a-f0-9]{24}(?![\s\S])$/.test(nodeId)||ownValue(profile,'label')!=='main')return reply;
            projected.push({nodeId,label:'main'});
        }
        if(new Set(projected.map(profile=>profile.nodeId)).size===projected.length)reply.profiles=projected;
    }
    return reply;
}
function projectMembershipRecovery(id, result){
    const unknown={operationId:id,status:'unknown',applyOutcome:'unknown',reason:'unconfirmed'};
    if(!result||ownValue(result,'operationId')!==id)return unknown;
    const status=ownValue(result,'status'), applyOutcome=ownValue(result,'applyOutcome');
    if(status==='succeeded'&&applyOutcome==='applied'||status==='not-dispatched'&&applyOutcome===status)
        return {operationId:id,status,applyOutcome};
    if(status!=='unknown'||applyOutcome!==status)return unknown;
    const reason=ownValue(result,'reason');
    if(['evidence-missing','busy','mismatch'].includes(reason))unknown.reason=reason;
    const profiles=ownValue(result,'profiles');
    if(reason==='mismatch'&&Array.isArray(profiles)&&profiles.length<=4){
        const names=profiles.filter(name=>['main','bridge','agent','peer'].includes(name));
        if(names.length&&names.length===profiles.length&&new Set(names).size===names.length)unknown.profiles=names;
    }
    return unknown;
}
// Public projection of rebuildTransitMainApply's failure, not of its wire,
// journal record, or nested exception. Missing details never change outcome.
const mainCutoverPhases=new Set(['agent-stop','main-publication','xray-restart','agent-start','agent-reconcile']);
const mainCutoverReasons=new Set([
    'REBUILD_AGENT_STOP_UNCONFIRMED','REBUILD_AGENT_EXCLUSION_UNPROVED','REBUILD_AGENT_START_UNCONFIRMED',
    reconcileReason,'REBUILD_MAIN_PUBLICATION_UNCONFIRMED','REBUILD_MAIN_RESTART_UNCONFIRMED',
    'REBUILD_MAIN_RUNTIME_UNPROVED','REBUILD_MAIN_LOCK_UNPROVED',authorityReason,
    'REBUILD_MAIN_WIRE_SETTLEMENT','REBUILD_CUTOVER_ARTIFACT_UNPROVED','REBUILD_MAIN_CAS_UNPROVED',
    'REBUILD_NODE_USER_SYNC_UNCONFIRMED','REBUILD_NODE_USER_SYNC_PREPARE_FAILED','REBUILD_NODE_USER_SYNC_FENCE_UNPROVED',
    'REBUILD_NODE_USER_SYNC_PAYLOAD_UNPROVED','REBUILD_MAIN_PROOF_UNCONFIRMED',
    'REBUILD_DIRECT_RECEIPT_UNPROVED','REBUILD_DIRECT_RECEIPT_LAYOUT_UNSUPPORTED',
    'REBUILD_DIRECT_RECEIPT_REQUIRES_NETWORK','REBUILD_DIRECT_RECEIPT_MAIN_DRIFT',
    'REBUILD_DIRECT_RECEIPT_WRITER_EXCLUSION_UNPROVED','REBUILD_DIRECT_RECEIPT_FINAL_UNPROVED',
    'REBUILD_DIRECT_RECEIPT_WRITE_UNCONFIRMED',
]);
function formatAccountPortRefusal(req,res,error){
    const ports=portRefusalForError(error);
    if(ports){
        const lang=res.locals.lang||detectLanguage(req);
        const message=ports.code==='REBUILD_L2TP_ACCOUNT_PORT_COLLISION'
            ?t('network.rebuildPreview.accountExitPortCollision',lang)
                .replace('{protocol}',ports.protocol.toUpperCase()).replace('{port}',ports.port)
            :t('network.rebuildPreview.accountExitPortsUnconfirmed',lang);
        return {...ports,message};
    }
}
function safeFencePredicate(value){
    try{return projectFencePredicate(ownValue(value,'fencePredicate'));}catch{return undefined;}
}
function runtimeReadFailure(refusal){
    const detail=projectRuntimeReadDetail(refusal?.detail);
    if(detail){
        const {reason,nodeId,checkId}=detail;
        return {phase:'read',reason,nodeId,...(checkId&&{checkId})};
    }
}
function formatTransitRefusal(req,res,error,code,{noDispatchConfirmed,activationRefusal}){
    const membership=code==='REBUILD_MEMBERSHIP_OUTCOME_UNKNOWN';
    const scopedUnknown=scopedUnknownRefusalForError(error);
    if(membership||scopedUnknown){
        const reason=membership&&projectAgentHealthReason(ownValue(error,'agentHealthReason'));
        const failure=runtimeReadFailure(scopedUnknown);
        return {code,outcome:'unknown',retryAllowed:false,...(reason&&{reason}),...(failure&&{failure}),
            message:t('network.rebuildPreview.mainCutover.unknown',res.locals.lang||detectLanguage(req))};
    }
    if(code==='REBUILD_MAIN_ROUTING_SERVICE_REQUIRED')return {code,outcome:'not-dispatched',retryAllowed:false,
        message:t('network.rebuildPreview.routingServiceRequired',res.locals.lang||detectLanguage(req))};
    if(code==='REBUILD_LOCK_RELEASE_UNCONFIRMED'&&settledMain(error)){
        const lang=res.locals.lang||detectLanguage(req);
        const fencePredicate=safeFencePredicate(error);
        return {code:'REBUILD_MAIN_CUTOVER_HANDBACK_UNCONFIRMED',outcome:'handback-unconfirmed',retryAllowed:false,
            ...(fencePredicate&&{fencePredicate}),
            message:t('network.rebuildPreview.mainCutover.handbackUnconfirmed',lang)};
    }
    if(code==='REBUILD_MAIN_CUTOVER_RELEASE_BLOCKED'||code==='REBUILD_MAIN_CUTOVER_RELEASE_UNCONFIRMED'){
        const lang=res.locals.lang||detectLanguage(req);
        const unconfirmed=code==='REBUILD_MAIN_CUTOVER_RELEASE_UNCONFIRMED';
        return {code,outcome:unconfirmed?'handback-unconfirmed':'blocked',retryAllowed:false,
            message:t(`network.rebuildPreview.mainCutover.lock.${unconfirmed?'releaseUnconfirmed':'releaseBlocked'}`,lang)};
    }
    // A callback disposition or an exception code alone cannot promise handback.
    if(code==='REBUILD_MAIN_CUTOVER_NOT_DISPATCHED'&&!noDispatchConfirmed)code='REBUILD_MAIN_CUTOVER_UNRESOLVED';
    const outcomes={REBUILD_MAIN_CUTOVER_UNRESOLVED:['unknown','unknown'],
        REBUILD_MAIN_CUTOVER_ROLLED_BACK:['rolled-back','rolledBack'],
        REBUILD_MAIN_CUTOVER_NOT_DISPATCHED:['not-dispatched','notDispatched']};
    const account=code==='REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY';
    if(!Object.hasOwn(outcomes,code)&&code!=='REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE'&&!account)return;
    const lang=res.locals.lang||detectLanguage(req);
    const copy=key=>t(`network.rebuildPreview.mainCutover.${key}`,lang);
    if(code==='REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE'||account){
        const transitRefusal=previewForError(error)?.transitRefusal;
        const diagnostic=projectNativeTransitRefusal(transitRefusal);
        const reason=diagnostic?.code??transitRefusal;
        if(diagnostic?.code===pythonStdlibMissing)return {code:reason,nodeId:diagnostic.detail.nodeId,
            outcome:'not-dispatched',retryAllowed:false,message:t(`network.rebuildPreview.ordinaryScopedRefusals.${reason}`,lang)};
        if(isOrdinaryScopedRefusal(reason)){
            const key=reason===portalIdentityRequired?'portalIdentityRequired'
                :reason===peerIdentityRequired?'peerIdentityRequired':`ordinaryScopedRefusals.${reason}`;
            return {code,reason,outcome:'not-dispatched',retryAllowed:false,message:t(`network.rebuildPreview.${key}`,lang)};
        }
        if(account)return;
        const live=reason===liveScopedTransitionUnavailable, lifecycle=reason===lifecycleScopedRefusal;
        return {code,outcome:'not-dispatched',retryAllowed:false,
            reason:live||lifecycle?reason:guardedTransitRefusal,
            message:lifecycle?t('network.rebuildPreview.portalScopedLifecycleUnavailable',lang):
                live?t('network.rebuildPreview.liveScopedTransitionUnavailable',lang):copy('guardedPreflight')};
    }
    let phase=null,reason=null,checks,checkId,markRefusal;
    try {
        const failure=ownValue(error,'failure');
        if(failure){
            const rawPhase=ownValue(failure,'phase'),rawReason=ownValue(failure,'reason');
            phase=mainCutoverPhases.has(rawPhase)?rawPhase:null;
            reason=mainCutoverReasons.has(rawReason)?rawReason:null;
            // Native MAIN reports the refused mark as a pre-phase reason.
            // Only the existing receipt above can certify handback.
            if(rawPhase===null)markRefusal=projectMainDriftRefusal(rawReason,key=>t(key,lang));
            if(reason===authorityReason)checks=projectManagerChecks(ownValue(failure,'checks'));
            if(reason===reconcileReason&&phase==='agent-reconcile')checkId=projectReconcileCheck(ownValue(failure,'checkId'));
        }
    }catch{/* Unreadable metadata still means an unknown outcome. */}
    const [outcome,label]=outcomes[code];
    const fencePredicate=outcome!=='rolled-back'&&safeFencePredicate(error);
    const sshNodeId=outcome==='not-dispatched'&&activationRefusal?.detail.code==='SCOPE:SSH'&&activationRefusal.detail.nodeId;
    const runtimeFailure=outcome==='not-dispatched'&&runtimeReadFailure(activationRefusal);
    const reserveReason=outcome==='not-dispatched'&&ownValue(error,'reason');
    const unavailable=reserveReason==='REBUILD_PATHS_UNAVAILABLE';
    const busctlFailed=reserveReason==='REBUILD_L2TP_XRAY_BUSCTL_FAILED';
    const reserveReceiptStopped=outcome==='not-dispatched'&&ownValue(error,'reserveReceiptStopped')===true;
    return {code:markRefusal?.code??code,outcome,retryAllowed:false,...(outcome==='not-dispatched'&&{handbackConfirmed:true}),...(fencePredicate&&{fencePredicate}),
        ...(reserveReceiptStopped&&{reserveReceiptStopped:true}),
        ...((unavailable||busctlFailed)&&{reason:reserveReason}),
        failure:runtimeFailure||{phase,reason,...(checks&&{checks}),...(checkId&&{checkId}),...(sshNodeId&&{sshNodeId})},
        message:[copy(reserveReceiptStopped?'reserveReceiptStopped':label),markRefusal?.message,outcome==='unknown'&&phase&&copy(`phase.${phase}`),reason&&copy(`reason.${reason}`),
            checks&&`(${checks.join(', ')})`,sshNodeId&&`${copy('scopedSshUnavailable')} #${sshNodeId}`,
            unavailable&&copy('reservePrimaryUnavailable'),busctlFailed&&operationErrorMessage(reserveReason,lang)].filter(Boolean).join(' ')};
}
// Do not echo arbitrary fingerprint input or any transport diagnostics. This
// is the public label vocabulary, not the version-specific acceptance policy.
const publicFingerprints=new Set(['chrome','firefox','safari','ios','android','edge','360','qq','random','randomized']);
function fingerprintIssueForError(error,code){
    if(code!=='REBUILD_REALITY_FINGERPRINT_UNSUPPORTED')return;
    try{
        const issue=ownValue(error,'fingerprintIssue');
        const endpointId=ownValue(issue,'endpointId'),endpointRole=ownValue(issue,'endpointRole');
        const dialerId=ownValue(issue,'dialerId');
        const endpoint=objectId(endpointId)&&['dialer','listener'].includes(endpointRole)
            ? {endpointId,endpointRole} : endpointId===undefined&&endpointRole===undefined&&objectId(dialerId)?{dialerId}:null;
        if(!endpoint)return;
        const version=ownValue(issue,'version'),fingerprint=ownValue(issue,'fingerprint'),choices=ownValue(issue,'allowed');
        const allowed=[];
        const count=Array.isArray(choices)?ownValue(choices,'length'):0;
        if(Number.isSafeInteger(count)&&count<=publicFingerprints.size){
            for(let i=0;i<count;i++){
                const value=ownValue(choices,i);
                if(['chrome','firefox','safari'].includes(value)&&!allowed.includes(value))allowed.push(value);
            }
        }
        return {...endpoint,version:typeof version==='string'&&/^\d{1,4}\.\d{1,4}\.\d{1,4}(?![\s\S])/.test(version)?version:null,
            fingerprint:publicFingerprints.has(fingerprint)?fingerprint:'unknown',allowed};
    }catch{return undefined;}
}
// API and panel clients use the same localized, plain-text refusal. Only typed
// data from the admission policy is included, never raw runtime/driver errors.
function formatOperationRefusal(req,res,error){
    const refusal=operationRefusalForError(error);
    if(!refusal)return;
    const lang=res.locals.lang||detectLanguage(req);
    const copy=(template,values)=>template.replace(/\{(\w+)\}/g,(_,key)=>values[key]??'');
    const versionCopy=key=>t(`network.rebuildKcpVersion${key}`,lang);
    const {code,minimumVersion}=refusal;
    if(!refusal.issues)return {code,message:versionCopy('PreviewChanged')};
    const transportCopy=t(code==='REBUILD_L2TP_KCP_LISTENER_UNSUPPORTED'
        ?'network.rebuildKcpL2tpListenerUnsupported':'network.rebuildKcpUdpPortConflict',lang);
    const issues=refusal.issues.map(issue=>({ ...issue,message:copy(minimumVersion
        ?versionCopy(issue.reason==='too_old'?'TooOld':'Unknown'):transportCopy, {...issue,minimumVersion}) }));
    return {code,...(minimumVersion&&{minimumVersion}),issues,message:issues.map(issue=>issue.message).join(' ')};
}
// Mounted ONLY in rebuild, behind regular requireAuth. API key credentials are
// scope checked; session writes also need the panel's actual CSRF token.
function routerForRebuild({env=process.env,service=createRebuildService({env}),Link=require('../models/cascadeLinkModel'),Node=require('../models/hyNodeModel'),
    State=require('../modules/relay-l2tp/models/relayL2tpStateModel'),
    operations=createRebuildOperationStore(),operationSessionSecret,admitPanel=startPanelOperation,
    recoveryAdmin}={}){
 const router=express.Router(), write=[requireScope('nodes:write'),(req,res,next)=>req.apiKey?next():requirePanelCsrf(req,res,next)], read=requireScope('nodes:read');
 // Process-local, session-bound observations. Active IDs remain until work
 // returns. Durable recovery receipts live with the retained writer protocol.
 const applyStatuses=new Map(), deleteStatuses=new Map(), resolveStatuses=new Map();
 const pruneStatuses=statuses=>{
    const now=Date.now();
    for(const [id,row] of statuses)if(row.expires<=now)statuses.delete(id);
 };
 const journalBinding=req=>applySession(req)&&sessionBinding(req.sessionID,req.session.adminUsername,
        operationSessionSecret??env.SESSION_SECRET??require('../../config').SESSION_SECRET);
 const watch=(req,outcome,kind,id)=>{
    if(req.get?.('X-Rebuild-Operation-Journal')!=='1'||!applyId(id))return;
    // An opt-in observer only. Its storage is not consulted for business admission.
    try{
        const binding=journalBinding(req);
        if(binding){
            outcome.progress=operations.track(id,binding,kind);
            if(kind==='delete'&&outcome.progress)outcome.flight?.identify(req,id,'journal',binding,outcome.progress);
        }
    }catch{/* Journal failure does not change the original route. */}
 };
 const observe=(req,outcome,kind,firstStep)=>{
    outcome.progress=observePanelOperation(req,kind,{operations,binding:journalBinding,firstStep});
    return outcome.progress;
 };
 const done=(outcome,result,status='succeeded')=>{record(outcome,status);return result;};
 const timed=(outcome,fn)=>require('../services/rebuildOperationTiming').withOperationTiming(outcome.progress,fn);
 const record=(outcome,status,transitRefusal)=>{
    if(outcome.applyRow&&status==='unknown'&&transitRefusal?.code===scopedUnknownCode){
        const detail=projectCutoverFailureDetail(transitRefusal.detail);
        if(detail)outcome.applyRow.transitRefusal={code:scopedUnknownCode,detail};
    }
    if(outcome.progress)void outcome.progress.finish(status,transitRefusal,outcome.applyRow?.ordinaryObservation).catch(()=>{});
 };
 const admit=async(req,outcome,operation,claim)=>{
    if(req.apiKey){claim?.();return;}
    const admitted=await admitPanel(req,operation,{},claim);
    outcome.finishAdmission=admitted.finish;
 };
 const wrap=(fn,kind)=>async(req,res)=>{
    const outcome={};
    if(kind)outcome.flight=inFlight.begin(kind,{requireWriterStart:true});
    let result;
    try{result=await inFlight.observing(outcome.flight,()=>fn(req,outcome));}catch(e){
        const admissionStatus=adminAdmissionStatus(e);
        if(admissionStatus)return res.status(admissionStatus).json({error:{code:e.code}});
        const rawCode=errorField(e,'code');
        const code=rawCode===INVALID_KCP_LINK_SETTINGS?rawCode:typeof rawCode==='string'&&rawCode!=='REBUILD_RETIRE_NEIGHBOR_REFUSED'&&/^(?:REBUILD_|L2TP_FOLLOW_RELAY_)[A-Z0-9_]+(?![\s\S])/.test(rawCode)?rawCode:'REBUILD_FAILED';
        const accountKey=[GEO_CHAIN_UNSUPPORTED,PLAIN_CHAIN_UNVERIFIED].includes(code)?accountExitReason(code):null;
        const lang=res.locals.lang||detectLanguage(req);
        const prerequisite=(outcome.reserveDraft||outcome.preview&&!outcome.removal&&req.path==='/rebuild/preview')
            ?reserveSnapshotRefusalFor(e):undefined;
        // The coordinator reserves this code for a refusal before reserve activation.
        const restartRefusal=outcome.portalRestartApply&&code===portalRestartRequired;
        const preDispatchDelete=kind==='delete'&&deleteRefusedBeforeDispatch(e,outcome.deleteInput);
        const markRefusal=projectMainDriftRefusal(rawCode,key=>t(key,lang));
        const markHandback=!!markRefusal&&mainMarkRefusedBeforeDispatch(e,outcome.deleteInput??outcome.applyInput);
        if(markHandback)outcome.noDispatchConfirmed=true;
        const refusal=(markHandback?{...markRefusal,outcome:'not-dispatched',handbackConfirmed:true,retryAllowed:false}:markRefusal)
            ??(prerequisite?{code:prerequisite.code,message:snapshotMessages[prerequisite.code]
            ?t(snapshotMessages[prerequisite.code],lang)
            :prerequisite.names.length ? t('network.relayReserve.identityRequiredNamed',lang)
                .replace('{nodes}',()=>prerequisite.names.join(lang==='zh-CN'?'、':', '))
            :t('network.relayReserve.identityRequired',lang)}:undefined)
            ??(restartRefusal?{code,outcome:'not-dispatched',message:operationErrorMessage(code,lang)}:undefined)
            ??((kind==='apply'||preDispatchDelete)&&code==='REBUILD_ORDINARY_RECOVERY_BINDING_UNSAVED'?
                {code,outcome:'not-dispatched',message:t(kind==='delete'?'network.ordinaryApplyRecovery.deleteBindingUnsaved':
                    'network.ordinaryApplyRecovery.bindingUnsaved',lang)}:undefined)
            ??(preDispatchDelete&&code==='REBUILD_DELETE_RECOVERY_UNPROVED'?
                {code,outcome:'not-dispatched',message:t('network.ordinaryApplyRecovery.deleteRecovery.peerPreflightUnproved',lang)}:undefined)
            ??(code===portalCoreUnsupported&&outcome.preview&&!outcome.removal&&req.path==='/rebuild/preview'
                ?formatPortalCoreRefusal(e,lang):undefined)
            ??(code===ACCOUNT_EXIT_LAYOUT_LEGACY?{code,retryAllowed:false,
            message:t('network.rebuildPreview.accountExitLayoutLegacy',res.locals.lang||detectLanguage(req))}:undefined)
            ??(accountKey?{code,message:t(`network.rebuildPreview.${accountKey}`,res.locals.lang||detectLanguage(req))}:undefined)
            ??formatAccountPortRefusal(req,res,e)??formatTransitRefusal(req,res,e,code,outcome)
            ??exitRefusalForError(e)??formatOperationRefusal(req,res,e)??neighborRefusalForError(e)
            ??formatDefaultExitRefusal(e,key=>t(key,res.locals.lang||detectLanguage(req)));
        const sourcePreview=previewForError(e);
        const preview=outcome.removal&&sourcePreview?removalReport(sourcePreview,outcome.removalLinkId):sourcePreview;
        const detail=outcome.removal&&(outcome.removalRefusal??projectRemovalRefusal(removalRefusalForError(e),outcome.removalLinkId)??preview?.removalRefusal);
        const removalRefusal=detail?.code===code?detail:undefined;
        const fingerprintIssue=fingerprintIssueForError(e,code);
        let error=refusal;
        if(!error){
            if(code===listenerCollisionCode)error=formatListenerCollision(req,res,e);
            else {
                const observed=operationSshFailureForError(e);
                const requestedLink=req.body?.linkId??req.body?.domainLinkId;
                const removeHint=observed?.incidentLinkId&&objectId(requestedLink)&&requestedLink.toLowerCase()===observed.incidentLinkId
                    && req.path==='/rebuild/preview'&&env.C3_REBUILD_REMOVE_UNREACHABLE==='1'&&!req.apiKey&&req.session?.authenticated===true;
                const sshFailure=observed&&{nodeId:observed.nodeId,...(observed.nodeName&&{nodeName:observed.nodeName}),...(removeHint&&{removeHint:true})};
                // This projection is display/API vocabulary only; settlement
                // and HTTP status below use the original operation code.
                const directCode=(outcome.removal&&code===deleteUnknownCode)||publicationCodes.has(code)
                    ||outcome.chainDraft&&publicChainDraftCodes.has(code);
                const publicCode=code===componentSshUnavailable||code===portalRestartRequired?'REBUILD_FAILED':directCode?code:publicOperationErrorCode(code);
                const message=operationErrorMessage(publicCode,lang,sshFailure);
                error={code:publicCode,...(sshFailure&&{sshFailure}),...(message&&{message})};
            }
        }
        if(removalRefusal)error={code,removalRefusal};
        // Advisory fields are confined to this read-only Preview route. Neither
        // an error's raw properties nor any request-supplied hint can mint one.
        if(outcome.preview&&!outcome.removal&&req.path==='/rebuild/preview'){
            const firstApply=applySession(req)&&firstApplyRefusalFor(e,outcome.previewInput);
            if(firstApply&&objectId(req.body?.linkId)&&req.body.linkId.toLowerCase()===firstApply.anchorLinkId&&
                (req.body.reserveNodeId===undefined||objectId(req.body.reserveNodeId)&&
                    req.body.reserveNodeId.toLowerCase()===firstApply.reserveNodeId)){
                error={code:'REBUILD_RELAY_RESERVE_FIRST_APPLY_REQUIRED',message:t('network.relayReserve.firstApplyRequired',lang),
                    previewGuidance:firstApply};
            }else if(code==='REBUILD_NODE_SELECTION_DISABLED'){
                const hint=incidentLinkHintForError(e);
                if(hint&&objectId(req.body?.nodeId)&&hint.nodeId===req.body.nodeId.toLowerCase()&&objectId(hint.linkId))
                    error={...error,previewGuidance:{kind:'incident-link',nodeId:hint.nodeId,linkId:hint.linkId}};
            }else if(code==='REBUILD_SHORT_LINK_SCOPE_UNPROVED'&&shortLinkScopeReason(e)===predecessorProfileMismatch){
                error={...error,previewGuidance:{kind:'short-link-scope',reason:predecessorProfileMismatch},
                    message:t(`network.rebuildPreview.previewGuidance.shortLinkReasons.${predecessorProfileMismatch}`,lang)};
            }
        }
        // Track local validation separately from errors thrown by the writer.
        // Node-selected and consented Apply can recheck mKCP after staging or
        // preparation; the diagnostic's type alone does not prove its phase.
        if(outcome.applyRow&&outcome.rolledBack){
            outcome.applyRow.status='rolled-back';
        }else if(outcome.applyRow&&(!outcome.applyStarted||refusal?.outcome==='not-dispatched'||preview||listenerCollisionForError(e)||fingerprintIssue
            ||code==='REBUILD_PREVIEW_REQUIRED'||code==='REBUILD_NODE_SELECTION_DISABLED'
            ||defaultExitRefusedBeforeDispatch(e,outcome.applyInput)
            ||(!outcome.lateKcpCheck&&operationRefusalForError(e)))){
            outcome.applyRow.status='not-dispatched';
        }
        const deleteOperation=outcome.deleteOperation;
        const deleteRefused=(outcome.removal&&markHandback)||(deleteOperation&&(outcome.applyStarted
            ? outcome.removalRefusal||preDispatchDelete : code==='REBUILD_INVALID_REQUEST'||code==='REBUILD_PREVIEW_REQUIRED'));
        if(deleteOperation&&deleteRefused)deleteOperation.row.status='not-dispatched';
        if(kind==='delete')outcome.uncertain=outcome.applyStarted&&!deleteRefused&&
            !outcome.removalRefusal&&!preDispatchDelete&&code!=='REBUILD_BUSY';
        if(kind==='apply')outcome.uncertain=outcome.applyStarted&&!outcome.applySelecting&&!outcome.rolledBack&&
            !outcome.noDispatchConfirmed&&outcome.applyRow?.status!=='not-dispatched'&&code!=='REBUILD_BUSY'&&
            !preview&&refusal?.outcome!=='not-dispatched';
        if(kind==='unreachable-confirm')outcome.uncertain=outcome.applyStarted&&[
            'REBUILD_LOCK_RELEASE_UNCONFIRMED','REBUILD_LOCK_LOST','REBUILD_UNREACHABLE_APPLY_UNKNOWN',
            'REBUILD_UNREACHABLE_SETTLEMENT_UNKNOWN','REBUILD_UNREACHABLE_COMMITTED_CLEANUP_FAILED',
            'REBUILD_UNREACHABLE_HOST_OUTCOME_UNKNOWN','REBUILD_UNREACHABLE_OBSERVER_CLOSE_UNCONFIRMED',
            'REBUILD_UNREACHABLE_HOST_CLOSE_UNCONFIRMED','REBUILD_FAILED',
        ].includes(code);
        const disposition=outcome.rolledBack?'rolled-back':outcome.preview||prerequisite||restartRefusal||outcome.applyRow?.status==='not-dispatched'||outcome.noDispatchConfirmed===true||deleteRefused?'refused':'unknown';
        const transitRefusal=outcome.activationRefusal??projectNativeTransitRefusal(preview?.transitRefusal)
            ??projectOperationTransitRefusal(scopedUnknownRefusalForError(e),disposition);
        record(outcome,outcome.snapshotWrite||isSnapshotWriteUnknown(e)?'unknown':disposition,transitRefusal);
        const status=code==='REBUILD_APPLY_STATUS_FULL'?429:code==='REBUILD_PREVIEW_REQUIRED'?428:
            code==='REBUILD_LINK_NOT_FOUND'||outcome.chainDraft&&code===chainDraftCodes.notFound?404:
            outcome.chainDraft&&[chainDraftCodes.unavailable,chainDraftCodes.unknown].includes(code)?503:
            (['REBUILD_INVALID_REQUEST',PORTAL_EXIT_INVALID,INVALID_KCP_LINK_SETTINGS,publicationInvalid].includes(code)
                ||outcome.chainDraft&&code==='REBUILD_INVALID_GEO')?400:409;
        return res.status(status).json({error,...(outcome.operationId&&{operationId:outcome.operationId,
            applyOutcome:outcome.applyRow?.status??outcome.applyOutcome??'unknown'}),
            ...(deleteOperation&&{operationId:deleteOperation.id,kind:'delete',deleteOutcome:deleteOperation.row.status}),
            ...(outcome.linkId?{desiredSaved:true,linkId:outcome.linkId,...outcome.priorityAdjustment}:{}),...(preview?{preview}:{}),
            ...(transitRefusal?{transitRefusal}:{}),...(fingerprintIssue?{fingerprintIssue}:{})});
    }finally{
        if(outcome.applyRow)outcome.applyRow.expires=Date.now()+applyStatusTtl;
        if(outcome.deleteOperation)outcome.deleteOperation.row.expires=Date.now()+applyStatusTtl;
        outcome.flight?.finish(outcome.uncertain===true);
        outcome.finishAdmission?.();
    }
    // A closed socket must not reclassify a completed writer as unknown.
    return res.json(result);
 };
 const installLinkIntent='l2tp-install-link-observation';
 const reserveAddIntents=['reserve-add-observation','reserve-add-preview'];
 const reserveFirstApplyIntent='reserve-first-apply-preview';
 const previewOnlyIntents=[installLinkIntent,...reserveAddIntents,reserveFirstApplyIntent];
 const rejectPreviewOnlyIntent=wrap(()=>{throw fail('REBUILD_INVALID_REQUEST');});
 // Reject before any route starts a journal, checks a lock or reads topology.
 router.use((req,res,next)=>{
    if(!previewOnlyIntents.includes(req.body?.intent)||(req.method==='POST'&&req.path==='/rebuild/preview'))return next();
    return rejectPreviewOnlyIntent(req,res);
 });
 const run=async(req,preview=false,remove=false,allowNode=false,allowConsent=false,outcome)=>{
  const body=req.body, expectedPreview=body?.expectedPreview;
  if(previewOnlyIntents.includes(body?.intent))throw fail('REBUILD_INVALID_REQUEST');
  const startingApply=lateKcpCheck=>{
    if(outcome&&!preview){outcome.applyStarted=true;outcome.lateKcpCheck=lateKcpCheck;}
  };
  const consent=body&&Object.hasOwn(body,'acceptClientChanges');
  const portalConsent=body&&Object.hasOwn(body,'acceptPortalRestart');
  if(portalConsent&&(!outcome?.portalRestartRoute||preview||remove||consent||!req.is('application/json')||
      Object.getPrototypeOf(body)!==Object.prototype||Reflect.ownKeys(body).some(key=>!portalRestartFields.has(key))||
      !objectId(body.linkId)||!signedPreview(expectedPreview)||!legacyPreview(body.acceptPortalRestart)))throw fail('REBUILD_INVALID_REQUEST');
  if(consent&&(!allowConsent||preview||remove||!req.is('application/json')||Object.getPrototypeOf(body)!==Object.prototype||
      typeof expectedPreview!=='string'||!/^[a-f0-9]{128}(?![\s\S])/.test(expectedPreview)||
      typeof body.acceptClientChanges!=='string'||!/^[a-f0-9]{64}(?![\s\S])/.test(body.acceptClientChanges)))throw fail('REBUILD_INVALID_REQUEST');
  const confirmation=consent?{acceptClientChanges:body.acceptClientChanges}:portalConsent?{acceptPortalRestart:body.acceptPortalRestart}:{};
  const observed=outcome?.progress?{progress:outcome.progress}:{};
  const executeSelected=(input,verify)=>{
    if(outcome&&preview)outcome.previewInput=input;
    if(verify===undefined&&!preview&&!remove&&!portalConsent&&outcome?.operationId&&isOrdinaryScopedPreview(input,!!consent)){
        input.scopedOperationId=outcome.operationId;
    }
    if(outcome&&!preview&&!remove){
        if(outcome.operationId)applyOperationIds.set(input,outcome.operationId);
        if(applyId(outcome.operationId)&&req.get('X-Rebuild-Operation-Journal')==='1'&&!consent&&!portalConsent)
            stageWriters.set(input,rows=>outcome.progress?.saveOrdinaryStages?.(rows));
        outcome.applyInput=input;
        outcome.flight?.selectLink(input.linkId);
        if(!consent&&!portalConsent&&outcome.applyRow)publishObservers.set(input,observation=>{outcome.applyRow.ordinaryObservation=observation;});
    }
    return verify===undefined?service.execute(input):service.execute(input,verify);
  };
  if(body&&Object.hasOwn(body,'nodeId')){
    if(!allowNode||!req.is('application/json')||Object.getPrototypeOf(body)!==Object.prototype||!objectId(body.nodeId)||
        Object.keys(body).some(key=>key!=='nodeId'&&(preview||!['expectedPreview','acceptClientChanges'].includes(key))))throw fail('REBUILD_INVALID_REQUEST');
    if(!preview&&expectedPreview===undefined)throw fail('REBUILD_PREVIEW_REQUIRED');
    if(!preview&&(typeof expectedPreview!=='string'||!/^[a-f0-9]{128}(?![\s\S])/.test(expectedPreview)))throw fail('REBUILD_INVALID_REQUEST');
    startingApply(true);
    return executeSelected({nodeId:body.nodeId.toLowerCase(),nodeSelection:true,preview,expectedPreview,
        ...(env.C3_REBUILD_REMOVE_UNREACHABLE!=='1'&&{clientConfirmationOnly:true}),...confirmation,...observed,
        ...(!preview&&consent&&outcome?.membershipRecovery&&{membershipRecovery:outcome.membershipRecovery})});
  }
  const linkId=req.params.id??body?.linkId??body?.domainLinkId;
  if(linkId!==undefined&&!objectId(linkId))throw fail('REBUILD_INVALID_REQUEST');
  if(!preview && expectedPreview===undefined)throw fail('REBUILD_PREVIEW_REQUIRED');
  // Accept the previous format only so a pre-restart token gets a stale-preview conflict.
  if(expectedPreview!==undefined && (typeof expectedPreview!=='string'||!/^(?:[a-f0-9]{64}|[a-f0-9]{128})$/.test(expectedPreview)))throw fail('REBUILD_INVALID_REQUEST');
  if (consent && (!linkId || Object.keys(body).some(key=>!['linkId','domainLinkId','expectedPreview','acceptClientChanges'].includes(key)) ||
      [body.linkId,body.domainLinkId].some(value=>value!==undefined && (!objectId(value)||value.toLowerCase()!==linkId.toLowerCase()))))
      throw fail('REBUILD_INVALID_REQUEST');
  if(linkId){
    if(outcome?.portalRestartRoute&&!preview&&!remove&&body?.remove!==true&&!consent&&signedPreview(expectedPreview)){
        outcome.portalRestartApply=true;
    }
    startingApply(consent);
    const input={linkId:linkId.toLowerCase(),preview,remove,expectedPreview,...confirmation,...observed};
    return executeSelected(input);
  }
  // Unscoped Apply is only unambiguous if the DB contains one component.
  if(remove)throw fail('REBUILD_INVALID_REQUEST');
  startingApply(false);
  if(outcome&&!preview)outcome.applySelecting=true;
  return service.locks.run(async verify=>{
    const all=await Link.find({active:true}).select('_id portalNode bridgeNode').sort({_id:1}).lean();
    if(!all.length)throw fail('REBUILD_LINK_NOT_FOUND');
    const seen=new Set(componentFor(all,[String(all[0].portalNode)]));
    if(all.some(l=>!seen.has(String(l.portalNode))))throw fail('REBUILD_SELECT_COMPONENT');
    const input={linkId:String(all[0]._id),preview,remove,expectedPreview,...observed};
    // The selection above reads inventory only. Keep the existing public
    // status, but do not retain an advisory unknown until we hand off.
    if(outcome&&!preview)outcome.applySelecting=false;
    return executeSelected(input,verify);
  });
 };
 // The transfer-drafts token route is disabled in rebuild. Reread the same
 // panel-session token used by the page and write guard, never an API-key token.
 router.get('/rebuild/csrf-token',read,(req,res)=>{
    res.set('Cache-Control','no-store');
    res.removeHeader('Access-Control-Allow-Origin');
    if(req.apiKey || !req.session?.authenticated) return res.sendStatus(403);
    const site=req.get('Sec-Fetch-Site');
    if((site && site!=='same-origin') || !originMatchesHost(req)) return res.sendStatus(403);
    return res.json({csrfRequired:true,csrfToken:issuePanelCsrfToken(req)});
 });
 const lockNoStore=(req,res,next)=>{res.set('Cache-Control','no-store');res.removeHeader('Access-Control-Allow-Origin');next();};
 const draftOrigin=(req,res,next)=>{
    if(!req.apiKey&&(!originMatchesHost(req)||![undefined,'same-origin'].includes(req.get('Sec-Fetch-Site'))))
        return res.sendStatus(403);
    next();
 };
 if(isRelayReserveEnabled(env)){
    const path='/rebuild/relay-reserve/:id', models={Node,Link,State,allowSimpleFork:true};
    const selected=req=>{
        if(!objectId(req.params.id))throw fail('REBUILD_INVALID_REQUEST');
        return req.params.id.toLowerCase();
    };
    router.get(path,lockNoStore,read,draftOrigin,wrap(req=>readRelayReserveDraft(models,selected(req))));
    router.put(path,lockNoStore,...write,draftOrigin,wrap(async(req,outcome)=>{
        if(!req.is('application/json'))throw fail('REBUILD_INVALID_REQUEST');
        await admit(req,outcome,'rebuild-reserve-draft');
        outcome.reserveDraft=true;
        const progress=observe(req,outcome,'reserve-draft');
        return done(outcome,await saveRelayReserveDraft({service,...models},selected(req),req.body,progress));
    }));
 }
 if(isRebuildEnabled(env)){
    const chainPath='/rebuild/chain-drafts', models={service,Link,Node,State,env};
    // Unlike generic link CRUD, batches are private to their panel session
    // and actor. An API-key scope cannot substitute for that ownership.
    const chainSession=(req,res,next)=>applySession(req)?next():res.sendStatus(403);
    router.chainCheckRouter=express.Router({caseSensitive:true,strict:true});
    mountRebuildChainSubscriptionCheck(router.chainCheckRouter,{Link,read,chainSession,lockNoStore,draftOrigin,applyStatuses,journalBinding});
    const chainRoute=fn=>wrap((req,outcome)=>{
        outcome.chainDraft=true;
        return fn(req,journalBinding(req),outcome);
    });
    router.post('/rebuild/chain-ports/check',lockNoStore,requireScope('nodes:write'),chainSession,requirePanelCsrf,wrap(async(req,outcome)=>{
        outcome.chainDraft=true;
        if(!req.is('application/json'))throw fail('REBUILD_INVALID_REQUEST');
        const input=parseChainPortCheck(req.body);
        // Use the draft's current-admin check without starting a journal or a writer.
        await admit(req,outcome,'rebuild-chain-draft');
        return checkChainPort(Node,input);
    }));
    router.post(chainPath,lockNoStore,requireScope('nodes:write'),chainSession,requirePanelCsrf,chainRoute(async(req,owner,outcome)=>{
        if(!req.is('application/json'))throw fail('REBUILD_INVALID_REQUEST');
        await admit(req,outcome,'rebuild-chain-draft');
        const progress=observe(req,outcome,'chain-draft');
        return done(outcome,await saveRebuildChainDraft({...models,progress},owner,req.body));
    }));
    router.get(`${chainPath}/:batchId`,lockNoStore,read,chainSession,draftOrigin,chainRoute((req,owner)=>
        readRebuildChainDraft(models,owner,req.params.batchId)));
    router.delete(`${chainPath}/:batchId`,lockNoStore,requireScope('nodes:write'),chainSession,requirePanelCsrf,chainRoute(async(req,owner,outcome)=>{
        if(req.get('Content-Type')&&!req.is('application/json')||req.body!==undefined&&
            (!req.body||Object.getPrototypeOf(req.body)!==Object.prototype||Reflect.ownKeys(req.body).length))throw fail('REBUILD_INVALID_REQUEST');
        await admit(req,outcome,'rebuild-chain-draft');
        return cancelRebuildChainDraft(models,owner,req.params.batchId);
    }));
    const path='/rebuild/portals/:id/publication';
    const publicationModels=req=>{
        if(!objectId(req.params.id))throw fail(publicationInvalid);
        return {Node,Link,portalId:req.params.id.toLowerCase()};
    };
    router.get(path,lockNoStore,read,draftOrigin,wrap(req=>readPublicationDraft(publicationModels(req))));
    router.put(path,lockNoStore,...write,draftOrigin,wrap(async(req,outcome)=>{
        if(!req.is('application/json'))throw fail(publicationInvalid);
        const models=publicationModels(req);
        await admit(req,outcome,'rebuild-portal-publication');
        return savePublicationDraft({service,...models},req.body);
    }));
 }
 router.get('/rebuild/lock',lockNoStore,requireScope('nodes:write'),wrap(req=>{
    const panelInspector=applySession(req);
    return service.locks.status({inspectCutover:!req.apiKey&&req.session?.authenticated===true&&originMatchesHost(req)
        && [undefined,'same-origin'].includes(req.get('Sec-Fetch-Site')),inspectMembership:panelInspector,
        inspectHeldOperation:panelInspector});
 }));
 router.post('/rebuild/held-operations/:id/resolve',lockNoStore,requireScope('nodes:write'),(req,res,next)=>{
    const origin=req.get('Origin');
    if(!applySession(req)||!origin||origin==='null')return res.sendStatus(403);
    try { if(new URL(origin).origin!==origin)return res.sendStatus(403); }
    catch { return res.sendStatus(403); }
    return requirePanelCsrf(req,res,next);
 },async(req,res)=>{
    const operationId=req.params.id, body=req.body;
    if(!applyId(operationId)||!req.is('application/json')||!body||Object.getPrototypeOf(body)!==Object.prototype||Reflect.ownKeys(body).length)
        return res.status(400).json({error:{code:'REBUILD_INVALID_REQUEST'}});
    let admission;
    try { admission=await admitPanel(req,'rebuild-resolve',{}); }
    catch(e){
        const status=adminAdmissionStatus(e);
        if(!status)throw e;
        return res.status(status).json({error:{code:e.code}});
    }
    const inconclusive=check=>({operationId,outcome:'not-proved',retryAllowed:false,check});
    try {
        const reply=await service.locks.resolveMongoOnly?.(operationId);
        if(reply?.operationId===operationId&&reply.retryAllowed===false){
            if(['committed','not-committed'].includes(reply.outcome)&&reply.check===undefined)
                return res.json({operationId,outcome:reply.outcome,retryAllowed:false});
            if(reply.outcome==='not-proved'&&resolveChecks.includes(reply.check))
                return res.json(inconclusive(reply.check));
        }
        return res.json(inconclusive('row'));
    } catch { return res.json(inconclusive('row')); }
    finally { admission.finish(); }
 });
 router.post('/rebuild/unlock',...write,wrap(req=>service.locks.unlock(req.body?.token)));
 const unreachableSession=(req,res,next)=>{
     if(req.apiKey||req.session?.authenticated!==true||typeof req.sessionID!=='string'||
         typeof req.session.adminUsername!=='string')return res.sendStatus(403);
     return requirePanelCsrf(req,res,next);
 };
 for(const action of ['preview','confirm'])router.post(`/rebuild/links/:id/remove-unreachable/${action}`,
     lockNoStore,requireScope('nodes:write'),unreachableSession,wrap(async(req,outcome)=>{
         const confirm=action==='confirm';
         const body=req.body;
         if(!objectId(req.params.id)||!req.is('application/json')||!body||Object.getPrototypeOf(body)!==Object.prototype||
             Object.keys(body).some(key=>!confirm||!['token','panelOnly'].includes(key))||
             (confirm&&(!Object.hasOwn(body,'token')||typeof body.token!=='string'||!/^[a-f0-9]{64}(?![\s\S])/.test(body.token)||
                 (Object.hasOwn(body,'panelOnly')&&body.panelOnly!==true))))throw fail('REBUILD_INVALID_REQUEST');
         const principal={actor:req.session.adminUsername,sessionId:req.sessionID};
         if(confirm)await admit(req,outcome,'rebuild-unreachable-confirm');
         const progress=observe(req,outcome,confirm?'unreachable-confirm':'unreachable-preview');
         if(!confirm)outcome.preview=true;
         if(confirm){
             if(progress){
                 try{outcome.flight?.identify(req,req.get('X-Rebuild-Operation-Id'),'journal',journalBinding(req),progress);}
                 catch{/* Observation never changes dispatch. */}
             }
             outcome.applyStarted=true;
         }
         const id=req.params.id.toLowerCase();
         if(confirm)outcome.flight?.selectLink(id);
         const result=confirm?await service.confirmUnreachableLink(id,{...principal,...body},progress)
             :await service.previewUnreachableLink(id,principal,progress);
         return done(outcome,result,confirm||result.mode==='ordinary'||result.token?'succeeded':'refused');
     },action==='confirm'?'unreachable-confirm':undefined));
 router.post('/rebuild/release-cutover',lockNoStore,requireScope('nodes:write'),(req,res,next)=>{
    if(req.apiKey)return res.sendStatus(403);
    return requirePanelCsrf(req,res,next);
 },wrap(async (req,outcome)=>{
    if(!req.is('application/json')||!req.body||Object.keys(req.body).length!==1||
        !Object.hasOwn(req.body,'releaseTicket')||typeof req.body.releaseTicket!=='string')throw fail('REBUILD_INVALID_REQUEST');
    await admit(req,outcome,'rebuild-cutover-release');
    const result=await service.locks.releaseCutover(req.body.releaseTicket);
    return {...result,message:t('network.rebuildPreview.mainCutover.lock.released',detectLanguage(req))};
 }));
 router.get('/rebuild/operations/:id',lockNoStore,read,async(req,res)=>{
    if(!applySession(req))return res.sendStatus(403);
    const id=req.params.id;
    if(!applyId(id))return res.sendStatus(404);
    const reply=body=>{
        if(['succeeded','not-dispatched','rolled-back'].includes(body.status))inFlight.confirmed('apply',id,req);
        return res.json(body);
    };
    const resolve=resolveStatuses.get(id);
    const row=applyStatuses.get(id);
    const ownApply=row?.expires>Date.now()&&row.sessionId===req.sessionID&&row.actor===req.session.adminUsername;
    let localResolve,durable;
    try{
        const binding=journalBinding(req);
        if(resolve?.binding===binding&&resolve.expires>Date.now())localResolve=resolve.reply;
        if(localResolve&&(localResolve.status!=='unknown'||resolve.ordinary))return reply(localResolve);
        if(ownApply&&row.ordinaryObservation)return reply({operationId:id,status:row.status});
        durable=await service.getMembershipOperation?.(id,binding);
        if(durable&&durable.status!=='unknown')return reply({operationId:id,status:durable.status});
    }catch{/* the existing local receipt remains independently usable */}
    if(ownApply&&row.status!=='unknown')return reply({operationId:id,status:row.status});
    try{
        const main=projectMainRecovery(id,await service.getMainCutover?.(id),true);
        if(main?.status&&main.status!=='unknown')return reply(main);
        if(main?.detail)return res.json(localResolve?{...localResolve,detail:main.detail}:main);
        if(main&&!localResolve&&!durable&&!ownApply){
            // Older v4 journals can lack a diagnostic and have a separate
            // native ID. Only the inspected v4 owner publishes this ID.
            const lock=await service.locks?.status?.({inspectCutover:true});
            if(lock?.cutover?.phase==='unknown'&&lock.cutover.operationId===id)return res.json(main);
        }
    }catch{/* No terminal proof is available. */}
    if(localResolve)return res.json(localResolve);
    if(durable)return res.json({operationId:id,status:durable.status});
    return ownApply?res.json({operationId:id,status:row.status,
        ...(row.transitRefusal&&{transitRefusal:row.transitRefusal})}):res.sendStatus(404);
 });
 router.get('/rebuild/operations/:id/delete',lockNoStore,read,(req,res)=>{
    if(!applySession(req))return res.sendStatus(403);
    const id=req.params.id;
    const row=applyId(id)?deleteStatuses.get(id):null;
    if(!['succeeded','not-dispatched'].includes(row?.status)||row.expires<=Date.now()||row.sessionId!==req.sessionID||row.actor!==req.session.adminUsername)
        return res.sendStatus(404);
    return res.json({operationId:id,kind:'delete',status:row.status});
 });
 router.get('/rebuild/operations/:id/journal',lockNoStore,read,async(req,res)=>{
    if(!applyId(req.params.id))return res.sendStatus(404);
    try{
        const binding=journalBinding(req);
        if(!binding)return res.sendStatus(403);
        const id=req.params.id;
        const [journal,durable,main]=await Promise.allSettled([
            operations.get(id,binding),service.getMembershipOperation?.(id,binding),
            (async()=>service.getMainCutover?.(id))(),
        ]);
        // A retained MAIN scope is independent of the session-bound advisory ID.
        if(main.value!=null){
            const receipt=projectMainRecovery(id,main.value,true);
            return receipt?res.json(receipt):res.sendStatus(503);
        }
        if(durable.value){
            return res.json({operationId:id,kind:'apply',completed:0,total:0,percent:0,events:[],...journal.value,...durable.value,
                recovery:'ordinary-membership'});
        }
        if(journal.value){
            if(['delete','unreachable-confirm','l2tp-retire'].includes(journal.value.kind)&&
                (journal.value.status==='succeeded'||journal.value.status==='failed'&&journal.value.error==='refused')){
                inFlight.confirmed(journal.value.kind,id,req,{journal:true});
            }
            return res.json(journal.value);
        }
        return [journal,durable,main].some(read=>read.status==='rejected')?res.sendStatus(503):res.sendStatus(404);
    }catch{return res.sendStatus(503);}
 });
 const ordinaryPath='/rebuild/operations/:id/ordinary-recovery';
 const deleteRecoveryPath='/rebuild/operations/:id/delete-recovery';
 const localRecovery=service.ordinaryRecoveryPanel?.(id=>operations.readOrdinaryRecovery(id),
    (id,row,action)=>operations.claimOrdinaryRecovery(id,row,action));
 const localDelete=service.onlineDeleteRecoveryPanel?.(id=>operations.readOrdinaryRecovery(id,'delete'),
    (id,row,action)=>operations.claimOrdinaryRecovery(id,row,action,'delete'),
    (...args)=>operations.recordDeleteRelease(...args));
 const recoverySession=(req,res,next)=>applySession(req)?next():res.sendStatus(403);
 const recoveryOrigin=(req,res,next)=>{
    const origin=req.get('Origin');
    try { if(!origin||new URL(origin).origin!==origin)return res.sendStatus(403); }
    catch { return res.sendStatus(403); }
    return draftOrigin(req,res,next);
 };
 const recoveryAuthority=req=>require('../services/panelAdminSessions').openPanelRecoverySession(req,recoveryAdmin);
 // A password change can retain the SID. The old journal binding stays
 // unchanged; only a confirmation issued under this credential epoch may act.
 const recoveryBinding=req=>sessionBinding(req.sessionID,[req.session.adminId,req.session.adminUsername,req.session.authVersion],
    operationSessionSecret??env.SESSION_SECRET??require('../../config').SESSION_SECRET,'ordinary-apply-recovery-v1');
 async function recoveryNames(rows){
    const ids=[...new Set(rows.map(({nodeId})=>nodeId))];
    if(!ids.length)return new Map();
    const found=await Node.find({_id:{$in:ids}}).select('_id name').read('primary').readConcern('majority').maxTimeMS(3500).lean();
    const {inventoryLabel}=require('../services/rebuildOperationProgress');
    return new Map(found.filter(row=>ids.includes(String(row._id))).map(row=>[String(row._id),inventoryLabel(row.name)]));
 }
 const withName=(node,names)=>({...node,nodeName:names.get(node.nodeId)??null});
 router.get('/rebuild/ordinary-recovery',lockNoStore,read,recoverySession,draftOrigin,async(req,res)=>{
    const {after}=req.query;
    if(Object.keys(req.query).some(key=>key!=='after')||after!==undefined&&!applyId(after))return res.sendStatus(400);
    const access=recoveryAuthority(req);
    try {
        if(!await access?.verify()||!access.current())return res.sendStatus(403);
        const page=await operations.listOrdinaryRecovery(after);
        const names=await recoveryNames(page.operations.flatMap(x=>x.nodes));
        if(!await access.verify()||!access.current())return res.sendStatus(403);
        return res.json({next:page.next,operations:page.operations.map(x=>({...x,nodes:x.nodes.map(node=>withName(node,names))}))});
    } catch { return res.sendStatus(503); }
    finally {access?.close();}
 });
 // No status/settlement or unlock route is involved in the local operation.
 for(const [path,panel,actions] of [[ordinaryPath,localRecovery,['complete','restart','return']],
    [deleteRecoveryPath,localDelete,['complete','restart','return','release']]]){
 router.get(path,lockNoStore,read,recoverySession,draftOrigin,async(req,res)=>{
    if(!applyId(req.params.id))return res.sendStatus(404);
    const access=recoveryAuthority(req);
    try{
        if(!await access?.verify()||!access.current())return res.sendStatus(403);
        const result=await panel?.inspect(req.params.id,recoveryBinding(req));
        if(!result)return res.sendStatus(404);
        const names=await recoveryNames(result.nodes);
        if(!await access.verify()||!access.current())return res.sendStatus(403);
        return res.json({...result,nodes:result.nodes.map(node=>withName(node,names))});
    }catch{return res.sendStatus(503);}
    finally {access?.close();}
 });
 for(const action of actions)router.post(action==='release'?`${path}/release`:`${path}/:nodeId/${action}`,lockNoStore,
    requireScope('nodes:write'),recoverySession,recoveryOrigin,requirePanelCsrf,async(req,res)=>{
    const {id,nodeId}=req.params, body=req.body;
    if(!applyId(id)||action!=='release'&&!recoveryNodeId(nodeId)||!req.is('application/json')||!body||
        Object.getPrototypeOf(body)!==Object.prototype||Reflect.ownKeys(body).length!==2||
        !Object.hasOwn(body,'confirmed')||!Object.hasOwn(body,'confirmation')||body.confirmed!==true||!applyId(body.confirmation))
        return res.sendStatus(400);
    const access=recoveryAuthority(req);
    let admission;
    try{
        const current=async()=>await access?.verify()===true&&access.current();
        if(!await current())return res.sendStatus(403);
        const binding=recoveryBinding(req);
        admission=await admitPanel(req,path===deleteRecoveryPath?'rebuild-delete-recovery':'rebuild-ordinary-recovery',nodeId?{nodeId}:{});
        if(!await current())return res.sendStatus(403);
        const result=action==='release' ? await panel?.release(id,binding,body.confirmation,current,access.current)
            : await panel?.act(id,binding,nodeId,action,body.confirmation,current,access.current);
        if(!access.current())return res.sendStatus(403);
        return result?res.json(action==='release'?{operationId:id,...result}:result):res.sendStatus(404);
    }catch(error){return res.sendStatus(adminAdmissionStatus(error)??503);}
    finally{access?.close();admission?.finish();}
 });
 }
 router.post('/rebuild/operations/:id/resolve',lockNoStore,requireScope('nodes:write'),(req,res,next)=>{
    if(!applySession(req))return res.sendStatus(403);
    return requirePanelCsrf(req,res,next);
 },async(req,res)=>{
    const id=req.params.id, body=req.body;
    if(!applyId(id)||!req.is('application/json')||!body||Object.getPrototypeOf(body)!==Object.prototype||Reflect.ownKeys(body).length)
        return res.status(400).json({error:{code:'REBUILD_INVALID_REQUEST'}});
    let reply;
    try { ({claimed:reply}=await admitPanel(req,'rebuild-resolve',{},finish=>queueResolve(req,id,finish))); }
    catch(e){
        const status=adminAdmissionStatus(e);
        if(!status)throw e;
        return res.status(status).json({error:{code:e.code}});
    }
    // A dropped response cannot retire the claimed worker or reclassify its outcome.
    return reply.body ? res.status(reply.status).json(reply.body) : res.sendStatus(reply.status);
 });
 function queueResolve(req,id,finish){
    const binding=journalBinding(req);
    pruneStatuses(resolveStatuses);
    const live=row=>row?.expires>Date.now();
    const apply=applyStatuses.get(id), deletion=deleteStatuses.get(id);
    const ownApply=live(apply)&&apply.sessionId===req.sessionID&&apply.actor===req.session.adminUsername;
    const already=(status,body)=>{finish();return {status,body};};
    const busy=()=>already(409,{error:{code:'REBUILD_BUSY'}});
    if(live(deletion))return already(404);
    if(apply?.expires===Infinity)return busy();
    if(live(apply)&&!ownApply&&apply.ordinaryObservation)return already(404);
    const prior=resolveStatuses.get(id);
    const accepted={operationId:id,status:'running'};
    if(prior?.reply.status==='running'){
        if(prior.binding!==binding)return busy();
        return already(202,accepted);
    }
    if(prior?.ordinary&&prior.binding!==binding)return already(404);
    if(prior?.binding===binding&&prior.reply.status!=='unknown')return already(202,accepted);
    if(!prior&&resolveStatuses.size>=applyStatusLimit)return already(429,{error:{code:'REBUILD_APPLY_STATUS_FULL'}});

    const envelope={kind:'apply',recovery:'resolve'};
    const row={binding,expires:Infinity,reply:{...envelope,...accepted}};
    const report=(step,index=1,count=1)=>{
        if(row.reply.status==='running'&&resolveSteps.includes(step)&&unit(index)&&unit(count)&&index>=1&&index<=count)
            row.reply.current={step,index,count};
    };
    report('resolve-prepare');
    resolveStatuses.set(id,row);
    // The request is finished before the recovery starts. The status row has
    // no effect authority. The retained owner and native receipts decide that.
    setImmediate(async()=>{
        let result;
        try{
            const observation=ownApply?apply.ordinaryObservation:
                await operations.getOrdinaryObservation?.(id,binding).catch(()=>undefined);
            if(observation){
                row.ordinary=true;
                if(ownApply&&apply.status!=='unknown'){
                    const status=apply.status;
                    result={operationId:id,status,applyOutcome:status==='succeeded'?'applied':status};
                }else{
                    report('resolve-observe');
                    let observed=false, reason='ordinary-unconfirmed';
                    try{observed=await service.observeOrdinaryApply(observation);}
                    catch(error){
                        if(['REBUILD_BUSY','REBUILD_LOCK_LOST','REBUILD_LOCK_RELEASE_UNCONFIRMED','REBUILD_AGENT_WRITER_BLOCKED'].includes(errorField(error,'code')))
                            reason='busy';
                    }
                    result=observed===true?{operationId:id,status:'succeeded',applyOutcome:'applied'}
                        :{operationId:id,status:'unknown',applyOutcome:'unknown',reason};
                }
            }else{
                const main=await service.resolveMainCutover?.(id,report);
                if(main!=null){
                    result=projectMainRecovery(id,main);
                    if(!result||result.reason==='resolve:projection')result=recoveryUnknown(id,'resolve:projection',result?.profiles);
                }else{
                    report('resolve-observe');
                    try{result=projectMembershipRecovery(id,await service.resolveMembershipOperation(id,binding));}
                    catch{result=projectMembershipRecovery(id);}
                }
            }
        }catch{result={operationId:id,status:'unknown',applyOutcome:'unknown',reason:'resolve:entry'};}
        try {
            row.reply={...envelope,...result};
            row.expires=Date.now()+applyStatusTtl;
            if(['succeeded','not-dispatched','rolled-back'].includes(result?.status))inFlight.confirmed('apply',id,req);
        } finally { finish(); }
    });
    return {status:202,body:accepted};
 }
 router.post('/rebuild/applied-profile-snapshot', ...write, wrap(async (req, outcome) => {
    outcome.preview = true;
    const { body } = req;
    if (!req.is('application/json') || !body || Object.getPrototypeOf(body) !== Object.prototype ||
        Object.keys(body).length !== 1 || !objectId(body.linkId)) throw fail('REBUILD_INVALID_REQUEST');
    if (typeof service.prepareAppliedProfileSnapshot !== 'function') throw fail('REBUILD_SHORT_LINK_SCOPE_UNPROVED');
    await admit(req,outcome,'rebuild-snapshot');
    const journal = observe(req, outcome, 'preview');
    journal?.plan?.(['snapshot', 'servers', 'profiles', 'settle', 'verify', 'finish']);
    const progress = journal && { ...journal, advance(step, ...args) {
        // Same HTTP contract; an interrupted write/readback must not be
        // reported as a verified success or a pre-write refusal in the journal.
        if (step === 'settle') outcome.snapshotWrite = true;
        journal.advance(step, ...args);
    } };
    const result = await timed(outcome, () => progress
        ? service.prepareAppliedProfileSnapshot(body.linkId, progress) : service.prepareAppliedProfileSnapshot(body.linkId));
    return done(outcome, result, result?.status === 'prepared' ? 'succeeded' : 'unknown');
 }));
 router.post('/rebuild/preview',...write,wrap(async(req,outcome)=>{
    outcome.preview=true;
    const body=req.body;
    const installLinkObservation=body?.intent===installLinkIntent;
    const incident=installLinkObservation||body?.intent==='incident-link-observation';
    if(!incident)watch(req,outcome,'preview',req.get('X-Rebuild-Operation-Id'));
    const remove=req.body?.remove;
    outcome.removal=remove===true;
    if(req.get('Content-Type')&&!req.is('application/json'))throw fail('REBUILD_INVALID_REQUEST');
    if(remove!==undefined&&typeof remove!=='boolean')throw fail('REBUILD_INVALID_REQUEST');
    let result;
    if(reserveAddIntents.includes(body?.intent)){
        if(!isRelayReserveEnabled(env)||!applySession(req)||!req.is('application/json')||
            Object.getPrototypeOf(body)!==Object.prototype||Object.keys(body).length!==3||
            !objectId(body.linkId)||!objectId(body.reserveNodeId))throw fail('REBUILD_INVALID_REQUEST');
        const selector=body.intent==='reserve-add-observation'?'reserveProposal':'reserveAddExpected';
        const input={linkId:body.linkId.toLowerCase(),[selector]:body.reserveNodeId.toLowerCase(),
            preview:true,...(outcome.progress&&{progress:outcome.progress})};
        outcome.previewInput=input;
        result=await timed(outcome,()=>service.execute(input));
    }else if(body?.intent===reserveFirstApplyIntent){
        if(!isRelayReserveEnabled(env)||!applySession(req)||!req.is('application/json')||
            Object.getPrototypeOf(body)!==Object.prototype||Object.keys(body).length!==3||
            !objectId(body.linkId)||!objectId(body.nodeId))throw fail('REBUILD_INVALID_REQUEST');
        result=await timed(outcome,()=>service.execute({linkId:body.linkId.toLowerCase(),ownLinkNodeId:body.nodeId.toLowerCase(),
            preview:true,...(outcome.progress&&{progress:outcome.progress})}));
    }else if(incident){
        // Ordinary and older servers still reject the paired selector;
        // only this explicit read-only intent may carry both IDs.
        if(!req.is('application/json')||Object.getPrototypeOf(body)!==Object.prototype||Object.keys(body).length!==3||
            !objectId(body.nodeId)||!objectId(body.linkId))throw fail('REBUILD_INVALID_REQUEST');
        result=await timed(outcome,()=>service.execute({linkId:body.linkId.toLowerCase(),incidentNodeId:body.nodeId.toLowerCase(),
            preview:true,...(installLinkObservation&&{installLinkObservation:true})}));
    }else if(outcome.removal){
        const input=removalInput(req,true);
        outcome.removalLinkId=input.linkId;
        if(outcome.progress)input.progress=outcome.progress;
        result=removalReport(await timed(outcome,()=>service.execute(input)),input.linkId);
    }else result=await timed(outcome,()=>run(req,true,false,true,false,outcome));
    record(outcome,result.allowed===true?'succeeded':'refused',result.transitRefusal);
    if(!outcome.removal&&exactScopedPreview(result))result={...result,previewGuidance:{kind:'no-changes'}};
    if(!incident)return result;
    const {previewId,clientChangesConfirmable,acceptClientChanges,survivorPreview,...report}=result;
    return report;
 }));
 for(const p of ['/topology/deploy','/links/:id/deploy','/chain/deploy'])router.post(p,...write,wrap(async (req,outcome)=>{
    outcome.portalRestartRoute=p==='/topology/deploy';
    const id=req.get('X-Rebuild-Operation-Id');
    if(id!==undefined&&(!applyId(id)||!applySession(req)))throw fail('REBUILD_INVALID_REQUEST');
    await admit(req,outcome,'rebuild-apply',()=>{
        if(id===undefined)return;
        outcome.operationId=id;
        pruneStatuses(applyStatuses);
        if(applyStatuses.has(id))throw fail('REBUILD_APPLY_ID_IN_USE');
        if(applyStatuses.size>=applyStatusLimit){
            outcome.applyOutcome='not-dispatched';
            throw fail('REBUILD_APPLY_STATUS_FULL');
        }
        applyStatuses.set(id,outcome.applyRow={sessionId:req.sessionID,actor:req.session.adminUsername,status:'unknown',expires:Infinity});
        outcome.flight?.identify(req,id,'apply');
    });
    watch(req,outcome,'apply',id);
    if(p==='/topology/deploy'&&req.body&&Object.hasOwn(req.body,'nodeId')&&Object.hasOwn(req.body,'acceptClientChanges')&&
        typeof service.resolveMembershipOperation==='function'){
        outcome.membershipRecovery={id:id??randomUUID(),binding:journalBinding(req)||null};
    }
    const chainApplyStartedAt=p==='/links/:id/deploy'&&outcome.applyRow?Date.now():undefined;
    const result=await timed(outcome,()=>run(req,false,false,p==='/topology/deploy',true,outcome));
    const chainApplyConfirmedAt=chainApplyStartedAt===undefined?undefined:Date.now();
    // Also outside the owning callback for unscoped Apply.
    const markRefusal=mainMarkRefusalAfterHandback(result,outcome.applyInput);
    if(markRefusal)throw markRefusal;
    if(result.status==='rolled-back'||result.status==='not-dispatched'){
        outcome.noDispatchConfirmed=noDispatchHandedBack(result);
        if(result.status==='not-dispatched'&&outcome.noDispatchConfirmed){
            const diagnostic=projectTransitRefusal(result.transitRefusal);
            if(diagnostic?.code===activationRefusalCode)outcome.activationRefusal=diagnostic;
        }
        outcome.rolledBack=result.status==='rolled-back';
        const fencePredicate=safeFencePredicate(result);
        const reserveReason=outcome.noDispatchConfirmed&&
            ['REBUILD_PATHS_UNAVAILABLE','REBUILD_L2TP_XRAY_BUSCTL_FAILED'].includes(result.reason)&&result.reason;
        throw Object.assign(fail(result.status==='rolled-back'?'REBUILD_MAIN_CUTOVER_ROLLED_BACK':'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED'),
            {failure:result.failure,...(fencePredicate&&{fencePredicate}),...(reserveReason&&{reason:reserveReason}),
                ...(outcome.noDispatchConfirmed&&result.reserveReceiptStopped===true&&{reserveReceiptStopped:true})});
    }
    const reply={executionMode:'rebuild',status:'succeeded',...result};
    const applied=reply.executionMode==='rebuild'&&reply.status==='succeeded'&&reply.allowed===true
        &&typeof reply.previewId==='string'&&reply.previewId===req.body?.expectedPreview&&!Object.hasOwn(reply,'error');
    outcome.uncertain=!applied;
    if(outcome.applyRow){
        if(applied){
            outcome.applyRow.status='succeeded';
            if(chainApplyStartedAt!==undefined)outcome.applyRow.chainCheck=chainApplyWitness(
                outcome.applyInput?.linkId,reply.nodes,chainApplyStartedAt,chainApplyConfirmedAt,req.session);
        }
        reply.operationId=id;
    }
    record(outcome,outcome.applyRow?.status==='succeeded'?'succeeded':'unknown');
    return reply;
 },'apply'));
 router.delete('/links/:id',...write,wrap(async(req,outcome)=>{
    outcome.removal=true;
    const id=req.get?.('X-Rebuild-Operation-Id');
    const journal=req.get?.('X-Rebuild-Operation-Journal');
    const exact=id!==undefined||journal!==undefined;
    if(exact&&(journal!=='1'||!applyId(id)||!applySession(req)))throw fail('REBUILD_INVALID_REQUEST');
    await admit(req,outcome,'rebuild-delete',()=>{
        if(!exact)return;
        pruneStatuses(deleteStatuses);
        if(deleteStatuses.has(id))throw fail('REBUILD_APPLY_ID_IN_USE');
        if(deleteStatuses.size>=applyStatusLimit)throw fail('REBUILD_APPLY_STATUS_FULL');
        const row={sessionId:req.sessionID,actor:req.session.adminUsername,status:'unknown',expires:Infinity};
        deleteStatuses.set(id,row);
        outcome.deleteOperation={id,row};
    });
    if(exact){
        // Reserve locally before consulting the session-bound journal.
        if(await operations.get(id,journalBinding(req)))throw fail('REBUILD_APPLY_ID_IN_USE');
    }
    watch(req,outcome,'delete',id);
    const input=removalInput(req,false,outcome.deleteOperation);
    if(exact&&!input.acceptClientChanges)deleteRecoveryWriters.set(input,{operationId:id,
        save:stages=>outcome.progress?.saveOrdinaryStages?.(stages)});
    outcome.removalLinkId=input.linkId;
    outcome.flight?.selectLink(input.linkId);
    if(outcome.progress){
        const {finish,...progress}=outcome.progress;
        input.progress=progress;
    }
    outcome.deleteInput=input;
    outcome.applyStarted=true;
    const result=await service.execute(input);
    if(!deletionApplied(result,input)){
        outcome.removalRefusal=returnedRemovalRefusal(result,input.linkId);
        throw fail(outcome.removalRefusal?.code??deleteUnknownCode);
    }
    const reply={...removalReport(result,input.linkId),executionMode:'rebuild',deleted:req.params.id};
    if(outcome.deleteOperation){
        outcome.deleteOperation.row.status='succeeded';
        Object.assign(reply,{operationId:id,kind:'delete',deleteOutcome:'applied'});
    }
    record(outcome,'succeeded');
    return reply;
 },'delete'));
 const save=editing=>async(req,outcome)=>{
    await admit(req,outcome,'rebuild-link-draft');
    observe(req,outcome,'link-draft','draft-save');
    const reply=await saveRebuildDraft({service,Link,Node,linkId:editing?req.params.id:undefined,body:req.body??{},preview:true},outcome);
    return done(outcome,reply,reply.preview&&reply.preview.allowed!==true?'refused':'succeeded');
 };
 router.post('/links',...write,wrap(save(false)));router.put('/links/:id',...write,wrap(save(true)));
 router.get('/rebuild/mode',read,wrap(()=>({mode:'rebuild'})));
 return router;
}
module.exports={routerForRebuild};
