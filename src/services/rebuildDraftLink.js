'use strict';

const crypto=require('node:crypto');
const {isDeepStrictEqual:equal}=require('node:util');
const {CASCADE_TRANSPORTS,KCP_NUMERIC_FIELDS}=require('../utils/cascadeTransport');
const {readKcpFields,assertKcpSecurity,readIpVersionFields,assertDraftIpVersion}=require('./cascadeDraftTransport');
const {inputExit,storedExit,sameExit,validateExit,assertExitsUnused,assertExtraInboundExitsUnused,id:objectId}=require('./rebuildExit');
const {assertRelayExitDraftAllowed}=require('./rebuildExtraInboundExitStore');
const {componentFor}=require('./rebuildCoordinator');
const {pathFields,setDraftPathGroup,assertDualStackDraft}=require('./rebuildPathGroup');
const {listenerCollisionError}=require('../modules/relay-l2tp/domain/rebuildListenerCollision');
const {assertRelayReserveFree,fields:reserveFieldNames}=require('./rebuildRelayReserveAdmission');
const familyFields=['ipVersion',...pathFields];
const {DEFAULT_PRIORITY,defaultExitError,priorityConflict}=require('../modules/relay-l2tp/domain/rebuildDefaultExit');
const fail=code=>Object.assign(new Error(code),{code});
const fields=('name mode tunnelPort tunnelProtocol tunnelSecurity tunnelEncryption tunnelTransport tunnelDomain tcpFastOpen tcpKeepAlive tcpNoDelay wsPath wsHost grpcServiceName xhttpPath xhttpHost xhttpMode muxEnabled muxConcurrency geoRouting priority autoDeploy realityDest realitySni realityShortIds').split(' ');
// A chain's topology supplies the endpoints and exit policy. Do not accept
// alternate endpoint aliases, caller identity, or per-portal exit overrides.
const chainDraftFields=new Set([...fields,'portalNodeId','bridgeNodeId','active','ipVersion','dualStack','returnDelaySec',
    'kcpHeader',...Object.keys(KCP_NUMERIC_FIELDS),'tlsServerName','realityFingerprint','realityPrivateKey','realityPublicKey']);
const realityFields=['realitySni','realityFingerprint'];
const nativeFields=['tunnelPort',...realityFields];
const draftMetadata=['name','autoDeploy'];
const draftMarkers=['status','rebuildDesiredEdited','rebuildReverseObservation'];
const reserveFields=new Set(reserveFieldNames.split(' '));
// Keep the input vocabulary aligned with the embedded link delta validator.
const fingerprints=new Set('chrome firefox safari ios android edge 360 qq random randomized'.split(' '));
const dnsLabel=/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?![\s\S])/;
const safeSni=list=>list.length>0&&list.length<=64&&list.every(name=>name.length<=253&&!/^[0-9.]+$/.test(name)
    &&name.split('.').every(label=>dnsLabel.test(label)))&&new Set(list.map(name=>name.toLowerCase())).size===list.length;
const modified=link=>Array.from(new Set(link.modifiedPaths().map(field=>field.split('.')[0])));
const snapshot=link=>link.toObject({transform:false,depopulate:true});
const delta=(before,after)=>[...new Set([...Object.keys(before),...Object.keys(after)])]
    .filter(field=>Object.hasOwn(before,field)!==Object.hasOwn(after,field)||!equal(before[field],after[field]));

async function assertDraftPortUnused(Link,link,from) {
    const port=link.tunnelPort;
    if(from.port===port)throw listenerCollisionError(port,from.name,from.xray?.inboundTag);
    if((from.xray?.apiPort??61000)===port)throw listenerCollisionError(port,from.name,'API_INBOUND');
    const extra=from.xray?.extraInbounds?.find(row=>row.port===port);
    if(extra)throw listenerCollisionError(port,from.name,extra.inboundTag);
    const siblings=await Link.find({_id:{$ne:link._id},active:true,tunnelPort:port,rebuildDelete:{$ne:true},lifecycle:null,$or:[
        {portalNode:link.portalNode,mode:{$ne:'forward'}},{bridgeNode:link.portalNode,mode:'forward'},
    ]}).select('_id').limit(1).lean();
    if(siblings.length)throw listenerCollisionError(port,from.name);
}

function endpoint(body, alias, path, previous) {
    const names=[alias,path].filter(key=>Object.hasOwn(body,key));
    if(!names.length)return previous;
    const values=names.map(key=>typeof body[key]==='string'?objectId(body[key]):undefined);
    if(values.some(value=>!value||value!==values[0]))throw fail('REBUILD_INVALID_REQUEST');
    return values[0];
}

const autoLinkName=(from,to)=>`${String(from?.name||'').trim()} - ${String(to?.name||'').trim()}`.slice(0,100);
// Prepare exactly the same desired document for single-link and chain saves.
// The chain caller supplies a snapshot session and checks partitions on the
// fused proposal rather than checking incomplete one-edge graphs.
async function prepareRebuildDraft({service,Link,Node,linkId,body:b,verify,session,chain=false}) {
    const read=query=>session?query.session(session).maxTimeMS(5000):query;
    const editing=linkId!==undefined;
    if(editing&&!objectId(linkId))throw fail('REBUILD_INVALID_REQUEST');
    const selector=inputExit(b);
    const link=editing?await Link.findById(linkId).select('+rebuildReverseObservation'):new Link({tunnelUuid:crypto.randomUUID(),rebuildApplied:null,tunnelEncryption:'vless-enc'});
    if(!link)throw fail('REBUILD_LINK_NOT_FOUND');
    const initial=editing?snapshot(link):undefined;
    if(Object.hasOwn(b,'active')&&typeof b.active!=='boolean')throw fail('REBUILD_INVALID_REQUEST');
    if(b.active===false){
        if(editing)await assertExitsUnused({Link,Node,removedIds:[link._id]});
    }
    if(link.rebuildDelete||link.lifecycle)throw fail('REBUILD_DELETION_PENDING');
    if(b.active===false){
        // Only checked removal may deactivate an applied Rebuild tunnel.
        throw fail('REBUILD_PREVIEW_REQUIRED');
    }
    const old=editing?[String(link.portalNode),String(link.bridgeNode)]:[];
    const source=endpoint(b,'portalNodeId','portalNode',old[0]),target=endpoint(b,'bridgeNodeId','bridgeNode',old[1]);
    if(!objectId(source)||!objectId(target)||source===target)throw fail('REBUILD_INVALID_REQUEST');
    if(!chain)await assertRelayReserveFree(Link,editing?{linkIds:[link._id]}:{nodeIds:[source,target]});
    if(editing&&(source!==old[0]||target!==old[1])){
        await assertExtraInboundExitsUnused(Node,[link]);
        throw fail('REBUILD_REPLACE_WITH_DELETE_CREATE');
    }
    const inventory=await read(Node.find({_id:{$in:[source,target]},active:true,type:'xray'}).select('_id name role cascadeRole type active useCustomConfig port xray.apiPort xray.inboundTag xray.extraInbounds.port xray.extraInbounds.inboundTag xray.realitySni xray.realityDest ip ipv6')).lean();
    const from=inventory.find(n=>String(n._id)===source),to=inventory.find(n=>String(n._id)===target);
    if(!from||!to||!['portal','relay'].includes(from.cascadeRole)||!['relay','bridge'].includes(to.cascadeRole))throw fail('REBUILD_INVALID_EDGE_ROLE');

    const oldExit=link.get('rebuildExit');
    const previous=storedExit(oldExit?.toObject?.()??oldExit);
    if(selector!==undefined){
        if(!sameExit(previous,selector)||(oldExit!==undefined&&previous===undefined))link.set('rebuildExit',selector);
    }
    if(Object.hasOwn(b,'tunnelSecurity')&&!['none','tls','reality'].includes(b.tunnelSecurity))throw fail('REBUILD_INVALID_REQUEST');
    if(Object.hasOwn(b,'tunnelEncryption')&&!['vless-enc','none'].includes(b.tunnelEncryption))throw fail('REBUILD_INVALID_REQUEST');
    if(!editing&&!Object.hasOwn(b,'tunnelSecurity'))link.tunnelSecurity=b.tunnelTransport==='kcp'?'none':'reality';
    const kcpFields=readKcpFields(b);
    const ipVersionFields=readIpVersionFields(b);
    if(Object.hasOwn(b,'tunnelTransport')&&!CASCADE_TRANSPORTS.includes(b.tunnelTransport))throw fail('REBUILD_INVALID_REQUEST');
    for(const field of fields){
        if(!Object.hasOwn(b,field)||(chain&&['name','autoDeploy'].includes(field)))continue;
        // Blank form controls are not a request to discard stored settings.
        const value=b[field];
        if(field==='realityDest'&&(value==null||typeof value==='string'&&!value.trim()))continue;
        if(field==='realitySni'||field==='realityShortIds'){
            const entries=(Array.isArray(value)?value:[value]).filter(v=>v!=null);
            if(entries.some(v=>typeof v!=='string'))throw fail('REBUILD_INVALID_REQUEST');
            const list=entries.flatMap(v=>v.split(',').map(s=>s.trim())).filter(Boolean);
            if(list.length)link.set(field,list);
            continue;
        }
        link.set(field,value);
    }
    // A blank name on create (or an explicit blank on edit) takes the endpoint names.
    if(Object.hasOwn(b,'name')&&b.name!=null&&typeof b.name!=='string')throw fail('REBUILD_INVALID_REQUEST');
    if(chain||!editing&&!String(link.name??'').trim()||editing&&Object.hasOwn(b,'name')&&!String(b.name??'').trim())
        link.name=autoLinkName(from,to);
    else if(typeof link.name==='string')link.name=link.name.trim();
    if(chain)link.autoDeploy=false;
    if(Object.hasOwn(ipVersionFields,'ipVersion'))link.ipVersion=ipVersionFields.ipVersion;
    link.portalNode=source;link.bridgeNode=target;
    setDraftPathGroup(link,b);
    if(!editing||['ipVersion','dualStack','returnDelaySec','mode','tunnelTransport'].some(key=>Object.hasOwn(b,key))){
        if(link.dualStack===true)assertDualStackDraft(link,from,to);
        else assertDraftIpVersion(link,from,to);
    }
    assertKcpSecurity(link.tunnelTransport,link.tunnelSecurity);
    for(const [key,value] of Object.entries(kcpFields))link.set(key,value);
    if(link.tunnelEncryption==='none'&&(link.tunnelSecurity!=='none'||(link.mode==='forward'&&link.tunnelProtocol!=='vless'))){
        if(b.tunnelEncryption==='none')throw fail('REBUILD_INVALID_REQUEST');
        // Leaving the applicable mode cancels the opt-out; a later edit must opt out again.
        link.tunnelEncryption='vless-enc';
    }
    if(link.tunnelSecurity==='tls'&&Object.hasOwn(b,'tlsServerName')){
        if(typeof b.tlsServerName!=='string')throw fail('REBUILD_TLS_SERVER_NAME_REQUIRED');
        link.rebuildTlsServerName=b.tlsServerName;
    }
    if(Object.hasOwn(b,'tunnelUuid'))link.tunnelUuid=b.tunnelUuid;
    if(!Number.isSafeInteger(link.priority))throw fail('REBUILD_INVALID_REQUEST');
    let priorityAdjustment;
    if(link.active===true&&link.geoRouting?.enabled!==true){
        const siblings=await read(Link.find({portalNode:source,active:true,rebuildDelete:{$ne:true},lifecycle:null,
            'geoRouting.enabled':{$ne:true},...(editing&&{_id:{$ne:link._id}})}).select('_id name priority').sort({_id:1})).lean();
        const priorityOf=row=>row.priority===undefined?DEFAULT_PRIORITY:row.priority;
        const competing=siblings.filter(row=>priorityOf(row)===link.priority);
        if(competing.length){
            const conflict=priorityConflict(link.priority,editing?[link,...competing]:competing);
            if(editing)throw defaultExitError(conflict);
            const priority=siblings.reduce((max,row)=>Number.isFinite(priorityOf(row))?Math.max(max,priorityOf(row)):max,link.priority)+10;
            if(!Number.isSafeInteger(priority))throw defaultExitError(conflict);
            link.priority=priority;
            priorityAdjustment={priorityAdjusted:true,priority,priorityConflict:conflict};
        }
    }
    const changedPaths=modified(link);
    const fingerprintInput=Object.hasOwn(b,'realityFingerprint')?b.realityFingerprint:undefined;
    const fingerprint=typeof fingerprintInput==='string'?fingerprintInput.trim():undefined;
    const fingerprintChanged=!!fingerprint&&fingerprint!==initial?.realityFingerprint;
    const mayChangeCredentials=['realityPrivateKey','realityPublicKey'].some(field=>Object.hasOwn(b,field)
        &&b[field]!==''&&b[field]!=null&&b[field]!==initial?.[field]);
    const explicitRealityEdit=['realityFingerprint','realityPrivateKey','realityPublicKey'].some(field=>Object.hasOwn(b,field));
    // Switching only the address family keeps every edge, endpoint and egress
    // tag of a pinned extra-inbound path; Preview still proves TCP reachability.
    const familyOnly=editing&&!explicitRealityEdit&&changedPaths.some(field=>familyFields.includes(field))
        &&changedPaths.every(field=>[...familyFields,'name','autoDeploy'].includes(field));
    const portEdit=changedPaths.includes('tunnelPort');
    const realityEdit=changedPaths.includes('realitySni')||fingerprintChanged;
    const linkEditOnly=editing&&link.active===true&&link.mode==='reverse'&&link.tunnelTransport==='tcp'
        &&link.tunnelProtocol==='vless'&&!mayChangeCredentials&&portEdit!==realityEdit
        &&(!realityEdit||link.tunnelSecurity==='reality')&&(fingerprintInput==null||typeof fingerprintInput==='string')
        &&changedPaths.every(field=>[...nativeFields,...draftMetadata].includes(field));
    if(!chain&&!familyOnly&&!linkEditOnly&&(!editing||changedPaths.some(field=>!draftMetadata.includes(field))||explicitRealityEdit)){
        await assertRelayExitDraftAllowed({Link,Node,link:link.toObject(),editing,
            repartitions:!editing||changedPaths.some(field=>['mode','priority','geoRouting','rebuildExit','active','tunnelTransport','tunnelProtocol'].includes(field))});
    }
    const tunnelEdited=!editing||link.modifiedPaths().some(field=>!['rebuildExit','autoDeploy'].includes(field.split('.')[0]))
        || ['realityFingerprint','realityPrivateKey','realityPublicKey'].some(field=>Object.hasOwn(b,field));
    // Narrow edits preserve the existing REALITY material verbatim, including
    // sparse legacy fields. Preview binds the observed and composed profiles.
    if(linkEditOnly){
        if(changedPaths.includes('realitySni')&&!safeSni(link.realitySni))throw fail('REBUILD_INVALID_REQUEST');
        if(fingerprintChanged){
            if(!fingerprints.has(fingerprint))throw fail('REBUILD_INVALID_REQUEST');
            link.realityFingerprint=fingerprint;
            if(await service.verifyDraftRealityFingerprint(link.toObject(),verify)!==fingerprint)throw fail('REBUILD_INVALID_REQUEST');
        }
    }else if(tunnelEdited&&!familyOnly&&link.tunnelSecurity==='reality'){
        if(link.tunnelTransport==='ws')throw fail('REBUILD_INVALID_REQUEST');
        const choice=Object.hasOwn(b,'realityFingerprint')?b.realityFingerprint:undefined;
        if(choice!=null&&typeof choice!=='string')throw fail('REBUILD_INVALID_REQUEST');
        const fingerprint=choice?.trim();
        if(fingerprint||!editing)link.realityFingerprint=fingerprint||'chrome';
        const listener=link.mode==='reverse'?from:to;
        // This helper also returns a classic fingerprint default; only inherit
        // the listener settings, never that unrelated dialer choice.
        const {realityFingerprint: _classicFingerprint,...settings}=require('../routes/cascadeLinks').resolveRealitySettings({...link.toObject(),realityPrivateKey:b.realityPrivateKey||link.realityPrivateKey,realityPublicKey:b.realityPublicKey||link.realityPublicKey},listener);
        Object.assign(link,settings);
    }else if(Object.hasOwn(b,'realityFingerprint'))link.realityFingerprint=b.realityFingerprint;
    if(!Number.isInteger(link.tunnelPort)||link.tunnelPort<1||link.tunnelPort>65535||typeof link.name!=='string'||!link.name.trim())throw fail('REBUILD_INVALID_REQUEST');
    if(linkEditOnly&&portEdit){
        if(link.dualStack===true)assertDualStackDraft(link,from,to);
        else assertDraftIpVersion(link,from,to);
        await assertDraftPortUnused(Link,link,from);
    }
    if(selector)await validateExit({Link,Node,selector,from,to,ingress:link.toObject(),componentFor});
    const verifyAdmission=async()=>{
        const snapshot=session?[session]:[];
        if(tunnelEdited&&link.tunnelTransport==='kcp')await service.verifyDraftKcp(link.toObject(),inventory,verify,...snapshot);
        if(tunnelEdited&&link.tunnelSecurity==='tls')await service.verifyDraftTls(link.toObject(),verify,...snapshot);
        if(tunnelEdited&&!familyOnly&&!linkEditOnly&&link.tunnelSecurity==='reality')link.realityFingerprint=await service.verifyDraftRealityFingerprint(link.toObject(),verify,...snapshot);
    };
    return {link,initial,portEdit,linkEditOnly,familyOnly,tunnelEdited,priorityAdjustment,verifyAdmission};
}

// One single-link writer for REST and MCP. Keep its original save and preview
// semantics (including sparse paths and identity) under the Apply lock.
async function saveRebuildDraft({service,Link,Node,linkId,body:b,preview=false},outcome={}) {
 if(Object.keys(b).some(key=>reserveFields.has(key.split('.')[0])))throw fail('REBUILD_INVALID_REQUEST');
 return service.locks.run(async verify=>{
    const editing=linkId!==undefined;
    const {link,initial,portEdit,linkEditOnly,familyOnly,tunnelEdited,priorityAdjustment,verifyAdmission}=
        await prepareRebuildDraft({service,Link,Node,linkId,body:b,verify});
    await verifyAdmission();
    if(!editing||link.isModified()){
        await verify();
        const changed=!editing||link.modifiedPaths().some(field=>field!=='autoDeploy');
        const selectorOnly=editing&&!tunnelEdited&&link.isModified('rebuildExit');
        if(changed){
            if(editing)link.rebuildDesiredEdited=true;
            if(!selectorOnly)link.status='pending';
            if(editing&&!selectorOnly){
                link.rebuildReverseObservation=undefined;
                link.markModified('rebuildReverseObservation');
            }
        }
        // A selector-only draft changes routing intent, not the live tunnel
        // identity. Health binds updatedAt; Preview instead binds the selector
        // itself through the existing link snapshot. Do not backfill defaults
        // on sparse rows as a side effect of hydrating the tunnel document.
        const narrowFields=familyOnly?familyFields:linkEditOnly?(portEdit?['tunnelPort']:realityFields):undefined;
        const pathsToSave=narrowFields&&[...narrowFields,...draftMetadata,...draftMarkers];
        if(linkEditOnly&&[...modified(link),...delta(initial,snapshot(link))].some(field=>!pathsToSave.includes(field)))
            throw fail('REBUILD_INVALID_REQUEST');
        if(linkEditOnly)pathsToSave.push('updatedAt'); // Mongoose adds this in its save hook.
        await link.save(pathsToSave?{pathsToSave}:selectorOnly?{timestamps:false,pathsToSave:['rebuildExit','rebuildDesiredEdited',
            ...(link.isModified('autoDeploy')?['autoDeploy']:[])]}:undefined);
        require('./cascadeService')._invalidateTopologyCache();
    }
    const savedId=String(link._id);
    outcome.linkId=savedId;
    outcome.priorityAdjustment=priorityAdjustment;
    const result={executionMode:'rebuild',desiredSaved:true,linkId:savedId,status:'saved',...priorityAdjustment};
    const progress=outcome.progress;
    if(!preview || b.autoDeploy!==true){
        progress?.plan?.(['draft-save','finish']);
        return result;
    }
    progress?.advance?.('snapshot');
    return {...result,status:'awaiting_preview',preview:await service.execute({linkId:savedId,preview:true,...(progress&&{progress})},verify)};
 });
}

module.exports={autoLinkName,saveRebuildDraft,prepareRebuildDraft,isChainDraftField:key=>chainDraftFields.has(key)};
