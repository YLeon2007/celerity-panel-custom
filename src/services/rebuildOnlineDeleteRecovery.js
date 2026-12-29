'use strict';

const {readFileSync,readlinkSync}=require('node:fs');
const {randomUUID,createHash,createHmac}=require('node:crypto');
const {isDeepStrictEqual}=require('node:util');
const {uuid,nodeId}=require('./rebuildOrdinaryRecovery');

const deleteRecoveryWriters=new WeakMap();
const unproved=()=>Object.assign(new Error('REBUILD_DELETE_RECOVERY_UNPROVED'),{code:'REBUILD_DELETE_RECOVERY_UNPROVED'});
const sha=value=>typeof value==='string'&&/^[a-f0-9]{64}(?![\s\S])/.test(value);
const stable=value=>Array.isArray(value)?value.map(stable):value&&Object.getPrototypeOf(value)===Object.prototype?
    Object.fromEntries(Object.keys(value).sort().map(key=>[key,stable(value[key])])):value;
const hash=value=>createHash('sha256').update(JSON.stringify(stable(value))).digest('hex');
const profileDigest=(main,bridge)=>hash([main,bridge]);
const stageDigest=rows=>hash([...rows].sort((a,b)=>a.nodeId.localeCompare(b.nodeId)));
// Preview's secret is process-local. Do not persist its fingerprint as a
// recovery preimage: a restarted panel must reproduce this independent pin.
function linksDigest(rows,key){
    const {linkSnapshotBytes}=require('./rebuildLinkSnapshot');
    const result=createHmac('sha256',key).update('online-delete-links-v1\0');
    for(const row of [...rows].sort((a,b)=>String(a._id).localeCompare(String(b._id)))){
        const data=linkSnapshotBytes(row);
        result.update(`${data.length}:`).update(data);
    }
    return result.digest('hex');
}
const cardDigest=card=>hash([String(card._id),card.active,card.type,card.ip,card.cascadeRole,card.role,
    card.useCustomConfig,card.ssh?.port,card.ssh?.username,card.machineId,card.sshHostKeySha256,
    card.ssh?.machineId,card.ssh?.hostKeySha256]);

// Classic neighbors have no operation-addressed receiver. A phase is only a
// hint until the same pinned host proves the files and the loaded stock units.
// No writes, restarts, bootstrap, agent calls or output of profile bytes here.
const peerProbe=String.raw`import hashlib,json,os,re,stat,subprocess,sys,time
required='Id LoadState ActiveState SubState Job MainPID InvocationID NeedDaemonReload'.split()
paths_keys='RootDirectory RootImage BindPaths BindReadOnlyPaths'.split()
keys=required+paths_keys+['ExecStart','ControlGroup']
binary='/usr/local/bin/xray'
def unit(name):
    p=subprocess.run(['/usr/bin/systemctl','show','--all',*['-p'+k for k in keys],'--',name],
        stdin=subprocess.DEVNULL,capture_output=True,timeout=3)
    assert not p.stderr and len(p.stdout)<=8192
    lines=p.stdout.decode().splitlines()
    fields=dict(line.split('=',1) for line in lines)
    assert len(lines)==len(fields) and set(required)<=set(fields)<=set(keys)
    assert fields['Id']==name and fields['Job'] in ('','0') and fields['NeedDaemonReload']=='no'
    state=fields['LoadState']
    assert (state,p.returncode) in (('loaded',0),('not-found',0),('not-found',1))
    if state=='loaded':
        assert set(fields)==set(keys)
    else:
        assert name=='xray-bridge.service' and not fields.get('ExecStart')
    assert not any(fields.get(k) for k in paths_keys)
    return fields
def generation(s):
    assert stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode & 0o7022
    return (s.st_dev,s.st_ino,s.st_ctime_ns,s.st_mtime_ns,s.st_size)
def file(path):
    try: fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError: return None
    with os.fdopen(fd,'rb') as f:
        stamp=generation(os.fstat(f.fileno()))
        data=f.read((8<<20)+1)
        assert 0<len(data)<=8<<20 and len(data)==stamp[-1]
        assert stamp==generation(os.fstat(f.fileno()))==generation(os.stat(path,follow_symlinks=False))
        return [hashlib.sha256(data).hexdigest(),[str(n) for n in stamp]]
def offset():
    return time.time_ns()-time.clock_gettime_ns(time.CLOCK_BOOTTIME)
def namespace(root,kind):
    try: return os.readlink(root+'/ns/'+kind)
    except FileNotFoundError:
        if kind!='time': raise
        return None
def serve(fields,path,stamp,clock,after):
    assert fields['LoadState']=='loaded' and fields['ActiveState']=='active' and fields['SubState']=='running'
    assert stamp and re.fullmatch('[1-9][0-9]{0,9}',fields['MainPID'])
    inv=fields['InvocationID']; root='/proc/'+fields['MainPID']
    assert re.fullmatch('[a-f0-9]{32}',inv) and inv!='0'*32
    assert os.readlink(root+'/exe')==binary
    for kind in ('mnt','net','time'):
        assert namespace('/proc/1',kind)==namespace('/proc/self',kind)==namespace(root,kind)
    for proc in ('/proc/1',root):
        assert stamp[1]==[str(n) for n in generation(os.stat(proc+'/root'+path,follow_symlinks=False))]
    with open(root+'/environ','rb') as f: env=f.read((1<<20)+1)
    assert len(env)<=1<<20 and (not env or env.endswith(b'\0'))
    assert not any(v.split(b'=',1)[0] in (b'XRAY_LOCATION_CONFDIR',b'xray.location.confdir') for v in env.split(b'\0'))
    with open(root+'/cmdline','rb') as f: args=f.read(4096).split(b'\0')
    assert args in [[binary.encode(),b'run',flag,path.encode(),b''] for flag in (b'-c',b'-config')]
    prefix='{ path='+binary+' ; argv[]='+b' '.join(args[:-1]).decode('ascii')+' ; ignore_errors=no ; '
    assert re.fullmatch(re.escape(prefix)+r'[^{}]*}',fields['ExecStart'])
    with open(root+'/stat','rb') as f: ticks=int(f.read(4096).rsplit(b') ',1)[1].split()[19])
    assert ticks>0
    if after:
        assert max(int(stamp[1][2]),int(stamp[1][3]))<=clock+ticks*10**9//os.sysconf('SC_CLK_TCK')
    return [fields['MainPID'],inv,str(ticks)]
def main():
    mode,*paths=sys.argv[1:]; names=('xray.service','xray-bridge.service')
    assert mode in ('before','after') and len(paths)==2
    after=mode=='after'
    start=offset()
    fields=[unit(name) for name in names]
    files=[file(path) for path in paths]
    clock=min(start,offset())
    bridge=fields[1]
    def active(clock):
        runtime=[serve(fields[0],paths[0],files[0],clock,after)]
        if bridge['ActiveState']=='active': runtime.append(serve(bridge,paths[1],files[1],clock,after))
        else:
            assert bridge['ActiveState']=='inactive' and bridge['SubState']=='dead' and bridge['MainPID']=='0'
            assert not bridge.get('ControlGroup')
            if bridge['LoadState']=='loaded':
                # A stopped classic unit can retain its previous invocation ID.
                assert not bridge['InvocationID'] or re.fullmatch('[a-f0-9]{32}',bridge['InvocationID'])
                assert any(re.fullmatch(re.escape('{ path='+binary+' ; argv[]='+binary+' run '+flag+' '+paths[1]+
                    ' ; ignore_errors=no ; ')+r'[^{}]*}',bridge['ExecStart']) for flag in ('-c','-config'))
            else:
                assert bridge['InvocationID'] in ('','0'*32)
            runtime.append(None)
        return runtime
    runtime=active(clock)
    assert fields==[unit(name) for name in names] and files==[file(path) for path in paths]
    assert runtime==active(min(clock,offset()))
    assert abs(offset()-start)<=10**8
    with open('/proc/sys/kernel/random/boot_id',encoding='ascii') as f: boot=f.read(40).strip()
    print(json.dumps([boot,files,runtime]))
try: main()
except Exception: sys.exit(70)
`;
const {MAIN,BRIDGE}=require('./classicAppliedConfig');
const peerProbeCommand=`exec /usr/bin/timeout -k 1s 10s /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -c '${peerProbe.replaceAll("'","'\\''")}'`;
const decimal=value=>typeof value==='string'&&/^[0-9]{1,24}(?![\s\S])/.test(value);
const filePin=row=>Array.isArray(row)&&row.length===2&&sha(row[0])&&Array.isArray(row[1])&&row[1].length===5&&row[1].every(decimal);
const runtimePin=row=>Array.isArray(row)&&row.length===3&&decimal(row[0])&&typeof row[1]==='string'&&
    /^[a-f0-9]{32}(?![\s\S])/.test(row[1])&&decimal(row[2]);
async function observeDeletePeer(transport,expected,phase){
    if(!['before','after'].includes(phase))throw unproved();
    const observe=async()=>{
        if(await transport.verifyMainConnection()!==true)throw unproved();
        const result=await transport.observeMain(`${peerProbeCommand} ${phase} ${MAIN} ${BRIDGE}`);
        if(result?.code!==0||result.stderr!==''||typeof result.stdout!=='string'||result.stdout.length>1024)throw unproved();
        const row=JSON.parse(result.stdout);
        if(!Array.isArray(row)||row.length!==3||!uuid(row[0])||!Array.isArray(row[1])||row[1].length!==2||
            !filePin(row[1][0])||row[1][1]!==null&&!filePin(row[1][1])||!Array.isArray(row[2])||row[2].length!==2||
            !runtimePin(row[2][0])||row[2][1]!==null&&!runtimePin(row[2][1]))throw unproved();
        return row;
    };
    const before=await observe();
    const [main,bridge]=await Promise.all([transport.read('main',before[1][0][0],true),
        before[1][1]?transport.read('bridge',before[1][1][0],true):null]);
    const bridgeActive=!!bridge&&(bridge.inbounds.length>0||bridge.outbounds.some(o=>o.protocol==='vless'&&o.settings?.reverse?.tag));
    if(!main||profileDigest(main,bridge)!==expected||bridgeActive!==(before[2][1]!==null)||
        !isDeepStrictEqual(await observe(),before)||await transport.verifyMainConnection()!==true)throw unproved();
    return hash(before);
}

const {panelLifetimePin,validPanelLifetime}=require('./rebuildDeletePanelLifetime');
const instance=randomUUID();
// The same kernel must arbitrate both flocks. A volume copy may preserve file
// metadata across hosts, so a different boot cannot prove the old panel exited.
// PID fields are diagnostic; they are not a liveness heuristic.
function kernel(){
    const boot=readFileSync('/proc/sys/kernel/random/boot_id','utf8').trim();
    const namespace=readlinkSync('/proc/self/ns/pid');
    if(!uuid(boot)||!/^pid:\[\d+\]$/.test(namespace)||readlinkSync('/proc/self')!==String(process.pid))throw unproved();
    return {boot,namespace};
}
function processBirth(pid){
    const stat=readFileSync(`/proc/${pid}/stat`,'utf8');
    if(!stat.startsWith(`${pid} (`))throw unproved();
    const match=stat.slice(stat.lastIndexOf(')')+2).split(' ')[19];
    if(!/^\d+$/.test(match))throw unproved();
    return match;
}
const processPin=()=>{
    const lifetime=panelLifetimePin();
    return {...kernel(),pid:process.pid,birth:processBirth(process.pid),instance,...(lifetime&&{lifetime})};
};
const validProcess=owner=>owner&&uuid(owner.boot)&&/^pid:\[\d+\]$/.test(owner.namespace)&&
    Number.isSafeInteger(owner.pid)&&owner.pid>0&&typeof owner.birth==='string'&&/^\d+$/.test(owner.birth)&&
    (owner.instance===undefined||uuid(owner.instance))&&
    (owner.lifetime===undefined||uuid(owner.instance)&&validPanelLifetime(owner.lifetime));
function processGone(owner){
    if(!validProcess(owner)||owner.instance===instance||!owner.lifetime||
        !isDeepStrictEqual(owner.lifetime,panelLifetimePin()))return false;
    try{return owner.boot===kernel().boot;}catch{return false;}
}

function validIntent(value){
    return value&&uuid(value.operationId)&&nodeId(value.linkId)&&sha(value.linkVersion)&&sha(value.stageDigest)&&validProcess(value.writer)&&
        typeof value.drained==='boolean'&&['open','committing','commit-fenced','committed'].includes(value.db)&&
        (value.db!=='commit-fenced'||value.recoverer!==undefined)&&
        (value.recoverer===undefined||validProcess(value.recoverer))&&
        Array.isArray(value.nodes)&&value.nodes.length>1&&value.nodes.length<=16&&
        value.nodes.every(node=>node&&nodeId(node.nodeId)&&sha(node.before)&&sha(node.after)&&sha(node.card)&&
            typeof node.bound==='boolean'&&['ready','staging','staged','preparing','prepared','sending','done'].includes(node.phase)&&
            (node.bound?node.peerBefore===undefined&&node.peerAfter===undefined:sha(node.peerBefore)&&
                !['preparing','prepared'].includes(node.phase)&&(node.phase==='done'?sha(node.peerAfter):node.peerAfter===undefined))&&
            (value.db==='open'||node.phase==='done'))&&
        new Set(value.nodes.map(node=>node.nodeId)).size===value.nodes.length&&value.nodes.some(node=>node.bound);
}
const sameProcess=(a,b)=>validProcess(a)&&validProcess(b)&&a.instance!==undefined&&a.instance===b.instance&&
    a.boot===b.boot&&a.namespace===b.namespace&&a.pid===b.pid&&a.birth===b.birth;

// Session-bound confirmation is for release only. Stage confirmations and
// one-use node claims continue through the existing ordinary recovery panel.
function deleteReleaseTickets({inspect,release,now=Date.now}){
    const tickets=new Map(), life=120000;
    const key=(operationId,binding)=>JSON.stringify([operationId,binding]);
    return {
        async inspect(operationId,binding){
            const state=await inspect(operationId,binding);
            if(!state)return null;
            const {proof,...projection}=state;
            if(!proof)return projection;
            const at=now();
            for(const [id,t] of tickets)if(t.expires<=at)tickets.delete(id);
            const k=key(operationId,binding);
            if(!tickets.has(k)&&tickets.size>=256)return projection;
            const confirmation=randomUUID();
            tickets.set(k,{confirmation,proof,expires:at+life});
            return {...projection,releaseConfirmation:confirmation};
        },
        async act(operationId,binding,confirmation,current,isCurrent){
            const k=key(operationId,binding), ticket=tickets.get(k);
            if(ticket?.confirmation!==confirmation||ticket.expires<=now())return {state:'stop',reason:'CONFIRMATION_STALE'};
            tickets.delete(k);
            const stillCurrent=()=>ticket.expires>now()&&isCurrent();
            return release(operationId,ticket.proof,async()=>stillCurrent()&&await current()&&stillCurrent(),stillCurrent,binding);
        },
    };
}
module.exports={deleteRecoveryWriters,cardDigest,profileDigest,stageDigest,linksDigest,processPin,processGone,validIntent,sameProcess,
    deleteReleaseTickets,observeDeletePeer,unproved};
