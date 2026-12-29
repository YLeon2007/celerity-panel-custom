'use strict';
const { createHash, randomUUID } = require('node:crypto');
const { scopedMode } = require('./rebuildMode');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { performance } = require('node:perf_hooks');
const { deflateSync } = require('node:zlib');
const { MAIN, BRIDGE, readClassicProfile }=require('./classicAppliedConfig');
const {generateBridgeSystemdService}=require('./configGenerator');
const {READ_CHAIN,VERIFY_CHAIN}=require('./rebuildTunnelTls');
const {identityChanged,isIdentityChanged,isGrantAuthorityError}=require('./rebuildRelayEffectAuthority');
const {CONNECT_TIMEOUT_MS,MAX_MAIN_PROOF_BYTES,SCOPED_PATH_RPC_TIMEOUT_MS}=require('./rebuildSshLimits');
const {heldOptions}=require('./sshHeldExec');
const {noteDirectCheckRefusal}=require('./rebuildRelayMainReattestDiagnostics');
const {SS_COMMAND,MAX_SS_BYTES}=require('./rebuildAccountPortPreview');
const {coreVersionConnectionError}=require('./rebuildOperationErrors');
const {markMainObserveFailure,markScopedReceiverRefusal}=require('./rebuildOrdinaryScopedNativeDiagnostics');
const {execFailureReason,isExecConnectionFailure}=require('./sshExecFailure');
const {createIpv6PairProof}=require('./rebuildIpv6Wire');
const { measure, hasOperationTiming, observeMainRestart }=require('./rebuildOperationTiming');
const { readMainForDrift }=require('./mainDrift');
const ipv6Readers=new WeakMap(), ipv6PairProof=createIpv6PairProof(ipv6Readers);
const proveIpv6Pair=input=>measure('route-proof',undefined,()=>ipv6PairProof(input),{success:value=>value===true});
const fail=(code,detail)=>Object.assign(new Error(code),{code,...(detail&&{detail})});
const profileBytes=config=>JSON.stringify(config);
const profileSha256=bytes=>createHash('sha256').update(bytes).digest('hex');
const paths={main:MAIN,bridge:BRIDGE},services={main:'xray',bridge:'xray-bridge'};
const readMachineId='/usr/bin/head -c 34 /etc/machine-id';
const connectBackoff=[250,750];
const transientDialCodes=new Set(['ECONNRESET','ECONNREFUSED','ECONNABORTED','EHOSTUNREACH','ENETUNREACH',
    'ETIMEDOUT','EAI_AGAIN','SSH_ADMISSION_TIMEOUT','SSH_CLOSED_BEFORE_READY']);
function transientDial(error){
    if(error?.level==='client-timeout')return error.code==null||error.code==='ETIMEDOUT';
    return (error?.level==null||error.level==='client-socket'||error.level==='client-dns')&&transientDialCodes.has(error?.code);
}
// Preserve a closed distinction for read-only core rechecks without
// changing existing transport errors, exception messages, or wire DTOs.
const coreReadbackIssues = new WeakMap();
const coreReadbackIssue = error => coreReadbackIssues.get(error);
function withCoreReadbackIssue(error, issue){
    if(issue)coreReadbackIssues.set(error,issue);
    return error;
}
const scopedSha256=/^[a-f0-9]{64}(?![\s\S])/;
const scopedProfileLimit=8<<20, scopedProfileWireLimit=Math.ceil(scopedProfileLimit/3)*4+1;
const scopedProfileChecks=new Map(['scoped-profile-open','scoped-profile-metadata','scoped-profile-read',
    'scoped-profile-generation','scoped-profile-encode'].map(check=>[`STEP:${check}\n`,`STEP:${check}`]));
const familyGeneration=/^(?:0|[1-9][0-9]{0,24})(?::(?:0|[1-9][0-9]{0,24})){2}(?![\s\S])/;
const familyPathId=/^[a-f0-9]{24}(?![\s\S])/;
const pathProfileDelta=readFileSync(join(__dirname,'rebuildPathProfileDelta.py'),'utf8');
const linkProfileDelta=readFileSync(join(__dirname,'rebuildLinkProfileDelta.py'),'utf8');
let reserveProfileDelta;
const reserveIds=['anchorLinkId','primaryExitLinkId','reserveIngressLinkId','reserveExitLinkId'];
// Keep the marker's geoOutboundLinkId meaning: the reserve relay's Geo exit.
const simpleForkIds=[...reserveIds,'primaryGeoExitLinkId','geoOutboundLinkId','geoGatewayId','defaultGatewayId'];
function familyReserveSelector(scope,profile){
    if(scope===null||typeof scope!=='object'||Array.isArray(scope)||
        ![Object.prototype,null].includes(Object.getPrototypeOf(scope)))return;
    const descriptors=Object.getOwnPropertyDescriptors(scope);
    const simple=descriptors.kind?.value==='simple-fork-reserve';
    if(simple){
        const role=descriptors.role?.value,direction=descriptors.direction?.value;
        const hot=Object.hasOwn(descriptors,'hotPortal'), restart=Object.hasOwn(descriptors,'restartPortal');
        if(!['portal','reserve','gateway'].includes(role)||!['add','remove'].includes(direction)||
            profile!==(role==='gateway'?'bridge':'main')||hot&&restart||
            (hot||restart)&&(role!=='portal'||descriptors[hot?'hotPortal':'restartPortal'].value!==true))return;
        const keys=['kind','role','direction',...simpleForkIds,...(role==='gateway'?['gatewayId']:[]),
            ...(hot?['hotPortal']:restart?['restartPortal']:[])];
        if(Reflect.ownKeys(descriptors).length!==keys.length||
            !keys.every(key=>Object.hasOwn(descriptors,key)&&Object.hasOwn(descriptors[key],'value')))return;
        const ids=simpleForkIds.map(key=>descriptors[key].value), gateway=descriptors.gatewayId?.value;
        if(ids.some(id=>typeof id!=='string'||!familyPathId.test(id))||new Set(ids).size!==ids.length||
            new Set(ids.slice(0,6).map(id=>id.slice(-8))).size!==6||role==='gateway'&&!ids.slice(6).includes(gateway))return;
        return ['simple-fork-reserve',role,direction,...ids,gateway??'-',...(hot?['hot-portal']:restart?['restart-portal']:[])].join(':');
    }
    const keys=['kind','role','direction',...reserveIds];
    const dual=Object.hasOwn(descriptors,'primaryDual');
    if(dual&&(descriptors.primaryDual.value!==true||!Object.hasOwn(descriptors.primaryDual,'value')))return;
    if(dual)keys.push('primaryDual');
    const hot=Object.hasOwn(descriptors,'hotPortal');
    const restart=Object.hasOwn(descriptors,'restartPortal');
    if(hot&&restart||(hot||restart)&&(!dual||descriptors[hot?'hotPortal':'restartPortal'].value!==true||descriptors.role?.value!=='portal'))return;
    if(hot)keys.push('hotPortal');
    if(restart)keys.push('restartPortal');
    if(Reflect.ownKeys(descriptors).length!==keys.length||
        !keys.every(key=>Object.hasOwn(descriptors,key)&&Object.hasOwn(descriptors[key],'value')))return;
    const [kind,role,direction,...ids]=keys.slice(0,3+reserveIds.length).map(key=>descriptors[key].value);
    if(kind!=='relay-reserve'||!['portal','reserve','gateway'].includes(role)||!['add','remove'].includes(direction)||
        profile!==(role==='gateway'?'bridge':'main')||ids.some(id=>typeof id!=='string'||!familyPathId.test(id))||
        new Set(ids.map(id=>id.slice(-8))).size!==ids.length)return;
    return [kind,role,direction,...ids,...(dual?['dual-primary']:[]),...(hot?['hot-portal']:restart?['restart-portal']:[])].join(':');
}
const familyPublishedFailures=new Set(['readback','restart','activation']);
const {familyInspectStages,familyReplaceRefusalStages,hotReserveStages}=require('./rebuildReserveActivationDiagnostic');
const familyRefusals=new Set([...familyReplaceRefusalStages,'hot-portal-core']);
const familyInspectRefusals=new Set([...familyInspectStages,'hot-portal-core']);
const hotReserveFailures=new Set(hotReserveStages);
const familyReply=(steps,result)=>{
    const match=typeof result?.stdout==='string'&&/^STEP:([a-z-]+)\n(?![\s\S])/.exec(result.stdout);
    return result?.stderr===''&&match&&steps.has(match[1])?`STEP:${match[1]}`:undefined;
};
// The profile and its unit are from a fixed table. Exact bytes travel via
// guarded stdin, never via argv, stdout or stderr. No writes before EOF + SHA.
const familyReceiver=reserve=>String.raw`import fcntl, hashlib, ipaddress, json, os, re, stat, subprocess, sys, uuid
from contextlib import ExitStack
from pathlib import Path

ROOT = "/"
OWNER = 0
ROOT = Path(ROOT)
SYSTEM = ROOT / 'etc/systemd/system'
XRAY = ROOT / 'usr/local/bin/xray'
CTL = ROOT / 'usr/bin/systemctl'
PROFILES = {'main': (ROOT / '${MAIN.slice(1)}', 'xray.service'),
            'bridge': (ROOT / '${BRIDGE.slice(1)}', 'xray-bridge.service')}
LIMIT = ${scopedProfileLimit}
REG = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOATIME
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
OMIT = set(('ExecCondition ExecStartPre ExecStartPost ExecStop ExecStopPost ExecReload EnvironmentFiles '
            'BindPaths BindReadOnlyPaths TemporaryFileSystem InaccessiblePaths MountImages ExtensionImages '
            'ExtensionDirectories NetworkNamespacePath').split())
EMPTY = OMIT | set(('SourcePath Environment PassEnvironment UnsetEnvironment RootDirectory RootImage '
                    'JoinsNamespaceOf RequiredBy RequisiteOf BoundBy ConsistsOf UpheldBy '
                    'Upholds Requisite TriggeredBy Triggers OnFailure OnSuccess PartOf '
                    'PropagatesStopTo PropagatesReloadTo StopPropagatedFrom').split())
NONE = set('FailureAction SuccessAction StartLimitAction JobTimeoutAction'.split())
NO = set('StopWhenUnneeded RefuseManualStart RefuseManualStop PrivateNetwork PrivateTmp PrivateMounts'.split())
PULL = {'Requires', 'BindsTo', 'Wants'}
CONFLICT = {'Conflicts', 'ConflictedBy'}
STOCK = {'sysinit.target', 'system.slice', '-.mount', 'network.target', 'network-online.target'}
STATE = set('Id LoadState ActiveState SubState Job MainPID ControlPID'.split())
UNIT = STATE | EMPTY | NONE | NO | PULL | CONFLICT | set(('NeedDaemonReload FragmentPath Type KillMode ExecStart '
        'InvocationID Result NRestarts DropInPaths User WorkingDirectory').split())
DROPS = {
    '90-celerity-config-access.conf': b'# Managed by Celerity Xray setup\n[Service]\nSupplementaryGroups=xray\n',
    '90-celerity-logs-directory.conf': b'# Managed by Celerity Xray setup\n[Service]\nLogsDirectory=xray\n',
}
QUIET = dict(stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def generation(s):
    return f'{s.st_dev}:{s.st_ino}:{s.st_ctime_ns}'

def inode(s):
    return (s.st_dev, s.st_ino)

def metadata(s):
    return (s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode))

def digest(data):
    return hashlib.sha256(data).hexdigest()

def directory(stack, path):
    fd = os.open(ROOT, DIR)
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    assert info.st_uid == OWNER and not info.st_mode & 0o022
    for part in path.relative_to(ROOT).parts:
        fd = os.open(part, DIR, dir_fd=fd)
        stack.callback(os.close, fd)
        info = os.fstat(fd)
        assert info.st_uid == OWNER and not info.st_mode & 0o022
    assert inode(info) == inode(path.lstat())
    return fd

def snapshot(parent, name, limit, config=False):
    with os.fdopen(os.open(name, REG, dir_fd=parent), 'rb') as f:
        fd = f.fileno()
        s = os.fstat(fd)
        assert stat.S_ISREG(s.st_mode) and s.st_uid == OWNER and s.st_nlink == 1 and not s.st_mode & 0o7022
        assert 0 < s.st_size <= limit
        raw = f.read(s.st_size + 1)
        assert len(raw) == s.st_size and (not config or not os.listxattr(fd))
        assert generation(s) == generation(os.fstat(fd)) == generation(os.stat(name, dir_fd=parent, follow_symlinks=False))
    return raw, s

def binary_pin(stack):
    parent = directory(stack, XRAY.parent)
    s = os.stat(XRAY.name, dir_fd=parent, follow_symlinks=False)
    assert stat.S_ISREG(s.st_mode) and s.st_uid == OWNER and s.st_nlink == 1 and not s.st_mode & 0o7022
    assert s.st_mode & stat.S_IXUSR and generation(XRAY.lstat()) == generation(s)
    return generation(s)

def unique(pairs):
    row = dict(pairs)
    assert len(row) == len(pairs)
    return row

def unique_json(pairs):
    # Xray's Go config decoder can match struct keys case-insensitively.
    assert len({key.casefold() for key, _ in pairs}) == len(pairs)
    return dict(pairs)

def invalid_constant(_):
    raise ValueError()

def parse(raw):
    # Compare all unrelated numeric tokens exactly (including their type).
    value = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_json,
                       parse_int=lambda x: (x,), parse_float=lambda x: (x,), parse_constant=invalid_constant)
    assert type(value) is dict
    return value

def family_delta(profile, before, after):
    old, new = parse(before), parse(after)
    section, prefix = ('inbounds', 'conn') if profile == 'main' else ('outbounds', 'dial')
    assert type(old[section]) is list and type(new[section]) is list and len(old[section]) == len(new[section])
    changed = [i for i, (left, right) in enumerate(zip(old[section], new[section])) if left != right]
    assert len(changed) == 1
    left, right = old[section][changed[0]], new[section][changed[0]]
    tag = left['tag']
    assert re.fullmatch('rebuild-rp-' + prefix + '-[a-f0-9]{8}', tag) and right['tag'] == tag
    assert sum(isinstance(row, dict) and row.get('tag') == tag for row in old[section]) == 1
    field = 'listen' if profile == 'main' else 'address'
    if profile == 'bridge':
        left, right = left['settings'], right['settings']
    a, b = left[field], right[field]
    assert type(a) is str and type(b) is str and '%' not in a and '%' not in b
    addresses = [ipaddress.ip_address(value) for value in (a, b)]
    assert {ip.version for ip in addresses} == {4, 6}
    assert not any(getattr(ip, 'ipv4_mapped', None) for ip in addresses)
    if profile == 'main':
        assert '0.0.0.0' in (a, b)
    right[field] = a
    assert old == new

${reserve??`${pathProfileDelta}\n${linkProfileDelta}`}

def manager(args):
    return [str(CTL), '--no-pager', '--no-ask-password', *args]

def observe(args):
    r = subprocess.run(manager(args), stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=3)
    assert not r.stderr and len(r.stdout) <= 32768
    return r.stdout.decode('ascii')

def show(name, keys):
    lines = observe(['show', '--all', *('-p' + key for key in sorted(keys)), '--', name]).splitlines()
    row = unique([line.split('=', 1) for line in lines])
    assert set(row) <= keys and keys - row.keys() <= OMIT and row['Id'] == name and row['Job'] in ('', '0')
    return row

def agent_pins(system_fd):
    _, fragment = snapshot(system_fd, 'cc-agent.service', 16384)
    exe = (ROOT / 'usr/local/bin/cc-agent').lstat()
    assert stat.S_ISREG(exe.st_mode) and exe.st_uid == OWNER and not exe.st_mode & 0o7022 and exe.st_mode & 0o100
    return generation(fragment), generation(exe)

def relay_writer(system_fd):
    name = 'cc-agent.service'
    agent = show(name, STATE | {'Result'})
    assert agent['LoadState'] in ('loaded', 'not-found')
    state = (agent['ActiveState'], agent['SubState'], agent['MainPID'], agent['ControlPID'])
    if state == ('inactive', 'dead', '0', '0'):
        assert agent['LoadState'] == 'not-found' or agent['Result'] == 'success'
        return None
    row = show(name, UNIT)
    assert all(agent[key] == row[key] for key in agent)
    assert state[:2] == ('active', 'running') and state[3] == '0' and int(state[2]) > 1
    assert row['LoadState'] == 'loaded' and row['NeedDaemonReload'] == 'no' and row['Result'] == 'success'
    assert row['Type'] == 'simple' and row['KillMode'] == 'control-group' and row['User'] in ('', 'root')
    assert row['FragmentPath'] == str(SYSTEM / name) and not row['DropInPaths']
    assert not any(row.get(key) for key in EMPTY) and all(row[key] == 'none' for key in NONE)
    assert all(row[key] == 'no' for key in NO)
    assert set().union(*(row[k].split() for k in PULL)) <= STOCK
    assert set().union(*(row[k].split() for k in CONFLICT)) <= {'shutdown.target'}
    agent_exe = ROOT / 'usr/local/bin/cc-agent'
    pattern = f'{{ path={agent_exe} ; argv[]={agent_exe} ; ignore_errors=no ; '
    assert re.fullmatch(re.escape(pattern) + r'[^{}]*}', row['ExecStart'])
    assert re.fullmatch('[0-9a-f]{32}', row['InvocationID']) and int(row['InvocationID'], 16)
    return (row['InvocationID'], *agent_pins(system_fd))

def agent_control(action):
    subprocess.run(manager([action, '--job-mode=fail', '--', 'cc-agent.service']), stdout=subprocess.DEVNULL,
                   **QUIET, timeout=12, check=True)

def layout(stack, system_fd, profile, unit, row, argv):
    assert row['FragmentPath'] == str(SYSTEM / unit)
    _, fragment = snapshot(system_fd, unit, 16384)
    drops = row['DropInPaths'].split()
    folder = SYSTEM / (unit + '.d')
    try:
        parent = directory(stack, folder)
    except FileNotFoundError:
        assert not drops
    else:
        on_disk = set()
        with os.scandir(parent) as entries:
            for index, entry in enumerate(entries):
                assert index < 64
                if entry.name.endswith('.conf'):
                    on_disk.add(str(folder / entry.name))
        assert on_disk == set(drops)
    if not drops:
        return (generation(fragment),)
    assert profile == 'main' and 0 < len(drops) <= 3 and len(set(drops)) == len(drops)
    pins = [generation(fragment)]
    for drop in drops:
        path = Path(drop)
        assert path.parent == folder and (path.name in DROPS or path.name == '10-donot_touch_single_conf.conf')
        raw, s = snapshot(parent, path.name, 16384)
        if path.name in DROPS:
            assert raw == DROPS[path.name]
        else:
            lines = [line.removesuffix(b'\r').strip(b' \t') for line in raw.split(b'\n')]
            assert all(b'\0' not in line and b'\r' not in line and not line.endswith(b'\\') for line in lines)
            assert [line for line in lines if line and not line.startswith((b'#', b';'))] == [
                b'[Service]', b'ExecStart=', b'ExecStart=' + argv.encode('ascii')]
        pins.append(generation(s))
    return tuple(pins)

def unit_state(stack, system_fd, profile, path, unit, active=False):
    assert observe(['list-jobs', '--no-legend', '--plain']) == ''
    row = show(unit, UNIT)
    assert row['LoadState'] == 'loaded' and row['NeedDaemonReload'] == 'no' and row['ControlPID'] == '0'
    # Panel-installed units run as nobody; the official Xray installer uses its
    # own unprivileged xray account. Both are accepted, root/other users are not.
    assert row['Type'] == 'simple' and row['KillMode'] == 'control-group' and row['User'] in ('nobody', 'xray')
    assert row['WorkingDirectory'] in ('', '/')
    assert not any(row.get(key) for key in EMPTY) and all(row[key] == 'none' for key in NONE)
    assert all(row[key] == 'no' for key in NO)
    deps = set().union(*(row[key].split() for key in PULL))
    conflicts = set().union(*(row[key].split() for key in CONFLICT))
    assert deps <= STOCK and conflicts <= {'shutdown.target'}
    for name in sorted(deps | conflicts):
        dependency = show(name, {'Id', 'LoadState', 'ActiveState', 'Job'})
        assert dependency['LoadState'] == 'loaded' and dependency['ActiveState'] == ('inactive' if name in conflicts else 'active')
    argv = None
    flags = ('-config', '-c') if profile == 'main' else ('-config',)
    for flag in flags:
        command = f'{XRAY} run {flag} {path}'
        start = f'{{ path={XRAY} ; argv[]={command} ; ignore_errors=no ; '
        if re.fullmatch(re.escape(start) + r'[^{}]*}', row['ExecStart']):
            argv = command
            break
    assert argv is not None
    running = (row['ActiveState'], row['SubState']) == ('active', 'running')
    if running:
        assert re.fullmatch('[1-9][0-9]{0,9}', row['MainPID']) and int(row['MainPID']) > 1
        assert re.fullmatch('[0-9a-f]{32}', row['InvocationID']) and row['InvocationID'] != '0' * 32
        assert row['Result'] == 'success'
    else:
        # A settled failed unit can be restarted by the inverse operation.
        assert not active and (row['ActiveState'], row['SubState']) in (('inactive', 'dead'), ('failed', 'failed')) and row['MainPID'] == '0'
    assert re.fullmatch('0|[1-9][0-9]{0,9}', row['NRestarts'])
    return row, layout(stack, system_fd, profile, unit, row, argv)

def check_machine(expected):
    with (ROOT / 'etc/machine-id').open('rb') as stream:
        assert stream.read(34) in (expected, expected + b'\n')

def replace():
    global step, published, hot_failure
    profile, machine, expected, before_sha, after_sha, *scope, length = sys.argv[1:]
    assert len(scope) <= 1
    selector = scope[0] if scope else ''
    live_primary = selector.endswith(':live-primary')
    if live_primary:
        selector = selector.removesuffix(':live-primary')
    link_edit = re.fullmatch('link-edit:(' + WIRE_ID + ')', selector)
    legacy_reserve, simple_fork = ${reserve===undefined?'False, False':'RESERVE_SCOPE.fullmatch(selector), SIMPLE_FORK_SCOPE.fullmatch(selector)'}
    relay_reserve = legacy_reserve or simple_fork
    assert not scope or link_edit or relay_reserve or re.fullmatch(WIRE_ID, selector)
    assert not live_primary or legacy_reserve and legacy_reserve.groups()[:2] == ('portal', 'remove')
    path, unit = PROFILES[profile]
    inspect = length == 'inspect'
    portal_mode = relay_reserve and relay_reserve.groups()[-1]
    hot_portal = portal_mode == ':hot-portal'
    restart_portal = portal_mode == ':restart-portal'
    assert not portal_mode or profile == 'main' and relay_reserve[1] == 'portal' and (simple_fork or legacy_reserve[7])
    assert not inspect or not scope or portal_mode and not live_primary
    assert os.geteuid() == OWNER
    if not inspect:
        length = int(length)
        assert 0 < length <= LIMIT
        raw = sys.stdin.buffer.read(length + 1)
        assert len(raw) == length and digest(raw) == after_sha
    step = 'machine'
    check_machine(machine.encode('ascii'))
    with ExitStack() as stack:
        step = 'host-lock'
        system_fd = directory(stack, SYSTEM)
        fcntl.flock(system_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        parent = directory(stack, path.parent)
        fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)

        def check_host():
            global step
            writer = None
            step = 'host-lock'
            assert inode(os.fstat(system_fd)) == inode(SYSTEM.lstat())
            assert inode(os.fstat(parent)) == inode(path.parent.lstat())
            try:
                os.stat('celerity-rebuild-l2tp-network.service', dir_fd=system_fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise ValueError()
            step = 'machine'
            check_machine(machine.encode('ascii'))
            if profile == 'main':
                step = 'main-writer'
                writer = relay_writer(system_fd)
            step = 'unit'
            with ExitStack() as sample:
                return unit_state(sample, system_fd, profile, path, unit), binary_pin(sample), writer

        def preimage():
            global step
            step = 'preimage'
            data, s = snapshot(parent, path.name, LIMIT, config=True)
            assert generation(s) == expected and digest(data) == before_sha
            return data, metadata(s)

        host = check_host()
        before, (uid, gid, mode) = preimage()

        def portal_process(observed):
            global step
            step = 'hot-preflight'
            row, _ = observed
            assert row['ActiveState'] == 'active'
            # Bind the real process to the same stock argv as the manager row.
            process = Path('/proc') / row['MainPID']
            actual = (process / 'cmdline').read_bytes().split(b'\x00')
            assert actual in [[str(XRAY).encode(), b'run', flag, str(path).encode(), b''] for flag in (b'-config', b'-c')]
            return process

        def prove_portal(allowed):
            global step
            step = 'hot-preflight'
            core = reserve_portal_core(XRAY, host[1])
            step = 'hot-portal-core'
            assert core in allowed
            step = 'hot-preflight'
            process = portal_process(host[0])
            start = reserve_portal_start(process, XRAY, host[1])
            binding = (start, reserve_owned_listener(process, api_port))
            return core, process, binding

        def portal_preflight(allowed):
            proof = prove_portal(allowed)
            core, process, binding = proof
            api = None
            if core == HOT_PORTAL_CORE:
                api = ReservePortalApi(XRAY, process, host[1], api_port, binding)
                api.verify(original)
            # The restart-only build needs proof of the running executable and
            # API ownership. It never enters the live routing writer.
            assert check_host() == host
            preimage()
            return proof, api

        if inspect:
            step = 'unit'
            assert host[0][0]['ActiveState'] == 'active'
            if portal_mode:
                step = 'hot-preflight'
                original = parse(before)
                image = simple_fork_portal_image if simple_fork else reserve_portal_image
                api_port = image(original, relay_reserve, relay_reserve[2] == 'remove')
                allowed = (HOT_PORTAL_CORE, RESTART_PORTAL_CORE) if hot_portal else (RESTART_PORTAL_CORE,)
                proof, _ = portal_preflight(allowed)
                if hot_portal and proof[0] == RESTART_PORTAL_CORE:
                    return 'restart-portal'
            return
        step = 'family-delta'
        available_ports = []
        if link_edit:
            available_port = link_delta(profile, before, raw, link_edit[1], parse)
            if available_port is not None:
                available_ports = [available_port]
        elif simple_fork:
            available_ports = simple_fork_delta(profile, before, raw, simple_fork, parse)
        elif legacy_reserve:
            available_ports = reserve_delta(profile, before, raw, legacy_reserve, parse)
        elif scope:
            path_delta(profile, before, raw, selector, parse)
        else:
            family_delta(profile, before, raw)
        if portal_mode:
            original = parse(before)
            image = simple_fork_portal_image if simple_fork else reserve_portal_image
            plan = simple_fork_portal_plan if simple_fork else reserve_portal_plan
            api_port = image(original, relay_reserve, relay_reserve[2] == 'remove')
            plan(original, parse(raw), relay_reserve)
            allowed = (HOT_PORTAL_CORE if hot_portal else RESTART_PORTAL_CORE,)
            portal_binding, api = portal_preflight(allowed)

        def check_primary():
            global step
            if live_primary:
                step = 'primary-probe'
                reserve_probe_primary(before, relay_reserve[3], host[0][0]['MainPID'], parse, XRAY)
                assert check_host() == host
                preimage()

        def check_port():
            for available_port in available_ports:
                check = subprocess.run([str(ROOT / 'usr/bin/ss'), '-Hltn', f'sport = :{available_port}'],
                                       stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=3)
                assert not check.stdout and not check.stderr

        check_port()
        check_primary()
        name = '.rebuild-family-' + uuid.uuid4().hex + '.json'
        stage = path.parent / name
        own = None
        activated_pin = None
        hot_phase = None
        try:
            step = 'stage'
            with os.fdopen(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent), 'wb') as f:
                fd = f.fileno()
                own = inode(os.fstat(fd))
                f.write(raw)
                f.flush()
                os.fchown(fd, uid, gid)
                os.fchmod(fd, mode)
                os.fsync(fd)
            staged, s = snapshot(parent, name, LIMIT, config=True)
            assert staged == raw and inode(s) == own and metadata(s) == (uid, gid, mode)
            step = 'xray-test'
            subprocess.run([str(XRAY), 'run', '-test', '-config', str(stage)], stdout=subprocess.DEVNULL,
                           **QUIET, timeout=10, check=True)
            current = check_host()
            assert current == host
            step = 'stage'
            assert generation(os.stat(name, dir_fd=parent, follow_symlinks=False)) == generation(s)
            # Last preimage check, under both flocks, before the atomic rename.
            preimage()
            if host[2] is not None:
                # Only a verified managed MAIN can own this writer. A final flush
                # must never be overwritten, even when it wrote identical bytes.
                writer = host[2]
                def resume():
                    global step
                    # A published portal image with no proved successor stays fenced.
                    if restart_portal and published and activated_pin is None:
                        return
                    prior = step
                    step = 'writer-unknown'
                    assert not (hot_portal and published and activated_pin is None)
                    assert relay_writer(system_fd) is None
                    if scope:
                        assert agent_pins(system_fd) == writer[1:]
                    agent_control('start')
                    active = relay_writer(system_fd)
                    assert active and active[0] != writer[0] and active[1:] == writer[1:]
                    if hot_portal:
                        assert check_host() == (host[0], host[1], active)
                        api.verify(parse(raw if published else before))
                    if restart_portal and activated_pin is not None:
                        assert check_host() == (activated, host[1], active)
                        assert reserve_portal_start(successor, XRAY, host[1]) == successor_start
                    step = prior
                    if scope and activated_pin is not None:
                        assert readback() == activated_pin
                        step = prior
                step = 'writer-unknown'
                agent_control('stop')
                stack.callback(resume)
                assert relay_writer(system_fd) is None
                host = (host[0], host[1], None)
                assert check_host() == host
                preimage()
            if available_ports:
                step = 'family-delta'
                check_port()
                preimage()
            check_primary()
            if portal_mode:
                checked, _ = portal_preflight(allowed)
                step = 'hot-preflight'
                assert checked == portal_binding
            step = 'publish'
            assert generation(os.stat(name, dir_fd=parent, follow_symlinks=False)) == generation(s)
            os.replace(name, path.name, src_dir_fd=parent, dst_dir_fd=parent)
            published = True
            own = None

            def readback():
                global step
                step = 'readback'
                installed, info = snapshot(parent, path.name, LIMIT, config=True)
                assert inode(info) == inode(s) and installed == raw and metadata(info) == (uid, gid, mode)
                assert generation(path.lstat()) == generation(info)
                return generation(info)

            step = 'readback'
            os.fsync(parent)
            pin = readback()
            # Reconfirm the manager, original invocation and writer state
            # before entering systemd. A file drift also vetoes restart.
            current = check_host()
            step = 'activation'
            assert current == host
            assert readback() == pin
            if hot_portal:
                def mark_hot(phase):
                    nonlocal hot_phase
                    hot_phase = phase
                mark_hot('hot-verify-before')
                api.edit(parse(before), parse(raw), relay_reserve, mark_hot)
                mark_hot('hot-readback')
                assert check_host() == host and readback() == pin
                activated_pin = pin
                return pin
            if restart_portal:
                assert prove_portal(allowed) == portal_binding
                assert readback() == pin
            step = 'restart'
            restarted = subprocess.run(manager(['restart', '--job-mode=fail', '--', unit]),
                                       stdout=subprocess.DEVNULL, **QUIET, timeout=25)
            assert restarted.returncode == 0
            step = 'activation'
            with ExitStack() as sample:
                activated = unit_state(sample, system_fd, profile, path, unit, active=True)
                assert activated[0]['InvocationID'] != host[0][0]['InvocationID']
                assert activated[1] == host[0][1] and binary_pin(sample) == host[1]
            assert readback() == pin
            current = check_host()
            step = 'activation'
            assert current == (activated, host[1], None)
            if restart_portal:
                assert reserve_portal_core(XRAY, host[1]) == RESTART_PORTAL_CORE
                successor = portal_process(activated)
                successor_start = reserve_portal_start(successor, XRAY, host[1])
                assert (successor, successor_start) != (portal_binding[1], portal_binding[2][0])
            assert readback() == pin
            activated_pin = pin
        except Exception:
            # Preserve the phase before the agent callback can replace it.
            if hot_portal and published:
                hot_failure = hot_phase
            raise
        finally:
            if own is not None:
                old_step = step
                step = 'cleanup'
                assert inode(os.stat(name, dir_fd=parent, follow_symlinks=False)) == own
                os.unlink(name, dir_fd=parent)
                step = old_step
        return activated_pin if relay_reserve else None

step, published, hot_failure = 'input', False, None

def report_hot_failure():
    if hot_failure in ${JSON.stringify([...hotReserveFailures])}:
        print('STEP:' + hot_failure)
        return True
    return False

try:
    pin = replace()
except subprocess.TimeoutExpired:
    if published or step == 'writer-unknown':
        report_hot_failure()
        sys.exit(72)  # A timed out local systemctl cannot cancel a manager job.
    print('STEP:' + step)
    sys.exit(70)
except Exception:
    if step in ('cleanup', 'writer-unknown'):
        report_hot_failure()
        sys.exit(72)
    if not report_hot_failure():
        print('STEP:' + (step if not published or step in ('restart', 'readback') else 'activation'))
    sys.exit(71 if published else 70)
print('FAMILY:restart-portal' if pin == 'restart-portal' else 'FAMILY:ok' if pin is None else 'FAMILY:ok:' + pin)`;
const familyQuote=value=>`'${value.replaceAll("'", "'\\''")}'`;
function packedReserveDelta(){
    // Pack the shared helper definitions with the reserve predicates so even
    // the longer fork selector stays below the stock SSH command budget.
    const source = Buffer.from(`${pathProfileDelta}\n${linkProfileDelta}\n${readFileSync(join(__dirname,'rebuildRelayReserveProfileDelta.py'),'utf8')}`);
    const payload = deflateSync(source).toString('base64');
    return `import base64, zlib\n_reserve_inflater = zlib.decompressobj()\n` +
        `_reserve_bytes = _reserve_inflater.decompress(base64.b64decode('${payload}', validate=True), ${source.length+1})\n` +
        'assert _reserve_inflater.eof and not (_reserve_inflater.unused_data or _reserve_inflater.unconsumed_tail)\n' +
        `assert len(_reserve_bytes) == ${source.length} and hashlib.sha256(_reserve_bytes).hexdigest() == '${profileSha256(source)}'\n` +
        'exec(_reserve_bytes)\ndel _reserve_bytes, _reserve_inflater';
}
function familyCommand(profile,machineId,generation,before,after,scope){
    const reserve=scope?.startsWith('relay-reserve:')||scope?.startsWith('simple-fork-reserve:')?
        (reserveProfileDelta??=packedReserveDelta()):undefined;
    const argv=[familyReceiver(reserve),profile,machineId,generation,profileSha256(before),after?profileSha256(after):'-',
        ...(scope===undefined?[]:[scope]),after?String(after.length):'inspect'];
    const command=`exec /usr/bin/timeout -k 1s 55s /usr/bin/env -i LC_ALL=C PATH=/usr/bin:/bin /usr/bin/python3 -I -B -c ${argv.map(familyQuote).join(' ')}`;
    if(reserve!==undefined&&Buffer.byteLength(command)>=65536)throw fail('REBUILD_FAMILY_PROFILE_INVALID');
    return command;
}
// ASCII framing preserves bytes even when SSH chunks split a UTF-8 character.
// Compare the open file and its original name with the same generation
// definition used by observeProfilePins, which also brackets these reads.
const scopedProfileProbe=`import base64, os, stat, sys

def generation(st):
    return st.st_dev, st.st_ino, st.st_ctime_ns

try:
    check = "scoped-profile-open"
    path = sys.argv[1]
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        check = "scoped-profile-metadata"
        st = os.fstat(fd)
        assert stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == 0 and not st.st_mode & 0o7022
        check = "scoped-profile-read"
        data = file.read(${scopedProfileLimit + 1})
        assert 0 < len(data) == st.st_size <= ${scopedProfileLimit}
        check = "scoped-profile-generation"
        assert generation(st) == generation(os.fstat(fd)) == generation(os.stat(path, follow_symlinks=False))
    check = "scoped-profile-encode"
    print(base64.b64encode(data).decode("ascii"))
except Exception:
    print("STEP:" + check)
    sys.exit(70)`;
const readArchitecture='/usr/bin/uname -m';
const proofArchitectures=new Map([['x86_64\n',['amd64',62]],['aarch64\n',['arm64',183]]]);
const proofs=new Map();

const accountMapReceiver=()=>{
    const direct=require('./rebuildRelayDirect');
    return (direct.accountMapProtocol===1||direct.supportsAccountProfileApply?.()===true)&&typeof direct.observeApplyAccountMap==='function'&&
        typeof direct.applyAccountMap==='function'?direct:undefined;
};
const hasAccountMapReceiver=()=>Boolean(accountMapReceiver());

const applyActions={check:'check-apply-network',prepare:'prepare-apply-network',
    verify_before_restart:'verify-apply-network',publish:'publish-apply-profiles',
    restart:'restart-apply-network',verify_after_restart:'finalize-apply-profiles'};
const guardExit=70, machineUnavailable='REBUILD_APPLY_MACHINE_ID_UNAVAILABLE', machineMismatch='REBUILD_APPLY_MACHINE_ID_MISMATCH';
function guardMutation(machineId,command){
    // Read at most one byte past the longest accepted value. Encoding bytes
    // avoids shell command substitution silently dropping LF or NUL bytes.
    const expected=Buffer.from(machineId).toString('hex').replace(/../g,' $&');
    return `c3_machine_bytes=$(LC_ALL=C /usr/bin/od -An -v -N 34 -w34 -tx1 -- /etc/machine-id 2>/dev/null) || { printf '%s\\n' ${machineUnavailable} >&2; exit ${guardExit}; }; `+
        `case "$c3_machine_bytes" in '${expected}'|'${expected} 0a') ;; *) printf '%s\\n' ${machineMismatch} >&2; exit ${guardExit};; esac; ${command}`;
}
const membershipAgentConfig='/etc/cc-agent/config.json', maxMembershipAgentConfig=65536;
const membershipAgentCtl='LC_ALL=C systemctl --no-pager --no-ask-password';
const membershipRecoveryLine='c3-membership-recovery-start\n';
const membershipRecoveryBytes=Buffer.from(membershipRecoveryLine);
const membershipRecoveryHex=membershipRecoveryBytes.toString('hex').replace(/../g,' $&');
// Read the exact line and EOF before even observing systemd. Compare the
// bounded raw bytes: shell read can silently discard NULs in malformed input.
const membershipRecoveryBound=membershipRecoveryBytes.length+1;
const membershipRecoveryGuard=`c3_recovery_wire=$(LC_ALL=C /usr/bin/od -An -v -N ${membershipRecoveryBound} -w${membershipRecoveryBound} -tx1); `+
    `IFS= read -r c3_recovery_permit <<C3_RECOVERY_WIRE\n$c3_recovery_wire\nC3_RECOVERY_WIRE\n`+
    `test "$c3_recovery_permit" = '${membershipRecoveryHex}'; `;
const membershipConfigFileGuard=`test ! -L /etc/cc-agent; test ! -L ${membershipAgentConfig}; test -f ${membershipAgentConfig}; `+
    `test "$(stat -c %s -- ${membershipAgentConfig})" -le ${maxMembershipAgentConfig}`;
function requireMembershipAgentState(active){
    // Job is the selected unit's job, not a lock against other systemd users.
    // A successful stop command alone does not exclude a failed unit result.
    const state=active?'active':'inactive', sub=active?'running':'dead', pid=active?'[1-9][0-9]*':'0';
    return `state=$(${membershipAgentCtl} show --all -p LoadState -p ActiveState -p SubState -p MainPID -p Job -p Result -- cc-agent.service); `+
        `printf '%s\\n' "$state" | LC_ALL=C awk -F= '`+
        `$0 ~ /^(LoadState=loaded|ActiveState=${state}|SubState=${sub}|MainPID=${pid}|Job=0?|Result=success)$/ && !seen[$1]++ { n++; next } `+
        `{ bad=1 } END { exit (bad || n!=6) }'`;
}
const mainWriterNodes=new WeakMap();
const mainWriterNode=transport=>mainWriterNodes.get(transport);
// All shell strings are fixed or constructed from locally generated constants.
// Profile contents (including REALITY private keys) are only passed via stdin.
function createTransport(node, SSH=require('./nodeSSH'), authority) {
    const ssh=new SSH(node,authority?.sshOptions), token=randomUUID(), staged=new Map();
    const ordinaryPortal=!authority&&node.cascadeRole==='portal';
    const familyAuthority=authority?.mainApply===true&&!authority.relay&&!authority.installation&&!authority.unreachable&&
        !authority.merged&&typeof authority.verifyMainBinding==='function'&&
        typeof authority.machineId==='string'&&/^[a-f0-9]{32}(?![\s\S])/.test(authority.machineId)&&
        typeof authority.sshOptions?.expectedHostKeySha256==='string'&&scopedSha256.test(authority.sshOptions.expectedHostKeySha256)&&
        !!authority.sshOptions.expectedEndpoint;
    let connected=false, attemptedStage=false, attestationStarted=false, attested=false, closed=false;
    let execPinned, runtimeUnsafe=false, mainWindowUsed=false, membershipWriterFence, scopedAttestation;
    // A pooled channel can reconnect between commands. A bound transport keeps
    // one direct client from machine-ID attestation through cleanup, with no replay.
    if(authority)ssh.usePool=false;
    const temp=profile=>`${paths[profile]}.rebuild-${token}.json`;
    function machineFailure(phase,reason){
        // Keep merged relay grant errors intact. Only log fixed reason codes
        // and the panel node ID, never the observed IDs or SSH output.
        const mismatch=reason==='mismatch';
        const error=authority.merged
            ? (mismatch?identityChanged():fail('REBUILD_L2TP_SSH_CONNECT_FAILED'))
            : fail(mismatch?'REBUILD_L2TP_MACHINE_ID_MISMATCH':machineUnavailable);
        if(mismatch)withCoreReadbackIssue(error,'mismatch');
        else if(reason==='connection'||reason==='timeout')withCoreReadbackIssue(error,'unreachable');
        try {
            const id=String(node._id??'');
            const nodeId=/^[a-f0-9]{24}(?![\s\S])/i.test(id)?id:'unknown';
            require('../utils/logger').warn(JSON.stringify({event:'rebuild.machine_id.failure',nodeId,phase,reason,code:error.code}));
        } catch { /* Logging cannot change the refusal. */ }
        return error;
    }
    const attestMachine=(pinned=authority.mainApply,expectedMachineId)=>
        measure('attest-machine',node,()=>readAttestation(pinned,expectedMachineId));
    async function readAttestation(pinned,expectedMachineId){
        let result;
        try{result=await (pinned?execPinned(readMachineId,{timeout:10000,maxOutputBytes:34}):ssh.exec(readMachineId,{timeout:10000}));}
        catch(error){
            throw machineFailure('attest',execFailureReason(error)??(isExecConnectionFailure(error)?'connection':'exec'));
        }
        if(result?.code!==0)throw machineFailure('attest','exit');
        if(result.stderr!=='')throw machineFailure('attest','stderr');
        if(typeof result.stdout!=='string'||!/^[a-f0-9]{32}\n?(?![\s\S])/.test(result.stdout))
            throw machineFailure('attest','invalid');
        const machineId=expectedMachineId??authority.machineId;
        if(![machineId,`${machineId}\n`].includes(result.stdout))throw machineFailure('attest','mismatch');
    }
    function verifyScopedAttestation({exec,machineId}){
        if(!closed&&exec===execPinned&&machineId===authority.machineId){
            try{if(exec.verifyAttestationConnection()===true)return;}
            catch{ /* Keep the connection diagnostic private. */ }
        }
        throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
    }
    async function attest({retryInitialConnect=false}={}){
        if(closed||attestationStarted)throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
        attestationStarted=true;
        await authority.verify();
        // Only a fresh Apply opening may retry. Each one-shot attempt owns its
        // socket and slot; no command, including machine-ID, is in this loop.
        const retry=retryInitialConnect===true&&!authority.unreachable;
        const deadline=performance.now()+CONNECT_TIMEOUT_MS;
        for(let attempt=0;;attempt++){
            if(closed)throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
            const remaining=deadline-performance.now();
            const reserve=connectBackoff.slice(attempt).reduce((sum,ms)=>sum+ms,0);
            const timeout=retry?Math.floor((remaining-reserve)/(connectBackoff.length+1-attempt)):CONNECT_TIMEOUT_MS;
            if(timeout<1)throw fail('REBUILD_L2TP_SSH_CONNECT_FAILED');
            try{
                if(authority.mainApply&&!authority.relay&&!authority.unreachable)execPinned=await ssh.connectApplyOnce(timeout,attempt>0);
                else execPinned=await ssh.connectDirectOnce(timeout,undefined,attempt>0);
            }catch(error){
                if(authority.merged&&error?.code==='SSH_HOST_KEY_MISMATCH')throw identityChanged();
                const delay=connectBackoff[attempt];
                if(!retry||delay===undefined||!transientDial(error)||closed||performance.now()+delay>=deadline)
                    throw withCoreReadbackIssue(fail('REBUILD_L2TP_SSH_CONNECT_FAILED'),
                        error?.code==='SSH_HOST_KEY_MISMATCH'?'mismatch':transientDial(error)||
                            error?.level==='client-dns'&&error.code==='ENOTFOUND'?'unreachable':undefined);
                await new Promise(resolve=>setTimeout(resolve,delay));
                if(closed)throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
                if(performance.now()>=deadline)throw fail('REBUILD_L2TP_SSH_CONNECT_FAILED');
                if(await authority.verify()===false)throw fail('REBUILD_LOCK_LOST');
                continue;
            }
            if(retry&&performance.now()>=deadline)throw fail('REBUILD_L2TP_SSH_CONNECT_FAILED');
            break;
        }
        if(closed)throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
        connected=true;
        await authority.verify();
        if(closed)throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
        const machineId=authority.machineId;
        const cacheable=authority.reuseScopedAttestation===true&&authority.mainApply&&machineId!=null&&
            typeof execPinned?.verifyAttestationConnection==='function';
        if(machineId!=null)await attestMachine(undefined,cacheable?machineId:undefined);
        const verified=await authority.verify();
        if(cacheable){
            if(verified===false)throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
            const attestation={exec:execPinned,machineId};
            verifyScopedAttestation(attestation);
            scopedAttestation=attestation;
        }
        attested=true;
    }
    async function verifyIdentity(){
        await authority.verify();
        await attestMachine();
        await authority.verify();
    }
    function mainStateIssue(){
        if(closed)return 'closed';
        if(!attested)return 'attested';
        if(runtimeUnsafe)return 'runtimeUnsafe';
    }
    function mainConnectionIssue(){
        const issue=mainStateIssue();
        if(issue)return issue;
        try{if(execPinned?.verifyConnection?.()===true)return;}
        catch{ /* Never expose the original SSH diagnostic. */ }
        return 'connection';
    }
    let familyBusy=false, familyUncertain=false;
    async function replaceFamilyProfile(input){
        const {profile,before,after,generation,verify,onDispatch,pathLinkId,linkEditId,scope,beforeDispatch}=input??{};
        const invalid=()=>fail('REBUILD_FAMILY_PROFILE_INVALID');
        const reserveSelector=scope===undefined?undefined:familyReserveSelector(scope,profile);
        if((profile!=='main'&&profile!=='bridge')||!Buffer.isBuffer(before)||before.length===0||before.length>scopedProfileLimit||
            !Buffer.isBuffer(after)||after.length===0||after.length>scopedProfileLimit||
            typeof generation!=='string'||!familyGeneration.test(generation)||typeof verify!=='function'||
            typeof onDispatch!=='function'||[pathLinkId,linkEditId,scope].filter(value=>value!==undefined).length>1||
            scope!==undefined&&reserveSelector===undefined||
            beforeDispatch!==undefined&&(typeof beforeDispatch!=='function'||scope?.role!=='portal'||scope?.direction!=='remove')||
            [pathLinkId,linkEditId].some(id=>id!==undefined&&(typeof id!=='string'||!familyPathId.test(id))))throw invalid();
        const unknown=detail=>{
            familyUncertain=true;
            return Object.assign(fail('REBUILD_FAMILY_PROFILE_OUTCOME_UNKNOWN',detail),{remoteOutcomeUncertain:true});
        };
        if(familyUncertain)throw unknown();
        if(familyBusy||mainWindowUsed||attemptedStage)throw fail('REBUILD_FAMILY_PROFILE_BUSY');
        let active=true, dispatched=false, handoffError;
        const live=()=>{
            if(!active||mainConnectionIssue())throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        };
        const guard=async()=>{
            live();
            if(await verify()===false||await authority.verifyMainBinding()===false)throw fail('REBUILD_LOCK_LOST');
            live();
        };
        // Legacy Remove also has a remote synthetic sentinel. Simple fork
        // admission uses paired path proof at the guarded handoff instead;
        // it does not pretend either HTTPS endpoint is the legacy sentinel.
        const selector=beforeDispatch&&reserveSelector.startsWith('relay-reserve:') ? `${reserveSelector}:live-primary`
            : reserveSelector??(linkEditId===undefined?pathLinkId:`link-edit:${linkEditId}`);
        const bytes=Buffer.from(after), command=familyCommand(profile,authority.machineId,generation,before,bytes,selector);
        familyBusy=true;
        try{
            await guard();
            let result;
            try{
                result=await execPinned(command,{stdin:bytes,timeout:60000,maxOutputBytes:256},async()=>{
                    try{
                        // The remote program cannot stage anything until this
                        // guarded channel delivers the complete stdin payload.
                        await guard();
                        if(beforeDispatch)await beforeDispatch();
                        if(dispatched)throw unknown();
                        const notification=onDispatch();
                        if(typeof notification?.then==='function'){
                            void Promise.resolve(notification).catch(()=>{});
                            throw invalid();
                        }
                        live();
                        dispatched=true;
                        return true;
                    }catch(error){handoffError={error};throw error;}
                });
            }catch{
                if(dispatched)throw unknown();
                if(handoffError)throw handoffError.error;
                throw fail('REBUILD_FAMILY_PROFILE_REFUSED','STEP:handoff');
            }
            if(!dispatched)throw fail('REBUILD_FAMILY_PROFILE_REFUSED','STEP:handoff');
            if(mainConnectionIssue())throw unknown();
            if(result?.code===0&&result.stderr===''){
                if(reserveSelector===undefined&&result.stdout==='FAMILY:ok\n')return true;
                if(reserveSelector!==undefined&&typeof result.stdout==='string'&&
                    result.stdout.startsWith('FAMILY:ok:')&&result.stdout.endsWith('\n')){
                    const appliedGeneration=result.stdout.slice('FAMILY:ok:'.length,-1);
                    if(familyGeneration.test(appliedGeneration)&&appliedGeneration!==generation)return {generation:appliedGeneration};
                }
            }
            if(result?.code===70){
                const detail=familyReply(familyRefusals,result);
                if(detail)throw fail('REBUILD_FAMILY_PROFILE_REFUSED',detail);
            }
            if(result?.code===71){
                const detail=familyReply(familyPublishedFailures,result)??(scope?.hotPortal&&familyReply(hotReserveFailures,result));
                if(detail)throw Object.assign(fail('REBUILD_FAMILY_PROFILE_APPLIED_UNVERIFIED',detail),{remoteProfilePublished:true});
            }
            if(result?.code===72&&scope?.hotPortal){
                const detail=familyReply(hotReserveFailures,result);
                if(detail)throw unknown(detail);
            }
            throw unknown();
        }finally{active=false;familyBusy=false;}
    }
    function pathController({verify,onDispatch}={}){
        if(verify!==undefined&&typeof verify!=='function'||onDispatch!==undefined&&typeof onDispatch!=='function')
            throw fail('REBUILD_PATH_CONTROLLER_UNAVAILABLE');
        const live=()=>{
            if(mainConnectionIssue())throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        };
        const guard=async()=>{
            await verifyOrdinaryScopedRead();
            const extra=await verify?.();
            if(extra!==undefined&&extra!==true)throw fail('REBUILD_LOCK_LOST');
            live();
            await attestMachine(true);
            await verifyOrdinaryScopedRead();
            return true;
        };
        return require('./rebuildPathController').createPathController({machineId:authority.machineId,verify:guard,
            execPinned(command,options,handoff){
                live();
                return execPinned(command,options,handoff??guard);
            },
            onDispatch(){
                const result=onDispatch?.();
                live();
                return result;
            },
        });
    }
    async function openMainWindow(options, scoped=false){
        const live=()=>{
            if(closed||!connected||!attested||runtimeUnsafe||typeof execPinned?.openHeld!=='function'){
                throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
            }
        };
        live();
        if(mainWindowUsed)throw fail('REBUILD_MAIN_WINDOW_USED');
        const {timeout,maxFrameBytes,verifyOwner,verifyBeforeFrame,verifyCommittedRelease,bootstrap,noteFrameCheckFailure}=options??{};
        if(typeof verifyOwner!=='function'||typeof verifyBeforeFrame!=='function')throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        const rollback = Object.hasOwn(bootstrap??{},'rollbackOnly');
        if(scoped!==Object.hasOwn(bootstrap??{},'scopedStop')||scoped&&(!scopedMode()||
            options.attestExit!==true||verifyCommittedRelease!==undefined)){
            throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        }
        if(rollback!==Object.hasOwn(bootstrap??{},'rollbackSteps')||rollback&&(bootstrap.rollbackOnly!==true||
            (bootstrap.direct!==null)!==!!(authority.relay&&authority.installation)||
            Object.hasOwn(bootstrap,'agentConfig')||options.attestExit!==true||verifyCommittedRelease!==undefined)){
            throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        }
        const verify=async (frame,json)=>{
            // Only the private adapter authorizes a release on this same
            // original channel after COMMIT and independent readback. The
            // lower SSH layer still verifies its original socket at handoff.
            if(frame&&json==='{"action":"release"}'&&verifyCommittedRelease){
                const proof=await verifyCommittedRelease();
                if(proof!==undefined)return proof===true&&!closed;
            }
            let check='transport-live';
            try{
                live();
                if(scoped&&frame){
                    // The adapter records which of its own frame checks failed.
                    check=undefined;
                    if(await verifyBeforeFrame(json)!==true)return false;
                    check='transport-live';
                    if(json==='{"action":"release"}')return !closed;
                }else{
                    let owned;
                    try{owned=await verifyOwner();}catch{ /* A missing owner proof is a refusal. */ }
                    if(owned!==true)throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                    if(frame&&await verifyBeforeFrame()!==true)return false;
                }
                live();
                check='transport-binding';
                await authority.verifyMainBinding();
                check='transport-live';
                live();
                return true;
            }catch(error){
                if(scoped&&frame&&check)noteFrameCheckFailure?.(json,check);
                throw error;
            }
        };
        // Opening needs its own owner fence: the phase verifier may only be
        // usable once the caller has installed the returned channel.
        if(!bootstrap||bootstrap.machineId!==(authority.machineId??null))throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        heldOptions(readArchitecture,{timeout,maxFrameBytes,verifyBeforeFrame:()=>verify(true)});
        mainWindowUsed=true;
        await verify(false);
        const result=await execPinned(readArchitecture,{timeout:5000,maxOutputBytes:32});
        const target=result?.code===0&&result.stderr===''&&proofArchitectures.get(result.stdout);
        if(!target)throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        const [arch,machine]=target;
        let proof=proofs.get(arch);
        if(!proof){
            try{proof=readFileSync(join(__dirname,'../../libexec',`rebuild-main-proof-linux-${arch}`));}
            catch{throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');}
            if(proof.length<64||proof.length>MAX_MAIN_PROOF_BYTES||proof.readUInt16LE(18)!==machine)throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
            proofs.set(arch,proof);
        }
        const timed=hasOperationTiming()&&!bootstrap.previewOnly;
        const timingBootstrap=timed?{...bootstrap,restartTiming:true}:undefined;
        const requestTiming=timed&&Buffer.byteLength(JSON.stringify(timingBootstrap))<=16384;
        const {command,preamble}=require('./rebuildRelayDirect').bundledMainReceiverCommand(requestTiming?timingBootstrap:bootstrap,proof);
        const limits=heldOptions(command,{timeout,maxFrameBytes,preamble,attestExit:scoped||rollback,
            scopedMainDiagnostics:scoped,verifyBeforeFrame:json=>verify(true,json)});
        await verify(false);
        live();
        if(!timed)return execPinned.openHeld(command,limits);
        return observeMainRestart(await execPinned.openHeld(command,limits),node,requestTiming);
    }
    async function openOrdinaryScopedReadWindow({bootstrap,timeout,maxFrameBytes,verifyOwner}){
        // Both ends restrict Preview to hold (including guarded baseline) and release.
        if(Object.hasOwn(bootstrap??{},'previewOnly')||Object.hasOwn(bootstrap??{},'rollbackOnly')||
            Object.hasOwn(bootstrap??{},'agentConfig'))throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        let frame='hold';
        const channel=await openMainWindow({bootstrap:{...bootstrap,previewOnly:true},timeout,maxFrameBytes,verifyOwner,attestExit:true,
            async verifyBeforeFrame(encoded){
                return encoded===JSON.stringify({action:frame})&&await verifyOwner()===true;
            }},true);
        const exchange=async action=>{
            const reply=await channel.request({action});
            if(reply?.ok!==true||reply.value!==null||Object.keys(reply).length!==2){
                const error=fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                throw action==='hold'?markScopedReceiverRefusal(error,reply):error;
            }
        };
        try{await exchange('hold');}
        catch(error){await channel.abortAndDrain();throw error;}
        return Object.freeze({async release(){
            if(frame!=='hold')throw fail('REBUILD_MAIN_WINDOW_USED');
            frame='release';
            try{await exchange('release');await channel.finish();}
            catch(error){await channel.abortAndDrain();throw error;}
        }});
    }
    async function run(command,options,write=false,onExec,execute,noteStage){
        noteStage?.('attest');
        if(closed || runtimeUnsafe || authority && !attested)throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
        if(authority){
            noteStage?.('authority');
            if(authority.merged && write)await verifyIdentity();
            else await authority.verify();
            noteStage?.('attest');
            if(closed||!connected)throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
        }else if(!connected){await ssh.connect();connected=true;}
        const fenced=Boolean(write&&membershipWriterFence);
        if(fenced){
            await membershipWriterFence.verify();
            command=require('./rebuildMembershipWriterFence').guardMembershipCommand(membershipWriterFence.fence,command);
        }
        onExec?.(fenced);
        noteStage?.('exec');
        return execute ? execute(command,options) : authority?.mainApply ? execPinned(command,options) : ssh.exec(command,options);
    }
    // Kept private to the wire helper. No caller-facing arbitrary command or
    // second exec API is added to a Rebuild transport.
    async function openIpv6Wire(locked, use){
        const unavailable=()=>fail('REBUILD_IPV6_PROBE_UNAVAILABLE');
        const live=()=>{
            if(closed||runtimeUnsafe||authority&&(!attested||!connected))
                throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
        };
        live();
        await locked();
        if(!authority){
            // Preview can start with a pooled read transport. Open a bounded
            // one-shot reader for this proof, without replacing that pool client.
            const {machineId,sshHostKeySha256}=require('./rebuildMainAuthority').mainCardIdentity(node);
            if(!sshHostKeySha256)throw unavailable();
            const ip=node.ip, port=node.ssh?.port||22, username=node.ssh?.username||'root';
            const target={...node,ip,ssh:{...node.ssh,port,username}};
            const reader=createTransport(target,SSH,{mainApply:true,machineId,verify:locked,
                sshOptions:{expectedHostKeySha256:sshHostKeySha256,expectedEndpoint:{ip,port,username}}});
            try{
                await reader.attest();
                return await ipv6Readers.get(reader)(locked,use);
            }finally{await reader.close();}
        }
        if(!authority.sshOptions?.expectedHostKeySha256||typeof execPinned?.verifyConnection!=='function')
            throw unavailable();
        return use(async(command,options)=>{
            const verify=async()=>{
                live();
                await locked();
                if(await (authority.verifyMainBinding??authority.verify)()===false)throw fail('REBUILD_LOCK_LOST');
                live();
                if(execPinned.verifyConnection()!==true)throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
            };
            await verify();
            let veto, stage;
            try{
                return await measure('python-probe',node,()=>run(command,options,false,undefined,(command,options)=>execPinned(command,options,async()=>{
                    try{await verify();return true;}
                    catch(error){veto={error};throw error;}
                }),value=>{stage=value;}),{success:reply=>reply?.code===0});
            }catch(error){
                if(veto)throw veto.error;
                if(stage!=='exec'||isExecConnectionFailure(error)||transientDial(error)||
                    isIdentityChanged(error)||isGrantAuthorityError(error))throw error;
                // A guarded stdin refusal may sanitize the original contact
                // failure. Check that same session before classifying it.
                await verify();
                throw unavailable();
            }
        });
    }
    async function observeMain(command){
        const started=performance.now();
        let stage;
        try {
            return await run(command,{timeout:12000,maxOutputBytes:65536},false,undefined,undefined,value=>{stage=value;});
        } catch(error) {
            let cause=stage;
            if(stage==='exec'){
                const reason=execFailureReason(error);
                cause=isExecConnectionFailure(error) ? 'connection' : reason ? `exec-${reason}` : 'exec-error';
            }
            throw markMainObserveFailure(error,cause,Math.floor(performance.now()-started));
        }
    }
    const writerFenceDetail=(fenced,result)=>fenced ? require('./rebuildMembershipWriterFence').membershipExecDetail(result) : undefined;
    async function check(command,stdin,write=false,account=false,onExec) {
        const guarded=authority?.machineId!=null&&write;
        const cmd=guarded?guardMutation(authority.machineId,command):command;
        const options={timeout:60000,...(stdin===undefined?{}:{stdin})};
        let fenced;
        const result=await (account ? runAccount(cmd,options) : run(cmd,options,write,wrapped=>{
            fenced=wrapped;
            onExec?.();
        }));
        // This refusal only describes this command, not earlier Apply effects.
        if(guarded&&result?.code===guardExit&&result.stdout===''){
            if(result.stderr===`${machineMismatch}\n`)throw machineFailure('guard','mismatch');
            if(result.stderr===`${machineUnavailable}\n`)throw machineFailure('guard','unavailable');
        }
        if(result?.code!==0)throw fail('REBUILD_NODE_COMMAND_FAILED',writerFenceDetail(fenced,result));return result.stdout;
    }
    let membershipPhase='unused';
    const membershipUnknown=(membershipReason='sequence',detail)=>Object.assign(fail('REBUILD_MEMBERSHIP_AGENT_OUTCOME_UNKNOWN',detail),
        {remoteOutcomeUncertain:true,membershipReason});
    function requireMembershipPhase(...allowed){
        if((membershipPhase==='uncertain'||membershipPhase==='stop-unconfirmed')&&!allowed.includes(membershipPhase))throw membershipUnknown();
        if(!allowed.includes(membershipPhase))throw fail('REBUILD_MEMBERSHIP_AGENT_SEQUENCE');
    }
    async function membershipCommand(command,success,stdin,unconfirmed='uncertain',execute){
        // Reserve before awaiting dispatch. No mutation may be replayed.
        membershipPhase=unconfirmed;
        let result, fenced;
        try{result=await run(`set -eu; ${command}`,{timeout:60000,...(stdin===undefined?{}:{stdin})},true,wrapped=>{fenced=wrapped;},execute);}
        catch(error){throw membershipUnknown(['ETIMEDOUT','ESOCKETTIMEDOUT'].includes(error?.code)?'ssh-timeout':'ssh-no-reply');}
        if(result?.code===0&&result.stdout===''&&result.stderr===''){
            membershipPhase=success;
            return;
        }
        throw membershipUnknown(!Number.isInteger(result?.code)?'missing-exit':result.code===0?'invalid-reply':'remote-refused',
            writerFenceDetail(fenced,result));
    }
    async function stopMembershipAgent(){
        requireMembershipPhase('unused');
        // cc-agent may persist MAIN during shutdown; the caller must read
        // the drained MAIN before deriving/using a candidate staged pair.
        await membershipCommand(`${membershipAgentCtl} stop cc-agent.service; ${requireMembershipAgentState(false)}`, 'stopped', undefined, 'stop-unconfirmed');
    }
    async function putMembershipAgentConfig(input){
        requireMembershipPhase('stopped');
        const {beforeSha256,after}=input??{};
        if(typeof beforeSha256!=='string'||!/^[a-f0-9]{64}(?![\s\S])/.test(beforeSha256)||
            !Buffer.isBuffer(after)||after.length===0||after.length>maxMembershipAgentConfig){
            throw fail('REBUILD_MEMBERSHIP_AGENT_CONFIG_INVALID');
        }
        const bytes=Buffer.from(after), afterSha256=profileSha256(bytes), path=membershipAgentConfig;
        // Do not publish partial stdin. Check the live file's digest as the
        // last operation before rename, under the caller's writer exclusion.
        await membershipCommand(`umask 077; test ! -L /etc/cc-agent; stage=$(mktemp -- ${path}.rebuild-XXXXXXXXXX); `+
            `trap 'rm -f -- "$stage"' EXIT; cat > "$stage"; chmod 0600 -- "$stage"; `+
            `digest=$(sha256sum -- "$stage"); test "\${digest%% *}" = '${afterSha256}'; `+
            `${requireMembershipAgentState(false)}; ${membershipConfigFileGuard}; `+
            `digest=$(sha256sum -- ${path}); test "\${digest%% *}" = '${beforeSha256}'; mv -fT -- "$stage" ${path}; `+
            `digest=$(sha256sum -- ${path}); test "\${digest%% *}" = '${afterSha256}'`,'config-written',bytes);
    }
    async function startMembershipAgent(verifyRecovery,verifyRecoveryCurrent){
        requireMembershipPhase('stopped','config-written');
        const recovering=verifyRecovery!==undefined;
        const execute=recovering?(command,options)=>ssh.execMembershipRecovery(command,options,verifyRecovery,verifyRecoveryCurrent):undefined;
        await membershipCommand(`${recovering?membershipRecoveryGuard:''}${requireMembershipAgentState(false)}; `+
            `${recovering?`${membershipConfigFileGuard}; `:''}${membershipAgentCtl} start cc-agent.service; `+
            requireMembershipAgentState(true),'started',recovering?membershipRecoveryLine:undefined,'uncertain',execute);
    }
    async function restoreMembershipAgent(){
        requireMembershipPhase('stopped','stop-unconfirmed');
        // After a lost Stop reply, an active unit does not prove that the
        // original stop cannot still run. Start only from proven idle/dead.
        await membershipCommand(`${requireMembershipAgentState(false)}; ${membershipAgentCtl} start cc-agent.service; `+
            requireMembershipAgentState(true),'started');
    }
    async function read(profile,expectedSha256,exact=false,alternateSha256,observeSha256){
        if(!Object.hasOwn(paths,profile))throw fail('REBUILD_INVALID_PROFILE');
        return readClassicProfile({exec:async command=>{
            const result=await run(command,authority?{timeout:60000}:undefined);
            if((exact||profile==='main'&&expectedSha256!==undefined)&&result?.code===0){
                const sha=typeof result.stdout==='string'?profileSha256(result.stdout):null;
                if((exact&&result.stderr!=='')||sha===null||sha!==expectedSha256&&sha!==alternateSha256)throw fail('REBUILD_READBACK_MISMATCH');
                observeSha256?.(sha);
            }
            return result;
        }},paths[profile],{allowAbsent:profile==='bridge'});
    }
    async function verifyOrdinaryScopedRead(){
        if(mainConnectionIssue()||await authority.verifyMainBinding()===false||mainConnectionIssue())
            throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
    }
    async function runOrdinaryScopedRead(command,options){
        // The operation owns this transport. A dead or replaced socket must
        // fail here; only fresh admission can attest another connection.
        const attestation=scopedAttestation;
        const verify=async()=>{
            await verifyOrdinaryScopedRead();
            if(attestation)verifyScopedAttestation(attestation);
        };
        await verify();
        if(!attestation)await attestMachine(true);
        await verify();
        const reply=await execPinned(command,options,options.stdin===undefined?undefined:verify);
        if(!attestation)await attestMachine(true);
        await verify();
        return reply;
    }
    async function readOrdinaryScopedProfile(profile,sha256,{observeMainDrift=false}={}){
        const refused=detail=>fail('REBUILD_MAIN_AUTHORITY_UNPROVED',detail);
        if(typeof profile!=='string'||!Object.hasOwn(paths,profile)||typeof sha256!=='string'||!scopedSha256.test(sha256))
            throw refused();
        const path=paths[profile];
        const command=`exec /usr/bin/timeout -k 1s 10s /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -c '${scopedProfileProbe}' ${path}`;
        const readBytes=async()=>{
            const reply=await measure('python-probe',node,()=>runOrdinaryScopedRead(command,{timeout:12000,maxOutputBytes:scopedProfileWireLimit}),
                {success:reply=>reply?.code===0&&reply.stderr===''});
            if(reply?.code===70&&reply.stderr==='')throw refused(scopedProfileChecks.get(reply.stdout));
            if(reply?.code!==0||reply.stderr!==''||typeof reply.stdout!=='string'||reply.stdout.length>scopedProfileWireLimit)
                throw refused();
            const data=Buffer.from(reply.stdout,'base64');
            if(!data.length||data.length>scopedProfileLimit||reply.stdout!==`${data.toString('base64')}\n`)
                throw refused();
            return data;
        };
        // The bound read already delivered exact octets. Compare those for
        // diagnostics even if stock business admission must reject their SHA.
        const data=await (profile==='main'&&observeMainDrift===true
            ? readMainForDrift(node._id,readBytes) : readBytes());
        if(profileSha256(data)!==sha256)throw withCoreReadbackIssue(refused(),'mismatch');
        const text=data.toString('utf8');
        if(!Buffer.from(text).equals(data))throw refused();
        // Reuse the classic decoder after authenticating the raw bytes.
        await readClassicProfile({exec:()=>({code:0,stdout:text,stderr:''})},path);
        return data;
    }
    let observedDirect, completedDirect, scopedCompletionUsed=false;
    const readScopedDirectRecord=observation=>require('./rebuildRelayDirect').observeOrdinaryScopedAuthority(
        runOrdinaryScopedRead,authority.machineId,String(node._id??''),authority.installation,undefined,observation);
    async function readOrdinaryScopedDirectAuthority(allowLegacy=false){
        const observed=await readScopedDirectRecord(allowLegacy===true?'settledLegacy':undefined);
        // The held MAIN step can replace the receipt as it advances MAIN.
        // Its bytes and physical generation must advance together.
        if(observedDirect&&(observedDirect.receipt===observed.receipt)!==(observedDirect.generation===observed.generation))
            throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        if(completedDirect&&(observed.receipt!==completedDirect.receipt||observed.generation!==completedDirect.generation))
            throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        observedDirect=observed;
        return observed.authority;
    }
    async function completeOrdinaryScopedRuntime(expectedAuthority,verify){
        const opening=observedDirect;
        if(!opening||opening.authority!==expectedAuthority)throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        if(!opening.completion)return false;
        if(scopedCompletionUsed)throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        scopedCompletionUsed=true;
        if(verify&&await verify()===false)throw fail('REBUILD_LOCK_LOST');
        const ack=await require('./rebuildRelayDirect').completeOrdinaryScopedRuntime(runOrdinaryScopedRead,
            authority.machineId,String(node._id??''),authority.installation,opening);
        if(observedDirect!==opening)
            throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        completedDirect=observedDirect=ack;
        return true;
    }
    const readOrdinaryScopedDirectPreimage=preimage=>require('./rebuildRelayDirect').observeOrdinaryScopedAuthority(
        runOrdinaryScopedRead,authority.machineId,String(node._id??''),authority.installation,preimage);
    async function readMainSha256(){
        const command=require('./rebuildRelayDirect').bundledMainFingerprintCommand();
        const result=await run(command,{timeout:7000,maxOutputBytes:65},false,undefined,authority?execPinned:undefined);
        if(result?.code!==0||result.stderr!==''||typeof result.stdout!=='string'||
            !/^[a-f0-9]{64}\n(?![\s\S])/.test(result.stdout))throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        if(authority)await authority.verify();
        return result.stdout.slice(0,64);
    }
    async function observeAccountPorts(){
        // Only the attested client holds the host key and endpoint. No
        // reconnection or fallback to the general-purpose SSH executor.
        const verify=async()=>{
            if(closed||!attested||runtimeUnsafe||await authority.verify()===false||execPinned.verifyConnection()!==true)
                throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
        };
        await verify();
        await attestMachine(true);
        await verify();
        const reply=await execPinned(SS_COMMAND,{timeout:5000,maxOutputBytes:MAX_SS_BYTES});
        await attestMachine(true);
        await verify();
        return reply;
    }
    const accountReceiver=authority?.relay&&authority?.installation&&authority?.verifyMainBinding&&accountMapReceiver();
    const accountProfiles=accountReceiver?.supportsAccountProfileApply?.()===true;
    async function verifyAccountConnection(){
        if(mainConnectionIssue())throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
        await authority.verifyMainBinding();
        if(mainConnectionIssue())throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
    }
    async function runAccount(command,options){
        await verifyAccountConnection();
        await attestMachine(true);
        await verifyAccountConnection();
        const reply=await execPinned(command,options,Object.hasOwn(options,'stdin')?verifyAccountConnection:undefined);
        await verifyAccountConnection();
        return reply;
    }
    let accountMapBusy=false, accountMapWriteUsed=false;
    async function accountMapRpc(write,input){
        const refused=()=>fail('REBUILD_L2TP_APPLY_NETWORK_REFUSED');
        if(accountMapBusy||write&&accountMapWriteUsed)throw refused();
        accountMapBusy=true;
        let active=true;
        let calls=0;
        const verify=async()=>{
            const live=()=>{
                if(!active||mainConnectionIssue())throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
            };
            live();
            if(await authority.verifyMainBinding()===false)throw refused();
            live();
        };
        const run=async(command,options)=>{
            if(!active||++calls!==1)throw refused();
            if(write)accountMapWriteUsed=true;
            await verify();
            await attestMachine(true);
            await verify();
            // The fixed DIRECT codec owns the request. stdin may be binary
            // compressed preamble + JSON; forward it intact on this exec.
            const result=await execPinned(command,options,verify);
            await verify();
            return result;
        };
        try{
            const reply=await (write?accountReceiver.applyAccountMap:accountReceiver.observeApplyAccountMap)(
                run,authority.machineId,authority.installation,input);
            if(calls!==1)throw refused();
            return reply;
        }finally{active=false;accountMapBusy=false;}
    }
    async function requireSupportedCoreIdentity(){
        // Probe the exact binary used by the checked units, not a cached DB
        // value or the agent's PATH. Do not include remote output in errors.
        let output;
        try {output=await check('/usr/local/bin/xray version');} catch(error) {
            if(isIdentityChanged(error)||isGrantAuthorityError(error))throw error;
            // Fresh ordinary transport has not completed ssh.connect(); no
            // version command has run. The classifier preserves the error
            // code and never grants reachability proof or authority.
            if(!authority&&!connected&&!closed&&!runtimeUnsafe)throw coreVersionConnectionError(node,error);
            throw fail('REBUILD_XRAY_VERSION_UNKNOWN');
        }
        const match=typeof output==='string' && /^Xray (\d{1,4}\.\d{1,4}\.\d{1,4})(?=\s|$)/.exec(output);
        if(!match)throw fail('REBUILD_XRAY_VERSION_UNKNOWN');
        const version=match[1], [year,month,day]=version.split('.').map(Number);
        if(year<25 || year===25 && (month<9 || month===9 && day<11))throw fail('REBUILD_XRAY_VERSION_TOO_OLD');
        // Keep revision and build metadata from this same observation without
        // making the remote banner part of a public report or error.
        return {version,buildDigest:createHash('sha256').update(output).digest('hex')};
    }
    async function requireSupportedCore(){return (await requireSupportedCoreIdentity()).version;}
    const activeProfile=(profile,config)=>profile==='main'||config.inbounds.length>0||
        config.outbounds.some(o=>o.protocol==='vless'&&o.settings?.reverse?.tag);
    async function stagePair(pair,account=false,onlineDelete=false){
        for(const {profile,config} of pair){
            const path=paths[profile],file=temp(profile),dir=path.slice(0,path.lastIndexOf('/')),unit=services[profile];
            // Never replace a custom executable, config path or symlink silently.
            const query=`systemctl show -p LoadState --value ${unit}.service`;
            let state;
            if(onlineDelete&&profile==='bridge'){
                // Some managers report a missing unit with exit 1 as well as
                // the exact LoadState value. No other nonzero reply is a state.
                // DIRECT and classic both need stderr EOF and the bounded reply
                // on the original connection; legacy ssh.exec does not join it.
                if(typeof execPinned!=='function')throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
                const reply=await run(query,{timeout:60000,maxOutputBytes:256},false,undefined,execPinned);
                if(reply?.stderr!==''||!(reply?.code===0&&reply.stdout==='loaded\n' ||
                    (reply?.code===0||reply?.code===1)&&reply.stdout==='not-found\n'))throw fail('REBUILD_NODE_COMMAND_FAILED');
                state=reply.stdout.slice(0,-1);
            }else state=(await check(query,undefined,false,account)).trim();
            if(state!=='loaded' && !(profile==='bridge'&&state==='not-found'))throw fail('REBUILD_SERVICE_LAYOUT');
            if(state==='loaded'){
                const start=await check(`systemctl show -p ExecStart --value ${unit}.service`,undefined,false,account);
                if(!start.includes('path=/usr/local/bin/xray ;') || !start.includes(` -config ${path} ;`))throw fail('REBUILD_SERVICE_LAYOUT');
            }
            const active=activeProfile(profile,config);
            attemptedStage=true;
            const bytes=profileBytes(config);
            // A loaded DIRECT profile has an installed preimage. Don't let
            // delayed staging recreate its parent. The first not-found BRIDGE
            // may still need its directory to stage for a legacy receiver.
            const layout=account?`test -d ${dir}; test -f ${path}`:
                authority?.installation&&state==='loaded'?`test -d ${dir}`:`if ! test -d ${dir}; then install -d -m 0755 ${dir}; fi`;
            await check(`set -eu; umask 077; test ! -L ${dir}; test ! -L ${path}; ${layout}; (set -C; cat > ${file}); /usr/local/bin/xray run -test -config ${file} >/dev/null 2>&1`,bytes,true,account);
            staged.set(profile,{active,state,sha256:profileSha256(bytes)});
        }
    }
    let networkProof;
    // DIRECT checks the machine ID within its own command under its host flock.
    async function relayNetwork(phase,proof,{readOnly=false,reattestRuntime=false,publication,account=false}={}){
        let failureClass='local_check';
        const observePinned=phase==='check'&&typeof execPinned==='function' ? execPinned : undefined;
        const observe=async(cmd,options)=>{
            const result=await (account ? runAccount(cmd,options) :
                run(cmd,options,['prepare','publish','restart','verify_after_restart'].includes(phase),()=>{failureClass='ssh_no_reply';},observePinned));
            // Record only what the caller observed, not a guess about host writes.
            // A clean exit still needs the existing DIRECT decoder's exact receipt.
            const status=result?.code;
            if(!Number.isInteger(status))failureClass='missing_exit_status';
            else if(status===70)failureClass='unrecognized_exit_70';
            else if(status===75)failureClass='remote_exit_75';
            else failureClass=status===0?'invalid_reply':'other_nonzero_exit';
            return result;
        };
        // Read-only probes default to no writes. The fenced panel Preview
        // may opt into this one metadata repair, never activation writes.
        const runtime=!account&&observePinned&&(!readOnly||reattestRuntime===true) ? {
            nodeId: String(node._id??''),
            async run(command,options){
                // This is a metadata write, not a second read. Requalify the
                // held lock and machine, and gate stdin on that same client.
                const verify=async()=>{
                    if(closed||!attested||runtimeUnsafe)throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
                    if(await authority.verify()===false)throw fail('REBUILD_LOCK_LOST');
                    if(closed||runtimeUnsafe)throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
                };
                failureClass='local_check';
                await verify();
                let observed;
                try{observed=await observePinned(readMachineId,{timeout:5000,maxOutputBytes:34});}
                catch{throw fail('REBUILD_L2TP_SSH_CONNECT_FAILED');}
                if(observed?.code!==0||observed.stderr!==''||typeof observed.stdout!=='string'
                    || !/^[a-f0-9]{32}\n?(?![\s\S])/.test(observed.stdout))throw fail('REBUILD_L2TP_SSH_CONNECT_FAILED');
                if(observed.stdout!==authority.machineId&&observed.stdout!==`${authority.machineId}\n`)throw identityChanged();
                await verify();
                const uncertain=()=>Object.assign(fail('REBUILD_L2TP_APPLY_NETWORK_OUTCOME_UNKNOWN'),{remoteOutcomeUncertain:true});
                let veto;
                failureClass='ssh_no_reply';
                let result;
                try{
                    result=await observePinned(command,options,async()=>{
                        try{await verify();}
                        catch(error){veto={error};throw error;}
                    });
                }catch(error){
                    if(veto)throw veto.error;
                    if(SSH.execStdinWasNotAttempted?.(error))throw fail('REBUILD_L2TP_SSH_CONNECT_FAILED');
                    throw uncertain();
                }
                try{await verify();}catch(error){if(isIdentityChanged(error))throw error;throw uncertain();}
                failureClass=result?.code===70?'unrecognized_exit_70':'invalid_reply';
                return result;
            },
        } : undefined;
        try {
            return await require('./rebuildRelayDirect').applyRelayNetwork(observe,authority.machineId,
                authority.installation,applyActions[phase],proof,authority.merged,runtime,publication,account);
        } catch(error) {
            if(runtime&&(error?.remoteOutcomeUncertain||isIdentityChanged(error)))runtimeUnsafe=true;
            // Only the existing decoder can confirm a refusal. A guard error or an
            // unframed exit 70 cannot vouch for it, nor for any earlier Apply step.
            if(phase==='check'&&observePinned&&readOnly===true&&reattestRuntime===false&&failureClass==='unrecognized_exit_70'
                && (['REBUILD_L2TP_APPLY_NETWORK_REFUSED','REBUILD_L2TP_DIRECT_RUNTIME_REATTEST_REQUIRED'].includes(error?.code)
                    ||isIdentityChanged(error)))noteDirectCheckRefusal(error);
            if(failureClass==='unrecognized_exit_70' && (['REBUILD_L2TP_APPLY_NETWORK_REFUSED',
                'REBUILD_L2TP_APPLY_BRIDGE_PLACEHOLDER_UNPROVED','REBUILD_ACCOUNT_EXIT_LAYOUT_LEGACY'].includes(error?.code)||isIdentityChanged(error)))failureClass='direct_refusal';
            try { require('../utils/logger').warn(JSON.stringify({event:'rebuild.apply_network.failure',phase,failureClass})); }
            catch { /* Logging must never replace the original outcome. */ }
            throw error;
        }
    }
    async function prepareActivation(){
        networkProof=await relayNetwork('prepare');
    }
    async function putPair(accountMap,onMainPublication,operationId){
        if(staged.size!==2)throw fail('REBUILD_PAIR_NOT_STAGED');
        const side=staged.get('bridge');
        const account=accountMap!==undefined;
        if(account&&(!accountProfiles||side.active))throw fail('REBUILD_L2TP_APPLY_NETWORK_REFUSED');
        let bridgeUnchanged=false;
        if(authority?.installation){
            if(!networkProof)throw fail('REBUILD_L2TP_APPLY_NETWORK_REFUSED');
            await relayNetwork('verify_before_restart',networkProof,{account});
            const published=await relayNetwork('publish',networkProof,{publication:{nodeId:String(node._id),stageId:token,
                profiles:Object.fromEntries(['main','bridge'].map(key=>[key,staged.get(key).sha256])),
                bridgeUnit:generateBridgeSystemdService(),bridgeActive:side.active,
                ...(operationId!==undefined&&{operationId}),...(account&&{accountMap})},account});
            if(published.ordinaryTail!==undefined&&published.ordinaryTail!==`direct-only-v1:${side.state}`)
                throw Object.assign(fail('REBUILD_L2TP_APPLY_NETWORK_OUTCOME_UNKNOWN'),{remoteOutcomeUncertain:true});
            networkProof=published.proof;
            bridgeUnchanged=published.bridgeUnchanged===true;
            completedDirect=undefined;
            if(published.ordinaryTail!==undefined){
                await measure('xray-restart-rpc',node,()=>relayNetwork('restart',networkProof),{incomplete:true});
                await measure('xray-readiness',node,()=>relayNetwork('verify_after_restart',networkProof),{incomplete:true});
                return;
            }
        }
        if(account){
            if(!bridgeUnchanged)throw fail('REBUILD_L2TP_APPLY_NETWORK_REFUSED');
            // No panel-side systemctl writes in the account-only scope.
            await measure('xray-restart-rpc',node,()=>relayNetwork('restart',networkProof,{account}),{incomplete:true});
            await measure('xray-readiness',node,()=>relayNetwork('verify_after_restart',networkProof,{account}),{incomplete:true});
            return;
        }
        // Release the previous socket owner before moving any listener between
        // services; enable both effective profiles for a normal unattended boot.
        // BRIDGE may change even if the later MAIN rename isn't dispatched.
        // Signal once before the first possible live effect of this pair.
        let firstLive=onMainPublication===undefined?undefined:()=>{
            firstLive=undefined;
            onMainPublication();
        };
        if(side.state==='loaded'&&!bridgeUnchanged)await check('systemctl stop xray-bridge.service',undefined,true,false,firstLive);
        for(const profile of authority?.installation ? [] : ['bridge','main']){
            const path=paths[profile], f=temp(profile);
            // Keep an existing profile's service readability and privileges;
            // classic freshly provisioned bridge units run as nobody.
            await check(`set -eu; if test -f ${path}; then chown --reference=${path} ${f}; chmod --reference=${path} ${f}; else chown root:$(id -gn nobody) ${f}; chmod 0640 ${f}; fi; mv -fT ${f} ${path}`,undefined,true,false,firstLive);
        }
        if(side.active && side.state==='not-found'){
            if(authority?.installation)await check('systemctl daemon-reload',undefined,true);
            else {
                const unit='/etc/systemd/system/xray-bridge.service';
                await check(`set -eu; test ! -e ${unit}; test ! -L ${unit}; (umask 022; set -C; cat > ${unit}); systemctl daemon-reload`,generateBridgeSystemdService(),true);
            }
        }
        if(authority?.installation){
            await check('systemctl enable xray.service',undefined,true);
            await measure('xray-restart-rpc',node,()=>relayNetwork('restart',networkProof),{incomplete:true});
        }else await measure('xray-restart-rpc',node,()=>check('systemctl enable xray.service && systemctl restart xray.service && systemctl is-active --quiet xray.service',undefined,true),{incomplete:true});
        if(side.active)await measure('xray-restart-rpc',node,()=>check('systemctl enable xray-bridge.service && systemctl restart xray-bridge.service && systemctl is-active --quiet xray-bridge.service',undefined,true),{incomplete:true});
        else if(side.state==='loaded'&&!bridgeUnchanged) await check('systemctl disable xray-bridge.service',undefined,true);
        if(authority?.installation)await measure('xray-readiness',node,()=>relayNetwork('verify_after_restart',networkProof),{incomplete:true});
    }
    let accountProfileUsed=false;
    async function clearStages(account=false){
        if(!connected||!attemptedStage)return;
        await check(`rm -f -- ${temp('main')} ${temp('bridge')}`,undefined,true,account);
        attemptedStage=false;
    }
    async function applyAccountProfiles(pair,{before,after,proof}){
        if(!accountProfiles||accountProfileUsed||staged.size||attemptedStage)throw fail('REBUILD_L2TP_APPLY_NETWORK_REFUSED');
        accountProfileUsed=true;
        networkProof=await relayNetwork('prepare',undefined,{account:true});
        if(networkProof!==proof)throw fail('REBUILD_PREVIEW_CHANGED');
        await stagePair(pair,true);
        await putPair({before,after});
        // DIRECT's settled map observer rejects all remaining stage names.
        await clearStages(true);
    }
    async function checkMainRoutingService(config){
        const api=config?.inbounds?.filter(row=>row.tag==='API_INBOUND');
        const port=api?.length===1&&api[0].listen==='127.0.0.1'&&api[0].protocol==='dokodemo-door'&&api[0].port;
        const first=config?.routing?.rules?.[0];
        if(!Number.isInteger(port)||port<1||port>65535||!config.api?.services?.includes('RoutingService')||
            !config.api.tag||first?.outboundTag!==config.api.tag||first.type!=='field'||
            first.inboundTag?.length!==1||first.inboundTag[0]!=='API_INBOUND')return false;
        const result=await run(`/usr/local/bin/xray api lsrules --server=127.0.0.1:${port} --timeout=3`,{timeout:5000});
        if(result?.code!==0||result.stderr!=='')return false;
        try {
            const reply=JSON.parse(result.stdout);
            // Both supported cores return {} when there are no tagged rules.
            return !!reply&&Object.getPrototypeOf(reply)===Object.prototype&&
                (Object.keys(reply).length===0||Array.isArray(reply.rules));
        } catch {return false;}
    }
    async function close(){
        if(closed)return;
        if(authority?.unreachable){
            closed=true;
            if(execPinned)try{await execPinned.dispose();}finally{ssh.disconnect();}
            else if(attestationStarted)ssh.disconnect();
            return;
        }
        try{if(!accountProfileUsed)await clearStages();}
        finally{closed=true;if(connected||attestationStarted)ssh.disconnect();}
    }
    const transport={read,readMainSha256,requireSupportedCore,requireSupportedCoreIdentity,stagePair:pair=>stagePair(pair),
        ...(authority&&{stageOnlineDeletePair:pair=>stagePair(pair,false,true)}),putPair(_pair,onMainPublication){
        if(onMainPublication===undefined)return putPair();
        if(!ordinaryPortal||typeof onMainPublication!=='function')return Promise.reject(fail('REBUILD_MEMBERSHIP_AGENT_SEQUENCE'));
        // Synchronous phase notification, not an asynchronous authorization hook.
        return putPair(undefined,onMainPublication);
    },close,checkMainRoutingService,
        ...(authority?.installation&&{
            ordinaryRecoveryStage(pair){
                const bridge=pair.find(profile=>profile.profile==='bridge');
                if(!closed&&!attemptedStage&&bridge&&!activeProfile('bridge',bridge.config))return token;
            },
            async ordinaryRecovery(action,operationId,stageId,onSend){
                const verify=async()=>{
                    if(closed||!attested||runtimeUnsafe||attemptedStage||typeof execPinned?.verifyConnection!=='function'||
                        execPinned.verifyConnection()!==true)throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
                    if(await authority.verify()===false||execPinned.verifyConnection()!==true||closed)
                        throw fail('REBUILD_LOCK_LOST');
                };
                return require('./rebuildRelayDirect').ordinaryApplyRecovery(async(command,options)=>{
                    await verify();
                    const reply=await execPinned(command,{...options,onPinnedStdin:onSend},async()=>{
                        await verify(); return true;
                    });
                    await verify();
                    return reply;
                },authority.machineId,authority.installation,action,operationId,stageId);
            },
            putOrdinaryPair(_pair,operationId){
            if(typeof operationId!=='string'||!/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/.test(operationId))
                throw fail('REBUILD_L2TP_APPLY_NETWORK_REFUSED');
            return putPair(undefined,undefined,operationId);
        }}),
        ...(ordinaryPortal&&{stopMembershipAgent,putMembershipAgentConfig,startMembershipAgent,restoreMembershipAgent,
            bindMembershipWriterFence(fence,verify){
                requireMembershipPhase('unused');
                if(membershipWriterFence||closed||!require('./rebuildMembershipWriterFence').validFence(fence)||typeof verify!=='function')
                    throw fail('REBUILD_MEMBERSHIP_AGENT_SEQUENCE');
                membershipWriterFence={fence,verify};
            },
        }),
        ...(authority&&{attest}),
        ...(authority?.unreachable&&{async unreachableExec(command,options,{verify,beforeEffect}={}){
            if(beforeEffect===undefined ? options?.stdin!==undefined
                : typeof beforeEffect!=='function'||typeof options?.stdin!=='string')throw fail('REBUILD_LOCK_LOST');
            const live=()=>{if(mainConnectionIssue())throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');};
            const guard=async()=>{
                live();
                await authority.verify();
                if(verify&&await verify()===false)throw fail('REBUILD_LOCK_LOST');
                live();
            };
            await guard();
            if(beforeEffect){await beforeEffect();live();}
            const reply=await execPinned(command,options,beforeEffect?guard:undefined);
            await guard();
            return reply;
        }}),
        ...(authority?.verifyMainBinding&&{openMainWindow:options=>openMainWindow(options),
            openOrdinaryScopedMainWindow:options=>openMainWindow(options,true),openOrdinaryScopedReadWindow}),
        ...(familyAuthority&&{pathController,replaceFamilyProfile:input=>measure('profile-activation-rpc',node,()=>replaceFamilyProfile(input),{incomplete:true}),
            async inspectFamilyProfile({profile,before,generation,scope,onRefusal}){
                if(!['main','bridge'].includes(profile)||!Buffer.isBuffer(before)||!familyGeneration.test(generation))return false;
                const selector=scope===undefined?undefined:familyReserveSelector(scope,profile);
                const hot=selector?.endsWith(':hot-portal');
                if(scope!==undefined&&!hot&&!selector?.endsWith(':restart-portal'))return false;
                const reply=await runOrdinaryScopedRead(familyCommand(profile,authority.machineId,generation,before,undefined,selector),
                    {timeout:15000,maxOutputBytes:256});
                if(reply?.code===70){
                    const detail=familyReply(familyInspectRefusals,reply);
                    if(detail){
                        try { onRefusal?.(detail); } catch { /* Observation does not change the verdict. */ }
                        if(detail==='STEP:main-writer')return 'main-writer';
                    }
                }
                if(reply?.code!==0||reply.stderr!=='')return false;
                if(hot&&reply.stdout==='FAMILY:restart-portal\n')return 'restart-portal';
                return reply.stdout==='FAMILY:ok\n';
            },
            async checkFamilyReadiness(input){
                const reply=await runOrdinaryScopedRead(require('./rebuildPinnedFamilyProbe').command(input),
                    {timeout:13000,maxOutputBytes:256});
                return reply?.code===0&&reply.stdout==='READY\n'&&reply.stderr==='';
            },
            async checkReservePrimaryCarrier(input){
                const {reserveCarrierCommand}=require('./rebuildPinnedFamilyProbe');
                const reply=await runOrdinaryScopedRead(reserveCarrierCommand(input),{timeout:12000,maxOutputBytes:256});
                return reply?.code===0&&reply.stdout==='READY\n'&&reply.stderr==='';
            },
        }),
        ...(authority?.mainApply&&{mainConnectionIssue,async verifyMainConnection(note){
            const refuse=issue=>{note?.(issue);throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');};
            const initial=mainStateIssue();
            if(initial)refuse(initial);
            try { await authority.verifyMainBinding(); }
            catch(error) { note?.('binding'); throw error; }
            const issue=mainConnectionIssue();
            if(issue)refuse(issue);
            return true;
        }, observeMain,
            ...(!authority.relay&&{async openMembershipWriterFence(verifyOwner){
                const verify=async()=>{
                    if(mainConnectionIssue())throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                    await verifyOwner();await authority.verifyMainBinding();
                    return !mainConnectionIssue();
                };
                if(!await verify())throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                return require('./rebuildMembershipWriterFence').openMembershipWriterFence(execPinned,verify);
            }}),
        }),
        ...(authority?.mainApply&&authority.verifyMainBinding&&{readOrdinaryScopedProfile,
            ...(authority.installation&&{readOrdinaryScopedDirectPreimage}),
            async observeOrdinaryScopedPath(command, stdin, rpcTimeout){
                if(stdin===undefined){
                    if(rpcTimeout!==undefined)throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                    return runOrdinaryScopedRead(command,{timeout:12000,maxOutputBytes:65536});
                }
                if(!Buffer.isBuffer(stdin)||stdin.length<65||stdin.length>MAX_MAIN_PROOF_BYTES||
                    !Number.isInteger(rpcTimeout)||rpcTimeout<1||rpcTimeout>SCOPED_PATH_RPC_TIMEOUT_MS)
                    throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                return runOrdinaryScopedRead(command,{timeout:rpcTimeout,maxOutputBytes:65536,stdin});
            },
            ...(authority.relay&&authority.installation&&{readOrdinaryScopedDirectAuthority,completeOrdinaryScopedRuntime})}),
        ...(authority?.merged&&{verifyIdentity}),
        ...(authority?.relay&&{observeAccountPorts}),
        readExact:(profile,sha256)=>read(profile,sha256,true),
        ...(accountReceiver&&{observeApplyAccountMap:input=>accountMapRpc(false,input),applyAccountMap:input=>accountMapRpc(true,input)}),
        ...(accountReceiver&&{checkAccountNetwork:()=>relayNetwork('check',undefined,{readOnly:true,account:true})}),
        ...(accountProfiles&&{applyAccountProfiles}),
        ...(accountProfiles&&{async readStockAccountMain(config){
            const bytes=profileBytes(config);
            let sha;
            const observed=await read('main',profileSha256(bytes),true,profileSha256(bytes+'\n'),value=>{sha=value;});
            return {observed,sha};
        }}),
        ...(authority?.installation&&{checkActivation:options=>relayNetwork('check',undefined,options),prepareActivation}),
        readTunnelCertificate:()=>check(READ_CHAIN),verifyTunnelCertificate:input=>check(VERIFY_CHAIN,input)};
    ipv6Readers.set(transport,openIpv6Wire);
    if(authority?.verifyMainBinding&&node._id!=null)mainWriterNodes.set(transport,String(node._id));
    return transport;
}

function createBoundRelayTransport(node,fence,verifyLock,installation,verifyBinding=()=>fence.check(),mainApply=false,reuseScopedAttestation=false){
    const {nodeId,host:ip,port,username,sshHostKeySha256,machineId}=fence.binding;
    // Same binding as DIRECT. In list mode, use the operator endpoint and
    // take only authentication material from the corroborating card.
    const target={_id:nodeId,name:nodeId,ip,ssh:{port,username,password:node.ssh.password,privateKey:node.ssh.privateKey}};
    const revalidate=async()=>{if(await verifyLock()===false)throw fail('REBUILD_LOCK_LOST');return verifyBinding();};
    return createTransport(target,undefined,{machineId,installation,merged:fence.merged,mainApply,relay:true,reuseScopedAttestation,sshOptions:{expectedHostKeySha256:sshHostKeySha256,
        expectedEndpoint:{ip,port,username}},async verify(){await revalidate();},async verifyMainBinding(){
        if(await revalidate()===false)throw fence.merged?identityChanged():fail('REBUILD_L2TP_BINDING_MISMATCH');
    }});
}
function createMainApplyTransport(node,{machineId,sshHostKeySha256},verify,reuseScopedAttestation=false){
    const {ip}=node, port=node.ssh?.port||22, username=node.ssh?.username||'root';
    const target={...node,ssh:{...node.ssh,port,username}};
    const sshOptions=sshHostKeySha256===null?undefined:{expectedHostKeySha256:sshHostKeySha256,expectedEndpoint:{ip,port,username}};
    return createTransport(target,undefined,{mainApply:true,machineId,sshOptions,verify,verifyMainBinding:verify,reuseScopedAttestation});
}
// BRIDGE admission is not an Apply transport. Only the two fixed machine-ID
// reads and verified disposal of their original pinned session are available.
function createBridgeBindingTransport(node,{machineId,sshHostKeySha256},verify){
    const {ip,ssh:{port,username}}=node;
    const NodeSSH=require('./nodeSSH');
    const ssh=new NodeSSH(node,{expectedHostKeySha256:sshHostKeySha256,expectedEndpoint:{ip,port,username}});
    ssh.usePool=false;
    const check=async()=>{if(await verify()!==true)throw fail('REBUILD_BRIDGE_BINDING_UNPROVED');};
    const session=ssh.bridgeBindingSession(CONNECT_TIMEOUT_MS,async()=>{await check();return true;});
    let started=false, attested=false;
    async function readIdentity(){
        const result=await session.readMachineId();
        if(result?.code!==0||result.stderr!==''||![machineId,`${machineId}\n`].includes(result.stdout))
            throw fail('REBUILD_BRIDGE_BINDING_UNPROVED');
    }
    return Object.freeze({
        async attest(){
            if(started)throw fail('REBUILD_BRIDGE_BINDING_UNPROVED');
            started=true;
            await check();
            await session.open();
            await check();
            await readIdentity();
            await check();
            attested=session.verifyConnection();
        },
        async verify(){
            if(!attested)throw fail('REBUILD_BRIDGE_BINDING_UNPROVED');
            session.verifyConnection();
            await check();
            await readIdentity();
            await check();
            return session.verifyConnection();
        },
        close:session.close,
    });
}
function createUnreachableTransport(node,{machineId,sshHostKeySha256},verify,SSH){
    const {ip}=node,port=node.ssh?.port??22,username=node.ssh?.username??'root';
    const target={...node,ssh:{...node.ssh,port,username}};
    const {attest,unreachableExec,close}=createTransport(target,SSH,{unreachable:true,mainApply:true,machineId,verify,
        sshOptions:{expectedHostKeySha256:sshHostKeySha256,expectedEndpoint:{ip,port,username}}});
    return Object.freeze({attest,unreachableExec,close});
}
async function prepareOrdinaryScopedNative(input){
    return require('./rebuildOrdinaryScopedNative').prepareOrdinaryScopedNative(input);
}
module.exports={createTransport,createBoundRelayTransport,createMainApplyTransport,createBridgeBindingTransport,createUnreachableTransport,
    profileBytes,profileSha256,hasAccountMapReceiver,prepareOrdinaryScopedNative,proveIpv6Pair,coreReadbackIssue,mainWriterNode};
