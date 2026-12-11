'use strict';

const { createHash, hkdfSync } = require('node:crypto');
const { BlockList, isIP } = require('node:net');
const { isDeepStrictEqual: equal } = require('node:util');
const { createFileCutoverJournal } = require('./rebuildTransitCutoverJournal');
const { createCutoverArtifactStore } = require('./rebuildTransitCutoverArtifacts');
const { planSerialScopedTransition } = require('./rebuildTransitActivationPlan');
const { normalizeAgentConfig } = require('./rebuildTransitMainApply');
const { logMainFenceCheck, fenceFact, fenceProbe, fencePredicateFact } = require('./rebuildMainFenceChecks');
const { markNativeFailure } = require('./rebuildOrdinaryScopedNativeDiagnostics');

const { PATHS } = require('./rebuildMainStorage');
const MAIN_CARD_SELECT = 'ip ssh.port ssh.username cascadeRole role active type useCustomConfig machineId ssh.machineId ssh.hostKeySha256 sshHostKeySha256 xray.agentPort xray.agentTls xray.agentToken';
const fail = () => Object.assign(new Error('REBUILD_MAIN_AUTHORITY_UNPROVED'), { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED' });
const need = value => { if (!value) throw fail(); };
const sha = data => createHash('sha256').update(data).digest('hex');
const hex = (value, length) => typeof value === 'string' && value.length === length && /^[a-f0-9]+$/.test(value);
const tag = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}(?![\s\S])/.test(value);

// Ordinary cards are not DIRECT grants. Only an already persisted identity is
// considered, not telemetry, a fetched key, or the separate topology owner.
function storedIdentity(top, nested, length) {
    const value = top ?? nested ?? null;
    need((value === null || hex(value, length)) && (nested == null || nested === value));
    return value;
}
function mainCardIdentity(node) {
    return {
        machineId: storedIdentity(node.machineId, node.ssh?.machineId, 32),
        sshHostKeySha256: storedIdentity(node.sshHostKeySha256, node.ssh?.hostKeySha256, 64),
    };
}
function mainCardBinding(node) {
    return [node.ip, node.ssh?.port || 22, node.ssh?.username || 'root', node.cascadeRole, node.role,
        node.active, node.type, node.useCustomConfig, ...Object.values(mainCardIdentity(node)),
        agentTarget(node), node.xray?.agentToken];
}
function agentTarget(node) {
    return { nodeId: String(node._id), ip: node.ip, agentTls: node.xray?.agentTls !== false,
        agentPort: node.xray?.agentPort ?? 62080 };
}

// Independent, stdin-free snapshot observation on the same authenticated SSH
// client. Never return MAIN bytes, agent credentials, or raw manager output.
// The receiver still owns exclusion, runtime TestRoute, and final DIRECT CAS.
const observeScript = String.raw`import os, stat, sys, json, hashlib, subprocess, re, time

check = 'observe-init'

def file(path, bound):
    with os.fdopen(os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK), 'rb') as f:
        s = os.fstat(f.fileno())
        assert stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1 and not s.st_mode & 0o022
        data = f.read(bound+1)
        assert 0 < len(data) <= bound
        for t in (os.fstat(f.fileno()), os.stat(path, follow_symlinks=False)):
            assert gen(s) == gen(t)
        return s, data

def gen(s):
    return [str(s.st_dev), str(s.st_ino), str(s.st_ctime_ns)]

def boot_offset_lower():
    # Sample realtime first: elapsed time can only lower the offset estimate.
    return time.clock_gettime_ns(time.CLOCK_REALTIME) - time.clock_gettime_ns(time.CLOCK_BOOTTIME)

def unique(pairs):
    pairs = list(pairs)
    d = dict(pairs)
    assert len(d) == len(pairs)
    return d

def show(name, keys):
    data = subprocess.run(['/usr/bin/systemctl','show','--all',*['-p'+k for k in keys],'--',name],
        stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=3)
    assert not data.stderr and len(data.stdout) <= 16384
    return unique(line.split('=',1) for line in data.stdout.decode().splitlines())

def unit(name, binary, argv, recovery=False):
    keys = ('ActiveState','SubState','MainPID','InvocationID','Job','ExecStart','NeedDaemonReload')
    if recovery:
        keys += ('Id','LoadState')
    fields = show(name, keys)
    assert set(fields) == set(keys)
    if recovery:
        assert fields['Id'] == name and fields['LoadState'] == 'loaded'
        execs = [b' '.join(args[:-1]).decode('ascii') for args in argv]
        assert any(re.fullmatch(re.escape('{ path='+binary+' ; argv[]='+cmd+' ; ignore_errors=no ; ')+'[^{}]*}', fields['ExecStart']) for cmd in execs)
    return process(fields, binary, argv)

def process(fields, binary, argv):
    assert fields['ActiveState'] == 'active' and fields['SubState'] == 'running'
    assert fields['Job'] in ('','0') and fields['NeedDaemonReload'] == 'no'
    pid = int(fields['MainPID']); inv = fields['InvocationID']
    assert 0 < pid < 2**31 and re.fullmatch('[a-f0-9]{32}', inv) and inv != '0'*32
    path = '/proc/'+str(pid)
    assert os.readlink(path+'/exe') == binary
    with open(path+'/cmdline','rb') as f:
        assert f.read(4096).split(b'\0') in argv
    with open(path+'/stat','rb') as f:
        ticks = int(f.read(4096).rsplit(b') ',1)[1].split()[19])
    return pid, inv, ticks, fields['ExecStart']

def recovery_agent(binary):
    name = 'cc-agent.service'; group = '/system.slice/'+name
    empty = ('DropInPaths SourcePath ExecCondition ExecStartPre ExecStartPost ExecStop ExecStopPost '
             'TriggeredBy Triggers BoundBy PartOf ConsistsOf PropagatesStopTo StopPropagatedFrom Upholds UpheldBy').split()
    omitted = ('ExecCondition ExecStartPre ExecStartPost ExecStop ExecStopPost').split()
    keys = ('Id LoadState NeedDaemonReload Type KillMode ExecStart FragmentPath Requires BindsTo Wants Conflicts ConflictedBy '
            'ActiveState SubState Job ControlGroup MainPID InvocationID Result ExecMainCode ExecMainStatus InactiveEnterTimestampMonotonic').split()+empty
    row = show(name, keys)
    assert set(row) <= set(keys) and set(keys)-set(row) <= set(omitted)
    assert (row['Id'], row['LoadState'], row['NeedDaemonReload'], row['Type'], row['KillMode'], row['FragmentPath']) == (
        name, 'loaded', 'no', 'simple', 'control-group', '/etc/systemd/system/'+name)
    assert not any(row.get(k) for k in empty) and row['Job'] in ('','0') and row['Result'] == 'success'
    assert all(set(row[k].split()) <= {'sysinit.target','system.slice','-.mount','network-online.target','network.target'} for k in ('Requires','BindsTo','Wants'))
    assert all(set(row[k].split()) <= {'shutdown.target'} for k in ('Conflicts','ConflictedBy'))
    assert re.fullmatch(re.escape('{ path='+binary+' ; argv[]='+binary+' ; ignore_errors=no ; ')+'[^{}]*}', row['ExecStart'])
    running = row['ActiveState'] == 'active'
    path = os.open('/sys/fs/cgroup/system.slice',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        try: fd = os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=path)
        except FileNotFoundError: populated = False
        else:
            try:
                with os.fdopen(os.open('cgroup.events',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd),'rb') as f:
                    data = f.read(1025)
                states = re.findall(rb'^populated ([01])$',data,re.M)
                assert len(data) <= 1024 and data.endswith(b'\n') and len(states) == 1
                populated = states == [b'1']
            finally: os.close(fd)
    finally: os.close(path)
    if running:
        assert row['ControlGroup'] == group and populated
        a = process(row,binary,[[binary.encode(),b'']])
        with open('/proc/'+str(a[0])+'/cgroup','rb') as f:
            assert f.read(4096) == ('0::'+group+'\n').encode()
        return row, a
    assert row['ActiveState'] == 'inactive' and row['SubState'] == 'dead' and row['MainPID'] == '0'
    assert row['ControlGroup'] in ('',group) and not populated
    assert re.fullmatch('[1-9][0-9]{0,19}',row['InactiveEnterTimestampMonotonic'])
    assert row['InvocationID'] == '' or re.fullmatch('[a-f0-9]{32}',row['InvocationID'])
    return row, None

def reconciled(inv):
    data = subprocess.run(['/usr/bin/journalctl','--quiet','--no-pager','--output=cat','--lines=128',
        '_SYSTEMD_UNIT=cc-agent.service','_SYSTEMD_INVOCATION_ID='+inv],stdin=subprocess.DEVNULL,
        capture_output=True,check=True,timeout=3)
    assert not data.stderr and len(data.stdout) <= 65536 and data.stdout.endswith(b'\n')
    lines = data.stdout.splitlines()
    denied = (b'[main] Preserving Xray config and runtime',b'[main] Startup config flush:',b'[main] Startup config reflush:',
        b'[main] Stale Xray config on startup, restarting',b'[store] Preserving users and Xray config until full /sync',
        b'[main] Startup stats discard failed:')
    assert len(lines) < 128 and sum(line.endswith(b'[main] Startup stats discarded (cold-start reset)') for line in lines) == 1
    assert not any(marker in line for marker in denied for line in lines)

def owns_port(pid, port, require_idle=False, retiring_ok=False, established_ok=False):
    own = set()
    path = '/proc/'+str(pid) if pid else '/proc/self'
    if pid:
        for fd in os.listdir(path+'/fd'):
            try: link = os.readlink(path+'/fd/'+fd)
            except FileNotFoundError: continue
            if link.startswith('socket:['): own.add(link[8:-1])
    found = []
    for p, wildcard in (('tcp','0'*8),('tcp6','0'*32)):
        with open(path+'/net/'+p) as f:
            lines = f.read((8<<20)+1)
        assert len(lines) <= 8<<20
        for line in lines.splitlines()[1:]:
            fields = line.split(); addr, raw_port = fields[1].split(':')
            if int(raw_port,16) != port: continue
            if fields[3] == '0A':
                found.append(addr == wildcard and fields[9] in own)
            elif established_ok and fields[3] == '01' and fields[9] in own:
                continue
            elif require_idle:
                # Recovery health can leave a socket in TCP teardown.
                assert fields[3] == '06' or retiring_ok and fields[3] in ('04','05','09','0B')
    assert (found and all(found)) if pid else not found

def main():
    global check
    xbin = '/usr/local/bin/xray'; abin = '/usr/local/bin/cc-agent'; main = '/usr/local/etc/xray/config.json'
    args = [[xbin.encode(),b'run',flag,main.encode(),b''] for flag in (b'-c', b'-config')]
    recovering = len(sys.argv) == 3 and sys.argv[2] in ('membership-recovery','main-recovery','main-recovery-plan')
    inverse = recovering and sys.argv[2] != 'membership-recovery'
    xray_unit = lambda: unit('xray.service',xbin,args,True) if inverse else unit('xray.service',xbin,args)
    agent_unit = lambda: recovery_agent(abin) if inverse else (None,unit('cc-agent.service',abin,[[abin.encode(),b'']]))
    check = 'observe-xray-unit'
    x = xray_unit()
    check = 'observe-agent-unit'
    off_before = boot_offset_lower()
    arow, a = agent_unit()
    check = 'observe-main-file'
    s, data = file(main,8<<20)
    check = 'observe-agent-config'
    path = '/etc/cc-agent/config.json'
    ac, raw = file(path,65536)
    cfg = json.loads(raw,object_pairs_hook=unique)
    assert type(cfg) is dict and all(k.lower() not in ('listen','token','xray_api','tls','inbounds','inbound_tag','http_mutation_policy') or k == k.lower() for k in cfg)
    port = int(sys.argv[1]); assert cfg.get('listen','0.0.0.0:62080') == '0.0.0.0:'+str(port)
    assert cfg.get('xray_api','127.0.0.1:61000') == '127.0.0.1:61000' and 'http_mutation_policy' not in cfg
    tls = cfg.get('tls',{}).get('enabled',False); assert type(tls) is bool
    token = cfg['token']; assert type(token) is str and token
    rows = cfg.get('inbounds'); assert rows is None or type(rows) is list
    if rows:
        assert all(type(row) is dict and all(k.lower() not in ('tag','flow') or k == k.lower() for k in row) for row in rows)
        flows = [[row['tag'],'' if row.get('flow') is None else row['flow']] for row in rows]
    else:
        # Legacy agent probes the exact on-disk Xray transport at process birth.
        flows = [[cfg.get('inbound_tag','vless-in'),None]]
    check = 'observe-listener'
    if inverse and a:
        assert os.readlink('/proc/'+str(a[0])+'/ns/net') == os.readlink('/proc/self/ns/net')
    # Recovery observations allow active health traffic owned by the
    # verified listener process.
    def observe_listener():
        owns_port(a[0] if a else None, port, require_idle=recovering,
                  retiring_ok=inverse, established_ok=recovering)
    observe_listener()
    check = 'observe-agent-config-epoch'
    off_max = max(off_before, boot_offset_lower())
    if a:
        assert ac.st_ctime_ns - off_max <= a[2]*10**9//os.sysconf('SC_CLK_TCK')
    if inverse:
        assert gen(s) == gen(os.stat('/proc/'+str(x[0])+'/root'+main,follow_symlinks=False))
        if a:
            assert gen(ac) == gen(os.stat('/proc/'+str(a[0])+'/root'+path,follow_symlinks=False))
            check = 'observe-agent-reconcile'
            reconciled(a[1])
    check = 'observe-files-resample'
    assert gen(s) == gen(os.stat(main,follow_symlinks=False)) and gen(ac) == gen(os.stat(path,follow_symlinks=False))
    check = 'observe-xray-resample'
    assert x == xray_unit()
    check = 'observe-agent-resample'
    assert (arow,a) == agent_unit()
    check = 'observe-encode'
    result = dict(main=hashlib.sha256(data).hexdigest(),metadata=[stat.S_IMODE(s.st_mode),s.st_uid,s.st_gid],
        generation=gen(s),xray=x[:2],agent=a[:3] if a else None,agentConfig=gen(ac),token=hashlib.sha256(token.encode()).hexdigest(),tls=tls,flows=flows)
    if len(sys.argv) == 3:
        assert sys.argv[2] in ('agent-config-pin','membership-recovery','main-recovery','main-recovery-plan')
        if recovering:
            check = 'observe-listener'
            observe_listener()
            result['xrayLoadedMain'] = s.st_ctime_ns - off_max <= x[2]*10**9//os.sysconf('SC_CLK_TCK')
        if inverse and a is None:
            result['agentStoppedEpoch'] = [arow['InvocationID'],arow['InactiveEnterTimestampMonotonic']]
        result['agentConfigPin'] = dict(sha256=hashlib.sha256(raw).hexdigest(),
            metadata=[stat.S_IMODE(ac.st_mode),ac.st_uid,ac.st_gid],generation=gen(ac))
        # Semantic admission is separate from the exact raw SHA/generation
        # retained for dispatch, inverse and subsequent observations.
        try:
            image = json.dumps(cfg, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')
            result['agentConfigSemanticSha256'] = hashlib.sha256(image).hexdigest()
        except (ValueError, UnicodeError):
            pass
    print(json.dumps(result))

try: main()
except Exception:
    # Only a source-defined label, never exception/stdout/stderr from subprocesses.
    print(check)
    sys.exit(70)
`;
const observerChecks = ['observe-init', 'observe-xray-unit', 'observe-agent-unit', 'observe-main-file',
    'observe-agent-config', 'observe-listener', 'observe-agent-config-epoch', 'observe-agent-reconcile', 'observe-files-resample',
    'observe-xray-resample', 'observe-agent-resample', 'observe-encode'];
const observationFailure = (nodeId, check) => markNativeFailure(fail(), `MAIN_${check.toUpperCase().replaceAll('-', '_')}`, nodeId);
const quote = value => `'${value.replaceAll("'", "'\\''")}'`;
const generation = value => Array.isArray(value) && value.length === 3 &&
    value.every(n => typeof n === 'string' && /^(0|[1-9][0-9]{0,24})(?![\s\S])/.test(n));
const metadata = value => Array.isArray(value) && value.length === 3 && value.every(n => Number.isSafeInteger(n) && n >= 0);
const runtime = value => Array.isArray(value) && [2, 3].includes(value.length) &&
    Number.isSafeInteger(value[0]) && value[0] > 0 && hex(value[1], 32) && value[1] !== '0'.repeat(32);
async function observeMain(transport, node, rollover = false, membershipRecovery = false, mainRecovery = false) {
    const { nodeId, agentPort, agentTls } = agentTarget(node);
    const check = (id, predicate) => { if (!fenceFact(id, predicate)) throw observationFailure(nodeId, id); };
    check('observe-target', Number.isInteger(agentPort) && agentPort > 0 && agentPort <= 65535 &&
        typeof node.xray?.agentToken === 'string' && node.xray.agentToken);
    let result;
    try {
        const mode = mainRecovery === 'plan' ? ' main-recovery-plan' : mainRecovery ? ' main-recovery' :
            membershipRecovery ? ' membership-recovery' : rollover ? ' agent-config-pin' : '';
        result = await transport.observeMain(`exec /usr/bin/timeout -k 1s 10s /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -c ${quote(observeScript)} ${agentPort}${mode}`);
    } catch (err) { logMainFenceCheck('observe-transport', err); throw err; }
    if (result?.code !== 0 || result.stderr !== '' || typeof result.stdout !== 'string') {
        const known = result?.code === 70 && result.stderr === '' && observerChecks.find(id => result.stdout === id || result.stdout === `${id}\n`);
        logMainFenceCheck(known || 'observe-reply');
        throw observationFailure(nodeId, known || 'observe-reply');
    }
    let proof;
    try { proof = JSON.parse(result.stdout); } catch { logMainFenceCheck('observe-decode'); throw observationFailure(nodeId, 'observe-decode'); }
    check('observe-main-digest', hex(proof?.main, 64));
    check('observe-agent-auth', equal(proof.token, sha(node.xray.agentToken)));
    check('observe-agent-tls', proof.tls === agentTls);
    check('observe-flow-shape', Array.isArray(proof.flows) && proof.flows.length > 0 && proof.flows.length <= 16 &&
        proof.flows.every(pair => Array.isArray(pair) && pair.length === 2 && tag(pair[0]) && [null, '', 'xtls-rprx-vision'].includes(pair[1])) &&
        new Set(proof.flows.map(pair => pair[0])).size === proof.flows.length);
    if (rollover || mainRecovery) {
        const pin = proof.agentConfigPin;
        if (!(pin && hex(pin.sha256, 64) && equal(pin.generation, proof.agentConfig) &&
            generation(pin.generation) && metadata(pin.metadata))) throw observationFailure(nodeId, 'observe-agent-config-pin');
        if (!(proof.agentConfigSemanticSha256 === undefined || hex(proof.agentConfigSemanticSha256, 64)))
            throw observationFailure(nodeId, 'observe-agent-config-semantic');
    }
    if (membershipRecovery) need(typeof proof.xrayLoadedMain === 'boolean');
    if (mainRecovery) {
        const stopped = proof.agentStoppedEpoch;
        need(proof.xrayLoadedMain === true && generation(proof.generation) && metadata(proof.metadata) &&
            runtime(proof.xray) && proof.xray.length === 2);
        need(proof.agent === null ? (Array.isArray(stopped) && stopped.length === 2 &&
            (stopped[0] === '' || hex(stopped[0], 32)) && typeof stopped[1] === 'string' &&
            /^[1-9][0-9]{0,19}(?![\s\S])/.test(stopped[1])) : (stopped === undefined && runtime(proof.agent) &&
            proof.agent.length === 3 && Number.isSafeInteger(proof.agent[2]) && proof.agent[2] > 0));
    }
    return proof;
}

const probeIP = '127.0.0.1';
function matchesProbeIP(selector) {
    if (selector === 'geoip:private') return true; // stock assets include loopback
    if (typeof selector !== 'string') return undefined;
    // Stock country GeoIP groups do not include the fixed loopback probe.
    if (/^geoip:[A-Za-z]{2}(?![\s\S])/.test(selector)) return false;
    const [address, prefix, extra] = selector.split('/');
    const family = isIP(address);
    if (!family || extra !== undefined || (prefix !== undefined && !/^(0|[1-9]\d{0,2})$/.test(prefix))) return undefined;
    if (family === 6) return false;
    if (prefix === undefined) return address === probeIP;
    if (Number(prefix) > 32) return undefined;
    const list = new BlockList();
    list.addSubnet(address, Number(prefix));
    return list.check(probeIP);
}

// Only certify an explicit, stable first match across the boot images. A
// literal destination cannot match a domain or IPv6-only selector. If an
// earlier IP selector is unknown, both branches must choose the same outbound.
function deriveRoutes(images, managed) {
    const routes = [];
    for (const inboundTag of managed) {
        const outbound = config => {
            need(['AsIs', 'IPOnDemand', 'IPIfNonMatch'].includes(config.routing.domainStrategy ?? 'AsIs') && !(config.routing.balancers?.length));
            let possible;
            for (const { type, ruleTag, inboundTag: scope, outboundTag, ...match } of config.routing.rules) {
                if (scope?.length && !scope.includes(inboundTag)) continue;
                if (match.domain && Object.keys(match).length === 1) continue;
                let definite = true;
                if (Object.keys(match).length) {
                    if (Object.keys(match).length !== 1 || !Array.isArray(match.ip)) return null;
                    const matches = match.ip.map(matchesProbeIP);
                    definite = matches.includes(true);
                    if (!definite && !matches.includes(undefined)) continue;
                }
                if (type !== 'field' || !tag(outboundTag) || (possible !== undefined && possible !== outboundTag)) return null;
                if (definite) return outboundTag;
                possible = outboundTag;
            }
            return null;
        };
        const expected = images.map(outbound);
        if (expected[0] && expected.every(value => value === expected[0])) {
            routes.push({ inboundTag, network: 'tcp', targetPort: 443, outboundTag: expected[0], targetIP: probeIP });
        }
    }
    need(routes.length > 0);
    return routes;
}
function bootstrapDirect(state, nodeId, machineId) {
    if (!state) return null;
    const { backupId, rebuildMachineId, clientCidr, tproxyPort, fwmark, routeTable } = state;
    need(machineId === rebuildMachineId && hex(backupId, 32) && String(state.node) === nodeId);
    return { nodeId, backupId, network: { clientCidr, tproxyPort, fwmark, routeTable } };
}

// Request-local provider: all clients were admitted by ordinary Apply, before
// its confirmation. Never build a connector or reacquire a writer lock here.
// Optional selectedMainTransition is the parent's already-proved single MAIN
// step {id,nodeId,phase:'prepare',before,after,agentConfig}. The private
// agentConfig is {tag,beforeSha256,after:Buffer}; neither bytes nor the step
// come from a posted request. Forward the admitted peer's managed and
// agentConfig to runJournaledMainApply, preserving its directional callbacks.
// The optional read fence keeps the Preview's exact native preimage (not
// just the parsed topology) until the journaled writer takes over MAIN.
function createSerialMainAuthority({ env, transports, bindings, composition, admittedNodes, admittedStates, verifyApply, confirmation, stores,
    selectedMainTransition, selectedMainReadFence }) {
    return async ({ ids, nodes, links, states, verify }) => {
        need(env.C3_REBUILD_CHAIN_APPLY === '1' && confirmation);
        const root = env.ENCRYPTION_KEY;
        need(typeof root === 'string' && root.trim().length >= 32);
        const fence = async (_plan, _diagnostic, note) => {
            const envMatches = id => fenceFact(id, fencePredicateFact(note, id, env.C3_REBUILD_CHAIN_APPLY === '1' && env.ENCRYPTION_KEY === root));
            need(envMatches('authority-env-before'));
            need(await fenceProbe('authority-scope-cas', async () => await verify(note) !== false, note));
            need(await fenceProbe('authority-apply-binding', async () => await verifyApply(note) !== false, note));
            need(envMatches('authority-env-after'));
            return true;
        };
        await fence();
        const { before, after, coreIdentities } = confirmation;
        need(equal(states, admittedStates));
        // Parent has already proved this selected delta from the frozen graph
        // and exact applied rows, under the same ordinary lock owner.
        const selected = selectedMainTransition;
        if (selectedMainReadFence) {
            need(selected);
            await selectedMainReadFence.verifyBefore();
            await selectedMainReadFence.verifyProfiles(true);
            await fence();
        }
        if (selected !== undefined) {
            need(selected?.phase === 'prepare' && selected.agentConfig && ids.includes(selected.nodeId) && before.length === after.length);
            const key = row => `${row.nodeId}:${row.profile}`;
            const candidate = new Map(after.map(row => [key(row), row.config]));
            need(candidate.size === after.length && new Set(before.map(key)).size === before.length);
            const selectedKey = `${selected.nodeId}:main`;
            need(before.some(row => key(row) === selectedKey) && before.every(row => key(row) === selectedKey ?
                equal(row.config, selected.before) && equal(candidate.get(selectedKey), selected.after) : equal(row.config, candidate.get(key(row)))));
        }
        const steps = selected ? [selected] : planSerialScopedTransition({ before, after, composition, appliedLinks: links, allowMainRestart: true });
        need(steps.length > 0);
        const withdrawal = steps[0].phase.startsWith('withdraw-');
        const barrierEnd = withdrawal ? steps.findIndex(step => step.phase === 'withdraw-transit') : 0;
        need(!withdrawal || barrierEnd > 0);
        const barrier = steps.slice(0, barrierEnd);
        const touched = new Map(), peers = new Map(), unchangedMainPins = new Map();
        const admitted = new Map(admittedNodes.map(node => [String(node._id), node]));
        const cards = new Map(nodes.map(node => [String(node._id), node]));
        const baselineMain = new Map(before.filter(row => row.profile === 'main').map(row => [row.nodeId, row.config]));
        for (const id of ids) {
            const node = cards.get(id), transport = transports.get(id), binding = bindings.get(id)?.binding;
            need(node && admitted.has(id) && equal(mainCardBinding(node), mainCardBinding(admitted.get(id))) && transport);
            const cardIdentity = mainCardIdentity(node), identity = binding ?? cardIdentity;
            if (binding && cardIdentity.machineId !== null) need(cardIdentity.machineId === binding.machineId);
            const authoritySha256 = sha(JSON.stringify(['rebuild-main-apply-peer-v1', id, binding?.host ?? node.ip,
                binding?.port ?? node.ssh?.port ?? 22, binding?.username ?? node.ssh?.username ?? 'root',
                identity.machineId, identity.sshHostKeySha256]));
            const own = steps.filter(step => step.nodeId === id);
            const readMainSha256 = async () => {
                const observed = await transport.readMainSha256();
                if (!own.length && !unchangedMainPins.has(id)) {
                    // Do not settle an out-of-band edit between confirmation
                    // and the first independent fingerprint on a read-only peer.
                    need(equal(await transport.read('main'), baselineMain.get(id)) && await transport.readMainSha256() === observed);
                    unchangedMainPins.set(id, observed);
                }
                return observed;
            };
            const peer = { authoritySha256, readMainSha256, mainConnectionIssue: () => transport.mainConnectionIssue?.(),
                async verify(target, expected, plan, note) {
                return target === id && expected === authoritySha256 && await transport.verifyMainConnection(note) === true;
            } };
            if (own.length) {
                const first = await observeMain(transport, node, !!selected);
                if (selectedMainReadFence) need(equal(first, selectedMainReadFence.observed));
                if (withdrawal) need(equal(await transport.read('main'), baselineMain.get(id)) &&
                    await transport.readMainSha256() === first.main);
                const managed = first.flows.map(pair => pair[0]).sort();
                const images = [own[0].before, ...own.map(step => step.after)];
                const cfg = selected && normalizeAgentConfig(selected.agentConfig, managed);
                const subscriberTags = new Set([node.xray?.inboundTag || 'vless-in',
                    ...(node.xray?.extraInbounds ?? []).map(row => row?.inboundTag)]);
                const inImage = (config, inboundTag) => config.inbounds.some(row => row.tag === inboundTag && row.protocol === 'vless');
                if (cfg) {
                    need(!binding && !states.has(id) && first.agentConfigPin.sha256 === cfg.beforeSha256 &&
                        first.flows.every(([, flow]) => flow !== null) &&
                        managed.every(t => inImage(images[0], t)) && cfg.successor.every(t => inImage(images[1], t)) &&
                        [...new Set([...managed, ...cfg.successor])].every(t => t === cfg.tag || subscriberTags.has(t)));
                    need(await transport.readMainSha256() === first.main);
                    peer.agentConfig = { tag: cfg.tag, beforeSha256: cfg.beforeSha256, after: Buffer.from(cfg.after) };
                } else need(managed.every(inboundTag => subscriberTags.has(inboundTag) && images.every(config => inImage(config, inboundTag))));
                peer.managed = managed;
                const bootstrap = { machineId: identity.machineId, managed, direct: bootstrapDirect(states.get(id), id, identity.machineId),
                    routes: deriveRoutes(cfg ? [images[0]] : images, managed) };
                if (cfg) bootstrap.agentConfig = { tag: cfg.tag, managed: cfg.successor, routes: deriveRoutes([images[1]], cfg.successor) };
                touched.set(id, { first, node, transport, bootstrap, latest: null, cfg });
            }
            peers.set(id, peer);
        }
        const storage = stores ?? {
            journal: createFileCutoverJournal({ directory: PATHS.journal }),
            artifacts: createCutoverArtifactStore({ directory: PATHS.artifacts,
                key: Buffer.from(hkdfSync('sha256', root, 'celerity/rebuild/main/v1', 'artifacts', 32)) }),
        };
        const hostProof = async (id, snap, target, staged) => {
            const entry = touched.get(id);
            need(fenceFact('host-entry', entry));
            need(fenceFact('host-agent-target', !target || equal(target, agentTarget(entry.node))));
            await fence();
            const live = await observeMain(entry.transport, entry.node, !!entry.cfg);
            if (entry.cfg) {
                need(!staged || ['forward', 'rollback'].includes(staged.direction));
                const prior = entry.latest?.snap.agentConfig ?? entry.first.agentConfigPin;
                const inverse = staged?.direction === 'rollback';
                const expected = staged ? (inverse ? entry.cfg.beforeSha256 : entry.cfg.digest) : prior.sha256;
                const flows = (staged ? !inverse : !!entry.latest?.forward) ? entry.cfg.flows : entry.first.flows;
                need(fenceFact('host-agent-config-generation', equal(live.agentConfigPin, snap.agentConfig) &&
                    equal(live.agentConfig, snap.agentConfig?.generation) && live.agentConfigPin.sha256 === expected &&
                    (staged ? equal(prior.metadata, snap.agentConfig.metadata) &&
                        !equal(prior.generation.slice(0, 2), snap.agentConfig.generation.slice(0, 2)) : equal(prior, snap.agentConfig))));
                need(fenceFact('host-agent-flows', equal(live.flows, flows)));
            } else {
                need(fenceFact('host-agent-config-generation', equal(live.agentConfig, entry.first.agentConfig)));
                need(fenceFact('host-agent-flows', equal(live.flows, entry.first.flows)));
            }
            need(fenceFact('host-main-bytes', live.main === sha(Buffer.from(snap.data, 'base64'))));
            need(fenceFact('host-main-metadata', equal(live.metadata, snap.metadata)));
            need(fenceFact('host-main-generation', equal(live.generation, snap.generation)));
            need(fenceFact('host-xray-runtime', equal(live.xray, snap.xray)));
            await fence();
            return live;
        };
        const sameUnrestarted = async entry => {
            await fence();
            const live = await observeMain(entry.transport, entry.node);
            need(equal(live, entry.first));
            await fence();
            return live;
        };
        const proveWithdrawal = async ({ plan, confirmed }) => {
            const journalSteps = list => list.map(({ id, phase }) => ({ id, phase, window: 'main-agent' }));
            need(equal(plan.steps, journalSteps(steps)) && equal(confirmed.map(row => row.step), journalSteps(barrier)));
            const latest = new Map(barrier.map((step, index) => [step.nodeId, confirmed[index]]));
            // These ACKs cover the exact withdrawal prefix, not a guessed
            // profile with a matching route tag. Prove the switched images
            // and the original generations on hosts still awaiting teardown.
            for (const [id, entry] of touched) {
                const ack = latest.get(id);
                if (!ack) {
                    need(!entry.latest);
                    await sameUnrestarted(entry);
                    continue;
                }
                need(entry.latest && storage.artifacts.read({ plan, step: ack.step }, 'confirmed', ack.artifacts.confirmed)
                    .equals(Buffer.from(JSON.stringify(entry.latest.snap))));
                const live = await hostProof(id, entry.latest.snap);
                need(equal(live.agent, entry.latest.agent));
            }
            for (const [id, peer] of peers) if (!touched.has(id)) {
                const expected = unchangedMainPins.get(id); // pinned by the joined executor before the first effect
                await fence();
                need(expected && await peer.readMainSha256() === expected);
                await fence();
            }
            return true;
        };
        return { ...storage, before, profiles: composition, coreIdentities, peers,
            verifyFence: fence,
            async openWindow(id, options, note) {
                const entry = touched.get(id);
                need(entry);
                if (selectedMainReadFence) {
                    await selectedMainReadFence.verifyBefore();
                    await selectedMainReadFence.verifyProfiles(true);
                    need(equal(await observeMain(entry.transport, entry.node, true), entry.first));
                }
                await fence(undefined, undefined, note);
                return entry.transport.openMainWindow({ ...options, timeout: 30 * 60 * 1000, bootstrap: entry.bootstrap });
            },
            async verifySnapshot(id, phase, snap, ctx) {
                const entry = touched.get(id);
                const proof = await hostProof(id, snap, undefined, phase === 'after' && entry.cfg ? ctx : undefined);
                if (phase === 'before') {
                    need(equal(proof.agent, entry.latest?.agent ?? entry.first.agent));
                    if ((withdrawal || selectedMainReadFence) && !entry.latest) need(equal(proof, entry.first));
                    if (selectedMainReadFence) await selectedMainReadFence.verifyProfiles(false);
                    entry.sync = null;
                } else {
                    need(phase === 'after' && entry.sync && equal(entry.sync.snap, snap) && equal(entry.sync.agent, proof.agent));
                    entry.latest = { snap, agent: proof.agent, forward: ctx?.direction === 'forward' };
                }
                return true;
            },
            async verifyAgentEndpoint(id, target, snap, ctx) {
                const entry = touched.get(id);
                const live = await hostProof(id, snap, target, entry.cfg ? ctx : undefined);
                entry.sync ??= { snap, agent: live.agent };
                return fenceFact('host-sync-snapshot', equal(entry.sync.snap, snap)) &&
                    fenceFact('host-agent-runtime', equal(entry.sync.agent, live.agent));
            },
            async readAgentManagedFlows(id, target, snap, ctx) {
                const live = await hostProof(id, snap, target, touched.get(id).cfg ? ctx : undefined);
                const sync = touched.get(id).sync;
                need(fenceFact('host-sync-snapshot', sync && equal(sync.snap, snap)));
                need(fenceFact('host-agent-runtime', equal(sync.agent, live.agent)));
                let cfg;
                try { cfg = JSON.parse(Buffer.from(snap.data, 'base64').toString('utf8')); }
                catch (err) { logMainFenceCheck('host-flow-image-decode'); throw err; }
                return new Map(live.flows.map(([tag, flow]) => {
                    const inbound = cfg.inbounds.find(row => row.tag === tag);
                    need(fenceFact('host-flow-inbound', inbound?.protocol === 'vless'));
                    // Legacy cc-agent only reads client[0].flow from the
                    // same generation it loaded on startup.
                    const value = flow ?? inbound.settings?.clients?.[0]?.flow ?? '';
                    need(fenceFact('host-flow-value', ['', 'xtls-rprx-vision'].includes(value)));
                    return [tag, value];
                }));
            },
            async prove(ctx) {
                if (withdrawal) return proveWithdrawal(ctx);
                for (const [id, entry] of touched) if (entry.latest) {
                    const live = await hostProof(id, entry.latest.snap);
                    need(equal(live.agent, entry.latest.agent));
                }
                return true;
            },
            async verifyTerminal(ctx, latest) {
                const evidence = [];
                if (selectedMainReadFence) await selectedMainReadFence.verifyProfiles(false);
                if (withdrawal) {
                    for (const [id, entry] of touched) if (!latest.has(id)) {
                        need(ctx.direction === 'rollback' && !entry.latest);
                        const live = await sameUnrestarted(entry);
                        evidence.push([id, live.main, live.generation, live.xray, live.agent]);
                    }
                }
                for (const [id, snap] of latest) {
                    const live = await hostProof(id, snap);
                    need(equal(live.agent, touched.get(id).latest?.agent));
                    evidence.push([id, live.main, live.generation, live.xray, live.agent,
                        ...(touched.get(id).cfg ? [live.agentConfigPin] : [])]);
                }
                return { evidence: Buffer.from(JSON.stringify([selected ? 'rebuild-main-live-v2' : 'rebuild-main-live-v1', ctx.direction, evidence])),
                    unchangedMainPins: new Map(unchangedMainPins) };
            },
            async observe() { return 'unavailable'; }, // No fresh-process recovery authority.
        };
    };
}
module.exports = { createSerialMainAuthority, mainCardIdentity, mainCardBinding, MAIN_CARD_SELECT, PATHS, observeMain, deriveRoutes, bootstrapDirect };
