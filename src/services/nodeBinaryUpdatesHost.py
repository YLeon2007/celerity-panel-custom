"""Finite node-side binary transaction. Only fixed systemd units and paths.

stdin: one capped JSON line, then exactly the declared verified artifact and EOF.
Exit 0 + one bound JSON line is the only acknowledged terminal result.
"""
import contextlib
import fcntl
import grp
import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import os
from pathlib import Path
import platform
import pwd
import re
import resource
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import zipfile

LIMIT = 64 * 1024 * 1024
VERSION = r'(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){2}'
HEX = r'[a-f0-9]{64}'
ARCH = {'x86_64': 'amd64', 'aarch64': 'arm64'}
MAIN, BRIDGE, AGENT = 'xray.service', 'xray-bridge.service', 'cc-agent.service'
BINS = {MAIN: '/usr/local/bin/xray', BRIDGE: '/usr/local/bin/xray', AGENT: '/usr/local/bin/cc-agent'}
CONFIGS = {MAIN: '/usr/local/etc/xray/config.json', BRIDGE: '/usr/local/etc/xray-bridge/config.json', AGENT: '/etc/cc-agent/config.json'}
PROPERTIES = ('Id LoadState ActiveState SubState MainPID InvocationID FragmentPath DropInPaths '
              'NeedDaemonReload ExecStart ExecCondition ExecStartPre ExecStartPost ExecStop ExecStopPost '
              'ExecReload User Group SupplementaryGroups DynamicUser Type Environment EnvironmentFiles PassEnvironment '
              'WorkingDirectory RootDirectory RootImage BindPaths BindReadOnlyPaths TemporaryFileSystem '
              'InaccessiblePaths PrivateNetwork NetworkNamespacePath JoinsNamespaceOf '
              'Requires Wants BindsTo BoundBy RequiredBy ConsistsOf PropagatesStopTo PropagatesReloadTo').split()
VOLATILE = {'ActiveState', 'SubState', 'MainPID', 'InvocationID'}
OPTIONAL_EMPTY = {'EnvironmentFiles','ExecCondition','ExecStartPre','ExecStartPost','ExecStop','ExecStopPost','ExecReload'}
DISALLOWED = ('ExecCondition ExecStartPre ExecStartPost ExecStop ExecStopPost ExecReload '
              'SupplementaryGroups Environment EnvironmentFiles PassEnvironment RootDirectory RootImage '
              'BindPaths BindReadOnlyPaths TemporaryFileSystem InaccessiblePaths NetworkNamespacePath JoinsNamespaceOf '
              'BoundBy RequiredBy ConsistsOf PropagatesStopTo PropagatesReloadTo').split()


class Refusal(Exception):
    def __init__(self, reason):
        self.reason = reason


class Unknown(Exception):
    pass


def need(value, reason='UNSUPPORTED_LAYOUT'):
    if not value:
        raise Refusal(reason)


def match(value, expr):
    return type(value) is str and re.fullmatch(expr, value) is not None


def sha(data):
    return hashlib.sha256(data).hexdigest()


def system(args, timeout=4, *, stock_xray_assets=False, **kwargs):
    # No interpreter expansion and no operator operands; output goes to a
    # bounded native file rather than to the SSH channel or an unbounded pipe.
    with tempfile.TemporaryFile(dir='/run') as out:
        def limit_output():
            resource.setrlimit(resource.RLIMIT_FSIZE,(256 * 1024,256 * 1024))
        env = {'PATH':'/usr/bin:/bin','LC_ALL':'C'}
        if stock_xray_assets:
            # The staged candidate is not beside the stock installer's
            # geoip.dat/geosite.dat symlinks in /usr/local/bin.
            env['XRAY_LOCATION_ASSET'] = '/usr/local/bin'
        try:
            done = subprocess.run(args, timeout=timeout, check=False, stdin=subprocess.DEVNULL,
                                  stdout=out, stderr=subprocess.STDOUT, preexec_fn=limit_output,
                                  env=env, **kwargs)
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise Unknown() from exc
        if done.returncode < 0 or out.tell() > 256 * 1024:
            raise Unknown()
        out.seek(0)
        return done.returncode, out.read(256 * 1024 + 1)


def read_file(path, cap, executable=False, proc=False, directory=False):
    if not proc:
        canonical(path if directory else os.path.dirname(path))
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | (0 if proc else os.O_NOFOLLOW)
    with os.fdopen(os.open(path, flags), 'rb') as fd:
        before = os.fstat(fd.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_size <= cap and (proc or before.st_nlink == 1))
        if executable:
            need(before.st_uid == 0 and int(before.st_mode & 0o7022) == 0 and before.st_mode & 0o111)
        data = fd.read(cap + 1)
        after = os.fstat(fd.fileno())
        need(len(data) <= cap and generation(before) == generation(after))
        if not proc:
            need(generation(after) == generation(os.stat(path, follow_symlinks=False)))
        return data, generation(after), (after.st_mode & 0o777, after.st_uid, after.st_gid, after.st_mtime_ns)


def generation(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_mode, info.st_uid, info.st_gid)


def canonical(directory):
    need(os.path.realpath(directory) == directory)
    for item in [Path(directory), *Path(directory).parents]:
        info = item.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def identity(pid):
    data = read_file(f'/proc/{pid}/stat', 4096, proc=True)[0]
    return data.rsplit(b') ',1)[1].split()[19]


def listen(pid):
    inodes = set()
    with os.scandir(f'/proc/{pid}/fd') as entries:
        for count, entry in enumerate(entries):
            need(count < 32768, 'BASELINE_UNVERIFIED')
            try:
                address = os.readlink(entry.path)
            except FileNotFoundError:
                continue
            result = re.fullmatch(r'socket:\[([0-9]+)\]', address)
            if result:
                inodes.add(result[1])
    sockets = set()
    for transport in ('tcp','tcp6','udp','udp6'):
        data = read_file(f'/proc/{pid}/net/{transport}', 4 * 1024 * 1024, proc=True)[0].decode('ascii')
        for line in data.splitlines()[1:]:
            fields = line.split()
            if len(fields) < 10:
                raise Unknown()
            if fields[9] in inodes and fields[3] == ('0A' if transport.startswith('tcp') else '07'):
                address, port = fields[1].split(':')
                sockets.add((transport,address,int(port,16)))
    return sockets


def ports(name, config):
    if name == AGENT:
        return {int(config['listen'].rsplit(':',1)[1])}
    inbounds = config.get('inbounds', [])
    need(type(inbounds) is list and len(inbounds) <= 128)
    result = set()
    for item in inbounds:
        port = item.get('port')
        need(type(port) is int and 1 <= port <= 65535)
        addr = item.get('listen')
        if addr:
            ipaddress.ip_address(addr)
        result.add(port)
    return result


class Host:
    def __init__(self, req):
        self.req = req
        self.kind = req['kind']
        self.target = MAIN if self.kind == 'xray' else AGENT
        self.bin = BINS[self.target]
        self.directory = os.path.dirname(self.bin)

    def machine(self):
        need(os.geteuid() == 0 and read_file('/etc/machine-id', 128)[0].strip().decode('ascii') == self.req['machine'], 'BASELINE_UNVERIFIED')
        arch = ARCH.get(platform.machine())
        need(sys.platform == 'linux' and arch, 'UNSUPPORTED_LAYOUT')
        return arch

    @contextlib.contextmanager
    def lock(self):
        # Same physical flock as the checked Rebuild MAIN and relay writers.
        path = '/etc/systemd/system'
        canonical(path)
        fd = os.open(path,os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Refusal('REBUILD_BUSY') from None
            self.lock_id = (os.fstat(fd).st_dev, os.fstat(fd).st_ino)
            yield
        finally:
            os.close(fd)

    def idle(self):
        info = os.stat('/etc/systemd/system',follow_symlinks=False)
        if (info.st_dev, info.st_ino) != self.lock_id:
            raise Unknown()
        code, data = system(['/usr/bin/systemctl','list-jobs','--no-legend','--no-pager','--plain'])
        if code != 0:
            raise Unknown()
        return not data.strip()

    def unit(self, name):
        args = ['/usr/bin/systemctl','show','--all','--no-pager','--property='+','.join(PROPERTIES),name]
        code, data = system(args)
        info = {}
        for line in data.decode('utf8').splitlines():
            key, value = line.split('=',1)
            need(key in PROPERTIES and key not in info)
            info[key] = value
        need(info.get('Id') == name)
        if code in (0, 1, 4) and info.get('LoadState') == 'not-found' and info.get('ActiveState') == 'inactive' and name == BRIDGE:
            return None
        need(code == 0 and set(PROPERTIES) - OPTIONAL_EMPTY <= info.keys() and info['LoadState'] == 'loaded')
        for key in OPTIONAL_EMPTY:
            info.setdefault(key,'')
        # Stock units can omit Group. Allow the dedicated xray account only
        # on MAIN, without mixing its group with the stock nobody identity.
        user, group = info['User'], info['Group']
        if name == AGENT:
            identity_ok = user in ('','root') and group in ('','root')
        else:
            identity_ok = ((user == 'nobody' and group in ('','nogroup')) or
                           (name == MAIN and user == 'xray' and group in ('','xray')))
        need(info['Type'] in ('simple','exec') and identity_ok)
        need(info['DynamicUser'] == info['PrivateNetwork'] == 'no' and info['NeedDaemonReload'] == 'no' and
             info['WorkingDirectory'] in ('','/') and not any(info[k] for k in DISALLOWED))
        expected = [BINS[name]] if name == AGENT else [BINS[name], 'run', '-config', CONFIGS[name]]
        value = re.fullmatch(r'\{ path=([^ ;{}]+) ; argv\[\]=([^;{}]+) ; ignore_errors=no ;[^{}]*\}',info['ExecStart'])
        need(value and value[1] == expected[0] and value[2].split() == expected)
        paths = [info['FragmentPath'], *info['DropInPaths'].split()]
        need(1 <= len(paths) <= 16 and len(set(paths)) == len(paths))
        fragments = []
        for path in paths:
            need(path.startswith(('/etc/systemd/system/','/usr/lib/systemd/system/')))
            data, st, meta = read_file(path,128 * 1024)
            need(meta[1] == 0 and not meta[0] & 0o022)
            fragments.append((path,sha(data),st))
        if name != BRIDGE:
            need(info['ActiveState'] not in ('inactive','failed') or self.req['action'] == 'apply','BASELINE_UNVERIFIED')
        return info, fragments, expected

    def current_version(self, path, kind):
        flag = '-version' if kind == 'agent' else 'version'
        status, data = system([path,flag])
        found = re.findall((rb'(?m)^(?:[0-9/]+ [0-9:]+ )?cc-agent (' + VERSION.encode() + rb')\s*$') if kind == 'agent'
                           else (rb'(?m)^Xray (' + VERSION.encode() + rb') '),data)
        need(status == 0 and len(found) == 1, 'CANDIDATE_REJECTED')
        return found[0].decode('ascii')

    def http_agent(self, cfg, version):
        agent = self.req['agent']
        tls = cfg.get('tls') or {}
        token = cfg.get('token')
        need(type(token) is str and hmac.compare_digest(agent['token'],token) and
             cfg['listen'] == f"0.0.0.0:{agent['port']}" and tls.get('enabled',False) is agent['tls'], 'BASELINE_UNVERIFIED')
        cert = None
        if agent['tls']:
            need(tls.get('cert') == '/etc/cc-agent/cert.pem','UNSUPPORTED_LAYOUT')
            cert = ssl.PEM_cert_to_DER_cert(read_file('/etc/cc-agent/cert.pem',32 * 1024)[0].decode('ascii'))
        users = self.agent_users(cfg)
        for route in ('/health','/info'):
            endpoint = http.client.HTTPSConnection('127.0.0.1',agent['port'],timeout=2,context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)) if cert is not None else http.client.HTTPConnection('127.0.0.1',agent['port'],timeout=2)
            try:
                if cert is not None:
                    # Pin the certificate observed on the authenticated SSH
                    # host, before sending the card's credential. No network
                    # CA bypass: a different local peer sees no token.
                    endpoint._context.check_hostname = False
                    endpoint._context.verify_mode = ssl.CERT_NONE
                    endpoint.connect()
                    need(hmac.compare_digest(endpoint.sock.getpeercert(binary_form=True),cert),'BASELINE_UNVERIFIED')
                    endpoint.auto_open = 0
                endpoint.request('GET',route,headers={'Authorization': 'Bearer '+token,'Connection':'close'})
                response = endpoint.getresponse()
                data = response.read(16 * 1024 + 1)
                need(response.status == 200 and len(data) <= 16 * 1024,'BASELINE_UNVERIFIED')
                body = json.loads(data)
                need(body.get('status') == 'ok' if route == '/health' else
                     body.get('agent_version') == version and type(body.get('users_count')) is int and
                     body['users_count'] == len(users),'BASELINE_UNVERIFIED')
            except (OSError, http.client.HTTPException, ValueError) as exc:
                raise Refusal('BASELINE_UNVERIFIED') from exc
            finally:
                endpoint.close()

    @staticmethod
    def agent_users(cfg):
        need(cfg.get('data_dir') == '/var/lib/cc-agent','UNSUPPORTED_LAYOUT')
        users = json.loads(read_file('/var/lib/cc-agent/users.json',8 * 1024 * 1024)[0]).get('users')
        need(type(users) is list and len(users) <= 32768,'BASELINE_UNVERIFIED')
        result = set()
        for user in users:
            need(type(user) is dict and type(user.get('email')) is str and type(user.get('id')) is str and
                 bool(user['email'] and user['id']),'BASELINE_UNVERIFIED')
            result.add((user['email'],user['id']))
        need(len({email for email,_ in result}) == len(users),'BASELINE_UNVERIFIED')
        return result

    @staticmethod
    def agent_baseline(cfg, users, main):
        reason = 'BASELINE_UNVERIFIED'
        api = re.fullmatch(r'127\.0\.0\.1:([1-9][0-9]{0,4})', cfg.get('xray_api',''))
        need(api and ('tcp','0100007F',int(api[1])) in main['process'][5],reason)
        # A legitimate agent restart may run its persister at both shutdown
        # and startup. Admit only a stock current roster that needs no write.
        targets = cfg.get('inbounds')
        need(type(targets) is list and 0 < len(targets) <= 128,reason)
        need(all(type(t) is dict and type(t.get('tag')) is str and t['tag'] and
                 type(t.get('flow')) is str for t in targets), reason)
        need(len({t['tag'] for t in targets}) == len(targets),reason)
        for target in targets:
            matches = [i for i in main['config']['inbounds'] if i.get('tag') == target['tag']]
            need(len(matches) == 1 and matches[0].get('protocol') == 'vless',reason)
            clients = matches[0]['settings'].get('clients')
            need(type(clients) is list and len(clients) == len(users),reason)
            need({(c['email'],c['id'],c.get('flow','')) for c in clients} ==
                 {(email,id_,target['flow']) for email,id_ in users},reason)

    def snapshot(self, ready=True):
        names = [MAIN,BRIDGE] + ([AGENT] if self.kind == 'agent' else [])
        units = {}
        for name in names:
            row = self.unit(name)
            if row is None:
                units[name] = None
                continue
            info, fragments, expected = row
            data, state, _ = read_file(CONFIGS[name], 8 * 1024 * 1024)
            cfg = json.loads(data)
            configured = ports(name,cfg)
            static = {key:value for key,value in info.items() if key not in VOLATILE}
            # ExecStart's systemctl rendering includes the previous PID and
            # timestamps. unit() already checked the exact static argv.
            static['ExecStart'] = expected
            if name == AGENT:
                static['persistedUsers'] = self.agent_users(cfg)
            stable = (static, fragments, sha(data), state)
            active = info['ActiveState'] == 'active' and info['SubState'] == 'running'
            pid = int(info['MainPID'])
            process = None
            if active:
                need(pid > 1 and match(info['InvocationID'],r'[a-f0-9]{32}') and int(info['InvocationID'],16)>0, 'BASELINE_UNVERIFIED')
                birth = identity(pid)
                need(read_file(f'/proc/{pid}/cmdline',4096,proc=True)[0] == b'\0'.join(os.fsencode(v) for v in expected)+b'\0','BASELINE_UNVERIFIED')
                live_path = os.readlink(f'/proc/{pid}/exe')
                need(live_path in (expected[0], expected[0]+' (deleted)'),'BASELINE_UNVERIFIED')
                exe = read_file(f'/proc/{pid}/exe',LIMIT,executable=True,proc=True)
                sockets = {item for item in listen(pid) if item[2] in configured}
                need(identity(pid) == birth and self.unit(name) == row, 'BASELINE_UNVERIFIED')
                if ready:
                    need(configured <= {p for _,_,p in sockets},'BASELINE_UNVERIFIED')
                process = (pid,birth,info['InvocationID'],sha(exe[0]),exe[1][:2],sockets)
            else:
                need(pid == 0 and info['ActiveState'] in ('inactive','failed','activating','deactivating'),'BASELINE_UNVERIFIED')
                if ready:
                    need(name == BRIDGE and info['ActiveState'] == 'inactive','BASELINE_UNVERIFIED')
            units[name] = {'stable':stable,'process':process,'config':cfg,'state':info['ActiveState']}
        return units

    def preflight(self):
        if not self.idle():
            raise Refusal('REBUILD_BUSY')
        units = self.snapshot()
        core = read_file(self.bin,LIMIT,executable=True)
        current = {'version':self.current_version(self.bin,self.kind),'digest':sha(core[0])}
        for name in self.targets(units):
            p = units[name]['process']
            need(p and p[3] == current['digest'] and p[4] == core[1][:2],'BASELINE_UNVERIFIED')
        if self.kind == 'agent':
            main = read_file(BINS[MAIN],LIMIT,executable=True)
            for name in self.targets(units,xray=True):
                p = units[name]['process']
                need(p and p[3] == sha(main[0]) and p[4] == main[1][:2],'BASELINE_UNVERIFIED')
            need(units[AGENT]['process'][5],'BASELINE_UNVERIFIED')
            self.agent_baseline(units[AGENT]['config'], units[AGENT]['stable'][0]['persistedUsers'], units[MAIN])
            self.http_agent(units[AGENT]['config'],current['version'])
        need(self.idle() and self.snapshot() == units and read_file(self.bin,LIMIT,executable=True)[1] == core[1],'BASELINE_UNVERIFIED')
        return current, core[1], units

    def targets(self, units, xray=False):
        return [MAIN] + ([BRIDGE] if units[BRIDGE] and units[BRIDGE]['process'] else []) if self.kind == 'xray' or xray else [AGENT]

    def candidate(self,path,units,version):
        found = self.current_version(path,self.kind)
        if self.kind == 'xray':
            need(found == version,'CANDIDATE_REJECTED')
            for name in (MAIN,BRIDGE):
                if units[name] is None:
                    continue
                # Use the loaded service identity and config path. Open the
                # candidate before dropping privileges; the private stage is 0700.
                props = units[name]['stable'][0]
                owner = pwd.getpwnam(props['User'])
                group = props['Group']
                gid = grp.getgrnam(group).gr_gid if group else owner.pw_gid
                with open(path,'rb') as candidate:
                    fd = candidate.fileno()
                    code, _ = system([f'/proc/self/fd/{fd}','run','-test','-config',CONFIGS[name]],timeout=10,stock_xray_assets=True,
                                     pass_fds=(fd,),user=owner.pw_uid,group=gid,extra_groups=())
                need(code == 0,'CANDIDATE_REJECTED')
        return found

    def dependencies(self, units):
        for name in self.targets(units):
            props = units[name]['stable'][0]
            dependencies = sorted(set(' '.join(props[k] for k in ('Requires','Wants','BindsTo')).split()))
            need(len(dependencies) <= 32 and all(match(item,r'[A-Za-z0-9_.@:-]{1,128}') for item in dependencies))
            for unit in dependencies:
                code, text = system(['/usr/bin/systemctl','show','--property=ActiveState','--value','--',unit])
                need(code == 0 and text == b'active\n')

    def restart(self,names):
        code,_ = system(['/usr/bin/systemctl','--job-mode=fail','restart','--',*names],timeout=22)
        if not self.idle():
            raise Unknown()
        return code == 0

    def preservation(self, units):
        observed = self.snapshot(ready=False)
        targets = self.targets(units)
        for name, before in units.items():
            after = observed[name]
            if before is None or name not in targets:
                if before != after:
                    raise Unknown()
            elif after is None or before['stable'] != after['stable']:
                raise Unknown()
        return observed

    def healthy(self, units, expected, inode):
        start = time.monotonic()
        # cc-agent performs its startup flush/reflush (3 s + 15 s), and
        # may attempt a heal restart. Prove preservation across that window,
        # not only on the first HTTP success during Type=simple start.
        settle = start + (22 if self.kind == 'agent' else 0)
        deadline = settle + 9
        while True:
            try:
                now = self.preservation(units)
                if all(self.process_matches(units[name],now[name],expected,inode) for name in self.targets(units)):
                    if self.kind == 'agent':
                        self.http_agent(now[AGENT]['config'],expected['version'])
                    if time.monotonic() >= settle and self.idle() and self.preservation(units) == now:
                        return True
            except Refusal:
                pass
            if time.monotonic() >= deadline:
                return False
            time.sleep(.2)

    @staticmethod
    def process_matches(before,after,expected,inode):
        p, old = after['process'], before['process']
        return p and p[:3] != old[:3] and p[2] != old[2] and p[3:5] == (expected['digest'],inode) and p[5] == old[5]


def create_file(path,data,metadata_from):
    """Publish an exact private image. copy2 provides mode/time/xattrs;
    explicit chown preserves ownership. A lost fsync is never a commit ACK."""
    if data is None:
        with open(path,'xb'):
            pass
        shutil.copy2(metadata_from,path,follow_symlinks=False)
    else:
        with open(path,'xb') as fd:
            fd.write(data)
    st = os.stat(metadata_from,follow_symlinks=False)
    os.chown(path, st.st_uid, st.st_gid, follow_symlinks=False)
    os.chmod(path,stat.S_IMODE(st.st_mode),follow_symlinks=False)
    if data is None:
        os.utime(path, ns=(st.st_atime_ns,st.st_mtime_ns),follow_symlinks=False)
    with open(path,'rb') as fd:
        os.fsync(fd.fileno())
    return read_file(path,LIMIT,executable=True)


def elf(data,arch):
    return (len(data)>=64 and data[:6]==b'\x7fELF\x02\x01' and data[18:20]==(b'\x3e\x00' if arch=='amd64' else b'\xb7\x00'))


def unpack(req, payload):
    need(len(payload) == req['size'] and sha(payload) == req['sha256'],'ASSET_INVALID')
    if req['kind'] == 'xray':
        try:
            with zipfile.ZipFile(io.BytesIO(payload)) as artifact:
                need(len(artifact.infolist()) <= 64,'ASSET_INVALID')
                entries = [item for item in artifact.infolist() if item.filename == 'xray']
                need(len(entries)==1 and 0 < entries[0].file_size <= LIMIT and
                     (entries[0].external_attr >> 28) in (0,8),'ASSET_INVALID')
                with artifact.open(entries[0]) as fd:
                    payload = fd.read(LIMIT + 1)
                need(len(payload)==entries[0].file_size,'ASSET_INVALID')
        except (zipfile.BadZipFile, RuntimeError, ValueError, NotImplementedError) as exc:
            raise Refusal('ASSET_INVALID') from exc
    need(elf(payload,req['arch']),'ASSET_INVALID')
    return payload


def perform(req,payload,host_type=Host):
    host, current = host_type(req), None
    phase, stage = 'read', None
    def frame(status,reason=None,core=None):
        return {'status':status,'reason':reason,'current':core if core is not None else current}
    try:
        arch = host.machine()
        with host.lock():
            current, baseline, units = host.preflight()
            if req['action'] == 'probe':
                return {'arch':arch,'current':current}
            need(req['arch'] == arch and current == req['expected'],'BASELINE_UNVERIFIED')
            data = unpack(req,payload)
            digest = sha(data)
            if digest == current['digest']:
                need(req['kind'] == 'agent' or current['version'] == req['version'],'CANDIDATE_REJECTED')
                return frame('skipped','ALREADY_CURRENT')
            phase = 'stage'
            canonical(host.directory)
            vault = os.path.join(host.directory,'.c3-binary-previous')
            try:
                os.mkdir(vault,0o700)
                sync_dir(host.directory)
            except FileExistsError:
                pass
            canonical(vault)
            need(stat.S_IMODE(os.stat(vault).st_mode)==0o700,'STAGE_FAILED')
            stage = tempfile.mkdtemp(prefix='stage-',dir=vault)
            candidate, saved = os.path.join(stage,'candidate'), os.path.join(stage,'previous')
            live = create_file(candidate,data,host.bin)
            version = host.candidate(candidate,units,req['version'])
            host.dependencies(units)
            old = create_file(saved,None,host.bin)
            need(sha(old[0]) == current['digest'] and old[2] == read_file(host.bin,LIMIT,executable=True)[2] and
                 all(os.getxattr(saved,key) == os.getxattr(host.bin,key) for key in os.listxattr(host.bin)) and
                 set(os.listxattr(saved)) == set(os.listxattr(host.bin)), 'STAGE_FAILED')
            previous = os.path.join(vault,os.path.basename(host.bin))
            os.replace(saved,previous)
            sync_dir(vault)
            need(host.preflight()==(current,baseline,units),'BASELINE_UNVERIFIED')
            need(read_file(candidate,LIMIT,executable=True)[1] == live[1],'STAGE_FAILED')
            fs_pin = read_file(host.bin,LIMIT,executable=True)[1]
            need(fs_pin == baseline,'BASELINE_UNVERIFIED')
            next_core = {'version':version,'digest':digest}
            names = host.targets(units)
            phase = 'replace'
            os.replace(candidate,host.bin)
            sync_dir(host.directory)
            if host.restart(names) and host.healthy(units,next_core,live[1][:2]):
                recorded = read_file(host.bin,LIMIT,executable=True)
                if recorded[1][:2] != live[1][:2] or sha(recorded[0]) != digest or host.current_version(host.bin,req['kind']) != version:
                    raise Unknown()
                shutil.rmtree(stage)
                stage = None
                return frame('succeeded',core=next_core)
            # Only the original synchronous invocation can choose an inverse.
            # Timeout, signal or changed unrelated profile is not confirmation.
            if not host.idle():
                raise Unknown()
            host.preservation(units)
            observed = read_file(host.bin,LIMIT,executable=True)
            if sha(observed[0]) != digest or observed[1][:2] != live[1][:2]:
                raise Unknown()
            phase = 'rollback'
            restore = os.path.join(stage,'restore')
            image = create_file(restore,None,previous)
            if sha(image[0]) != current['digest'] or image[2] != old[2] or not host.idle():
                raise Unknown()
            os.replace(restore,host.bin)
            sync_dir(host.directory)
            if not host.restart(names) or not host.healthy(units,current,image[1][:2]):
                raise Unknown()
            restored = read_file(host.bin,LIMIT,executable=True)
            if restored[1][:2] != image[1][:2] or sha(restored[0]) != current['digest'] or restored[2] != old[2] or host.current_version(host.bin,req['kind']) != current['version']:
                raise Unknown()
            shutil.rmtree(stage)
            stage = None
            return frame('rolled-back','UPDATE_REVERTED')
    except Exception as exc:
        if phase in ('replace','rollback'):
            return frame('unknown','REMOTE_UNCONFIRMED' if phase == 'replace' else 'ROLLBACK_UNCONFIRMED')
        if stage is not None:
            try:
                shutil.rmtree(stage)
            except OSError:
                return frame('unknown','REMOTE_UNCONFIRMED')
        reason = exc.reason if isinstance(exc,Refusal) else ('STAGE_FAILED' if phase=='stage' else 'BASELINE_UNVERIFIED')
        # An unsupported layout is a skip only before stage/activation.
        if reason in ('REBUILD_BUSY','UNSUPPORTED_LAYOUT') and phase == 'read':
            return frame('skipped',reason)
        if reason in ('REBUILD_BUSY','UNSUPPORTED_LAYOUT'):
            reason = 'CANDIDATE_REJECTED'
        return frame('failed',reason)


def receive(stdin):
    opening = stdin.readline(4097)
    need(1 < len(opening) <= 4096 and opening.endswith(b'\n'),'ASSET_INVALID')
    req = json.loads(opening)
    need(type(req) is dict and req.get('action') in ('probe','apply') and req.get('kind') in ('xray','agent') and
         match(req.get('machine'),r'[a-f0-9]{32}') and
         match(req.get('operationId'),r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'),'ASSET_INVALID')
    keys = {'action','kind','machine','operationId'}
    if req['kind'] == 'agent':
        keys.add('agent')
        agent = req.get('agent')
        need(type(agent) is dict and set(agent)=={'port','token','tls'} and type(agent['port']) is int and
             1<=agent['port']<=65535 and match(agent['token'],r'[!-~]{1,256}') and type(agent['tls']) is bool,'ASSET_INVALID')
    size = 0
    if req['action'] == 'apply':
        keys.update({'expected','sha256','size','arch','version'})
        old = req.get('expected')
        size = req.get('size')
        need(type(old) is dict and set(old)=={'version','digest'} and match(old['version'],VERSION) and match(old['digest'],HEX) and
             match(req.get('version'),VERSION) and match(req.get('sha256'),HEX) and req.get('arch') in ARCH.values() and
             type(size) is int and 1<=size<=LIMIT,'ASSET_INVALID')
    need(set(req)==keys,'ASSET_INVALID')
    payload = stdin.read(size+1)
    need(len(payload)==size,'ASSET_INVALID')
    return req,payload


def main():
    try:
        req,payload = receive(sys.stdin.buffer)
        response = perform(req,payload)
        print(json.dumps({'operationId':req['operationId'],'action':req['action'],**response},separators=(',',':')),flush=True)
        return 0
    except Exception:
        return 1


if __name__ == '__main__':
    sys.exit(main())
