"""Native simple-fork witness for the original, root P VM panel worker.

Inside that worker, enter provision(original_boot_rows, gate=panel.check,
retain=write_evidence, controller_source=exact_candidate_runtime_bytes).
Before launching the stock panel, use probe_environment() for its *TEST-only*
C3_REBUILD_SIMPLE_FORK_PROBES value. The yielded fixture exposes geo_target and
default_target for baseline.prepare; after capture_snapshot, bind(baseline,
Login(...)) returns the scenario.Witness. Setup must use stock access logging on
all cards and admit the disposable subscriber before publishing P's MAIN.
Only the existing vm_guest.ssh_argv selects endpoints; no external address,
remote command, config path, CA path or source is taken from a wire request.
The owner retains the original VM/QEMU/fabric fence and must stop on any HOLD.
"""
from base64 import b64decode, b64encode
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from types import ModuleType, SimpleNamespace
from vm_timing import embed, scaled
import calendar
import concurrent.futures as cf
import grp
import ipaddress
import json
import os
import pwd
import re
import select
import shlex
import signal
import socket
import ssl
import stat
import subprocess as sp
import sys
import tempfile
import threading
import time
from uuid import uuid4
from typing import Protocol

import subscriber_flow as sf

ADDRESSES = dict(zip(sf.ROLES, (f'10.77.57.{i}' for i in range(2, 7))))
EXIT_ROLES = ('A', 'B')
REMOTE = ('R1', 'R2', *EXIT_ROLES)
# Unassigned IETF protocol-assignment addresses, non-global; only exact /32
# local aliases. The pinned stock geoip.dat PRIVATE contains all RFC 5737
# blocks, but not these two addresses. Never change the stock PRIVATE guard.
LANES = {'geo': ('geo.fixture.invalid', '192.0.0.52'),
         'default': ('default.fixture.invalid', '192.0.0.53')}
XRAY = '/usr/local/bin/xray'
SUBSCRIBER_XRAY = '/usr/local/bin/xray-testb-subscriber'
OLD_XRAY_SHA256 = '8255dd939c34cf966cc91517b6324dd3c8d0bcf49ffac8beca049a38c46845ed'
# Only the trusted managed Witness selects a phase, after an external ACK.
MANAGED_OLD_ROLES = {'baseline': ('P','R2'), 'after-add': ('P','R2'),
                     'after-r2': ('P',), 'after-p': (), 'after-remove': ()}
MANAGED_NEXT = {None: ('baseline',), 'baseline': ('after-add',),
                'after-add': ('after-r2','after-p'), 'after-r2': ('after-p',),
                'after-p': ('after-remove',), 'after-remove': ()}
LOG = '/var/log/xray/access.log'
XRAY_UNIT = '/etc/systemd/system/xray.service'
XRAY_LOG_DROP = XRAY_UNIT + '.d/90-celerity-logs-directory.conf'
XRAY_LOG_DROP_BYTES = b'# Managed by Celerity Xray setup\n[Service]\nLogsDirectory=xray\n'
API = 61000
RUN = Path('/run/c3-testb')
CA_BUNDLE = Path('/etc/ssl/certs/ca-certificates.crt')
CONTROL_CONFIG = Path('/etc/c3-path-controller/config.json')
CONTROL_PROGRAM = CONTROL_CONFIG.with_name('controller.py')
CONTROL_STATUS = Path('/run/c3-path-controller/status.json')
CONTROLLER_PIN = 'c27fa23866aa4add1a666389c66088c04ffe3d742723bd7157f3efa6ded42222'
MAX_FRAME = 400 * 1024
BOOT = re.compile(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}')
PEM = re.compile(r'-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n')
KEY = re.compile(r'-----BEGIN PRIVATE KEY-----\n[A-Za-z0-9+/=\n]+-----END PRIVATE KEY-----\n')
ENV = {'LC_ALL': 'C', 'GOMAXPROCS': '2', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'}


class Refused(RuntimeError):
    pass


PRIVATE_ROUTE = 'SIMPLE_FORK_TRAFFIC_PRIVATE_ROUTE'
PRIVATE_ROUTE_CAP = 12
ROUTE_FIELDS = ('dst','dev','table','gateway','protocol','type','scope')
RULE_FIELDS = ('table','priority','src','srclen','dst','dstlen','fwmark','fwmask','iif','oif','uidrange','not')
ROUTE_FORBIDDEN = frozenset(('gateway','via','nhid','nexthops','encap','newdst'))
ROUTE_DEFAULTS = ('default','0.0.0.0/0','::/0')


@dataclass(frozen=True, slots=True)
class TproxyPolicy:
    """Closed projection of this run's independently verified R1 Install."""
    clientCidr: str
    fwmark: int
    routeTable: int

    def __post_init__(self):
        need(type(self.clientCidr) is str and matches(r'10\.255\.[0-9]{1,3}\.0/24',self.clientCidr) and
             all(type(n) is int and 1 <= n <= 0x7fffffff for n in (self.fwmark,self.routeTable)) and
             self.routeTable not in (253,254,255), 'TPROXY_POLICY')
        try:
            net = ipaddress.IPv4Network(self.clientCidr)
        except ValueError:
            raise Refused('SIMPLE_FORK_TRAFFIC_TPROXY_POLICY') from None
        need(str(net) == self.clientCidr and 16 <= net.network_address.packed[2] <= 239, 'TPROXY_POLICY')

    @classmethod
    def from_wire(cls, row):
        need(type(row) is dict and row.keys() == {'clientCidr','fwmark','routeTable'}, 'TPROXY_WIRE')
        return cls(**row)


class PrivateRouteHold(Refused):
    def __init__(self, detail):
        super().__init__(PRIVATE_ROUTE)
        self.detail = detail


LOG_PROBE = 'SIMPLE_FORK_TRAFFIC_LOG_PROBE'
REVERSE_INBOUND = 'SIMPLE_FORK_TRAFFIC_REVERSE_INBOUND'
REVERSE_TAG = r'(?:v6-)?rebuild-rp-(?:egress|ingress|conn|dial)-[0-9a-f]{8}'
REVERSE_TAG_CAP = 8
LOG_PROBE_REASONS = ('api-listener','api-reply','log-generation','unit-epoch','row-missing',
                     'row-ambiguous','path-unproved','subscriber-reply')


def valid_error(row):
    if (type(row) is not dict or not {'code','errno','frame'} <= row.keys() <= {'code','errno','frame','socksOwner'} or
            not (sf.matches(sf.ERROR_CODE,row['code']) or row['code'] in
                 ('TIMEOUT','OS_ERROR','SUBPROCESS_ERROR','OBSERVATION_ERROR')) or
            not (row['errno'] is None or type(row['errno']) is int and 0 <= row['errno'] <= 65535)):
        return False
    if 'socksOwner' in row and not (row['code'] in ('TEST_SUBSCRIBER_SOCKS_OWNER','TEST_SUBSCRIBER_XRAY_EXIT') and
                                   sf.valid_socks_owner(row['socksOwner'])):
        return False
    frame = row['frame']
    return (type(frame) is dict and frame.keys() == {'file','function','line'} and
            matches(r'[A-Za-z0-9_.<>-]{1,90}',frame['file']) and
            matches(r'[A-Za-z0-9_<>-]{1,80}',frame['function']) and
            type(frame['line']) is int and 0 <= frame['line'] <= 20000)


def valid_finish_state(row):
    return (type(row['accepted']) is bool and type(row['nonceSeen']) is bool and
            (not row['nonceSeen'] or row['accepted']) and
            (row['error'] is None or valid_error(row['error'])))


def valid_subscriber_probe(row):
    if type(row) is not dict or row.keys() != {'host','endpoint','nonce','stage','tcp','error','arm','finish'}:
        return False
    endpoint = row['endpoint']
    if (type(endpoint) is not list or len(endpoint) != 2 or (row['host'],endpoint[0]) not in LANES.values() or
            type(endpoint[1]) is not int or endpoint[1] not in sf.ORIGIN_PORTS or not matches(sf.NONCE,row['nonce']) or
            row['stage'] not in sf.STAGES or not (row['error'] is None or valid_error(row['error']))):
        return False
    tcp = row['tcp']
    if (type(tcp) is not dict or tcp.keys() != {'sent','received'} or
            not all(n is None or type(n) is int and 0 <= n < 2**64 for n in tcp.values())):
        return False
    arm, finish = row['arm'], row['finish']
    if not all(type(x) is dict and x.keys() == set(EXIT_ROLES) for x in (arm,finish)):
        return False
    for role in EXIT_ROLES:
        a,f = arm[role],finish[role]
        if not (type(a) is dict and a.keys() == {'ack','error'} and type(f) is dict and
                f.keys() == {'accepted','nonceSeen','replied','error'}):
            return False
        ack = a['ack']
        if not (a['error'] is None and type(ack) is dict and ack.keys() == {'ready','pid','target'} and
                ack['ready'] == row['nonce'] and ack['target'] == endpoint and type(ack['pid']) is int and ack['pid']>1 or
                ack is None and valid_error(a['error'])):
            return False
        if not (valid_finish_state(f) and type(f['replied']) is bool and
                (not f['replied'] or f['nonceSeen'] and f['error'] is None) or
                f['accepted'] is f['nonceSeen'] is f['replied'] is None and valid_error(f['error'])):
            return False
    return True


def valid_log_probe(detail):
    return (type(detail) is dict and {'role','missing'} <= detail.keys() <= {'role','missing','subscriber'} and
            (detail['role'] in sf.ROLES or detail['role'] is None and 'subscriber' in detail) and
            detail['missing'] in LOG_PROBE_REASONS and
            ('subscriber' not in detail or valid_subscriber_probe(detail['subscriber'])))


class LogProbeHold(Refused):
    def __init__(self, role, missing, subscriber=None):
        self.detail = {'role':role,'missing':missing}
        if subscriber is not None:
            self.detail['subscriber'] = subscriber
        need(valid_log_probe(self.detail),'LOG_PROBE_FRAME')
        super().__init__(LOG_PROBE)


def route_token(value):
    return (type(value) is bool or type(value) is int and 0 <= value <= 0xffffffff or
            matches(r'[A-Za-z0-9_.:/@%+-]{1,64}',value))


def valid_private_route(detail):
    if (type(detail) is not dict or detail.keys() != {'role','family','rows','count','rules'} or
            type(detail['role']) is not str or detail['role'] not in ADDRESSES or
            detail['family'] not in ('ipv4','ipv6')):
        return False
    rows, count, rules = detail['rows'], detail['count'], detail['rules']
    return (type(count) is int and count > 0 and type(rows) is list and len(rows) == min(count,PRIVATE_ROUTE_CAP) and
            all(type(r) is dict and r.keys() == {*ROUTE_FIELDS,'blockedBy'} and
                all(r[k] is None or route_token(r[k]) for k in ROUTE_FIELDS) and
                type(r['blockedBy']) is list and 0 < len(r['blockedBy']) <= 1+len(ROUTE_FORBIDDEN) and
                all(type(k) is str and k in ROUTE_FORBIDDEN | {'default'} for k in r['blockedBy']) for r in rows) and
            (rules is None or (type(rules) is list and len(rules) <= PRIVATE_ROUTE_CAP and
             all(type(r) is dict and 'table' in r and r.keys() <= set(RULE_FIELDS) and
                 all(route_token(x) for x in r.values()) for r in rules))))


def route_table_id(value):
    aliases = {'local':'255','main':'254','default':'253'}
    return aliases.get(str(value),str(value))


def stock_tproxy_local(routes, rules, policy):
    """Return the only permitted offending row, or None without a full match."""
    table = str(policy.routeTable)
    source, prefix = policy.clientCidr.split('/')
    table_routes = [r for r in routes if route_table_id(r.get('table')) == table]
    table_rules = [r for r in rules if route_table_id(r.get('table')) == table]
    if len(table_routes) != 1 or len(table_rules) != 1:
        return None
    route, rule = table_routes[0], table_rules[0]
    # ip -N renders RTN_LOCAL and RT_SCOPE_HOST numerically. It also prevents
    # rt_tables aliases from hiding a second rule for the same kernel table.
    if (route.keys() <= {'type','dst','dev','scope','table','flags','protocol'} and
            route.get('type') in ('local','2',2) and route.get('dst') == 'default' and
            route.get('dev') == 'lo' and route.get('scope') in ('host','254',254) and
            route.get('flags',[]) == [] and
            rule.keys() <= {'priority','src','srclen','table','fwmark','protocol'} and
            type(rule.get('priority')) is int and rule.get('fwmark') == hex(policy.fwmark) and
            ((rule.get('src') == policy.clientCidr and 'srclen' not in rule) or
             (rule.get('src') == source and type(rule.get('srclen')) is int and rule['srclen'] == int(prefix)))):
        return route
    return None


def check_private_routes(role, family, routes, read_rules, *, tproxy=None):
    blocked_rows = []
    for row in routes:
        blocked = ROUTE_FORBIDDEN.intersection(row)
        if row.get('dst') in ROUTE_DEFAULTS:
            blocked |= {'default'}
        if blocked:
            blocked_rows.append((row,blocked))
    if not blocked_rows:
        return
    # Read the full RPDB from this guest and family for the same check. A
    # missing/invalid dump can enrich nothing and cannot justify an exception.
    rules = None
    try:
        observed = read_rules()
        if type(observed) is list and all(type(r) is dict for r in observed):
            rules = observed
    except (Refused,OSError,ValueError,TypeError,sp.SubprocessError):
        pass
    if role == 'R1' and family == '-4' and type(tproxy) is TproxyPolicy and rules is not None:
        allowed = stock_tproxy_local(routes,rules,tproxy)
        blocked_rows = [(row,blocked) for row,blocked in blocked_rows if row is not allowed]
    if not blocked_rows:
        return
    bad = [{**{k:row[k] if k in row and route_token(row[k]) else None for k in ROUTE_FIELDS},
            'blockedBy':sorted(blocked)} for row,blocked in blocked_rows[:PRIVATE_ROUTE_CAP]]
    matched = None
    if rules is not None:
        known = {route_table_id(r['table'] if r['table'] is not None else 'main') for r in bad}
        selected = (r for r in rules if 'table' in r and route_token(r['table']) and route_table_id(r['table']) in known)
        matched = [{k:r[k] for k in RULE_FIELDS if k in r and route_token(r[k])} for r in selected][:PRIVATE_ROUTE_CAP]
    raise PrivateRouteHold({'role':role,'family':'ipv4' if family=='-4' else 'ipv6',
                            'rows':bad,'count':len(blocked_rows),'rules':matched})


def refusal_frame(exc):
    reason = str(exc) if isinstance(exc,Refused) else ''
    frame = {'refused':reason if matches(r'SIMPLE_FORK_TRAFFIC_[A-Z_]{1,38}',reason) else 'SIMPLE_FORK_TRAFFIC_REMOTE_IO'}
    if isinstance(exc,PrivateRouteHold):
        frame['privateRoute'] = exc.detail
    if isinstance(exc,LogProbeHold):
        frame['logProbe'] = exc.detail
    if isinstance(exc,ReverseInboundHold):
        frame['reverseInbound'] = exc.detail
    if isinstance(exc,NoDirectConfigHold):
        frame['noDirectConfig'] = exc.detail
    return frame


@dataclass(frozen=True, slots=True)
class Destination:
    target: 'TargetLike'
    address: str
    port: int

    def __post_init__(self):
        need((self.target.host,self.address) in LANES.values() and matches(sf.SHA,self.target.tls_sha256) and
             type(self.port) is int and self.port in sf.ORIGIN_PORTS, 'DESTINATION_SCOPE')

    @property
    def endpoint(self):
        return self.address,self.port


class TargetLike(Protocol):
    @property
    def host(self) -> str: ...
    @property
    def tls_sha256(self) -> str: ...


def need(ok, code):
    if not ok:
        raise Refused('SIMPLE_FORK_TRAFFIC_' + code)


def clean(fn):
    from functools import wraps
    @wraps(fn)
    def call(*a, **kw):
        try:
            return fn(*a, **kw)
        except Refused:
            raise
        except (OSError, ValueError, TypeError, KeyError, IndexError, EOFError, sp.SubprocessError,
                sf.Refused) as exc:
            # Only the fixed subscriber reasons are safe; never include a raw SSH or Xray failure.
            suffix = str(exc).removeprefix('TEST_SUBSCRIBER_') if isinstance(exc, sf.Refused) else ''
            raise Refused('SIMPLE_FORK_TRAFFIC_' + (suffix if re.fullmatch('[A-Z_]{1,35}', suffix)
                                                     else 'NATIVE_IO')) from None
    return call


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n').encode('ascii')


def decode(buf):
    def fields(items):
        result = dict(items)
        need(len(result) == len(items), 'DUPLICATE_FIELD')
        return result
    return json.loads(buf, object_pairs_hook=fields)


def digest(buf):
    return sha256(buf).hexdigest()


def b64(buf):
    return b64encode(buf).decode('ascii')


def matches(pattern, text):
    return type(text) is str and re.fullmatch(pattern, text) is not None


def left(deadline):
    remaining = deadline-time.monotonic()
    need(remaining > 0, 'DEADLINE')
    return remaining


def run(argv, end, *, data=None, pass_fds=(), check=True):
    result = sp.run(argv, input=data, stdin=sp.DEVNULL if data is None else None,
                    capture_output=True, timeout=left(end), env=ENV, pass_fds=pass_fds)
    need(not check or result.returncode == 0 and not result.stderr, 'NATIVE_COMMAND')
    return result


def readfile(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_size <= maximum, 'FILE_TYPE')
        data = f.read(maximum+1)
        _verify_read(path, st, data, maximum)
    return data, st


def _version(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _verify_read(path, st, data, maximum):
    need(data is not None and len(data) <= maximum and
         _version(os.stat(path, follow_symlinks=False)) == _version(st), 'FILE_GENERATION')


def guest(row, end, *, tproxy=None):
    role = row['role']
    need(role in ADDRESSES and os.geteuid() == 0 and
         Path('/proc/1/comm').read_text().strip() == 'systemd' and
         os.stat('/').st_dev == os.stat('/dev/vda1').st_rdev and
         Path('/proc/sys/kernel/random/boot_id').read_text().strip() == row['boot'] and
         Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower() == row['dmi'], 'GUEST_EPOCH')
    manifest = decode(readfile(RUN/'manifest.json', 65536)[0])
    need(manifest['role'] == role and manifest['mac'] == row['mac'], 'GUEST_SEED')
    addresses = decode(run(['/usr/sbin/ip', '-j', 'address', 'show', 'dev', 'test0'], end).stdout)
    need(len(addresses) == 1 and addresses[0]['address'] == row['mac'] and
         [(v['family'],v['local'],v['prefixlen']) for v in addresses[0]['addr_info']] ==
         [('inet',ADDRESSES[role],24)], 'PRIVATE_FABRIC')
    for family in ('-4', '-6'):
        ip = ['/usr/sbin/ip','-j',*(['-N'] if role == 'R1' and family == '-4' else []),family]
        routes = decode(run([*ip,'route','show','table','all'],end).stdout)
        check_private_routes(role,family,routes,
                             lambda:decode(run([*ip,'rule','show'],end).stdout),tproxy=tproxy)


def _ppp_rp_filter(row, end):
    need(row.get('role') == 'P', 'INSERT_PPP_GUEST')
    guest(row,end)  # exact boot/DMI, VM root, seed and isolated fabric before any proc write
    paths = {key:Path(f'/proc/sys/net/ipv4/conf/{key}/rp_filter') for key in ('all','ppp0')}

    def read():
        raw = {key:path.read_bytes() for key,path in paths.items()}
        need(all(value in (b'0\n',b'1\n',b'2\n') for value in raw.values()),'INSERT_PPP_RP_FILTER')
        return {key:int(value) for key,value in raw.items()}

    try:
        before = read()
        if max(before.values()) > 0:
            for key,value in before.items():
                left(end)
                if value:
                    need(paths[key].write_bytes(b'0\n') == 2,'INSERT_PPP_RP_FILTER')
        after = read()
        need(max(after.values())==0,'INSERT_PPP_RP_FILTER')
    except OSError:
        raise Refused('SIMPLE_FORK_TRAFFIC_INSERT_PPP_RP_FILTER') from None
    left(end)
    return {'before':before,'after':after}


def service(unit, end, *, missing=False):
    fields = ('ActiveState','SubState','MainPID','InvocationID','NeedDaemonReload','ControlPID','Job')
    if missing:
        fields += ('LoadState',)
    reply = run(['/usr/bin/systemctl','show','--all',*('-p'+k for k in fields),'--',unit], end, check=not missing)
    raw = reply.stdout
    lines = [line.split('=', 1) for line in raw.decode('ascii').splitlines()]
    result = dict(lines)
    if missing and result.get('LoadState')=='not-found':
        need(reply.returncode in (0,1,4) and result.get('ActiveState')=='inactive' and
             result.get('SubState')=='dead' and result.get('MainPID','0')=='0' and
             result.get('ControlPID','0')=='0' and result.get('Job','0') in ('','0'), 'UNIT_ABSENCE')
        return {'LoadState':'not-found','ActiveState':'inactive','MainPID':'0'}
    need(reply.returncode==0, 'UNIT_QUERY')
    need(len(lines) == len(fields) and result.keys() == set(fields) and result['ControlPID'] == '0' and
         result['Job'] in ('', '0') and result['NeedDaemonReload'] == 'no' and
         matches(r'0|[1-9][0-9]{0,9}', result['MainPID']), 'UNIT_STATE')
    return result


def valid_r2_runtime(row):
    if type(row) is not dict or row.keys() != {'user','group','uid','gid','logsDirectory','logOwner',
            'dropInSha256','dropInOwner','configDir','configOwner'}:
        return False
    uid, gid = row['uid'], row['gid']
    return (row['user'] == row['group'] == row['logsDirectory'] == 'xray' and
            all(type(n) is int and 0 < n < 4294967295 for n in (uid,gid)) and
            row['dropInSha256'] == digest(XRAY_LOG_DROP_BYTES) and
            all(type(x) is list and len(x) == 3 and all(type(n) is int for n in x)
                for x in (row['logOwner'],row['dropInOwner'],row['configDir'],row['configOwner'])) and
            row['logOwner'] == [uid,gid,0o755] and row['dropInOwner'] == [0,0,0o644] and
            row['configDir'] == [0,gid,0o750] and
            row['configOwner'] in ([0,gid,0o640], [0,0,0o644]))


def r2_runtime(pid, profile, meta, end):
    fields = ('User','Group','DynamicUser','NeedDaemonReload','FragmentPath','DropInPaths','LogsDirectory')
    raw = run(['/usr/bin/systemctl','show','--all',*('-p'+k for k in fields),'--','xray.service'], end).stdout
    lines = raw.decode('ascii').splitlines()
    expected = dict(User='xray', Group='xray', DynamicUser='no', NeedDaemonReload='no', FragmentPath=XRAY_UNIT,
                    DropInPaths=XRAY_LOG_DROP, LogsDirectory='xray')
    need(len(lines) == len(fields) and dict(line.split('=',1) for line in lines) == expected, 'R2_XRAY_UNIT_ACCOUNT')
    try:
        account, group = pwd.getpwnam('xray'), grp.getgrnam('xray')
    except KeyError:
        raise Refused('SIMPLE_FORK_TRAFFIC_R2_XRAY_ACCOUNT') from None
    uid, gid = account.pw_uid, group.gr_gid
    status = Path(f'/proc/{pid}/status').read_bytes()
    need(account.pw_gid == gid and uid > 0 and gid > 0, 'R2_XRAY_ACCOUNT')
    for name,n in ((b'Uid',uid),(b'Gid',gid)):
        rows = [line.split()[1:] for line in status.splitlines() if line.startswith(name+b':')]
        need(rows == [[str(n).encode()]*4], 'R2_XRAY_PROC_ACCOUNT')
    drop, drop_meta = readfile(XRAY_LOG_DROP, 4096)
    need(drop == XRAY_LOG_DROP_BYTES and drop_meta.st_nlink == 1, 'R2_XRAY_LOG_DROP')
    config_dir, log_dir = Path(profile).parent.lstat(), Path(LOG).parent.lstat()
    need(stat.S_ISDIR(config_dir.st_mode) and stat.S_ISDIR(log_dir.st_mode) and meta.st_nlink == 1, 'R2_XRAY_OWNERS')
    def owner(info):
        return [info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode)]
    row = dict(user='xray', group='xray', uid=uid, gid=gid, logsDirectory='xray', logOwner=owner(log_dir),
               dropInSha256=digest(drop), dropInOwner=owner(drop_meta), configDir=owner(config_dir), configOwner=owner(meta))
    # Setup publishes root:xray 0640. Rebuild preserves that inode metadata;
    # the root agent may atomically publish root:root 0644 behind root:xray 0750.
    need(valid_r2_runtime(row), 'R2_XRAY_OWNERS')
    return row


def managed_agent_store(role):
    """Only report whether the expected stock Setup roster was persisted."""
    need(role in ('P','R2'), 'AGENT_STORE_ROLE')
    expected = 1 if role == 'P' else 0
    path = Path('/var/lib/cc-agent/users.json')
    cfg = decode(readfile(Path('/etc/cc-agent/config.json'), 32 << 10)[0])
    main = decode(readfile(Path('/usr/local/etc/xray/config.json'), 8 << 20)[0])
    need(cfg.get('data_dir') == str(path.parent) and cfg.get('inbounds') == [{'tag':'vless-in','flow':''}], 'AGENT_STORE_CONFIG')
    inbound = [ib for ib in main['inbounds'] if ib.get('tag') == 'vless-in']
    need(len(inbound) == 1 and inbound[0].get('protocol') == 'vless', 'AGENT_STORE_MAIN')
    clients = inbound[0]['settings'].get('clients')
    need(type(clients) is list and len(clients) == expected, 'AGENT_STORE_MAIN')
    try:
        raw, meta = readfile(path, 8 << 20)
    except FileNotFoundError as exc:
        if exc.filename == str(path) and not path.is_symlink() and not path.exists():
            return 'absent'
        raise
    users = decode(raw).get('users')
    need(meta.st_uid == 0 and meta.st_nlink == 1 and not meta.st_mode & 0o022 and
         type(users) is list and len(users) == expected and
         {(u['email'],u['id'],u.get('flow','')) for u in users} == {(c['email'],c['id'],c.get('flow','')) for c in clients},
         'AGENT_STORE_ROSTER')
    return 'ready'


# Fixed stock paths and exact compact serialization of blackholeProfile().
RESERVE_MAIN = Path('/usr/local/etc/xray/config.json')
RESERVE_BRIDGE = Path('/usr/local/etc/xray-bridge/config.json')
EMPTY_BRIDGE = (b'{"log":{"loglevel":"warning","access":"none"},"inbounds":[],'
                b'"outbounds":[{"tag":"block","protocol":"blackhole"}],'
                b'"routing":{"domainStrategy":"IPIfNonMatch","rules":[]}}')


def reserve_bridge_inactive(end):
    # Mirror the stock idle guard with a separate guest observer and no writer.
    fields = {'Id':'xray-bridge.service', 'LoadState':'not-found', 'ActiveState':'inactive',
              'SubState':'dead', 'MainPID':'0', 'FragmentPath':'', 'DropInPaths':''}
    reply = run(['/usr/bin/systemctl', 'show', '--all', *('-p'+k for k in (*fields, 'Job')),
                 '--', 'xray-bridge.service'], end).stdout
    need(len(reply) <= 1024, 'RESERVE_BRIDGE_UNIT')
    lines = [line.split('=', 1) for line in reply.decode('ascii').splitlines()]
    found = dict(lines)
    need(len(lines) == len(fields)+1 and found.pop('Job', None) in ('','0') and found == fields,
         'RESERVE_BRIDGE_UNIT')


def reserve_bridge_absent():
    try:
        RESERVE_BRIDGE.lstat()
    except FileNotFoundError:
        return
    need(False, 'RESERVE_BRIDGE_ALREADY_PRESENT')


def reserve_profile_sample(row, stage, end, before=None):
    need(row['role'] == 'R2' and stage in ('before', 'after') and (stage == 'before') == (before is None),
         'RESERVE_PROFILE_SEQUENCE')
    reserve_bridge_inactive(end)
    main, main_stat = readfile(RESERVE_MAIN, 4*1024*1024)
    parsed = decode(main)
    need(type(parsed) is dict and all(type(parsed.get(k)) is list for k in ('inbounds','outbounds')) and
         type(parsed.get('routing')) is dict and type(parsed['routing'].get('rules')) is list, 'RESERVE_MAIN')
    try:
        bridge_dir = RESERVE_BRIDGE.parent.lstat()
    except FileNotFoundError:
        bridge_dir = None
    need(bridge_dir is None or stat.S_ISDIR(bridge_dir.st_mode), 'RESERVE_BRIDGE_LAYOUT')
    bridge_stat = None
    if stage == 'before':
        reserve_bridge_absent()
        bridge_sha = change = None
    else:
        bridge, bridge_stat = readfile(RESERVE_BRIDGE, len(EMPTY_BRIDGE))
        need(bridge_dir is not None and bridge == EMPTY_BRIDGE, 'RESERVE_BRIDGE_NOT_STOCK_EMPTY')
        bridge_sha = digest(bridge)
        opening = decode(before)
        if encode(opening) == encode(parsed):
            change = 'unchanged'
        else:
            # Same normalization as stock idle relay MAIN: keep all inbounds,
            # API and other leaves, remove direct egress, append its block rule.
            tags = [item['tag'] for item in opening['inbounds'] if item['tag'] != 'API_INBOUND']
            opening['outbounds'] = [item for item in opening['outbounds'] if item['tag'] == 'block']
            opening['routing']['rules'].append(dict(type='field', ruleTag='rebuild-policy-default',
                                                    inboundTag=tags, outboundTag='block'))
            need(encode(opening) == encode(parsed), 'RESERVE_MAIN_NOT_STOCK_NORMALIZATION')
            change = 'replace'
    reserve_bridge_inactive(end)
    _verify_read(RESERVE_MAIN, main_stat, main, 4*1024*1024)
    if bridge_stat is not None:
        need(_version(RESERVE_BRIDGE.parent.lstat()) == _version(bridge_dir), 'RESERVE_BRIDGE_LAYOUT')
        _verify_read(RESERVE_BRIDGE, bridge_stat, bridge, len(EMPTY_BRIDGE))
    else:
        reserve_bridge_absent()
    return main, {'role':'R2', 'boot':row['boot'], 'dmi':row['dmi'], 'mainSha256':digest(main),
                  'bridgeSha256':bridge_sha, 'mainChange':change, 'bridgeInactive':True}


def primary_preparation_sample(row, end):
    """Read only: bind spinning R1 MAIN and both profile generations around R2 Apply."""
    need(row['role'] == 'R1', 'RESERVE_PRIMARY_ROLE')
    state = service('xray.service', end)
    pid = int(state['MainPID'])
    need(state['ActiveState'] == 'active' and state['SubState'] == 'running' and pid > 1 and
         matches(sf.NONCE, state['InvocationID']) and state['InvocationID'] != '0'*32, 'RESERVE_PRIMARY_UNIT')
    epoch = proc_epoch(pid)
    cap = 4*1024*1024
    main, meta = readfile(RESERVE_MAIN, cap)
    try:
        bridge, bridge_meta = readfile(RESERVE_BRIDGE, cap)
    except FileNotFoundError:
        reserve_bridge_absent()
        bridge_pin = None
    else:
        _verify_read(RESERVE_BRIDGE, bridge_meta, bridge, cap)
        bridge_pin = [digest(bridge), _version(bridge_meta)]
    _verify_read(RESERVE_MAIN, meta, main, cap)
    need(service('xray.service', end) == state and proc_epoch(pid) == epoch, 'RESERVE_PRIMARY_UNIT')
    return {'role':'R1', 'boot':row['boot'], 'dmi':row['dmi'], 'mainSha256':digest(main),
            'generationSha256':digest(encode([epoch,state,_version(meta),bridge_pin]))}


def proc_epoch(pid):
    row = Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()
    need(row[0] != 'Z' and row[19].isdigit(), 'PROCESS_EPOCH')
    return [pid, row[19]]


def sockets(pid):
    result = set()
    for fd in Path(f'/proc/{pid}/fd').iterdir():
        try:
            entry = os.readlink(fd)
        except FileNotFoundError:
            continue
        if matches(r'socket:\[[1-9][0-9]*\]', entry):
            result.add(int(entry[8:-1]))
    return result


def listener_rows(ports):
    hits = {p: [] for p in ports}
    for table in ('tcp','tcp6'):
        for row in Path('/proc/net',table).read_text().splitlines()[1:]:
            f = row.split(); hexaddr, hexport = f[1].split(':'); port = int(hexport,16)
            if port not in hits or f[3] != '0A':
                continue
            native = bytes.fromhex(hexaddr)
            packed = b''.join(int.from_bytes(native[i:i+4], 'big').to_bytes(4,sys.byteorder)
                              for i in range(0,len(native),4))
            import ipaddress
            addr = ipaddress.ip_address(packed)
            hits[port].append([str(getattr(addr,'ipv4_mapped',None) or addr),int(f[9])])
    return hits


def listeners(pid, ports):
    hits = listener_rows(ports)
    own = sockets(pid)
    need(all(len(rows) == 1 and rows[0][1] in own for rows in hits.values()), 'LISTENER_OWNER')
    return {str(k): rows[0] for k, rows in hits.items()}


_BINARY_PINS = {}


def phase_pin(role, phase):
    need(role in sf.ROLES and (phase is None or
         type(phase) is str and phase in MANAGED_OLD_ROLES), 'XRAY_PHASE')
    return OLD_XRAY_SHA256 if phase is not None and role in MANAGED_OLD_ROLES[phase] else sf.XRAY_SHA256


def binary_identity(pid, expected):
    installed = _version(os.stat(XRAY, follow_symlinks=False))
    source = f'/proc/{pid}/exe' if pid is not None else XRAY
    flags = os.O_RDONLY | os.O_NONBLOCK | (os.O_NOFOLLOW if pid is None else 0)
    with os.fdopen(os.open(source,flags),'rb') as f:
        inode = os.fstat(f.fileno())
        token = _version(inode)
        need(stat.S_ISREG(inode.st_mode) and token == installed, 'XRAY_LIVE_EXE')
        pin = _BINARY_PINS.get(token)
        if pin is None:
            from hashlib import file_digest
            pin = file_digest(f,'sha256').hexdigest()
            _BINARY_PINS[token] = pin
        need(pin == expected and _version(os.fstat(f.fileno())) == token, 'XRAY_PIN')
        need(_version(os.stat(XRAY, follow_symlinks=False)) == token and
             _version(os.stat(source, follow_symlinks=pid is not None)) == token, 'XRAY_LIVE_EXE')
    return [pin,*token]


def binary(pid, expected=None):
    return binary_identity(pid,sf.XRAY_SHA256 if expected is None else expected)[0]


def window_mark(opening, current):
    need(type(current) is dict and current.keys() == opening.keys() | {'data'} and
         all(current[k] == v for k,v in opening.items() if k != 'offset') and
         type(current['offset']) is int and 0 <= current['offset']-opening['offset'] <= sf.MAX_LOG,
         'LOG_EPOCH')
    try:
        data = b64decode(current['data'], validate=True)
    except (ValueError,TypeError):
        raise Refused('SIMPLE_FORK_TRAFFIC_LOG_ENCODING') from None
    need(len(data) == current['offset']-opening['offset'] and b64(data) == current['data'], 'LOG_LENGTH')
    return data


def role_profile(role):
    return 'BRIDGE' if role in EXIT_ROLES else 'MAIN'


def valid_port(port):
    return type(port) is int and 1 <= port <= 65535


def valid_reverse_inbound(detail):
    return (type(detail) is dict and detail.keys() == {'role','profile','port','clients','tags','check'} and
            detail['role'] in sf.ROLES and detail['profile'] == role_profile(detail['role']) and
            (detail['port'] is None or valid_port(detail['port'])) and
            type(detail['clients']) is int and detail['clients'] >= 0 and type(detail['tags']) is list and
            len(detail['tags']) == min(REVERSE_TAG_CAP, detail['clients']) and
            all(tag is None or matches(REVERSE_TAG,tag) for tag in detail['tags']) and
            detail['check'] in ('link-port','client-count','tag','duplicate','missing'))


class ReverseInboundHold(Refused):
    def __init__(self, detail):
        need(valid_reverse_inbound(detail),'REVERSE_INBOUND_FRAME')
        self.detail = detail
        super().__init__(REVERSE_INBOUND)


def valid_wires(wires):
    return (type(wires) is list and len(wires) <= 6 and all(type(row) is list and len(row) == 4 and
            row[0] in ('P','R1','R2') and row[1] in REMOTE and row[0] != row[1] and
            valid_port(row[2]) and matches(r'[0-9a-f]{8}',row[3]) for row in wires) and
            len({(r[0],r[1]) for r in wires}) == len({(r[0],r[2]) for r in wires}) ==
            len({r[3] for r in wires}) == len(wires))


# Kept script-local: the remote worker receives only this module and sf.
INSERT_PORTS = {('P','R1'):25101,('R1','B'):25102,('R1','A'):25103,('R2','B'):25104,('R1','R2'):25105}


def insert_wires(wires):
    return valid_wires(wires) and all(INSERT_PORTS.get((a,b))==p for a,b,p,_ in wires)


def recovery_wires(wires):
    return insert_wires(wires) and {(a,b) for a,b,_,_ in wires} in (
        {('P','R1'),('R1','B'),('R1','A')}, {('P','R1'),('R1','B')})


def recovery_profile_wires(config, role, wires):
    # A cut DELETE can leave the Geo link on one side only.
    geo = [r for r in wires if r[:2]==['R1','A']]
    if role not in ('R1','A') or not geo:
        return wires
    rows, kind = (config['inbounds'],'conn') if role=='R1' else (config['outbounds'],'dial')
    return wires if any(r.get('tag')==f'rebuild-rp-{kind}-{geo[0][3]}' for r in rows) else [r for r in wires if r not in geo]


def insert_refs(config, role, wires):
    permitted = {f'rebuild-rp-{kind}-{suffix}' for a,b,_,suffix in wires
                 for kind in (('conn','egress') if a==role else ('dial','ingress') if b==role else ())}

    def walk(value):
        if type(value) is dict:
            for v in value.values():
                yield from walk(v)
        elif type(value) is list:
            for v in value:
                yield from walk(v)
        elif type(value) is str and (value.startswith(('rebuild-rp-','v6-rebuild-rp-','fwd-hop-')) or
                                      matches(r'fwd-[a-f0-9]{8}',value)):
            yield value

    seen = set(walk(config))
    need(seen==permitted, 'INSERT_PROFILE_REFS')
    return sorted(seen)


INSERT_POST_DELETE = {('P','R1'),('R1','A'),('R1','R2'),('R2','B')}
NO_DIRECT_CONFIG = 'SIMPLE_FORK_TRAFFIC_INSERT_NO_DIRECT_B_CONFIG'
L2TP_BLOCK = 'rebuild-l2tp-block'
L2TP_HANDOFF = 'rebuild-relay-ingress'
# Untrusted labels (even identifier-shaped strings) can carry credentials.
_NO_DIRECT_FIELDS = frozenset(('type','inboundTag','outboundTag','ip','domain','network',
    'port','source','sourcePort','user','protocol','attrs','ruleTag','balancerTag','tag',
    'settings','streamSettings','proxySettings','sendThrough','address','server',
    'sockopt','enabled','extra','protocols','rules','routing','outbounds','<other>'))
_NO_DIRECT_TAGS = frozenset((L2TP_BLOCK,'block','direct','freedom','rebuild-l2tp-handoff','API','<other>'))
_NO_DIRECT_PROTOCOLS = frozenset(('blackhole','freedom','vless','vmess','socks','shadowsocks',
    'trojan','http','dns','loopback','wireguard','<other>'))


def valid_no_direct_config(row):
    return (type(row) is dict and row.keys()=={'slot','rule','outboundTag','protocol','fields'} and
            row['slot'] in ('main','bridge') and
            (row['rule'] is None or type(row['rule']) is int and 0<=row['rule']<=1_000_000) and
            (row['outboundTag'] is None or type(row['outboundTag']) is str and row['outboundTag'] in _NO_DIRECT_TAGS) and
            (row['protocol'] is None or type(row['protocol']) is str and row['protocol'] in _NO_DIRECT_PROTOCOLS) and
            type(row['fields']) is list and len(row['fields'])<=len(_NO_DIRECT_FIELDS) and
            all(type(x) is str and x in _NO_DIRECT_FIELDS for x in row['fields']) and
            row['fields']==sorted(set(row['fields'])))


class NoDirectConfigHold(Refused):
    def __init__(self, detail):
        need(valid_no_direct_config(detail),'INSERT_NO_DIRECT_B_FRAME')
        self.detail = detail
        super().__init__(NO_DIRECT_CONFIG)


def insert_inventory(role, wires, end, *, l2tp_tag=None):
    """Both stock profile slots and all TEST carrier sockets, even after DELETE."""
    need(insert_wires(wires), 'INSERT_WIRES')
    rows = {}
    owned = set()
    for slot, unit in (('main','xray'),('bridge','xray-bridge')):
        path = Path('/usr/local/etc')/unit/'config.json'
        state = service(unit+'.service',end,missing=True)
        pid = int(state['MainPID'])
        want = wires if slot.upper()==role_profile(role) else []
        try:
            raw, meta = readfile(path, 4*1024*1024)
        except FileNotFoundError:
            raw = meta = None
        config = decode(raw) if raw is not None else {'inbounds':[],'outbounds':[]}
        if role=='R1' and {tuple(w[:2]) for w in wires}==INSERT_POST_DELETE:
            _insert_no_direct_config(config, slot=slot, l2tp_tag=l2tp_tag)
        incoming, outgoing = project_profile(config, role, want)
        refs = insert_refs(config,role,want)
        ports = {row[0] for row in incoming}
        need(not ports.intersection(owned), 'INSERT_LISTENER_DUPLICATE')
        owned.update(ports)
        owners, epoch = {}, None
        if state['ActiveState']=='active':
            need(pid>1 and state['SubState']=='running' and raw is not None and
                 matches(sf.NONCE,state['InvocationID']) and state['InvocationID']!='0'*32, 'INSERT_UNIT')
            epoch = proc_epoch(pid)
            binary(pid)
            need(Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0') ==
                 [XRAY.encode(),b'run',b'-config',os.fsencode(path),b''], 'INSERT_ARGV')
            owners = listeners(pid, ports)
            need(proc_epoch(pid)==epoch, 'INSERT_EPOCH')
        else:
            need(state['ActiveState']=='inactive' and pid==0 and not incoming and not outgoing, 'INSERT_UNIT')
        if raw is not None:
            _verify_read(path,meta,raw,4*1024*1024)
        else:
            need(not os.path.lexists(path), 'INSERT_PROFILE_RACE')
        need(service(unit+'.service',end,missing=True)==state, 'INSERT_UNIT_RACE')
        rows[slot] = {'profile':None if raw is None else digest(raw),'epoch':epoch,'unit':state,
                      'in':incoming,'out':outgoing,'refs':refs,'owners':owners}
    bound = listener_rows(set(range(25000,25200)))
    expected = {int(k):[v] for slot in rows.values() for k,v in slot['owners'].items()}
    need({p:owners for p,owners in bound.items() if owners} == expected, 'INSERT_LISTENERS')
    need(all(service(('xray' if slot=='main' else 'xray-bridge')+'.service',end,missing=True)==row['unit'] and
             (row['epoch'] is None or proc_epoch(row['epoch'][0])==row['epoch']) for slot,row in rows.items()),
         'INSERT_INVENTORY_EPOCH')
    return rows


def _insert_no_direct_config(config, *, slot, l2tp_tag):
    # A control-plane destination in a scoped, unambiguous blackhole is
    # evidence of a deny. Do not exempt the whole rule or any wildcard scope.
    def strings(row):
        if type(row) is dict:
            for val in row.values():
                yield from strings(val)
        elif type(row) is list:
            for val in row:
                yield from strings(val)
        elif type(row) is str:
            yield row
    def label(value, allowed):
        return value if type(value) is str and value in allowed else '<other>' if value is not None else None

    def refuse(row, *, index=None, tag=None, protocol=None):
        raise NoDirectConfigHold(dict(slot=slot,rule=index,outboundTag=label(tag,_NO_DIRECT_TAGS),
            protocol=label(protocol,_NO_DIRECT_PROTOCOLS),
            fields=sorted({k if k in _NO_DIRECT_FIELDS else '<other>' for k in row} if type(row) is dict else set())))

    b = ADDRESSES['B']
    addr = re.compile(r'(?<![0-9.])'+re.escape(b)+r'(?![0-9.])')
    def names_b(value):
        if addr.search(value) or value.lower()=='b':
            return True
        # Xray accepts IPv4-mapped IPv6 as an address. Scan both a bare
        # literal and bracketed endpoints without loosening the IPv4 check.
        for candidate in re.findall(r'[0-9A-Fa-f:]{3,}',value):
            try:
                if str(ipaddress.IPv6Address(candidate).ipv4_mapped)==b:
                    return True
            except ValueError:
                pass
        return False

    routing = config.get('routing',{})
    out = config.get('outbounds')
    rules = routing.get('rules',[]) if type(routing) is dict else None
    if type(out) is not list or type(rules) is not list:
        refuse(config)
    for row in out:
        if type(row) is not dict or any(names_b(v) for v in strings(row)):
            refuse(row,tag=row.get('tag') if type(row) is dict else None,
                   protocol=row.get('protocol') if type(row) is dict else None)
    block = [row for row in out if row.get('tag')==L2TP_BLOCK]
    reverse = config.get('reverse',{})
    unique = (block==[{'tag':L2TP_BLOCK,'protocol':'blackhole'}] and type(reverse) is dict and all(
        type(reverse.get(k,[])) is list and all(type(x) is dict and x.get('tag')!=L2TP_BLOCK for x in reverse.get(k,[]))
        for k in ('portals','bridges')))

    def deny(rule):
        if (slot!='main' or not unique or not matches(r'relay-l2tp-[a-f0-9]{24}',l2tp_tag) or
                rule.keys()!={'type','inboundTag','outboundTag','ip'} or rule['type']!='field' or
                rule['outboundTag']!=L2TP_BLOCK or rule['inboundTag'] not in ([l2tp_tag],[L2TP_HANDOFF]) or
                type(rule['ip']) is not list or b not in rule['ip'] or
                not all(type(v) is str and (not names_b(v) or v==b) for v in rule['ip'])):
            return False
        try:
            for v in rule['ip']:
                if v!='geoip:private':
                    ipaddress.ip_network(v,strict=False)
            scope = _ppp_profile(config)
        except (Refused,ValueError,TypeError,AttributeError,KeyError):
            return False
        scope_tag, = [t for t in scope['ingress'] if not t.startswith('relay-l2tp-x-')]
        return scope_tag==l2tp_tag and (rule['inboundTag']==[l2tp_tag] or
            _stock_insert_handoff(config, scope['handoff'], l2tp_tag.removeprefix('relay-l2tp-')))

    for i, rule in enumerate(rules):
        if type(rule) is not dict or (any(names_b(v) for v in strings(rule)) and not deny(rule)):
            tag = rule.get('outboundTag') if type(rule) is dict else None
            selected = [r for r in out if tag is not None and r.get('tag')==tag]
            protocol = selected[0].get('protocol') if len(selected)==1 else None
            refuse(rule,index=i,tag=tag,protocol=protocol)


def _stock_insert_handoff(config, port, r1_id):
    # Same reserved port as attachLocalFollowRelay/cascadePathIngressPort.
    # A mutually consistent but relocated SOCKS pair is not this ingress.
    pin = sha256(f'cascade-path-ingress:{r1_id}:follow-relay-v1'.encode('ascii')).digest()
    if port != 18000 + int.from_bytes(pin[:4], 'big') % 2000:
        return False
    inlet, = [row for row in config['inbounds'] if row['tag']==L2TP_HANDOFF]
    settings, sniff = inlet.get('settings'), inlet.get('sniffing')
    if not (inlet.keys()=={'tag','port','protocol','listen','settings','sniffing'} and
            type(settings) is dict and settings=={'auth':'noauth','udp':True,'ip':'127.0.0.1'} and
            settings['udp'] is True and type(sniff) is dict and
            sniff.keys()=={'enabled','destOverride','routeOnly'} and sniff['enabled'] is True and
            sniff['destOverride']==['http','tls','quic'] and type(sniff['routeOnly']) is bool):
        return False
    # _ppp_profile has already checked the unique inlet and exact outbound pair.
    handoff, = [row for row in config['outbounds'] if row.get('tag')=='rebuild-l2tp-handoff']
    return type(handoff['settings']['servers'][0]['port']) is int


def project_profile(config, role, wires):
    need(role in sf.ROLES and valid_wires(wires),'WIRE_SCOPE')
    listen = {port:short for source,_,port,short in wires if source==role}
    dial = {(ADDRESSES[source],port):short for source,target,port,short in wires if target==role}
    incoming, outgoing = [], []
    seen_in, seen_out = set(), set()

    def refuse(port, clients, check):
        tags = [c.get('reverse',{}).get('tag') if type(c) is dict and
                type(c.get('reverse')) is dict else None for c in clients[:REVERSE_TAG_CAP]]
        raise ReverseInboundHold({'role':role,'profile':role_profile(role),
            'port':port if valid_port(port) else None,'clients':len(clients),
            'tags':[t if matches(REVERSE_TAG,t) else None for t in tags],'check':check})

    for row in config['inbounds']:
        clients = row.get('settings', {}).get('clients', [])
        if not any(type(c) is dict and 'reverse' in c for c in clients):
            continue
        port = row.get('port')
        if not valid_port(port) or port not in listen:
            refuse(port, clients, 'link-port')
        if len(clients) != 1:
            refuse(port, clients, 'client-count')
        short = listen[port]
        rev = clients[0].get('reverse')
        tag = 'rebuild-rp-egress-'+short
        if (row['protocol'] != 'vless' or row.get('tag') != 'rebuild-rp-conn-'+short or
                type(rev) is not dict or rev.get('tag') != tag):
            refuse(port, clients, 'tag')
        if port in seen_in:
            refuse(port, clients, 'duplicate')
        seen_in.add(port)
        incoming.append([port,tag,row.get('listen','0.0.0.0')])
    if seen_in != listen.keys():
        refuse(min(listen.keys()-seen_in), [], 'missing')
    for row in config['outbounds']:
        settings = row.get('settings',{})
        if 'reverse' not in settings:
            continue
        addr, port, rev = settings.get('address'), settings.get('port'), settings.get('reverse')
        need(type(addr) is str and valid_port(port) and type(rev) is dict,'REVERSE_OUTBOUND')
        key = addr, port
        short = dial.get(key)
        need(short is not None and key not in seen_out and row['protocol']=='vless' and
             row.get('tag')=='rebuild-rp-dial-'+short and rev.get('tag')=='rebuild-rp-ingress-'+short, 'REVERSE_OUTBOUND')
        seen_out.add(key)
        outgoing.append([addr,port,rev['tag']])
    need(seen_out == dial.keys(),'REVERSE_OUTBOUND')
    return incoming, outgoing


def api_log_probe(port, end):
    """One read-only HTTP/2 PING on the live stock loopback gRPC ingress."""
    nonce = uuid4().bytes[:8]
    preface = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'
    settings = b'\x00\x00\x00\x04\x00\x00\x00\x00\x00'
    ping = b'\x00\x00\x08\x06'
    with socket.create_connection(('127.0.0.1',port),timeout=left(end)) as sock:
        peer = sock.getsockname()
        sf._send(sock,preface+settings+ping+b'\x00'*5+nonce,end)
        for _ in range(8):
            hdr = sf._read(sock,9,end)
            size = int.from_bytes(hdr[:3],'big')
            need(size <= 16384 and hdr[5:] == b'\x00'*4,'LOG_PROBE_H2')
            body = sf._read(sock,size,end)
            if hdr[3:5] == b'\x06\x01' and body == nonce:
                return peer
        need(False,'LOG_PROBE_H2')


def prove_api_log(role, log, before, port, end):
    end = min(end,time.monotonic()+scaled(2))
    try:
        peer = api_log_probe(port,end)
    except (OSError,sf.Refused,Refused):
        raise LogProbeHold(role,'api-reply') from None
    dest = SimpleNamespace(port=port,address='127.0.0.1',target=SimpleNamespace(host='127.0.0.1'))
    while True:
        try:
            # Bound the read by the exact candidate closing mark, so the
            # accepted row is before the offset returned to the caller.
            after = log.mark()
            need(after.generation == before.generation and after.offset >= before.offset,'LOG_EPOCH')
            data = log.window(before)[:after.offset-before.offset]
            rows = [row for row in sf.access_evidence(data,dest) if row[0] == peer]
        except (OSError,sf.Refused,Refused):
            raise LogProbeHold(role,'log-generation') from None
        if rows:
            if rows != [(peer,'127.0.0.1','API_INBOUND','API')]:
                raise LogProbeHold(role,'row-ambiguous')
            return after
        remaining = end-time.monotonic()
        if remaining <= 0:
            raise LogProbeHold(role,'row-missing')
        time.sleep(min(.025,remaining))


def _ppp_profile(config):
    """The installed transparent inlets, and their optional local MAIN handoff."""
    inbounds = config['inbounds']
    prefix = 'relay-l2tp-'
    ppp = {}
    for row in inbounds:
        tag = row['tag']
        if not tag.startswith(prefix):
            continue
        port = row['port']
        per_account = matches(prefix+r'x-[a-f0-9]{24}(?:-no-geo)?',tag)
        need(valid_port(port) and (per_account and 32000<=port<32768 or matches(prefix+r'[a-f0-9]{24}',tag)) and
             tag not in ppp and port not in ppp.values() and
             row['protocol']=='dokodemo-door' and row['listen']=='0.0.0.0' and
             row['settings']=={'network':'tcp,udp','followRedirect':True} and
             row['streamSettings']=={'sockopt':{'tproxy':'tproxy'}},'INSERT_PPP_INGRESS')
        ppp[tag] = port
    need(sum(matches(prefix+r'[a-f0-9]{24}',tag) for tag in ppp)==1,'INSERT_PPP_INGRESS')
    handoff = [row for row in inbounds if row['tag']=='rebuild-relay-ingress']
    need(len(handoff)<=1,'INSERT_PPP_HANDOFF')
    port = None
    if handoff:
        row = handoff[0]
        port = row['port']
        need(valid_port(port) and port not in ppp.values() and row['protocol']=='socks' and
             row['listen']=='127.0.0.1' and [row for row in config['outbounds'] if row['tag']=='rebuild-l2tp-handoff']==[
                 {'tag':'rebuild-l2tp-handoff','protocol':'socks','settings':{'servers':[{'address':'127.0.0.1','port':port}]}}],
             'INSERT_PPP_HANDOFF')
    return {'ingress':ppp,'handoff':port}


def snapshot(role, end, offset=None, login=None, *, wires, phase=None, insert_ppp=False, recovery=False):
    expected = phase_pin(role,phase)
    is_exit = role in EXIT_ROLES
    unit = 'xray-bridge.service' if is_exit else 'xray.service'
    profile = str(RESERVE_MAIN) if role == 'R2' else '/usr/local/etc/'+unit.removesuffix('.service')+'/config.json'
    opening = service(unit,end)
    if recovery and role=='A' and not any(x[:2]==['R1','A'] for x in wires) and opening['ActiveState']=='inactive':
        need(opening['MainPID']=='0' and opening['SubState']=='dead' and service(unit,end)==opening and
             offset in (None,0), 'RECOVERY_GEO_IDLE')
        mark = {'epoch':[0,'0'],'invocation':opening['InvocationID'],'profile':None,'log':None,'offset':0,
                'in':[],'out':[],'owners':{}}
        return mark if offset is None else dict(mark,data='')
    if role == 'R2' and opening['ActiveState'] == 'inactive':
        need(phase is None or phase == 'after-remove', 'RESERVE_XRAY_PHASE')
        project_profile({'inbounds':[],'outbounds':[]},role,wires)
        exe = binary_identity(None,expected) if phase is not None else None
        need(opening['MainPID'] == '0' and service(unit,end) == opening and offset in (None,0), 'IDLE_UNIT')
        mark = {'epoch':[0,'0'],'invocation':opening['InvocationID'],'profile':None,'log':None,'offset':0,
                'in':[],'out':[],'owners':{}}
        if phase is not None:
            mark.update(phase=phase,exe=exe)
        return mark if offset is None else dict(mark,data='')
    pid = int(opening['MainPID']); epoch = proc_epoch(pid)
    need(opening['ActiveState']=='active' and opening['SubState']=='running' and pid > 1 and
         matches(sf.NONCE,opening['InvocationID']) and opening['InvocationID'] != '0'*32, 'RUNNING_UNIT')
    if phase is None:
        binary(pid)
    else:
        exe = binary_identity(pid,expected)
    argv = Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
    need(argv == [XRAY.encode(), b'run', b'-config', profile.encode(), b''], 'SERVING_ARGV')
    raw, meta = readfile(profile, 4*1024*1024); config = decode(raw)
    runtime = r2_runtime(pid,profile,meta,end) if role == 'R2' and phase is not None else None
    need(config['log'].get('access') == LOG and config['log'].get('loglevel') != 'none', 'STOCK_ACCESS_UNAVAILABLE')
    inbound,outbound = project_profile(config,role,recovery_profile_wires(config,role,wires) if recovery else wires)
    if role == 'R2' and phase == 'baseline':
        # Stock relay Setup starts MAIN even though no reserve links exist.
        need(not inbound and not outbound, 'RESERVE_XRAY_PHASE')
    ports = {row[0] for row in inbound}
    ppp = None
    if insert_ppp:
        need(role=='R1' and phase is None,'INSERT_PPP_SCOPE')
        ppp = _ppp_profile(config)
        ppp_ports = set(ppp['ingress'].values()) | ({ppp['handoff']} if ppp['handoff'] is not None else set())
        need(not ppp_ports & (ports | {API}), 'INSERT_PPP_INGRESS')
        ports.update(ppp_ports)
    if not is_exit:
        ports.add(API)
    if role == 'P':
        ports.add(443)
        if login is not None:
            login.check(config)
    if not is_exit and offset is None:
        try:
            bind = listeners(pid,{API})[str(API)]
            need(bind[0]=='127.0.0.1','API_LOOPBACK')
        except (OSError,Refused):
            raise LogProbeHold(role,'api-listener') from None
    owners = listeners(pid, ports)
    log = sf.AccessLog(LOG,pid)
    try:
        logmark = log.mark()
        need(list(logmark.generation[:2]) == epoch, 'LOG_OWNER_EPOCH')
        if offset is not None:
            need(type(offset) is int and 0 <= offset <= logmark.offset, 'LOG_OFFSET')
            data = log.window(sf.LogMark(logmark.generation,offset))
    except (OSError,sf.Refused,Refused):
        raise LogProbeHold(role,'log-generation') from None
    if not is_exit and offset is None:
        logmark = prove_api_log(role,log,logmark,API,end)
        try:
            need(listeners(pid,{API})[str(API)] == owners[str(API)],'API_LOOPBACK_EPOCH')
        except (OSError,Refused):
            raise LogProbeHold(role,'api-listener') from None
    mark = {'epoch':epoch,'invocation':opening['InvocationID'],'profile':digest(raw),'log':list(logmark.generation[2:]),
            'offset':logmark.offset,'in':inbound,'out':outbound,'owners':owners}
    if ppp is not None:
        mark['ppp'] = ppp
    if phase is not None:
        mark.update(phase=phase,exe=exe)
    if runtime is not None:
        mark['r2Runtime'] = runtime
    if offset is not None:
        mark.update(data=b64(data), offset=offset+len(data))
    try:
        need(proc_epoch(pid)==epoch and service(unit,end)==opening and
             _version(os.stat(profile,follow_symlinks=False))==_version(meta), 'SERVING_EPOCH')
        if phase is not None:
            need(binary_identity(pid,expected)==exe and listeners(pid,ports)==owners and
                 log.mark().generation==logmark.generation, 'SERVING_EPOCH')
    except (OSError,Refused):
        raise LogProbeHold(role,'unit-epoch') from None
    if runtime is not None:
        need(r2_runtime(pid,profile,meta,end) == runtime and proc_epoch(pid) == epoch and service(unit,end) == opening,
             'R2_XRAY_ACCOUNT_EPOCH')
    return mark


def timestamp(text):
    need(matches(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z',text), 'CLOCK_FORMAT')
    dt = datetime.fromisoformat(text[:-1]+'+00:00')
    return calendar.timegm(dt.utctimetuple())*10**9 + dt.microsecond*1000


def rpc_info(pid, port, group, rt, end, *, absent=None, expected=None):
    need(listeners(pid,{port})[str(port)][0] == '127.0.0.1', 'API_LOOPBACK')
    exe = binary_identity(pid, sf.XRAY_SHA256 if expected is None else expected)
    with open(f'/proc/{pid}/exe','rb') as f:
        need(list(_version(os.fstat(f.fileno()))) == exe[1:], 'XRAY_LIVE_EXE')
        tag=group['balancerTag'] if group else absent
        result = run([f'/proc/self/fd/{f.fileno()}','api','bi' if tag else 'lso',
                      f'--server=127.0.0.1:{port}','-t=1',*([tag] if tag else [])],
                     end,pass_fds=(f.fileno(),),check=absent is None)
    if absent is not None:
        reply=result.stdout+result.stderr
        need(result.returncode!=0 and re.fullmatch(
            rb'failed to get health information: rpc error: code = Unknown desc = '
            rb"(?:(?:app/router: )?cannot find tag|balancer '"+re.escape(absent.encode('ascii'))+rb"' not found)\n",reply),
            'ROUTING_RPC_PREFLIGHT')
        return None,reply
    need(0 < len(result.stdout) <= 16384, 'API_REPLY')
    return (rt.parse_override(result.stdout,group) if group else decode(result.stdout)), result.stdout


@dataclass(frozen=True, repr=False)
class Login:
    """Exact pre-enrolled named stock VLESS account on P, no session/cookie."""
    uuid: str
    email: str
    tls: sf.Subscriber | None = None

    def check(self, config):
        need(matches(BOOT,self.uuid) and type(self.email) is str and 0 < len(self.email) <= 160, 'SUBSCRIBER_LOGIN')
        row, = (r for r in config['inbounds'] if r.get('tag')=='vless-in')
        flow = 'xtls-rprx-vision' if self.tls is not None else ''
        security = 'tls' if self.tls is not None else 'none'
        clients = [r for r in row['settings']['clients'] if r.get('id')==self.uuid or r.get('email')==self.email]
        need(len(clients)==1 and clients[0].get('id')==self.uuid and clients[0].get('email')==self.email and
             clients[0].get('flow','')==flow and clients[0].get('level',0)==0 and row['protocol']=='vless' and
             row['port']==443 and row['streamSettings'].get('network') in ('tcp','raw') and
             row['streamSettings'].get('security','none')==security and row['settings']['decryption']=='none', 'SUBSCRIBER_PROFILE')
        if self.tls is not None:
            need(self.tls.address==ADDRESSES['P'] and self.tls.port==443 and self.tls.uuid==self.uuid and
                 self.tls.encryption=='none', 'SUBSCRIBER_TLS_PIN')

    def config(self, socks):
        # The TEST baseline selects stock non-TLS VLESS on the private Ethernet.
        # This does not downgrade a TLS inbound: check() requires the exact live
        # profile and the inner end-to-end origin always verifies CA, name and DER.
        need(matches(BOOT,self.uuid) and type(socks) is int and 1024<=socks<=65535,'VLESS_CLIENT_INPUT')
        user={'id':self.uuid,'encryption':'none'}
        stream={'network':'tcp','security':'none'}
        if self.tls is not None:
            need(sf.fixture_host(self.tls.server_name) and isinstance(self.tls.trust_pem,str) and
                 0<len(self.tls.trust_pem)<=32768,'VLESS_TLS_INPUT')
            user['flow']='xtls-rprx-vision'
            stream.update(security='tls',tlsSettings={'serverName':self.tls.server_name,'disableSystemRoot':True,
                'alpn':['h2','http/1.1'],'certificates':[{'usage':'verify','certificate':self.tls.trust_pem.strip().splitlines()}]})
        return {'log':{'loglevel':'warning'},'inbounds':[{'listen':'127.0.0.1','port':socks,'tag':'test-socks',
                 'protocol':'socks','settings':{'auth':'noauth','udp':False}}],
                'outbounds':[{'protocol':'vless','tag':'test-vless','settings':{'vnext':[
                    {'address':ADDRESSES['P'],'port':443,'users':[user]}]},'streamSettings':stream}]}


@contextmanager
def temporary_bytes(path, update, limit=1024*1024):
    old, original = readfile(path,limit)
    need(original.st_uid==0 and original.st_gid==0 and original.st_nlink==1 and
         not original.st_mode & 0o022, 'FIXTURE_PREIMAGE')
    new = update(old)
    def replace(data):
        with tempfile.NamedTemporaryFile(dir=path.parent,prefix='.testb-',delete=False) as f:
            pending = Path(f.name)
            try:
                f.write(data); f.flush(); os.fchmod(f.fileno(),stat.S_IMODE(original.st_mode)); os.fsync(f.fileno())
                os.replace(pending,path)
            finally:
                pending.unlink(missing_ok=True)
    replace(new)
    try:
        verified, installed = readfile(path,limit)
        need(verified==new, 'FIXTURE_WRITE')
        yield
    finally:
        current, final = readfile(path,limit)
        need(current==new and _version(final)==_version(installed), 'FIXTURE_CLEANUP_CAS')
        replace(old)
        need(readfile(path,limit)[0]==old, 'FIXTURE_RESTORE')


def certificates(tmp,end):
    openssl = '/usr/bin/openssl'
    ca = tmp/'ca.pem'; cakey = tmp/'ca.key'
    def cmd(*argv):
        need(run([openssl,*argv],end,check=False).returncode == 0, 'TEST_CERTIFICATE')
    keygen = ('-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-noenc')
    cmd('req','-x509',*keygen,'-days','1','-subj','/CN=TEST B fork isolated only',
        '-addext','basicConstraints=critical,CA:TRUE,pathlen:0','-addext','keyUsage=critical,keyCertSign,cRLSign',
        '-keyout',cakey,'-out',ca)
    result = {}
    for lane,(name,_) in LANES.items():
        cert,key,csr,ext = (tmp/(lane+s) for s in ('.pem','.key','.csr','.ext'))
        ext.write_text('basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:'+name+'\n')
        cmd('req',*keygen,'-subj','/CN='+name,'-keyout',key,'-out',csr)
        cmd('x509','-req','-in',csr,'-CA',ca,'-CAkey',cakey,'-set_serial','0x'+uuid4().hex,
            '-days','1','-extfile',ext,'-out',cert)
        cmd('verify','-no-CApath','-no-CAstore','-CAfile',ca,'-verify_hostname',name,cert)
        result[lane] = [cert.read_text(),key.read_text()]
    return ca.read_text(), result


def probe_environment():
    # Controller targets use the name itself: a literal would bypass the
    # stock domain-only Geo rule. End-user downloads use separate TCP ports.
    return {'C3_REBUILD_SIMPLE_FORK_PROBES': encode({k:{'host':v[0]} for k,v in LANES.items()}).decode().strip()}


def local_origin(address,port):
    sock = socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        sock.bind((address,port)); sock.listen(8)
        return sock
    except BaseException:
        sock.close()
        raise


def probe_response(conn, context, name, allowed):
    """Separate controller HTTPS listener: wrong exit gets a verified 421, never 200."""
    end = time.monotonic()+.8
    try:
        with conn:
            conn.settimeout(left(end))
            with context.wrap_socket(conn,server_side=True) as tls:
                request = f'GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n'.encode('ascii')
                if sf._read(tls,len(request),end)==request:
                    sf._send(tls,b'HTTP/1.1 '+(b'200 OK' if allowed else b'421 Misdirected Request')+
                             b'\r\nContent-Length: 0\r\nConnection: close\r\n\r\n',end)
    except (OSError, sf.Refused, Refused):
        pass  # failed/foreign health traffic is never returned as a receipt


class Origins:
    def __init__(self,role,files,stack):
        self.role,self.files,self.stack = role,files,stack
        self.stop,self.armed = threading.Event(),None
        self.pool = stack.enter_context(cf.ThreadPoolExecutor(max_workers=6))
        for lane,(name,address) in LANES.items():
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(*files[lane])
            ctx.set_servername_callback(lambda _s,sni,_ctx,n=name: None if sni==n else ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME)
            server = stack.enter_context(local_origin(address,443))
            server.settimeout(.10)
            self.pool.submit(self._probe,server,ctx,name,(role=='A')==(lane=='geo'))
        stack.callback(self.stop.set)

    def _probe(self, server, ctx, name, allowed):
        while not self.stop.is_set():
            try:
                conn,_ = server.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            # Each fixed target has its own worker; the grouped probes are independent.
            probe_response(conn,ctx,name,allowed)

    def arm(self,lane,port,nonce,pid,end,*,negative=False):
        need(self.armed is None and lane in LANES and matches(sf.NONCE,nonce) and
             type(pid) is int and (pid>1 or negative and pid==0 and self.role=='A'), 'ORIGIN_ARM')
        name,address = LANES[lane]; cert,key = self.files[lane]
        # The isolated exit doesn't import the panel's scenario runner.
        target = SimpleNamespace(host=name, tls_sha256=digest(ssl.PEM_cert_to_DER_cert(cert.read_text())))
        dest = Destination(target,address,port)
        listener = local_origin(address,port)
        cancel = threading.Event()
        observed = {'accepted':False,'nonceSeen':False}
        def receive():
            with listener:
                while True:
                    closing = cancel.is_set()
                    if select.select([listener],[],[],0 if closing else min(.025,left(end)))[0]:
                        if negative:
                            connection,_ = listener.accept()
                            connection.close()
                            observed['accepted'] = True
                            raise Refused('SIMPLE_FORK_TRAFFIC_RECOVERY_INACTIVE_ORIGIN')
                        return sf.receive(listener,dest,nonce,cert,key,{self.role:pid},end,observation=observed)
                    if closing:
                        break
            return None
        self.armed = (nonce,cancel,self.pool.submit(receive),observed)
        return {'ready':nonce,'pid':pid,'target':[address,port]}

    def finish(self,nonce,end):
        armed = self.armed
        if armed is None or armed[0]!=nonce:
            raise Refused('SIMPLE_FORK_TRAFFIC_ORIGIN_JOIN')
        _,cancel,worker,observed = armed
        cancel.set()
        # Leave a small slice for the bounded RPC to return a worker timeout.
        try:
            row = worker.result(timeout=max(0,left(end)-.05))
        except (OSError,RuntimeError,ValueError,sp.SubprocessError) as exc:
            return {**observed,'receipt':None,'error':sf.error_receipt(exc,refusal=(Refused,sf.Refused))}
        finally:
            if worker.done():
                self.armed = None
        return {**observed,'receipt':asdict(row) if row is not None else None,'error':None}

    def cancel(self):
        if self.armed is not None:
            self.armed[1].set()


@contextmanager
def exit_fixture(role,materials,end):
    need(role in EXIT_ROLES and materials.keys()==LANES.keys(), 'EXIT_FIXTURE')
    with ExitStack() as stack:
        temp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='fork-origins-',dir=RUN)))
        def hosts(old):
            need(not any(name.encode() in old for name,_ in LANES.values()), 'HOSTS_PREEXIST')
            return old.rstrip(b'\n')+b'\n'+b''.join(f'{a} {n}\n'.encode() for n,a in LANES.values())
        def nss(old):
            need(len(re.findall(rb'^hosts:.*$',old,re.M))==1, 'NSS_HOSTS')
            return re.sub(rb'^hosts:.*$',b'hosts: files',old,flags=re.M)
        stack.enter_context(temporary_bytes(Path('/etc/hosts'),hosts))
        stack.enter_context(temporary_bytes(Path('/etc/nsswitch.conf'),nss))
        files = {}
        for lane,(name,address) in LANES.items():
            cert,key = materials[lane]
            need(matches(PEM,cert) and matches(KEY,key) and max(map(len,(cert,key)))<=8192, 'CERT_INPUT')
            crt,keyfile = temp/(lane+'.pem'),temp/(lane+'.key')
            for file,body in ((crt,cert),(keyfile,key)):
                with os.fdopen(os.open(file,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'w') as f:
                    f.write(body)
            files[lane] = (crt,keyfile)
            ip = '/usr/sbin/ip'
            run([ip,'addr','add',address+'/32','dev','lo'],end)
            stack.callback(lambda a=address: run([ip,'addr','del',a+'/32','dev','lo'],time.monotonic()+scaled(2)))
            route, = decode(run([ip,'-4','-j','route','get',address],end).stdout)
            need(route.get('type')=='local' and route['dev']=='lo' and route['dst']==address, 'ORIGIN_ROUTE')
            host = run(['/usr/bin/getent','ahostsv4',name],end).stdout.splitlines()
            need(host and all(line.split()[0].decode()==address for line in host), 'ORIGIN_FILES_ONLY')
        origin = Origins(role,files,stack)
        stack.callback(origin.cancel)
        yield origin


# The SSH string is independent of role, nonce, material and operation. Static
# local, seed-pinned Python bytes are packed once; no supplied code/path/command
# appears in the typed protocol thereafter.
_BOOTSTRAP = """import base64,json,sys,types
line=sys.stdin.buffer.readline(400*1024+1)
assert len(line)<=400*1024 and line.endswith(b'\\n')
frame=json.loads(line)
for name in ('subscriber_flow','vm_fork_traffic'):
    mod=types.ModuleType(name)
    sys.modules[name]=mod
    exec(compile(base64.b64decode(frame.pop(name),validate=True),name,'exec'),mod.__dict__)
mod.remote(frame)
"""


def ssh_command(role):
    need(role in REMOTE, 'SSH_ROLE')
    from vm_guest import ssh_argv
    return [*ssh_argv(role), 'exec '+shlex.join(['/usr/bin/env',f'TCG_SLOWDOWN={scaled(1)}','/usr/bin/python3','-IBu','-c',embed(_BOOTSTRAP.encode()).decode()])]


def emit(row):
    data = encode(row)
    need(len(data)<=MAX_FRAME, 'FRAME_LIMIT')
    sys.stdout.buffer.write(data); sys.stdout.buffer.flush()


def remote(frame):
    """Fixed finite guest worker. stdin EOF and lease both dispose the origins."""
    os.umask(0o077)
    row,lease,nonce,materials = (frame[k] for k in ('boot','lease','nonce','materials'))
    role = row['role']
    fields = {'boot','lease','nonce','materials'}
    managed = frame.get('managed_updates',False)
    insert = frame.get('exercise') == 'five-insert'
    recovery = frame.get('exercise') == 'five-recovery'
    need(set(frame) in (fields, fields | {'managed_updates'}, fields | {'exercise'}) and
         ('exercise' not in frame or insert or recovery) and type(managed) is bool and role in REMOTE and
         type(lease) is int and 1<=lease<=scaled(800) and matches(sf.NONCE,nonce), 'REMOTE_FRAME')
    def stop(*_):
        raise Refused('SIMPLE_FORK_TRAFFIC_GUEST_LEASE')
    signal.signal(signal.SIGALRM,stop); signal.alarm(lease+scaled(2))
    lease_end = time.monotonic()+lease
    try:
        with ExitStack() as stack:
            guest(row, min(lease_end,time.monotonic()+scaled(15)))
            origin = (stack.enter_context(exit_fixture(role,materials,min(lease_end,time.monotonic()+scaled(15))))
                      if role in EXIT_ROLES else None)
            emit({'ready':nonce,'role':role,'boot':row['boot'],'dmi':row['dmi']})
            opening = tproxy = reserve_main = opening_phase = l2tp_tag = None
            reserve_phase = 'before'
            while True:
                data = sys.stdin.buffer.readline(4097)
                if not data:
                    break
                need(len(data)<=4096 and data.endswith(b'\n'), 'REMOTE_WIRE')
                request = decode(data); op = request.get('op')
                if request == {'op':'close'}:
                    break
                millis = request.get('ms')
                need(type(millis) is int and 1<=millis<=scaled(20000),'REMOTE_DEADLINE')
                end = min(lease_end,time.monotonic()+millis/1000)
                if 'tproxy' in request:
                    # This authenticated boot-bound pipe was opened before
                    # Install. Arm once, with the initial R1 observation only.
                    need(role == 'R1' and (op == 'mark' or insert and op == 'insert-inventory') and
                         opening is None and tproxy is None and
                         request.keys() == {'op','ms','wires','tproxy'} | ({'phase'} if managed else set()) |
                         ({'l2tpTag'} if insert and op=='insert-inventory' else set()), 'TPROXY_WIRE')
                    tproxy = TproxyPolicy.from_wire(request.pop('tproxy'))
                    if insert and op=='insert-inventory':
                        l2tp_tag = request.pop('l2tpTag')
                        need(matches(r'relay-l2tp-[a-f0-9]{24}',l2tp_tag),'INSERT_L2TP_TAG')
                guest(row,end,tproxy=tproxy)
                if insert and op == 'insert-inventory' and request.keys()=={'op','ms','wires'}:
                    need(role!='R1' or l2tp_tag is not None,'INSERT_L2TP_TAG')
                    result = insert_inventory(role, request['wires'], end, l2tp_tag=l2tp_tag)
                    guest(row,end,tproxy=tproxy)
                elif managed and role == 'R2' and opening is None and op == 'agent-store' and request.keys() == {'op','ms'}:
                    result = {'state': managed_agent_store(role)}
                    guest(row,end)
                elif role in ('R1','R2') and op == 'reserve-profile' and request.keys() == {'op','ms','stage'}:
                    stage = request['stage']
                    need(reserve_phase == stage and stage in ('before','after'),
                         'RESERVE_PROFILE_SEQUENCE')
                    if role == 'R1':
                        need(opening is not None and tproxy is not None, 'RESERVE_PROFILE_SEQUENCE')
                        result = primary_preparation_sample(row, end)
                    else:
                        profile, result = reserve_profile_sample(row, stage, end, reserve_main)
                        reserve_main = profile if stage == 'before' else None
                    reserve_phase = 'after' if stage == 'before' else 'done'
                elif op == 'mark' and request.keys()==({'op','ms','wires'} | ({'phase'} if managed else set()) |
                                                        ({'ppp'} if 'ppp' in request else set())):
                    if 'ppp' in request:
                        need((insert or recovery) and role=='R1' and tproxy is not None and request['ppp'] is True,
                             'INSERT_PPP_SCOPE')
                    phase = request.get('phase')
                    if managed:
                        need(type(phase) is str and (phase == opening_phase or phase in MANAGED_NEXT[opening_phase]),
                             'XRAY_PHASE')
                    opening_wires = request['wires']
                    if recovery:
                        need(recovery_wires(opening_wires), 'RECOVERY_WIRES')
                    opts = {'phase':phase} if managed else {}
                    if recovery:
                        opts['recovery'] = True
                    if 'ppp' in request:
                        opts['insert_ppp'] = True
                    opening = snapshot(role,end,wires=opening_wires,**opts); result = opening
                    opening_phase = phase
                elif op == 'window' and request.keys()=={'op','ms'} and opening is not None:
                    opts = {'phase':opening_phase} if managed else {}
                    if recovery:
                        opts['recovery'] = True
                    if 'ppp' in opening:
                        opts['insert_ppp'] = True
                    result = snapshot(role,end,opening['offset'],wires=opening_wires,**opts)
                elif op == 'arm' and origin is not None and request.keys()=={'op','ms','lane','port','nonce'}:
                    idle = recovery and role=='A' and opening is not None and opening['epoch']==[0,'0']
                    if idle:
                        need(snapshot(role,end,wires=opening_wires,recovery=True)==opening, 'RECOVERY_GEO_IDLE')
                    elif opening is None or proc_epoch(opening['epoch'][0])!=opening['epoch']:
                        raise Refused('SIMPLE_FORK_TRAFFIC_ORIGIN_BRIDGE_EPOCH')
                    args=(request['lane'],request['port'],request['nonce'],opening['epoch'][0],end)
                    result = origin.arm(*args,negative=True) if idle else origin.arm(*args)
                elif op == 'finish' and origin is not None and request.keys()=={'op','ms','nonce'}:
                    result = origin.finish(request['nonce'],end)
                else:
                    need(False,'REMOTE_OPCODE')
                emit({'result':result})
        emit({'closed':nonce})
    except Exception as exc:
        emit(refusal_frame(exc))
        raise SystemExit(1) from None
    finally:
        signal.alarm(0)


class Wire:
    def __init__(self,role,gate):
        self.role,self.gate,self.buf=role,gate,bytearray()
        self.child=sp.Popen(ssh_command(role),stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.DEVNULL,env=ENV)
        assert self.child.stdin is not None and self.child.stdout is not None
        self.input,self.output=self.child.stdin,self.child.stdout
        self.closed=False
        os.set_blocking(self.input.fileno(),False)

    def _wait(self,fd,end,write,gate):
        while True:
            if gate:
                self.gate()
            read,wrote,_=select.select([] if write else [fd],[fd] if write else [],[],min(left(end),.20))
            if read or wrote:
                return

    def send(self,obj,end,gate=True):
        data=memoryview(encode(obj)); fd=self.input.fileno()
        need(len(data)<=MAX_FRAME,'FRAME_LIMIT')
        while data:
            self._wait(fd,end,True,gate)
            data=data[os.write(fd,data):]

    def receive(self,end,gate=True):
        fd=self.output.fileno()
        while b'\n' not in self.buf:
            self._wait(fd,end,False,gate)
            data=os.read(fd,min(65536,MAX_FRAME+1-len(self.buf)))
            need(data,'SSH_EOF'); self.buf.extend(data)
            need(len(self.buf)<=MAX_FRAME,'FRAME_LIMIT')
        line, _, rest = self.buf.partition(b'\n');self.buf=rest
        result=decode(line)
        if type(result) is dict and result.get('refused') == PRIVATE_ROUTE:
            detail = result.get('privateRoute')
            need(result.keys() == {'refused','privateRoute'} and valid_private_route(detail) and
                 detail['role'] == self.role,'PRIVATE_ROUTE_FRAME')
            raise PrivateRouteHold(detail)
        if type(result) is dict and result.get('refused') == LOG_PROBE:
            detail = result.get('logProbe')
            need(result.keys() == {'refused','logProbe'} and valid_log_probe(detail) and
                 detail['role'] == self.role,'LOG_PROBE_FRAME')
            raise LogProbeHold(**detail)
        if type(result) is dict and result.get('refused') == REVERSE_INBOUND:
            detail = result.get('reverseInbound')
            need(result.keys() == {'refused','reverseInbound'} and valid_reverse_inbound(detail) and
                 detail['role'] == self.role,'REVERSE_INBOUND_FRAME')
            raise ReverseInboundHold(detail)
        if type(result) is dict and result.get('refused') == NO_DIRECT_CONFIG:
            detail = result.get('noDirectConfig')
            need(self.role=='R1' and result.keys()=={'refused','noDirectConfig'} and
                 valid_no_direct_config(detail),'INSERT_NO_DIRECT_B_FRAME')
            raise NoDirectConfigHold(detail)
        if type(result) is dict and result.keys()=={'refused'} and matches(r'SIMPLE_FORK_TRAFFIC_[A-Z_]{1,38}',result['refused']):
            raise Refused(result['refused'])
        return result

    def close(self,nonce):
        if self.closed:
            return
        self.closed=True
        try:
            end=time.monotonic()+scaled(4)
            self.send({'op':'close'},end,False)
            need(self.receive(end,False)=={'closed':nonce} and not self.buf,'SSH_CLEANUP_ACK')
            need(self.child.wait(timeout=left(end))==0,'SSH_CLEANUP_WAIT')
        finally:
            self.input.close(); self.output.close()
            try:
                self.child.wait(timeout=scaled(.6))
            except sp.TimeoutExpired:
                self.child.kill(); self.child.wait(timeout=scaled(1))


# Join the physical carrier from independently read serving dialer endpoint to
# the listener config/tag AND the actual owner of that listener's socket.
def edge(marks,dialer,listener):
    want=ADDRESSES[listener]
    dial=[(port,tag) for addr,port,tag in marks[dialer]['out'] if addr==want]
    need(len(dial)<=1,'CARRIER_DIALER')
    if not dial:
        return None
    port,ingress=dial[0]
    hit=[(egress,bind) for p,egress,bind in marks[listener]['in'] if p==port]
    need(len(hit)==1 and hit[0][0].split('-')[-1]==ingress.split('-')[-1] and
         hit[0][1] in ('0.0.0.0',want) and marks[listener]['owners'][str(port)][0] in ('0.0.0.0','::',want),
         'CARRIER_LISTENER')
    return port, hit[0][0], ingress


def link_id_ok(leg,expected_port,link_id):
    return leg is not None and leg==(expected_port,'rebuild-rp-egress-'+link_id[-8:],'rebuild-rp-ingress-'+link_id[-8:])


def attributed(marks,access,accepted,*,exercise=None):
    need(exercise in (None,'five-insert'), 'FLOW_EXERCISE')
    if exercise == 'five-insert':
        return _insert_attributed(marks,access,accepted)
    need(set(access)==set(sf.ROLES) and all(len(v)<=1 for v in access.values()) and
         sum(bool(access[k]) for k in ('R1','R2'))<=1 and sum(bool(access[k]) for k in EXIT_ROLES)<=1 and
         accepted.gateway in EXIT_ROLES and accepted.pid==marks[accepted.gateway]['epoch'][0], 'FLOW_AMBIGUOUS')
    if not access['P']:
        return None
    peer,_,tag,p_out=access['P'][0]
    relays=[]
    for role in ('R1','R2'):
        leg=edge(marks,role,'P')
        if leg and leg[1]==p_out:
            relays.append((role,leg[2]))
    need(tag=='vless-in' and len(relays)==1,'SUBSCRIBER_ROUTE')
    relay,r_in=relays[0]; exit_role=accepted.gateway
    need(not access['R2' if relay=='R1' else 'R1'] and not access['B' if exit_role=='A' else 'A'], 'UNEXPECTED_ROLE')
    second=edge(marks,exit_role,relay)
    need(second,'CARRIER_EXIT')
    for role,tags in ((relay,(r_in,second[1])),(exit_role,(second[2],'freedom'))):
        if access[role]:
            need(access[role][0][0]==peer and access[role][0][2:]==tags,'FLOW_TAG_PEER')
    return ('P',relay,exit_role) if access[relay] and access[exit_role] else None


def _insert_attributed(marks,access,accepted):
    # Nothing else is admitted for this exercise, including the reserve path.
    need(set(access)==set(sf.ROLES) and all(len(v)<=1 for v in access.values()) and
         accepted.gateway in EXIT_ROLES and accepted.pid==marks[accepted.gateway]['epoch'][0], 'FLOW_AMBIGUOUS')
    candidates = (('P','R1','A'),) if accepted.gateway=='A' else (('P','R1','B'),('P','R1','R2','B'))
    matched = []
    for path in candidates:
        pairs = list(zip(path,path[1:]))
        legs = [edge(marks,b,a) for a,b in pairs]
        if not all(leg and leg[0]==INSERT_PORTS[pair] for pair,leg in zip(pairs,legs)) or any(
                rows for role,rows in access.items() if role not in path):
            continue
        ins = ['vless-in',*(leg[2] for leg in legs)]
        outs = [*(leg[1] for leg in legs),'freedom']
        if all(not access[r] or access[r][0][2:]==(i,o) for r,i,o in zip(path,ins,outs)):
            matched.append(path)
    peers = {row[0][0] for row in access.values() if row}
    need(bool(matched) and len(peers)<=1,'FLOW_TAG_PEER')
    return next((p for p in matched if all(access[r] for r in p)),None)


def _insert_ppp_attributed(marks,access,source,address,node):
    ppp = marks['R1'].get('ppp')
    need(matches(r'[a-f0-9]{24}',node) and ppp and 'relay-l2tp-'+node in ppp['ingress'] and
         not access['P'] and not access['A'] and len(access['R1'])<=2 and
         all(len(access[r])<=1 for r in ('R2','B')), 'INSERT_PPP_LOG_SCOPE')
    rows = access['R1']
    entries = [row for row in rows if row[2]!='rebuild-relay-ingress']
    handoff = [row for row in rows if row[2]=='rebuild-relay-ingress']
    need(len(entries)<=1 and len(handoff)<=1,'INSERT_PPP_LOG_SCOPE')
    if not entries:
        return None
    first, = entries
    need(first[:2]==(source,address) and first[2] in ppp['ingress'], 'INSERT_PPP_LOG_SOURCE')
    if first[3]=='rebuild-l2tp-handoff':
        need(ppp['handoff'] is not None,'INSERT_PPP_HANDOFF')
        if not handoff:
            return None
        carrier, = handoff
        need(carrier[0][0]=='127.0.0.1','INSERT_PPP_HANDOFF')
    else:
        need(not handoff,'INSERT_PPP_HANDOFF')
        carrier = first
    matched = []
    for path in (('R1','B'),('R1','R2','B')):
        pairs = list(zip(path,path[1:]))
        legs = [edge(marks,b,a) for a,b in pairs]
        if (not all(leg and leg[0]==INSERT_PORTS[pair] for pair,leg in zip(pairs,legs)) or
                carrier[3]!=legs[0][1] or 'R2' not in path and access['R2']):
            continue
        if all(not access[r] or (access[r][0][0],*access[r][0][2:])==(carrier[0],i,o)
               for r,i,o in zip(path[1:],(leg[2] for leg in legs),[*(leg[1] for leg in legs[1:]),'freedom'])):
            matched.append(path)
    need(len(matched)==1,'INSERT_PPP_CARRIER')
    path, = matched
    return path if all(access[r] for r in path[1:]) else None


def valid_reserve_probes(probes):
    return (type(probes) is dict and probes.keys() == {'geo','default'} and
            all(type(row) is dict and row.keys() == {'error','elapsedMs'} and
                row['error'] in (None,'timeout','connect','TLS','HTTP') and
                type(row['elapsedMs']) is int and 0 <= row['elapsedMs'] <= 60_000
                for row in probes.values()))


def check_route(proof):
    from vm_guest import SHA, literal, need as require
    require(literal(SHA, proof['nativeRpcSha256']), 'PANEL_ACTIVATION_NATIVE_RPC_PIN')
    probes = proof['reserveProbes']
    require(probes is None or valid_reserve_probes(probes), 'PANEL_ACTIVATION_PROBE_DIAGNOSTIC')


def reserve_probe_diagnostic(group_id, at, config_sha, controller, end):
    prefix = f'testb-reserve-probes {group_id} {at} {config_sha} '
    cutoff = min(end, time.monotonic()+.18*scaled(1))
    try:
        out = run(['/usr/bin/journalctl','-b','--no-pager','--quiet','-o','cat','-n','2',
                   '--grep=^'+re.escape(prefix),'_SYSTEMD_UNIT=c3-path-controller.service',
                   '_SYSTEMD_INVOCATION_ID='+controller['InvocationID'],'_PID='+controller['MainPID']], cutoff).stdout
        if 0 < len(out) <= 512 and out.startswith(prefix.encode()) and out.count(b'\n') == 1:
            row = decode(out[len(prefix):])
            if valid_reserve_probes(row):
                return row
    except (OSError, ValueError, Refused, sp.SubprocessError):
        pass
    # Missing/late diagnostics must not replace the original recovery HOLD.
    return None


def route_read(rt, group_id,dwell,primary_tag,end,*,managed_portal=None):
    portal=service('xray.service',end); pid=int(portal['MainPID']); ep=proc_epoch(pid)
    controller=service('c3-path-controller.service',end); ctrl=int(controller['MainPID']); cp=proc_epoch(ctrl)
    need(all(x['ActiveState']=='active' and x['SubState']=='running' and matches(sf.NONCE,x['InvocationID'])
             for x in (portal,controller)), 'CONTROLLER_UNIT')
    need(Path(f'/proc/{ctrl}/cmdline').read_bytes().split(b'\0')==
         [b'/usr/bin/python3',b'-I',b'-B',b'-S',os.fsencode(CONTROL_PROGRAM),b'run',b''] and
         os.path.samefile(f'/proc/{ctrl}/exe','/usr/bin/python3'), 'CONTROLLER_ARGV')
    program, pm=readfile(CONTROL_PROGRAM,65536)
    raw, cm=readfile(CONTROL_CONFIG,65536)
    need(digest(program)==rt.testb_runtime_sha and all(x.st_uid==0 and not x.st_mode&0o022 for x in (pm,cm)), 'CONTROLLER_PIN')
    config=rt.config_for(rt.decode(raw)); group,=config['groups']; paths=group['paths']
    need(config['apiPort']==API and group['groupId']==group_id and group['returnDelaySec']==dwell and
         group['balancerTag']=='rebuild-simple-fork-'+group_id and group['probeHosts']==[v[0] for v in LANES.values()] and
         [p['pathId'] for p in paths]==['primary','reserve'] and all(p['family']==4 for p in paths) and
         paths[0]['tag']==primary_tag, 'CONTROLLER_SCOPE')
    probe_ports=rt.group_probe_ports(group)
    expected_pin = None
    if managed_portal is not None:
        expected_pin = phase_pin('P',managed_portal['phase'])
        check_managed_portal(pid,ep,portal,managed_portal,expected_pin)
    bindings=listeners(pid,{API,*probe_ports})
    need(all(host=='127.0.0.1' for host,_ in bindings.values()),'PROBE_OWNER')
    expected=[[bindings[str(API)][1],bindings[str(port)][1]] for port in probe_ports]
    override,reply=rpc_info(pid,API,group,rt,end,**({'expected':expected_pin} if expected_pin else {}))
    state, sm=readfile(CONTROL_STATUS,65536)
    uid=os.stat(f'/proc/{ctrl}').st_uid
    need(61184<=uid<=65519 and sm.st_uid==uid and stat.S_IMODE(sm.st_mode)==0o600 and sm.st_nlink==1,'STATUS_OWNER')
    state=rt.decode(state)
    need(set(state)=={'version','invocation','configSha256','groups'} and state['version']==1 and
         state['invocation']==controller['InvocationID'] and state['configSha256']==digest(raw) and
         set(state['groups'])=={group_id},'CONTROLLER_GENERATION')
    sample=state['groups'][group_id]; status=sample['status']
    need(sample.keys()=={'status','bindings'} and sample['bindings']==expected and
         status.keys()=={'activeFamily','activePathId','lastSwitchAt','observedAt','paths','controller'} and
         status['controller']=='running' and type(status['paths']) is list and len(status['paths'])==2 and
         all(p.keys()=={'family','pathId','ok'} and p['family']==4 and p['pathId']==g['pathId'] and
             type(p['ok']) is bool for p,g in zip(status['paths'],paths)), 'STATUS_SAMPLE')
    active=status['activePathId']
    need(active in (None,'primary','reserve') and status['activeFamily']==(4 if active else None), 'STATUS_PATH')
    need(override==next((p['tag'] for p in paths if p['pathId']==active),None),'OVERRIDE_RACE')
    observed,switched=map(timestamp,(status['observedAt'],status['lastSwitchAt']))
    need(0<=time.time_ns()-observed<=5*10**9 and 0<switched<=observed and
         service('xray.service',end)==portal and service('c3-path-controller.service',end)==controller and
         proc_epoch(pid)==ep and proc_epoch(ctrl)==cp and listeners(pid,{API,*probe_ports})==bindings and
         _version(CONTROL_CONFIG.stat())==_version(cm) and _version(CONTROL_PROGRAM.stat())==_version(pm), 'SELECTOR_EPOCH')
    if managed_portal is not None:
        check_managed_portal(pid,ep,portal,managed_portal,expected_pin)
    generation = {'portal':[ep,portal['InvocationID']], 'controller':[cp,controller['InvocationID']],
                  'configSha256':digest(raw),'listeners':bindings,'runtimeSha256':rt.testb_runtime_sha,
                  'stockRuntimeSha256':CONTROLLER_PIN}
    probes = None if status['paths'][1]['ok'] else reserve_probe_diagnostic(
        group_id,status['observedAt'],generation['configSha256'],controller,end)
    return generation,status,reply.decode('ascii'),observed,switched,probes


def check_managed_portal(pid,epoch,unit,mark,pin):
    need(epoch==mark['epoch'] and unit['InvocationID']==mark['invocation'] and
         binary_identity(pid,pin)==mark['exe'] and
         listeners(pid,{int(p) for p in mark['owners']})==mark['owners'], 'MANAGED_PORTAL_EPOCH')


def same_mark(before, after):
    return (all(after[k] == before[k] for k in ('epoch','invocation','exe','owners','profile','log','in','out')) and
            after.get('r2Runtime') == before.get('r2Runtime') and
            after['offset'] >= before['offset'])


def fresh_mark(before, after, *, binary_update, rollback=False):
    old_pid, old_start = before['epoch']
    pid, start = after['epoch']
    old_ports, ports = before['owners'], after['owners']
    need(pid > 1 and pid != old_pid and int(start) > int(old_start) and
         after['invocation'] != before['invocation'] and
         not {row[1] for row in old_ports.values()} & {row[1] for row in ports.values()} and
         (after['log'] != before['log'] or after['offset'] >= before['offset']), 'MANAGED_FRESH_EPOCH')
    if binary_update:
        old_exe, exe = before['exe'], after['exe']
        replaced = exe[1:3] != old_exe[1:3]
        # The original process is gone before the host allocates its restore
        # file. ext4 may recycle its inode; the old pin and a fresh ctime
        # distinguish that file generation, with the process checks above.
        if rollback:
            need(exe[0] == old_exe[0], 'MANAGED_UPDATE_EXE')
            replaced |= exe[3:5] == old_exe[3:5] and exe[5] > old_exe[5]
        need(replaced, 'MANAGED_UPDATE_EXE')
        need(old_ports and {p:r[0] for p,r in old_ports.items()} == {p:r[0] for p,r in ports.items()},
             'MANAGED_UPDATE_LISTENERS')
        need(all(after[k]==before[k] for k in ('profile','in','out')), 'MANAGED_UPDATE_PROFILE')
        need(after.get('r2Runtime') == before.get('r2Runtime'), 'MANAGED_UPDATE_ACCOUNT')
    else:
        need(after['exe']==before['exe'], 'MANAGED_ADD_EXE')


def load_controller(source):
    from vm_panel import controller_trace_source
    need(type(source) is bytes and digest(source)==CONTROLLER_PIN,'CONTROLLER_SOURCE')
    mod=ModuleType('stock_path_controller')
    exec(compile(source,'stock_path_controller','exec'),mod.__dict__)
    mod.testb_runtime_sha = digest(controller_trace_source(source))
    return mod


class Witness:
    def __init__(self,fixture,baseline,login,*,tproxy,wires,read_wires):
        self.f,self.baseline,self.login=fixture,baseline,login
        self.tproxy=tproxy
        self.managed_updates=getattr(fixture,'managed_updates',False)
        self.managed_phase='baseline' if self.managed_updates else None
        self._managed_epoch=self._managed_ticket=None
        self._managed_failed=self._managed_rolled_back=False
        self.wires,self.read_wires,self.wire_phase=wires,read_wires,'baseline'
        self.spent=set(); self.next=sf.ORIGIN_PORTS.start; self.enrolled=False

    def _batch(self,roles,op,end,*,ppp=False,**fields):
        request=dict(op=op,ms=min(scaled(20000),max(1,int(left(end)*1000))),**fields)
        for role in roles:
            wire_request = (dict(request,tproxy=asdict(self.tproxy)) if role=='R1' and op=='mark'
                            and not self.enrolled and self.tproxy is not None else request)
            if ppp and role=='R1' and op=='mark':
                wire_request = dict(wire_request,ppp=True)
            self.f.wires[role].send(wire_request,end)
        result={}
        for role in roles:
            row=self.f.wires[role].receive(end)
            need(type(row) is dict and row.keys()=={'result'}, 'SSH_RESULT')
            result[role]=row['result']
        return result

    def _exchange_origins(self,op,end,validate,*,salvage=False,**fields):
        """Send both requests before joining; a broken exit cannot erase the other ACK."""
        result = {}
        for role in EXIT_ROLES:
            try:
                ms = min(scaled(20000),max(1,int(left(end)*1000)))
                self.f.wires[role].send(dict(op=op,ms=ms,**fields),end)
            except Exception as exc:
                result[role] = (None,sf.error_receipt(exc,refusal=(Refused,sf.Refused)))
        pending = [r for r in EXIT_ROLES if r not in result]
        for i,role in enumerate(pending):
            try:
                # In the diagnostic window reserve time for B even if A
                # stops replying. The normal path keeps its original cutoff.
                now = time.monotonic()
                allotment = max(0,(end-now)/(len(pending)-i))
                reply = self.f.wires[role].receive(now+allotment if salvage else end)
                need(type(reply) is dict and reply.keys() == {'result'},'SSH_RESULT')
                result[role] = (validate(role,reply['result']),None)
            except Exception as exc:
                result[role] = (None,sf.error_receipt(exc,refusal=(Refused,sf.Refused)))
        return result

    def _read_marks(self,end,opening=None,*,phase=None,ppp=False):
        # Read native generations for all roles; P is the actual panel worker,
        # not an SSH proxy on the host. Only an admitted inactive R2 has an empty window.
        self.f.gate(); guest(self.f.rows['P'],end)
        opts={}
        if self.managed_updates:
            opts={'phase':(phase or self.managed_phase) if opening is None else opening['P']['phase']}
        row=snapshot('P',end,None if opening is None else opening['P']['offset'],self.login,wires=self.wires,**opts)
        return {'P':row,**(self._batch(REMOTE,'mark',end,wires=self.wires,ppp=ppp,**opts) if opening is None else
                          self._batch(REMOTE,'window',end))}

    def _destination(self,lane,target):
        endpoint=Destination(target,LANES[lane][1],self.next)
        self.next+=1
        return endpoint

    def _verified_marks(self,end,*,phase=None,check=None,probe=True):
        # Bridge units have no loopback API. Verify them by visiting both
        # dedicated exit lanes with the existing, pinned subscriber transport.
        need(not self._managed_failed, 'MANAGED_OBSERVATION_CLOSED')
        need(type(probe) is bool and (probe or self.managed_updates), 'MANAGED_PROBE_INPUT')
        opts = {'phase':phase} if phase is not None else {}
        opening=self._read_marks(end,**opts)
        if self.managed_updates:
            need(opening.keys()==set(sf.ROLES) and all(row['phase']==(phase or self.managed_phase) and
                 row['exe'][0]==phase_pin(r,row['phase']) for r,row in opening.items()), 'MANAGED_PHASE_MARK')
            r2 = opening['R2']
            need((r2['epoch'][0] > 1 and valid_r2_runtime(r2.get('r2Runtime'))) or
                 (r2['phase'] == 'after-remove' and r2['epoch'] == [0,'0'] and 'r2Runtime' not in r2), 'MANAGED_R2_RUNTIME')
            if check is not None:
                check(opening)
            elif self._managed_epoch is not None:
                need(all(same_mark(self._managed_epoch[r],opening[r]) for r in sf.ROLES), 'MANAGED_EPOCH_DRIFT')
        if not probe:
            # The post-Add update book opens a new native log interval but must
            # not send subscriber traffic before the stock reserve Preview.
            return opening,opening
        draft=opening
        for role,lane in zip(EXIT_ROLES,LANES):
            endpoint=self._destination(lane,self.f.targets[lane])
            proof=self._observe_subscriber(lane,draft,endpoint,uuid4().hex,end,role,opening=opening)
            draft={r:{k:v for k,v in row.items() if k!='data'} for r,row in proof['windows'].items()}
        return draft,opening

    def _change_wires(self, phase, end, *, probe=True):
        if (self.wire_phase,phase) not in (('baseline','added'),('added','removed')):
            return
        if not self.managed_updates:
            self.wires=self.read_wires(phase,left(end))
            self.wire_phase=phase
            return
        previous = self._managed_epoch
        target = 'after-add' if phase == 'added' else 'after-remove'
        need(previous is not None and target in MANAGED_NEXT[self.managed_phase] and
             not self._managed_failed and self._managed_ticket is None, 'MANAGED_WIRE_SEQUENCE')
        def check(opening):
            old, now = previous['P'], opening['P']
            if phase == 'added':
                fresh_mark(old,now,binary_update=False)
                fresh_mark(previous['R2'],opening['R2'],binary_update=False)
            else:
                need(all(now[k]==old[k] for k in ('epoch','invocation','exe','log')) and
                     now['offset']>=old['offset'] and
                     all(now['owners'][str(port)]==old['owners'][str(port)] for port in (443,API)),
                     'MANAGED_HOT_REMOVE')
        try:
            self.wires=self.read_wires(phase,left(end))
            marks,opening=self._verified_marks(end,phase=target,check=check,probe=probe)
        except Exception:
            # Some pipes may already have moved to the candidate phase.
            self._managed_failed=True
            raise
        self.managed_phase,self.wire_phase,self._managed_epoch=target,phase,marks
        return marks,opening

    @clean
    def managed_marks(self,timeout,*,added=False,probe=True):
        """Capture the native preimage; added=True can join acknowledged Add first."""
        need(self.managed_updates and self.enrolled and not self._managed_failed and
             self._managed_ticket is None and type(added) is bool and type(probe) is bool,'MANAGED_MARK_INPUT')
        end=self.f.deadline(timeout)
        joined=self._change_wires('added',end,probe=probe) if added else None
        need(self.managed_phase in ('after-add','after-r2'),'MANAGED_MARK_PHASE')
        marks,_=joined if joined is not None else self._verified_marks(end,probe=probe)
        self.f.gate(); left(end)
        self._managed_ticket=(self.managed_phase,digest(encode(marks)))
        return decode(encode(marks))

    @clean
    def rebind_after_updates(self,before,timeout,*,role=None,rollback=False,probe=True):
        """After a known ACK only: R2, then P, or a fully acknowledged batch.

        An explicit R2 rollback still requires a distinct old-binary generation.
        The caller owns operation/majority confirmation; this is native readback.
        """
        phase=self.managed_phase
        need(self.managed_updates and self.enrolled and not self._managed_failed and
             self._managed_ticket is not None and type(rollback) is bool and type(probe) is bool and
             self._managed_ticket==(phase,digest(encode(before))), 'MANAGED_REBIND_INPUT')
        if rollback:
            need(role=='R2' and phase=='after-add' and not self._managed_rolled_back,'MANAGED_REBIND_PHASE')
            changed,target=('R2',),phase
        elif role == 'R2' and phase == 'after-add':
            changed,target=('R2',),'after-r2'
        elif role in (None,'P') and phase == 'after-r2':
            changed,target=('P',),'after-p'
        else:
            need(role is None and phase=='after-add','MANAGED_REBIND_PHASE')
            changed,target=('R2','P'),'after-p'
        end=self.f.deadline(timeout)
        self._managed_ticket=None
        def check(opening):
            for r in sf.ROLES:
                if r in changed:
                    fresh_mark(before[r],opening[r],binary_update=True,rollback=rollback)
                else:
                    need(same_mark(before[r],opening[r]),'MANAGED_PEER_DRIFT')
        try:
            marks,_=self._verified_marks(end,phase=target,check=check,probe=probe)
            self.f.gate(); left(end)
        except Exception:
            self._managed_failed=True
            raise
        self.managed_phase,self._managed_epoch=target,marks
        self._managed_rolled_back |= rollback
        return decode(encode(marks))

    @clean
    def enroll(self,plan,challenge,timeout):
        from simple_fork_baseline import ListenerProof
        need(not self.enrolled and plan==self.baseline.plan and matches(sf.NONCE,challenge) and
             plan.portal_restart is self.managed_updates, 'HOT_PORTAL_COHORT')
        end=self.f.deadline(timeout); marks,opening=self._verified_marks(end)
        from simple_fork_scenario import PAIRS
        proofs=[]
        need(tuple((d,l) for d,l,*_ in self.baseline.links)==PAIRS and
             not marks['R2']['in'] and not marks['R2']['out'], 'BASELINE_SCOPE')
        for dialer,listener,port,link_id,sha in self.baseline.links:
            leg=edge(marks,dialer,listener)
            need(link_id_ok(leg,port,link_id) and marks[listener]['profile']==sha,'BASELINE_CARRIER')
            evidence=self.f.keep({'kind':'listener','challenge':challenge,'linkId':link_id,'leg':leg,
                                  'listener':marks[listener],'dialer':marks[dialer]},end)
            proofs.append(ListenerProof(link_id,dialer,listener,port,sha,evidence))
        if self.managed_updates:
            # Cold enrollment proves owned native listeners and fresh attributed
            # HTTPS in _verified_marks, not the hot writer's RoutingService gate.
            native = {'nativeApiSha256':None,'noBalancerReply':None}
        else:
            p=marks['P']; api, reply=rpc_info(p['epoch'][0],API,None,self.f.rt,end)
            need(type(api) is dict, 'BASELINE_API')
            _,absence=rpc_info(p['epoch'][0],API,None,self.f.rt,end,absent='rebuild-simple-fork-'+plan.anchor)
            native = {'nativeApiSha256':digest(reply),'noBalancerReply':absence.decode('ascii')}
        self._windows(end,marks,opening)
        evidence=self.f.keep({'kind':'enrollment','challenge':challenge,'roles':self.f.rows,'marks':marks,
                             **native,'controllerPin':CONTROLLER_PIN,
                             'controllerProbe':probe_environment(),'originReadiness':self.f.ready},end)
        found=self.baseline.enrollment(challenge,tuple(proofs),evidence,dwell_seconds=10,portal_restart=self.managed_updates)
        if self.managed_updates:
            self._managed_epoch=marks
        self.enrolled=True
        return found

    @clean
    def route(self,group_id,dwell_seconds,timeout):
        from simple_fork_scenario import RouteSample
        need(self.enrolled and group_id==self.baseline.plan.anchor and dwell_seconds==self.baseline.plan.dwell_seconds,
             'ROUTE_INPUT')
        end=self.f.deadline(timeout); guest(self.f.rows['P'],end)
        opts={}
        if self.managed_updates:
            need(not self._managed_failed and self.wire_phase=='added', 'MANAGED_ROUTE_PHASE')
            opts={'managed_portal':self._managed_epoch['P']}
        # A read crossing a stock switch can see the new RPC and previous file.
        # Retry those reads briefly, never probe, mutate the override or fake status.
        while True:
            try:
                gen,st,rpc,obs,switched,probes=route_read(self.f.rt,group_id,dwell_seconds,
                                          'rebuild-rp-egress-'+group_id[-8:],end,**opts)
                break
            except Refused as exc:
                if str(exc)!='SIMPLE_FORK_TRAFFIC_OVERRIDE_RACE':
                    raise
                time.sleep(min(.025,left(end)))
        self.f.keep({'kind':'route','group':group_id,'generation':gen,'status':st,'nativeRpcSha256':digest(rpc.encode('ascii')),
                     'boot':self.f.rows['P']['boot'],'reserveProbes':probes},end,repeat=True)
        return RouteSample(group_id,digest(encode(gen)),obs,switched,st['activePathId'],
                           st['paths'][0]['ok'],st['paths'][1]['ok'])

    def _windows(self,end,marks,opening):
        windows=self._read_marks(end,opening)
        raw={}
        for role,row in windows.items():
            start=opening[role]
            offset=marks[role]['offset']
            try:
                need(start['offset'] <= offset <= row['offset'],'LOG_OFFSET')
                raw[role]=window_mark(start,row)[offset-start['offset']:]
            except Refused:
                raise LogProbeHold(role,'log-generation') from None
        return windows,raw

    def _origin_acks(self,marks,endpoint,nonce):
        target = list(endpoint.endpoint)
        host = endpoint.target.host
        def arm_ack(role,row):
            need(row == {'ready':nonce,'target':target,'pid':marks[role]['epoch'][0]},'ORIGIN_ARM_READBACK')
            return row
        def finish_ack(role,row):
            need(type(row) is dict and row.keys() == {'accepted','nonceSeen','receipt','error'} and
                 valid_finish_state(row),'ORIGIN_FINISH_READBACK')
            hit = row['receipt']
            if hit is not None:
                need(row['nonceSeen'] and row['error'] is None and type(hit) is dict and
                     hit.keys() == {'gateway','host','nonce','local','peer','pid'} and hit['gateway']==role and
                     hit['host']==host and hit['nonce']==nonce and hit['local']==target and
                     type(hit['peer']) is list and len(hit['peer'])==2 and
                     hit['peer'][0] in [address for _,address in LANES.values()] and
                     type(hit['peer'][1]) is int and 1<=hit['peer'][1]<=65535 and
                     type(hit['pid']) is int and hit['pid']==marks[role]['epoch'][0],'ORIGIN_RECEIPT')
            return row
        return arm_ack,finish_ack

    def _observe_subscriber(self,lane,marks,endpoint,nonce,end,probe_role=None,*,opening):
        trace = sf.ClientTrace()
        target = list(endpoint.endpoint)
        host = endpoint.target.host
        arm_ack,finish_ack = self._origin_acks(marks,endpoint,nonce)
        arm = self._exchange_origins('arm',end,arm_ack,lane=lane,port=endpoint.port,nonce=nonce)
        leaf = None
        try:
            need(all(error is None for _,error in arm.values()),'ORIGIN_ARM_READBACK')
            with sf.subscriber(SUBSCRIBER_XRAY if self.managed_updates else XRAY,self.login,end,trace=trace) as socks:
                leaf=sf.https(socks,endpoint,nonce,self.f.trust,end,trace=trace)
        except Exception as exc:
            trace.failed(exc,refusal=(Refused,sf.Refused))
        finally:
            # Diagnostic join only: no redial and no change to the caller's
            # acceptance deadline. The original guest lease still applies.
            finish_end = end if trace.error is None else min(self.f.end,time.monotonic()+scaled(2))
            joined=self._exchange_origins('finish',finish_end,finish_ack,salvage=trace.error is not None,nonce=nonce)
        detail = {'host':host,'endpoint':target,'nonce':nonce,'stage':trace.stage,'tcp':trace.tcp,'error':trace.error,
                  'arm':{r:{'ack':ack,'error':e} for r,(ack,e) in arm.items()},
                  'finish':{r:({'accepted':row['accepted'],'nonceSeen':row['nonceSeen'],
                                 'replied':row['receipt'] is not None,'error':row['error']} if row is not None else
                                {'accepted':None,'nonceSeen':None,'replied':None,'error':e})
                            for r,(row,e) in joined.items()}}
        def hold(reason,role=probe_role,exc=None):
            if detail['error'] is None and exc is not None:
                detail['error'] = sf.error_receipt(exc,refusal=(Refused,sf.Refused))
            return LogProbeHold(role,reason,detail)
        if trace.error is not None:
            raise hold('subscriber-reply') from None
        if any(row['error'] is not None for row in detail['finish'].values()):
            raise hold('path-unproved')
        closed={r:row['receipt'] for r,(row,_) in joined.items()}
        hit=[(role,row) for role,row in closed.items() if row is not None]
        if len(hit)!=1 or probe_role and hit[0][0]!=probe_role:
            raise hold('path-unproved')
        role,row=hit[0]
        need(leaf==endpoint.target.tls_sha256,'ORIGIN_RECEIPT')
        accepted=sf.OriginReceipt(row['nonce'],row['host'],tuple(row['local']),tuple(row['peer']),row['gateway'],row['pid'])
        wait_until=min(end,time.monotonic()+scaled(2)) if probe_role else end
        evidence={}
        while True:
            try:
                windows,raw=self._windows(wait_until,marks,opening)
            except Refused as exc:
                if probe_role and str(exc)=='SIMPLE_FORK_TRAFFIC_DEADLINE':
                    if evidence:
                        raise hold('path-unproved' if evidence[probe_role] else 'row-missing',exc=exc) from None
                    raise hold('log-generation',exc=exc) from None
                raise
            for r in sf.ROLES:
                try:
                    evidence[r]=sf.access_evidence(raw[r],endpoint)
                except sf.Refused as exc:
                    if probe_role:
                        raise hold('row-ambiguous',role=r,exc=exc) from None
                    raise
            try:
                mode = getattr(self.f,'exercise',None)
                path=attributed(marks,evidence,accepted,exercise=None if mode=='five-recovery' else mode)
            except Refused as exc:
                if probe_role:
                    raise hold('path-unproved',exc=exc) from None
                raise
            if path:
                break
            if probe_role and wait_until-time.monotonic() <= .025:
                raise hold('path-unproved' if evidence[probe_role] else 'row-missing')
            time.sleep(min(.025,left(wait_until)))
        return {'windows':windows,'origin':row,'tlsSha256':leaf,'path':path,
                'access':evidence,'rawWindowSha256':{r:digest(raw[r]) for r in sf.ROLES}}

    def _observe_insertion(self,lane,marks,endpoint,nonce,end,*,blocked):
        ppp = lane=='ppp'
        rp_filter = _ppp_rp_filter(self.f.rows['P'],end) if ppp else None
        trace = sf.ClientTrace()
        arm_ack,finish_ack = self._origin_acks(marks,endpoint,nonce)
        arm = self._exchange_origins('arm',end,arm_ack,lane='default',port=endpoint.port,nonce=nonce)
        leaf, refused = None, None

        def dial(probe):
            nonlocal refused
            try:
                return probe()
            except sf.Refused as exc:
                refused = exc
                return None

        try:
            need(all(error is None for _,error in arm.values()), 'ORIGIN_ARM_READBACK')
            # Reserve time to join both original listeners even when TLS times out.
            dial_end = end-min(scaled(2),left(end)/2)
            if ppp:
                leaf = dial(lambda:sf.ppp_https(endpoint,nonce,self.f.trust,dial_end,trace=trace))
            else:
                with sf.subscriber(XRAY,self.login,dial_end,trace=trace,check_alive=True) as socks:
                    leaf = dial(lambda:sf.https(socks,endpoint,nonce,self.f.trust,dial_end,trace=trace,measure=True))
        finally:
            joined = self._exchange_origins('finish',end,finish_ack,salvage=True,nonce=nonce)

        finishes = {r:row for r,(row,_) in joined.items()}
        empty = {'accepted':False,'nonceSeen':False,'receipt':None,'error':None}
        source = trace.source
        net = ipaddress.IPv4Network(self.f._insert_tproxy.clientCidr if ppp else '127.0.0.1/32')
        source_ok = (type(source) is tuple and len(source)==2 and valid_port(source[1]) and
                     type(source[0]) is str and ipaddress.IPv4Address(source[0]) in net)
        proof = {'host':endpoint.target.host,'target':endpoint.endpoint,
                 'arm':{r:row for r,(row,_) in arm.items()},'finish':finishes,
                 'attempt':{'transport':'tcp-ppp0' if ppp else 'stock-vless-socks',
                            'source':source,'stage':trace.stage,'tcp':trace.tcp,'error':trace.error,
                            'tlsPayloadSent':trace.tls_sent,'refusal':trace.refusal}}
        if ppp:
            proof['rpFilter'] = rp_filter
        if blocked:
            need(leaf is None and source_ok and str(refused)=='TEST_SUBSCRIBER_HTTPS_IO' and trace.refusal is not None and
                 finishes==dict.fromkeys(EXIT_ROLES,empty),'INSERT_BLOCKED_UNPROVED')
            return {'kind':'five-insert-blocked','path':(),**proof}

        b = finishes['B']
        need(source_ok and leaf==endpoint.target.tls_sha256 and finishes['A']==empty and
             b is not None and b['receipt'] is not None,'INSERT_PPP_UNPROVED')
        origin = b['receipt']
        while True:
            _,raw = self._windows(end,marks,marks)
            access = {r:sf.access_evidence(raw[r],endpoint) for r in sf.ROLES}
            path = _insert_ppp_attributed(marks,access,source,endpoint.address,self.baseline.plan.primary)
            if path:
                return {'kind':'five-insert-ppp','path':path,'origin':origin,'tlsSha256':leaf,'access':access,
                        'rawWindowSha256':{r:digest(raw[r]) for r in sf.ROLES},**proof}
            time.sleep(min(.025,left(end)))

    @clean
    def flow(self,request,timeout):
        from simple_fork_scenario import Flow,FlowRequest
        need(self.enrolled and type(request) is FlowRequest and request.lane in LANES and
             request.target==self.f.targets[request.lane] and matches(sf.NONCE,request.nonce) and
             request.nonce not in self.spent and self.next in sf.ORIGIN_PORTS,'FLOW_INPUT')
        self.spent.add(request.nonce)
        end=self.f.deadline(timeout)
        joined=self._change_wires(request.phase,end)
        marks,opening=joined if joined is not None else self._verified_marks(end)
        endpoint=self._destination(request.lane,request.target)
        observed=self._observe_subscriber(request.lane,marks,endpoint,request.nonce,end,opening=opening)
        observed.pop('windows')
        proof={'kind':'subscriber','request':asdict(request),**observed,
               'target':endpoint.endpoint,'epoch':{r:(self.f.rows[r]['boot'],marks[r]) for r in sf.ROLES}}
        return Flow(request.nonce,request.target.host,observed['tlsSha256'],observed['path'],self.f.keep(proof,end))


class Fixture:
    def __init__(self,rows,gate,retain,rt,trust,certs,end,*,managed_updates=False):
        from simple_fork_scenario import Target
        self.rows,self.gate,self.retain,self.rt,self.trust,self.end=rows,gate,retain,rt,trust,end
        self.targets={lane:Target(name,digest(ssl.PEM_cert_to_DER_cert(certs[lane][0]))) for lane,(name,_) in LANES.items()}
        self.geo_target=self.targets['geo']; self.default_target=self.targets['default']
        self.wires={}; self.ready={}; self.saved=set(); self.bound=False
        self.managed_updates=managed_updates

    def deadline(self,timeout):
        need(type(timeout) in (int,float) and 0<timeout<=scaled(20),'CALLER_DEADLINE')
        return min(self.end,time.monotonic()+min(timeout,self.gate()))

    def insertion_inventory(self,wires,deadline,*,tproxy,r1_id):
        need(getattr(self,'exercise',None)=='five-insert' and insert_wires(wires), 'INSERT_INVENTORY_SCOPE')
        need(type(tproxy) is TproxyPolicy, 'INSERT_TPROXY_SCOPE')
        previous = getattr(self,'_insert_tproxy',None)
        need(matches(r'[a-f0-9]{24}',r1_id) and (previous is None or
             (previous == tproxy and self._insert_l2tp_tag=='relay-l2tp-'+r1_id)), 'INSERT_TPROXY_SCOPE')
        end = min(deadline,self.end,time.monotonic()+self.gate())
        req = dict(op='insert-inventory',ms=min(scaled(20000),max(1,int(left(end)*1000))),wires=wires)
        self._insert_tproxy = tproxy  # never re-arm this once-only R1 wire
        self._insert_l2tp_tag = 'relay-l2tp-'+r1_id
        for role in REMOTE:
            self.wires[role].send(dict(req,tproxy=asdict(tproxy),l2tpTag=self._insert_l2tp_tag)
                                  if role=='R1' and previous is None else req,end)
        guest(self.rows['P'],end)
        result = {'P':insert_inventory('P',wires,end)}
        guest(self.rows['P'],end)
        for role in REMOTE:
            reply = self.wires[role].receive(end)
            need(type(reply) is dict and reply.keys()=={'result'}, 'INSERT_INVENTORY_REPLY')
            result[role] = reply['result']
        return result

    @clean
    def insertion_no_direct_b(self,wires,inventory,deadline):
        """Rejoin validated inventory to fresh R1 MAIN/bridge slot bytes and runtime pins."""
        need(getattr(self,'exercise',None)=='five-insert' and type(getattr(self,'_insert_tproxy',None)) is TproxyPolicy
             and insert_wires(wires),'INSERT_NO_DIRECT_B_SCOPE')
        pairs = {(a,b) for a,b,_,_ in wires}
        need(pairs==INSERT_POST_DELETE,'INSERT_NO_DIRECT_B_WIRES')
        expected = inventory['R1']
        end = min(deadline,self.end,time.monotonic()+self.gate())
        req = dict(op='insert-inventory',ms=min(scaled(20000),max(1,int(left(end)*1000))),wires=wires)
        self.wires['R1'].send(req,end)
        # insert_inventory checks project_profile and every reverse ref in the entire
        # MAIN, including routing.rules; it refuses unlisted/foreign link tags.
        reply = self.wires['R1'].receive(end)
        need(reply=={'result':expected},'INSERT_NO_DIRECT_B_INVENTORY')
        main = expected['main']
        need(matches(sf.SHA,main['profile']) and main['unit']['ActiveState']=='active' and main['epoch'][0]>1,
             'INSERT_NO_DIRECT_B_MAIN')
        return self.keep({'kind':'five-insert-no-direct-b','boot':self.rows['R1']['boot'],'wires':wires,
                          'r1Main':main},end)

    def insertion_probe(self, captured, login):
        """Sample an independently joined wire set; retain proof before return.

        Runs on the fixture's owner; an independent sampler needs its own
        ownership/gate. Blocked is opt-in and never inferred from missing I/O.
        """
        from simple_fork_baseline import Baseline
        need(getattr(self,'exercise',None)=='five-insert' and type(captured) is Baseline and
             captured.snapshot_verified and type(login) is Login and not self.bound, 'INSERT_SUBSCRIBER_SCOPE')
        self.bound = True
        w = Witness(self,captured,login,tproxy=None,wires=[],read_wires=None)
        owner = threading.get_ident()

        @clean
        def sample(wires,lane,nonce,deadline,*,blocked=False):
            need(threading.get_ident()==owner and type(getattr(self,'_insert_tproxy',None)) is TproxyPolicy and
                 insert_wires(wires) and lane in (*LANES,'ppp') and type(blocked) is bool and
                 (not blocked or lane in ('default','ppp')) and matches(sf.NONCE,nonce)
                 and nonce not in w.spent and w.next in sf.ORIGIN_PORTS, 'INSERT_SUBSCRIBER_PROBE')
            w.spent.add(nonce)
            end = min(deadline,self.end,time.monotonic()+self.gate())
            w.wires = wires
            marks = w._read_marks(end,ppp=lane=='ppp')
            target_lane = 'default' if lane=='ppp' else lane
            dest = w._destination(target_lane,self.targets[target_lane])
            if blocked or lane=='ppp':
                observed = w._observe_insertion(lane,marks,dest,nonce,end,blocked=blocked)
            else:
                observed = w._observe_subscriber(lane,marks,dest,nonce,end,opening=marks)
                observed.pop('windows')
            proof = {'kind':'five-insert-subscriber','lane':lane,'nonce':nonce,**observed,
                     'epoch':{r:(self.rows[r]['boot'],marks[r]) for r in sf.ROLES}}
            return observed['path'],self.keep(proof,end)

        return sample

    def keep(self,proof,end,repeat=False):
        self.gate(); left(end)
        body=encode(proof); pin=digest(body)
        need(pin not in self.saved or repeat,'EVIDENCE_REPLAY')
        if pin not in self.saved:
            self.retain(pin,body)
            self.saved.add(pin)
        self.gate(); left(end)
        return pin

    @clean
    def agent_store(self, role, timeout):
        need(self.managed_updates and not self.bound and role in ('P','R2'), 'AGENT_STORE_SCOPE')
        end = self.deadline(timeout)
        if role == 'P':
            guest(self.rows[role],end)
            state = managed_agent_store(role)
            guest(self.rows[role],end)
        else:
            wire = self.wires[role]
            wire.send({'op':'agent-store','ms':max(1,int(left(end)*1000))},end)
            row = wire.receive(end)
            need(type(row) is dict and row.keys() == {'result'} and type(row['result']) is dict and
                 row['result'].keys() == {'state'}, 'AGENT_STORE_FRAME')
            state = row['result']['state']
        left(end)
        need(type(state) is str and state in ('ready','absent'), 'AGENT_STORE_FRAME')
        return state

    @clean
    def reserve_profile(self, stage, timeout, *, role='R2'):
        need(self.bound and role in ('R1','R2') and stage in ('before','after'), 'RESERVE_PROFILE_INPUT')
        end = self.deadline(timeout)
        wire = self.wires[role]
        wire.send({'op':'reserve-profile', 'stage':stage, 'ms':max(1, int(left(end)*1000))}, end)
        row = wire.receive(end)
        need(type(row) is dict and row.keys() == {'result'}, 'SSH_RESULT')
        result = row['result']
        trusted = self.rows[role]
        need(type(result) is dict and (result.get('role'), result.get('boot'), result.get('dmi')) ==
             (role, trusted['boot'], trusted['dmi']), 'RESERVE_PROFILE_IDENTITY')
        return result

    def bind(self,baseline,login,*,tproxy,read_wires):
        from simple_fork_baseline import Baseline, STOCK_DWELL_SECONDS
        need(not self.bound and type(baseline) is Baseline and baseline.snapshot_verified and type(login) is Login and
             type(tproxy) is TproxyPolicy and callable(read_wires) and
             baseline.plan.dwell_seconds==STOCK_DWELL_SECONDS and baseline.plan.portal_restart is self.managed_updates and
             (baseline.plan.geo_target,baseline.plan.default_target)==(self.geo_target,self.default_target), 'BIND_SCOPE')
        self.bound=True
        wires = [[listener,dialer,port,link_id[-8:]] for dialer,listener,port,link_id,_ in baseline.links]
        need(valid_wires(wires),'WIRE_SCOPE')
        return Witness(self,baseline,login,tproxy=tproxy,wires=wires,read_wires=read_wires)


@contextmanager
@clean
def provision(boot_rows,*,gate,retain,controller_source,timeout=350,managed_updates=False,exercise=None):
    """Caller supplies the original checked serial boot rows and evidence sink.

    Use before baseline.prepare *within* the original P callback. Preconfigure
    probe_environment() in the stock child's TEST environment before it starts.
    The opt-in seed must provide an independent stock subscriber executable at
    SUBSCRIBER_XRAY; it is never substituted with the serving core's phase pin.
    Provisioning touches only TEST CA/exit name maps and exact /32 origin binds;
    no Xray profile, service, route to the underlay or authentication mutation.
    """
    from fcntl import LOCK_EX,LOCK_NB,flock
    from math import ceil
    need(type(boot_rows) is dict and set(boot_rows)==set(sf.ROLES) and callable(gate) and callable(retain) and
         type(timeout) in (int,float) and 1<=timeout<=scaled(790) and type(managed_updates) is bool and
         exercise in (None,'five-insert','five-recovery') and not (managed_updates and exercise), 'PROVISION_INPUT')
    rows={}
    for role,row in boot_rows.items():
        mac='52:54:00:77:57:%02x'%int(ADDRESSES[role].split('.')[-1])
        need(type(row) is dict and row.get('role')==role and row.get('address')==ADDRESSES[role] and
             row.get('mac')==mac and all(matches(BOOT,row.get(k)) for k in ('boot','dmi')),'BOOT_ROSTER')
        rows[role]={k:row[k] for k in ('role','address','mac','boot','dmi')}
    need(all(len({row[k] for row in rows.values()})==5 for k in ('boot','dmi')), 'BOOT_INDEPENDENCE')
    end=time.monotonic()+min(timeout,gate()); setup=min(end,time.monotonic()+scaled(30))
    guest(rows['P'],setup); rt=load_controller(controller_source)
    if managed_updates:
        with sf.pinned_binary(SUBSCRIBER_XRAY) as client:
            st=os.fstat(client.fileno())
            need(_version(st)==_version(os.stat(SUBSCRIBER_XRAY,follow_symlinks=False)) and
                 st.st_uid==0 and st.st_mode&stat.S_IXUSR and not st.st_mode&0o022 and
                 not os.path.samefile(SUBSCRIBER_XRAY,XRAY), 'SUBSCRIBER_EXE')
        left(setup)
    nonce=uuid4().hex
    with ExitStack() as stack:
        lock=stack.enter_context(os.fdopen(os.open(RUN/'fork-traffic.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600),'r+b'))
        flock(lock.fileno(),LOCK_EX|LOCK_NB)
        temp=Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='fork-cert-',dir=RUN)))
        trust,materials=certificates(temp,setup)
        stack.enter_context(temporary_bytes(CA_BUNDLE,lambda old: old.rstrip(b'\n')+b'\n'+trust.encode('ascii')))
        f=Fixture(rows,gate,retain,rt,trust,materials,end,managed_updates=managed_updates)
        f.exercise=exercise
        source=Path(__file__).read_bytes(); subscriber=Path(sf.__file__).read_bytes()
        for role in REMOTE:
            wire=Wire(role,gate); stack.callback(wire.close,nonce); f.wires[role]=wire
            wire.send({'vm_fork_traffic':b64(source),'subscriber_flow':b64(subscriber),
                       'boot':rows[role],'nonce':nonce,'lease':ceil(left(end)),
                       **({'managed_updates':True} if managed_updates else {}),
                       **({'exercise':exercise} if exercise else {}),
                       'materials':materials if role in EXIT_ROLES else None},setup)
        for role,wire in f.wires.items():
            observed=wire.receive(setup)
            need(observed=={'ready':nonce,'role':role,'boot':rows[role]['boot'],'dmi':rows[role]['dmi']}, 'SSH_IDENTITY')
            f.ready[role]=observed
        yield f
