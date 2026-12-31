"""Stock TEST B recovery wire. No kill, restart, bootstrap or standalone entry.

The owning P coordinator supplies context.bind_recovery_observer(factory, **scope)
(the original Mongo child/replica, independent of panel liveness),
context.recovery_remaining() (absolute exercise lease, safe without the panel),
and context.roles['R1'] (the original boot/DMI-bound pinned SSH roster).
Construct one Wire for the Baseline's exact R1 -> A edge. edit() verifies the
opening state and saves the exact Geo canary. For each kind, preview() then
dispatch() reserves a one-shot callable; call it once (a worker is permitted).
journal() and observe() never need the panel socket. Keep the original objects:
sample journal(op) after sent_ns, pass handle.require_pending as the last
pre-signal check, and require_cut(kill['signalNs']) after the joined HTTP
worker returns. The returned timestamp is original recv EOF. On failure,
abort the original handle and join the worker within a bounded cleanup wait.
After the original kill wait and joined EOF, observe(kind, op) and call confirm_cut(). Pass the
same session to rebind() after stock repanel and auth. For ordinary Apply only,
unlock() may return None while the stock lock is not yet stale; do not send
anything until the gate succeeds. Fetch a fresh recovery() view after unlock
and after each action, including between restart and complete. release() then
allows a fresh preview()/dispatch() (or retry()); settle() joins its actual ACK.
No automatic writes, replay, or success inferred from a lost reply.
"""
import hashlib
import http.client
import json
import math
import re
import selectors
import shlex
import socket
import subprocess
from contextlib import contextmanager
from threading import Lock, get_ident
import time
from uuid import uuid4

import vm_panel as panel
from vm_timing import scaled

BASE = '/api/cascade'
REBUILD = BASE + '/rebuild'
LINKS = BASE + '/links'
UUID = r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'
BOOT = r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'
OID = r'[a-f0-9]{24}'
SHA = r'[a-f0-9]{64}'
ACTIONS = {('can-complete', 'LAUNCH_PROVED'): 'complete',
           ('can-restart', 'MAIN_PREDECESSOR'): 'restart',
           ('can-return', 'EXACT_PREIMAGE'): 'return'}
ACKS = {'return': ('completed', 'RETURNED_LOCALLY'), 'complete': ('completed', 'APPLIED_LOCALLY'),
        'restart': ('dispatched', 'RESTART_DISPATCHED')}
STOPS = frozenset('''WRITER_BUSY INSTALLATION_MISMATCH REMOVE_PENDING OUT_OF_SCOPE JOURNAL_GENERATION
    LEGACY_PENDING OPERATION_MISMATCH BOOT_CHANGED JOURNAL_RESIDUE NO_BOUND_OUTCOME POSTIMAGE_CHANGED
    ACTIVE_BRIDGE_OUT_OF_SCOPE ORDINARY_TAIL_UNFENCED PUBLICATION_BOUNDARY_UNPROVED RESTART_OUTCOME_UNKNOWN
    START_NOT_AFTER_PUBLICATION PREIMAGE_CHANGED BRIDGE_UNIT_CHANGED RUNTIME_CHANGED BRIDGE_TRANSITION_UNFENCED
    OBSERVATION_UNPROVED ALREADY_APPLIED PAIR_ALREADY_PUBLISHED MAIN_PREDECESSOR RETURN_NOT_REQUESTED
    ALREADY_RETURNED RETURNED_LOCALLY APPLIED_LOCALLY EXACT_PREIMAGE LAUNCH_PROVED RUNNING_UNPROVED
    STALE_UNLOCK_REQUIRED RETAINED_LOCK DELETE_PEER_BEFORE DELETE_PEER_AFTER DELETE_PEER_UNPROVED
    DELETE_PANEL_LIFETIME_UNPROVED DELETE_PANEL_UNGUARDED DELETE_PANEL_BOOT_CHANGED CONFIRMATION_STALE
    ACTION_ALREADY_CLAIMED DELETE_RELEASE_UNPROVED'''.split())
PHASES = ('intent', 'pair', 'restart-attempt', 'restart-settled', 'returned', 'applied')
STATUSES = ('running', 'unknown', 'succeeded', 'failed', 'rolled-back', 'not-dispatched')
GEO_CANARY = 'full:recovery-unused.testb.invalid'


class Hold(RuntimeError):
    pass


class ScopedPreviewHold(Hold):
    def __init__(self, reason):
        super().__init__('FIVE_RECOVERY_PREVIEW_SCOPED')
        self.reason = reason


# Only closed stock public vocabulary, never messages, IDs, or diagnostic
# detail from rebuildOrdinaryScopedRefusals.js / rebuildCoordinator.js.
_SCOPED_PREVIEW_REASONS = frozenset('REBUILD_ORDINARY_SCOPED_'+reason for reason in '''MODE REQUEST STOCK_DEPENDENCIES
    ENCRYPTION_KEY NATIVE_READER CONFIRMATION_REQUIRED SCOPE_MISSING ANCHOR COMPONENT_SCOPE REMOVED_LINKS MEMBERSHIP
    PROTECTED_CLIENTS CLIENT_SAFETY ACCOUNT_EXITS ACCOUNT_MAPS ACCOUNT_SCOPE CLIENT_AUTHORITY DATABASE LINK_KEYS
    EXACT_PROFILES PREDECESSOR RELAY_PEERS BUSINESS_READINESS AUTHORITY_OBSERVATION DIRECT_AUTHORITY PROFILE_PINS
    PROFILE_PREIMAGE PROFILE_GENERATION STAGE_IMAGES NATIVE_READINESS PATH_READINESS WINDOW_READINESS INSPECTION'''.split()) | {
    'REBUILD_PORTAL_IDENTITY_REQUIRED','REBUILD_SCOPED_PEER_IDENTITY_REQUIRED','REBUILD_NODE_PYTHON_STDLIB_MISSING',
    'live-scoped-transition-unavailable','portal-scoped-lifecycle-unavailable','guarded-preflight'}


def _check_scoped_preview(status, raw):
    if status==409 and type(raw) is dict:
        error = raw.get('error')
        if type(error) is dict and error.get('code')=='REBUILD_SHORT_LINK_SCOPE_UNPROVED' and \
                error.get('previewGuidance')=={'kind':'short-link-scope','reason':'predecessor-profile-mismatch'}:
            raise ScopedPreviewHold('predecessor-profile-mismatch')
    if status==200 and type(raw) is dict and raw.get('allowed') is True and any(
            type(row) is dict and 'mainRestartCount' in row for row in (raw.get('nodes') or [])):
        raise ScopedPreviewHold('mainRestartCount')
    if status==200 and raw.get('allowed') is False and raw.get('transitBlocked') is True:
        reason = raw.get('transitRefusal')
        if type(reason) is dict:
            reason = reason.get('code')
        if type(reason) is str and reason in _SCOPED_PREVIEW_REASONS:
            raise ScopedPreviewHold(reason)


def require(ok, code):
    if not ok:
        raise Hold('FIVE_RECOVERY_' + code)


def literal(pattern, value):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def preview_body(kind, target):
    require(kind in ('apply', 'delete') and literal(OID, target), 'SELECTOR')
    return {'linkId': target, **({'remove': True} if kind == 'delete' else {})}


def recovery_report(kind, op, allowed_nodes, raw):
    require(kind in ('apply', 'delete') and literal(UUID, op) and type(raw) is dict and
            raw.get('operationId') == op and raw.get('status') in ('running', 'unknown'), 'RECOVERY_REPORT')
    require(raw.keys() <= {'operationId','status','kind','linkId','linkState','nodes','updatedAt',
                           'unlockAt','waitUntil','released','releaseConfirmation','fencePending'}, 'RECOVERY_REPORT')
    result = {k: raw[k] for k in ('operationId', 'status')}
    for k in ('updatedAt','unlockAt','waitUntil'):
        if k in raw:
            require(type(raw[k]) is int and 0 < raw[k] < 2**53, 'RECOVERY_TIME')
            result[k] = raw[k]
    if kind == 'delete':
        require(raw.get('kind') == 'delete' and raw.get('linkState') in ('not-committed','committed','unproved'),
                'RECOVERY_DELETE_REPORT')
        result.update(kind='delete', linkState=raw['linkState'])
        if 'linkId' in raw:
            require(literal(OID, raw['linkId']), 'RECOVERY_DELETE_REPORT')
            result['linkId'] = raw['linkId']
        for key in ('released','fencePending'):
            if key in raw:
                require(raw[key] is True, 'RECOVERY_DELETE_REPORT')
                result[key] = True
        if 'releaseConfirmation' in raw:
            require(literal(UUID, raw['releaseConfirmation']), 'RELEASE_CONFIRMATION')
            result['canRelease'] = not raw.get('fencePending') and raw['linkState'] == 'not-committed'
    else:
        require(not {'kind','linkId','linkState','released','releaseConfirmation','fencePending'} & raw.keys(),
                'RECOVERY_APPLY_REPORT')
    nodes = raw.get('nodes')
    require(type(nodes) is list and len(nodes) <= len(allowed_nodes), 'RECOVERY_ROSTER')
    seen, projected = set(), []
    for node in nodes:
        require(type(node) is dict and node.keys() <= {'nodeId','nodeName','state','reason','action',
                                                       'confirmation','profileState'}, 'RECOVERY_NODE')
        nid, state, reason = (node.get(k) for k in ('nodeId','state','reason'))
        require(literal(OID,nid) and nid in allowed_nodes and nid not in seen and
                type(state) is str and type(reason) is str, 'RECOVERY_NODE')
        seen.add(nid)
        pair = (state, reason)
        require(pair in ACTIONS or pair in (ACKS['return'], ACKS['complete'], ('unknown','ACTION_ALREADY_CLAIMED'))
                or state == 'stop' and reason in STOPS, 'RECOVERY_NODE_STATE')
        row = dict(nodeId=nid, state=state, reason=reason)
        if 'action' in node or 'confirmation' in node:
            require(pair in ACTIONS and node.get('action') == ACTIONS[pair] and
                    literal(UUID, node.get('confirmation')), 'RECOVERY_NODE_ACTION')
            row['action'] = node['action']
        if 'profileState' in node:
            require(kind == 'delete' and node['profileState'] in ('before','after'), 'RECOVERY_PROFILE_STATE')
            row['profileState'] = node['profileState']
        projected.append(row)
    result['nodes'] = projected
    return result


class _WireReply(Hold):
    def __init__(self, code):
        super().__init__('FIVE_RECOVERY_HTTP_' + code.upper().replace('-','_'))
        self.code = code


class _Response(panel._FixedResponse):
    def __init__(self, end, request):
        super().__init__(end)
        self.request = request

    def fill(self):
        if self.request is None or self.status is not None or self.buf:
            return super().fill()
        part = self.request._recv_opening(self.sock, panel._FIXED_LINE_LIMIT, self.remaining())
        panel._fixed_need(part, 'TRUNCATED')
        self.buf.extend(part)


def _http(method, path, headers, body, end, sent, *, request=None, diagnose_preview=False):
    """Stock bounded panel frame reader with an original empty-EOF witness."""
    if request is not None:
        request._live()
    reader = _Response(end,request)
    conn = http.client.HTTPConnection(panel.LO, panel.PORTS['panel'], timeout=reader.remaining())
    connected = False
    try:
        if request is None:
            conn.connect()
        else:
            # The endpoint is the fixed numeric panel loopback. Do not let
            # HTTPConnection create or replace a socket outside this owner.
            conn.auto_open = 0
            conn.sock = socket.socket(socket.AF_INET,socket.SOCK_STREAM)
            request._attach(conn.sock)
            conn.sock.settimeout(reader.remaining())
            conn.sock.connect((panel.LO,panel.PORTS['panel']))
            conn.sock.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
        connected = True
        send = conn.send
        def bounded(data):
            if request is not None:
                request._live()
            conn.sock.settimeout(reader.remaining())
            send(data)
        conn.send = bounded
        conn.request(method, path, body, headers)
        sent()
        status, meta, raw = reader.response(conn.sock, wizard=True)
        if request is not None:
            request._live()
        content = (meta.get('content-type') or '').partition(';')[0].lower().strip()
        if status != 200 and not (diagnose_preview and status==409 and content=='application/json' and raw):
            return status, None
        require(content == 'application/json' and bool(raw), 'HTTP_JSON')
        payload = panel._five_json(raw)
        require(type(payload) is dict, 'HTTP_JSON')
        return status, payload
    except panel._FixedHTTPRefusal as exc:
        if request is not None:
            request._live()
        if str(exc) == 'PANEL_HTTP_TIMEOUT':
            raise _WireReply('timeout') from None
        if str(exc) == 'PANEL_HTTP_TRUNCATED':
            opening_eof = reader.status is None and not reader.buf and (request is None or request.eof_ns is not None)
            raise _WireReply('eof' if opening_eof else 'partial') from None
        raise _WireReply('protocol') from None
    except TimeoutError:
        if request is not None:
            request._live()
        raise _WireReply('timeout') from None
    except (OSError, http.client.HTTPException, ValueError, RecursionError, panel._ExerciseRefusal):
        if request is not None:
            request._live()
        raise _WireReply('io' if connected else 'connect') from None
    finally:
        if request is not None:
            request._detach(conn.sock)
        conn.close()


class Dispatch:
    """One original request. Its worker alone closes the owned socket."""
    def __init__(self, op, send, deadline):
        self.operation_id, self._send = op, send
        self._lock, self.sent_ns, self.returned_ns = Lock(), None, None
        self._deadline, self._socket, self._aborted = deadline, None, False
        self._response_started = False
        self._eof_ns = self._eof_begin_ns = self._pending_ns = None
        self.result = None

    @property
    def deadline(self):
        return self._deadline

    @property
    def eof_ns(self):
        with self._lock:
            return self._eof_ns

    def _check_live(self):
        if self._aborted:
            raise _WireReply('aborted')
        if time.monotonic()>=self._deadline:
            raise _WireReply('timeout')

    def _live(self):
        with self._lock:
            self._check_live()

    def _attach(self, sock):
        with self._lock:
            self._check_live()
            self._socket = sock

    def _detach(self, sock):
        with self._lock:
            if self._socket is sock:
                self._socket = None

    def abort(self):
        """Idempotent cancellation, even before connect; never drain or retry."""
        with self._lock:
            if self._aborted or self.returned_ns is not None:
                return
            self._aborted = True
            if self._socket is not None:
                try:
                    self._socket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass  # Not yet connected (or already gone); worker owns close.

    def _sent(self):
        with self._lock:
            self._check_live()
            self.sent_ns = time.monotonic_ns()

    def _recv_opening(self, sock, size, timeout):
        # Wait outside the lock so abort can wake the original socket. Use
        # a nonblocking recv under it so pending cannot race EOF publication.
        with selectors.DefaultSelector() as ready:
            ready.register(sock,selectors.EVENT_READ)
            if not ready.select(timeout):
                raise _WireReply('timeout')
        with self._lock:
            self._check_live()
            require(self._socket is sock and self.sent_ns is not None, 'HTTP_OWNER')
            sock.setblocking(False)
            try:
                before = time.monotonic_ns()
                part = sock.recv(size)
                if part==b'':
                    at = time.monotonic_ns()  # native recv observation, never handler return
                    self._check_live()
                    self._eof_begin_ns,self._eof_ns = before,at
                else:
                    self._response_started = True
                return part
            finally:
                sock.setblocking(True)

    def require_pending(self):
        """Use inside the panel's last pre-signal callback, exactly once."""
        with self._lock:
            require(not self._aborted and self._pending_ns is None and self._socket is not None and
                    self.sent_ns is not None and self._eof_ns is None and self.returned_ns is None and
                    not self._response_started and time.monotonic()<self._deadline, 'CUT_UNPROVED')
            with selectors.DefaultSelector() as ready:
                ready.register(self._socket,selectors.EVENT_READ)
                require(not ready.select(0), 'CUT_UNPROVED')
            self._pending_ns = time.monotonic_ns()

    def require_cut(self, signal_ns):
        """Return original recv EOF only after the pending-to-signal join."""
        with self._lock:
            # The pre-recv bound rules out descheduling after recv making
            # an earlier EOF look later than the signal's return.
            require(type(signal_ns) is list and len(signal_ns)==2 and all(type(v) is int for v in signal_ns) and
                    not self._aborted and self._pending_ns is not None and self._eof_ns is not None and
                    self.result is not None and self.result.get('status')=='eof' and
                    self.sent_ns<self._pending_ns<=signal_ns[0]<signal_ns[1]<=self._eof_begin_ns<=
                    self._eof_ns<=self.returned_ns, 'CUT_UNPROVED')
            return self._eof_ns

    def __call__(self):
        with self._lock:
            send, self._send = self._send, None
        require(send is not None, 'DISPATCH_REPLAY')
        try:
            result = send(self)
            with self._lock:
                self._check_live()
                self.result = result
                self.returned_ns = time.monotonic_ns()
            return result
        except BaseException:
            with self._lock:
                self.returned_ns = time.monotonic_ns()
            raise


# Fixed source, transported on the already enrolled R1 key/endpoint (no
# uploads). All raw file bytes and native metadata parsing stay in R1.
_NATIVE = r'''
import hashlib,json,os,pwd,re,stat,subprocess,sys
from pathlib import Path

BOOT='/proc/sys/kernel/random/boot_id'
JOURNAL='/run/celerity-rebuild-ordinary-apply.json'
VAULT='/var/lib/celerity-rebuild-l2tp-direct'
SYSTEM='/etc/systemd/system'
MAIN='/usr/local/etc/xray/config.json'
BRIDGE='/usr/local/etc/xray-bridge/config.json'
ELF='/usr/local/bin/xray'
UINT=r'(?:0|[1-9][0-9]{0,23})'
UUID=r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'
PENDING={'intent','pair','restart-attempt','restart-settled'}
FINAL={'returned','applied'}

def need(result):
    if not result: raise ValueError()

def match(pattern,value):
    return type(value) is str and re.fullmatch(pattern,value) is not None

def walk(pairs):
    row=dict(pairs); need(len(row)==len(pairs)); return row

def load(raw):
    row=json.loads(raw,object_pairs_hook=walk)
    need(type(row) is dict and json.dumps(row,sort_keys=True,separators=(',',':'),allow_nan=False).encode()==raw)
    return row

def name_stamp(st):
    return st.st_dev,st.st_ino,st.st_ctime_ns,st.st_mtime_ns,st.st_size,st.st_nlink,st.st_uid,st.st_gid,st.st_mode

def file(path,limit,private=False):
    try: fd=os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_NOATIME)
    except FileNotFoundError: return None,None
    with os.fdopen(fd,'rb') as handle:
        first=os.fstat(fd)
        allowed_uid=(0,pwd.getpwnam('nobody').pw_uid) if path in (MAIN,BRIDGE) else (0,)
        need(stat.S_ISREG(first.st_mode) and first.st_uid in allowed_uid and first.st_nlink==1 and 0<first.st_size<=limit
             and (first.st_gid==0 and stat.S_IMODE(first.st_mode)==0o600 if private else not first.st_mode & 0o7022))
        need(not os.listxattr(fd))
        raw=handle.read(first.st_size+1)
        need(len(raw)==first.st_size)
        try: later=name_stamp(os.stat(path,follow_symlinks=False))
        except FileNotFoundError: return None,None
        if name_stamp(first)!=name_stamp(os.fstat(fd)) or name_stamp(first)!=later: return None,None
    return first,raw

def secure_dir(path):
    value=os.stat(path,follow_symlinks=False)
    need(stat.S_ISDIR(value.st_mode) and value.st_uid==0 and value.st_gid==0 and stat.S_IMODE(value.st_mode)==0o700)

def sha(raw): return hashlib.sha256(raw).hexdigest()

def start(pid):
    try: row=Path('/proc/'+str(pid)+'/stat').read_bytes()
    except (FileNotFoundError,ProcessLookupError): return None
    head,mid,tail=row.rpartition(b') ')
    need(mid and head.startswith(str(pid).encode()+b' (') and len(tail.split())>=20)
    ticks=tail.split()[19].decode('ascii')
    need(match(UINT,ticks) and ticks!='0')
    return ticks

def lock_writer():
    # Observe without acquiring even a shared flock or dispatching a product
    # reader. The stock DIRECT publisher holds LOCK_EX on this exact inode.
    st=os.stat(SYSTEM,follow_symlinks=False)
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode & 0o022)
    rows=Path('/proc/locks').read_text().splitlines()
    owners=[]
    for line in rows:
        p=line.split()
        if len(p)!=8 or p[1:4]!=['FLOCK','ADVISORY','WRITE']: continue
        d=p[5].split(':')
        if (int(d[0],16),int(d[1],16),int(d[2]))!=(os.major(st.st_dev),os.minor(st.st_dev),st.st_ino): continue
        pid=int(p[4]); need(pid>1)
        birth=start(pid)
        if birth is not None:
            proc='/proc/'+str(pid)
            try:
                need(os.stat(proc).st_uid==0 and os.path.samefile(proc+'/exe','/usr/bin/python3'))
            except FileNotFoundError:
                continue
            if start(pid)==birth: owners.append(dict(pid=pid,startTicks=birth))
    need(len(owners)<=1)
    return owners[0] if owners else None

def native(op):
    st,raw=file(JOURNAL,4096,private=True)
    if raw is None: return None
    row=load(raw)
    if row.get('operationId')!=op: return None
    stage,boot,bid,state=(row.get(k) for k in ('stageId','boot','backupId','state'))
    need(match(UUID,stage) and boot==args['boot'] and match('[a-f0-9]{32}',bid) and state in PENDING|FINAL)
    keys={'operationId','stageId','boot','backupId','state','manifest'}
    need(set(row)==keys if state in PENDING else (set(row)==keys|{'preimage'} if state=='returned'
        else set(row) in (keys|{'units'},keys|{'units','launchProof'})))
    secure_dir(VAULT); secure_dir(VAULT+'/'+bid)
    mst,manifest=file(VAULT+'/'+bid+'/manifest.json',32*1024**2,private=True)
    if mst is None: return None
    pin=[{'data':sha(manifest),'mode':stat.S_IMODE(mst.st_mode),'gid':mst.st_gid},[mst.st_dev,mst.st_ino,mst.st_ctime_ns]]
    if row['manifest']!=pin: return None  # manifest published ahead of rebound witness; never a cut
    backing=load(manifest)
    need(backing.get('backupId')==bid and 'accountMapPorts' not in backing and
         backing['runtime'].get('boot',backing['before']['boot'])==boot)
    if state in PENDING:
        pending=backing.get('applyPending')
        need(backing.get('phase')=='apply-profiles-pending' and type(pending) is dict
             and pending.get('phase')=='ordinary-apply-recovery-v1' and pending.get('nodeId')==args['node']
             and pending.get('bridgeActive') is False and 'accountMap' not in pending)
        binding=pending.get('recovery')
        need(type(binding) is dict and all(binding.get(k)==row[k] for k in ('operationId','stageId','boot')))
    else:
        need('applyPending' not in backing and (backing.get('phase')=='installed' or
             match(r'installed-chap-v2:[a-f0-9]{32}',backing.get('phase'))))
    writer=lock_writer()
    reread,rdata=file(JOURNAL,4096,private=True)
    if rdata!=raw or name_stamp(reread)!=name_stamp(st): return None
    if name_stamp(os.stat(VAULT+'/'+bid+'/manifest.json',follow_symlinks=False))!=name_stamp(mst):return None
    prior=args.get('writer')
    return dict(operationId=op,stageId=stage,boot=boot,state=state,journalSha256=sha(raw),manifestSha256=pin[0]['data'],
                manifestGeneration=[str(v) for v in pin[1]], writer=writer,
                originalWriterGone=prior is not None and writer is None and start(prior['pid'])!=prior['startTicks'])

def xray():
    fields=('ActiveState','SubState','MainPID','InvocationID','Job','NeedDaemonReload')
    def unit(unit,path):
        result=subprocess.run(['/usr/bin/systemctl','show','--all',*('-p'+k for k in fields),'--',unit],
            stdin=subprocess.DEVNULL,capture_output=True,timeout=args['commandSeconds'])
        need(result.returncode in (0,1,4) and not result.stderr and len(result.stdout)<=8192)
        lines=result.stdout.decode('ascii').splitlines()
        props=dict(line.split('=',1) for line in lines)
        need(len(lines)==len(props) and props.keys()==set(fields))
        st,raw=file(path,16*1024**2)
        act,sub,pid,inv,job,reload=(props[k] for k in fields)
        need(act in ('active','inactive','activating','deactivating','failed','reloading')
             and match(r'[a-z][a-z-]{0,39}',sub) and match(UINT,pid)
             and (not inv or match('[a-f0-9]{32}',inv)) and (not job or match(UINT,job)) and reload in ('yes','no'))
        ticks=None
        if pid!='0':
            need(os.readlink('/proc/'+pid+'/exe')==ELF)
            ticks=start(int(pid)); need(ticks is not None)
        return dict(active=act,sub=sub,pid=int(pid),invocation=inv,startTicks=ticks,job=int(job or 0),
            reload=reload=='yes', profileSha256=sha(raw) if raw is not None else None,
            generation=[str(x) for x in name_stamp(st)[:4]] if st is not None else None)
    def slots(): return dict(main=unit('xray.service',MAIN),bridge=unit('xray-bridge.service',BRIDGE))
    before=slots()
    pid=before['main']['pid']; port=args['port']
    run=subprocess.run(['/usr/bin/ss','-H','-ltnp','sport = :'+str(port)],stdin=subprocess.DEVNULL,
                       capture_output=True,timeout=args['commandSeconds'])
    need(run.returncode==0 and not run.stderr and len(run.stdout)<=16384)
    accepted=[]
    for line in run.stdout.decode('ascii').splitlines():
        parts=line.split(); need(len(parts)>=5 and parts[0]=='LISTEN' and parts[3].endswith(':'+str(port)))
        owners=set(int(n) for n in re.findall(r'\bpid=([1-9][0-9]*)',line))
        need(owners)
        accepted.append(owners=={pid})
    after=slots(); need(before==after)
    return dict(**after,geoPort=port,geoListener='absent' if not accepted else 'main' if all(accepted) else 'foreign')

def entry():
    global args
    raw=sys.stdin.buffer.read(2049); need(0<len(raw)<=2048)
    args=json.loads(raw,object_pairs_hook=walk)
    boot,dmi,op=(args[k] for k in ('boot','dmi','op'))
    need(set(args)=={'boot','dmi','op','port','node','xray','writer','commandSeconds'} and match(UUID,op)
         and match('[a-f0-9]{24}',args['node']) and type(args['port']) is int and 1024<=args['port']<=65535
         and type(args['xray']) is bool and 0<args['commandSeconds']<=30)
    def check():
        need(os.geteuid()==0 and Path('/proc/1/comm').read_text().strip()=='systemd'
             and os.stat('/').st_dev==os.stat('/dev/vda1').st_rdev
             and Path(BOOT).read_text().strip()==boot
             and Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower()==dmi)
    check()
    result=dict(journal=native(op))
    if args['xray']: result['xray']=xray()
    check()
    print(json.dumps(result,separators=(',',':')))

if __name__=='__main__':
    try: entry()
    except Exception: sys.exit(70)
'''


def _native_read(role, port, op, timeout, *, node, xray=False, writer=None):
    from vm_guest import ssh_argv
    deadline = time.monotonic() + timeout
    command = 'exec ' + shlex.join(('/usr/bin/env','-i','LC_ALL=C','/usr/bin/python3','-IB','-c',_NATIVE))
    try:
        proc = subprocess.run([*ssh_argv('R1'), command], env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},
            input=encode(dict(boot=role['boot'],dmi=role['dmi'],op=op,port=port,node=node,xray=xray,writer=writer,
                              commandSeconds=min(timeout,scaled(3)))),
            timeout=max(0.001,deadline-time.monotonic()), capture_output=True)
        require(proc.returncode==0 and not proc.stderr and 0<len(proc.stdout)<=8192, 'NATIVE_REPLY')
        row = panel._five_json(proc.stdout)
    except (OSError, subprocess.TimeoutExpired, ValueError, panel._ExerciseRefusal):
        raise Hold('FIVE_RECOVERY_NATIVE_IO') from None
    require(type(row) is dict and row.keys()==({'journal','xray'} if xray else {'journal'}), 'NATIVE_REPLY')
    if (j:=row['journal']) is not None:
        require(type(j) is dict and j.keys()=={'operationId','stageId','boot','state','journalSha256','manifestSha256',
                                              'manifestGeneration','writer','originalWriterGone'} and
                (j['operationId'],j['boot'])==(op,role['boot']) and literal(UUID,j['stageId']) and j['state'] in PHASES and
                all(literal(SHA,j[k]) for k in ('journalSha256','manifestSha256')) and
                type(j['manifestGeneration']) is list and len(j['manifestGeneration'])==3 and
                all(literal(r'[0-9]{1,24}',v) for v in j['manifestGeneration']) and
                type(j['originalWriterGone']) is bool, 'NATIVE_JOURNAL')
        w=j['writer']
        require(w is None or type(w) is dict and w.keys()=={'pid','startTicks'} and type(w['pid']) is int and
                1<w['pid']<2**31 and literal(r'[1-9][0-9]{0,23}',w['startTicks']), 'NATIVE_WRITER')
    if xray:
        view=row['xray']
        require(type(view) is dict and view.keys()=={'main','bridge','geoPort','geoListener'} and
                view['geoPort']==port and view['geoListener'] in ('main','absent','foreign'), 'XRAY_REPLY')
        for label in ('main','bridge'):
            u=view[label]
            require(type(u) is dict and u.keys()=={'active','sub','pid','invocation','startTicks','job','reload',
                    'profileSha256','generation'} and u['active'] in ('active','inactive','activating','deactivating',
                    'failed','reloading') and literal(r'[a-z][a-z-]{0,39}',u['sub']) and
                    all(type(u[k]) is int and 0<=u[k]<2**31 for k in ('pid','job')) and
                    (u['invocation']=='' or literal(r'[0-9a-f]{32}',u['invocation'])) and type(u['reload']) is bool and
                    (literal(r'[1-9][0-9]{0,23}',u['startTicks']) if u['pid'] else u['startTicks'] is None) and
                    (literal(SHA,u['profileSha256']) and type(u['generation']) is list and len(u['generation'])==4 and
                    all(literal(r'[0-9]{1,24}',v) for v in u['generation']) if u['profileSha256'] is not None else
                    u['generation'] is None), 'XRAY_UNIT')
    return row


_MONGO = r'''
const {readFileSync} = require('node:fs');
const {createHash} = require('node:crypto');
const {MongoClient} = require('mongodb');
const {linkSnapshotBytes} = require('./src/services/rebuildLinkSnapshot');
const {validIntent} = require('./src/services/rebuildOnlineDeleteRecovery');
const {validPanelLifetime} = require('./src/services/rebuildDeletePanelLifetime');
const {uri,name,replica,member,op,r1,target,ids,ms,snapshot=false} = JSON.parse(readFileSync(0,'utf8'));
const uuid = s => typeof s === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(s);
const oid = s => typeof s === 'string' && /^[a-f0-9]{24}$/.test(s);
const hex = s => typeof s === 'string' && /^[a-f0-9]{64}$/.test(s);
const need = b => { if (!b) throw Error(); };
const sha = raw => createHash('sha256').update(raw).digest('hex');
const status = s => ['running','unknown','succeeded','failed','rolled-back','not-dispatched'].includes(s);
const now = date => date instanceof Date && Number.isSafeInteger(+date) && +date > 0 ? +date : null;
const typed = /^(?:[a-z0-9]+-){0,8}[a-z0-9]+$/;
const client = new MongoClient(uri,{retryReads:false,retryWrites:false, readPreference:'primary',
    readConcern:{level:'majority'},maxPoolSize:2,serverSelectionTimeoutMS:ms,timeoutMS:ms,
    appName:'c3-testb-five-recovery-read'});
(async () => {
    need(uuid(op) && ids.length===3 && ids.every(oid) && ids.includes(target) && oid(r1) && typeof snapshot==='boolean');
    try {
        const db = client.db(name), admin = db.admin();
        const check = async () => {
            const hello=await admin.command({hello:1});
            const cfg=await admin.command({replSetGetConfig:1,commitmentStatus:true});
            need(hello.isWritablePrimary===true && hello.me===member && hello.primary===member &&
                hello.hosts?.length===1 && hello.hosts[0]===member && cfg.commitmentStatus===true &&
                cfg.config?._id===hello.setName && String(cfg.config.settings.replicaSetId)===replica);
        };
        const opts={readPreference:'primary',readConcern:{level:'majority'},timeoutMS:ms};
        const lockRow = () => db.collection('c3_rebuild_locks').findOne({_id:'apply'},opts);
        const operation = () => db.collection('rebuild_operations').findOne({_id:op},{...opts,projection:{
            _id:1,kind:1,status:1,updatedAt:1,current:1,ordinaryRecoveryStages:1,ordinaryRecoveryDispatch:1,deleteRelease:1}});
        function locks(row) {
            if (row===null) return {locked:false};
            need(row._id==='apply' && uuid(row.token) && now(row.heartbeat)!==null && typeof row.allowStaleUnlock==='boolean');
            let out={locked:true,ownerSha256:sha(row.token),heartbeatMs:+row.heartbeat,staleEligible:false,kind:'other'};
            if(row.onlineDelete!==undefined){
                const d=row.onlineDelete;
                need(Object.keys(row).length===5 && row.allowStaleUnlock===false && validIntent(d) && d.nodes.length<=5 &&
                    d.writer.pid===1 && typeof d.writer.instance==='string' && validPanelLifetime(d.writer.lifetime));
                const r=d.nodes.find(n=>n.nodeId===r1);
                need(r && r.bound===true && ['ready','staging','staged','preparing','prepared','sending','done'].includes(r.phase)
                     && d.operationId===op && d.linkId===target);
                out={...out,kind:'online-delete',operationId:op,linkId:target,phase:r.phase,db:d.db,drained:d.drained,
                    panel:{boot:d.writer.boot,pid:d.writer.pid,startTicks:d.writer.birth,namespace:d.writer.namespace,
                        lock:[d.writer.lifetime.dev,d.writer.lifetime.ino]}};
            } else if(Object.keys(row).sort().join(',')==='_id,allowStaleUnlock,heartbeat,token' && row.allowStaleUnlock) {
                out={...out,kind:'ordinary',staleEligible:true};
            } else if(row.healthOnly===true) out.kind='health';
            return out;
        }
        function project(o) {
            if(o===null)return null;
            need(o._id===op && ['apply','delete','preview','link-draft'].includes(o.kind) && status(o.status));
            const stages=o.ordinaryRecoveryStages??[];
            need(Array.isArray(stages) && stages.length<=5 && stages.every(s=>oid(s.nodeId)&&uuid(s.stageId)&&hex(s.authority)));
            const selected=stages.filter(s=>s.nodeId===r1); need(selected.length<=1);
            const actions=o.ordinaryRecoveryDispatch?.[r1]??{};
            need(Object.keys(actions).every(k=>['return','restart','complete'].includes(k)&&actions[k]===true));
            const release=o.deleteRelease??null; need([null,'not-committed','committed'].includes(release));
            const phase=o.current?.phase??o.current?.step??null;
            need(phase===null || typeof phase==='string'&&phase.length<=64&&typed.test(phase));
            return {operationId:op,kind:o.kind,status:o.status,phase,updatedMs:now(o.updatedAt),
                stageId:selected[0]?.stageId??null,nodeIds:stages.map(s=>s.nodeId).sort(),claimed:Object.keys(actions).sort(),release};
        }
        function link(row) {
            const id=String(row._id), source=String(row.portalNode), destination=String(row.bridgeNode);
            need(ids.includes(id) && oid(source) && oid(destination) && Number.isSafeInteger(row.tunnelPort) &&
                 Number.isSafeInteger(row.priority) && row.active===true && ['deployed','online','offline','error','pending'].includes(row.status));
            const {rebuildApplyEpoch,rebuildAppliedMainSha256,rebuildDesiredEdited,...business}=row;
            const a=row.rebuildApplied;
            need(row.mode==='reverse' && row.tunnelProtocol==='vless' && a && Object.keys(a).length===5 &&
                 String(a.listener)===source && a.mode==='reverse' && a.protocol==='vless' &&
                 a.port===row.tunnelPort && a.uuid===row.tunnelUuid && uuid(a.uuid));
            const {geoRouting} = row;
            // Raw BSON, link UUIDs, tunnel keys and unbounded strings never leave the reader.
            const geo=id===target && geoRouting?.enabled===true && Array.isArray(geoRouting.domains)
                && Array.isArray(geoRouting.geoip) && geoRouting.geoip.length===0
                && geoRouting.domains.length<=2 && geoRouting.domains.every(d=>typeof d==='string'&&/^full:[a-z0-9.-]{1,100}$/.test(d))
                ? geoRouting.domains : null;
            need(rebuildApplyEpoch==null||typeof rebuildApplyEpoch==='string'&&/^[a-f0-9]{32}$/.test(rebuildApplyEpoch));
            need(rebuildAppliedMainSha256==null||hex(rebuildAppliedMainSha256));
            return {id,source,destination,port:row.tunnelPort,priority:row.priority,applied:true,
                epoch:rebuildApplyEpoch??null,mainSha256:rebuildAppliedMainSha256??null,edited:rebuildDesiredEdited===true,
                businessSha256:sha(linkSnapshotBytes(row)),policySha256:sha(linkSnapshotBytes(business)),geo};
        }
        async function openingSnapshot(links) {
            const rows = await db.collection('c3_rebuild_applied_profile_snapshots').find({}, {
                ...opts,limit:2,projection:{_id:1,version:1,nodes:1,links:1,'profiles.nodeId':1,
                    'profiles.profile':1,'profiles.sha256':1,'profiles.installBaseMainSha256':1}}).toArray();
            need(rows.length===1);
            const [row] = rows, sorted = a => JSON.stringify([...a].sort());
            const nodes = [...new Set(links.flatMap(l=>[l.source,l.destination]))];
            need(row._id===[...ids].sort()[0] && row.version==='rebuild-short-link-scope-v2' && nodes.length===4 &&
                sorted(row.nodes.map(n=>n[0]))===sorted(nodes) && sorted(row.links.map(l=>l[0]))===sorted(ids) &&
                row.links.every(([id,epoch,hash])=>typeof epoch==='string' && /^[a-f0-9]{32}$/.test(epoch) && hex(hash) &&
                    links.some(l=>l.id===id && l.epoch===epoch && l.mainSha256===hash)));
            const slots=nodes.flatMap(n=>['main','bridge'].map(p=>`${n}:${p}`));
            need(row.profiles.every(p=>hex(p.sha256)) &&
                sorted(row.profiles.map(p=>`${p.nodeId}:${p.profile}`))===sorted(slots));
            const pin=row.profiles.find(p=>p.nodeId===r1 && p.profile==='main');
            need(hex(pin.installBaseMainSha256) && pin.installBaseMainSha256!==pin.sha256 &&
                row.profiles.every(p=>p===pin||!Object.hasOwn(p,'installBaseMainSha256')));
            return {nodeId:pin.nodeId,profile:pin.profile,sha256:pin.sha256,installBaseMainSha256:pin.installBaseMainSha256};
        }
        await check();
        // No transaction or writer API. Two identical PRIMARY+majority
        // bookends reject movement across this bounded independent observation.
        const read = async () => {
            const lock=locks(await lockRow()), status=project(await operation());
            const links=(await db.collection('cascadelinks').find({}, {...opts,limit:4}).sort({_id:1}).toArray()).map(link);
            return {lock,status,links,...(snapshot&&{snapshot:await openingSnapshot(links)})};
        };
        const first=await read(), next=await read();
        const head=JSON.stringify(first); need(head===JSON.stringify(next));
        await check();
        await new Promise((resolve,reject)=>process.stdout.write(head,error=>error?reject(error):resolve()));
    } finally { await client.close(); }
})().catch(()=>{process.exitCode=1;});
'''


def majority_reader(runtime, app, env, uid, *, uri, db, replica, verify, r1, target, ids):
    """Bind only to the original enrolled Mongo, never an arbitrary URI."""
    from vm_timing import environment
    member = f'{panel.LO}:{panel.PORTS["mongo"]}'
    require(literal(r'c3_testb_[a-f0-9]{24}',db) and literal(OID,replica) and
            uri==f'mongodb://{member}/{db}?replicaSet=testb_{db[9:]}&w=majority' and
            literal(OID,r1) and literal(OID,target) and len(set(ids))==3 and all(literal(OID,i) for i in ids) and
            target in ids and callable(verify), 'MONGO_BINDING')

    def read(op, timeout, *, snapshot=False):
        require(literal(UUID,op) and 0<timeout<=scaled(15) and type(snapshot) is bool, 'MONGO_SCOPE')
        verify()
        wire = encode(dict(uri=uri,name=db,replica=replica,member=member,op=op,r1=r1,target=target,ids=list(ids),
                           ms=max(10,int(min(timeout,scaled(4))*1000)),snapshot=snapshot))
        try:
            proc = subprocess.run([runtime/'bin/node','-e',_MONGO],cwd=app,env={**env,**environment()},user=uid,group=uid,
                 extra_groups=() if uid is not None else None,input=wire,capture_output=True,timeout=timeout,umask=0o077)
            verify()
            require(proc.returncode==0 and not proc.stderr and 0<len(proc.stdout)<=8192, 'MONGO_REPLY')
            raw=panel._five_json(proc.stdout)
        except (OSError,subprocess.TimeoutExpired,ValueError,panel._ExerciseRefusal):
            raise Hold('FIVE_RECOVERY_MONGO_IO') from None
        require(type(raw) is dict and raw.keys()==({'status','lock','links'} | ({'snapshot'} if snapshot else set())) and
                type(raw['links']) is list, 'MONGO_REPLY')
        return raw
    return read


def admit_native(view):
    # Stock ordinaryRecoveryStage() refuses an active desired BRIDGE; DELETE
    # also refuses an active preimage BRIDGE. DIRECT's exact-preimage Return
    # demands a quiet live BRIDGE, and its I2 actions require bridgeActive=false.
    # The stock Rebuild composer puts a relay's reverse transit on MAIN (unlike
    # legacy layouts). Inspect the real loaded slot instead of assuming either.
    b = view['bridge']
    require((b['active'],b['sub'],b['pid'],b['job'],b['reload'])==('inactive','dead',0,0,False),
            'ACTIVE_R1_BRIDGE')


class Wire:
    """One exact Geo edge, finite recovery-only stock HTTP, no process signals.

    `owner` is the captured Baseline (`plan`, `links`, `apply_operation_id`).
    `preview`/`recovery` return public projections; original object identity is
    the one-use continuation into dispatch/action/release. `retry` reserves a
    fresh Preview/dispatch. Call the returned handle once (blocking HTTP).
    Only `journal`, `observe`, and the handle do not require a live panel.
    The coordinator is responsible for joining cut, EOF, and successor waits.
    """
    def __init__(self, session, context, owner, target, *, operation):
        require(isinstance(session,panel.PanelSession) and literal(OID,target) and operation in ('apply','delete'), 'WIRE_SCOPE')
        self.operation = operation
        self.deadline = math.inf
        plan = owner.plan
        self._nodes = {plan.portal,plan.primary,plan.geo,plan.default}
        require(len(self._nodes)==4 and all(literal(OID,n) for n in self._nodes), 'WIRE_ROSTER')
        self._session,self._context,self._thread = session,context,get_ident()
        self._role = dict(context.roles['R1'])
        require(self._role.get('role')=='R1' and literal(BOOT,self._role.get('boot')) and
                literal(BOOT,self._role.get('dmi')), 'R1_BOOT')
        self.target,self.node_id,self.geo_id = target,plan.primary,plan.geo
        self._portal_id = plan.portal
        self._geo_domain = 'full:'+plan.geo_target.host
        require(literal(r'full:[a-z0-9.-]{1,100}',self._geo_domain) and self._geo_domain!=GEO_CANARY,
                'EXACT_GEO_DOMAIN')
        expected = {(plan.portal,plan.primary),(plan.primary,plan.geo),(plan.primary,plan.default)}
        by_role={'P':plan.portal,'R1':plan.primary,'A':plan.geo,'B':plan.default}
        require(all(listener in by_role and dialer in by_role for dialer,listener,_,_,_ in owner.links), 'WIRE_ROSTER')
        self._links = {lid:(by_role[listener],by_role[dialer],port) for dialer,listener,port,lid,_ in owner.links}
        require(len(self._links)==3 and {(s,d) for s,d,_ in self._links.values()}==expected and
                all(literal(OID,lid) and type(port) is int and 1024<=port<=65535
                    for lid,(_,_,port) in self._links.items()) and
                self._links.get(target,())[:2]==(plan.primary,plan.geo), 'EXACT_GEO_EDGE')
        self._port = self._links[target][2]
        self._opening = owner.apply_operation_id
        require(literal(UUID,self._opening), 'OPENING_OPERATION')
        # Capture verified this exact installed snapshot against the original
        # Apply markers. Retain both independently accepted epochs, never a
        # fallback from installBaseMainSha256 to the installed sha256.
        original = getattr(session,'_simple_fork_baseline_ack',None)
        require(owner is getattr(session,'_simple_fork_captured',None) and owner.snapshot_verified is True and
                original is not None and original.apply_operation_id==self._opening and original.plan is plan and
                tuple(row[:4] for row in original.links)==tuple(row[:4] for row in owner.links), 'OPENING_SNAPSHOT')
        def relay_pin(rows):
            pins = {pin for _,listener,_,_,pin in rows if listener=='R1'}
            require(len(pins)==1 and literal(SHA,next(iter(pins))), 'OPENING_SNAPSHOT')
            return next(iter(pins))
        base, installed = relay_pin(original.links), relay_pin(owner.links)
        require(base!=installed, 'OPENING_SNAPSHOT')
        self._opening_hashes = base,installed
        self._lease = getattr(context,'recovery_remaining',None)
        bind = getattr(context,'bind_recovery_observer',None)
        require(callable(bind) and callable(self._lease), 'INDEPENDENT_OBSERVER_UNBOUND')
        require(not getattr(session,'_five_recovery_wire',None) and not session._unknown, 'WIRE_REPLAY')
        session.check()
        self._mongo = bind(majority_reader,r1=self.node_id,target=target,ids=tuple(sorted(self._links)))
        require(callable(self._mongo), 'MONGO_BINDING')
        session._five_recovery_wire = self
        self._op = {self._opening:'apply'}
        self._spent = set()
        self._dispatches = {}
        self._cut = {}
        self._phase = 'fresh'
        self._pending = self._preview = self._report = None
        self._edited = self._closing = None
        self._journal_open, self._observed = {}, {}
        self._baseline_fenced = self._wire_error = False

    def _own(self):
        require(self._thread==get_ident() and getattr(self._session,'_five_recovery_wire',None) is self, 'WIRE_OWNER')

    def _left(self, seconds):
        left = min(self._lease(),scaled(seconds),self.deadline-time.monotonic())
        require(left>0, 'WIRE_BUDGET')
        return left

    def _headers(self, write, op=None):
        s = self._session
        require(type(s._cookie) is str and s._cookie and type(s._csrf) is str and s._csrf, 'WIRE_AUTH')
        out = {'Connection':'close','Accept':'application/json','Cookie':s._cookie,
               'Sec-Fetch-Site':'same-origin','Origin':f'http://{panel.LO}:{panel.PORTS["panel"]}'}
        if write:
            out.update({'Content-Type':'application/json','X-CSRF-Token':s._csrf})
        if op is not None:
            out.update({'X-Rebuild-Operation-Id':op,'X-Rebuild-Operation-Journal':'1'})
        return out

    def _send(self, slot, method, path, body=None, *, op=None, cap=30, expected_cut=False, reserve=False,
              deadline=None, missing=False):
        # Private fixed use sites below construct every accepted method/path/
        # body. No global route gate, session reset, generic authorized caller,
        # or caller-supplied header, confirmation token, ID or payload API.
        self._own()
        s = self._session
        require(not self._wire_error and self._pending is None and
                (not s._unknown or (self._baseline_fenced and bool(self._cut))), 'WRITE_UNKNOWN')
        end = time.monotonic()+min(s.check(),self._left(cap))
        if deadline is not None:
            end = min(end,deadline)
        write = method!='GET'
        require(not missing or not write, 'WIRE_READ_ONLY')
        data = None if body is None else encode(body)
        headers = self._headers(write,op)
        if write:
            require(slot not in self._spent and (op is None or op not in s._operations), 'WIRE_REPLAY')
            key = method,path,hashlib.sha256(data).digest()
            # A fresh stock Preview can have identical request bytes; a fresh
            # dispatch can also get the same deterministic signature after an
            # exact Return. Only the after-release phase owns that continuation.
            require(key not in s._spent or (slot[0] in ('preview','dispatch') and slot[-1]==2 and
                    key in getattr(self,'_first_pairs',set())), 'SESSION_REPLAY')
            self._spent.add(slot)
            if slot[0] in ('preview','dispatch') and slot[-1]==1:
                self._first_pairs = getattr(self,'_first_pairs',set()) | {key}
            s._spent.add(key)
            if op is not None:
                s._operations.add(op)

        def call(sent=lambda:None, *, request=None):
            try:
                opts = {'request':request} if request is not None else {}
                diagnose = slot is not None and slot[0]=='preview'
                if diagnose:
                    opts['diagnose_preview'] = True
                status, raw = _http(method,path,headers,data,end,sent,**opts)
                if missing and status==404:
                    s.check()
                    return None
                if diagnose:
                    _check_scoped_preview(status,raw)
                require(status==200, 'HTTP_STATUS')
                if not reserve:
                    s.check()
                return raw
            except _WireReply as exc:
                if expected_cut and exc.code=='eof' and request is not None and request.eof_ns is not None:
                    return None
                if write:
                    self._poison()
                raise
            except Exception:
                if write:
                    self._poison()
                raise

        return (call,end) if reserve else call()

    def _allocate(self, kind):
        op = str(uuid4())
        require(op not in self._op and op not in self._session._operations, 'OPERATION_REUSE')
        self._op[op] = kind
        return op

    def _poison(self):
        self._wire_error = self._session._unknown = True

    def _effect(self, ok, label):
        if not ok:
            self._poison()
            raise Hold('FIVE_RECOVERY_' + label)

    @contextmanager
    def _verify_effect(self):
        try:
            yield
        except Exception:
            self._poison()
            raise

    def rebind(self, successor_session):
        # vm_panel refreshes the credentials on the original session after
        # proving the successor; borrowing a new replay ledger is forbidden.
        self._own()
        require(successor_session is self._session and self._cut, 'SUCCESSOR_LEDGER')
        self._session.check()
        self._preview = self._report = None
        return self

    @property
    def session(self):
        return self._session

    def settled(self):
        self._own()
        return self._phase=='complete' and self._pending is None and len(self._cut)==1 and not self._wire_error

    def journal(self, op):
        require(self._op.get(op) in ('apply','delete'), 'JOURNAL_OPERATION')
        row = _native_read(self._role,self._port,op,self._left(5),node=self.node_id)['journal']
        if row is not None:
            self._journal_open[op] = row, encode(row), time.monotonic_ns()
        return row

    def observe(self, kind, op):
        return self._observe(kind,op)

    def _observe(self, kind, op, *, opening=False):
        require(self._op.get(op)==kind, 'OBSERVE_OPERATION')
        opened = time.monotonic_ns()
        cut = self._cut.get(op,{}).get('journal')
        witness = cut['writer'] if cut is not None else None
        native = _native_read(self._role,self._port,op,self._left(12),node=self.node_id,xray=True,writer=witness)
        db = self._mongo(op,self._left(10),**({'snapshot':True} if opening else {}))
        checked = _native_read(self._role,self._port,op,self._left(5),node=self.node_id,writer=witness)['journal']
        require(checked==native['journal'], 'JOIN_NATIVE_MOVEMENT')
        status, lock, rows = (db[k] for k in ('status','lock','links'))
        if status is not None:
            require(status['operationId']==op and status['kind']==kind and status['status'] in STATUSES
                    and set(status['nodeIds'])<={self.node_id}, 'JOIN_OPERATION')
        for row in rows:
            require(self._links.get(row['id'])==(row['source'],row['destination'],row['port']), 'JOIN_LINK')
        links = {row['id']:row for row in rows}
        survivors = set(self._links)-{self.target}
        require(len(links)==len(rows) and survivors<=links.keys()<=self._links.keys(), 'JOIN_LINK_ROSTER')
        xray = native['xray']
        require(xray['geoPort']==self._port and xray['geoListener'] in ('main','absent'), 'JOIN_LISTENER')
        if opening:
            base, installed = self._opening_hashes
            require(db.get('snapshot')==dict(nodeId=self.node_id,profile='main',sha256=installed,
                                            installBaseMainSha256=base) and
                    links.keys()==self._links.keys() and all(row['mainSha256']==base for row in links.values()
                        if row['source']==self.node_id) and xray['main']['profileSha256']==installed, 'OPENING_MAIN')
        if checked is not None:
            require(status is not None and status['stageId']==checked['stageId'], 'JOIN_STAGE')
        if cut is not None:
            require(checked is not None and checked['stageId']==cut['stageId'] and
                    checked['boot']==cut['boot'], 'JOIN_CUT_STAGE')
        snapshot = dict(journal=checked,lock=lock,status=status,link=links.get(self.target),xray=xray,
                        neighbors={lid:links[lid] for lid in sorted(survivors)},
                        readNs=[str(opened),str(time.monotonic_ns())])
        self._observed[op] = snapshot,encode(snapshot)
        return snapshot

    def public_journal(self, kind, op, *, deadline=None, missing=False):
        require(self._op.get(op)==kind, 'PUBLIC_OPERATION')
        raw = self._send(None,'GET',f'{REBUILD}/operations/{op}/journal',deadline=deadline,missing=missing)
        if raw is None and missing:
            return None
        require(raw.get('operationId')==op and raw.get('kind')==kind and raw.get('status') in STATUSES, 'PUBLIC_JOURNAL')
        return {k:raw[k] for k in ('operationId','kind','status')}

    def _terminal_journal(self, kind, op):
        # The mounted routes do not await their advisory progress.finish().
        # Join this original operation, never issue another write to make it
        # visible. An explicit non-success terminal is not transient.
        end = time.monotonic()+self._left(12)
        while time.monotonic()<end:
            row = self.public_journal(kind,op,deadline=end,missing=True)
            if row is not None and row['status']!='running':
                require(row['status']=='succeeded', 'TERMINAL_JOURNAL')
                return row
            time.sleep(min(0.1,max(0,end-time.monotonic())))
        raise Hold('FIVE_RECOVERY_TERMINAL_JOURNAL_TIMEOUT')

    def preflight(self):
        self._own()
        require(self._phase=='fresh', 'PREFLIGHT_ORDER')
        # Check the actual native quiet-BRIDGE prerequisite before any save
        # or deliberate break. Do not assume legacy reverse-sidecar placement.
        native = _native_read(self._role,self._port,self._opening,self._left(12),node=self.node_id,xray=True)['xray']
        admit_native(native)
        before = self._observe('apply',self._opening,opening=True)
        require(before['link'] and before['link']['applied'] and before['link']['geo']==[self._geo_domain] and
                before['status'] and before['status']['status']=='succeeded' and before['lock']=={'locked':False}
                and before['xray']['geoListener']=='main' and not before['link']['edited'], 'OPENING_STATE')
        if self.operation=='delete':
            self._closing = before
            self._phase = 'delete-ready'
        return before

    def edit(self):
        require(self.operation=='apply', 'EDIT_SCOPE')
        before = self.preflight()
        geo = before['link']['geo']
        require(len(geo)==1 and geo[0]!=GEO_CANARY and not before['link']['edited'], 'CANARY_SCOPE')
        op = self._allocate('link-draft')
        # Priority with unequal exit policies is not a proven byte delta.
        # Extend the existing domain-only Geo rule with an unused reserved
        # test suffix. No actual probe destination, selector or default exit changes.
        raw = self._send(('edit',),'PUT',f'{LINKS}/{self.target}',
                         {'geoRouting':{'enabled':True,'domains':geo+[GEO_CANARY],'geoip':[]},'autoDeploy':False}, op=op)
        with self._verify_effect():
            self._effect(raw.get('linkId')==self.target and raw.get('executionMode')=='rebuild' and
                         raw.get('desiredSaved') is True and raw.get('status')=='saved' and
                         not {'error','preview','priorityAdjusted'}.intersection(raw), 'EDIT_ACK')
            self._terminal_journal('link-draft',op)
            independent = self.observe('link-draft',op)
            link = independent['link']
            self._effect(link is not None and link['geo']==geo+[GEO_CANARY] and link['edited'] and
                         link['epoch']==before['link']['epoch'] and link['mainSha256']==before['link']['mainSha256'] and
                         link['policySha256']!=before['link']['policySha256'] and independent['xray']==before['xray'] and
                         independent['neighbors']==before['neighbors'] and independent['lock']=={'locked':False} and
                         independent['status'] and independent['status']['status']=='succeeded', 'EDIT_READBACK')
        self._edited = independent
        self._phase = 'apply-ready'
        return dict(operationId=op,linkId=self.target,policySha256=link['policySha256'])

    def _validate_preview(self, kind, raw, ordinal):
        ticket = raw.get('previewId')
        require(raw.get('allowed') is True and raw.get('noChanges') is not True and
                literal(r'[a-f0-9]{128}',ticket) and
                not {'error','removalRefusal','acceptClientChanges','portalRestart','transitBlocked','transitRefusal','pathControllers',
                     'familyRestarts','cascadePublications','removalFallbacks','idleRelayPreparation',
                     'accountExitPreviewOnly','extraInboundExitChanges'} & raw.keys() and
                raw.get('clientChanges',[])==[], 'PREVIEW_REFUSED')
        nodes=raw.get('nodes')
        require(type(nodes) is list and len(nodes)==len(self._nodes) and all(type(n) is dict for n in nodes) and
                {n.get('nodeId') for n in nodes}==self._nodes, 'PREVIEW_ROSTER')
        selected = None
        for n in nodes:
            slots = n.get('profiles')
            require(type(slots) is list and len(slots)==2 and all(type(p) is dict and
                    p.get('change') in ('create','replace','unchanged') and p.get('protectedChanged') is False and
                    'tunnelMigration' not in p for p in slots) and {p.get('profile') for p in slots}=={'main','bridge'},
                    'PREVIEW_PROFILES')
            require(not {'exitImpact','accountExitChange','portalExitChange','portalExitPath','portalExitGeoPaths'} & n.keys(),
                    'PREVIEW_DEFAULT_EXIT')
            def deltas(allowed):
                return all(p['change']=='unchanged' and p.get('sections')==[] or p['change']=='replace' and
                           tuple(p.get('sections',())) in allowed.get(p['profile'],()) for p in slots)
            if n['nodeId']==self.node_id:
                selected = {p['profile']:p['change'] for p in slots}
                sections = (('routing',),) if kind=='apply' else (('inbounds','routing'),)
                require(deltas({'main':sections}), 'PREVIEW_R1_DELTA')
                if 'transitListeners' in n:
                    require(kind=='delete' and n['transitListeners']==[
                        {'channelId':self.target,'before':self._port,'after':None}], 'PREVIEW_TRANSIT_LISTENER')
            elif kind=='apply':
                require(deltas({}), 'PREVIEW_APPLY_PEER_CHANGE')
            elif n['nodeId']==self._portal_id:
                # Removing the last Geo rule can remove MAIN's domain-carry
                # sniffing hint on P. Default exit and protected inputs stay.
                require(deltas({'main':(('inbounds',),)}), 'PREVIEW_DELETE_PORTAL_DELTA')
            elif n['nodeId']==self.geo_id:
                # With access logs on, the idle BRIDGE also drops its log target.
                require(deltas({'bridge':(('outbounds','routing'),('log','outbounds','routing'))}), 'PREVIEW_DELETE_GEO_DELTA')
            else:
                require(deltas({}), 'PREVIEW_DELETE_PEER_CHANGE')
            require(n['nodeId']==self.node_id or 'transitListeners' not in n, 'PREVIEW_PEER_LISTENER')
            geo = n.get('portalExitGeoChange')
            if geo is not None:
                require(type(geo) is dict and geo.keys()=={'before','after'} and
                        all(type(geo[k]) is list and all(type(to) is dict and
                            (to.get('nodeId'),to.get('linkId'))==(self.geo_id,self.target) for to in geo[k]) for k in geo) and
                        (geo['after']==[] if kind=='delete' else geo['after']==geo['before']),
                        'PREVIEW_GEO_EXIT')
        require(selected is not None and selected['bridge']=='unchanged' and
                (selected['main']=='replace' or ordinal==2), 'PREVIEW_R1_NONNOOP')
        if kind=='delete':
            graph = raw.get('previewGraph')
            require(raw.get('removal') is True and type(graph) is dict and
                    (graph.get('version'),graph.get('kind'))==(1,'remove-link'), 'PREVIEW_DELETE')
            edges=graph.get('edges')
            require(type(edges) is list and len(edges)==3 and all(type(e) is dict for e in edges) and
                    {e.get('id') for e in edges}==self._links.keys() and all(
                        (e.get('source'),e.get('target'))==self._links[e['id']][:2] and
                        e.get('state')==('removed' if e['id']==self.target else 'retained') for e in edges), 'PREVIEW_DELETE_EDGE')
        return ticket, selected

    def preview(self, kind):
        self._own()
        require(kind==self.operation and self._phase in (kind+'-ready',kind+'-retry') and self._preview is None,
                'PREVIEW_ORDER')
        ordinal = 2 if self._phase.endswith('-retry') else 1
        op = self._allocate('preview')
        raw = self._send(('preview',kind,ordinal),'POST',f'{REBUILD}/preview',preview_body(kind,self.target),op=op,cap=60)
        ticket, changes = self._validate_preview(kind,raw,ordinal)
        safe = dict(operationId=op,kind=kind,linkId=self.target,previewSha256=sha(ticket.encode()),changes=changes)
        self._terminal_journal('preview',op)
        self._preview = safe,kind,ordinal,ticket,encode(safe)
        return safe

    def dispatch(self, kind, preview, *, deadline=None):
        """Reserve one request, clamped to the optional absolute monotonic end."""
        self._own()
        require(deadline is None or type(deadline) in (int,float) and math.isfinite(deadline) and
                deadline>time.monotonic(), 'WIRE_BUDGET')
        require(self._preview is not None and self._preview[0] is preview and self._preview[1]==kind and
                self._preview[4]==encode(preview) and
                self._phase in (kind+'-ready',kind+'-retry'), 'DISPATCH_ORDER')
        _,_,ordinal,ticket,_ = self._preview
        self._preview = None
        op = self._allocate(kind)
        deleting = kind=='delete'
        call,end = self._send(('dispatch',kind,ordinal),'DELETE' if deleting else 'POST',
                              f'{LINKS}/{self.target}'+('' if deleting else '/deploy'),{'expectedPreview':ticket},
                              op=op, cap=175,expected_cut=ordinal==1,reserve=True,deadline=deadline)
        def submit(request):
            raw=call(request._sent,request=request)
            if raw is None:
                return dict(operationId=op, kind=kind, status='eof')
            self._effect(raw.get('operationId')==op and raw.get('previewId')==ticket and raw.get('allowed') is True and
                         raw.get('executionMode')=='rebuild' and not {'error','removalRefusal'} & raw.keys() and
                         ((raw.get('kind'),raw.get('deleted'),raw.get('deleteOutcome'))==('delete',self.target,'applied')
                          if deleting else raw.get('status')=='succeeded'), 'DISPATCH_ACK')
            return dict(operationId=op,kind=kind,status='succeeded')
        handle = Dispatch(op,submit,end)
        self._pending = handle
        self._dispatches[op]=(kind,ordinal,handle)
        # The first reserved cut retires ordinary writes on this session for
        # good. A verified cut lends only the fixed continuation methods,
        # never clears the shared unknown/replay ledger.
        self._baseline_fenced = self._session._unknown = True
        return handle

    def confirm_cut(self, kind, op, *, kill, journal, after):
        """Consume the original EOF only against original wait and native/DB join."""
        self._own()
        handle = self._pending
        original, saved, sampled = self._journal_open.get(op,(None,None,None))
        observed, sealed = self._observed.get(op,(None,None))
        status,lock,repeat=(after.get(k) for k in ('status','lock','journal'))
        require(self._phase==kind+'-ready' and handle is not None and self._dispatches.get(op)==(kind,1,handle), 'CUT_JOIN')
        handle.require_cut(kill.get('signalNs'))
        require(type(sampled) is int and handle.sent_ns<=sampled<=handle._pending_ns, 'CUT_UNPROVED')
        require(
                observed is after and sealed==encode(after) and handle.returned_ns<=int(after['readNs'][0]) and
                original is journal and saved==encode(journal) and
                handle.result==dict(operationId=op,kind=kind,status='eof') and
                kill.get('signal')==9 and kill.get('wait')==-9 and
                journal.get('operationId')==op and journal.get('boot')==self._role['boot'] and
                journal.get('state') in PHASES[:4] and journal.get('writer') is not None and
                repeat is not None and (repeat['operationId'],repeat['stageId'],repeat['boot'])==
                (op,journal['stageId'],journal['boot']) and status and status['stageId']==repeat['stageId'] and
                status['operationId']==op and status['kind']==kind and status['status'] in ('running','unknown') and
                lock and lock.get('locked') is True and after.get('link') is not None, 'CUT_JOIN')
        if kind=='delete':
            p = lock.get('panel',{})
            old = kill.get('old',{})
            require(lock.get('kind')=='online-delete' and lock.get('operationId')==op and lock.get('linkId')==self.target and
                    lock.get('db')=='open' and lock.get('phase')=='sending' and p.get('pid')==1 and
                    (p.get('boot'),p.get('startTicks'),p.get('namespace'),p.get('lock'))==
                    (old.get('boot'),str(old.get('start')),f'pid:[{old.get("namespace")}]',
                     [str(value) for value in old.get('lock',())]), 'DELETE_CUT_OWNER')
        else:
            require(lock.get('kind')=='ordinary' and lock.get('staleEligible') is True, 'APPLY_CUT_OWNER')
        baseline = self._edited if kind=='apply' else self._closing
        require(baseline and after['link']==baseline['link'] and after['neighbors']==baseline['neighbors'], 'CUT_ROWS_MOVED')
        self._cut[op] = dict(journal=dict(journal),ownerSha256=lock['ownerSha256'])
        self._pending = None
        self._phase = kind+'-cut'

    def _paths(self, kind, op):
        require(self._op.get(op)==kind and op in self._cut and self._phase==kind+'-cut', 'RECOVERY_ORDER')
        return f'{REBUILD}/operations/{op}/'+('delete-recovery' if kind=='delete' else 'ordinary-recovery')

    def recovery(self, kind, op):
        raw = self._send(None,'GET',self._paths(kind,op),cap=40)
        safe = recovery_report(kind,op,self._nodes,raw)
        require(kind!='delete' or safe.get('linkId') in (None,self.target), 'RECOVERY_SELECTOR')
        self._report = safe,raw,encode(safe)
        return safe

    def _report_once(self, report, label):
        require(self._report and self._report[0] is report and encode(report)==self._report[2], label)
        return self._report[:2]

    def unlock(self, kind, op, report):
        self._own()
        self._paths(kind,op)
        self._report_once(report,'UNLOCK_REPORT')
        require(kind=='apply' and
                any(n['nodeId']==self.node_id and n['reason']=='STALE_UNLOCK_REQUIRED' for n in report['nodes']),
                'UNLOCK_ORDER')
        before=self.observe(kind,op)
        j, lock = before['journal'], before['lock']
        require(j and j['originalWriterGone'] and lock.get('kind')=='ordinary' and lock.get('staleEligible') is True and
                lock.get('ownerSha256')==self._cut[op]['ownerSha256'], 'UNLOCK_OWNER')
        visible=self._send(None,'GET',f'{REBUILD}/lock')
        token=visible.get('token')
        if visible.get('stale') is False and visible.get('locked') is True:
            return None  # caller may poll reads only; no send until product stale gate
        require(visible.get('locked') is True and visible.get('stale') is True and literal(UUID,token) and
                sha(token.encode())==lock['ownerSha256'], 'UNLOCK_TOKEN')
        self._report = None
        raw=self._send(('unlock',op),'POST',f'{REBUILD}/unlock',{'token':token})
        with self._verify_effect():
            self._effect(raw=={'locked':False} and self.observe(kind,op)['lock']=={'locked':False}, 'UNLOCK_ACK')
        return {'locked':False}

    def action(self, kind, op, report):
        self._own()
        path = self._paths(kind,op)
        safe,raw=self._report_once(report,'ACTION_REPORT')
        node = next((n for n in safe['nodes'] if n['nodeId']==self.node_id),None)
        require(node and node.get('action') in ACKS, 'ACTION_NOT_OFFERED')
        action=node['action']
        token=next(n['confirmation'] for n in raw['nodes'] if n['nodeId']==self.node_id)
        before=self.observe(kind,op)
        j, lock=before['journal'],before['lock']
        require(j and j['originalWriterGone'] and j['state'] in {'return':('intent',),'complete':('pair','restart-settled'),
                'restart':('pair',)}[action] and action not in before['status']['claimed'] and
                (lock.get('kind')=='online-delete' and lock.get('ownerSha256')==self._cut[op]['ownerSha256'] and
                lock.get('db')=='open' and lock.get('phase')=='sending' and safe.get('linkState')=='not-committed' and
                before['link'] is not None if kind=='delete' else lock=={'locked':False}), 'ACTION_NATIVE_FENCE')
        self._report = None
        reply=self._send(('action',op,action),'POST',f'{path}/{self.node_id}/{action}',
                         {'confirmed':True,'confirmation':token},cap=80)
        with self._verify_effect():
            self._effect(reply.keys()=={'operationId','nodeId','state','reason'} and
                         (reply['operationId'],reply['nodeId'])==(op,self.node_id) and
                         (reply['state'],reply['reason'])==ACKS[action], 'ACTION_ACK')
            after=self.observe(kind,op)
            receipt = after['journal']
            self._effect(after['link']==before['link'] and after['neighbors']==before['neighbors'] and
                         after['lock'].get('ownerSha256')==lock.get('ownerSha256') and
                         action in after['status']['claimed'] and receipt and receipt['originalWriterGone'] and
                         receipt['state']=={'return':'returned','complete':'applied','restart':'restart-settled'}[action],
                         'ACTION_READBACK')
        return dict(**reply,action=action)

    def release(self, kind, op, report):
        self._own()
        path = self._paths(kind,op)
        safe,raw = self._report_once(report,'RELEASE_REPORT')
        before=self.observe(kind,op)
        j, lock, status=(before[k] for k in ('journal','lock','status'))
        node=next((n for n in safe['nodes'] if n['nodeId']==self.node_id),None)
        require(node and node['state']=='completed' and node['reason'] in ('RETURNED_LOCALLY','APPLIED_LOCALLY') and
                j and j['originalWriterGone'] and j['state']==('returned' if node['reason']=='RETURNED_LOCALLY' else 'applied') and
                status and ('return' if j['state']=='returned' else 'complete') in status['claimed'], 'RELEASE_NATIVE_FENCE')
        self._report = None
        if kind=='delete':
            require(safe.get('canRelease') is True and safe.get('linkState')=='not-committed' and before['link'] and
                    lock.get('kind')=='online-delete' and lock.get('operationId')==op and lock.get('db')=='open' and
                    lock.get('ownerSha256')==self._cut[op]['ownerSha256'], 'RELEASE_DELETE_FENCE')
            expected = dict(operationId=op,state='released',linkState='not-committed')
            reply = self._send(('release',op),'POST',path+'/release',
                               {'confirmed':True,'confirmation':raw['releaseConfirmation']},cap=90)
            with self._verify_effect():
                self._effect(reply==expected, 'RELEASE_ACK')
                after=self.observe(kind,op)
                self._effect(after['lock']=={'locked':False} and after['status']['release']=='not-committed' and
                             before['link']==after['link'] and before['neighbors']==after['neighbors'], 'RELEASE_READBACK')
        else:
            require(lock=={'locked':False}, 'APPLY_STILL_LOCKED')
            reply = dict(operationId=op,state='locally-settled')
        self._phase = kind+'-retry'
        return reply

    def retry(self, kind):
        require(self._phase==kind+'-retry', 'RETRY_ORDER')
        return self.dispatch(kind,self.preview(kind))

    def settle(self, kind, op):
        self._own()
        h=self._pending
        require(self._dispatches.get(op)==(kind,2,h) and h is not None and h.result==
                dict(operationId=op,kind=kind,status='succeeded'), 'RETRY_ACK')
        self._pending = None
        with self._verify_effect():
            self._terminal_journal(kind,op)
            end=self.observe(kind,op)
            baseline=self._edited if kind=='apply' else self._closing
            main=end['xray']['main']
            admit_native(end['xray'])
            require(end['status']['status']=='succeeded' and end['lock']=={'locked':False} and
                    main['active']=='active' and main['sub']=='running' and main['pid']>1 and main['job']==0 and
                    literal(SHA,main['profileSha256']) and main['profileSha256']!=baseline['xray']['main']['profileSha256'] and
                    all(end['neighbors'][id]['policySha256']==row['policySha256'] for id,row in baseline['neighbors'].items()) and
                    all(row['mainSha256']==main['profileSha256'] for row in end['neighbors'].values()
                        if row['source']==self.node_id), 'RETRY_READBACK')
            if kind=='apply':
                require(end['link'] and end['link']['applied'] and not end['link']['edited'] and
                        end['link']['epoch']!=baseline['link']['epoch'] and end['link']['geo']==baseline['link']['geo'] and
                        end['link']['mainSha256']==main['profileSha256'] and end['xray']['geoListener']=='main',
                        'APPLY_POSTIMAGE')
                self._closing=end
            else:
                require(end['link'] is None and end['xray']['geoListener']=='absent', 'DELETE_POSTIMAGE')
        self._phase='complete'
        return end
