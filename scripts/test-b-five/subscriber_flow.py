"""Private TEST B subscriber data plane, never a controller probe.

The caller owns the private netns/guests, credentials, exact live profile/PID
pins, and a destination TCP port reserved exclusively for this single flow
(no other producer, including controller probes or PPP). Use the same literal
address/port on both exit guests so a wrong exit is observable, not a timeout.
With a shared local origin, attribute its exact reversed live TCP tuple to the
bridge PID before sending the nonce. All roles' native access-log counters
must cover this destination from pre-dial offsets in unchanged generations.

Give both exits the approved files-only host/address map for both names.
Stock Vision can carry the sniffed NAME downstream even when P's access log
shows the numeric target; neither DNS underlay nor a modified product
sniffer is required. The origin binder/reader must be owned by the fixture
and have visibility into the local, independently enrolled BRIDGE process.
`subscriber` is the verified VLESS TCP+TLS/Vision client constructor; `https`
can instead use a separately qualified stock VLESS client of the runner.
"""
from vm_timing import scaled
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass
import errno
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
import stat
import struct
import subprocess
import time
import traceback
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from simple_fork_scenario import Target

XRAY_SHA256 = 'e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d'
ROLES = ('P', 'R1', 'R2', 'A', 'B')
ORIGIN_PORTS = range(24000, 25000)  # separate from controller HTTPS 443 and fabric tunnel range
MAX_LOG = 256 * 1024
HOST = re.compile(r'(?:[a-z0-9][a-z0-9-]{0,62}\.)+[a-z][a-z0-9-]{0,62}')
TAG = re.compile(r'[A-Za-z0-9_.:@-]{1,160}')
NONCE = re.compile(r'[0-9a-f]{32}')
SHA = re.compile(r'[0-9a-f]{64}')


class Refused(RuntimeError):
    """Fixed reason; no subscriber credentials, upstream body or raw log."""


STAGES = ('socks-connect','socks-reply','tls','http')
DIAGNOSTIC_ERRORS = (OSError, RuntimeError, subprocess.SubprocessError)
ERROR_CODE = re.compile(r'(?:TEST_SUBSCRIBER|SIMPLE_FORK_TRAFFIC)_[A-Z0-9_]{1,52}')
SOCKS_ATTEMPTS = 3
SS_ROWS = 4
SS_USER = r'\("[A-Za-z0-9_.+/@ :\-]{1,15}",pid=[1-9][0-9]{0,9},fd=[0-9]+\)'
SS_LINE = re.compile(r'[ \t]*LISTEN[ \t]+[0-9]+[ \t]+[0-9]+[ \t]+[0-9A-Za-z.:%\[\]*_\-]+[ \t]+'
                     r'[0-9A-Za-z.:%\[\]*_\-]+(?:[ \t]+users:\('+SS_USER+r'(?:,'+SS_USER+r')*\))?[ \t]*')
SOCKS_OWNER_REASONS = ('foreign-owner','bind-in-use','unexpected-listener','owner-unreported','child-exit')


def socks_row(row,port):
    return type(row) is str and len(row)<=1024 and matches(SS_LINE,row) and row.split()[3].endswith(':'+str(port))


class SocksOwnerHold(Refused):
    def __init__(self,reason,attempt,port,rows):
        self.detail = {'reason':reason,'attempt':attempt,'port':port,'rowCount':len(rows),
                       'ss':[r for r in rows[:SS_ROWS] if socks_row(r,port)]}
        super().__init__('TEST_SUBSCRIBER_XRAY_EXIT' if reason=='child-exit' else 'TEST_SUBSCRIBER_SOCKS_OWNER')

    @property
    def retryable(self):
        return self.detail['reason'] in ('foreign-owner','bind-in-use')


def valid_socks_owner(detail):
    if (type(detail) is not dict or detail.keys() != {'reason','attempt','port','ss','rowCount'} or
            detail['reason'] not in SOCKS_OWNER_REASONS or
            type(detail['attempt']) is not int or not 1 <= detail['attempt'] <= SOCKS_ATTEMPTS or
            type(detail['port']) is not int or not 1024 <= detail['port'] <= 65535 or
            type(detail['rowCount']) is not int or detail['rowCount'] < 0 or
            type(detail['ss']) is not list or len(detail['ss']) > min(SS_ROWS,detail['rowCount'])):
        return False
    return all(socks_row(line,detail['port']) for line in detail['ss'])


def error_receipt(exc, *, refusal=Refused):
    # Only deliberate refusal codes, never arbitrary error strings or frame source lines.
    code = str(exc) if isinstance(exc,refusal) else None
    if not matches(ERROR_CODE,code):
        code = ('TIMEOUT' if isinstance(exc,(TimeoutError,subprocess.TimeoutExpired)) else
                'OS_ERROR' if isinstance(exc,OSError) else
                'SUBPROCESS_ERROR' if isinstance(exc,subprocess.SubprocessError) else 'OBSERVATION_ERROR')
    errno = getattr(exc,'errno',None) if isinstance(exc,OSError) else None
    frames = traceback.extract_tb(exc.__traceback__)
    frame = next((f for f in reversed(frames) if f.name not in ('require','need')),None)
    info = {'code':code,'errno':errno if type(errno) is int and 0 <= errno <= 65535 else None,
            'frame':{'file':os.path.basename(frame.filename),'function':frame.name,'line':frame.lineno}
            if frame else {'file':'subscriber_flow.py','function':'error_receipt','line':0}}
    if isinstance(exc,SocksOwnerHold):
        info['socksOwner'] = exc.detail
    return info


class ClientTrace:
    """TCP payload counts for the local SOCKS stream, including TLS records."""
    def __init__(self):
        self.stage = 'socks-connect'
        self.tcp = {'sent':0,'received':0}
        self.error = None
        self.source = self._tls_baseline = self._tls_failure = None

    @property
    def tls_sent(self):
        sent = self.tcp['sent']
        if sent is not None and self._tls_baseline is not None and sent >= self._tls_baseline:
            return sent - self._tls_baseline
        return None

    @property
    def refusal(self):
        return self._tls_failure if self.stage == 'tls' and self.tls_sent else None

    def failed(self,exc, *, refusal=Refused, code=None):
        if self.error is None:
            self.error = error_receipt(exc,refusal=refusal)
            if code is not None:
                self.error['code'] = code

    @contextmanager
    def connected(self,conn):
        # SSL takes ownership of conn's fd. A short-lived duplicate lets us
        # sample even after a failed handshake, without reading any payload.
        self.tcp = {'sent':None,'received':None}
        try:
            meter = conn.dup()
        except OSError:
            yield
            return
        with meter:
            try:
                yield
            finally:
                try:
                    self.tcp = _tcp_payload(meter)
                except OSError:
                    pass  # unavailable is null, not zero; never replace the probe failure


def _tcp_payload(conn):
    info = conn.getsockopt(socket.IPPROTO_TCP,socket.TCP_INFO,208)
    if len(info) == 208:
        # Linux UAPI struct tcp_info: bytes_sent, bytes_received.
        return {'sent':struct.unpack_from('=Q',info,200)[0], 'received':struct.unpack_from('=Q',info,128)[0]}
    return {'sent':None,'received':None}


def require(check, code):
    if not check:
        raise Refused('TEST_SUBSCRIBER_' + code)


def matches(pattern, text):
    return type(text) is str and pattern.fullmatch(text) is not None


def fixture_host(value):
    return matches(HOST, value) and len(value) <= 253 and value.endswith('.invalid')


def fixture_ip(value):
    return (type(value) is str and re.fullmatch(r'198\.51\.100\.[1-9][0-9]{0,2}', value)
            and 0 < int(value.rsplit('.', 1)[1]) < 255)


@dataclass(frozen=True, slots=True)
class Destination:
    target: 'Target'
    address: str
    port: int

    def __post_init__(self):
        require(fixture_host(self.target.host) and matches(SHA, self.target.tls_sha256) and
                fixture_ip(self.address) and type(self.port) is int and self.port in ORIGIN_PORTS, 'DESTINATION')

    @property
    def endpoint(self):
        return self.address, self.port


@dataclass(frozen=True, slots=True)
class Hops:
    subscriber: str
    portal_egress: tuple[str, str]      # R1, R2
    relay_ingress: tuple[str, str]      # R1, R2
    relay_egress: tuple[tuple[str, str], tuple[str, str]]      # R1/R2 × A/B
    bridge_ingress: tuple[tuple[str, str], tuple[str, str]]   # R1/R2 × A/B
    bridge_egress: str = 'freedom'

    def __post_init__(self):
        require(all(type(pair) is tuple and len(pair) == 2 for pair in (
            self.portal_egress, self.relay_ingress, self.relay_egress, self.bridge_ingress,
            *self.relay_egress, *self.bridge_ingress)), 'TAG_ROSTER')
        tags = (self.subscriber, self.bridge_egress, *self.portal_egress, *self.relay_ingress,
                *self.relay_egress[0], *self.relay_egress[1], *self.bridge_ingress[0], *self.bridge_ingress[1])
        require(all(matches(TAG, tag) for tag in tags) and len(set(tags)) == len(tags), 'TAG_ROSTER')


@dataclass(frozen=True, slots=True)
class OriginReceipt:
    nonce: str
    host: str
    local: tuple[str, int]
    peer: tuple[str, int]
    gateway: str
    pid: int


@dataclass(frozen=True, slots=True)
class LogMark:
    generation: tuple[int, str, int, int]  # PID, start tick, log device/inode
    offset: int


@dataclass(frozen=True, slots=True)
class AccessLog:
    """Read-only primitive for an independently admitted local serving PID/log."""
    path: str
    pid: int

    def _generation(self, file):
        with open(f'/proc/{self.pid}/stat', 'r', encoding='ascii') as process:
            start = process.read(8192).rsplit(')', 1)[1].split()[19]
        fd = os.fstat(file.fileno())
        named = os.stat(self.path, follow_symlinks=False)
        require(stat.S_ISREG(fd.st_mode) and (fd.st_dev, fd.st_ino) == (named.st_dev, named.st_ino), 'LOG_IDENTITY')
        return self.pid, start, fd.st_dev, fd.st_ino

    @contextmanager
    def _file(self):
        with os.fdopen(os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as file:
            yield file

    def mark(self):
        with self._file() as file:
            return LogMark(self._generation(file), os.fstat(file.fileno()).st_size)

    def window(self, mark):
        with self._file() as file:
            require(self._generation(file) == mark.generation and
                    os.fstat(file.fileno()).st_size >= mark.offset, 'LOG_GENERATION')
            file.seek(mark.offset)
            data = file.read(MAX_LOG + 1)
            require(len(data) <= MAX_LOG and self._generation(file) == mark.generation and
                    os.fstat(file.fileno()).st_size >= mark.offset + len(data), 'LOG_WINDOW')
            return data


def access_rows(data, dest):
    return tuple(row[2:] for row in access_evidence(data, dest))


def access_evidence(data, dest):
    require(type(data) is bytes and len(data) <= MAX_LOG, 'LOG_WINDOW')
    match_dest = re.compile(rb'\bfrom (?:tcp:)?([^\s]+) accepted tcp:([^\s]+):' +
                            str(dest.port).encode('ascii') + rb'(?=\s|$)')
    route = re.compile(rb' \[([^\s\[\]]+) (?:->|>>) ([^\s\[\]]+)\](?:\s|$)')
    allowed = {dest.address.encode('ascii'), dest.target.host.encode('ascii')}
    rows = []
    for line in data.split(b'\n')[:-1]:  # a writer may not have completed the last line yet
        if match := match_dest.search(line):
            tags = route.match(line, match.end())
            if tags is None or match[2] not in allowed:
                raise Refused('TEST_SUBSCRIBER_LOG_ROW')
            values = tuple(t.decode('ascii', errors='replace') for t in tags.groups())
            require(all(matches(TAG, tag) for tag in values), 'LOG_ROW')
            try:
                peer = _endpoint(match[1].decode('ascii'))
            except (UnicodeError, ValueError):
                raise Refused('TEST_SUBSCRIBER_LOG_PEER') from None
            require(0 < peer[1] <= 65535, 'LOG_PEER')
            rows.append((peer, match[2].decode('ascii'), *values))
    return tuple(rows)


def attributed_path(hops, rows, accepted):
    """Count fresh exact-tag route rows on each role; None means incomplete."""
    require(set(rows) == set(ROLES) and all(len(v) <= 1 for v in rows.values()) and
            sum(bool(rows[r]) for r in ('R1', 'R2')) <= 1 and
            sum(bool(rows[r]) for r in ('A', 'B')) <= 1 and accepted.gateway in ('A', 'B'), 'AMBIGUOUS')
    if not rows['P']:
        return None
    p_in, p_out = rows['P'][0]
    require(p_in == hops.subscriber and p_out in hops.portal_egress, 'SUBSCRIBER_ROUTE')
    r = hops.portal_egress.index(p_out)
    relay, other_relay = ('R1', 'R2')[r], ('R2', 'R1')[r]
    g = ('A', 'B').index(accepted.gateway)
    other_gateway = ('B', 'A')[g]
    require(not rows[other_relay] and not rows[other_gateway], 'CONFLICTING_ROLE')
    require(not rows[relay] or rows[relay] == ((hops.relay_ingress[r], hops.relay_egress[r][g]),), 'RELAY_ROUTE')
    require(not rows[accepted.gateway] or rows[accepted.gateway] == (
        (hops.bridge_ingress[r][g], hops.bridge_egress),), 'BRIDGE_ROUTE')
    if rows[relay] and rows[accepted.gateway]:
        return 'P', relay, accepted.gateway
    return None


def sec_left(deadline):
    left = deadline - time.monotonic()
    require(left > 0, 'DEADLINE')
    return left


def _read(socket_, length, deadline):
    data = bytearray()
    while len(data) < length:
        socket_.settimeout(sec_left(deadline))
        part = socket_.recv(length - len(data))
        require(part, 'TRUNCATED')
        data.extend(part)
    return bytes(data)


def _send(socket_, data, deadline):
    socket_.settimeout(sec_left(deadline))
    socket_.sendall(data)


def _request(host, nonce):
    return f'GET /subscriber/{nonce} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n'.encode('ascii')


def _head(nonce):
    return (f'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(nonce)}\r\n'
            'Connection: close\r\n\r\n').encode('ascii')


def _client_input(nonce, trust_pem):
    return matches(NONCE, nonce) and type(trust_pem) is str and 0 < len(trust_pem) <= 32768


def _client_tls(trust_pem):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.load_verify_locations(cadata=trust_pem)
    return tls


def _https_on(conn, tls, dest, nonce, deadline, trace, *, measure):
    trace.stage = 'tls'
    if measure:
        trace.source = conn.getsockname()
        try:
            trace._tls_baseline = _tcp_payload(conn)['sent']
        except OSError:
            pass  # no baseline cannot qualify a refusal
    conn.settimeout(sec_left(deadline))
    try:
        secure = tls.wrap_socket(conn, server_hostname=dest.target.host)
    except OSError as exc:
        if measure:
            # Only an on-wire TLS handshake failure qualifies. Never count a
            # SOCKS reply, SYN, local setup failure, cert error or HTTP abort.
            if isinstance(exc,TimeoutError) and exc.errno in (None,errno.ETIMEDOUT):
                trace._tls_failure = 'timeout'
            elif isinstance(exc,ssl.SSLEOFError):
                trace._tls_failure = 'eof'
            elif isinstance(exc,ConnectionResetError) and exc.errno == errno.ECONNRESET:
                trace._tls_failure = 'reset'
        raise
    with secure as secure:
        der = secure.getpeercert(binary_form=True)
        if not der:
            raise Refused('TEST_SUBSCRIBER_LEAF_MISSING')
        leaf = hashlib.sha256(der).hexdigest()
        require(leaf == dest.target.tls_sha256, 'LEAF_PIN')  # before any HTTP write
        trace.stage = 'http'
        _send(secure, _request(dest.target.host, nonce), deadline)
        head = _head(nonce)
        require(_read(secure, len(head), deadline) == head and
                _read(secure, len(nonce), deadline) == nonce.encode('ascii'), 'HTTPS_RESPONSE')
        return leaf


def _https_error(exc, trace):
    if isinstance(exc,OSError):
        wrapped = Refused('TEST_SUBSCRIBER_TLS_VERIFY' if isinstance(exc,ssl.SSLCertVerificationError)
                          else 'TEST_SUBSCRIBER_HTTPS_IO')
        trace.failed(exc,code=str(wrapped))
        raise wrapped from None
    trace.failed(exc)


def https(socks_port, dest, nonce, trust_pem, deadline, *, trace=None, measure=False):
    """Exactly one fresh numeric SOCKS CONNECT, TLS verification, then one GET.

    The SOCKS listener is the caller's pinned stock subscriber dialer, not a
    MAIN controller socket. trust_pem is a private approved CA/leaf chain.
    """
    trace = ClientTrace() if trace is None else trace
    try:
        require(type(socks_port) is int and 1024 <= socks_port <= 65535 and _client_input(nonce,trust_pem), 'CLIENT_INPUT')
        trace.stage = 'tls'
        tls = _client_tls(trust_pem)
        trace.stage = 'socks-connect'
        with socket.create_connection(('127.0.0.1', socks_port), timeout=sec_left(deadline)) as conn, trace.connected(conn):
            _send(conn, b'\x05\x01\x00', deadline)
            trace.stage = 'socks-reply'
            require(_read(conn, 2, deadline) == b'\x05\x00', 'SOCKS_AUTH')
            trace.stage = 'socks-connect'
            _send(conn, b'\x05\x01\x00\x01' + socket.inet_aton(dest.address) + struct.pack('!H', dest.port), deadline)
            trace.stage = 'socks-reply'
            reply = _read(conn, 4, deadline)
            require(reply[:3] == b'\x05\x00\x00' and reply[3] in (1, 3, 4), 'SOCKS_CONNECT')
            address_bytes = {1: 4, 4: 16}.get(reply[3])
            if address_bytes is None:
                address_bytes = _read(conn, 1, deadline)[0]
            _read(conn, address_bytes + 2, deadline)
            return _https_on(conn,tls,dest,nonce,deadline,trace,measure=measure)
    except DIAGNOSTIC_ERRORS as exc:
        _https_error(exc,trace)
        raise


def ppp_https(dest, nonce, trust_pem, deadline, *, trace):
    """One bound ordinary TCP connection; the caller must qualify TEST P."""
    require((dest.target.host,dest.address)==('default.fixture.invalid','192.0.0.53') and
            type(dest.port) is int and dest.port in ORIGIN_PORTS, 'PPP_DESTINATION')
    try:
        require(_client_input(nonce,trust_pem), 'CLIENT_INPUT')
        trace.stage = 'tls'
        tls = _client_tls(trust_pem)
        trace.stage = 'ppp-setup'
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as conn:
            conn.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b'ppp0\0')
            trace.stage = 'ppp-connect'
            conn.settimeout(sec_left(deadline))
            conn.connect(dest.endpoint)
            with trace.connected(conn):
                return _https_on(conn,tls,dest,nonce,deadline,trace,measure=True)
    except DIAGNOSTIC_ERRORS as exc:
        _https_error(exc,trace)
        raise


def _endpoint(text):
    host, port = text.rsplit(':', 1)
    addr = ipaddress.ip_address(host.strip('[]'))
    return str(getattr(addr, 'ipv4_mapped', None) or addr), int(port)


def ownership(output, local, peer, bridges):
    """Select the exclusive live *client* socket owning this accepted tuple."""
    require(0 < len(bridges) <= 2 and set(bridges) <= {'A', 'B'} and
            all(type(pid) is int and pid > 0 for pid in bridges.values()) and
            len(set(bridges.values())) == len(bridges), 'BRIDGE_PIDS')
    hit = []
    for line in output.splitlines():
        fields = line.split(maxsplit=4)
        if len(fields) >= 4 and _endpoint(fields[2]) == peer and _endpoint(fields[3]) == local:
            hit.append(re.findall(r'\bpid=(\d+),fd=\d+', line))
    require(len(hit) == 1 and len(hit[0]) == 1, 'ORIGIN_PEER')
    pid = int(hit[0][0])
    for role, expected in bridges.items():
        if pid == expected:
            return role, pid
    raise Refused('TEST_SUBSCRIBER_ORIGIN_PEER')


def receive(listener, dest, nonce, certificate, key, bridges, deadline, *, ss='/usr/bin/ss', observation=None):
    """Serve exactly one admitted TEST TLS request on a pre-bound owner socket.

    Run on A and B with the independently pinned local BRIDGE PID (or in a
    shared local netns with both). Return the receipt separately from TLS.
    """
    require(listener.getsockname() == dest.endpoint and matches(NONCE, nonce), 'ORIGIN_INPUT')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    seen = []

    def sni(_sock, hostname, _context):
        seen.append(hostname)
        if hostname != dest.target.host:
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME

    context.set_servername_callback(sni)
    listener.settimeout(sec_left(deadline))
    conn, peer = listener.accept()
    with conn:
        if observation is not None:
            observation['accepted'] = True
        conn.settimeout(sec_left(deadline))
        with context.wrap_socket(conn, server_side=True) as secure:
            expected = _request(dest.target.host, nonce)
            require(seen == [dest.target.host] and _read(secure, len(expected), deadline) == expected, 'ORIGIN_HTTP')
            if observation is not None:
                observation['nonceSeen'] = True
            out = subprocess.run([ss, '-Htnp', 'state', 'established', f'dport = :{dest.port}'],
                                 capture_output=True, text=True, check=True, timeout=sec_left(deadline))
            gateway, pid = ownership(out.stdout, dest.endpoint, peer, bridges)
            _send(secure, _head(nonce) + nonce.encode('ascii'), deadline)
            return OriginReceipt(nonce, dest.target.host, dest.endpoint, peer, gateway, pid)


@dataclass(frozen=True, slots=True, repr=False)
class Subscriber:
    address: str                 # loopback P or enrolled five-guest P
    port: int
    uuid: str                    # disposable named subscriber only
    server_name: str
    trust_pem: str               # private TEST TLS authority, never keys
    encryption: str = 'none'     # exact stock client-side VLESS setting

    def config(self, socks_port):
        require(self.address in ('127.0.0.1', '10.77.57.2') and type(self.port) is int and
                1024 <= self.port <= 65535 and fixture_host(self.server_name) and
                type(self.uuid) is str and re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', self.uuid) and
                type(self.trust_pem) is str and 0 < len(self.trust_pem) <= 32768 and
                type(self.encryption) is str and re.fullmatch(r'[A-Za-z0-9_.-]{1,2048}', self.encryption), 'VLESS_INPUT')
        return {'log': {'loglevel': 'warning'}, 'inbounds': [{'listen': '127.0.0.1', 'port': socks_port,
                'tag': 'test-socks', 'protocol': 'socks', 'settings': {'auth': 'noauth', 'udp': False}}],
                'outbounds': [{'protocol': 'vless', 'tag': 'test-vless', 'settings': {'vnext': [{
                    'address': self.address, 'port': self.port, 'users': [{'id': self.uuid,
                    'flow': 'xtls-rprx-vision', 'encryption': self.encryption}]}]}, 'streamSettings': {
                    'network': 'tcp', 'security': 'tls', 'tlsSettings': {'serverName': self.server_name,
                        'disableSystemRoot': True, 'alpn': ['h2', 'http/1.1'],
                        'certificates': [{'usage': 'verify', 'certificate': self.trust_pem.strip().splitlines()}]}}}]}


@contextmanager
def subscriber(xray, settings, deadline, *, ss='/usr/bin/ss', trace=None, check_alive=False):
    try:
        with _subscriber_process(xray,settings,deadline,ss,check_alive=check_alive) as port:
            try:
                yield port
            except DIAGNOSTIC_ERRORS as exc:
                if trace is not None:
                    trace.failed(exc)
                raise
    except DIAGNOSTIC_ERRORS as exc:
        if trace is not None:
            trace.failed(exc)
        raise


@contextmanager
def pinned_binary(xray):
    """The client pin is invariant even when observed guest cores change."""
    with open(xray, 'rb') as binary:
        require(stat.S_ISREG(os.fstat(binary.fileno()).st_mode) and
                hashlib.file_digest(binary, 'sha256').hexdigest() == XRAY_SHA256, 'XRAY_PIN')
        yield binary


@contextmanager
def _subscriber_process(xray,settings,deadline,ss,*,check_alive=False):
    """Run and reap a pinned stock VLESS/TCP+TLS client; config stays in memfd."""
    with pinned_binary(xray) as binary:
        spent = set()
        last = None
        for attempt in range(1,SOCKS_ATTEMPTS+1):
            if deadline <= time.monotonic() and last is not None:
                raise last
            with ExitStack() as attempt_scope:
                with ExitStack() as duplicates:
                    while True:
                        sec_left(deadline)
                        reserved = attempt_scope.enter_context(socket.socket())
                        reserved.bind(('127.0.0.1', 0))
                        port = reserved.getsockname()[1]
                        if port not in spent:
                            break
                        duplicates.callback(reserved.close)  # keep the previous port unavailable until selected
                spent.add(port)
                cfg = json.dumps(settings.config(port), separators=(',', ':')).encode('ascii')
                child = attempt_scope.enter_context(_stock_socks_child(binary,cfg,reserved))
                try:
                    _wait_socks(child,ss,port,attempt,deadline)
                except SocksOwnerHold as exc:
                    if not exc.retryable or attempt == SOCKS_ATTEMPTS:
                        raise
                    last = exc
                    continue  # exact child is reaped by attempt_scope before the next bind
                yield port  # never retry once the caller can send traffic
                if check_alive:
                    require(child.poll() is None,'XRAY_EXIT')
                return


@contextmanager
def _stock_socks_child(binary,cfg,reserved):
    with os.fdopen(os.memfd_create('test-subscriber', os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC), 'w+b') as sealed:
        sealed.write(cfg)
        sealed.flush()
        sealed.seek(0)
        fcntl.fcntl(sealed, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW |
                    fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        reserved.close()
        child = subprocess.Popen([f'/proc/self/fd/{binary.fileno()}', 'run', '-c', 'stdin:', '-format', 'json'],
                                 stdin=sealed, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 pass_fds=(binary.fileno(),), env={'GOMAXPROCS': '2'})
        assert child.stdout is not None
        with child.stdout:
            try:
                os.set_blocking(child.stdout.fileno(),False)
                yield child
            finally:
                if child.poll() is None:
                    child.terminate()
                try:
                    child.wait(timeout=scaled(.5))
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=scaled(1))


def _wait_socks(child,ss,port,attempt,deadline):
    """Admit exactly one loopback LISTEN row with a nonempty exclusive PID set."""
    rows, startup = [], b''
    reason = None
    bind_suffix = f'listen tcp 127.0.0.1:{port}: bind: address already in use'.encode('ascii')
    assert child.stdout is not None
    while time.monotonic() < deadline:
        out = subprocess.run([ss, '-Hltnp', f'sport = :{port}'], check=True, capture_output=True,
                             text=True, timeout=sec_left(deadline), env={'LC_ALL':'C'})
        rows = out.stdout.splitlines()
        shaped = [r for r in rows if socks_row(r,port)]
        pids = {int(pid) for r in shaped for pid in re.findall(r'\bpid=(\d+),fd=\d+',r)}
        if pids - {child.pid}:
            raise SocksOwnerHold('foreign-owner',attempt,port,rows)
        status = child.poll()
        try:
            startup = (startup + os.read(child.stdout.fileno(),16384))[-16384:]
        except BlockingIOError:
            pass
        if status is not None:
            # Read stock startup output only to classify this exact port's bind
            # conflict. No stdout/stderr bytes are attached to any receipt.
            conflict = status != 0 and any(line.startswith(b'Failed to start: ') and line.endswith(bind_suffix)
                                           for line in startup.splitlines())
            raise SocksOwnerHold('bind-in-use' if conflict else 'child-exit',attempt,port,rows)
        if rows:
            if len(rows)!=1 or len(shaped)!=1 or shaped[0].split()[3] != f'127.0.0.1:{port}':
                raise SocksOwnerHold('unexpected-listener',attempt,port,rows)
            if pids == {child.pid}:
                sec_left(deadline)
                return
            reason = SocksOwnerHold('owner-unreported',attempt,port,rows)
        time.sleep(min(.02,max(0,deadline-time.monotonic())))
    if reason is not None:
        raise reason
    require(False,'DEADLINE')


def sample(request, dest, hops, sources, dial, origin, retain, timeout):
    """Return scenario.Flow, derived from native receipts rather than expectation.

    sources: all five role -> AccessLog-shaped read-only adapters. An inactive
    role may return a pinned empty window only after a native absence proof.
    dial(dest, nonce, deadline) -> verified leaf (e.g. https from guest P).
    origin(nonce, deadline) -> separately read OriginReceipt from A or B.
    retain(digest, canonical_json_bytes) must retain the evidence before return.
    All callbacks use one absolute *caller* monotonic deadline, converting to
    remaining time at any guest boundary. Reserve cleanup separately there.
    """
    from simple_fork_scenario import FlowRequest, Flow
    require(type(request) is FlowRequest and request.target == dest.target and matches(NONCE, request.nonce) and
            request.lane in ('geo', 'default') and set(sources) == set(ROLES) and
            type(timeout) in (int, float) and 0 < timeout <= scaled(20), 'FLOW_INPUT')
    deadline = time.monotonic() + timeout
    marks = {}
    for role in ROLES:
        sec_left(deadline)
        marks[role] = sources[role].mark()
    sec_left(deadline)
    leaf = dial(dest, request.nonce, deadline)
    require(leaf == request.target.tls_sha256, 'LEAF_PIN')
    sec_left(deadline)
    accepted = origin(request.nonce, deadline)
    require(type(accepted) is OriginReceipt and accepted.nonce == request.nonce and
            accepted.host == request.target.host and accepted.local == dest.endpoint and
            type(accepted.peer) is tuple and len(accepted.peer) == 2 and type(accepted.pid) is int and
            accepted.pid > 0, 'ORIGIN_RECEIPT')
    while True:
        windows = {}
        for role in ROLES:
            sec_left(deadline)
            windows[role] = sources[role].window(marks[role])
        evidence = {role: access_evidence(data, dest) for role, data in windows.items()}
        rows = {role: tuple(row[2:] for row in matches_) for role, matches_ in evidence.items()}
        observed = attributed_path(hops, rows, accepted)
        if observed:
            require(len({evidence[role][0][0] for role in observed}) == 1, 'FLOW_PEER_JOIN')
            break
        time.sleep(min(.02, sec_left(deadline)))  # let existing access rows flush, never repeat HTTPS
    proof = {'request': asdict(request), 'target': dest.endpoint, 'origin': asdict(accepted), 'tlsSha256': leaf,
             'path': observed, 'tags': rows, 'access': evidence, 'marks': {r: asdict(mark) for r, mark in marks.items()},
             'windowSha256': {r: hashlib.sha256(data).hexdigest() for r, data in windows.items()}}
    receipt = json.dumps(proof, sort_keys=True, separators=(',', ':')).encode('ascii')
    digest = hashlib.sha256(receipt).hexdigest()
    sec_left(deadline)
    retain(digest, receipt)
    sec_left(deadline)
    return Flow(request.nonce, request.target.host, leaf, observed, digest)
