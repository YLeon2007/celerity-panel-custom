"""The fixed five-port TEST B Ethernet segment. No IP, TAP or pathname sockets."""
from contextlib import contextmanager
from dataclasses import dataclass, field
import selectors
import socket
import threading
import time

import launcher as l
from vm_timing import TEST_TUNNEL_PORTS, max_cut_seconds

PRIMARY_PAIRS = {frozenset(('R1', other)) for other in ('P', 'A', 'B')}
INSERT_TAIL_PORT, INSERT_MIDDLE_PORT = 25104, 25105
INSERT_MIDDLE_CARRIER = ('R2', 'R1', INSERT_MIDDLE_PORT)
INSERT_OLD_CARRIER = ('B', 'R1', 25102)
INSERT_CARRIERS = {INSERT_TAIL_PORT: ('B', 'R2'), INSERT_MIDDLE_PORT: INSERT_MIDDLE_CARRIER[:2]}
_INSERT_WIRES = {25101: ('R1','P'), INSERT_OLD_CARRIER[2]: INSERT_OLD_CARRIER[:2],
                 25103: ('A','R1'), **INSERT_CARRIERS}
INSERT_POST_DELETE_CARRIERS = tuple((*pair, port) for port,pair in _INSERT_WIRES.items() if port != INSERT_OLD_CARRIER[2])
MAX_CUT_SECONDS = max_cut_seconds()
_IPSEC_PAIR = (('P','R1'),('R1','P'))


@dataclass(slots=True)
class _CarrierCut:
    dialer: str
    listener: str
    port: int
    activated_ns: int
    expires_ns: int
    released_ns: int | None = None
    ambiguous: int = 0
    drops: dict[str, int] = field(default_factory=lambda: {'dialerToListener': 0, 'listenerToDialer': 0})


def mac(role):
    l.need(role in l.ROLES, 'FABRIC_ROLE')
    return '52:54:00:77:57:%02x' % int(l.ROLES[role].rsplit('.', 1)[1])


class Fabric:
    def __init__(self, *, exercise=None):
        self._insert = exercise == l.VM_FIVE_INSERT
        self._ordinary = exercise in (l.VM_FIVE_ORDINARY, *l.VM_FIVE_RECOVERY)
        self._ports, self._guest = {}, {}
        self._mac = {r: bytes.fromhex(mac(r).replace(':', '')) for r in l.ROLES}
        self._by_mac = {m: r for r, m in self._mac.items()}
        self._ip = {r: socket.inet_aton(ip) for r, ip in l.ROLES.items()}
        self._counts = {r: dict(rx=0, tx=0, rejected=0, undelivered=0) for r in l.ROLES}
        self._ike = {f'{a}>{b}': {str(p): {'forwarded':0, 'undelivered':0} for p in (500,4500)}
                     for a,b in _IPSEC_PAIR}
        self._esp = {f'{a}>{b}': {'forwarded':0, 'undelivered':0} for a,b in _IPSEC_PAIR}
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._error = None
        self._cut: _CarrierCut | None = None
        self._spent: set[frozenset[str]] = set()
        self._thread = threading.Thread(target=self._switch, name='testb-vm-ethernet', daemon=True)

    def __enter__(self):
        l.need(not self._thread.ident, 'FABRIC_ALREADY_USED')
        try:
            for role in l.ROLES:
                host, guest = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
                self._ports[role], self._guest[role] = host, guest
                host.setblocking(False)
            self._thread.start()
            return self
        except BaseException:
            self.close()
            raise

    def take(self, role):
        l.need(role in self._guest and self._thread.is_alive() and not self._stop.is_set(), 'FABRIC_ENDPOINT')
        return self._guest.pop(role)  # caller owns only this child's peer; close after spawn

    @staticmethod
    def backend(end):
        l.need(end.family == socket.AF_UNIX and end.type == socket.SOCK_DGRAM and end.fileno() >= 0,
               'FABRIC_BACKEND')
        return ['-netdev', f'socket,id=fixture,fd={end.fileno()}']

    def _switch(self):
        try:
            with selectors.DefaultSelector() as sel:
                for role, sock in self._ports.items():
                    sel.register(sock, selectors.EVENT_READ, role)
                while not self._stop.is_set():
                    for key, _ in sel.select(.1):
                        self._forward(key.data, self._ports[key.data].recv(1515))
        except Exception as exc:
            self._error = type(exc).__name__

    @contextmanager
    def cut_carrier(self, dialer, listener, port, *, seconds):
        """One finite cut of an independently enrolled IPv4/TCP listener.

        This acts only on this fixture's AF_UNIX peer traffic. The caller
        supplies the physical listener orientation and must attest the live
        tuple separately. These counters measure discarded Ethernet frames,
        not Xray failover, TCP payload, PPP, or production state.
        """
        pair = frozenset((dialer, listener))
        scope = ((dialer, listener, port) == INSERT_MIDDLE_CARRIER if self._insert else
                 not self._ordinary and pair in PRIMARY_PAIRS)
        l.need(scope and type(port) is int and port in TEST_TUNNEL_PORTS and
               type(seconds) in (int, float) and 0.01 <= seconds <= MAX_CUT_SECONDS, 'FABRIC_CUT_SCOPE')
        with self._lock:
            self._check_switch()
            l.need(self._cut is None, 'FABRIC_CUT_ACTIVE')
            l.need(pair not in self._spent, 'FABRIC_CUT_SPENT')
            start = time.monotonic_ns()
            cut = _CarrierCut(dialer, listener, port, start, start + int(seconds*1_000_000_000))
            self._spent.add(pair)
            self._cut = cut

        def observe():
            with self._lock:
                self._check_switch()
                return {'dialer': cut.dialer, 'listener': cut.listener, 'port': cut.port, 'activatedNs': cut.activated_ns,
                        'expiresNs': cut.expires_ns, 'releaseRequestedNs': cut.released_ns, 'drops': dict(cut.drops),
                        'ambiguousTCP': cut.ambiguous, 'active': self._cut is cut and time.monotonic_ns() < cut.expires_ns}
        try:
            yield observe
        finally:
            with self._lock:
                self._cut = None
                cut.released_ns = time.monotonic_ns()

    def _cut_packet(self, source, target, packet):
        cut = self._cut
        if cut is None or time.monotonic_ns() >= cut.expires_ns or packet[12:14] != b'\x08\x00':
            return False
        dialer, listener = cut.dialer, cut.listener
        forward = (source, target) == (dialer, listener)
        if not forward and (source, target) != (listener, dialer):
            return False
        ip = packet[14:]
        if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6 or ip[12:20] != self._ip[source]+self._ip[target]:
            return False
        header = (ip[0] & 15)*4
        total = int.from_bytes(ip[2:4], 'big')
        if (int.from_bytes(ip[6:8], 'big') & 0x3fff or not 20 <= header <= total-20 or total > len(ip) or
                not 20 <= (ip[header+12] >> 4)*4 <= total-header):
            # Do not blackhole unclassifiable segments that might carry a
            # different port. The run must reject ambiguous fault evidence.
            cut.ambiguous += 1
            return False
        start = header + (2 if forward else 0)
        if int.from_bytes(ip[start:start+2], 'big') != cut.port:
            return False
        cut.drops['dialerToListener' if forward else 'listenerToDialer'] += 1
        return True

    def _forward(self, src, packet):
        with self._lock:
            dst = packet[:6]
            if (not 14 <= len(packet) <= 1514 or packet[6:12] != self._mac[src] or
                    packet[12:14] not in (b'\x08\x00', b'\x08\x06') or
                    (dst != b'\xff'*6 and (dst not in self._by_mac or dst == self._mac[src]))):
                self._counts[src]['rejected'] += 1
                return
            self._counts[src]['rx'] += 1
            targets = (r for r in self._ports if r != src) if dst == b'\xff'*6 else (self._by_mac[dst],)
            for role in targets:
                if self._insert and not self._insert_packet(src, role, packet):
                    self._counts[src]['rejected'] += 1
                    continue
                if dst != b'\xff'*6 and self._cut_packet(src, role, packet):
                    continue
                counter = None
                if dst != b'\xff'*6:
                    counter = (self._esp[f'{src}>{role}'] if self._insert and packet[12:14]==b'\x08\x00'
                               and packet[23]==50 else self._ike_counter(src, role, packet))
                try:
                    self._ports[role].send(packet)
                except (BlockingIOError, ConnectionRefusedError):
                    self._counts[role]['undelivered'] += 1
                    if counter is not None:
                        counter['undelivered'] += 1
                else:
                    self._counts[role]['tx'] += 1
                    if counter is not None:
                        counter['forwarded'] += 1

    def _insert_packet(self, src, dst, packet):
        if packet[12:14] != b'\x08\x00':
            return True  # ARP still uses stock forwarding.
        ip = packet[14:]
        if (len(ip) < 20 or ip[0] >> 4 != 4 or ip[12:20] != self._ip[src]+self._ip[dst]
                or int.from_bytes(ip[6:8], 'big') & 0x3fff):
            return False  # no off-fabric IPv4 or unclassifiable fragments
        if ip[9] == 17:
            # Reuse the stock P/R1 IKE counter's pair, fragment and port
            # checks. No NAT here: both UDP ports must be the same stock port.
            if packet[:6] != self._mac[dst] or self._ike_counter(src, dst, packet) is None:
                return False
            start, total = (ip[0] & 15)*4, int.from_bytes(ip[2:4], 'big')
            return (ip[start:start+2] == ip[start+2:start+4] and
                    int.from_bytes(ip[start+4:start+6], 'big') == total-start)
        start = (ip[0] & 15)*4
        total = int.from_bytes(ip[2:4], 'big')
        if ip[9] == 50:
            # XFRM transport-mode ESP carries L2TP/UDP here without NAT-T.
            # The guest kernels authenticate ESP; the switch only gates its
            # pinned Ethernet/IPv4 tuple, length and absence of fragments.
            return ((src,dst) in _IPSEC_PAIR and packet[:6] == self._mac[dst]
                    and 20 <= start <= total-8 and total <= len(ip))
        if ip[9] != 6:
            return ip[9] == 1
        if not 20 <= start <= total-20 <= len(ip)-20:
            return False
        sport = int.from_bytes(ip[start:start+2], 'big')
        dport = int.from_bytes(ip[start+2:start+4], 'big')
        source_carrier, target_carrier = sport in TEST_TUNNEL_PORTS, dport in TEST_TUNNEL_PORTS
        if source_carrier or target_carrier:
            return (source_carrier != target_carrier and
                    (_INSERT_WIRES.get(dport)==(src,dst) if target_carrier else _INSERT_WIRES.get(sport)==(dst,src)))
        return True

    def _ike_counter(self, src, dst, packet):
        counters = self._ike.get(f'{src}>{dst}')
        ip = packet[14:]
        if (counters is None or packet[12:14] != b'\x08\x00' or len(ip) < 28 or ip[0] >> 4 != 4 or
                ip[9] != 17 or ip[12:20] != self._ip[src]+self._ip[dst] or int.from_bytes(ip[6:8],'big') & 0x3fff):
            return None
        offset, total = (ip[0] & 15)*4, int.from_bytes(ip[2:4], 'big')
        if not 20 <= offset <= total-8 or total > len(ip):
            return None
        if not 8 <= int.from_bytes(ip[offset+4:offset+6],'big') <= total-offset:
            return None
        return counters.get(str(int.from_bytes(ip[offset+2:offset+4],'big')))

    def ike_snapshot(self):
        with self._lock:
            self._check_switch()
            return {way:{port:dict(row) for port,row in ports.items()} for way,ports in self._ike.items()}

    def ipsec_snapshot(self):
        with self._lock:
            self._check_switch()
            return {'udp':{way:{port:dict(row) for port,row in ports.items()} for way,ports in self._ike.items()},
                    'esp':{way:dict(row) for way,row in self._esp.items()}}

    def _check_switch(self):
        l.need(self._error is None and self._thread.is_alive() and not self._stop.is_set(), 'FABRIC_SWITCH_STOPPED')

    def snapshot(self):
        with self._lock:
            self._check_switch()
            return {r: dict(c) for r, c in self._counts.items()}

    def close(self):
        self._stop.set()
        if self._thread.ident is not None:
            self._thread.join(2)
        try:
            l.need(not self._thread.is_alive(), 'FABRIC_SWITCH_DID_NOT_REAP')
        finally:
            for end in (*self._guest.values(), *self._ports.values()):
                end.close()

    def __exit__(self, *_):
        self.close()
