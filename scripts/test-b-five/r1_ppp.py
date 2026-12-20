"""Read-only R1 guest worker. No service control, configuration reads or fixture writes."""
from vm_timing import scaled
from contextlib import contextmanager, ExitStack
import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import socket
import stat
import struct
import subprocess as sp
import sys
import time
import traceback

ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'HOME': '/root'}
PROC = Path('/proc')
RUN = Path('/run/c3-testb')
XL = '/usr/sbin/xl2tpd'
PPP = '/usr/sbin/pppd'
STOCK = {XL: '48bd1fd6a7b9d4cdd3a5f20386654b2fa03ee19a9abdc9a1012ddf605290654b',
         PPP: 'eb93a25616854a7bdeeff5e6317601eac9f33c69d68bc5a1d127a9eb4530c3bf'}
FLAGS = {'UP', 'POINTOPOINT', 'LOWER_UP'}
IFF = 1 | 16 | (1 << 16)  # UP, POINTOPOINT, LOWER_UP
BOOT = r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
IFACE = r'ppp(?:0|[1-9][0-9]{0,5})'
LABEL = r'[a-z][a-z0-9-]{0,47}'
MAX_SECONDS = 600
MAX_FRAME = 4096


class Hold(RuntimeError):
    """All messages must be fixed, sanitized reason codes."""


class ObserverHold(Hold):
    def __init__(self, reason, observer):
        super().__init__(reason)
        self.observer = observer


_DIAGNOSTIC_FIELDS = frozenset(('ifname','ifindex','addr_info','prefixlen','scope','local','peer','address','flags',
                               'link_type','family','role','mac','files','MainPID','InvocationID','ControlGroup',
                               'ActiveState','SubState','boot','dmi','l2tp','pppd','xl2tpd','ids'))
_DIAGNOSTIC_TYPES = frozenset(('ValueError','JSONDecodeError','UnicodeDecodeError','TypeError','KeyError','IndexError',
                               'AttributeError','SubprocessError','TimeoutExpired','CalledProcessError','error'))
_SAFE_DIAGNOSTIC = (
    r'(?:not enough|too many) values to unpack \(expected \d{1,6}(?:, got \d{1,6})?\)',
    r'(?:list|tuple|string) index out of range',
    r'(?:Expecting value|Extra data|Expecting property name enclosed in double quotes|Invalid control character at|'
    r"Expecting '[,:]' delimiter): line \d{1,9} column \d{1,9} \(char \d{1,9}\)",
    r'(?:unpack requires a buffer of \d{1,8} bytes|'
    r'unpack_from requires a buffer of at least \d{1,8} bytes for unpacking \d{1,8} bytes at offset \d{1,8} '
    r'\(actual buffer size is \d{1,8}\))',
)


def safe_observer_message(message):
    return (message == '[redacted]' or any(message == repr(key) for key in _DIAGNOSTIC_FIELDS) or
            any(re.fullmatch(pattern,message) for pattern in _SAFE_DIAGNOSTIC))


def observer_error(exc):
    tail = traceback.extract_tb(exc.__traceback__, limit=-1)[0]
    tip = {'file':Path(tail.filename).name,'function':tail.name,'line':tail.lineno}
    message = str(exc)[:200]
    return {'exc_type':type(exc).__name__, 'message':message if safe_observer_message(message) else '[redacted]',
            'frame':tip}


def valid_observer_error(detail):
    if type(detail) is not dict or detail.keys() != {'exc_type','message','frame'}:
        return False
    name, message, frame = (detail[k] for k in ('exc_type','message','frame'))
    return (type(name) is str and name in _DIAGNOSTIC_TYPES and type(message) is str and len(message) <= 200 and
            safe_observer_message(message) and type(frame) is dict and frame.keys() == {'file','function','line'} and
            type(frame['file']) is str and re.fullmatch(r'[A-Za-z0-9_.<>-]{1,90}',frame['file']) is not None and
            type(frame['function']) is str and re.fullmatch(r'[A-Za-z0-9_<>-]{1,80}',frame['function']) is not None and
            type(frame['line']) is int and 1 <= frame['line'] <= 20000)


def need(ok, reason):
    if not ok:
        raise Hold(reason)


def inputs(nonce, boot, dmi, name, seconds):
    need(re.fullmatch(r'[a-f0-9]{32}', nonce) and re.fullmatch(BOOT, boot) and re.fullmatch(BOOT, dmi)
         and re.fullmatch(IFACE, name) and type(seconds) is int and 1 <= seconds <= scaled(MAX_SECONDS), 'PPP_INPUT')


def native(*argv):
    out = sp.run(argv, env=ENV, capture_output=True, stdin=sp.DEVNULL, timeout=scaled(3))
    need(out.returncode == 0 and len(out.stdout) <= 65536, 'PPP_NATIVE_QUERY')
    return out.stdout


def link(name):
    need(re.fullmatch(IFACE, name), 'PPP_INPUT')
    rows = json.loads(native('/usr/bin/ip', '-j', '-details', 'address', 'show'))
    selected = [x for x in rows if x['ifname'] == name]
    need(selected, 'PPP_INTERFACE_ABSENT')
    need(len(selected) == 1 and selected[0].get('link_type') == 'ppp', 'PPP_INTERFACE_NOT_PPP')
    row = selected[0]
    addresses = [a for a in row['addr_info'] if a.get('family') == 'inet']
    need(FLAGS <= set(row['flags']) and len(addresses) == 1 and
         type(row['ifindex']) is int and row['ifindex'] > 0, 'PPP_INTERFACE_NOT_ACTIVE')
    a = addresses[0]
    peer = a.get('address', a.get('peer'))  # iproute2 versions use different peer keys
    need(a['prefixlen'] == 32 and a['scope'] == 'global' and peer and peer != a['local'],
         'PPP_IPCP_NOT_ACTIVE')
    # Endpoint values participate in equality but are not emitted.
    return row['ifindex'], (a['local'], peer)


def r1_fabric(mac):
    # `ip -4 address` omits the link-layer address. Read both in one dump
    # and apply the original IPv4-only constraint to the addresses locally.
    rows = json.loads(native('/usr/bin/ip', '-j', 'address', 'show', 'dev', 'test0'))
    need(len(rows) == 1 and rows[0].get('ifname') == 'test0' and rows[0]['address'] == mac and
         [(a['local'], a['prefixlen']) for a in rows[0]['addr_info'] if a['family'] == 'inet'] == [('10.77.57.3', 24)],
         'PPP_R1_FABRIC')


def guest_identity(boot, dmi):
    need(os.geteuid() == 0 and (PROC/'1/comm').read_text().strip() == 'systemd', 'PPP_NOT_R1_GUEST')
    dev = Path('/dev/vda1').stat()
    manifest = json.loads((RUN/'manifest.json').read_bytes())
    need(stat.S_ISBLK(dev.st_mode) and Path('/').stat().st_dev == dev.st_rdev and manifest['role'] == 'R1'
         and 'relay_debs' in manifest['files'] and (PROC/'sys/kernel/random/boot_id').read_text().strip() == boot
         and Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower() == dmi,
         'PPP_NOT_R1_GUEST')
    r1_fabric(manifest['mac'])
    return os.stat('/proc/self/ns/net').st_ino


def xl_unit():
    keys = ('MainPID', 'InvocationID', 'ActiveState', 'SubState', 'ControlGroup')
    rows = native('/usr/bin/systemctl', 'show', '-p', ','.join(keys), 'xl2tpd.service').decode().splitlines()
    props = dict(r.split('=', 1) for r in rows)
    need(len(rows) == 5 and props.keys() == set(keys) and props['ActiveState'] == 'active' and
         props['SubState'] == 'running' and props['ControlGroup'] == '/system.slice/xl2tpd.service' and
         re.fullmatch(r'[a-f0-9]{32}', props['InvocationID']) and int(props['MainPID']) > 1,
         'PPP_XL2TPD_NOT_ACTIVE')
    return int(props['MainPID']), props['InvocationID'], props['ControlGroup']


def ppp_pid(name):
    # pppd's stock <ifname>.pid file, not xl2tpd's separate daemon pidfile.
    with os.fdopen(os.open(f'/run/{name}.pid', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_mode & 0o022 == 0 and s.st_size <= 256,
             'PPP_PIDFILE_MODE')
        row = f.readline(32)
    need(re.fullmatch(rb'[1-9][0-9]{0,9}\n', row) and int(row) > 1, 'PPP_PIDFILE_FORMAT')
    return int(row)


@contextmanager
def pin_process(pid):
    fd = os.pidfd_open(pid, 0)
    try:
        process_live(fd)
        yield fd
    finally:
        os.close(fd)


def process_live(fd):
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    need(not poll.poll(0), 'PPP_PROCESS_EXITED')


def process(pid, exe, group, netns, *, parent=None):
    p = PROC/str(pid)
    raw = (p/'stat').read_bytes()
    fields = raw.rsplit(b') ', 1)[1].split()
    need(raw.startswith(str(pid).encode()+b' (') and fields[0] not in (b'Z', b'X', b'x') and
         (parent is None or int(fields[1]) == parent) and int(fields[19]) > 0 and p.stat().st_uid == 0 and
         (p/'cgroup').read_text() == '0::'+group+'\n' and (p/'ns/net').stat().st_ino == netns and
         os.readlink(p/'exe') == exe, 'PPP_PROCESS_OWNER')
    with (p/'exe').open('rb') as f:
        st = os.fstat(f.fileno())
        need(os.path.samestat(st, os.stat(exe)) and os.path.samestat(st, (p/'exe').stat()) and
             hashlib.file_digest(f, 'sha256').hexdigest() == STOCK[exe], 'PPP_STOCK_EXECUTABLE')
    return {'pid': pid, 'startTicks': int(fields[19]), 'exeDev': st.st_dev, 'exeInode': st.st_ino,
            'exeSha256': STOCK[exe]}


@contextmanager
def borrowed_fd(libc, pidfd, number):
    fd = libc.pidfd_getfd(pidfd, number, 0)
    need(fd >= 0, 'PPP_PIDFD_GETFD_' + errno.errorcode.get(ctypes.get_errno(), 'UNKNOWN'))
    try:
        yield fd
    finally:
        os.close(fd)


def kernel_session(name, xl_pid, pid, pidfd):
    """Join the stock LNS child, actual PPPoL2TP socket and kernel interface."""
    p = PROC/str(pid)
    with (p/'cmdline').open('rb') as f:
        args = f.read(4097)
    match = re.match(rb'/usr/sbin/pppd\0plugin\0pppol2tp\.so\0pppol2tp\0([1-9][0-9]{0,8})\0'
                     rb'pppol2tp_lns_mode\0pppol2tp_tunnel_id\0([1-9][0-9]{0,4})\0'
                     rb'pppol2tp_session_id\0([1-9][0-9]{0,4})\0', args)
    need(len(args) <= 4096 and match is not None, 'PPP_NOT_STOCK_LNS_CHILD')
    assert match is not None
    l2fd, tid, sid = map(int, match.groups())
    libc = ctypes.CDLL(None, use_errno=True)
    abi = '=HIii16sHHHH'  # Linux packed sockaddr_pppol2tp (v2 IPv4)
    with borrowed_fd(libc, pidfd, l2fd) as fd:
        st = os.fstat(fd)
        addr = ctypes.create_string_buffer(128)
        length = ctypes.c_uint(len(addr))
        need(stat.S_ISSOCK(st.st_mode) and os.readlink(p/'fd'/str(l2fd)) == f'socket:[{st.st_ino}]' and
             libc.getsockname(fd, ctypes.byref(addr), ctypes.byref(length)) == 0 and
             length.value == struct.calcsize(abi), 'PPP_L2TP_SOCKET')
        family, proto, owner, udp, address, t, s, rt, rs = struct.unpack_from(abi, addr)
        need((family, proto, owner, t, s) == (24, 1, xl_pid, tid, sid) and udp >= 0 and rt > 0 and rs > 0 and
             address[:2] == b'\x02\x00', 'PPP_L2TP_SOCKET_OWNER')
    with (PROC/'self/net/pppol2tp').open('rb') as f:
        raw = f.read(65537)
    # The stock 6.12 L2TP proc view derives the interface from the channel.
    candidates = re.findall(rb"(?m)^  SESSION '[^'\n]*' [0-9A-F]{8}/[0-9]+ "
                            rb'([0-9A-F]{4})/([0-9A-F]{4}) -> ([0-9A-F]{4})/([0-9A-F]{4}) 3 Y\n'
                            rb'   [^\n]*LNS [^\n]*\n   [^\n]*\n   interface ([^\n]+)\n', raw)
    joined = [iface for *ids, iface in candidates if tuple(int(k, 16) for k in ids) == (t, s, rt, rs)]
    need(len(raw) <= 65536 and raw.startswith(b'PPPoL2TP driver info, V2.0\n') and joined == [name.encode()],
         'PPP_KERNEL_INTERFACE_OWNER')
    check_ipv4_mode(libc, p, pidfd)
    return {'socketInode': st.st_ino, 'ids': [t, s, rt, rs], 'ipv4Mode': 'pass'}


def check_ipv4_mode(libc, process_path, pidfd):
    # Borrow the unit and channel FDs, never open the PPP device itself.
    fds = list((process_path/'fd').iterdir())
    need(len(fds) <= 128, 'PPP_FD_BOUND')
    numbers = [int(f.name) for f in fds if os.readlink(f) == '/dev/ppp']
    need(len(numbers) == 2, 'PPP_DEVICE_FDS')
    units = []
    for number in numbers:
        with borrowed_fd(libc, pidfd, number) as fd:
            dev = os.fstat(fd)
            need(stat.S_ISCHR(dev.st_mode) and (os.major(dev.st_rdev), os.minor(dev.st_rdev)) == (108, 0),
                 'PPP_DEVICE_FDS')
            try:
                unit, = struct.unpack('=i', fcntl.ioctl(fd, 0x80047456, b'\0'*4))  # PPPIOCGUNIT
            except OSError as exc:
                if exc.errno == errno.ENOTTY:  # Native PPP channel FD, not the unit.
                    continue
                raise
            mode = fcntl.ioctl(fd, 0xc008744c, struct.pack('=ii', 0x21, -1))  # PPPIOCGNPMODE IPv4
            flags, = struct.unpack('=I', fcntl.ioctl(fd, 0x8004745a, b'\0'*4))  # PPPIOCGFLAGS
            need(unit >= 0 and mode == struct.pack('=ii', 0x21, 0) and not flags & 0x200,
                 'PPP_IPV4_NOT_PASSING')  # NPMODE_PASS and not SC_LOOP_TRAFFIC
            units.append(unit)
    need(len(units) == 1, 'PPP_DEVICE_FDS')


@contextmanager
def link_monitor():
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_NONBLOCK, socket.NETLINK_ROUTE) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024*1024)
        sock.bind((0, 1 | 0x10))  # RTMGRP_LINK | RTMGRP_IPV4_IFADDR
        yield sock


def drain(sock, index=None, name=None):
    for _ in range(256):
        try:
            raw, _, flags, sender = sock.recvmsg(65536)
        except BlockingIOError:
            return
        except OSError as exc:
            raise Hold('PPP_NETLINK_LOSS' if exc.errno == errno.ENOBUFS else 'PPP_NETLINK_READ') from None
        need(raw and sender[0] == 0 and not flags & socket.MSG_TRUNC, 'PPP_NETLINK_LOSS')
        offset = 0
        while offset < len(raw):
            need(len(raw)-offset >= 16, 'PPP_NETLINK_FRAME')
            length, kind, _, _, _ = struct.unpack_from('=IHHII', raw, offset)
            need(16 <= length <= len(raw)-offset and kind not in (2, 4), 'PPP_NETLINK_LOSS')
            data = raw[offset+16:offset+length]
            if kind in (16, 17):  # RTM_NEWLINK / RTM_DELLINK
                need(len(data) >= 16, 'PPP_NETLINK_FRAME')
                _, _, arphrd, idx, state, _ = struct.unpack_from('=BBHiII', data)
                if idx == index:
                    need(kind != 17, 'PPP_INTERFACE_DELETED')
                    need(arphrd == 512 and state & IFF == IFF, 'PPP_INTERFACE_WENT_DOWN')
                    for key, value in attrs(data[16:]):
                        if key == 3:  # IFLA_IFNAME
                            need(name is not None and value == name.encode()+b'\0', 'PPP_INTERFACE_RENAMED')
            elif kind == 21:  # RTM_DELADDR
                need(len(data) >= 8, 'PPP_NETLINK_FRAME')
                family, _, _, _, idx = struct.unpack_from('=BBBBI', data)
                need(idx != index or family != socket.AF_INET, 'PPP_IPV4_REMOVED')
            offset += (length+3) & ~3
    raise Hold('PPP_NETLINK_BACKLOG')


def attrs(data):
    while data:
        need(len(data) >= 4, 'PPP_NETLINK_FRAME')
        size, key = struct.unpack_from('=HH', data)
        need(4 <= size <= len(data), 'PPP_NETLINK_FRAME')
        yield key, data[4:size]
        data = data[(size+3) & ~3:]


def assert_same(opening, next_sample):
    need(opening == next_sample, 'PPP_IDENTITY_CHANGED')


def read_command(fd, deadline):
    buf = bytearray()
    while b'\n' not in buf:
        remaining = deadline-time.monotonic()
        need(remaining > 0 and select.select([fd], [], [], remaining)[0], 'PPP_WINDOW_TIMEOUT')
        chunk = os.read(fd, 128-len(buf))
        need(chunk, 'PPP_WINDOW_EOF')
        buf.extend(chunk)
        need(len(buf) < 128, 'PPP_WINDOW_PROTOCOL')
    need(buf.count(b'\n') == 1 and buf.endswith(b'\n'), 'PPP_WINDOW_PROTOCOL')
    return bytes(buf)


def observe(boot, dmi, name, nonce, seconds):
    netns = guest_identity(boot, dmi)
    deadline = time.monotonic() + seconds
    with ExitStack() as keep:
        events = keep.enter_context(link_monitor())
        index, endpoints = link(name)
        xl, invocation, group = xl_unit()
        ppp = ppp_pid(name)
        xf, pf = [keep.enter_context(pin_process(pid)) for pid in (xl, ppp)]

        def sample():
            drain(events, index, name)
            for fd in (xf, pf):
                process_live(fd)
            snapshot = {'ifname': name, 'ifindex': index, 'netnsInode': netns,
                        'xl2tpd': {**process(xl, XL, group, netns), 'invocation': invocation},
                        'pppd': process(ppp, PPP, group, netns, parent=xl),
                        'l2tp': kernel_session(name, xl, ppp, pf)}
            need(link(name) == (index, endpoints) and xl_unit() == (xl, invocation, group) and
                 ppp_pid(name) == ppp, 'PPP_IDENTITY_CHANGED')
            drain(events, index, name)
            for fd in (xf, pf):
                process_live(fd)
            need(time.monotonic() < deadline, 'PPP_WINDOW_TIMEOUT')
            return snapshot

        opening = sample()
        labels = {'opening'}
        def report(label):
            emit({'kind': 'checkpoint', 'nonce': nonce, 'role': 'R1', 'boot': boot, 'dmi': dmi, 'label': label,
                  'guestNs': time.monotonic_ns(), 'identity': opening})
        report('opening')
        # Unbuffered, single request at a time; reads are bounded regardless of peer behavior.
        while len(labels) < 32:
            wire = read_command(0, deadline)
            if wire == b'CLOSE\n':
                assert_same(opening, sample())
                report('closing')
                return
            match = re.fullmatch(rb'MARK (' + LABEL.encode() + rb')\n', wire)
            need(match is not None, 'PPP_WINDOW_PROTOCOL')
            assert match is not None
            label = match[1].decode()
            need(label not in labels and label != 'closing', 'PPP_WINDOW_PROTOCOL')
            assert_same(opening, sample())
            labels.add(label)
            report(label)
        raise Hold('PPP_WINDOW_MARK_LIMIT')


def emit(row):
    print(json.dumps(row, separators=(',', ':'), sort_keys=True), flush=True)


def main(argv):
    nonce = ''
    try:
        candidate, boot, dmi, name, seconds = argv
        need(re.fullmatch(r'[0-9]{1,3}', seconds), 'PPP_INPUT')
        seconds = int(seconds)
        inputs(candidate, boot, dmi, name, seconds)
        nonce = candidate
        observe(boot, dmi, name, nonce, seconds)
        return 0
    except Hold as exc:
        emit({'kind': 'hold', 'nonce': nonce, 'reason': str(exc)})
    except OSError as exc:
        emit({'kind': 'hold', 'nonce': nonce, 'reason': 'PPP_OBSERVATION_' + errno.errorcode.get(exc.errno, 'UNKNOWN')})
    except (ValueError, TypeError, KeyError, IndexError, AttributeError, sp.SubprocessError, struct.error) as exc:
        emit({'kind':'hold','nonce':nonce,'reason':'PPP_OBSERVATION_INVALID', **observer_error(exc)})
    return 78


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
