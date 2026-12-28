"""Finite host parser replay. Only safe counts and provenance leave this module."""
import contextlib
import hashlib
import ipaddress
import json
import re
import runpy
from unittest.mock import patch


PINS = {
    'fork-ppp-unit.json': '7521de857fde10833a81c8af081853dba2880a8e13bcc7ef44874c53cbdcede2',
    'activation-progress.jsonl': '728e1130a8f5c1e9eb62ccfaa9099436ade78783bb85288aaebc639349ed86a4',
    'fork-ppp-lac-stop.json': '3cd4dfb2305b299fbad7f48dcda134d982047c8485d4aad34c644486d612f63b',
}
HOST_PIN = 'a256fe666cc70dbcb6a6b137c650f3e34523558c85e2137c14e5a0cd0bb2b634'


def need(ok, label):
    if not ok:
        raise ValueError(label)


def pinned(path, digest, limit):
    with path.open('rb') as handle:
        data = handle.read(limit + 1)
    need(len(data) <= limit and hashlib.sha256(data).hexdigest() == digest, 'HOST_SOURCE_PIN')
    return data


def one(pattern, text):
    matches = list(re.finditer(pattern, text, re.MULTILINE))
    need(len(matches) == 1, 'HOST_CAPTURE_SHAPE')
    return matches[0]


def replay(root, archive):
    host = root / 'src/services/rebuildRelayDirectHost.py'
    pinned(host, HOST_PIN, 2**20)
    g = runpy.run_path(str(host))['session_sample'].__globals__
    retained = archive / 'run/vm'
    sources = {name: pinned(retained / name, digest, 65536) for name, digest in PINS.items()}
    commands = json.loads(sources['fork-ppp-unit.json'])['sides']['R1']['commands']

    def stdout(name, *, tail=False):
        row = commands[name]
        need(row['exit'] == 0 and row['stderr'] == '' and (tail or not row['truncated']), 'HOST_CAPTURE_INCOMPLETE')
        return row['stdout']

    table = stdout('pppol2tp').encode()
    header = g['SESSION_L2TP_HEADER']
    need(table.count(header) == 1, 'HOST_CAPTURE_HEADER')
    table = table[table.index(header):]  # retained diagnostic command prefixes the proc bytes
    key = tuple(int(v, 16) for v in one(rb' ([0-9A-F]{4})/([0-9A-F]{4}) -> ([0-9A-F]{4})/([0-9A-F]{4}) 3 Y', table).groups())
    # Journal is a retained bounded tail; the stock argv parser below must accept the *entire* logged argument vector.
    journal = stdout('journal', tail=True)
    argv_lines = re.findall(r'^.*?xl2tpd\[([0-9]+)\]: "([^"\n]*)"\s*$', journal, re.MULTILINE)
    need(bool(argv_lines) and len({pid for pid, _ in argv_lines}) == 1, 'HOST_CAPTURE_ARGV')
    argv = b'\0'.join(arg.encode('ascii') for _, arg in argv_lines) + b'\0'
    endpoints = stdout('ipAddr')
    idx, name = one(r'^([0-9]+):\s+(ppp[0-9]+)(?:[@:]|\s)', endpoints).groups()
    need(one(r'^([0-9]+):\s+(ppp[0-9]+)(?:[@:]|\s)', stdout('pppLinks')).groups() == (idx, name), 'HOST_CAPTURE_IFINDEX')
    local, peer, peer_name = one(r'^\s+inet ([0-9.]+) peer ([0-9.]+)/32 scope global (ppp[0-9]+)', endpoints).groups()
    need(peer_name == name, 'HOST_CAPTURE_IPCP')
    # Same range as the retained diagnostic, reconstructed from the original local subnet.
    # This is a model operand, not an enrolled manifest or pool receipt.
    subnet = ipaddress.ip_network(local + '/24', strict=False)
    pool = (ipaddress.IPv4Address(local), subnet[10], subnet[250])
    _, tid, sid, _, offered = g['session_ppp_argv'](argv, pool)
    need((tid, sid) == key[:2] and peer != offered, 'HOST_CAPTURE_IPCP_DIFFERENCE')
    history = [json.loads(line) for line in sources['activation-progress.jsonl'].splitlines()]
    need([row.get('phase') for row in history if row.get('kind') == 'five-ppp-census'] == ['zero'], 'HOST_PROGRESS_CENSUS')
    kinds = {row.get('kind') for row in history}
    stop = json.loads(sources['fork-ppp-lac-stop.json'])
    need(stop['kind'] == 'fork-ppp-lac-stop' and stop['role'] == 'P' and stop['signal'] == 15 and stop['stopExit'] == 0
         and stop['before']['ActiveState'] == 'active' and stop['after']['ActiveState'] == 'inactive'
         and stop['after']['SubState'] == 'dead' and stop['after']['MainPID'] == '0', 'HOST_CAPTURE_LAC_STOP')
    # An active nokeys state dump survives, but no statusall or independent final R1 idle read.
    need(len(re.findall(r'^src .* dst ', stdout('xfrmState'), re.MULTILINE)) == 2, 'HOST_XFRM_RECORD')

    @contextlib.contextmanager
    def process(_proc, pid, main, _binaries, watch):
        watch()
        yield pid, pid, b'/usr/sbin/xl2tpd\0-D\0' if main == pid else argv

    def sample(native, active, address=peer):
        pids = [100, 101] if active else [100]
        # Shape of `ip -j -4 -details addr show`; retain actual ifindex/name and IPCP
        # addresses, but link-type/flags and process/FD/ioctl/PID-stamp observations are modeled.
        links = [{'ifname': name, 'ifindex': int(idx), 'link_type': 'ppp', 'flags': ['UP', 'POINTOPOINT', 'LOWER_UP'],
                  'addr_info': [{'family': 'inet', 'local': local, 'address': address, 'prefixlen': 32, 'scope': 'global'}]}]
        def read(_proc, filename, limit):
            need(filename == 'self/net/pppol2tp' and limit == 2**20, 'HOST_MODELED_PROC_READ')
            return native

        def command(*argv, **kwargs):
            need(argv == ('/usr/sbin/ip', '-j', '-4', '-details', 'addr', 'show') and kwargs == {'quiet': True}, 'HOST_MODELED_COMMAND')
            return json.dumps(links).encode()

        overrides = dict(session_cgroup=lambda _group: pids, session_process=process, session_read=read,
                         session_kernel=lambda *_: (int(name[3:]), key, 103), session_pid_stamp=lambda *_: 104, command=command)
        try:
            with patch.dict(g, overrides):
                _, rows = g['session_sample'](None, None, None, (None, None, 100, None, None, None, {}, pool),
                                              lambda pid: pid, lambda: None)
                return len(rows), all(row[2] == address for row in rows)
        except g['Refusal']:
            return None, False

    before = sample(header, False)[0]
    active, compared = sample(table, True)
    after = sample(header, False)[0]
    unavailable = sample(b'', False)[0]
    need((before, active, after, unavailable) == (0, 1, 0, None) and compared, 'HOST_STOCK_PPP_CENSUS')
    need(sample(table, True, str(subnet[251]))[0] is None and sample(table, False)[0] is None, 'HOST_PPP_NEGATIVE')

    # Explicitly synthetic statusall records, NOT conversions of the retained XFRM dump:
    # an ESP direction is not an IKE association. Real host parser, no daemon or network.
    config = b'Connections:\ncelerity-l2tp: fixture\n'
    inactive = config + b'Security Associations (0 up, 0 connecting):\n  none\n'
    busy = config + (b'Security Associations (1 up, 0 connecting):\n'
                     b'celerity-l2tp[1]: ESTABLISHED fixture\n'
                     b'celerity-l2tp[1]: IKEv1 SPIs: 0123456789abcdef_i 123456789abcdef0_r\n'
                     b'celerity-l2tp{1}: INSTALLED, TRANSPORT, reqid 1, ESP SPIs: 01234567_i 12345678_o\n')
    ipsec_zero, ipsec_busy = [len(g['ipsec_status_inventory'](data, joined=True)) for data in (inactive, busy)]
    try:
        g['ipsec_status_inventory'](busy[:-1], joined=True)
    except g['Refusal']:
        ipsec_invalid = True
    else:
        ipsec_invalid = False
    need((ipsec_zero, ipsec_busy, ipsec_invalid) == (0, 1, True), 'HOST_STOCK_IPSEC_CENSUS')
    return {
        'samples': {'before': before, 'active': active, 'after': after, 'unavailable': unavailable,
                    'ipsecIdle': ipsec_zero, 'ipsecBusy': ipsec_busy},
        'retained': {'preDialZeroEvent': True, 'activeArgvDiagnosticTail': True, 'ipcpDiffersFromArgvSlot': True,
                     'activeProcPppol2tp': True, 'activeXfrmDirectionalRows': 2, 'rawIdleR1': False, 'statusall': False,
                     'postDialZeroEvent': False, 'pLacStopInactive': True,
                     'chapInstallPreimageEvent': 'five-chap-install-preimage-joined' in kinds,
                     'nativeOrdinaryMainGeoEvent': 'five-ordinary-subscription' in kinds},
        'modeled': ['idle-before-and-after', 'pool-ownership', 'link-attributes', 'process-pidfd-cgroup', 'ioctl',
                    'pid-stamp', 'statusall', 'ssh'],
        'negative': ['wrong-ipcp-pool', 'unowned-ppp-row', 'missing-proc-table', 'truncated-statusall'],
        'pins': {**PINS, 'rebuildRelayDirectHost.py': HOST_PIN},
    }
