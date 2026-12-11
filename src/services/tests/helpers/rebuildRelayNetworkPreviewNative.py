"""Native probe; only the separately checked, innermost fixture netns is mutable."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import select
import shlex
import socket
import struct
import subprocess
import sys


def ns(kind):
    return os.readlink('/proc/self/ns/' + kind)


host_net, host_user, parent_net, parent_user = sys.argv[1:]
assert len({ns('net'), host_net, parent_net}) == 3
assert len({ns('user'), host_user, parent_user}) == 3


def run(binary, *args, data=None):
    return subprocess.run(['/usr/sbin/' + binary, *args], input=data, capture_output=True, check=True,
                          timeout=4, env={'LC_ALL': 'C'}).stdout


assert [x['ifname'] for x in json.loads(run('ip', '-j', 'link', 'show'))] == ['lo']
assert not json.loads(run('ip', '-j', '-4', 'route', 'show', 'table', 'all'))
assert not json.loads(run('ip', '-j', '-6', 'route', 'show', 'table', 'all'))
assert not json.loads(run('nft', '-j', 'list', 'tables'))['nftables'][1:]

payload = json.load(sys.stdin)
candidate, network, account_rows = (payload[k] for k in ('candidate', 'network', 'accountMap'))
policy = candidate['nft'].encode()
run('nft', '-c', '-f', '-', data=policy)
assert not json.loads(run('nft', '-j', 'list', 'tables'))['nftables'][1:]

# Execute the unit's real startup program with native nft/ip. The only seams
# are its already asserted fixture netns and immutable file/witness inputs;
# no production paths, PID1 or systemctl are accessed.
line, = [line.removeprefix('ExecStart=') for line in candidate['net'].splitlines() if line.startswith('ExecStart=')]
argv = shlex.split(line)
assert argv[:5] == ['/usr/bin/python3', '-I', '-B', '-S', '-c']
sys.argv = ['-c', *argv[6:]]
backup, sha, path, table, cidr, mark, route_table, priority, port, witness, *account_pin = argv[6:]
assert sha == hashlib.sha256(policy).hexdigest()
assert path == '/etc/celerity-rebuild-l2tp/ingress.nft'
assert witness == '/run/celerity-rebuild-l2tp-network-' + backup
assert table == 'celerity_rebuild_l2tp' and priority == '10077'
assert (cidr, mark, route_table, port) == tuple(str(network[k]) for k in ('clientCidr', 'fwmark', 'routeTable', 'tproxyPort'))
assert len(account_pin) == bool(account_rows)
code = bytes.fromhex(argv[5].split("'", 2)[1]).decode()
source, boundary, entry = code.partition('\ntry:\n    main()\n')
assert boundary and entry.startswith('except ')
unit = {}
exec(compile(source, '<generated ExecStart>', 'exec'), unit)


def read_nft_file(observed, mode, limit):
    assert (observed, mode, limit) == (path, 0o644, 1024 * 1024)
    return policy


def absent(observed):
    assert observed == witness
    return True


unit.update(read=read_nft_file, witness_absent=absent)
unit['main']()
rows = json.loads(run('nft', '-j', '-s', '-a', 'list', 'table', 'inet', table))['nftables']
assert [r['table']['comment'] for r in rows if 'table' in r] == [backup]
assert [r['chain']['name'] for r in rows if 'chain' in r] == ['prerouting', 'input', 'forward']
maps = [r['map'] for r in rows if 'map' in r]
if account_rows:
    m, = maps
    assert (m['name'], m['type'], m['map']) == ('acct', 'ipv4_addr', 'inet_service')
    assert sorted(m['elem']) == sorted([r['ipAddress'], r['port']] for r in account_rows)
else:
    assert maps == []
pre = [r['rule']['expr'] for r in rows if 'rule' in r and r['rule']['chain'] == 'prerouting']
assert pre[-1][-3:] == [{'tproxy': {'family': 'ip', 'port': int(port)}},
                         {'mangle': {'key': {'meta': {'key': 'mark'}}, 'value': int(mark)}}, {'accept': None}]
# Restart must be read-only on precisely the same native map, rules and RPDB.
unit['main']()
assert rows == json.loads(run('nft', '-j', '-s', '-a', 'list', 'table', 'inet', table))['nftables']

if not account_rows:
    observer = runpy.run_path(str(Path(__file__).resolve().parents[2] / 'rebuildRelayDirectHost.py'))['rule_repair_policy']
    observer.__globals__['network_witness_absent'] = absent
    full, protected = observer(network, backup)
    assert full == dict(nft=unit['firewall'](run=unit['run'], d=network, token=backup, name=table), rule=True, route=True)
    selectors = ('priority', priority, 'from', cidr, 'fwmark', mark, 'table', route_table)
    run('ip', '-4', 'rule', 'del', *selectors)
    assert observer(network, backup) == ({**full, 'rule': False}, protected)
    run('ip', '-4', 'rule', 'add', *selectors)
    assert observer(network, backup) == (full, protected)

if payload['packetProbe']:
    # Both ends stay inside this fixture. Packet sockets put synthetic PPP
    # source addresses on the wire without creating any routes outside it.
    for n, account in enumerate(account_rows):
        ppp, peer = f'ppp-fixture{n}', f'client{n}'
        run('ip', 'link', 'add', ppp, 'type', 'veth', 'peer', 'name', peer)
        run('ip', 'address', 'add', f'10.255.1.{n+1}/32', 'peer', account['ipAddress'] + '/32', 'dev', ppp)
        run('ip', 'link', 'set', ppp, 'up')
        run('ip', 'link', 'set', peer, 'up')
    unselected = '10.255.1.22'
    run('ip', 'route', 'add', unselected + '/32', 'dev', 'ppp-fixture1')
    links = {x['ifname']: bytes.fromhex(x['address'].replace(':', '')) for x in json.loads(run('ip', '-j', 'link', 'show'))}

    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as client:
        def send(ip, i, interface):
            ppp, peer = f'ppp-fixture{interface}', f'client{interface}'
            client.bind((peer, 0))
            msg = str(i).encode()
            ethernet = links[ppp] + links[peer] + b'\x08\x00'
            header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 28 + len(msg), i, 0, 64, 17, 0,
                                 socket.inet_aton(ip), socket.inet_aton('192.0.2.89'))
            checksum = sum(struct.unpack('!10H', header))
            while checksum >> 16:
                checksum = (checksum & 0xffff) + (checksum >> 16)
            header = header[:10] + struct.pack('!H', 0xffff ^ checksum) + header[12:]
            udp = struct.pack('!HHHH', 42000 + i, 22345, 8 + len(msg), 0)
            client.sendall(ethernet + header + udp + msg)
            return msg

        listeners = {}
        try:
            for p in [int(port), *(r['port'] for r in account_rows)]:
                listeners[p] = listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                listener.setsockopt(socket.SOL_IP, socket.IP_TRANSPARENT, 1)
                listener.bind(('0.0.0.0', p))
            for i, (src, p) in enumerate([(r['ipAddress'], r['port']) for r in account_rows] + [(unselected, int(port))]):
                msg = send(src, i, min(i, 1))
                ready, _, _ = select.select(list(listeners.values()), [], [], 1)
                assert ready == [listeners[p]], (src, p)
                assert ready[0].recvfrom(16) == (msg, (src, 42000 + i))
            missing = account_rows[0]
            send(missing['ipAddress'], 3, 1)
            assert not select.select(list(listeners.values()), [], [], 0.2)[0], 'mapped source passed from the wrong peer'
            run('ip', 'route', 'del', missing['ipAddress'] + '/32', 'dev', 'ppp-fixture0')
            send(missing['ipAddress'], 4, 0)
            assert not select.select(list(listeners.values()), [], [], 0.2)[0], 'mapped source passed without a peer route'
            # Characterize legitimate re-assignment with a stale element: FIB
            # binds the current peer route, not the identity of a PPP session.
            run('ip', 'route', 'add', missing['ipAddress'] + '/32', 'dev', 'ppp-fixture1')
            msg = send(missing['ipAddress'], 7, 1)
            assigned = listeners[missing['port']]
            assert select.select(list(listeners.values()), [], [], 1)[0] == [assigned]
            assert assigned.recvfrom(16) == (msg, (missing['ipAddress'], 42007))
            send(missing['ipAddress'], 8, 0)
            assert not select.select(list(listeners.values()), [], [], 0.2)[0], 'former peer still matched after reassignment'
            run('ip', 'route', 'del', missing['ipAddress'] + '/32', 'dev', 'ppp-fixture1')
            run('ip', 'route', 'add', missing['ipAddress'] + '/32', 'dev', 'ppp-fixture0')
            listeners.pop(missing['port']).close()
            send(missing['ipAddress'], 5, 0)
            assert not select.select(list(listeners.values()), [], [], 0.2)[0], 'selected source fell through to the default'
            msg = send(unselected, 6, 1)
            fallback = listeners[int(port)]
            assert select.select(list(listeners.values()), [], [], 1)[0] == [fallback]
            assert fallback.recvfrom(16) == (msg, (unselected, 42006))
        finally:
            for listener in listeners.values():
                listener.close()

if account_rows:
    ip = account_rows[0]['ipAddress']
    run('nft', 'delete', 'element', 'inet', table, 'acct', '{', ip, '}')
    try:
        unit['main']()
    except (ValueError, KeyError):
        pass
    else:
        raise AssertionError('changed native account map passed the pinned observer')
