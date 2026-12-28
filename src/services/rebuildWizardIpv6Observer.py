"""Fixed, stdin-free wizard observation over the existing pinned SSH transport."""
import hashlib
import ipaddress
import json
import os
import re
import socket
import stat
import subprocess
import sys

SSH_PORT = 22


def read(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError()
        return stream.read(limit + 1)


def output(*argv):
    # The outer timeout also bounds child startup, read and natural exit.
    with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as child:
        try:
            data = child.stdout.read(8193)
            if len(data) > 8192 or child.stderr.read(1) or child.wait() != 0:
                raise ValueError()
            return data
        finally:
            if child.poll() is None:
                child.kill()


def listener(address):
    # AF_INET6 wildcard covers this address only if it is currently assigned
    # here; do not confuse a freebind socket, IPv4/mapped socket or zone with it.
    devices = json.loads(output('/usr/sbin/ip', '-j', '-6', 'addr', 'show',
                                'scope', 'global', 'to', str(address) + '/128'))
    interfaces = [(row['ifindex'], row['ifname']) for row in devices if 'UP' in row['flags']
                  for addr in row['addr_info'] if addr.get('family') == 'inet6' and addr.get('scope') == 'global'
                  and addr.get('local') == str(address) and addr.get('preferred_life_time', 0) > 0
                  and not any(addr.get(flag) for flag in ('tentative', 'deprecated', 'dadfailed', 'temporary'))]
    if len(interfaces) != 1:
        raise ValueError()
    evidence = []
    for line in output('/usr/bin/ss', '-6Hltnep', 'sport = :22').decode('ascii').splitlines():
        state, rx, tx, local, _, *details = line.split()
        literal, port = local.rsplit(':', 1)
        if state != 'LISTEN' or int(port) != SSH_PORT:
            raise ValueError()
        # A scoped or ambiguous matching socket is not proof of a listener
        # for the intended unscoped address. Other specific binds don't count.
        if '%' in literal:
            raise ValueError()
        bound = ipaddress.IPv6Address(literal.strip('[]')) if literal != '*' else ipaddress.IPv6Address('::')
        if bound != address and not bound.is_unspecified:
            continue
        fields = tuple(tuple(s for s in details if s.startswith(prefix)) for prefix in ('ino:', 'sk:', 'v6only:', 'users:'))
        if any(len(field) != 1 for field in fields) or not re.fullmatch(r'ino:[1-9][0-9]*', fields[0][0]) \
                or not re.fullmatch(r'sk:(?!0+$)[0-9a-f]+', fields[1][0]) or fields[2][0] not in ('v6only:0', 'v6only:1'):
            raise ValueError()
        # Port 22 by itself is not approval. Require the listener's sole
        # kernel-reported owner to be the installed OpenSSH server, not an
        # unrelated process with a matching name or socket-activated proxy.
        owner = re.fullmatch(r'users:\(\("sshd",pid=([1-9][0-9]*),fd=([0-9]+)\)\)', fields[3][0])
        if not owner:
            raise ValueError()
        pid, fd = owner.groups()
        if not os.path.samestat(os.stat('/usr/sbin/sshd'), os.stat('/proc/' + pid + '/exe')) \
                or os.readlink('/proc/' + pid + '/fd/' + fd) != 'socket:[' + fields[0][0][4:] + ']':
            raise ValueError()
        evidence.append([str(bound), fields])
    if len(evidence) != 1:
        raise ValueError()
    boot = read('/proc/sys/kernel/random/boot_id', 37).decode('ascii')
    if not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n', boot):
        raise ValueError()
    generation = json.dumps([str(address), interfaces, evidence, boot, os.stat('/proc/self/ns/net').st_ino])
    print(hashlib.sha256(generation.encode('ascii')).hexdigest())


def main():
    _, action, machine, literal = sys.argv
    address = ipaddress.IPv6Address(literal)
    if not re.fullmatch(r'[0-9a-f]{32}', machine) or machine == '0' * 32 or str(address) != literal \
            or address not in ipaddress.IPv6Network('2000::/3') or '%' in literal:
        raise ValueError()
    machine_bytes = read('/etc/machine-id', 33)
    if machine_bytes not in (machine.encode('ascii'), machine.encode('ascii') + b'\n'):
        raise ValueError()
    if action == 'peer':
        listener(address)
    elif action == 'dial':
        # Exactly one literal AF_INET6/TCP connect, no DNS, payload or retry.
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP) as sock:
            sock.settimeout(2)
            sock.connect((literal, SSH_PORT, 0, 0))
    else:
        raise ValueError()


try:
    main()
except Exception:
    sys.exit(1)
