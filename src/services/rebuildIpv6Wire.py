# Executed from a fixed, time-bounded SSH command. Only stdin carries data.
import errno
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time


class AddressRequired(Exception):
    pass


class TcpUnavailable(Exception):
    pass


class IdleListener(Exception):
    pass


def observe(argv):
    with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as child:
        assert child.stdout is not None
        result = child.stdout.read(65537)
        if len(result) > 65536:
            child.kill()
            raise ValueError()
        if child.wait() != 0:
            raise ValueError()
        return result.decode("ascii")


def require_address(address):
    rows = json.loads(observe(["/usr/sbin/ip", "-j", "-6", "address", "show", "scope", "global"]))
    if not any(row.get("family") == "inet6" and row.get("scope") == "global"
               and row.get("local") == address and row.get("preferred_life_time", 0) > 0
               and not any(row.get(flag) for flag in ("temporary", "deprecated", "tentative", "dadfailed"))
               for link in rows for row in link["addr_info"]):
        raise AddressRequired()


def ipv6(value):
    result = ipaddress.IPv6Address(value)
    if result.ipv4_mapped or result.scope_id or result.is_unspecified or str(result) != value:
        raise ValueError()
    return result


def port(value):
    if type(value) is not int or not 0 < value < 65536:
        raise ValueError()
    return value


def signal_ready(line):
    print(line, file=sys.stderr, flush=True)


def read_frame(sock, size):
    result = bytearray()
    while len(result) <= size:
        data = sock.recv(size + 1 - len(result))
        if not data:
            break
        result.extend(data)
    return result


def exchange(mode, target, challenge, answer):
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.settimeout(2.0)
        if mode == "listen":
            require_address(target[0])
            sock.settimeout(4.5)
            sock.bind(target)
            sock.listen(1)
            signal_ready("LISTENING")
            peer, remote = sock.accept()
            with peer:
                peer.settimeout(1.5)
                if peer.getsockname()[:2] != target or ipaddress.IPv6Address(remote[0]).ipv4_mapped:
                    raise TcpUnavailable()
                if read_frame(peer, len(challenge)) != challenge:
                    raise TcpUnavailable()
                peer.sendall(answer)
        else:
            sock.connect(target)
            if sock.getpeername()[:2] != target:
                raise TcpUnavailable()
            if mode == "connect":
                source, source_port, _, scope = sock.getsockname()
                if scope:
                    raise TcpUnavailable()
                ipv6(source)
                signal_ready("CONNECTED %s %d" % (source, source_port))
                # Leave the empty stream open through the listener-side ownership check.
                time.sleep(2.5)
            else:
                sock.sendall(challenge)
                sock.shutdown(socket.SHUT_WR)
                if read_frame(sock, len(answer)) != answer:
                    raise TcpUnavailable()


def owner(fields, profile=None):
    # Require one Xray PID with an FD for this exact socket inode. A name in
    # ss alone is insufficient, as is an Xray process on a different socket.
    process = re.search(r'users:\(\("[^"\n]+",pid=(\d+),fd=(\d+)\)\)(?=\s|$)', fields)
    inode = re.search(r'(?:^|\s)ino:([1-9]\d*)(?=\s|$)', fields)
    if not process or not inode:
        return None
    pid, fd = process.groups()
    path = "/proc/" + pid
    try:
        if not os.path.samefile(path + "/exe", "/usr/local/bin/xray"):
            return None
        if profile:
            config = {"main": b"/usr/local/etc/xray/config.json", "bridge": b"/usr/local/etc/xray-bridge/config.json"}[profile]
            with open(path + "/cmdline", "rb") as cmd:
                if cmd.read(65536).split(b"\0")[-4:] != [b"run", b"-config", config, b""]:
                    return None
        with open(path + "/stat", encoding="ascii") as file:
            start = file.read(4096).rsplit(")", 1)[1].split()[19]
        if os.readlink(path + "/fd/" + fd) != "socket:[" + inode[1] + "]":
            return None
    except (OSError, IndexError):
        return None
    return pid, start, inode[1]


def xray_socket(target, peer=None, profile=None):
    mode = "-l" if peer is None else "state"
    selector = [mode] if peer is None else [mode, "established"]
    filters = "sport = :%d" % target[1]
    if peer is not None:
        filters += " and dport = :%d" % peer[1]
    rows = observe(["/usr/bin/ss", "-H6tnpe", *selector, "( " + filters + " )"]).splitlines()
    local = "[%s]:%d" % target
    if profile and peer is None:
        if not rows:
            return "fresh"
        local = "*:%d" % target[1]
        if len(rows) != 1 or "v6only:0" not in rows[0].split():
            return None
    remote = None if peer is None else "[%s]:%d" % peer
    matches = []
    for line in rows:
        if line.startswith(("LISTEN ", "ESTAB ")):
            line = line.split(None, 1)[1]
        fields = line.split(None, 4)
        if len(fields) == 5 and fields[2] == local and (remote is None or fields[3] == remote):
            matches.append(owner(fields[4], profile))
    return matches[0] if len(matches) == 1 else None


def path_ip(address):
    addr = ipaddress.ip_address(address)
    if addr.version == 6:
        if ipv6(address) not in ipaddress.IPv6Network("2000::/3"):
            raise AddressRequired()
    elif str(addr) != address or not 0 < addr.packed[0] < 224:
        raise AddressRequired()
    return addr


def require_path_address(address):
    if path_ip(address).version == 6:
        require_address(address)
        return
    rows = json.loads(observe(["/usr/sbin/ip", "-j", "-4", "address", "show"]))
    if not any(row.get("family") == "inet" and row.get("local") == address
               for link in rows for row in link["addr_info"]):
        raise AddressRequired()


def challenge_pair(args):
    if len(args) != 2 or not all(re.fullmatch(r"[a-f0-9]{64}", part) for part in args):
        raise ValueError()
    return [bytes.fromhex(part) for part in args]


def exchange_path(mode, target, args):
    family = path_ip(target[0]).version
    listener = mode == "path-listen"
    proof = None if mode == "path-connect" else challenge_pair(args if listener else args[1:])
    with socket.socket(socket.AF_INET6 if family == 6 else socket.AF_INET, socket.SOCK_STREAM) as sock:
        if family == 6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.settimeout(2.0)
        if listener:
            require_path_address(target[0])
            sock.settimeout(4.5)
            sock.bind(target)
            sock.listen(1)
            signal_ready("LISTENING")
            try:
                peer, _ = sock.accept()
            except socket.timeout:
                raise IdleListener() from None
            assert proof is not None
            with peer:
                peer.settimeout(1.5)
                if peer.getsockname()[:2] != target or read_frame(peer, len(proof[0])) != proof[0]:
                    raise ValueError()
                peer.sendall(proof[1])
            return

        source = args[0]
        if path_ip(source).version != family or (mode == "path-connect" and len(args) != 1):
            raise ValueError()
        require_path_address(source)
        sock.bind((source, 0))
        try:
            sock.connect(target)
        except OSError as error:
            if isinstance(error, socket.timeout) or error.errno in (
                errno.ETIMEDOUT, errno.ECONNREFUSED, errno.ENETDOWN, errno.ENETUNREACH,
                errno.EHOSTDOWN, errno.EHOSTUNREACH,
            ):
                raise TcpUnavailable() from None
            raise
        if sock.getpeername()[:2] != target or sock.getsockname()[0] != source:
            raise ValueError()
        if mode == "path-connect":
            signal_ready("CONNECTED %s %d" % sock.getsockname()[:2])
            time.sleep(2.5)
        else:
            assert proof is not None
            sock.sendall(proof[0])
            sock.shutdown(socket.SHUT_WR)
            if read_frame(sock, len(proof[1])) != proof[1]:
                raise ValueError()


def ss_address(endpoint):
    address, _, _ = endpoint.rpartition(":")
    if address == "*":
        return ipaddress.IPv6Address("::")
    addr = ipaddress.ip_address(address.strip("[]"))
    return (addr.ipv4_mapped or addr) if addr.version == 6 else addr


def path_socket_rows(target, peer=None):
    selector = ["-l"] if peer is None else ["state", "established"]
    filters = "sport = :%d" % target[1]
    if peer is not None:
        filters += " and dport = :%d" % peer[1]
    rows = observe(["/usr/bin/ss", "-Htnpe", *selector, "( " + filters + " )"]).splitlines()
    for line in rows:
        if line.startswith(("LISTEN ", "ESTAB ")):
            line = line.split(None, 1)[1]
        fields = line.split(None, 4)
        if len(fields) != 5 or fields[2].rpartition(":")[2] != str(target[1]):
            raise ValueError()
        local, details = ss_address(fields[2]), fields[4]
        if peer is None:
            flags = details.split()
            if local.is_unspecified and local.version == 6:
                if ("v6only:0" in flags) == ("v6only:1" in flags):
                    raise ValueError()
            dual = local.is_unspecified and local.version == 6 and "v6only:0" in flags
            if local == target[0] or (local.is_unspecified and (local.version == target[0].version or dual)):
                yield local, dual, details
        elif local == target[0] and ss_address(fields[3]) == peer[0] and fields[3].rpartition(":")[2] == str(peer[1]):
            yield details


def path_owner(target, bindings):
    if type(bindings) is not list or len(bindings) > 2:
        raise ValueError()
    for profile, address in bindings:
        if profile not in ("main", "bridge") or address not in (str(target[0]), "0.0.0.0", "::"):
            raise ValueError()
    rows = list(path_socket_rows(target))
    if not rows:
        native_wildcard = "::" if target[0].version == 6 else "0.0.0.0"
        if any(address in (str(target[0]), native_wildcard) for _, address in bindings):
            # An expected listener disappeared. Do not replace its proof with
            # a listener we start ourselves or degrade to the other family.
            raise ValueError()
        return None
    if len(rows) != 1:
        raise ValueError()
    local, dual, details = rows[0]
    profiles = [profile for profile, address in bindings if address == str(local) or (dual and address == "0.0.0.0")]
    if len(profiles) != 1:
        raise ValueError()
    attribution = owner(details, profiles[0])
    if attribution is None:
        raise ValueError()
    return attribution, profiles[0]


def path_observe(mode, target, args):
    require_path_address(target[0])
    target = (path_ip(target[0]), target[1])
    if mode == "path-inspect" and len(args) == 1:
        attribution = path_owner(target, args[0])
        if attribution is None:
            print("FRESH")
        else:
            print("XRAY", *attribution[0])
        return
    if mode != "path-attribute" or len(args) != 4:
        raise ValueError()
    source, source_port, expected, bindings = args
    peer = (path_ip(source), port(source_port))
    if peer[0].version != target[0].version or type(expected) is not list or len(expected) != 3 or not all(
        re.fullmatch(r"[1-9]\d{0,19}", value) for value in expected
    ):
        raise ValueError()
    attribution = path_owner(target, bindings)
    if attribution is None or attribution[0] != tuple(expected):
        raise ValueError()
    until = time.monotonic() + 0.75
    while True:
        rows = list(path_socket_rows(target, peer))
        if rows:
            accepted = owner(rows[0], attribution[1])
            if len(rows) != 1 or accepted is None or accepted[:2] != attribution[0][:2]:
                raise ValueError()
            if path_owner(target, bindings) != attribution:
                raise ValueError()
            print("OK")
            return
        if time.monotonic() >= until:
            raise ValueError()
        time.sleep(0.04)


def main():
    frame = sys.stdin.buffer.read(513)
    if len(frame) > 512:
        raise ValueError()
    data = json.loads(frame)
    mode, address, number, *args = data
    if mode in ("path-listen", "path-dial", "path-connect"):
        exchange_path(mode, (address, port(number)), args)
        print("OK")
        return
    if mode in ("path-inspect", "path-attribute"):
        path_observe(mode, (address, port(number)), args)
        return
    if ipv6(address) not in ipaddress.IPv6Network("2000::/3"):
        raise AddressRequired()
    target = (address, port(number))
    if mode in ("listen", "dial", "connect"):
        if mode == "connect":
            if args:
                raise ValueError()
            challenge, answer = None, None
        else:
            challenge, answer = challenge_pair(args)
        try:
            exchange(mode, target, challenge, answer)
        except OSError as error:
            # Socket failures are distinct from failure to run address/ss tools.
            if isinstance(error, FileNotFoundError):
                raise ValueError() from None
            raise TcpUnavailable() from None
    elif mode == "inspect" and (not args or args in (["main"], ["bridge"])):
        require_address(address)
        attribution = xray_socket(target, profile=args[0] if args else None)
        if attribution == "fresh":
            print("FRESH")
            return
        if attribution is None:
            raise TcpUnavailable()
        print("XRAY", *attribution)
        return
    elif mode == "attribute" and len(args) in (5, 6):
        profile = args[5] if len(args) == 6 else None
        if profile not in (None, "main", "bridge"):
            raise ValueError()
        source, source_port, *expected = args[:5]
        ipv6(source)
        if not all(re.fullmatch(r"[1-9]\d{0,19}", value) for value in expected):
            raise ValueError()
        peer = (source, port(source_port))
        require_address(address)
        until = time.monotonic() + 0.75
        while True:
            accepted = xray_socket(target, peer, profile)
            if accepted is not None and accepted[:2] == tuple(expected[:2]):
                if xray_socket(target, profile=profile) == tuple(expected):
                    break
                raise TcpUnavailable()
            if time.monotonic() >= until:
                raise TcpUnavailable()
            time.sleep(0.04)
    else:
        raise ValueError()
    print("OK")


try:
    main()
except AddressRequired:
    sys.exit(71)
except TcpUnavailable:
    sys.exit(72)
except IdleListener:
    sys.exit(73)
except Exception:
    sys.exit(70)
