"""Unmounted two-image membership receiver; no host-effects capability.

The fixed loader supplies the exact proof bytes. A valid plan is not host
observation or authority. This entry has no manager, slot or write dispatch.
"""
import base64
from contextlib import ExitStack
from hashlib import sha256
from ipaddress import IPv4Address
import json
import os
import re
from uuid import uuid4

from rebuildMembershipPlan import AGENT_LIMIT, MembershipPlan, NamedUser
from rebuildMembershipWindow import ProcessPin
from rebuildTransitMainRuntime import MAX_ROUTES, MAX_USERS, RouteCheck, _EMAIL, _UUID, _plan
from rebuildTransitMainWindow import MAX_MAIN, TAG, MainImage, WindowError, require
from rebuildTransitMainWire import _Channel

MAX_FRAME = 24 * 1024 * 1024  # Includes LF, never an argv argument.
CONTROL = 512
AGENT_SHA = 'e4d1f39f3b61b5007f1c13b97edced139af5604f135746254c73ad803b593580'
XRAY_SHA = frozenset(('8255dd939c34cf966cc91517b6324dd3c8d0bcf49ffac8beca049a38c46845ed',
                      'e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d'))


def _need(value):
    require(value, 'REBUILD_MEMBERSHIP_WIRE_UNPROVED')


def _match(pattern, value):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def _tuple(value, size):
    _need(type(value) is list and len(value) == size)
    return value


def _number(value, minimum=0, maximum=(1 << 64) - 1):
    _need(_match(r'0|[1-9][0-9]{0,19}', value))
    n = int(value)
    _need(minimum <= n <= maximum)
    return n


def _generation(value):
    dev, ino, ctime = _tuple(value, 3)
    return _number(dev), _number(ino, 1), _number(ctime, 1)


def _metadata(value):
    mode, uid, gid = _tuple(value, 3)
    return _number(mode, maximum=0o777), _number(uid, maximum=0xffffffff), _number(gid, maximum=0xffffffff)


def _data(value, limit):
    _need(type(value) is str and 0 < len(value) <= 4 * ((limit + 2) // 3))
    raw = base64.b64decode(value, validate=True)
    _need(0 < len(raw) <= limit and base64.b64encode(raw).decode('ascii') == value)
    return raw


def _image(value, limit):
    raw, meta, gen = _tuple(value, 3)
    metadata = _metadata(meta)
    _need(metadata[0] in (0o600, 0o640, 0o644) and metadata[1] == 0)
    return MainImage(_data(raw, limit), metadata, _generation(gen))


def _process(value):
    pid, invocation, start, executable, net = _tuple(value, 5)
    _need(_match(r'[0-9a-f]{32}', invocation) and invocation != '0' * 32)
    gen, meta = _tuple(executable, 2)
    metadata = _metadata(meta)
    _need(metadata[0] & 0o111 and not metadata[0] & 0o022 and metadata[1] == 0)
    dev, ino = _tuple(net, 2)
    return ProcessPin(_number(pid, 1, (1 << 31) - 1), invocation, _number(start, 1),
                      (_generation(gen), metadata), (_number(dev), _number(ino, 1)))


def _routes(value, managed):
    if type(value) is not list or not 0 < len(value) <= MAX_ROUTES:
        raise WindowError('REBUILD_MEMBERSHIP_WIRE_UNPROVED')
    out = []
    for row in value:
        tag, network, port, outbound, ip = _tuple(row, 5)
        _need(_match(TAG, tag) and tag in managed and network in ('tcp', 'udp') and _match(TAG, outbound)
              and type(ip) is str and len(ip) <= 15 and str(IPv4Address(ip)) == ip)
        out.append(RouteCheck(tag, network, _number(port, 1, 65535), outbound, target_ip=ip))
    _need({r.inbound_tag for r in out} == set(managed) and
          len({(r.inbound_tag, r.network, r.target_port, r.target_ip) for r in out}) == len(out))
    return tuple(out)


def _decode_plan(value, proof_sha):
    tag, old, new, processes, binaries, rows, routes = _tuple(value, 7)
    _need(_match(TAG, tag))
    xray, agent, proof = _tuple(binaries, 3)
    _need(type(xray) is str and xray in XRAY_SHA and agent == AGENT_SHA and proof == proof_sha)
    expected_main, expected_agent = map(_image, _tuple(old, 2), (MAX_MAIN, AGENT_LIMIT))
    main_after, agent_after = map(_data, _tuple(new, 2), (MAX_MAIN, AGENT_LIMIT))
    xp, ap = map(_process, _tuple(processes, 2))
    _need(xp.pid != ap.pid and xp.invocation_id != ap.invocation_id and xp.net == ap.net)
    if type(rows) is not list or not 0 < len(rows) <= MAX_USERS // 2:
        raise WindowError('REBUILD_MEMBERSHIP_WIRE_UNPROVED')
    users = []
    for row in rows:
        email, uuid = _tuple(row, 2)
        _need(_match(_EMAIL, email) and email == email.lower() and _match(_UUID, uuid))
        users.append(NamedUser(email, uuid))
    _need(all(a.email < b.email for a, b in zip(users, users[1:])) and len({u.uuid for u in users}) == len(users))
    plan = MembershipPlan(tag=tag, main_before=expected_main.data, agent_before=expected_agent.data,
                          main_after=main_after, agent_after=agent_after)
    before, after = _tuple(routes, 2)
    before, after = _routes(before, plan.before), _routes(after, plan.after)
    _plan(plan.main_before, frozenset(plan.before), before)
    _plan(plan.main_after, frozenset(plan.after), after)
    return plan, tuple(users), expected_main, expected_agent, (xp, ap), (before, after)


def _read(channel, limit):
    line = bytearray()
    while len(line) < limit:
        chunk = channel._read_wait(min(65536, limit - len(line)))
        _need(chunk)
        line.extend(chunk)
        lf = chunk.find(b'\n')
        if lf < 0:
            continue
        _need(lf == len(chunk) - 1)
        value = json.loads(line[:-1].decode('ascii'))
        _need(json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(',', ':')).encode('ascii') + b'\n' == line)
        channel._peer_waiting()
        return value, sha256(line).hexdigest()
    raise WindowError('REBUILD_MEMBERSHIP_WIRE_LIMIT')


def serve(proof_bytes, *, deadline):
    """Own one raw stdio exchange. Only a clean disabled handshake exits 0."""
    try:
        proof_sha = sha256(proof_bytes).hexdigest()
        with ExitStack() as restore:
            for fd in (0, 1):
                if os.get_blocking(fd):
                    os.set_blocking(fd, False)
                    restore.callback(os.set_blocking, fd, True)
            channel = _Channel(0, 1, deadline)
            frame, digest = _read(channel, MAX_FRAME)
            action, op, value = _tuple(frame, 3)
            _need(action == 'prepare' and _match(r'[0-9a-f]{32}', op) and op != '0' * 32)
            _decode_plan(value, proof_sha)
            del frame, value
            binding = [op, digest, uuid4().hex]
            channel._peer_waiting()
            channel.send(['prepared', *binding, 'disabled'])
            frame, _ = _read(channel, CONTROL)
            # No APPLY frame or serialized switch can enable this receiver.
            _need(frame == ['close', *binding])
            channel.send(['disabled', *binding])
            channel.terminal_eof()
        channel.remaining()
        return 0
    except Exception:
        return 75  # Never leak request, source, private diagnostic, or host state.
