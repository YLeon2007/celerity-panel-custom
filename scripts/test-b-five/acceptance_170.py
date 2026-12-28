"""Read-only witnesses for the separately authorized 1.7.0 TEST B.

No VM, panel, SSH, filesystem write, or launcher entry point. ``observe_local_listener``
reads just one selected TEST guest port. The caller must provide original, independently
bound observations, not derive the expected state from the panel reply. These checks
alone do not qualify a test run or the provenance of its inputs.
"""
import re
from subprocess import SubprocessError, run


class Hold(RuntimeError):
    """Fixed reason only. Never expose a raw response, CHAP data, or account details."""


_ID = re.compile(r'[a-f0-9]{24}')
_BOOT = re.compile(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}')
_MARKERS = (b'# BEGIN CELERITY MANAGED L2TP USERS', b'# END CELERITY MANAGED L2TP USERS')
_CHAP_LIMIT = 1024 * 1024


def _need(ok, code):
    if not ok:
        raise Hold(code)


def _port(value):
    return type(value) is int and 1 <= value <= 65535


def _node(value):
    return type(value) is str and _ID.fullmatch(value) is not None


def observe_local_listener(protocol, port):
    """Fixed local advisory. No active connections; absence is not a reservation."""
    _need(protocol in ('tcp', 'udp') and _port(port), 'PORT_OBSERVER_INPUT')
    try:
        result = run(['/usr/bin/ss', '-H', '-l', '-n', '-t' if protocol == 'tcp' else '-u',
                      'sport', '=', f':{port}'], capture_output=True, timeout=3, check=False,
                     env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'})
    except (OSError, SubprocessError, TimeoutError):
        raise Hold('PORT_OBSERVER_UNAVAILABLE') from None
    _need(result.returncode == 0 and len(result.stdout) <= 1024 * 1024, 'PORT_OBSERVER_REPLY')
    expected = b'LISTEN' if protocol == 'tcp' else b'UNCONN'
    rows = result.stdout.splitlines()
    for line in rows:
        fields = line.split()
        # With exactly one protocol switch ss omits the Netid column.
        _need(len(fields) == 5 and fields[0] == expected and fields[1].isdigit()
              and fields[2].isdigit() and fields[3].rpartition(b':')[2] == str(port).encode(),
              'PORT_OBSERVER_REPLY')
    return 'occupied' if rows else 'free'


def check_port_reply(mode, source_id, target_id, protocol, port, candidates, independent, reply):
    """Use None only when the explicitly scoped SSH observation was unavailable."""
    _need(mode in ('forward', 'reverse') and protocol in ('tcp', 'udp') and _port(port)
          and _node(source_id) and _node(target_id) and source_id != target_id and type(candidates) is tuple
          and len(candidates) <= 12 and all(_port(x) and x != port for x in candidates)
          and len(set(candidates)) == len(candidates) and independent in (None, 'free', 'occupied'), 'PORT_CASE')
    state = 'not-checked' if independent is None else independent
    listener = target_id if mode == 'forward' else source_id
    _need(type(reply) is dict and reply.keys() == {'listenerId', 'protocol', 'tunnelPort', 'state', 'suggestedPort'}
          and reply['listenerId'] == listener and reply['protocol'] == protocol
          and type(reply['tunnelPort']) is int and reply['tunnelPort'] == port and reply['state'] == state,
          'PORT_RESULT')
    suggested = reply['suggestedPort']
    _need(suggested is None or state == 'occupied' and _port(suggested) and suggested in candidates, 'PORT_SUGGESTION')
    return state


def _marker_rows(payload):
    return [(i, line) for i, line in enumerate(payload.split(b'\n')) if line.strip(b' \t\r\v\f') in _MARKERS]


def check_chap_lifecycle(install_preimage, before, synced, removed):
    """Require the pinned Install preimage, and original bytes at the three indicated phases.

    Each sample is (bytes, (mode, uid, gid)). Proves exact old prefix preservation;
    verifying the intended account change and collecting authorized samples remain caller-owned.
    """
    _need(type(install_preimage) is bytes and len(install_preimage) <= _CHAP_LIMIT, 'CHAP_PREIMAGE')
    marks = _marker_rows(install_preimage)
    _need(tuple(line for _, line in marks) == _MARKERS, 'CHAP_PREIMAGE')
    lines = install_preimage.split(b'\n')[marks[0][0]+1:marks[1][0]]
    _need(all(not row.removesuffix(b'\r').lstrip(b' \t') or row.removesuffix(b'\r').lstrip(b' \t').startswith(b'#')
              for row in lines), 'CHAP_PREIMAGE_ACTIVE')
    prefix = install_preimage + b'\n'
    blocks = []
    for sample in (before, synced, removed):
        _need(type(sample) is tuple and len(sample) == 2 and type(sample[0]) is bytes and len(sample[0]) <= _CHAP_LIMIT
              and type(sample[1]) is tuple and all(type(x) is int for x in sample[1])
              and sample[1] == (0o600, 0, 0), 'CHAP_SAMPLE')
        data = sample[0]
        seen = tuple(line for _, line in _marker_rows(data))
        if len(blocks) == 2:
            _need(data == prefix, 'CHAP_REMOVE')
        else:
            _need(data.startswith(prefix + _MARKERS[0] + b'\n') and data.endswith(_MARKERS[1] + b'\n')
                  and seen == _MARKERS * 2, 'CHAP_LAYOUT')
        blocks.append(data[len(prefix):])
    _need(blocks[0] != blocks[1], 'CHAP_CHANGE_NOT_OBSERVED')
    return {'inactivePrefixPreserved': True, 'workingBlockChanged': True, 'workingBlockRemoved': True}


def check_ppp_reply(node_id, before, after, reply):
    """Join a census to independent enclosing samples: (boot ID, tuples of ifindex/tunnel/session).

    Two absent samples denote an explicitly scoped unavailable-read case, never zero.
    The caller must establish the node binding, how the sessions are attributed, and the
    enclosing observation times. This function neither enumerates PPP nor proves egress.
    """
    _need(_node(node_id) and type(reply) is dict and reply.keys() == {'nodeId', 'activeSessions'}
          and reply['nodeId'] == node_id, 'PPP_REPLY')
    value = reply['activeSessions']
    if before is None or after is None:
        _need(before is None and after is None and value is None, 'PPP_UNAVAILABLE')
        return None
    for sample in (before, after):
        _need(type(sample) is tuple and len(sample) == 2 and type(sample[0]) is str and _BOOT.fullmatch(sample[0])
              and type(sample[1]) is tuple and len(sample[1]) <= 2048, 'PPP_OBSERVATION')
        _need(all(type(row) is tuple and len(row) == 3 and all(type(x) is int and x > 0 for x in row)
                  and row[0] <= 2**31-1 and row[1] <= 65535 and row[2] <= 65535 for row in sample[1]), 'PPP_OBSERVATION')
        _need(len(set(sample[1])) == len(sample[1]), 'PPP_DUPLICATE')
    _need(before[0] == after[0] and set(before[1]) == set(after[1]), 'PPP_CHANGED')
    _need(type(value) is int and value == len(before[1]), 'PPP_COUNT')
    return value
