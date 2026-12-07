"""Exercise the three shipped epoch checks against deterministic Linux observations."""
import contextlib
import io
import json
import os
from pathlib import Path
import shlex
import stat
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import rebuildMembershipWindow as membership
import rebuildTransitMainReceiver as receiver
from rebuildTransitMainWindow import WindowError, _file_generation, _file_metadata

S = 10**9
MS = 10**6
OFFSET = 1_750_000_000 * S + 611 * MS
TICKS = 10_070
BIRTH = TICKS * S // 100 + 6 * MS
PID = 42
CASES = {'write-then-restart': (-40, (50, 1), True),
         'write-then-restart-first-closer': (-40, (1, 50), True),
         'restart-then-write': (40, (1, 1), False),
         'same-tick': (-2, (1, 1), False)}


def exercise(command, case, config=None):
    gap, delays, _ = CASES[case]
    ctime = OFFSET + BIRTH + gap * MS
    info = SimpleNamespace(st_dev=1, st_ino=2, st_ctime_ns=ctime,
                           st_mode=stat.S_IFREG | 0o600, st_uid=0, st_gid=0)
    pin = (_file_generation(info), _file_metadata(info))
    argv = (str(receiver._AGENT),)
    pid_stat = b'42 (cc-agent) S ' + b'0 ' * 18 + str(TICKS).encode() + b' 0\n'
    legacy = f'btime {OFFSET // S}\n'.encode()
    row = {'MainPID': str(PID), 'InvocationID': 'a' * 32}

    def clocks():
        calls = iter((clock, value) for offset, delay in zip((103*S, 104*S), delays) for clock, value in (
            (time.CLOCK_REALTIME, OFFSET + offset), (time.CLOCK_BOOTTIME, offset + delay * MS)))
        def read(clock):
            expected, value = next(calls)
            assert clock == expected
            return value
        return read

    def read(path, limit):
        if path == Path('/proc/stat'):
            return legacy
        if path.name == 'stat':
            return pid_stat
        assert path.name == 'cmdline'
        return os.fsencode(argv[0]) + b'\0'

    args = shlex.split(command)
    flag = args.index('-c')
    assert args[flag+2:] == (['62080'] if config is None else ['62080', 'agent-config-pin'])
    source, sentinel, tail = args[flag+1].partition('\ntry: main()\n')
    assert sentinel and tail
    ns = {}
    exec(compile(source, '<observer>', 'exec'), ns)
    ns.update(file=lambda *_: (info, b'{"token":"fixture"}' if config is None else config.encode()), unit=lambda *_: (PID, row['InvocationID'], TICKS, ''),
              owns_port=lambda *_: None, open=lambda *_: io.BytesIO(legacy),
              os=SimpleNamespace(sysconf=lambda _: 100, stat=lambda *a, **kw: info))
    buf = io.StringIO()
    with patch.object(sys, 'argv', ['observer', *args[flag+2:]]), patch.object(time, 'clock_gettime_ns', clocks()), contextlib.redirect_stdout(buf):
        try:
            exec(compile(sentinel + tail, '<observer>', 'exec'), ns)
        except SystemExit as e:
            if config is not None:
                print(buf.getvalue(), end='', file=sys.__stdout__)
                raise
            assert e.code == 70 and buf.getvalue() == 'observe-agent-config-epoch\n'
            observed = False
        else:
            assert json.loads(buf.getvalue())['agentConfig'] == ns['gen'](info)
            observed = True

    if config is not None:
        print(buf.getvalue(), end='')
        return

    authority = receiver._Authority(None, 0, None, None)
    authority.pin = (None, None, pin, pin)
    image = SimpleNamespace(generation=pin[0], metadata=pin[1])
    with patch.object(Path, 'readlink', return_value=Path(argv[0])), patch.object(Path, 'stat', return_value=info), \
         patch.object(os, 'sysconf', return_value=100), patch.object(os, 'pidfd_open', return_value=7), patch.object(os, 'close'), \
         patch.object(receiver, '_bounded_read', read), patch.object(receiver, '_alive'), \
         patch.object(membership, '_bounded_read', read), patch.object(membership, '_alive'):
        def accepted(func, code):
            with patch.object(time, 'clock_gettime_ns', clocks()):
                try:
                    func()
                except WindowError as exc:
                    assert str(exc) == code
                    return False
                return True
        loaded = accepted(lambda: authority._loaded_agent(row), receiver.AUTHORITY)
        window = accepted(lambda: membership._process(row, 7, argv, receiver._AGENT_CONFIG, image, pin, born_after=True),
                          membership.UNPROVED)
    print(json.dumps({'observer': observed, 'receiver': loaded, 'membership': window}))


if __name__ == '__main__':
    text = sys.stdin.read()
    if sys.argv[1] == 'semantic':
        exercise(case='write-then-restart', **json.loads(text))
    else:
        exercise(text, sys.argv[1])
