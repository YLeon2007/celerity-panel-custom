"""Run the shipping observer command against real files with an in-process unit fixture."""
import json
import os
from pathlib import Path
import shlex
import sys
import time
from types import SimpleNamespace
from typing import Any

root, env, mode, modeled_owners = sys.argv[1:]
argv = shlex.split(sys.stdin.read())
assert argv[:12] == ['exec', '/usr/bin/timeout', '-k', '1s', '10s', '/usr/bin/env', '-i', 'LC_ALL=C',
                     '/usr/bin/python3', '-I', '-B', '-c']
assert len(argv) == 14
ns: dict[str, Any] = {'__name__': 'fixture'}
exec(argv[12], ns)
ns['ROOT'] = Path(root)
ns['OWNER'] = os.geteuid()
env = {key.encode(): value for key, value in json.loads(env).items()}
modeled_owners = json.loads(modeled_owners)

if modeled_owners:
    # Only account ownership is modeled. Type, mode, generation and bytes are real.
    real_lstat, real_fstat = Path.lstat, os.fstat
    inode_owners = {}
    for name, owner in modeled_owners.items():
        info = real_lstat(Path(root) / name.lstrip('/'))
        inode_owners[info.st_dev, info.st_ino] = owner

    def with_owner(info):
        owner = inode_owners.get((info.st_dev, info.st_ino))
        if not owner:
            return info
        fields = {name: getattr(info, name) for name in dir(info) if name.startswith('st_')}
        return SimpleNamespace(**(fields | {'st_uid': owner[0], 'st_gid': owner[1]}))

    setattr(Path, 'lstat', lambda path: with_owner(real_lstat(path)))
    setattr(os, 'fstat', lambda fd: with_owner(real_fstat(fd)))

    etc = Path(root) / 'etc'
    etc.mkdir(exist_ok=True)
    (etc / 'passwd').write_bytes(b'xray:x:988:987::/nonexistent:/usr/sbin/nologin\n')
    (etc / 'group').write_bytes(b'xray:x:987:\n')


def observe(profile, opening, mark):
    assert profile in ns['PROFILES'] and len(opening) == 2 and len(opening[0]) == 64
    birth = time.time_ns()
    if mode == 'stale-directory':
        birth = (Path(root) / 'standalone').lstat().st_ctime_ns - 1
    elif mode == 'stale-fallback':
        birth = Path(root).lstat().st_ctime_ns - 1
    pin, raw = ns['select_asset'](env, birth, mark)
    if mode == 'replaced':
        file = Path(root + pin[0])
        replacement = file.with_suffix('.new')
        replacement.write_bytes(raw)
        replacement.chmod(0o644)
        replacement.replace(file)
    assert ns['select_asset'](env, birth, mark)[0] == pin
    return pin, raw


if mode == 'unit-error':
    def fail_unit(*args, **kwargs):
        raise ValueError('private unit output')

    ns['subprocess'].run = fail_unit
else:
    ns['observe'] = observe
sys.argv = ['observer', argv[13]]
ns['__name__'] = '__main__'
entrypoint = argv[12][argv[12].rindex("if __name__ == '__main__':"):]
exec(entrypoint, ns)
