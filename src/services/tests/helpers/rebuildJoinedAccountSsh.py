"""Private sshd ForceCommand; no general shell or arbitrary child commands."""
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys

ROOT = Path('/tmp/account-relay')
SCOPE = json.loads(Path('/fixture/scope.json').read_bytes())
assert SCOPE['lifecycle'] is True and os.geteuid() == 0
assert os.readlink('/proc/self/ns/net') != SCOPE['parentNet']
assert os.listdir('/sys/class/net') == ['lo'] if Path('/sys/class/net').exists() else Path('/proc/net/dev').read_text().count(':') == 1
command = os.environ['SSH_ORIGINAL_COMMAND']

def emit(data):
    sys.stdout.buffer.write(data)

if command.startswith('/usr/bin/timeout -k '):
    # The helper validates the exact envelope; the original product loader
    # consumes its own binary preamble from fd 0, if present.
    sys.argv = ['receiver', str(ROOT), 'ppp-ready', '--sshd']
    runpy.run_path(str(Path(__file__).with_name('rebuildRelayInstallHost.py')), run_name='__main__')
elif command == '/usr/bin/head -c 34 /etc/machine-id':
    emit(Path('/etc/machine-id').read_bytes())
elif command == '/usr/local/bin/xray version':
    subprocess.run(['/usr/local/bin/xray', 'version'], check=True, timeout=5)
elif command == '/usr/bin/ss -Hltnu':
    subprocess.run(['/usr/bin/ss', '-Hltnu'], check=True, timeout=5)
else:
    paths = ('/usr/local/etc/xray/config.json', '/usr/local/etc/xray-bridge/config.json')
    units = ('xray', 'xray-bridge')
    for path, unit in zip(paths, units):
        file = ROOT / path.lstrip('/')
        if command == f"if test -f {path}; then cat {path}; elif test ! -e {path}; then printf 'C3_CLASSIC_PROFILE_ABSENT'; else exit 1; fi":
            emit(file.read_bytes() if file.is_file() else b'C3_CLASSIC_PROFILE_ABSENT')
            break
        for prop in ('LoadState', 'ExecStart'):
            if command == f'systemctl show -p {prop} --value {unit}.service':
                manager = json.loads((ROOT / 'manager.json').read_bytes())
                print(manager['units'][unit + '.service'].get(prop, ''))
                raise SystemExit(0)
    else:
        # Only the existing machine-bound stage and its paired cleanup can
        # write. Rebase paths into the private stand, never execute the shell.
        raw_id = Path('/etc/machine-id').read_bytes()
        assert re.fullmatch(rb'[a-f0-9]{32}\n', raw_id)
        expected = ''.join(f' {b:02x}' for b in raw_id[:-1])
        guard = ('c3_machine_bytes=$(LC_ALL=C /usr/bin/od -An -v -N 34 -w34 -tx1 -- /etc/machine-id 2>/dev/null) || '
                 "{ printf '%s\\n' REBUILD_APPLY_MACHINE_ID_UNAVAILABLE >&2; exit 70; }; "
                 f'''case "$c3_machine_bytes" in '{expected}'|'{expected} 0a') ;; *) printf '%s\\n' REBUILD_APPLY_MACHINE_ID_MISMATCH >&2; exit 70;; esac; ''')
        body = command.removeprefix(guard) if command.startswith(guard) else ''
        token = r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'
        for path in paths:
            directory = str(Path(path).parent)
            prefix = (f'set -eu; umask 077; test ! -L {directory}; test ! -L {path}; '
                      f'test -d {directory}; test -f {path}; (set -C; cat > ')
            pattern = (re.escape(prefix + path + '.rebuild-') + f'({token})'
                       + re.escape('.json); /usr/local/bin/xray run -test -config ' + path + '.rebuild-')
                       + r'\1' + re.escape('.json >/dev/null 2>&1'))
            if match := re.fullmatch(pattern, body):
                target = ROOT / path.lstrip('/')
                assert target.parent.is_dir() and not target.parent.is_symlink()
                assert target.is_file() and not target.is_symlink()
                stage = target.with_name(f'{target.name}.rebuild-{match[1]}.json')
                data = sys.stdin.buffer.read(8 * 1024 * 1024 + 1)
                assert 0 < len(data) <= 8 * 1024 * 1024
                with os.fdopen(os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb') as out:
                    out.write(data)
                result = subprocess.run(['/usr/local/bin/xray', 'run', '-test', '-config', str(stage)],
                                        env={'PATH': '/usr/bin:/usr/sbin', 'LC_ALL': 'C', 'XRAY_LOCATION_ASSET': '/assets'},
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
                raise SystemExit(result.returncode)
        cleanup = (re.escape('rm -f -- ' + paths[0] + '.rebuild-') + f'({token})'
                   + re.escape('.json ' + paths[1] + '.rebuild-') + r'\1\.json')
        if match := re.fullmatch(cleanup, body):
            for path in paths:
                (ROOT / (path.lstrip('/') + f'.rebuild-{match[1]}.json')).unlink(missing_ok=True)
        else:
            print('fixture refused non-DIRECT exec grammar', file=sys.stderr)
            raise SystemExit(91)
