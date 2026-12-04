#!/usr/bin/env python3
"""Run the real pinned DIRECT client against disposable OpenSSH, offline (Linux)."""
import argparse
import hashlib
import json
import os
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEST = '/app/src/services/tests/rebuildRelayDirectSshdFixture.cjs'
SSHD = '/usr/sbin/sshd'
FIXTURE = Path('/fixture')
IP = '/usr/sbin/ip'
SS = '/usr/bin/ss'


def check(ok, why):
    if not ok:
        raise RuntimeError(why)


def output(*argv):
    return subprocess.check_output(argv, text=True, timeout=5)


def listeners():
    return output(SS, '-Hlnpt').splitlines()


def report_lifecycle(output):
    # TAP diagnostics may include assertion operands (e.g. raw account rows),
    # and child stderr is not an evidence API. Export only known fields.
    allowed = re.compile(
        r'# account-fixture (?:phase=[a-zA-Z0-9-]+ mainSha256=[a-f0-9]{64}'
        r' xrayPid=\d+ accountPorts=\d+ appliedRows=\d+ dbCommits=\d+'
        r'|stock-parity=v1\.6\.47|native-net-blocker=NFT_NUMERIC_L4PROTO_6_17'
        r'|confirm=REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY noWrite=true'
        r'|rpc=[a-z-]+ exit=\d+ refusal=(?:none|[A-Z0-9_]+)'
        r'|refusal-site=[a-z_]+:\d+'
        r'|(?:install|create)-refused=REBUILD_[A-Z0-9_]+)'
        r'|# original Xray pid=\d+ wait=-?\d+'
        r'|(?:not )?ok 1 - joined offline account lifecycle'
        r'|# (?:tests|pass|fail|skipped) \d+'
        r'|    (?:at )?[\w.<>]+ \(/app/src/services/tests/helpers/rebuildJoinedAccountLifecycle\.cjs:\d+:\d+\)'
        r"|  code: '(?:ERR_ASSERTION|REBUILD_[A-Z0-9_]+)'")
    for line in output.splitlines():
        # node:test escapes the leading '#' printed by console.log.
        if line.startswith('# \\# account-fixture '):
            line = '# ' + line.removeprefix('# \\# ')
        if allowed.fullmatch(line):
            print(line, flush=True)


def snapshot(*roots):
    rows = {}
    for root in map(Path, roots):
        for p in (root, *root.rglob('*')):
            s = p.lstat()
            kind = stat.S_IFMT(s.st_mode)
            value = hashlib.sha256(p.read_bytes()).hexdigest() if kind == stat.S_IFREG else None
            rows[str(p)] = (s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_mtime_ns, s.st_ctime_ns, value)
    return rows


def inner():
    scope = json.loads((FIXTURE / 'scope.json').read_text())
    current = os.readlink('/proc/self/ns/net')
    check(os.geteuid() == 0 and current != scope['parentNet'], 'not in the root-mapped private netns')
    check(not Path('/etc/ssh').exists() and not Path('/root/.ssh').exists(), 'non-fixture SSH material available')
    check([x['ifname'] for x in json.loads(output(IP, '-j', 'link'))] == ['lo'], 'foreign interface present')
    check(not listeners(), 'preexisting TCP listener')
    subprocess.run([IP, 'link', 'set', 'lo', 'up'], check=True, timeout=5)
    addrs = {a['local'] for iface in json.loads(output(IP, '-j', 'addr', 'show')) for a in iface['addr_info']}
    check(addrs in ({'127.0.0.1'}, {'127.0.0.1', '::1'}) and all(
        json.loads(output(IP, '-j', af, 'route', 'show', 'table', 'main')) == [] for af in ('-4', '-6')), 'not loopback-only')
    print(json.dumps({'network': current, 'parentNetwork': scope['parentNet'], 'addresses': sorted(addrs),
                      'mainRoutes': [], 'fixtureUid': os.geteuid()}), flush=True)
    config = str(FIXTURE / 'sshd.conf')
    subprocess.run([SSHD, '-V'], check=True, timeout=5)
    subprocess.run([SSHD, '-t', '-f', config], check=True, timeout=5)
    # Do not save key/config contents in the log. Only effective safe knobs.
    keys = {'listenaddress', 'pubkeyauthentication', 'passwordauthentication', 'kbdinteractiveauthentication',
            'authenticationmethods', 'disableforwarding', 'permittty', 'usepam'}
    for row in output(SSHD, '-T', '-f', config).splitlines():
        if row.split(' ', 1)[0] in keys:
            print(row, flush=True)
    lifecycle = scope.get('lifecycle', False)
    if lifecycle:
        print('# account-fixture network=' + ('modeled' if scope['modeledNetwork'] else 'native'), flush=True)
    authenticated = 0
    with open('/run/fixture-sshd.log', 'w+') as log:
        server = subprocess.Popen([SSHD, '-D', '-e', '-f', config], stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 5
            while server.poll() is None and time.monotonic() < deadline:
                rows = listeners()
                if rows:
                    address = r'127\.0\.0\.4' if lifecycle else r'127\.0\.0\.1'
                    check(len(rows) == 1 and re.search(rf'\s{address}:{scope["port"]}\s', rows[0])
                          and f'pid={server.pid},' in rows[0], 'unexpected listening tuple or owner')
                    break
                time.sleep(.025)
            else:
                raise RuntimeError('temporary sshd failed to publish its loopback listener')
            print(rows[0], flush=True)
            roots = ('/etc', '/usr/local/etc', '/root')
            before = snapshot(*roots)
            if lifecycle:
                result = subprocess.run(['/usr/bin/python3', '-IB', '/app/src/services/tests/helpers/rebuildJoinedAccountNative.py',
                                         '/opt/node', '--test', '--test-name-pattern=^joined offline account lifecycle$',
                                         '/app/src/services/tests/rebuildRelayInstallPersistence.test.js'],
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors='replace', timeout=230)
                report_lifecycle(result.stdout)
            else:
                result = subprocess.run(['/opt/node', '--test', TEST], timeout=35)
            check(snapshot(*roots) == before, 'DIRECT changed fixture host files')
            check(listeners() == rows, 'DIRECT changed the listener census')
            print(f'# host fixture file/member metadata unchanged (excluding atime): {len(before)} entries', flush=True)
        finally:
            if server.poll() is None:
                server.terminate()
            try:
                status = server.wait(timeout=4)
            except subprocess.TimeoutExpired:
                server.kill()
                status = server.wait(timeout=4)
            print(f'# original sshd wait status={status}', flush=True)
            log.seek(0)
            if lifecycle:
                authenticated = sum(line.startswith('Accepted publickey for root from 127.0.0.1 ') for line in log)
                print(f'# fixture sshd loopback publickey authentications={authenticated}', flush=True)
            else:
                print(log.read(), end='', flush=True)
        check(status in (0, -15) and not listeners(), 'sshd did not cleanly release its fixture listener')
        print('# no TCP listeners after sshd teardown', flush=True)
        if lifecycle and result.returncode == 0:
            check(authenticated > 0, 'no fixture SSH authentication')
        check(result.returncode == 0, f'NodeSSH fixture exit={result.returncode}')


def outer(source, work, lifecycle=False, xray=None, assets=None, modeled_network=False, expect_apply_refusal=False):
    check(os.geteuid() != 0, 'run as the unprivileged worktree owner (requires subordinate UID/GID ranges)')
    binaries = ('/usr/bin/bwrap', '/usr/bin/unshare', '/usr/bin/getsubids', '/usr/bin/ssh-keygen', IP, SS, SSHD)
    for binary in binaries:
        check(os.access(binary, os.X_OK), f'missing executable: {binary}')
    node_path = shutil.which('node')
    if node_path is None:
        raise RuntimeError('missing Node.js')
    node = Path(node_path).resolve()
    deps = (source / 'node_modules').resolve()
    check((deps / 'ssh2/package.json').is_file(), f'install existing project dependencies offline: {deps}')
    check((source / TEST.removeprefix('/app/')).is_file(), 'apply the transport test delta to the source tree first')
    username = pwd.getpwuid(os.getuid()).pw_name
    ranges = []
    for flags in ([], ['-g']):
        lines = output('/usr/bin/getsubids', *flags, username).splitlines()
        required = 65534 if lifecycle else 200
        chosen = next((line.split()[-2:] for line in lines if int(line.split()[-1]) >= required), None)
        check(chosen is not None, f'no subordinate UID/GID range >={required} for fixture')
        ranges.append(chosen)
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='direct-sshd-', dir=work) as tmp:
        fixture = Path(tmp)
        for label in ('host', 'client'):
            subprocess.run(['/usr/bin/ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', f'direct-fixture-{label}',
                            '-f', str(fixture / label)], env={'PATH': '/usr/bin', 'HOME': tmp, 'LC_ALL': 'C'}, check=True, timeout=5)
        port = 36000 + secrets.randbelow(16000)
        (fixture / 'scope.json').write_text(json.dumps({'port': port, 'parentNet': os.readlink('/proc/self/ns/net'),
                                                        **({'lifecycle': True, 'modeledNetwork': modeled_network,
                                                            'expectApplyRefusal': expect_apply_refusal} if lifecycle else {})}))
        (fixture / 'machine-id').write_text(('b' * 32 if lifecycle else secrets.token_hex(16)) + '\n')
        (fixture / 'passwd').write_text('root:x:0:0:Fixture root:/root:/bin/sh\nsshd:x:101:101:Fixture privsep:/run/sshd:/bin/false\n'
                                       f'nobody:x:{65534 if lifecycle else 199}:{65534 if lifecycle else 199}:Fixture nobody:/nonexistent:/bin/false\n')
        (fixture / 'group').write_text(f'root:x:0:\nsshd:x:101:\nnogroup:x:{65534 if lifecycle else 199}:\n')
        (fixture / 'nsswitch.conf').write_text('passwd: files\ngroup: files\nshadow: files\nhosts: files\n')
        (fixture / 'protocols').write_text('tcp 6 TCP\nudp 17 UDP\n')
        (fixture / 'sshd.conf').write_text(f'''AddressFamily inet
ListenAddress 127.0.0.{4 if lifecycle else 1}:{port}
HostKey /fixture/host
PidFile /run/fixture-sshd.pid
AuthorizedKeysFile /fixture/client.pub
StrictModes yes
AllowUsers root
PermitRootLogin prohibit-password
AuthenticationMethods publickey
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PermitTTY no
DisableForwarding yes
PermitUserEnvironment no
PermitUserRC no
UsePAM no
UseDNS no
LogLevel VERBOSE
''' + ('ForceCommand /usr/bin/python3 -IB /app/src/services/tests/helpers/rebuildJoinedAccountSsh.py\n' if lifecycle else ''))
        launcher = ['/usr/bin/unshare', '--map-root-user', '--setgroups=allow', '--fork', '--kill-child',
                    f'--map-users=1:{ranges[0][0]}:{65534 if lifecycle else 200}',
                    f'--map-groups=1:{ranges[1][0]}:{65534 if lifecycle else 200}',
                    '/usr/bin/bwrap', '--die-with-parent', '--new-session', '--unshare-net', '--unshare-pid',
                    '--unshare-uts', '--unshare-ipc', '--hostname', 'direct-sshd-fixture', '--clearenv',
                    '--setenv', 'HOME', '/root', '--setenv', 'PATH', '/usr/bin:/usr/sbin', '--setenv', 'LC_ALL', 'C',
                    '--setenv', 'NODE_PATH', '/deps', '--setenv', 'PANEL_DOMAIN', 'fixture.invalid',
                    '--setenv', 'ACME_EMAIL', 'fixture@fixture.invalid', '--setenv', 'ENCRYPTION_KEY', '0' * 32,
                    '--setenv', 'SESSION_SECRET', 'fixture', '--ro-bind', '/usr', '/usr', '--tmpfs', '/usr/local',
                    '--dir', '/usr/local/etc/xray', '--symlink', 'usr/bin', '/bin', '--symlink', 'usr/lib', '/lib',
                    '--symlink', 'usr/lib64', '/lib64', '--ro-bind', str(node), '/opt/node',
                    '--dev', '/dev', '--proc', '/proc', '--dir', '/root', '--dir', '/tmp', '--dir', '/run/sshd',
                    '--dir', '/etc/systemd/system', '--ro-bind', tmp, '/fixture', '--ro-bind', str(deps), '/deps',
                    '--ro-bind', str(source / 'src'), '/app/src', '--ro-bind', str(source / 'config.js'), '/app/config.js',
                    '--ro-bind', str(Path(__file__).resolve()), '/scripts/test.py']
        for name in ('passwd', 'group', 'nsswitch.conf', 'machine-id', 'protocols'):
            launcher += ['--ro-bind', str(fixture / name), '/etc/' + name]
        if lifecycle:
            assert xray is not None and assets is not None
            legacy = fixture / 'v1.6.47'
            legacy.mkdir()
            commit = '39223f889df2d7c03c789cbfba0edc5ab2b7db55'
            with tempfile.TemporaryFile(dir=fixture) as archive:
                subprocess.run(['/usr/bin/git', '-C', str(source), 'archive', commit, 'src', 'config.js', 'package.json'],
                               stdout=archive, check=True, timeout=15)
                archive.seek(0)
                subprocess.run(['/usr/bin/tar', '-xf', '-', '-C', str(legacy)], stdin=archive, check=True, timeout=15)
            launcher += ['--tmpfs', '/tmp', '--dir', '/tmp/account-relay', '--ro-bind', str(legacy), '/legacy',
                         '--ro-bind', str(source / 'package.json'), '/app/package.json',
                         '--setenv', 'C3_JOINED_ACCOUNT_LIFECYCLE', '1', '--setenv', 'TMPDIR', '/tmp',
                         '--symlink', '/tmp/account-relay/etc/celerity-rebuild-l2tp', '/etc/celerity-rebuild-l2tp',
                         '--ro-bind', str(xray.resolve(strict=True)), '/usr/local/bin/xray',
                         '--setenv', 'XRAY_LOCATION_ASSET', '/assets',
                         '--chdir', '/tmp']
            check(hashlib.sha256(xray.read_bytes()).hexdigest() == 'e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d',
                  'Xray 26.11.9 ELF pin mismatch')
            for name, digest in (('geoip.dat', 'd02ce750090349ba78f07aaa8d60e8f7716bc6a3c5e0e01cff33d758c05b11a6'),
                                 ('geosite.dat', 'daaae9760ab5e687845817967257a6e9883d42ac9c09f4b774a32bd5cb39b4d7')):
                path = (assets / name).resolve(strict=True)
                check(hashlib.sha256(path.read_bytes()).hexdigest() == digest, name + ': asset pin mismatch')
                launcher += ['--ro-bind', str(path), '/assets/' + name]
        launcher += ([] if lifecycle else ['--chdir', '/fixture'])
        launcher += ['--', '/usr/bin/python3', '-I', '-B', '/scripts/test.py', '--inner']
        return subprocess.run(launcher, env={'PATH': '/usr/bin:/usr/sbin', 'LC_ALL': 'C'}, timeout=250 if lifecycle else 55).returncode


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--work-dir', type=Path)
    parser.add_argument('--inner', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--account-lifecycle', action='store_true', help='run the joined account lifecycle (RED until supported)')
    parser.add_argument('--xray', type=Path)
    parser.add_argument('--assets', type=Path)
    parser.add_argument('--modeled-network', action='store_true', help='use the existing observer model to isolate a native NET refusal')
    parser.add_argument('--expect-apply-refusal', action='store_true', help='verify the specific no-write refusal and stop at first Apply')
    args = parser.parse_args()
    if args.inner:
        inner()
    else:
        check(args.work_dir is not None, '--work-dir is required for the disposable files')
        check(not args.account_lifecycle or (args.xray is not None and args.assets is not None), '--xray and --assets required')
        check(not args.modeled_network or args.account_lifecycle, '--modeled-network requires --account-lifecycle')
        check(not args.expect_apply_refusal or args.account_lifecycle, '--expect-apply-refusal requires --account-lifecycle')
        raise SystemExit(outer(args.root.resolve(), args.work_dir.resolve(), args.account_lifecycle,
                               args.xray, args.assets, args.modeled_network, args.expect_apply_refusal))
