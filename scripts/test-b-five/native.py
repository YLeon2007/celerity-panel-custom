"""Inner rootless native fixture. No product wire or fault dispatch."""
from contextlib import ExitStack, contextmanager
import ast
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import subprocess as sp
import sys
import tarfile
import time
import traceback
import uuid
import zipfile

import launcher as l

ASSETS = {'xray': 'e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d',
          'geoip.dat': '283119b5c7679d3cc9a750e1b6da693ecfd42e5d5036b57f0c2d0505f76e36f4',
          'geosite.dat': 'daaae9760ab5e687845817967257a6e9883d42ac9c09f4b774a32bd5cb39b4d7'}
API_PORT = 61000
PROFILE = {'log': {'loglevel': 'warning'}, 'api': {'tag': 'api', 'services': ['RoutingService']},
           'inbounds': [{'listen': '127.0.0.1', 'port': API_PORT, 'tag': 'api-in', 'protocol': 'dokodemo-door',
                         'settings': {'address': '127.0.0.1'}}], 'outbounds': [{'tag': 'block', 'protocol': 'blackhole'}],
           'routing': {'rules': [{'type': 'field', 'ruleTag': 'testb-bootstrap-api', 'inboundTag': ['api-in'], 'outboundTag': 'api'},
                                 {'type': 'field', 'ruleTag': 'testb-bootstrap-private-deny', 'ip': ['geoip:private'], 'outboundTag': 'block'}]}}
MISSING = {
    'five-distinct-guest-kernel-boots': 'The OCI backend shares the real host kernel boot ID; only the separately selected VM backend can qualify this prerequisite.',
    'opening-topology': 'Mounted panel, native authenticated five-role anchor and installed topology are not connected to this launcher.',
    'r1-ppp': 'The disposable OCI rootfs has neither installed DIRECT/l2tp state nor a bound PPP traffic witness; do not project host /dev/ppp into it.',
    'add': 'No mounted exact stock Add/Confirm with persisted terminal and independent majority readback in this fixture.',
    'path-observations': 'No fixture client, independently pinned A/B TLS origins, owned primary fault handles or joined controller return witness.',
    'remove': 'No stock Remove/Confirm or independent withdrawn topology readback; fixture root disposal is a separate result.',
}


def run(*args, timeout=20, data=None, pass_fds=()):
    p = sp.run(args, capture_output=True, input=data, timeout=timeout, env=l.ENV, pass_fds=pass_fds)
    if p.returncode:
        # In this runner commands are fixed and never carry operational credentials.
        print('command failed', Path(args[0]).name, p.returncode, p.stderr.decode(errors='replace')[:2000], flush=True)
        raise l.Hold(f'COMMAND_{Path(args[0]).name}:{p.returncode}')
    return p.stdout.decode().strip()


def scope():
    s = Path('/proc/self/cgroup').read_text().strip().removeprefix('0::')
    l.need(re.fullmatch(l.SCOPERE, s), 'SCOPE_PATH')
    return Path('/sys/fs/cgroup' + s)


def fence(work):
    l.absent(work/'stop', 'SUPERVISOR_STOP')
    l.need(os.environ.get('TMPDIR') == str(work/'tmp'), 'INNER_TMPDIR')
    l.absent(work/'tmp'/l.STOP.name, 'INNER_KERNEL_STOP_MARKER')
    l.need(work.parent == l.SCRATCH and work.resolve() == work and re.fullmatch('test-b-five-[a-z0-9_]{8}', work.name), 'WORK_PATH')
    owner = l.load(work/'owner.json')
    l.kernel_guard(owner['watch'])
    pulse = l.load(work/'pulse.json')
    l.need(l.ident(work.lstat()) == tuple(owner['inode']) and scope().name == owner['scope'], 'OWNED_SCOPE')
    l.need(all(pulse[k] == owner[k] for k in ('pid', 'start', 'boot')) and l.start(owner['pid']) == owner['start'] and
           0 <= time.monotonic_ns() - pulse['atNs'] <= 9_000_000_000, 'SUPERVISOR_HEARTBEAT')
    l.need(l.boot() == owner['boot'] and all(l.ns()[k] != owner['ns'][k] == pulse['ns'][k] for k in ('net', 'mnt')), 'PRIVATE_NET_AND_MOUNT')
    l.need(os.geteuid() == 0 and all(Path(f'/proc/self/{m}_map').read_text().split() == l.MAP for m in ('uid', 'gid')), 'PRIVATE_ROOTLESS_MAPPING')
    fd = l.flock_file()
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise l.Hold('OUTER_SHARED_FLOCK_NOT_HELD')
    finally:
        os.close(fd)
    return owner


def ip(*args):
    return run('/usr/sbin/ip', *args)


def routes(cmd, iface):
    tables = {str(f): json.loads(cmd('-j', f'-{f}', 'route', 'show', 'table', 'all')) for f in (4, 6)}
    for f, rows in tables.items():
        l.check_routes(rows, iface, int(f))
    return tables


def pin_inputs(work):
    # The mount and archive are read-only inside the dispatch namespace: no
    # donor code import side effects, implicit defaults or writes to earlier stands.
    for path, sha in l.INPUTS.values():
        l.need(path.resolve() == path and path.is_file(), 'INPUT_PATH:' + path.name)
        run('/usr/bin/mount', '--bind', path, path)
        run('/usr/bin/mount', '-o', 'remount,bind,ro', path)
        l.need(os.statvfs(path).f_flag & os.ST_RDONLY, 'DONOR_MOUNT_NOT_RO')
        l.verify(path, sha)
    run('/usr/bin/mount', '--bind', work/'harness', work/'harness')
    run('/usr/bin/mount', '-o', 'remount,bind,ro', work/'harness')
    l.need(os.statvfs(work/'harness').f_flag & os.ST_RDONLY, 'HARNESS_NOT_RO')
    p = work/'candidate.tar'
    run('/usr/bin/mount', '--bind', p, p)
    run('/usr/bin/mount', '-o', 'remount,bind,ro', p)
    l.need(os.statvfs(p).f_flag & os.ST_RDONLY, 'CANDIDATE_ARCHIVE_NOT_RO')
    l.verify(p, l.load(work/'source.json')['archiveSha256'])


def read_candidate_units(archive):
    with tarfile.open(archive, 'r:') as source:
        f = source.extractfile('src/services/configGenerator.js')
        if f is None:
            raise l.Hold('STOCK_GENERATOR_MISSING')
        js = f.read()
    out = {}
    for slot, name in (('xray', b'generateXraySystemdService'), ('xray-bridge', b'generateBridgeSystemdService')):
        rows = re.findall(rb'function ' + name + rb'\(\) \{\n    return `([^`]+)`;\n\}', js)
        expected = b'ExecStart=/usr/local/bin/xray run -config /usr/local/etc/' + slot.encode() + b'/config.json'
        l.need(len(rows) == 1 and set(re.findall(rb'^Exec\w*=[^\n]+', rows[0], re.M)) == {expected}
               and rows[0].count(b'ExecStart=') == 1 and rows[0].count(b'Restart=on-failure\n') == 1
               and b'${' not in rows[0] and b'Environment' not in rows[0], 'STOCK_UNIT_DRIFT:' + slot)
        out[slot] = rows[0]
    return out


def fresh_function():
    path = l.INPUTS['guestnet'][0]
    source = path.read_text()
    item, = [n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef) and n.name == 'fresh']
    text = ast.get_source_segment(source, item)
    if text is None:
        raise l.Hold('DONOR_FRESH_AST')
    old = " cmd('cp','-a','--reflink=auto','/home/leon/c3-1657-followup-Hm4dDqlA/native/clean',root,timeout=95)"
    new = " root.mkdir(); cmd('/usr/bin/tar','-xpf',str(BASE),'--numeric-owner','--exclude=./dev/*','-C',str(root),timeout=95)"
    l.need(text.count(old) == 1, 'DONOR_COPY_SITE')
    text = text.replace(old, new)
    env = {'cmd': run, 'DIR': l.INPUTS['oci'][0].parent.parent, 'BASE': l.INPUTS['base'][0], 'uuid': uuid, 'json': json}
    exec(compile(text, '<pinned-Oci-fresh>', 'exec', optimize=0), env)
    return env['fresh'], hashlib.sha256(text.encode()).hexdigest()


def file_info(path):
    s = path.lstat()
    return {'sha256': l.digest(path), 'mtimeNs': s.st_mtime_ns, 'ctimeNs': s.st_ctime_ns, 'dev': s.st_dev, 'ino': s.st_ino}


def publish(root, rel, data, mode=0o644):
    path = root / rel
    for directory in reversed([p for p in path.parents if p.is_relative_to(root) and p != root]):
        l.need(directory.resolve() == directory, 'GUEST_DIRECTORY_ESCAPE')
        if not directory.exists():
            directory.mkdir()
            directory.chmod(0o755)  # nobody in the guest must be able to traverse these stock paths
    l.need(path.parent.resolve() == path.parent and path.parent.is_relative_to(root), 'GUEST_WRITE_ESCAPE')
    with path.open('xb') as f:
        f.write(data)
        os.fchmod(f.fileno(), mode)
        f.flush()
        os.fsync(f.fileno())
    return path


def provision(work, role, units, bases):
    slot = l.slot(role)
    bundle = work/role
    root = bundle/'root'
    config = l.load(bundle/'config.json')
    # Reject an injected host bind, namespace-path join, hook, or host device.
    l.need(config['root'] == {'path': 'root', 'readonly': False} and 'hooks' not in config and
           {k['type'] for k in config['linux']['namespaces']} == set(l.NS) - {'net', 'mnt'} | {'network', 'mount'} and
           all(set(row) == {'type'} for row in config['linux']['namespaces']) and not config['linux'].get('devices') and
           all(m['type'] in {'proc', 'tmpfs', 'devpts', 'mqueue', 'sysfs', 'cgroup2'} for m in config['mounts']), 'OCI_REQUIRES_PRIVATE_ROOT_AND_NAMESPACES')
    for name, target in [('xray', 'usr/local/bin/xray'), ('geoip.dat', 'usr/local/share/xray/geoip.dat'),
                         ('geosite.dat', 'usr/local/share/xray/geosite.dat')]:
        publish(root, target, bases[name], 0o755 if name == 'xray' else 0o644)
    publish(root, f'etc/systemd/system/{slot}.service', units[slot])
    (root/'etc/systemd/system/c3-test.target.wants').mkdir()
    (root/f'etc/systemd/system/c3-test.target.wants/{slot}.service').symlink_to(f'../{slot}.service')
    profile = publish(root, f'usr/local/etc/{slot}/config.json', (json.dumps(PROFILE, sort_keys=True) + '\n').encode(), 0o444)
    return file_info(profile)


def fd_ready(fd):
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    return bool(poll.poll(0))


def ssh(work, role, source, command=None):
    return run('/usr/bin/ssh', '-F', '/dev/null', '-o', 'StrictHostKeyChecking=yes', '-o', f'UserKnownHostsFile={work}/known',
               '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none',
               '-o', 'ConnectTimeout=3', '-i', work/'client', 'root@'+l.ROLES[role],
               command or '/usr/bin/python3 -IB - ' + role, data=source, timeout=16)


@contextmanager
def guest(work, role, br, mid, root_pre, unit_sha):
    bundle = work/role
    leaf = scope()/('guest-'+role)
    leaf.mkdir()
    leaf_rel = '/' + str(leaf.relative_to('/sys/fs/cgroup'))
    hostkey = (bundle/'root/etc/ssh/ssh_host_ed25519_key.pub').read_text().split()
    with (work/'known').open('a') as f:
        f.write(l.ROLES[role] + ' ' + ' '.join(hostkey[:2]) + '\n')
    init_fd = net_fd = None
    net_mounted = False
    net_created = False
    net_name = 'testb-' + role.lower()
    ns_entry = Path('/run/netns')/net_name
    tapped = 'c3tb'+role.lower()
    pidfile = bundle/'pid'
    pid = None
    def join():
        (leaf/'cgroup.procs').write_text(str(os.getpid()))
    with (bundle/'console').open('xb') as out:
        p = sp.Popen(['/usr/bin/crun', '--root', work/'oci', '--cgroup-manager=disabled', 'run', '--bundle', bundle,
                      '--pid-file', pidfile, 'guest-'+role], env=l.ENV, cwd=bundle, stdin=sp.DEVNULL,
                     stdout=out, stderr=out, preexec_fn=join)
        try:
            for _ in range(120):
                l.need(p.poll() is None, 'GUEST_EARLY_EXIT:' + role)
                if pidfile.exists() and pidfile.stat().st_size:
                    break
                time.sleep(.1)
            l.need(pidfile.is_file(), 'GUEST_PIDFILE:' + role)
            pid = int(pidfile.read_text())
            l.need(pid > 1 and pid != p.pid, 'GUEST_INIT_ID')
            proc = Path('/proc')/str(pid)
            ticks = l.start(pid)
            N = l.ns(pid)
            l.need(all(N[k] != s for k, s in l.ns().items()) and
                   proc.joinpath('cgroup').read_text().strip() in ('0::'+leaf_rel, '0::'+leaf_rel+'/init.scope') and
                   re.findall(r'^NSpid:\s+(\d+)\s+1$', proc.joinpath('status').read_text(), re.M) == [str(pid)], 'GUEST_ISOLATION:' + role)
            init_fd = os.pidfd_open(pid)
            net_fd = os.open(proc/'ns/net', os.O_RDONLY | os.O_CLOEXEC)
            l.need(not fd_ready(init_fd) and l.start(pid) == ticks and l.ns(pid) == N and
                   os.readlink(f'/proc/self/fd/{net_fd}') == N['net'], 'GUEST_INIT_GENERATION')
            ns_entry.touch(exist_ok=False)
            run('/usr/bin/mount', '--bind', f'/proc/self/fd/{net_fd}', ns_entry, pass_fds=(net_fd,))
            net_mounted = True
            l.need(l.ident(ns_entry.stat()) == l.ident(os.fstat(net_fd)), 'NETNS_MOUNT_IDENTITY')
            ip('link', 'add', tapped, 'type', 'veth', 'peer', 'name', 'test0', 'netns', net_name)
            net_created = True
            ip('link', 'set', tapped, 'master', br, 'up')
            def inguest(*args):
                l.need(not fd_ready(init_fd) and l.start(pid) == ticks and l.ns(pid) == N, 'GUEST_NETNS_CHANGED')
                return run('/usr/bin/nsenter', f'--net=/proc/self/fd/{net_fd}', '--', *args, pass_fds=(net_fd,))
            def ipg(*args):
                return inguest('/usr/sbin/ip', *args)
            inguest('/usr/sbin/sysctl', '-qw', 'net.ipv6.conf.all.disable_ipv6=1',
                'net.ipv6.conf.default.disable_ipv6=1', 'net.ipv6.conf.test0.disable_ipv6=1')
            ipg('link', 'set', 'lo', 'up')
            ipg('addr', 'add', l.ROLES[role]+'/24', 'dev', 'test0')
            ipg('link', 'set', 'test0', 'up')
            l.save(bundle/'routes.json', routes(ipg, 'test0'))
            l.need({x['ifname'] for x in json.loads(ipg('-j', 'link'))} == {'lo', 'test0'}, 'GUEST_LINK_ROSTER')
            for _ in range(100):
                l.need(p.poll() is None, 'GUEST_SYSTEMD_EXIT:' + role)
                output = inguest('/usr/bin/ss', '-Hltn')
                if re.search(r':22\s', output) and re.search(r':61000\s', output):
                    break
                time.sleep(.2)
            else:
                l.save(bundle/'missing-listeners.json', {'ss': output})
                if re.search(r':22\s', output):
                    try:
                        detail = ssh(work, role, b'', f'/usr/bin/systemctl --no-pager status {l.slot(role)}.service || :; '
                                     f'/usr/bin/journalctl --no-pager -n 20 -u {l.slot(role)}.service')
                        (bundle/'startup-diagnostic.log').write_text(detail + '\n')
                    except (l.Hold, sp.SubprocessError) as exc:
                        print('diagnostic unavailable', role, type(exc).__name__, flush=True)
                raise l.Hold('GUEST_NATIVE_LISTENERS_TIMEOUT:' + role)
            observer = (l.HERE/'observe.py').read_bytes()
            l.need(hashlib.sha256(observer).hexdigest() == l.load(work/'source.json')['harness']['observe.py'], 'OBSERVER_DRIFT')
            report = json.loads(ssh(work, role, observer))
            l.need((report['machine'], report['hostname'], report['init'], report['unitSha256'], report['exeSha256']) ==
                   (mid, 'c3-testb-'+role.lower(), 'systemd', unit_sha, ASSETS['xray']), 'GUEST_READBACK_IDENTITY:' + role)
            argv = ['/usr/local/bin/xray', 'run', '-config', f'/usr/local/etc/{l.slot(role)}/config.json']
            l.check_execstart(report['loadedExecStart'], argv, report['pid'])
            l.need(report['argv'] == argv and report['apiInode'] > 0 and report['nRestarts'] == 0 and
                   report['policy'] == 'on-failure' and report['matchedOwner'], 'GUEST_LOADED_GENERATION:' + role)
            l.need(report['apiRules'] == [{'ruleTag': 'testb-bootstrap-api', 'tag': 'api'},
                                         {'ruleTag': 'testb-bootstrap-private-deny', 'tag': 'block'}], 'GUEST_NATIVE_RULES:' + role)
            l.check_opening_profile(root_pre, report['profile'], report['execStartRealtimeUs'])
            l.save(bundle/'native-opening.json', {**report, 'profileBefore': root_pre, 'creatorInitPid': pid,
                                                  'creatorInitStartTicks': ticks, 'namespaces': N, 'ip': l.ROLES[role]})
            print('NATIVE_OPENING', role, flush=True)
            yield {**report, 'namespaces': N, 'creator': p}
        finally:
            try:
                if init_fd is not None and p.poll() is None and not fd_ready(init_fd):
                    l.need(pid is not None and l.start(pid) == ticks and l.ns(pid) == N, 'TEARDOWN_INIT_GENERATION')
                    # Exact original private guest PID1, not Xray or any host unit.
                    signal.pidfd_send_signal(init_fd, signal.SIGRTMIN + 3)
                p.wait(timeout=30)
            finally:
                empty = 'populated 0' in (leaf/'cgroup.events').read_text().splitlines()
                l.save(bundle/'original-wait.json', {'code': p.poll(), 'empty': empty})
                if init_fd is not None:
                    os.close(init_fd)
                if net_created and tapped in {x['ifname'] for x in json.loads(ip('-j', 'link'))}:
                    ip('link', 'del', tapped)
                if net_mounted:
                    run('/usr/bin/umount', ns_entry)
                ns_entry.unlink(missing_ok=True)
                if net_fd is not None:
                    os.close(net_fd)
            l.need(p.returncode == 0 and empty, 'GUEST_WAIT_NOT_CLEAN:' + role)


def dispose(work, roots):
    l.need(shutil.rmtree.avoids_symlink_attacks, 'NO_FD_RELATIVE_DISPOSAL')
    removed = []
    for role, pin in roots.items():
        bundle = work/role
        wait = bundle/'original-wait.json'
        if wait.exists() and not l.load(wait).get('empty'):
            continue
        leaf = scope()/('guest-'+role)
        if leaf.exists() and ('populated 0' not in (leaf/'cgroup.events').read_text().splitlines() or not wait.exists()):
            continue
        with l.directory_fd(bundle) as fd:
            st = os.stat('root', dir_fd=fd, follow_symlinks=False)
            l.need(l.ident(st) == pin, 'ROOT_REPLACED:' + role)
            shutil.rmtree('root', dir_fd=fd)
        l.absent(bundle/'root', 'ROOT_NOT_DISPOSED:' + role)
        removed.append(role)
    for n in ('client', 'client.pub', 'known'):
        (work/n).unlink(missing_ok=True)
    l.save(work/'fixture-disposal.json', {'removedGuestRoots': removed, 'retainedGuestRoots': sorted(set(roots) - set(removed))})
    return set(removed)


def main(work, mode):
    owner = fence(work)
    cg = scope()
    caps = {k: (cg/k).read_text().strip() for k in l.CAPS}
    l.need(caps == l.CAPS and os.access(cg, os.W_OK), 'SCOPE_LIMITS')
    l.need({x['ifname'] for x in json.loads(ip('-j', 'link'))} == {'lo'}, 'OUTER_FABRIC_BEFORE')
    routes(ip, 'no-iface')
    l.save(work/'isolation.json', {'scope': str(cg), 'limits': caps, 'privateNamespaces': l.ns(), 'initialLinks': ['lo']})
    os.setgroups([])
    run('/usr/bin/mount', '-t', 'tmpfs', '-o', 'nosuid,nodev,noexec,mode=0755,size=16m', 'tmpfs', '/run')
    Path('/run/netns').mkdir()
    run('/usr/bin/mount', '--bind', work/'tmp', '/tmp')
    pin_inputs(work)
    input_pins = l.load(work/'source.json')['harness']
    for name, digest in input_pins.items():
        l.verify(l.HERE/name, digest)
    units = read_candidate_units(work/'candidate.tar')
    with zipfile.ZipFile(l.INPUTS['xray'][0]) as z:
        assets = {n: z.read(n) for n in ASSETS}
    l.need(all(hashlib.sha256(b).hexdigest() == ASSETS[n] for n, b in assets.items()), 'XRAY_ASSET_PIN')
    fresh, fresh_sha = fresh_function()
    l.save(work/'fixture-inputs.json', {'freshSha256': fresh_sha, 'stockUnitSha256': {k: hashlib.sha256(v).hexdigest() for k,v in units.items()}, 'assets': ASSETS})
    ip('link', 'set', 'lo', 'up')
    for name in ('all', 'default'):
        Path(f'/proc/sys/net/ipv6/conf/{name}/disable_ipv6').write_text('1')
    br = 'c3tbbridge'
    ip('link', 'add', br, 'type', 'bridge')
    run('/usr/sbin/sysctl', '-qw', 'net.ipv6.conf.c3tbbridge.disable_ipv6=1')
    ip('addr', 'add', '10.77.57.1/24', 'dev', br)
    ip('link', 'set', br, 'up')
    routes(ip, br)
    run('/usr/bin/ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'c3-test-b-five-ephemeral', '-f', work/'client')
    (work/'known').touch(mode=0o600, exist_ok=False)
    roots = {}
    rows = {}
    current = 'fabric'
    refusal = None
    try:
        with ExitStack() as stack:
            for role in l.ROLES:
                current = role
                fence(work)
                try:
                    machine = fresh(work, role)
                finally:
                    root = work/role/'root'
                    if root.is_dir() and root.resolve() == root:
                        roots[role] = l.ident(root.lstat())
                before = provision(work, role, units, assets)
                unitsha = hashlib.sha256(units[l.slot(role)]).hexdigest()
                rows[role] = stack.enter_context(guest(work, role, br, machine, before, unitsha))
            current = 'all-live'
            fence(work)
            l.need(all(x['creator'].poll() is None for x in rows.values()) and len({x['machine'] for x in rows.values()}) == 5 and
                   all(len({x['namespaces'][k] for x in rows.values()}) == 5 for k in l.NS), 'SIMULTANEOUS_FIVE_ROLE_IDENTITY')
            links = {x['ifname'] for x in json.loads(ip('-j', 'link'))}
            l.need(links == {'lo', br, *('c3tb'+k.lower() for k in l.ROLES)}, 'FABRIC_LINK_ROSTER')
            routes(ip, br)
            independent = l.independent_boots(rows, owner['boot'])
            l.save(work/'simultaneous.json', {'roles': list(rows), 'distinctGuestKernelBoots': independent,
                                              'observedBootIds': sorted({r['boot'] for r in rows.values()}), 'privateLinks': sorted(links)})
            if mode == 'test-b':
                refusal = ('TEST_B_NATIVE_PRODUCT_PHASES_NOT_CONNECTED' if independent else
                           'TEST_B_NEEDS_FIVE_DISTINCT_GUEST_KERNEL_BOOTS')
    except Exception:
        print('native bootstrap stopped at', current, flush=True)
        raise
    finally:
        removed = dispose(work, roots)
        ip('link', 'del', br)
    fence(work)
    l.need(removed == set(l.ROLES) and all(l.load(work/r/'original-wait.json') == {'code': 0, 'empty': True} for r in l.ROLES), 'FIVE_ROLE_DISPOSAL')
    l.save(work/'bootstrap.json', {'status': 'BOOTSTRAP_ONLY', 'roles': list(rows), 'distinctGuestKernelBoots': independent,
                                   'productPhases': dict.fromkeys(l.PRODUCT_PHASES, 'not-exercised'), 'finalFaultDispatches': 0,
                                   'blockers': {k: v for k,v in MISSING.items() if k != 'five-distinct-guest-kernel-boots' or not independent}})
    if refusal is not None:
        raise l.Hold(refusal)


if __name__ == '__main__':
    def interrupted(*_):
        raise l.Hold('INNER_TIMEOUT_OR_STOP')
    signal.signal(signal.SIGTERM, interrupted)
    w = Path(sys.argv[1])
    try:
        main(w, sys.argv[2])
    except Exception as e:
        frames = [{'file': Path(f.filename).name, 'function': f.name, 'line': f.lineno} for f in traceback.extract_tb(e.__traceback__)]
        code = str(e) if type(e) is l.Hold else f'{type(e).__name__}:{getattr(e, "errno", None)}'
        # A direct unscoped call must not write anywhere supplied by argv.
        if w.parent == l.SCRATCH and w.resolve() == w and re.fullmatch('test-b-five-[a-z0-9_]{8}', w.name):
            try:
                scope()
            except l.Hold:
                pass
            else:
                l.save(w/'failure.json', {'error': code, 'frames': frames})
        print('HOLD', code, frames, flush=True)
        sys.exit(78)
