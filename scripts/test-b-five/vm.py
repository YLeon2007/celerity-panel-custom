"""Five independent Debian TEST B kernels with a private stock SSH and P app probe."""
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import socket
import stat
import struct
import subprocess as sp
import sys
import tempfile
import time
import traceback
import uuid

import launcher as l
from vm_fabric import Fabric, mac
from vm_guest import MAX_PANEL_SECONDS
import vm_panel as panel_runtime
import vm_panel_seed as panel_seed
import vm_prepare as prep

PY = '/usr/bin/python3.13'
WORK = Path('/work')
TOOLS = Path('/home/leon/c3-1661-pinned-link-testb/debian-tools-XhdkkOHO/tools/usr')
RETAINED = l.SCRATCH/'testb-vm-yiQv4Axc/in'
BASE = Path('/home/leon/c3-1664-testb/inputs/debian-13-generic-amd64.qcow2')
FILES = {'/input/base.qcow2': BASE, '/input/vmlinuz': RETAINED/'vmlinuz', '/input/initrd.img': RETAINED/'initrd.img',
         prep.XRAY_ZIP: l.INPUTS['xray'][0]}
PINS = {
    '/input/base.qcow2': ('sha512', 'e53a93ef33f828ceed0e7278c2cc2753bdc7d5098fbfae15bd64b6d878db350ea3744247763a1c8ecb6b4019a0f623c38caf6038ad6f9c357fb4e01493ddf1a3'),
    '/input/vmlinuz': ('sha256', '14159c607ad9762133db41e479dafecde1d6a5fe715a8d65d292a3262e4b6bed'),
    '/input/initrd.img': ('sha256', '9f53e08ae91e036ef782b2054b1e964f67d51baf949acf61c361103903132a45'),
    prep.XRAY_ZIP: ('sha256', l.INPUTS['xray'][1]),
    '/tools/bin/qemu-system-x86_64': ('sha256', 'd3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'),
    '/tools/bin/qemu-img': ('sha256', '77a92b0ca43516403064a4d0939f91c38b9ab2447b32e8f66709dcf29432d626'),
    '/tools/share/seabios/bios-256k.bin': ('sha256', 'fc6d2ea888862e6b26d53fb877ab712324726eb8f44eb6baf076c64a31f1c3fb'),
}
RELEASE = '6.12.117+deb13-amd64'
PARTUUID = 'e5b360c3-4138-4035-a368-ffead1d5b2df'
VM_NS = ('net', 'mnt', 'pid', 'user')
PRODUCT_HOLD = 'TEST_B_VM_STOCK_PANEL_READINESS_UNOBSERVED'
PANEL_HOLD = 'TEST_B_VM_STOCK_PANEL_READINESS_REFUSED'
OWNER_HOLD = 'TEST_B_VM_NATIVE_ENROLLMENT_AND_ORIGINAL_OWNER_UNREADY'
PANEL_INPUTS = {'/panel-input/'+key: value for key, value in panel_seed.INPUTS.items()}
RELAY_INPUTS = {str(prep.RELAY_ROOT/key): prep.RELAY_DONOR/key for key in prep.RELAY_PINS}
SUBSTRATE = 'VM_PRIVATE_STOCK_SSH_SUBSTRATE'
DISPOSAL_SECONDS = 90
RUNTIME_CUTOFF_SECONDS = 194
PANEL_RETURN_SECONDS = 26  # Two child shutdown groups plus the post-probe guest route check.
PANEL_ADMISSION_SECONDS = 15
PANEL_PHASES = ('ACCEPTED', 'NETWORK', 'WORKER', 'PAYLOAD', 'UNPACK', 'EXTRACTED_PINS', *panel_runtime.PROBE_PHASES,
                'NETWORK_AFTER')
QEMU_SECCOMP = ['-sandbox', 'on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny']
SANDBOX_PASSWD = b'c3-test-b:x:1000:1000:TEST B fixture:/work:/usr/sbin/nologin\n'


def owner_holds_lock(owner):
    # No nested flock, not even a test acquisition. Check the original
    # creator's actual open description and the kernel's owned FLOCK record.
    fd = Path(f'/proc/{owner["pid"]}/fd/{owner["lockFd"]}')
    fdinfo = fd.parent.with_name('fdinfo') / fd.name
    current = l.LOCK.lstat()
    l.need(stat.S_ISREG(current.st_mode) and l.ident(current) == l.LOCK_ID, 'SHARED_LOCK_CHANGED')
    major, minor, inode = os.major(current.st_dev), os.minor(current.st_dev), current.st_ino
    expected = ['FLOCK', 'ADVISORY', 'WRITE', str(owner['pid']), f'{major:02x}:{minor:02x}:{inode}', '0', 'EOF']
    try:
        held = l.ident(fd.stat()) == l.LOCK_ID and any(row.split()[2:] == expected
               for row in fdinfo.read_text().splitlines() if row.startswith('lock:'))
    except FileNotFoundError:
        held = False
    l.need(held, 'OUTER_SHARED_FLOCK_NOT_HELD')


def fence(work, owner):
    l.kernel_guard()
    l.absent(work/'stop', 'SUPERVISOR_STOP')
    l.absent(work/'tmp'/l.STOP.name, 'INNER_KERNEL_STOP_MARKER')
    st = work.lstat()
    l.need(os.getuid() == os.geteuid() == st.st_uid == 1000 and stat.S_IMODE(st.st_mode) == 0o700 and
           l.ident(st) == tuple(owner['inode']) and os.environ.get('TMPDIR') == str(work/'tmp'), 'VM_OWNER')
    pulse = l.load(work/'pulse.json')
    l.need(all(pulse[k] == owner[k] for k in ('pid', 'start', 'boot')) and l.start(owner['pid']) == owner['start'] and
           0 <= time.monotonic_ns() - pulse['atNs'] <= 9_000_000_000, 'SUPERVISOR_HEARTBEAT')
    l.need(l.boot() == owner['boot'] and l.ns(fields=VM_NS) == owner['vmHostNamespaces'] == l.ns(owner['pid'], VM_NS) and
           all(pulse['ns'][key] == owner['ns'][key] for key in ('net', 'mnt')), 'VM_CREATOR_NAMESPACES')
    owner_holds_lock(owner)
    s = Path('/proc/self/cgroup').read_text().strip().removeprefix('0::')
    l.need(re.fullmatch(l.SCOPERE, s) and Path(s).name == owner['scope'], 'OWNED_SCOPE')
    cg = Path('/sys/fs/cgroup' + s)
    l.need((cg/'cgroup.type').read_text().strip() == 'domain' and
           {k: (cg/k).read_text().strip() for k in l.VM_CAPS} == l.VM_CAPS, 'VM_SCOPE_LIMITS')
    return cg


def sandbox_args(work, output, owner, source, deadline=0):
    for path in (*FILES.values(), *PANEL_INPUTS.values(), *RELAY_INPUTS.values(), TOOLS):
        l.need(path.resolve() == path, 'VM_INPUT_PATH:' + path.name)
    return ['/usr/bin/bwrap', '--unshare-all', '--unshare-user', '--disable-userns', '--die-with-parent',
            '--cap-drop', 'ALL', '--clearenv', '--setenv', 'LC_ALL', 'C', '--setenv', 'HOME', '/work',
            '--setenv', 'TMPDIR', '/work', '--setenv', 'LD_LIBRARY_PATH', '/tools/lib/x86_64-linux-gnu',
            '--setenv', 'QEMU_MODULE_DIR', '/tools/lib/x86_64-linux-gnu/qemu',
            '--proc', '/proc', '--dev', '/dev', '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64',
            '--ro-bind', '/usr/lib/x86_64-linux-gnu', '/usr/lib/x86_64-linux-gnu',
            '--ro-bind', '/usr/lib64', '/usr/lib64', '--ro-bind', '/usr/lib/python3.13', '/usr/lib/python3.13',
            '--ro-bind', PY, PY, '--ro-bind', '/usr/sbin/ip', '/usr/sbin/ip', '--ro-bind', TOOLS, '/tools',
            '--ro-bind', prep.XKEYGEN, prep.XKEYGEN, '--ro-bind', work/'candidate.tar', prep.ARCHIVE,
            '--ro-bind', work/'vm-passwd', '/etc/passwd',
            '--ro-bind', work/'harness', '/staged/harness',
            *(arg for name, path in (FILES | PANEL_INPUTS | RELAY_INPUTS).items() for arg in ('--ro-bind', path, name)),
            '--bind', output, '/work', '--chdir', '/work', '--', PY, '-Bs', '/staged/harness/vm.py', 'inner',
            json.dumps(owner['vmHostNamespaces']), owner['boot'], json.dumps(source['harness']), source['archiveSha256'], str(deadline)]


def scope_run(work, owner, cg):
    source = l.load(work/'source.json')
    l.need(source['backend'] == 'vm' and set(source['harness']) == set(l.VM_HARNESS), 'VM_SOURCE')
    for name, digest in source['harness'].items():
        l.verify(work/'harness'/name, digest)
    l.verify(work/'candidate.tar', source['archiveSha256'])
    output = work/'vm'
    deadline = time.monotonic() + l.VM_CONTROLLER_SECONDS
    args = sandbox_args(work, output, owner, source, deadline)
    output.mkdir(mode=0o700)
    stopped = None

    def interrupt(signum, _frame):
        nonlocal stopped
        stopped = f'VM_CONTROLLER_SIGNAL_{signum}'

    for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(s, interrupt)
    cancel = None
    fence(work, owner)
    with (work/'vm-passwd').open('xb') as passwd:
        passwd.write(SANDBOX_PASSWD)  # only for ssh-keygen getpwuid; never expose host NSS or credentials
    with (work/'vm-sandbox.log').open('xb') as log, sp.Popen(args, stdin=sp.DEVNULL, stdout=log, stderr=sp.STDOUT) as child:
        while child.poll() is None:
            if cancel is None:
                try:
                    l.need(stopped is None and time.monotonic() < deadline, stopped or 'VM_CONTROLLER_DEADLINE')
                    fence(work, owner)
                except (l.Hold, OSError) as exc:
                    cancel = str(exc) if isinstance(exc, l.Hold) else f'{type(exc).__name__}:{exc.errno}'
                    l.save(output/'cancel', {'reason': cancel})
                    deadline = time.monotonic() + 9
            elif time.monotonic() >= deadline:
                child.kill()
                break
            time.sleep(.15)
        rc = child.wait(timeout=5)
    l.save(work/'vm-sandbox-wait.json', {'code': rc, 'cancel': cancel, 'pid': child.pid})
    counters = {k: (cg/k).read_text().strip() for k in ('cpu.stat', 'memory.events', 'pids.events', 'memory.peak')}
    l.save(work/'vm-scope-counters.json', counters)
    l.need(cancel is None and stopped is None, cancel or stopped)
    fence(work, owner)
    attempt = output/'panel-attempt-error.json'
    l.need(rc == 0 or attempt.exists(), 'VM_SANDBOX_EXIT_' + str(rc))
    l.need(dict(x.split() for x in counters['memory.events'].splitlines())['oom_kill'] == '0' and
           dict(x.split() for x in counters['pids.events'].splitlines())['max'] == '0' and
           int(counters['memory.peak']) < int(l.VM_CAPS['memory.max']), 'VM_SCOPE_CAP_HIT')
    waits = l.load(output/'waits.json')
    l.need(clean_disposal(waits) and
           not any(p.suffix in ('.qcow2', '.qmp', '.serial', '.seed') for p in output.iterdir()), 'VM_DISPOSAL')
    if rc != 0:
        error = l.load(attempt)
        l.need(set(error) == {'reason', 'phase', 'atNs'} and re.fullmatch(r'[A-Za-z0-9_:]{1,80}', error['reason']) and
               error['phase'] in (None, *PANEL_PHASES) and error['atNs'] < waits['powerdownStartedNs'] and
               not any((output/name).exists() for name in ('panel-readiness.json', 'live-admission.json')),
               'VM_PANEL_INCOMPLETE_RECEIPT')
        raise l.Hold('VM_PANEL_INCOMPLETE:' + error['reason'])
    plan = l.load(output/'panel-seed.json')
    l.need(plan['candidateSha256'] == source['archiveSha256'] and plan['tools'] == panel_seed.INPUT_PINS and
           plan['dependenciesSha256'] == panel_seed.DEPENDENCY_PIN, 'VM_PANEL_SOURCE')
    admission = l.load(output/'live-admission.json')
    runtime = l.load(output/'runtime-substrate.json')
    panel = l.load(output/'panel-readiness.json')
    intent = l.load(output/'panel-probe-intent.json')
    keys = {'nonce', 'boot', 'payloadSha256'}
    l.need(set(intent) == keys | {'atNs', 'budgetSeconds'} and all(intent[k] == panel[k] for k in keys) and
           type(intent['budgetSeconds']) is int and 1 <= intent['budgetSeconds'] <= MAX_PANEL_SECONDS and
           runtime['atNs'] < intent['atNs'] < panel['atNs'], 'VM_PANEL_PROBE_INTENT')
    frames = (output/'panel-progress.jsonl').read_text().splitlines()
    phases = tuple(json.loads(frame) for frame in frames)
    labels = tuple(row['phase'] for row in phases)
    ats = (intent['atNs'], *(row['atNs'] for row in phases), panel['atNs'])
    l.need(bool(labels) and labels[0] == 'ACCEPTED' and all(set(row) == {'phase', 'atNs'} for row in phases) and
           len(labels) == len(set(labels)) and labels == tuple(p for p in PANEL_PHASES if p in labels) and
           all(type(a) is int and a < b for a, b in zip(ats, ats[1:])) and
           (panel['status'] != panel_runtime.READY or labels == PANEL_PHASES), 'VM_PANEL_PROGRESS_RECEIPT')
    check_receipts(l.load(output/'simultaneous.json'), runtime, admission,
                   waits, l.load(output/'seed-plan.json'), owner['boot'], panel, plan)
    raise l.Hold(admission['reason'])


def checked(*args, deadline=None):
    timeout = 12 if deadline is None else min(12, deadline-time.monotonic())
    l.need(timeout > 0, 'VM_OBSERVATION_DEADLINE')
    return sp.run(args, stdin=sp.DEVNULL, capture_output=True, check=True, timeout=timeout).stdout


def gate():
    l.absent(WORK/'cancel', 'VM_SANDBOX_CANCELLED')


def connected(path, proc, deadline):
    while time.monotonic() < deadline:
        gate()
        l.need(proc.poll() is None, 'VM_EXIT_BEFORE_SOCKET:' + path.name)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(.25)
            sock.connect(str(path))
            pid, uid, _ = struct.unpack('3i', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            l.need((pid, uid) == (proc.pid, os.getuid()) and proc.poll() is None, 'VM_SOCKET_PEER:' + path.name)
            return sock
        except (FileNotFoundError, ConnectionRefusedError):
            sock.close()
            time.sleep(.12)
        except BaseException:
            sock.close()
            raise
    raise l.Hold('VM_SOCKET_TIMEOUT:' + path.name)


def qmp(path, proc, deadline=None):
    deadline = time.monotonic() + 3 if deadline is None else min(deadline, time.monotonic()+3)
    with connected(path, proc, deadline) as sock, sock.makefile('rwb', buffering=0) as stream:
        sock.settimeout(1)
        l.need('QMP' in json.loads(stream.readline(32768)), 'VM_QMP_GREETING')
        out = []
        for command in ('qmp_capabilities', 'query-status', 'query-uuid', 'query-pci'):
            sock.sendall(json.dumps({'execute': command, 'id': command}).encode()+b'\n')
            while True:
                gate()
                l.need(time.monotonic() < deadline, 'VM_QMP_DEADLINE')
                row = json.loads(stream.readline(32768))
                if row.get('id') == command:
                    l.need('return' in row, 'VM_QMP_REFUSED:' + command)
                    out.append(row['return'])
                    break
        return out[1:]


def serial_line(vm, deadline, *, exiting=False):
    while time.monotonic() < deadline:
        gate()
        # The final queued ACK may still be on the already-pinned serial peer
        # after QEMU exits; live-attestation reads continue to require it live.
        l.need(exiting or vm['proc'].poll() is None, 'VM_EXIT_BEFORE_SERIAL:' + vm['role'])
        if b'\n' in vm['buffer']:
            line, vm['buffer'] = vm['buffer'].split(b'\n', 1)
            return line.decode('ascii')
        try:
            data = vm['socket'].recv(1024)
            l.need(data, 'VM_SERIAL_DISCONNECTED:' + vm['role'])
            vm['buffer'] += data
            l.need(len(vm['buffer']) < 4096, 'VM_SERIAL_OVERSIZE:' + vm['role'])
        except TimeoutError:
            pass
    raise l.Hold('VM_SERIAL_DEADLINE:' + vm['role'])


def guest_cmdline(command):
    # Direct boot of the pinned cloud disk, with the fixture seed installer.
    line = (f'root=PARTUUID={PARTUUID} rw console=ttyS0,115200n8 loglevel=5 panic=-1 '
            'fstab=no cloud-init=disabled ip=none systemd.mask=ssh.socket '
            'systemd.mask=systemd-resolved.service systemd.mask=systemd-timesyncd.service '
            'systemd.mask=apparmor.service systemd.mask=apt-daily.timer systemd.mask=apt-daily-upgrade.timer '
            f'systemd.run_success_action=poweroff systemd.run_failure_action=poweroff systemd.run="{command}"')
    l.need(len(line) < 2000, 'VM_CMDLINE_BOUND')
    return line


def start_guest(role, overlays, seed, fabric):
    overlay = WORK/(role+'.qcow2')
    l.absent(overlay, 'VM_OVERLAY_EXISTS')
    try:
        checked('/tools/bin/qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', '/input/base.qcow2', str(overlay))
    finally:
        if os.path.lexists(overlay):
            overlays[overlay] = l.ident(overlay.lstat())
    chain = json.loads(checked('/tools/bin/qemu-img', 'info', '--backing-chain', '--output=json', str(overlay)))
    l.need(len(chain) == 2 and all(x['format'] == 'qcow2' and x['virtual-size'] == 3221225472 for x in chain) and
           chain[0]['full-backing-filename'] == chain[1]['filename'] == '/input/base.qcow2', 'VM_DISK_CHAIN:' + role)
    gid = str(uuid.uuid4())
    serial, qmp_path = WORK/(role+'.serial'), WORK/(role+'.qmp')
    args = ['/tools/bin/qemu-system-x86_64', '-no-user-config', '-nodefaults', '-name', 'testb-vm-'+role,
            '-machine', 'pc,smm=off', '-accel', 'tcg,thread=single,tb-size=32', '-cpu', 'max',
            '-smp', '1', '-m', '768M' if role == 'P' else '448M', '-uuid', gid,
            '-nic', 'none', '-display', 'none', '-monitor', 'none', '-no-reboot',
            '-L', '/tools/share/qemu', '-L', '/tools/lib/qemu', '-bios', '/tools/share/seabios/bios-256k.bin',
            '-kernel', '/input/vmlinuz', '-initrd', '/input/initrd.img', '-append', guest_cmdline(seed['boot']),
            '-drive', f'file={overlay},if=none,id=osdisk,format=qcow2,cache=writeback',
            '-device', 'virtio-blk-pci,drive=osdisk,addr=0x6',
            '-drive', f'file={seed["disk"]},if=none,id=seed,format=raw,readonly=on',
            '-device', f'virtio-blk-pci,drive=seed,addr=0x7,serial=c3-testb-{role}',
            '-chardev', f'socket,id=att,path={serial},server=on,wait=off', '-serial', 'stdio', '-serial', 'chardev:att',
            '-qmp', f'unix:{qmp_path},server=on,wait=off', *QEMU_SECCOMP]
    l.verify(seed['disk'], seed['diskSha256'])
    with fabric.take(role) as endpoint, (WORK/(role+'.console')).open('xb') as log:
        args += [*fabric.backend(endpoint), '-device', f'virtio-net-pci,id=fixture-nic,netdev=fixture,addr=0x8,romfile=,mac={mac(role)}']
        limits = resource.getrlimit(resource.RLIMIT_FSIZE)
        try:
            if role == 'P':  # only P's disposable overlay contains database and app state
                resource.setrlimit(resource.RLIMIT_FSIZE, (1024*1024**2, limits[1]))
            proc = sp.Popen(args, stdin=sp.DEVNULL, stdout=log, stderr=log, pass_fds=(endpoint.fileno(),))
        finally:
            resource.setrlimit(resource.RLIMIT_FSIZE, limits)
    return dict(role=role, proc=proc, dmi=gid, serial=serial, qmp=qmp_path, buffer=b'', overlay=overlays[overlay])


def check_inventory(row, role, nonce, dmi, seed, host_boot):
    l.need(row == {'role': role, 'nonce': nonce, 'boot': row.get('boot'), 'dmi': dmi, 'release': RELEASE,
                   'pid1': 'systemd', 'address': l.ROLES[role], 'mac': mac(role), 'slot': seed['slot'],
                   'filesSha256': seed['filesSha256']} and row['boot'] != host_boot and
           str(uuid.UUID(row['boot'], version=4)) == row['boot'], 'VM_ATTESTATION:' + role)


def serial_record(vm, tag, deadline):
    tag_actual, sep, record = serial_line(vm, deadline).partition(' ')
    l.need(tag_actual == tag and sep, 'VM_SERIAL_RECORD:' + vm['role'])
    return json.loads(record)


def attest(vms, seeds, host_boot, deadline):
    for vm in vms:
        vm['socket'] = connected(vm['serial'], vm['proc'], deadline)
    for vm in vms:
        l.need(serial_line(vm, deadline) == 'READY', 'VM_SERIAL_GREETING:' + vm['role'])
    for vm in vms:
        vm['challenge'] = uuid.uuid4().hex
        vm['socket'].sendall(vm['challenge'].encode()+b'\n')
    rows = {}
    for vm in vms:
        role = vm['role']
        row = serial_record(vm, 'ATTEST', deadline)
        check_inventory(row, role, vm['challenge'], vm['dmi'], seeds[role], host_boot)
        status, qid, pci = qmp(vm['qmp'], vm['proc'])
        devices = [(dev['qdev_id'], dev['class_info']['class']) for bus in pci for dev in bus['devices']]
        l.need(qid['UUID'] == vm['dmi'] and status['running'] is True and status['status'] == 'running' and
               [(device, cls) for device, cls in devices if cls >> 8 == 2] == [('fixture-nic', 0x0200)], 'VM_QMP_IDENTITY:' + role)
        rows[role] = {**row, 'pidInSandbox': vm['proc'].pid, 'overlayInode': vm['overlay'], 'pci': devices, 'qmpRunning': True}
    return rows


def qualify_runtime(vms, rows, seeds, host_boot, fabric, deadline):
    before = fabric.snapshot()
    portal, = (vm for vm in vms if vm['role'] == 'P')
    nonce = uuid.uuid4().hex
    gate()
    portal['socket'].sendall(f'SSH {nonce}\n'.encode())
    remote = serial_record(portal, 'SSH', deadline)
    after = fabric.snapshot()
    check_stock_ssh(rows, seeds, host_boot, nonce, remote, before, after)
    return {'status': SUBSTRATE, 'challenge': nonce, 'sshFrom': 'P', 'ssh': remote,
            'before': before, 'after': after, 'atNs': time.monotonic_ns()}


def check_stock_ssh(rows, seeds, host_boot, nonce, remote, before, after):
    l.need(set(remote) == set(before) == set(after) == set(seeds) == set(rows) == set(l.ROLES) and
           re.fullmatch(r'[0-9a-f]{32}', nonce) and nonce not in {r['nonce'] for r in rows.values()}, 'VM_SSH_ROSTER')
    for role, result in remote.items():
        check_inventory(result, role, nonce, rows[role]['dmi'], seeds[role], host_boot)
        l.need(result['boot'] == rows[role]['boot'] and
               all(type(book[role][k]) is int and book[role][k] >= 0 for book in (before, after)
                   for k in ('rx', 'tx', 'undelivered', 'rejected')) and
               all(after[role][k] > before[role][k] for k in ('rx', 'tx')) and
               after[role]['undelivered'] == before[role]['undelivered'], 'VM_SSH_BOOKENDS:' + role)


def check_panel(reply, plan, boot, nonce):
    base = {'nonce', 'boot', 'payloadSha256', 'status', 'waits', 'disposed'}
    l.need(isinstance(reply, dict) and base <= set(reply) and isinstance(reply['waits'], dict), 'VM_PANEL_SHAPE')
    l.need(reply['nonce'] == nonce and re.fullmatch(r'[a-f0-9]{32}', nonce) and reply['boot'] == boot and
           reply['payloadSha256'] == plan['payloadSha256'] and type(reply['disposed']) is bool and
           set(reply['waits']) <= set(panel_runtime.PORTS) and all(type(rc) is int for rc in reply['waits'].values()),
           'VM_PANEL_IDENTITY')
    if reply['status'] == 'HOLD':
        l.need(set(reply) == base | {'reason'} and isinstance(reply['reason'], str) and
               re.fullmatch(r'[A-Za-z0-9_]{1,80}', reply['reason']), 'VM_PANEL_HOLD')
        return
    l.need(set(reply) == base | {'candidateSha256', 'indexSha256', 'version', 'replicaSetId', 'majoritySeedVerified',
                               'checks', 'openingCensus'} and
           reply['status'] == panel_runtime.READY and all(reply[k] == plan[k] for k in ('candidateSha256', 'indexSha256', 'version')) and
           reply['disposed'] is True and reply['majoritySeedVerified'] is True and re.fullmatch(r'[a-f0-9]{24}', reply['replicaSetId']) and
           reply['waits'] == dict.fromkeys(panel_runtime.PORTS, 0) and reply['checks'] == panel_runtime.HTTP_CHECKS and
           all(type(status) is int for status in reply['checks'].values()) and panel_runtime.opening_empty(reply['openingCensus']),
           'VM_PANEL_READINESS')


def panel_phase(line, nonce, previous):
    fields = line.split(' ')
    l.need(len(fields) == 3 and fields[:2] == ['PANEL_PHASE', nonce] and fields[2] in PANEL_PHASES,
           'VM_PANEL_PHASE_FRAME')
    phase = fields[2]
    l.need(phase == 'ACCEPTED' if previous is None else PANEL_PHASES.index(phase) > PANEL_PHASES.index(previous),
           'VM_PANEL_PHASE_ORDER')
    return phase


def decode_panel(line):
    try:
        reply = json.loads(line[6:])
    except (ValueError, RecursionError):
        raise l.Hold('VM_PANEL_TERMINAL_FRAME') from None
    l.need(isinstance(reply, dict), 'VM_PANEL_TERMINAL_FRAME')
    return reply


def qualify_panel(vms, rows, plan, deadline):
    portal, = (vm for vm in vms if vm['role'] == 'P')
    nonce = uuid.uuid4().hex
    gate()
    budget = min(MAX_PANEL_SECONDS, int(deadline-time.monotonic())-PANEL_RETURN_SECONDS)
    l.need(budget >= 1, 'VM_PANEL_NO_STARTUP_BUDGET')
    progress = portal['panelProgress'] = {'nonce': nonce, 'phase': None, 'pending': True}
    l.save(WORK/'panel-probe-intent.json', {'nonce': nonce, 'boot': rows['P']['boot'],
           'payloadSha256': plan['payloadSha256'], 'atNs': time.monotonic_ns(), 'budgetSeconds': budget})
    phases = []
    with (WORK/'panel-progress.jsonl').open('x', encoding='ascii') as log, l.directory_fd(WORK) as directory:
        os.fsync(directory)
        gate()
        portal['socket'].sendall(f'PANEL {nonce} {budget}\n'.encode())
        while (line := serial_line(portal, deadline)).startswith('PANEL_PHASE '):
            phase = panel_phase(line, nonce, progress['phase'])
            progress['phase'] = phase
            phases.append(phase)
            log.write(json.dumps({'phase': phase, 'atNs': time.monotonic_ns()})+'\n')
            log.flush()
            os.fsync(log.fileno())
    l.need(line.startswith('PANEL ') and progress['phase'] is not None, 'VM_PANEL_TERMINAL_FRAME')
    progress['pending'] = False
    reply = decode_panel(line)
    check_panel(reply, plan, rows['P']['boot'], nonce)
    l.need(reply['status'] != panel_runtime.READY or tuple(phases) == PANEL_PHASES, 'VM_PANEL_PHASE_ROSTER')
    return {**reply, 'atNs': time.monotonic_ns()}


def admission_reason(panel):
    if panel is None:
        return PRODUCT_HOLD
    return OWNER_HOLD if panel['status'] == panel_runtime.READY else PANEL_HOLD


def live_admission(vms, rows, host_boot, substrate, panel=None, deadline=None):
    gate()
    l.need(len(vms) == len(l.ROLES) and {vm['role'] for vm in vms} == set(l.ROLES) and l.independent_boots(rows, host_boot) and
           all(len({r[k] for r in rows.values()}) == len(vms) for k in ('pidInSandbox', 'dmi', 'nonce', 'overlayInode')) and
           all((rows[vm['role']]['pidInSandbox'], rows[vm['role']]['dmi'], rows[vm['role']]['nonce'], rows[vm['role']]['overlayInode']) ==
               (vm['proc'].pid, vm['dmi'], vm['challenge'], vm['overlay']) and vm['proc'].poll() is None for vm in vms), 'VM_LIVE_IDENTITY')
    for vm in vms:
        status, uid, _ = qmp(vm['qmp'], vm['proc'], deadline)
        l.need(uid['UUID'] == vm['dmi'] and status['running'] is True and status['status'] == 'running', 'VM_LIVE_QMP:' + vm['role'])
    gate()
    l.need(deadline is None or time.monotonic() < deadline, 'VM_OBSERVATION_DEADLINE')
    l.need(all(vm['proc'].poll() is None for vm in vms), 'VM_LIVE_LOST_AT_ADMISSION')
    l.need(substrate['status'] == SUBSTRATE and 0 < substrate['atNs'] < time.monotonic_ns(), 'VM_SUBSTRATE_MISSING')
    if panel is not None:
        l.need(substrate['atNs'] < panel['atNs'] < time.monotonic_ns() and
               panel['nonce'] not in {substrate['challenge'], *(r['nonce'] for r in rows.values())}, 'VM_PANEL_EPOCH')
    # Readiness has already joined and closed. It supplies neither an enrolled
    # native construction nor a still-held original product owner.
    return {'status': 'HOLD', 'reason': admission_reason(panel), 'admission': 'before-product-enrollment', 'allFiveAlive': True,
            'atNs': time.monotonic_ns(), 'productDispatches': 0, 'finalFaultDispatches': 0,
            'productPhases': dict.fromkeys(l.PRODUCT_PHASES, 'not-exercised'), 'guests': rows}


def clean_disposal(receipt):
    waits = receipt['waits']
    expected = {'exit': 0, 'forcedTeardown': False, 'kernelPoweredDown': True, 'qemuSocketsRemoved': True}
    return (receipt['powerdownAcknowledgedByAll'] is True and receipt['allOverlaysRemoved'] is True and
            receipt['allSeedsRemoved'] is True and
            set(waits) == set(l.ROLES) and all(row == expected for row in waits.values()))


def check_receipts(proof, runtime, admission, waits, seeds, host_boot, panel=None, plan=None):
    # This is an audit of the fresh run, not input to the live decision.
    l.need(proof['status'] == 'VM_BACKEND_SEEDED_BOOT' and proof['hostBoot'] == host_boot and proof['allFiveAlive'] is True and
           l.independent_boots(proof['guests'], host_boot) and proof['guests'] == admission['guests'] and
           admission['status'] == 'HOLD' and admission['reason'] == admission_reason(panel) and
           admission['admission'] == 'before-product-enrollment' and
           admission['productDispatches'] == admission['finalFaultDispatches'] == 0 and admission['allFiveAlive'] is True and
           admission['productPhases'] == dict.fromkeys(l.PRODUCT_PHASES, 'not-exercised') and
           runtime['status'] == SUBSTRATE and runtime['sshFrom'] == 'P' and
           0 < runtime['atNs'] < admission['atNs'] < waits['powerdownStartedNs'] <= waits['atNs'], 'VM_ADMISSION_RECEIPT')
    check_stock_ssh(proof['guests'], seeds, host_boot, runtime['challenge'], runtime['ssh'], runtime['before'], runtime['after'])
    if panel is not None:
        check_panel({k: v for k, v in panel.items() if k != 'atNs'}, plan, proof['guests']['P']['boot'], panel['nonce'])
        l.need(runtime['atNs'] < panel['atNs'] < admission['atNs'] and
               panel['nonce'] not in {runtime['challenge'], *(r['nonce'] for r in proof['guests'].values())}, 'VM_PANEL_RECEIPT_ORDER')


def powerdown_ack(vm, deadline):
    while (line := serial_line(vm, deadline, exiting=True)) != 'POWERDOWN':
        # In-flight, nonce-bound P frames do not acknowledge poweroff and
        # can never become readiness evidence after powerdown was sent.
        progress = vm.get('panelProgress')
        l.need(progress is not None and progress['pending'], 'VM_POWEROFF_ACK:' + vm['role'])
        if line.startswith('PANEL_PHASE '):
            progress['phase'] = panel_phase(line, progress['nonce'], progress['phase'])
        else:
            l.need(line.startswith('PANEL ') and decode_panel(line).get('nonce') == progress['nonce'],
                   'VM_POWEROFF_ACK:' + vm['role'])
            progress['pending'] = False


def dispose(vms, overlays, seeds, attested):
    acknowledged, errors = set(), {}
    started = time.monotonic_ns()
    if attested:
        try:
            gate()
            sent = []
            for vm in vms:
                try:
                    vm['socket'].sendall(b'POWEROFF\n')
                    sent.append(vm)
                except OSError as exc:
                    errors[vm['role']] = type(exc).__name__
            deadline = time.monotonic() + 12
            # P may still be canceling its probe. Collect the four unrelated
            # acknowledgements first against the same finite cutoff.
            for vm in sorted(sent, key=lambda vm: vm['role'] == 'P'):
                try:
                    powerdown_ack(vm, deadline)
                    acknowledged.add(vm['role'])
                except (l.Hold, OSError, UnicodeError) as exc:
                    errors[vm['role']] = str(exc) if isinstance(exc, l.Hold) else type(exc).__name__
            deadline = time.monotonic() + 65
            while time.monotonic() < deadline and any(vm['proc'].poll() is None for vm in sent):
                gate()
                time.sleep(.1)
        except (l.Hold, OSError) as exc:
            errors['gate'] = str(exc) if isinstance(exc, l.Hold) else type(exc).__name__
    waits = {}
    for vm in vms:
        if sock := vm.get('socket'):
            sock.close()
        p = vm['proc']
        forced = p.poll() is None
        if forced:
            p.terminate()
        waits[vm['role']] = {'forcedTeardown': forced}
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline and any(vm['proc'].poll() is None for vm in vms):
        time.sleep(.05)
    for vm in vms:
        if vm['proc'].poll() is None:
            vm['proc'].kill()
    deadline = time.monotonic() + 2
    for vm in vms:
        p = vm['proc']
        rc = p.wait(timeout=max(0, deadline-time.monotonic()))
        with (WORK/(vm['role']+'.console')).open('rb') as console:
            console.seek(max(0, os.fstat(console.fileno()).st_size-262144))
            down = b'reboot: Power down' in console.read(262144)
        waits[vm['role']].update(exit=rc, kernelPoweredDown=down,
                                 qemuSocketsRemoved=not any(os.path.lexists(vm[k]) for k in ('serial', 'qmp')))
    with l.directory_fd(WORK) as fd:
        for path, identity in (*overlays.items(), *seeds.items()):
            st = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
            l.need(stat.S_ISREG(st.st_mode) and l.ident(st) == identity, 'VM_MEDIA_REPLACED:' + path.name)
            os.unlink(path.name, dir_fd=fd)
        os.fsync(fd)
    result = {'waits': waits, 'powerdownAcknowledgedByAll': acknowledged == set(l.ROLES) and not errors,
              'powerdownError': next(iter(errors.values()), None), 'powerdownErrors': errors,
              'allOverlaysRemoved': not any(os.path.lexists(path) for path in overlays),
              'allSeedsRemoved': not any(os.path.lexists(path) for path in seeds),
              'powerdownStartedNs': started, 'atNs': time.monotonic_ns()}
    l.save(WORK/'waits.json', result)
    return result


def check_sandbox_routes(links, routes):
    # bwrap may bring up lo. Admit only its intrinsic kernel-local routes,
    # never a gateway or other entry in any routing table.
    base = {'dev': 'lo', 'table': 'local', 'protocol': 'kernel', 'flags': []}
    v4 = [{**base, 'type': kind, 'dst': dest, 'scope': scope, 'prefsrc': '127.0.0.1'} for kind, dest, scope in (
        ('local', '127.0.0.0/8', 'host'), ('local', '127.0.0.1', 'host'), ('broadcast', '127.255.255.255', 'link'))]
    v6 = {**base, 'type': 'local', 'dst': '::1', 'metric': 0, 'pref': 'medium'}
    l.need(links == ['lo'] and set(routes) == {'-4', '-6'} and all(row in v4 for row in routes['-4']) and
           routes['-6'] in ([], [v6]), 'VM_NAMESPACE_NOT_ROUTE_FREE')


def host_routes(deadline=None):
    links = [r['ifname'] for r in json.loads(checked('/usr/sbin/ip', '-j', 'link', deadline=deadline))]
    routes = {af: json.loads(checked('/usr/sbin/ip', '-j', af, 'route', 'show', 'table', 'all', deadline=deadline))
              for af in ('-4', '-6')}
    check_sandbox_routes(links, routes)
    return links, routes


def check_sandbox_mounts():
    l.need(not any(Path(p).exists() for p in ('/sys', '/home', '/run', '/dev/kvm', '/dev/net/tun')) and
           os.getuid() == os.geteuid() == 1000 and set(os.listdir('/etc')) == {'passwd'} and
           Path('/etc/passwd').read_bytes() == SANDBOX_PASSWD, 'VM_UNEXPECTED_EXPOSURE')
    l.need(all(os.statvfs(p).f_flag & os.ST_RDONLY for p in (*FILES, *PANEL_INPUTS, *RELAY_INPUTS, '/tools', '/staged/harness', prep.ARCHIVE,
                                                          prep.XKEYGEN, '/etc/passwd')) and
           not os.statvfs(WORK).f_flag & os.ST_RDONLY, 'VM_MOUNT_ACCESS')


def inner(host_ns, host_boot, harness, archive_sha, deadline):
    resource.setrlimit(resource.RLIMIT_FSIZE, (240*1024**2, 1024*1024**2))
    private = l.ns(fields=VM_NS)
    l.need(all(private[k] != host_ns[k] for k in private), 'VM_HOST_NAMESPACES_VISIBLE')
    check_sandbox_mounts()
    opening = host_routes()
    l.need(set(harness) == set(l.VM_HARNESS), 'VM_HARNESS_ROSTER')
    for name, digest in harness.items():
        l.verify(l.HERE/name, digest)
    l.verify(Path(prep.ARCHIVE), archive_sha)
    for path, (alg, pin) in PINS.items():
        gate()
        with open(path, 'rb') as file:
            l.need(hashlib.file_digest(file, alg).hexdigest() == pin, 'VM_INPUT_PIN:' + path)
    l.save(WORK/'inputs.json', {'pins': PINS, 'partUUID': PARTUUID, 'release': RELEASE, 'privateNamespaces': private,
                               'links': opening[0], 'routes': opening[1], 'hostMountsInGuest': False, 'hostDevicesInGuest': False,
                               'nic': 'one explicit virtio per guest; default NIC disabled', 'accel': 'tcg'})
    vms, overlays, media = [], {}, {}
    attested = False
    started = time.monotonic()
    l.need(started < deadline <= started+l.VM_CONTROLLER_SECONDS, 'VM_INNER_DEADLINE')
    # Reserve time for the original shutdown ACKs/waits, even on a slow probe.
    observation_end = deadline-DISPOSAL_SECONDS
    with Fabric() as fabric:
        try:
            with tempfile.TemporaryDirectory(prefix='p-payload-', dir=WORK) as staging:
                payload = Path(staging)/'P.zip'
                plan = panel_seed.build(payload, Path(prep.ARCHIVE),
                                        {key: Path('/panel-input')/key for key in panel_seed.INPUTS}, l.HERE, gate)
                l.need(plan['candidateSha256'] == archive_sha, 'VM_PANEL_ARCHIVE')
                l.save(WORK/'panel-seed.json', plan)
                relay = Path(staging)/'R1.tar'
                relay_plan = prep.relay_debs(relay, {key: prep.RELAY_ROOT/key for key in prep.RELAY_PINS}, gate)
                l.save(WORK/'relay-seed.json', relay_plan)
                seeds = prep.prepare(WORK, Path(prep.ARCHIVE), Path(prep.XRAY_ZIP), media, gate, panel=payload, relay=relay)
            resource.setrlimit(resource.RLIMIT_FSIZE, (96*1024**2, 1024*1024**2))
            l.save(WORK/'seed-plan.json', {role: {k: seed[k] for k in ('diskSha256', 'slot', 'filesSha256')}
                                         for role, seed in seeds.items()})
            for role in l.ROLES:
                gate()
                fabric.snapshot()
                vms.append(start_guest(role, overlays, seeds[role], fabric))
            rows = attest(vms, seeds, host_boot, started+149)
            l.need(l.independent_boots(rows, host_boot) and all(v['proc'].poll() is None for v in vms), 'VM_BOOT_ROSTER')
            attested = True
            l.save(WORK/'simultaneous.json', {'status': 'VM_BACKEND_SEEDED_BOOT', 'allFiveAlive': True, 'hostBoot': host_boot,
                                             'elapsedMs': round((time.monotonic()-started)*1000), 'guests': rows})
            runtime = qualify_runtime(vms, rows, seeds, host_boot, fabric, min(observation_end, started+RUNTIME_CUTOFF_SECONDS))
            l.need(host_routes(observation_end-PANEL_ADMISSION_SECONDS) == opening, 'VM_NAMESPACE_FABRIC_ESCAPE')
            l.save(WORK/'runtime-substrate.json', runtime)
            try:
                panel = qualify_panel(vms, rows, plan, observation_end-PANEL_ADMISSION_SECONDS)
            except (l.Hold, OSError, UnicodeError) as exc:
                portal, = (vm for vm in vms if vm['role'] == 'P')
                l.save(WORK/'panel-attempt-error.json', {'reason': str(exc) if isinstance(exc, l.Hold) else type(exc).__name__,
                       'phase': portal.get('panelProgress', {}).get('phase'), 'atNs': time.monotonic_ns()})
                raise
            l.need(host_routes(observation_end) == opening, 'VM_NAMESPACE_PANEL_ESCAPE')
            l.save(WORK/'panel-readiness.json', panel)
            admission = live_admission(vms, rows, host_boot, runtime, panel, observation_end)
            l.save(WORK/'live-admission.json', admission)
            gate()
        finally:
            receipt = dispose(vms, overlays, media, attested)
    l.need(clean_disposal(receipt), 'VM_ORIGINAL_WAITS_NOT_CLEAN')


def controller(work, mode):
    l.need(mode == 'test-b', 'VM_TEST_B_ONLY')
    l.need(work.parent == l.SCRATCH and work.resolve() == work and re.fullmatch(r'test-b-five-[a-z0-9_]{8}', work.name), 'WORK_PATH')
    owner = l.load(work/'owner.json')
    cg = fence(work, owner)
    l.save(work/'isolation.json', {'backend': 'vm', 'scope': str(cg), 'limits': l.VM_CAPS,
                                  'lock': l.LOCK_ID, 'lockOwnerPid': owner['pid'], 'hostNamespaces': owner['vmHostNamespaces'],
                                  'inputSources': {name: str(path) for name, path in FILES.items()}, 'toolsSource': str(TOOLS)})
    try:
        scope_run(work, owner, cg)
    except Exception as exc:
        code = str(exc) if isinstance(exc, l.Hold) else f'{type(exc).__name__}:{getattr(exc, "errno", None)}'
        frames = [{'file': Path(f.filename).name, 'function': f.name, 'line': f.lineno} for f in traceback.extract_tb(exc.__traceback__)]
        l.save(work/'failure.json', {'error': code, 'frames': frames})
        print('HOLD', code, frames, flush=True)
        return 78
    raise l.Hold('VM_CONTROLLER_UNEXPECTED_SUCCESS')


if __name__ == '__main__':
    os.umask(0o077)
    if sys.argv[1] == 'inner':
        inner(json.loads(sys.argv[2]), sys.argv[3], json.loads(sys.argv[4]), sys.argv[5], float(sys.argv[6]))
    else:
        try:
            sys.exit(controller(Path(sys.argv[1]), sys.argv[2]))
        except (l.Hold, OSError) as exc:
            print('HOLD', exc, flush=True)
            sys.exit(78)
