"""Build per-role read-only boot media from enrolled source, keys and runtime bytes."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess as sp
import tarfile
import tempfile
import zipfile
import zlib

import launcher as l
import native
import vm_guest as guest
import vm_panel_seed as panel_seed
from vm_fabric import mac
import vm_timing as timing

XKEYGEN = '/usr/bin/ssh-keygen'
KEYGEN_SHA = '4a16f170f7c80d6643d3ffada36d396c9d7b1d63238a218628e37af38d6107c0'
XRAY_ZIP = '/input/xray.zip'
ARCHIVE = '/input/candidate.tar'
RELAY_DONOR = Path('/home/leon/c3-rebuild-pp16-20261118/pkgs')
RELAY_ROOT = Path('/relay-input')
AGENT_DONOR = Path('/home/leon/c3-relay-delete.wELN4jYy/delivery/cc-agent-1.5.1-panel-3c04e55')
AGENT_ROOT = Path('/agent-input')
AGENT_MANIFEST_SHA256 = 'b229552a95d647c950cec7000a553cda15558f816f1742c3ada215c7aaf76961'
# Exact retained relay cohort plus the authenticated Debian trixie nftables closure.
RELAY_PINS = {
    'guest-debs/libstrongswan_6.0.1-6+deb13u7_amd64.deb': '647b6591db08aa37bc95b849717e82279260419a368cc6902ad6c769ef4d6e24',
    'guest-debs/strongswan_6.0.1-6+deb13u7_all.deb': '40c5a40bdb95f71dc412222aaa061d16cd943bc46b796aa0714e5732cfe1462a',
    'guest-debs/strongswan-libcharon_6.0.1-6+deb13u7_amd64.deb': '6285c01d7288018610b2c2a88975a67a50b8de590705c687ea05db3fad9bbf18',
    'guest-debs/ppp_2.5.2-1+1_amd64.deb': '571ec978a4958e04da89779864b56faceb274081805973b18b43f551864fcd4b',
    'guest-debs/xl2tpd_1.3.18-1+b1_amd64.deb': 'dd6fdf32b90f9f7d516f5251e1abdb65851156c80163a41aab60cf94dcff16da',
    'guest-debs/libpcap0.8t64_1.10.5-2_amd64.deb': '6a756d536a5b0cd3ef92f19ff9f22ed80c66baadbc0fe55d599f4aa0c27d3f86',
    'starter/strongswan-charon_6.0.1-6+deb13u7_amd64.deb': '732e382c607023e782fe985298dc2b676619566b5c05c51cfc1a4fccaeab2c46',
    'starter/strongswan-starter_6.0.1-6+deb13u7_amd64.deb': '48e56ab137c1a5197115c4195576cd0333725f594e96c65938a0bdf9d175cd3d',
    'nftables/libjansson4_2.14-2+b3_amd64.deb': '60707a62fe6c1228c3389b12a13ca4efd76defc5532473e547a29e99cf7d2a6e',
    'nftables/libnftables1_1.1.3-1_amd64.deb': 'c7cbee3dce8452ae5c3c4269f6f52e96b896d36a46ea3c490e0e11e8ff359896',
    'nftables/nftables_1.1.3-1_amd64.deb': '2ddfa61baaf3a76e2c499db9e521ba6affb226f85af0b6fef739f346ac5f0c39',
}
# The disk is a raw TAR, not a filesystem mount or a writable host share.
# Wait for the serial-numbered read-only block device; authenticate the fixed
# worker and role manifest before the latter can write to the disposable root.
LOADER = '''import hashlib,json,os,pathlib,sys,tarfile,time,types
os.environ["TCG_SLOWDOWN"] = sys.argv[5]
for _ in range(100*int(sys.argv[5])):
 for p in pathlib.Path('/sys/block').glob('vd*'):
  if (p/'serial').exists() and (p/'serial').read_text().strip()=='c3-testb-'+sys.argv[2]:
   if (p/'ro').read_text().strip()!='1': raise RuntimeError('seed writable')
   with open('/dev/'+p.name,'rb') as d,tarfile.open(fileobj=d,mode='r|') as t:
    def read(n,sha):
     m=t.next()
     if m is None or m.name!=n or not m.isfile() or not 0<m.size<65536: raise RuntimeError('seed member')
     b=t.extractfile(m).read()
     if hashlib.sha256(b).hexdigest()!=sha: raise RuntimeError('seed pin')
     return b
    w=read('worker.py',sys.argv[3]); cfg=json.loads(read('manifest',sys.argv[4]))
    if cfg['role']!=sys.argv[2]: raise RuntimeError('seed role')
    module=types.ModuleType('vm_seed_worker');sys.modules[module.__name__]=module;ns=module.__dict__
    exec(compile(w,'vm_seed_worker','exec'),ns);ns['main'](t,cfg,w)
   sys.exit(0)
 time.sleep(.1)
raise RuntimeError('seed disk absent')
'''


def sha(data):
    return hashlib.sha256(data).hexdigest()


def boot_command(role, worker_sha, manifest_sha):
    l.need(role in l.ROLES, 'SEED_ROLE')
    loader = base64.b64encode(zlib.compress(LOADER.encode(), 9)).decode()
    return ("/usr/bin/python3 -IB -c 'import sys,base64,zlib;exec(zlib.decompress(base64.b64decode(sys.argv[1])))' "
            f'{loader} {role} {worker_sha} {manifest_sha} {timing.factor()}')


def keygen(path):
    sp.run([XKEYGEN, '-q', '-t', 'ed25519', '-N', '', '-C', 'c3-testb-vm-ephemeral', '-f', path],
           env={'PATH': '/usr/bin', 'LC_ALL': 'C'}, stdin=sp.DEVNULL, capture_output=True, timeout=timing.scaled(5), check=True)
    fields = path.with_suffix('.pub').read_bytes().split()
    l.need(len(fields) == 3 and fields[0] == b'ssh-ed25519' and
           len(base64.b64decode(fields[1], validate=True)) == 51, 'SEED_PUBLIC_KEY')
    return path.read_bytes(), b' '.join(fields[:2])


def assets(zip_path):
    names = {'bin': 'xray', 'geoip': 'geoip.dat', 'geosite': 'geosite.dat'}
    with zipfile.ZipFile(zip_path) as z:
        l.need(len(set(z.namelist())) == len(z.namelist()), 'SEED_XRAY_DUPLICATES')
        out = {}
        for alias, name in names.items():
            l.need(0 < z.getinfo(name).file_size < 48*1024**2, 'SEED_XRAY_SIZE')
            out[alias] = z.read(name)
            l.need(sha(out[alias]) == native.ASSETS[name], 'SEED_XRAY_MEMBER')
        return out


def stock_bridge_main(archive):
    # The test supplies the pinned Xray binary offline, so the stock fresh
    # bridge Setup intentionally skips writing this idle MAIN itself.
    with tarfile.open(archive, 'r:') as tar:
        entry = tar.getmember('src/services/xraySetupRuntime.js')
        l.need(entry.isreg() and 0 < entry.size <= 128*1024, 'VM_BRIDGE_MAIN_SOURCE')
        stream = tar.extractfile(entry)
        assert stream is not None
        source = stream.read()
    _, marker, rest = source.partition(b'const seedBridgeMainCommand = bash(`\n')
    body, end, _ = rest.partition(b'\n`);')
    before = br"printf '%s\\n' '"
    after = b"' > \"$stage/config.json\" || exit 35"
    lines = [row[len(before):-len(after)] for row in body.splitlines()
             if row.startswith(before) and row.endswith(after)]
    l.need(bool(marker and end) and len(lines) == 1 and lines[0] ==
           b'{"inbounds":[],"outbounds":[{"tag":"block","protocol":"blackhole"}],"routing":{"rules":[]}}',
           'VM_BRIDGE_MAIN_BASELINE')
    return lines[0] + b'\n'


def managed_r2_unit(stock):
    # Keep stock argv, capabilities and service behavior. With no inline
    # LogsDirectory, the unmodified Setup installs its own recognized drop-in.
    user, logs = b'\nUser=nobody\n', b'\nLogsDirectory=xray\n'
    fields = {b'User', b'Group', b'DynamicUser', b'SupplementaryGroups', b'LogsDirectory'}
    l.need(stock.count(user) == stock.count(logs) == 1 and [line for line in stock.splitlines()
           if line.split(b'=', 1)[0].strip() in fields] == [b'User=nobody', b'LogsDirectory=xray'], 'VM_R2_UNIT_PREIMAGE')
    return stock.replace(user, b'\nUser=xray\nGroup=xray\n').replace(logs, b'\n')


def relay_debs(output, sources, gate):
    l.need(set(sources) == set(RELAY_PINS), 'RELAY_DEB_ROSTER')
    debs = {}
    for name, pin in sorted(RELAY_PINS.items()):
        gate()
        path = sources[name]
        l.need(path.resolve() == path and stat.S_ISREG(path.lstat().st_mode), 'RELAY_DEB_PATH')
        with path.open('rb') as f:
            data = f.read(1 << 20)
        l.need(0 < len(data) < 1 << 20 and sha(data) == pin, 'RELAY_DEB_PIN:'+Path(name).name)
        debs[Path(name).name] = data
    l.need(len(debs) == len(RELAY_PINS), 'RELAY_DEB_NAMES')
    with output.open('xb') as f, tarfile.open(fileobj=f, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name, data in debs.items():
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode = len(data), 0o400
            archive.addfile(entry, io.BytesIO(data))
    return {'role': 'R1', 'packagePins': RELAY_PINS.copy(), 'archiveSha256': l.digest(output)}


def put_seed(path, worker, role, files, tracked):
    destinations = guest.seed_destinations(role, files)
    l.need(set(files) == set(destinations) and guest.ROLES == l.ROLES, 'SEED_ROLE_ROSTER')
    meta = {k: [v.stat().st_size, l.digest(v)] if isinstance(v, Path) else [len(v), sha(v)] for k, v in files.items()}
    manifest = json.dumps({'role': role, 'mac': mac(role), 'files': meta}, sort_keys=True).encode()
    with path.open('xb') as disk:
        tracked[path] = l.ident(os.fstat(disk.fileno()))
        with tarfile.open(fileobj=disk, mode='w', format=tarfile.USTAR_FORMAT) as t:
            for name, data in (('worker.py', worker), ('manifest', manifest),
                               *((k, files[k]) for k in destinations)):
                entry = tarfile.TarInfo(name)
                entry.size, entry.mode = meta[name][0] if name in meta else len(data), 0o400
                if isinstance(data, Path):
                    with data.open('rb') as payload:
                        t.addfile(entry, payload)
                else:
                    t.addfile(entry, io.BytesIO(data))
        os.fchmod(disk.fileno(), 0o400)
        disk.flush()
        os.fsync(disk.fileno())
    l.need(stat.S_IMODE(path.lstat().st_mode) == 0o400 and path.stat().st_size % 512 == 0, 'SEED_DISK')
    return {'disk': path, 'boot': boot_command(role, sha(worker), sha(manifest)), 'diskSha256': l.digest(path),
            'slot': guest.slot(role), 'filesSha256': sha(json.dumps({k: v[1] for k, v in meta.items()}, sort_keys=True).encode())}


def exercise_sources(harness, directory, exercise=l.VM_EXERCISE):
    # The host's staged, verified harness is the sole source of executable
    # exercise bytes. Put this closed projection on P's existing seed disk.
    result = {}
    # Insertion uses the boot worker's role table and the embedded timing
    # module, not the launcher or the switch, to stay within the 15 members.
    helpers = ('launcher.py', 'vm_fabric.py') if exercise in (*l.VM_SIMPLE_FORKS, l.VM_MANAGED_FORK, l.VM_FIVE_ORDINARY) else ()
    for name in (*helpers, *l.exercise_modules(harness, exercise)):
        file = directory/name
        l.need(name in harness and file.resolve() == file and stat.S_ISREG(file.lstat().st_mode), 'VM_EXERCISE_SOURCE')
        data = file.read_bytes()
        l.need(0 < len(data) <= guest.EXERCISE_MEMBER_MAX and sha(data) == harness[name], 'VM_EXERCISE_SOURCE_PIN:' + name)
        compile(data, name, 'exec')
        result[guest.SOURCE_PREFIX+name] = data
    return result


def exercise_inputs(archive, sources):
    manifest = (AGENT_ROOT/'SHA256SUMS').read_bytes()
    l.need(0 < len(manifest) <= 1024 and sha(manifest) == AGENT_MANIFEST_SHA256, 'VM_AGENT_KIT_MANIFEST')
    rows = dict((name, pin) for pin,name in (line.split() for line in manifest.decode('ascii').splitlines()))
    l.need(rows.keys() == set(guest.AGENT_KIT_FILES.values())-{'SHA256SUMS'}, 'VM_AGENT_KIT_ROSTER')
    result = {'agent_manifest': manifest}
    for name in ('agent_amd64', 'agent_arm64'):
        file = AGENT_ROOT/guest.AGENT_KIT_FILES[name]
        l.need(stat.S_ISREG(file.lstat().st_mode) and 0 < file.stat().st_size < 32*1024**2 and
               l.digest(file) == rows[file.name], 'VM_AGENT_KIT_PIN')
        result[name] = file
    if set(sources) in ({guest.SETUP_SOURCE}, {guest.SETUP_SOURCE, guest.WIZARD_SOURCE}):
        return {**sources, **result}
    with tarfile.open(archive,'r:') as tar:
        unit = tar.getmember('src/services/rebuildPathControllerRuntime.py')
        l.need(unit.isreg() and 0 < unit.size <= guest.EXERCISE_MEMBER_MAX, 'VM_CONTROLLER_SOURCE')
        stream = tar.extractfile(unit)
        assert stream is not None
        data = stream.read(unit.size+1)
        l.need(len(data) == unit.size, 'VM_CONTROLLER_SOURCE')
        compile(data, 'vm_fork_controller.py', 'exec')
        result[guest.SOURCE_PREFIX+'vm_fork_controller.py'] = data
    return {**sources, **result}


def worker_payload():
    source = timing.embed(Path(__file__).with_name('vm_guest.py').read_bytes())
    l.need(0 < len(source) <= guest.EXERCISE_MEMBER_MAX, 'VM_WORKER_SOURCE_SIZE')
    # The boot loader authenticates this blob before execution. Keep its
    # 65535-byte admission limit and compile the exact original worker bytes.
    packed = base64.b85encode(zlib.compress(source, 9))
    worker = ('import base64 as _b85, zlib as _zl\n'
              f'exec(compile(_zl.decompress(_b85.b85decode({packed!r})), "vm_guest.py", "exec"))\n').encode()
    l.need(len(worker) <= 65535, 'VM_WORKER_PAYLOAD_SIZE')
    return worker


def prepare(work, archive, zip_path, tracked, gate, panel=None, relay=None, *, exercise=None, managed=False):
    gate()
    l.need(type(managed) is bool and managed == (guest.MANAGED_SOURCE in (exercise or ())), 'VM_MANAGED_MARKER')
    l.verify(Path(XKEYGEN), KEYGEN_SHA)
    worker = worker_payload()
    identity = exercise is not None and guest.SETUP_SOURCE in exercise
    l.need(exercise is None or (panel is not None and bool(exercise) and
           (relay is None if identity else relay is not None)), 'VM_EXERCISE_SEED')
    stock = native.read_candidate_units(archive)
    assets_bytes = assets(zip_path)
    bridge_main = stock_bridge_main(archive)
    old_xray, release_files = None, {}
    if managed:
        gate()
        path = l.VM_OLD_XRAY_INPUT
        st = path.lstat()
        l.need(path.resolve() == path and stat.S_ISREG(st.st_mode) and 0 < st.st_size < 48*1024**2, 'VM_OLD_XRAY_PATH')
        with path.open('rb') as f:
            old_xray = f.read(48*1024**2)
        l.need(len(old_xray) == st.st_size and sha(old_xray) == l.VM_OLD_XRAY[1], 'VM_OLD_XRAY_PIN')
        release_files = panel_seed.read_managed_release(gate)
    with tempfile.TemporaryDirectory(prefix='seed-keygen-', dir=work) as path:
        keydir = Path(path)
        client, client_public = keygen(keydir/'client')
        host_keys = {role: keygen(keydir/role) for role in l.ROLES}
        l.need(len({pub for _, pub in host_keys.values()} | {client_public}) == 6, 'SEED_KEY_REUSED')
        known = b''.join(l.ROLES[role].encode() + b' ' + host_keys[role][1] + b'\n' for role in l.ROLES)
        seeds = {}
        for role in l.ROLES:
            gate()
            role_assets = ({**assets_bytes, 'bin': old_xray} if managed and role in ('P', 'R2') else assets_bytes)
            extra = ({'panel_worker': Path(__file__).with_name('vm_panel.py').read_bytes(), 'panel_payload': panel}
                     if role == 'P' and panel is not None else {})
            if role == 'P' and exercise is not None:
                extra.update(exercise)
                if not identity:
                    extra['lac_debs'] = relay
            if managed and role == 'P':
                extra.update(release_files)
                extra[guest.SUBSCRIBER_XRAY] = assets_bytes['bin']
            if identity and role in ('R1', 'R2', 'B'):
                extra[guest.SETUP_SOURCE] = exercise[guest.SETUP_SOURCE]
                if role == 'R1' and guest.WIZARD_SOURCE in exercise:
                    extra[guest.WIZARD_SOURCE] = exercise[guest.WIZARD_SOURCE]
            if role == 'R1' and relay is not None:
                extra['relay_debs'] = relay
            if guest.slot(role) == 'xray-bridge' and not (identity and role == 'B'):
                extra['bridge_main'] = bridge_main
            unit = ({guest.MANAGED_R2_UNIT: managed_r2_unit(stock['xray'])} if managed and role == 'R2' else
                    {'unit': stock[guest.slot(role)]})
            seeds[role] = put_seed(work/(role+'.seed'), worker, role,
                                   {**role_assets, **unit, 'host_key': host_keys[role][0],
                                    'authorized': client_public+b'\n', **extra,
                                    **({'client': client, 'known_hosts': known} if role == 'P' else {})}, tracked)
    return seeds
