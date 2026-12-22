"""No-boot checks for the managed-fork seed's closed role and asset roster."""
import json
from pathlib import Path
import subprocess as sp
import tempfile
import unittest

import launcher as l
import vm
import vm_fork_release as release
import vm_guest as guest
import vm_panel_seed as panel_seed
import vm_prepare as prep


# Same VM sandbox and pinned tool inputs, but never enter vm.inner() or boot.
INTAKE = r'''
import json, os, shlex, stat, subprocess, sys, tarfile, types
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, '/staged/harness')
import launcher as l, vm, vm_fork_release as release, vm_guest as g, vm_prepare as p
work = vm.WORK
harness, host_ns, archive_sha, mounts = (json.loads(arg) for arg in sys.argv[1:])
assert all(vm.l.ns(fields=vm.VM_NS)[k] != v for k,v in host_ns.items())
vm.host_routes()
vm.check_sandbox_mounts('tcg')
assert all(Path(path).is_file() and os.statvfs(path).f_flag & os.ST_RDONLY for path in mounts)
l.verify(Path(p.ARCHIVE), archive_sha)
l.verify(Path(p.XRAY_ZIP), l.INPUTS['xray'][1])
vm.check_harness(harness, True, l.VM_MANAGED_FORK)
ex = p.exercise_sources(harness, l.HERE, l.VM_MANAGED_FORK)
assert set(ex) | {'exercise-vm_fork_controller.py'} == g.MANAGED_SOURCES
ex = p.exercise_inputs(Path(p.ARCHIVE), ex)
relay = work/'relay.tar'
debs = p.relay_debs(relay, {key: p.RELAY_ROOT/key for key in p.RELAY_PINS}, vm.gate)
# Panel ZIP is opaque to seed install; this check does not build/launch the app.
panel = work/'opaque-panel'
panel.write_bytes(b'no-boot fixture, not a panel payload')
bad = work/'wrong-old-elf'
bad.write_bytes(b'not the old version')
with patch.object(l, 'VM_OLD_XRAY_INPUT', bad):
    try:
        p.prepare(work, Path(p.ARCHIVE), Path(p.XRAY_ZIP), {}, vm.gate,
                  panel=panel, relay=relay, exercise=ex, managed=True)
    except l.Hold as err:
        assert str(err) == 'VM_OLD_XRAY_PIN'
    else:
        raise AssertionError('wrong old binary was admitted')
assert not list(work.glob('*.seed'))
tracked = {}
seeds = p.prepare(work, Path(p.ARCHIVE), Path(p.XRAY_ZIP), tracked, vm.gate,
                  panel=panel, relay=relay, exercise=ex, managed=True)
assert len(set(tracked.values())) == len(l.ROLES) == len(seeds)
release_root = g.RELEASE_ROOT.relative_to('/')
subscriber = Path(g.SUBSCRIBER_XRAY_PATH).relative_to('/')
old = '8255dd939c34cf966cc91517b6324dd3c8d0bcf49ffac8beca049a38c46845ed'
stock = 'e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d'
stock_units = p.native.read_candidate_units(Path(p.ARCHIVE))
roster, host_keys = {}, set()
for role, seed in seeds.items():
    disk = seed['disk']
    l.verify(disk, seed['diskSha256'])
    assert stat.S_IMODE(disk.stat().st_mode) == 0o400
    root = work/role
    (root/'run').mkdir(parents=True)
    (root/'etc').mkdir()
    passwd = 'root:x:0:0:root:/root:/bin/bash\noccupied:x:999:999::/nonexistent:/usr/sbin/nologin\n'
    group = 'root:x:0:\noccupied:x:999:\n'
    (root/'etc/passwd').write_text(passwd)
    (root/'etc/group').write_text(group)
    with tarfile.open(disk, 'r|') as media:
        worker = g.member(media, 'worker.py', 65535).read()
        manifest_raw = g.member(media, 'manifest', 65535).read()
        assert shlex.split(seed['boot'])[-4:] == [role, p.sha(worker), p.sha(manifest_raw), str(p.timing.factor())]
        manifest = json.loads(manifest_raw)
        files = manifest['files']
        assert manifest['role'] == role and manifest['mac'] == p.mac(role)
        assert len(worker) <= 65535 and 0 < len(manifest_raw) <= 65535
        installer = types.ModuleType('vm_seed_worker')
        sys.modules[installer.__name__] = installer
        exec(compile(worker, 'vm_seed_worker', 'exec'), installer.__dict__)
        prev = os.umask(0o077)
        try:
            installer.install(media, manifest, worker, root)
        finally:
            os.umask(prev)
    units = root/'etc/systemd/system'
    assert {f.name for f in units.iterdir()} == {seed['slot']+'.service'}
    assert seed['slot'] == ('xray-bridge' if role in ('A','B') else 'xray')
    unit = (units/(seed['slot']+'.service')).read_bytes()
    if role == 'R2':
        assert b'\nUser=xray\nGroup=xray\n' in unit, 'managed R2 must use xray:xray'
        assert b'\nLogsDirectory=' not in unit, 'stock Setup must install the LogsDirectory drop-in'
        assert unit == stock_units['xray'].replace(b'User=nobody\n', b'User=xray\nGroup=xray\n').replace(b'LogsDirectory=xray\n', b'')
        assert 'managed_r2_unit' in files and 'unit' not in files
        assert not (root/'var/log/xray').exists(), 'stock systemd must create the directory'
        user, = [line.split(':') for line in (root/'etc/passwd').read_text().splitlines() if line.startswith('xray:')]
        named_group, = [line.split(':') for line in (root/'etc/group').read_text().splitlines() if line.startswith('xray:')]
        assert int(user[2]) > 0 and int(user[3]) > 0 and '999' not in user[2:4]
        assert user[3] == named_group[2] and user[-2:] == ['/nonexistent','/usr/sbin/nologin']
    else:
        assert unit == stock_units[seed['slot']] and 'managed_r2_unit' not in files
        assert (root/'etc/passwd').read_text() == passwd and (root/'etc/group').read_text() == group
    assert (root/'usr/local/etc/xray/config.json').exists() == (role in ('A','B'))
    assert (g.MANAGED_SOURCE in files) == (role == 'P')
    assert (root/release_root).exists() == (role == 'P') == (root/subscriber).exists()
    assert (root/g.AGENT_KIT_ROOT.relative_to('/')).exists() == (role == 'P')
    installed_bin = root/'usr/local/bin/xray'
    assert l.digest(installed_bin) == (old if role in ('P','R2') else stock)
    assert stat.S_IMODE(installed_bin.stat().st_mode) == 0o755
    def version(path):
        banner = subprocess.check_output([path, 'version'], env=l.ENV, timeout=4)
        return banner.splitlines()[0].split()[1].decode('ascii')
    assert version(installed_bin) == ('26.3.27' if role in ('P','R2') else '26.11.9')
    assert (root/g.RELAY_DEBS.relative_to('/')).exists() == (role == 'R1')
    if role == 'R1':
        l.verify(root/g.RELAY_DEBS.relative_to('/'), debs['archiveSha256'])
    for asset in ('geoip.dat', 'geosite.dat'):
        assert l.digest(root/'usr/local/bin'/asset) == p.native.ASSETS[asset]
    host_keys.add(files['host_key'][1])
    if role == 'P':
        assert stat.S_IMODE((root/subscriber).stat().st_mode) == 0o755
        l.verify(root/subscriber, stock)
        assert version(root/subscriber) == '26.11.9'
        assert set(name for name in files if name.startswith(g.SOURCE_PREFIX)) == g.MANAGED_SOURCES
        assert stat.S_IMODE((root/release_root).stat().st_mode) == 0o711
        assert set(f.name for f in (root/release_root).iterdir()) == {Path(n).name for n in release.SEED_MODES}
        for name, mode in release.SEED_MODES.items():
            path = root/release_root/Path(name).name
            assert stat.S_IMODE(path.stat().st_mode) == mode
            l.verify(path, files[name][1])
        for name in g.AGENT_KIT_FILES.values():
            page = root/g.AGENT_KIT_ROOT.relative_to('/')/name
            assert stat.S_IMODE(page.stat().st_mode) == 0o444
            l.verify(page, l.digest(p.AGENT_ROOT/name))
        l.verify(root/g.LAC_DEBS.relative_to('/'), debs['archiveSha256'])
        with release.serve(root/release_root) as env:
            assert env['NODE_EXTRA_CA_CERTS'] == str(root/release_root/'ca.pem')
            assert env['HTTPS_PROXY'] == 'http://127.0.0.1:18444'
    roster[role] = [seed['slot'], len(worker), len(files)]
assert len(host_keys) == len(l.ROLES)
print(json.dumps(roster))
'''


class ManagedSeedTests(unittest.TestCase):
    def test_managed_r2_member_is_exclusive_to_that_role_and_cannot_shadow_unit(self):
        key = guest.MANAGED_R2_UNIT
        r2 = set(guest.destinations('R2'))
        self.assertEqual(guest.seed_destinations('R2', r2)['unit'], ('/etc/systemd/system/xray.service',0o644))
        for role in l.ROLES:
            ordinary = set(guest.destinations(role))
            for files in (ordinary | {key}, (ordinary - {'unit'}) | {key,'foreign'}):
                with self.subTest(role=role), self.assertRaisesRegex(RuntimeError, 'SEED_MANAGED_R2_ROSTER'):
                    guest.seed_destinations(role, files)
            if role != 'R2':
                with self.subTest(role=role), self.assertRaisesRegex(RuntimeError, 'SEED_MANAGED_R2_ROSTER'):
                    guest.seed_destinations(role, (ordinary - {'unit'}) | {key})

    def test_marker_cannot_fall_back_to_the_hot_seed(self):
        files = {'panel_worker', 'panel_payload', 'exercise-vm_fork_entry.py', 'exercise-vm_fork_managed.py'}
        with self.assertRaisesRegex(RuntimeError, 'SEED_MANAGED_ROSTER'):
            guest.seed_destinations('P', files)

    def test_marker_and_full_roster_are_p_only_and_mode_bound(self):
        files = {'panel_worker', 'panel_payload', 'lac_debs', guest.SUBSCRIBER_XRAY,
                 *guest.MANAGED_SOURCES, *guest.AGENT_KIT_FILES, *release.SEED_MODES}
        self.assertTrue(files <= guest.seed_destinations('P', dict.fromkeys(files)).keys())
        for role in set(l.ROLES)-{'P'}:
            with self.assertRaisesRegex(RuntimeError, 'SEED_MANAGED_ROSTER|SEED_PANEL_ROLE'):
                guest.seed_destinations(role, dict.fromkeys(files))
        for missing in (guest.MANAGED_SOURCE, 'exercise-vm_fork_snapshot.py', 'release/leaf.key',
                        guest.SUBSCRIBER_XRAY, 'agent_manifest'):
            with self.subTest(missing=missing), self.assertRaisesRegex(RuntimeError, 'SEED_(MANAGED|EXERCISE)_ROSTER'):
                guest.seed_destinations('P', dict.fromkeys(files-{missing}))
        with self.assertRaisesRegex(l.Hold, 'VM_EXERCISE_MODE'):
            l.exercise_modules({l.VM_MANAGED_MODULE: '1'*64}, l.VM_EXERCISE)
        with self.assertRaisesRegex(l.Hold, 'VM_MANAGED_MARKER'):
            prep.prepare(None, None, None, None, lambda: None, managed=True)
        with self.assertRaisesRegex(l.Hold, 'VM_MANAGED_MARKER'):
            prep.prepare(None, None, None, None, lambda: None, exercise={guest.MANAGED_SOURCE: b''})

    def test_real_five_seed_media_and_embedded_intake(self):
        with tempfile.TemporaryDirectory(prefix='testb-managed-seed-') as tmp:
            work = Path(tmp)
            staged, output = work/'harness', work/'vm'
            staged.mkdir()
            output.mkdir()
            (work/'vm-passwd').write_bytes(vm.SANDBOX_PASSWD)
            names = (*l.VM_HARNESS, *l.exercise_modules({}, l.VM_MANAGED_FORK))
            for name in names:
                src = l.HERE/name
                (staged/name).write_bytes(src.read_bytes())
            harness = {name: l.digest(staged/name) for name in names}
            l.save(work/'source.json', {'harness': harness})
            archive = work/'candidate.tar'
            with archive.open('xb') as out:
                sp.run([*l.GIT, 'archive', 'HEAD', 'src/services/configGenerator.js',
                        'src/services/xraySetupRuntime.js', 'src/services/rebuildPathControllerRuntime.py'],
                       stdout=out, env=l.GIT_ENV, check=True, timeout=6)
            l.verify(*l.VM_OLD_XRAY)
            panel_seed.build_managed_release(work, lambda: None)
            extra = l.managed_inputs(work)
            self.assertEqual(set(extra.values()) - {l.VM_OLD_XRAY[0]},
                             {work/panel_seed.MANAGED_RELEASE_PINS, *(
                                 work/panel_seed.MANAGED_RELEASE_DIR/Path(name).name for name in release.SEED_MODES)})
            host_ns = l.ns(fields=vm.VM_NS)
            argv = vm.sandbox_args(work, output, {'exercise': l.VM_MANAGED_FORK, 'vmHostNamespaces': host_ns, 'boot': l.boot()},
                                   {'archiveSha256': l.digest(archive), 'harness': harness}, accel='tcg')
            # Test-only mount for running the real account allocator on the
            # extracted R2 scratch root. The launcher/guest binds are unchanged.
            sysusers = '/usr/bin/systemd-sysusers'
            result = sp.run([*argv[:argv.index('--')],
                             '--ro-bind', sysusers, sysusers,
                             '--', vm.PY, '-Bs', '-c', INTAKE,
                             *(json.dumps(obj) for obj in (harness, host_ns, l.digest(archive), list(extra)))],
                            capture_output=True, text=True, timeout=45, env=l.ENV)
            self.assertEqual(result.returncode, 0, result.stderr)
            rows = json.loads(result.stdout)
            self.assertEqual(set(rows), set(l.ROLES))
            self.assertEqual({row[1] for row in rows.values()}, {len(prep.worker_payload())})


if __name__ == '__main__':
    unittest.main()
