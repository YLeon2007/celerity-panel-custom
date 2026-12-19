"""Real seed archive/keys and stock client configuration; no boot or product service."""
import ast
from hashlib import sha256
import json
from pathlib import Path
import shlex
import stat
import subprocess as sp
import tarfile
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import launcher as l
import native
import vm
import vm_fork_ppp as ppp
import vm_guest as g
import vm_prepare as prep
from vm_fabric import mac

DONOR = Path('/home/leon/c3-1661-pinned-link-testb/stock-vms.py')
DONOR_SHA = 'c90dff96c30f692d6aa939569071ff7092642b9bbaeecc7d80a8a58a28646a7d'


class VMSeedTests(unittest.TestCase):
    def test_vm_boot_cohort_keeps_original_base_pin(self):
        self.assertEqual(vm.BASE.parent, vm.FILES['/input/vmlinuz'].parent)
        self.assertEqual(vm.BASE.parent, vm.FILES['/input/initrd.img'].parent)
        self.assertEqual(vm.PINS['/input/base.qcow2'], ('sha512',
            'e53a93ef33f828ceed0e7278c2cc2753bdc7d5098fbfae15bd64b6d878db350ea3744247763a1c8ecb6b4019a0f623c38caf6038ad6f9c357fb4e01493ddf1a3'))

    @unittest.skipUnless(DONOR.is_file(), 'pinned stock SSH donor absent')
    def test_native_ssh_argv_matches_pinned_stock_on_exact_role_addresses(self):
        l.verify(DONOR, DONOR_SHA)
        donor_src = DONOR.read_text()
        definition, = (node for node in ast.parse(donor_src).body if isinstance(node, ast.FunctionDef) and node.name == 'ssh_argv')
        ns: dict = {'Path': Path, 'HOSTS': l.ROLES, '_require': l.need, 'GUEST_USER': 'root'}
        text = ast.get_source_segment(donor_src, definition)
        assert text is not None
        exec(compile(text, '<pinned donor ssh_argv>', 'exec'), ns)
        for role, address in l.ROLES.items():
            argv = g.ssh_argv(role)
            self.assertEqual(argv, ns['ssh_argv'](g.RUN/'client', g.RUN/'known_hosts', address))
            out = sp.check_output([argv[0], '-G', *argv[1:]], env=l.ENV, stderr=sp.PIPE, text=True, timeout=3)
            config = dict(row.split(' ', 1) for row in out.splitlines())
            for name, value in {'hostname': address, 'stricthostkeychecking': 'true', 'hostkeyalgorithms': 'ssh-ed25519',
                                'controlmaster': 'false', 'proxyusefdpass': 'no', 'user': 'root',
                                'userknownhostsfile': str(g.RUN/'known_hosts')}.items():
                self.assertEqual(config[name], value)
            self.assertNotIn('proxycommand', config)
        with self.assertRaisesRegex(RuntimeError, 'SSH_ROLE'):
            g.ssh_argv('127.0.0.1')

    @unittest.skipUnless(l.INPUTS['xray'][0].is_file(), 'pinned Xray archive absent')
    def test_real_five_seed_media_and_guest_installer(self):
        zip_path, pin = l.INPUTS['xray']
        l.verify(zip_path, pin)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            archive = work/'candidate.tar'
            with archive.open('wb') as f:
                sp.run([*l.GIT, 'archive', 'HEAD'], stdout=f,
                       env=l.GIT_ENV, check=True, timeout=6)
            source = native.read_candidate_units(archive)
            staged, out = work/'harness', work/'vm'
            staged.mkdir()
            out.mkdir()
            (work/'vm-passwd').write_bytes(vm.SANDBOX_PASSWD)
            names = (*l.VM_HARNESS, *l.VM_EXERCISE_MODULES)
            for name in names:
                raw = (l.HERE/name).read_bytes() if name != 'vm_fork_entry.py' else b'def run(session, context):\n    raise RuntimeError("fixture only")\n'
                (staged/name).write_bytes(raw)
            harness = {n: l.digest(staged/n) for n in names}
            outer = l.ns(fields=vm.VM_NS)
            args = vm.sandbox_args(work, out, {'vmHostNamespaces': outer, 'boot': l.boot()},
                                  {'archiveSha256': l.digest(archive), 'harness': harness}, accel='tcg')
            # Run the real builder with the VM's mount and route guards but never
            # enter inner(), whose only purpose is to dispatch QEMU guests.
            script = '''import sys,json
sys.path.insert(0,'/staged/harness')
import vm, vm_prepare as p
assert all(vm.l.ns(fields=vm.VM_NS)[k] != v for k,v in json.loads(sys.argv[1]).items())
vm.host_routes()
vm.check_sandbox_mounts('tcg')
vm.l.verify(vm.Path(p.ARCHIVE),sys.argv[2])
vm.l.verify(vm.Path(p.XRAY_ZIP), vm.PINS[p.XRAY_ZIP][1])
harness=json.loads(sys.argv[3])
vm.check_harness(harness, True)
bad={**harness,'vm_fork_entry.py':'0'*64}
try:
    p.exercise_sources(bad,vm.l.HERE)
except vm.l.Hold as exc:
    assert str(exc)=='VM_EXERCISE_SOURCE_PIN:vm_fork_entry.py'
else:
    raise AssertionError('changed exercise source pin was admitted')
exercise=p.exercise_sources(harness,vm.l.HERE)
tracked={}
payload=vm.WORK/'panel.zip'
plan=vm.panel_seed.build(payload,vm.Path(p.ARCHIVE),
     {name: vm.Path('/panel-input')/name for name in vm.panel_seed.INPUTS}, vm.l.HERE,vm.gate)
relay=vm.WORK/'relay.tar'
relay_plan=p.relay_debs(relay, {name: p.RELAY_ROOT/name for name in p.RELAY_PINS},vm.gate)
data=p.prepare(vm.WORK,vm.Path(p.ARCHIVE),vm.Path(p.XRAY_ZIP),tracked,vm.gate,panel=payload,relay=relay,exercise=exercise)
payload.unlink()
relay.unlink()
for seed in data.values(): seed['disk']=seed['disk'].name
vm.l.save(vm.WORK/'fixture-seeds.json', {'data':data, 'inodes':list(tracked.values()), 'panel':plan, 'relay':relay_plan})
'''
            result = sp.run([*args[:args.index('--')+1], vm.PY, '-Bs', '-c', script, json.dumps(outer), l.digest(archive), json.dumps(harness)],
                            capture_output=True, timeout=60, env=l.ENV)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            receipt = l.load(out/'fixture-seeds.json')
            seeds = receipt['data']
            self.assertEqual(set(seeds), set(l.ROLES))
            self.assertEqual(len(set(map(tuple, receipt['inodes']))), 5)
            self.assertEqual(list(out.glob('seed-keygen-*')), [])
            known, presented = {}, {}
            for role, seed in seeds.items():
                path = out/seed['disk']
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400)
                self.assertEqual(l.digest(path), seed['diskSha256'])
                self.assertEqual(path.stat().st_size % 512, 0)
                self.assertIn('systemd.mask=ssh.socket', vm.guest_cmdline(seed['boot']))
                self.assertNotIn('systemd.mask=ssh.service', vm.guest_cmdline(seed['boot']))
                root = work/('guest-'+role)
                (root/'run').mkdir(parents=True)
                with path.open('rb') as f, tarfile.open(fileobj=f, mode='r|') as t:
                    worker = g.member(t, 'worker.py', 65535).read()
                    raw_manifest = g.member(t, 'manifest', 65535).read()
                    self.assertEqual(shlex.split(seed['boot'])[-4:], [role, prep.sha(worker), prep.sha(raw_manifest), str(prep.timing.factor())])
                    manifest = json.loads(raw_manifest)
                    self.assertEqual((manifest['role'], manifest['mac']), (role, mac(role)))
                    g.install(t, manifest, worker, root)
                private = root/'run/c3-testb'
                for name in ('xray', 'geoip.dat', 'geosite.dat'):
                    filename = root/'usr/local'/('bin' if name == 'xray' else 'share/xray')/name
                    self.assertEqual(l.digest(filename), native.ASSETS[name])
                    self.assertEqual(stat.S_IMODE(filename.parent.stat().st_mode), 0o755)
                    if name != 'xray':
                        link = root/'usr/local/bin'/name
                        self.assertTrue(link.is_symlink())
                        self.assertEqual(link.readlink(), Path('../share/xray')/name)
                        self.assertEqual(link.resolve(), filename)
                self.assertEqual((root/'etc/systemd/system'/f'{g.slot(role)}.service').read_bytes(), source[g.slot(role)])
                main = root/'usr/local/etc/xray/config.json'
                logdir = root/'var/log/xray'
                if role in ('A', 'B'):
                    self.assertEqual(main.read_bytes(), b'{"inbounds":[],"outbounds":[{"tag":"block","protocol":"blackhole"}],"routing":{"rules":[]}}\n')
                    self.assertEqual(stat.S_IMODE(main.stat().st_mode), 0o640)
                    self.assertIn('bridge_main', manifest['files'])
                    self.assertEqual(stat.S_IMODE(logdir.stat().st_mode), 0o755)
                    self.assertEqual(list(logdir.iterdir()), [])
                else:
                    self.assertFalse(main.exists())
                    self.assertNotIn('bridge_main', manifest['files'])
                    self.assertFalse(logdir.exists())
                self.assertEqual(stat.S_IMODE(private.stat().st_mode), 0o700)
                # Ask stock ssh-keygen for the actually installed host key's public half.
                self.assertEqual(stat.S_IMODE((private/'host_key').stat().st_mode), 0o600)
                presented[l.ROLES[role]] = sp.check_output([prep.XKEYGEN, '-y', '-f', private/'host_key'],
                                                           env=l.ENV, timeout=4).decode().split()[:2]
                if role == 'P':
                    known = dict(line.split(' ', 1) for line in (private/'known_hosts').read_text().splitlines())
                    self.assertEqual(l.digest(root/str(g.PANEL_PAYLOAD).lstrip('/')), receipt['panel']['payloadSha256'])
                    self.assertEqual(l.digest(root/str(g.PANEL_WORKER).lstrip('/')), l.digest(staged/'vm_panel.py'))
                    installed = root/str(g.EXERCISE_ROOT).lstrip('/')
                    pinned = set(('launcher.py', 'vm_fabric.py', *l.VM_EXERCISE_MODULES))
                    self.assertEqual({path.name for path in installed.iterdir()}, pinned)
                    for name in pinned:
                        self.assertEqual(l.digest(installed/name), harness[name])
                        self.assertEqual(stat.S_IMODE((installed/name).stat().st_mode), 0o400)
                    self.assertEqual(l.digest(root/str(g.LAC_DEBS).lstrip('/')), receipt['relay']['archiveSha256'])
                else:
                    self.assertFalse((private/'known_hosts').exists() or (private/'client').exists())
                    self.assertNotIn('panel_payload', manifest['files'])
                    self.assertFalse((root/str(g.EXERCISE_ROOT).lstrip('/')).exists())
                    self.assertFalse((root/str(g.LAC_DEBS).lstrip('/')).exists())
                relay = root/str(g.RELAY_DEBS).lstrip('/')
                if role == 'R1':
                    self.assertEqual(l.digest(relay), manifest['files']['relay_debs'][1])
                    self.assertEqual(l.digest(relay), receipt['relay']['archiveSha256'])
                    with tarfile.open(relay, mode='r:') as cohort:
                        observed = {}
                        for item in cohort:
                            self.assertTrue(item.isfile())
                            self.assertEqual(item.mode, 0o400)
                            member = cohort.extractfile(item)
                            assert member is not None
                            with member:
                                observed[item.name] = sha256(member.read()).hexdigest()
                        self.assertEqual(observed, {Path(k).name: v for k,v in prep.RELAY_PINS.items()})
                else:
                    self.assertFalse(relay.exists())
                    self.assertNotIn('relay_debs', manifest['files'])
            self.assertEqual({k: v.split() for k, v in known.items()}, presented)

    def test_relay_deb_roster_and_role_refuse_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            donor = Path('/home/leon/c3-1661-pinned-link-testb/l2tp-packages.json')
            l.verify(donor, '4d7f0b9fe5e082817c60a2c9c895274f1dd24b67df0537f6fefdf0e7cf84e60b')
            self.assertEqual(l.load(donor), {k:v for k,v in prep.RELAY_PINS.items() if not k.startswith('nftables/')})
            self.assertEqual({Path(k).name.split('_', 1)[0] for k in prep.RELAY_PINS if k.startswith('nftables/')},
                             {'nftables', 'libnftables1', 'libjansson4'})
            paths = {k: prep.RELAY_DONOR/k for k in prep.RELAY_PINS}
            old, = [k for k in paths if k.startswith('guest-debs/ppp_')]
            corrupt = root/Path(old).name
            corrupt.write_bytes(paths[old].read_bytes()+b'changed')
            with self.assertRaisesRegex(l.Hold, 'RELAY_DEB_PIN'):
                prep.relay_debs(root/'bundle.tar', {**paths, old: corrupt}, lambda: None)
            self.assertFalse((root/'bundle.tar').exists())
            with self.assertRaisesRegex(l.Hold, 'RELAY_DEB_ROSTER'):
                prep.relay_debs(root/'bundle.tar', {}, lambda: None)
            for role in set(l.ROLES)-{'R1'}:
                with self.assertRaisesRegex(RuntimeError, 'SEED_RELAY_ROLE'):
                    g.destinations(role, relay=True)

    def test_native_systemd_generator_only_queues_exec_seed_service(self):
        with tempfile.TemporaryDirectory() as tmp:
            dirs = [Path(tmp)/name for name in ('normal', 'early', 'late')]
            for d in dirs:
                d.mkdir()
            boot = prep.boot_command('R2', '0'*64, '1'*64)
            sp.run(['/usr/lib/systemd/system-generators/systemd-run-generator', *dirs],
                   env={'SYSTEMD_PROC_CMDLINE': vm.guest_cmdline(boot)}, check=True, timeout=4)
            unit = (dirs[0]/'kernel-command-line.service').read_text()
            line, = [line for line in unit.splitlines() if line.startswith('ExecStart=')]
            argv = shlex.split(line.removeprefix('ExecStart='))
            launcher, end = argv[0], argv.index('--')
            self.assertEqual(launcher, '/usr/bin/systemd-run')
            self.assertEqual(set(argv[1:end]), {'--system','--quiet','--no-block','--unit=c3-testb-seed.service',
                '--service-type=exec','--property=DefaultDependencies=no','--property=SuccessAction=poweroff',
                '--property=FailureAction=poweroff'})
            self.assertEqual(argv[end+1:], shlex.split(boot))
            self.assertFalse(any(row.startswith('SuccessAction=') for row in unit.splitlines()))
            self.assertIn('\nFailureAction=poweroff\n', unit)

    def test_r1_install_gate_keeps_exact_empty_or_nonempty_job_receipt(self):
        boot = '12345678-1234-4234-8234-123456789abc'
        guest = SimpleNamespace(r_boot=boot, r_dmi=boot)
        binding = {'nodeId':'a'*24, 'machineId':'b'*32}
        for empty, size in ((True, 0), (False, 1)):
            with self.subTest(empty=empty):
                proofs, events = [], []
                jobs = {'exit':0, 'stdoutBytes':size, 'stderrBytes':0, 'empty':empty}

                def ssh(_deadline, _cap, *argv, **kw):
                    self.assertEqual(argv[-2], 'root@10.77.57.3')
                    self.assertEqual(kw['data'], b'modeled sources')
                    nonce = shlex.split(argv[-1])[-5]
                    return json.dumps(dict(nonce=nonce, units=dict.fromkeys(g.R1_SNAPSHOT_UNITS),
                        seedService={'Type':'exec','ActiveState':'active','SubState':'running','MainPID':'88','Job':False},
                        pending='generated', ikeNative=True, outcome='accepted', refusals=[],
                        ensureUnitSha256='b'*64, managerJobs=jobs)).encode()

                def retain(pin, raw):
                    self.assertEqual(g.check_evidence(pin, raw), 'r1-unit-snapshot')
                    proofs.append(json.loads(raw))

                def gate():
                    ppp._r1_unit_snapshot(guest, time.monotonic()+30, binding, retain, events.append)

                with patch.object(ppp, '_direct_unit_sources', return_value=b'modeled sources'), patch.object(ppp, '_native', side_effect=ssh):
                    if empty:
                        gate()
                    else:
                        with self.assertRaisesRegex(ppp.Hold, 'FORK_PPP_R1_MANAGER_JOBS'):
                            gate()
                self.assertEqual([p['managerJobs'] for p in proofs], [jobs])
                self.assertEqual([e['kind'] for e in events], ['fork-ppp-r1-units-before-install'])

    def test_native_seed_loader_refuses_wrong_pin_and_writable_media(self):
        # No guest/VM or write-enabled provisioning. Run the exact loader and
        # a marker worker behind a synthetic sysfs/block node in private bwrap.
        worker = b'def main(t,c,w):\n assert t.next().name=="bin" and c["role"]=="R2"; print("SEED LOADER OK")\n'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            node, disk = root/'vdb', root/'R2.seed'
            node.mkdir()
            (node/'serial').write_text('c3-testb-R2\n')
            (node/'ro').write_text('1\n')
            row = prep.put_seed(disk, worker, 'R2', dict.fromkeys(g.destinations('R2'), b'fixture'), {})
            argv = shlex.split(row['boot'])
            sandbox = ['/usr/bin/bwrap', '--unshare-all', '--unshare-user', '--disable-userns', '--clearenv',
                       '--dev', '/dev', '--proc', '/proc', '--ro-bind', '/usr', '/usr', '--symlink', 'usr/lib', '/lib',
                       '--symlink', 'usr/lib64', '/lib64', '--ro-bind', node, '/sys/block/vdb', '--ro-bind', disk, '/dev/vdb', '--']
            good = sp.run([*sandbox, *argv], capture_output=True, timeout=4)
            self.assertEqual((good.returncode, good.stdout), (0, b'SEED LOADER OK\n'), good.stderr)
            bad = sp.run([*sandbox, *argv[:-2], 'f'*64, argv[-1]], capture_output=True, timeout=4)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn(b'seed pin', bad.stderr)
            self.assertEqual(bad.stdout, b'')
            (node/'ro').write_text('0\n')
            bad = sp.run([*sandbox, *argv], capture_output=True, timeout=4)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn(b'seed writable', bad.stderr)
            self.assertEqual(bad.stdout, b'')

    def test_guest_installer_rejects_changed_seed_before_runtime_configuration(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root/'R2.seed'
            prep.put_seed(target, b'worker', 'R2', dict.fromkeys(g.destinations('R2'), b'fixture'), {})
            (root/'run').mkdir()
            with target.open('rb') as f, tarfile.open(fileobj=f, mode='r|') as t:
                worker = g.member(t, 'worker.py', 65535).read()
                cfg = json.loads(g.member(t, 'manifest', 65535).read())
                cfg['files']['geoip'][1] = '0'*64
                with self.assertRaisesRegex(RuntimeError, 'SEED_DIGEST:geoip'):
                    g.install(t, cfg, worker, root)
            self.assertFalse((root/'run/c3-testb/worker.py').exists())

    def test_guest_network_checks_all_tables_and_exact_role_link(self):
        links = [{'ifname': 'lo'}, {'ifname': 'test0', 'address': mac('R1'), 'flags': ['UP'],
                                  'addr_info': [{'family': 'inet', 'local': l.ROLES['R1'], 'prefixlen': 24}]}]
        v4 = [{'dst': '10.77.57.0/24', 'dev': 'test0', 'protocol': 'kernel'},
              {'table': 'local', 'type': 'local', 'dst': l.ROLES['R1'], 'dev': 'test0', 'protocol': 'kernel'}]
        g.network_ok('R1', mac('R1'), links, v4, [])
        for bad in ({'dst': 'default', 'dev': 'test0'}, {**v4[0], 'gateway': l.ROLES['P']}, {**v4[0], 'table': '246'}):
            with self.assertRaisesRegex(RuntimeError, 'GUEST_ROUTES'):
                g.network_ok('R1', mac('R1'), links, [*v4, bad], [])
        with self.assertRaisesRegex(RuntimeError, 'GUEST_ADDRESS'):
            g.network_ok('R2', mac('R2'), links, v4, [])
