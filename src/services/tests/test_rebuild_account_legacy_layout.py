"""DIRECT wire and Requires→Wants control, with a closed host model."""
import contextlib
import copy
import io
import json
import runpy
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


SOURCE = Path(__file__).resolve().parents[1] / 'rebuildRelayDirectHost.py'


class LegacyAccountLayout(unittest.TestCase):
    def setUp(self):
        self.h = runpy.run_path(str(SOURCE))['main'].__globals__
        h = self.h
        self.network = dict(clientCidr='10.23.45.0/24', tproxyPort=12345, fwmark=77, routeTable=177)
        self.machine, self.token = '1' * 32, '2' * 32
        self.manifest = h['manifest_path'](self.token)
        self.boot = '12345678-1234-1234-1234-123456789abc'
        self.generation = {h['NET']: [1, 2, 3], h['NAMES']['drop']: [1, 3, 4], h['NFT_FILE']: [1, 4, 5]}
        self.files = {h['NAMES']['drop']: h['entry'](b'drop'), h['NFT_FILE']: h['entry'](b'policy')}
        self.effects = []
        self.seed()
        h.update(boot=lambda: self.boot, removal_intent_matches=lambda *_: True,
                 read_manifest=lambda _: (self.manifest, self.files[self.manifest], json.loads(h['raw'](self.files[self.manifest]))),
                 read=lambda path, *_: self.files.get(path), remove_generation=lambda path: self.generation.get(path),
                 preflight=lambda _: dict(ppp=True, unitsLoaded=True, masked=False),
                 directory=lambda *a, **kw: contextlib.nullcontext(9), fcntl=SimpleNamespace(
                     LOCK_EX=1, LOCK_SH=2, LOCK_NB=4, flock=lambda *_: None),
                 os=SimpleNamespace(geteuid=lambda: 0, path=h['os'].path, umask=lambda _: None),
                 require_machine=lambda machine: h['need'](machine == self.machine, 'IDENTITY'), foreign_no_pending=lambda: None,
                 removal_boot=lambda *_: None, no_jobs=lambda *_: None, unit=self.unit,
                 networkd_protection_check=lambda *_: None,
                 ensure_networkd_protection=self.protect_network,
                 removal_units=lambda units, _, __, ___, legacy, record: h['need'](
                     h['network_unit_loaded'](units[h['NET_UNIT']], legacy, record), 'ROLLBACK_DRIFT'),
                 xray_argv=lambda info: info['MainPID'], sock_rows=lambda: [
                     ('udp', '*', 1701, ['31']), ('tcp', '*', 12345, ['30']), ('udp', '*', 12345, ['30'])],
                 verify_apply_handoff=lambda *_a, **_kw: None, checked_installed_policy=lambda *_a, **_kw: None,
                 write=self.write, sc=self.sc)

    def seed(self, legacy=True, *, pinned=False):
        h = self.h
        if pinned:
            self.files[h['NFT_FILE']] = h['entry'](h['managed_nft_bytes'](self.network, self.token))
        pin = h['digest'](h['raw'](self.files[h['NFT_FILE']]))
        opts = dict(backup_id=self.token, nft_sha256=pin) if pinned else {}
        self.files[h['NET']] = h['entry'](h['network_unit'](self.network, False, legacy=legacy, **opts), 0o644)
        self.loaded = self.files[h['NET']]
        after = {key: {**r, 'data': h['digest'](h['raw'](r))} for key, r in (
            ('net', self.loaded), ('drop', self.files[h['NAMES']['drop']]), ('nft', self.files[h['NFT_FILE']]))}
        self.files[self.manifest] = h['entry'](h['encode'](dict(phase='installed', machineId=self.machine,
            backupId=self.token, network=self.network, before=dict(boot=self.boot), after=after,
            runtime=dict(files={key: self.generation[h['NAMES'][key]] for key in after}))))

    def unit(self, name):
        h = self.h
        x, xl, net = h['X'], h['XL'], h['NET_UNIT']
        data = h['raw'](self.loaded).decode()
        legacy = f'Requires={x}\n' in data
        starts = ' '.join(f'{{ path={line.split()[0]} ; argv[]={line} ; ignore_errors=no ; }}' for line in (
            row.removeprefix('ExecStart=') for row in data.splitlines() if row.startswith('ExecStart=')))
        return dict(LoadState='not-found' if name == h['B'] else 'loaded', ActiveState='active',
                    MainPID={x: '30', xl: '31', net: '0'}.get(name, '32'), InvocationID='3'*32, ControlGroup='',
                    NeedDaemonReload='no', PrivateNetwork='no', DropInPaths='', FragmentPath=h['NET'] if name == net else '',
                    UnitFileState='static', Type='oneshot', User='root', Group='root', After=x,
                    ExecStart=starts, ExecStartPre='' if legacy or name != net else
                    f"{{ path=/usr/bin/systemctl ; argv[]={h['NETWORK_START_CHECK']} ; ignore_errors=no ; }}",
                    RequiredBy=xl if name == net else net if name == x and legacy else '',
                    Requires=x if legacy else '', Wants='' if legacy else x, BoundBy='', ConsistsOf='',
                    PropagatesStopTo='', BindsTo='', PartOf='', Conflicts='', ConflictedBy='')

    def write(self, path, before, after):
        self.assertEqual(self.files[path], before)
        self.effects.append(('write', path))
        self.files[path] = after
        if path == self.h['NET']:
            self.generation[path] = [2, 3, 4]

    def sc(self, verb, **_):
        self.assertEqual(verb, 'daemon-reload')
        self.effects.append((verb,))
        self.loaded = self.files[self.h['NET']]

    def protect_network(self, backup):
        self.assertEqual(backup['backupId'], self.token)
        path = self.h['NETWORKD_PATH']
        if path not in self.files:
            self.effects.append(('write', path))
            self.files[path] = self.h['networkd_protection_record'](self.token)

    def call(self, action, account=None, *, raw=None):
        self.h['NETWORK_UPGRADE_ENTERED'] = False  # a fresh receiver for each RPC
        frame = dict(action=action, machineId=self.machine, backupId=self.token, network=self.network)
        if account is not None:
            frame['account'] = account
        wire = raw or json.dumps(frame).encode()
        with patch.object(sys, 'stdin', SimpleNamespace(buffer=io.BytesIO(wire))), \
                contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            status = self.h['main']()
        return status, out.getvalue(), err.getvalue()

    def sample(self):
        return copy.deepcopy((self.files, self.generation, self.loaded, self.effects))

    def test_legacy_account_probe_and_prepare_never_upgrade(self):
        before = self.sample()
        for action in ('check-apply-network', 'prepare-apply-network'):
            self.assertEqual(self.call(action, True), (70, '', 'DIRECT_ACCOUNT_EXIT_LAYOUT_LEGACY\n'))
            self.assertFalse(self.h['NETWORK_UPGRADE_ENTERED'])
            self.assertEqual(self.sample(), before)

    def test_ordinary_prepare_still_upgrades_exact_legacy_layout(self):
        h = self.h
        before = self.sample()
        self.assertEqual(self.call('check-apply-network')[0], 0)
        self.assertEqual(self.sample(), before)
        self.assertEqual(self.call('prepare-apply-network')[0], 0)
        self.assertEqual(self.effects, [('write', h['NETWORKD_PATH']), ('write', self.manifest),
                                        ('write', h['NET']), ('daemon-reload',), ('write', self.manifest)])
        self.assertEqual(h['raw'](self.loaded), h['network_unit'](self.network, False))
        changed = self.sample()
        self.assertEqual(self.call('prepare-apply-network', True)[0], 0)
        self.assertEqual(self.sample(), changed)

    def test_pinned_account_preparation_only_enrolls_networkd_protection(self):
        self.seed(False, pinned=True)
        before = self.sample()
        status, checked, err = self.call('check-apply-network', True)
        self.assertEqual((status, err), (0, ''))
        self.assertEqual(self.sample(), before)
        self.assertEqual(self.call('prepare-apply-network', True), (0, checked, ''))
        path = self.h['NETWORKD_PATH']
        self.assertEqual(self.effects, [('write', path)])
        self.assertEqual(self.files, {**before[0], path: self.h['networkd_protection_record'](self.token)})
        self.assertEqual((self.generation, self.loaded), before[1:3])

    def test_drift_and_unknown_have_no_legacy_frame(self):
        h = self.h
        for fault in ('generation', 'manager', 'observer'):
            with self.subTest(fault=fault):
                with patch.dict(h):
                    self.generation[h['NET']] = [1, 2, 3]
                    self.seed()
                    if fault == 'generation':
                        self.generation[h['NET']] = [1, 2, 4]
                    elif fault == 'manager':
                        self.loaded = h['entry'](h['raw'](self.loaded) + b'ExecStart=/bin/false\n', 0o644)
                    else:
                        h['sock_rows'] = lambda: []
                    before = self.sample()
                    for action in ('check-apply-network', 'prepare-apply-network'):
                        self.assertEqual(self.call(action, True), (70, '', 'DIRECT_ROLLBACK_DRIFT\n'))
                        self.assertEqual(self.sample(), before)

    def test_boolean_is_exact_and_duplicate_marker_refuses_before_prepare(self):
        before = self.sample()
        for marker in (False, 1, 'true'):
            self.assertEqual(self.call('prepare-apply-network', marker), (70, '', 'DIRECT_CANDIDATE_INVALID\n'))
        wire = json.dumps(dict(action='prepare-apply-network', machineId=self.machine,
            backupId=self.token, network=self.network))[:-1] + ',"account":true,"account":false}'
        self.assertEqual(self.call('prepare-apply-network', raw=wire.encode()), (70, '', 'DIRECT_CANDIDATE_INVALID\n'))
        self.assertEqual(self.sample(), before)


if __name__ == '__main__':
    unittest.main()
