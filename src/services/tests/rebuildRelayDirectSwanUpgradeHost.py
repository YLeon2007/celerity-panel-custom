"""Offline Debian conffile upgrade through DIRECT host stdin entrypoints."""
import base64
import copy
import gzip
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
from types import SimpleNamespace
import unittest

REPO = Path(__file__).resolve().parents[3]
ARCHIVE = json.loads(gzip.decompress((REPO / 'tests/fixtures/rebuild-relay-swan-conffiles.json.gz').read_bytes()))
BASE = ('libstrongswan', 'strongswan-charon', 'strongswan-libcharon', 'strongswan-starter')
ADDONS = ('libcharon-extra-plugins', 'charon-systemd', 'strongswan-swanctl')
CHARON = '/etc/strongswan.d/charon.conf'
PACKAGE = 'strongswan-charon'
QUERY = ('/usr/bin/dpkg-query', '-W', r'-f=${Package}\t${Status}\t${Version}\n${Conffiles}', PACKAGE)
U7_BASE = 'ddc103e3bab4b312ab390428dd64ec6606ea6793d715d536d2fa2c0025e5d77e'
U7_FULL = '96e6ee8439e324f56cb9e1cc3eb10871c3ef32d0b653b3aa407ed5ce3af7866b'
QUERY_ACTIVE = None


def allow_private_dpkg_query(executable, argv, cwd, env):
    return (QUERY_ACTIVE is not None and executable == QUERY[0]
            and tuple(argv) == (QUERY[0], QUERY_ACTIVE, *QUERY[1:]) and cwd == '/'
            and env == {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})


fixture = runpy.run_path(str(Path(__file__).with_name('rebuildRelayDirectReattestHost.py')),
                        init_globals={'allow_private_dpkg_query': allow_private_dpkg_query})


def files(version, addons):
    packages = ARCHIVE['versions'][version]['packages']
    return {path: row for name in (*BASE, *addons) for path, row in packages[name]['conffiles'].items()
            if path in ('/etc/strongswan.conf', '/etc/ipsec.conf') or path.startswith('/etc/strongswan.d/')}


def data(row):
    contents = base64.b64decode(ARCHIVE['blobs'][row['sha256']], validate=True)
    assert hashlib.sha256(contents).hexdigest() == row['sha256']
    assert hashlib.md5(contents, usedforsecurity=False).hexdigest() == row['md5']
    assert (row['uid'], row['gid'], row['mode']) == (0, 0, 0o644)
    return contents


def charon_row(status):
    return next(line for line in status.splitlines() if line.startswith(f' {CHARON} '))


class SwanUpgrade(fixture['RuntimeReattest']):
    def setUp(self):
        super().setUp()
        self.admindir = self.root / 'dpkg'
        self.admindir.mkdir()
        self.queries = []
        h = self.h
        native = h['command']
        native_run = h['subprocess'].run

        def run(argv, **kw):
            global QUERY_ACTIVE
            self.assertEqual(argv, QUERY)
            self.assertIsNone(QUERY_ACTIVE)
            QUERY_ACTIVE = f'--admindir={self.admindir}'
            try:
                reply = native_run((argv[0], QUERY_ACTIVE, *argv[1:]), **kw)
            finally:
                QUERY_ACTIVE = None
            self.queries.append(reply)
            return reply

        def command(*argv, **kw):
            if argv[0] == QUERY[0]:
                return self.native_command(*argv, **kw)
            if argv == ('/usr/sbin/ip', '-j', '-N', '-6', 'rule', 'show'):
                return b'[]'
            if argv == ('/usr/bin/systemctl', '--no-pager', 'show-environment'):
                return b'LANG=C\n'
            if argv == ('/usr/sbin/ip', 'xfrm', 'policy', 'list'):
                return b''
            return native(*argv, **kw)

        h.update(command=command, subprocess=SimpleNamespace(**{**vars(subprocess), 'run': run}))

    def package_status(self, version, mutate=lambda text: text):
        package = ARCHIVE['versions'][version]['packages'][PACKAGE]
        # Model installed state from the package's real conffile paths and
        # payload hashes. The native dpkg reader supplies command output.
        rows = ''.join(f' {path} {row["md5"]}\n' for path, row in package['conffiles'].items())
        status = (f'Package: {PACKAGE}\nStatus: install ok installed\nArchitecture: amd64\n'
                  f'Version: {package["version"]}\nMaintainer: Test fixture <fixture@example.invalid>\n'
                  f'Description: Offline fixture\nConffiles:\n{rows}\n')
        (self.admindir / 'status').write_text(mutate(status), encoding='ascii')

    def assert_query(self, version):
        self.assertTrue(self.queries, 'DIRECT must query the installed package')
        package = ARCHIVE['versions'][version]['packages'][PACKAGE]
        expected = (f'{PACKAGE}\tinstall ok installed\t{package["version"]}\n' +
                    '\n'.join(f' {path} {row["md5"]}' for path, row in package['conffiles'].items())).encode()
        for query in self.queries:
            self.assertEqual((query.returncode, query.stdout, query.stderr), (0, expected, b''))

    def seed_u7(self, addons=(), *, historical_net=False):
        h = self.h
        self.addons = addons
        self.stage_pinned_network(historical=historical_net)
        for path, row in files('u7', addons).items():
            if path != '/etc/ipsec.conf':
                self.put(path, data(row), row['mode'])
        self.package_status('u7')
        before = self.manifest['before']
        before['swanInputs'] = h['swan_inputs'](False, 'PREREQUISITE')
        self.assertEqual(before['swanInputs'], U7_FULL if addons else U7_BASE)
        self.assertEqual(self.queries, [])
        before['globalFiles'][h['SWAN_CONF']] = h['read'](h['SWAN_CONF'])
        before['files'] = {**dict.fromkeys((*h['NAMES'], 'swan')), 'chap': before['files']['chap']}
        before['files']['starter'] = h['entry'](data(files('u7', addons)['/etc/ipsec.conf']), 0o644)
        self.put(h['SWAN_PROFILE'], h['SWAN_SETTINGS'], 0o644)
        managed = h['read'](h['SWAN_PROFILE'])
        generation = h['remove_generation'](h['SWAN_PROFILE'])
        self.manifest['after']['swan'] = h['file_pin'](managed, generation)[0]
        self.manifest['runtime']['files']['swan'] = self.manifest['swanGeneration'] = generation
        before['units'][h['XL']].update(SubState='dead', MainPID='0', InvocationID='', Requires='', After='')
        before['units'][h['IKE']]['RequiredBy'] = ''
        before['units'][h['NET_UNIT']].update(LoadState='not-found', FragmentPath='', UnitFileState='',
                                             ActiveState='inactive', SubState='dead', InvocationID='',
                                             Wants='', After='', RequiredBy='')
        self.units[h['XL']]['ControlGroup'] = h['SESSION_GROUP']
        self.physical('/etc/ppp/ip-pre-up.d').mkdir()
        helper = b'modeled stock PPP helper\n'
        for path in h['SESSION_GLOBAL']:
            self.put(path, helper, 0o644)
        h['SESSION_GLOBAL'] = dict.fromkeys(h['SESSION_GLOBAL'], h['digest'](helper))
        before['globalFiles']['/etc/ppp/options'] = h['read']('/etc/ppp/options')
        self.save_manifest()

    def upgrade(self, version):
        # The authenticated full trees differ at exactly one guarded path.
        old, new = (files(v, self.addons) for v in ('u7', version))
        self.assertEqual(set(old), set(new))
        self.assertEqual({key for key in old if old[key] != new[key]}, {CHARON})
        self.assertEqual(len(old), 52 if self.addons else 26)  # includes starter ipsec.conf
        self.put(CHARON, data(new[CHARON]), new[CHARON]['mode'])
        self.package_status(version)

    def reply(self, action, *, node=True, **params):
        request = self.request
        if not node:
            self.request = {k: v for k, v in request.items() if k != 'nodeId'}
        try:
            rc, out, err = self.call(action, **params)
        finally:
            self.request = request
        self.assertEqual((rc, err), (0, ''), (action, out, err))
        return json.loads(out)

    def test_accept_u8_base_receipt(self):
        self.seed_u7()
        self.upgrade('u8')
        self.assertEqual(self.reply('reattest-runtime'), {'ok': True, 'backupId': self.token})
        self.assert_query('u8')
        updated = self.h['read_manifest'](self.token)[2]
        self.assertEqual(updated['before'], self.manifest['before'])
        self.assertEqual(updated['after'], self.manifest['after'])
        self.assertEqual(updated['runtime']['boot'], self.boot)

    def test_repair_historical_pinned_rule_with_u9_and_settled_epoch(self):
        self.seed_u7(ADDONS, historical_net=True)
        self.upgrade('u9')
        self.reply('reattest-runtime')
        before = self.image()
        rule = self.rules.pop(1)
        self.queries.clear()
        status, reply, err = self.repair_rule()
        self.assertEqual((status, err), (0, ''))
        self.assertEqual(json.loads(reply), {'ok': True, 'backupId': self.token, 'repaired': True})
        self.assertEqual(self.rules[1], rule)
        self.assertEqual(len(self.rule_writes), 1)
        self.assertEqual(self.image_after_protection(), before)
        self.assert_query('u9')
        self.assertTrue(self.reply('check-apply-network', node=False)['ok'])

    def test_accept_u9_full_receipt_through_preview_apply_and_remove(self):
        self.seed_u7(ADDONS)
        self.upgrade('u9')
        h = self.h
        original = self.image()
        self.assertEqual(self.reply('reattest-runtime'), {'ok': True, 'backupId': self.token})
        updated = h['read_manifest'](self.token)[2]
        expected = copy.deepcopy(self.manifest)
        expected['runtime'].update(boot=self.boot, invocations=[self.units[n]['InvocationID'] for n in self.watch],
                                   pids=[self.units[n]['MainPID'] for n in self.watch])
        self.assertEqual(updated, expected)
        original.pop(self.manifest_path[1:])
        after = self.image()
        after.pop(self.manifest_path[1:])
        self.assertEqual(after, original)
        before_preview = self.image()
        self.assertTrue(self.reply('check-apply-network', node=False)['ok'])
        self.assertEqual(self.image(), before_preview)
        users = [dict(login='synthetic', password='fixture-only', ipAddress='10.60.0.4', enabled=True)]
        self.assertTrue(self.reply('sync-chap', currentUsers=[], desiredUsers=users)['ok'])
        params, port = self.apply_fixture()
        self.request.pop('nodeId', None)
        proof = self.reply('publish-apply-profiles', **params)['proof']
        self.model_apply_main_restart(port)
        self.assertTrue(self.reply('restart-apply-network', proof=proof)['ok'])
        self.assertTrue(self.reply('finalize-apply-profiles', proof=proof)['ok'])
        self.request['nodeId'] = self.node
        self.finish_remove(users)
        self.assert_query('u9')

    def finish_remove(self, users):
        h = self.h
        self.put(h['XRAY'], b'modeled executable', 0o755)
        self.model_idle_ppp_census()
        before = self.image()
        counts = self.reply('session-count', currentUsers=users)
        self.assertEqual((counts['activeSessions'], counts['activeIpsec']), (0, 0))
        census = counts['census']
        self.assertRegex(census, r'^[a-f0-9]{64}$')
        baseline = self.reply('prepare-remove', currentUsers=users)['baseline']
        self.assertEqual(self.image(), before)
        self.model_removal_effects()
        reply = self.reply('remove', baseline=baseline, currentUsers=users, expectedCensus=census)
        self.assertTrue(reply['removed'])
        self.assertFalse(self.physical(h['SWAN_PROFILE']).exists())
        self.assertEqual(h['raw'](h['read'](h['NAMES']['starter'])), data(files('u9', self.addons)['/etc/ipsec.conf']))
        self.assertEqual(h['swan_inputs'](False, 'ROLLBACK_DRIFT'), U7_FULL)
        self.assertEqual(before[self.manifest_path[1:]], self.image()[self.manifest_path[1:]])
        for path, row in files('u9', self.addons).items():
            self.assertEqual(self.physical(path).read_bytes(), data(row), path)
        self.assertEqual(self.effects, [('stop', h[k]) for k in ('XL', 'IKE', 'NET_UNIT')]
                         + [('daemon-reload',), ('restart', h['X']), ('rule',), ('route',), ('nft',)])

    def model_removal_effects(self):
        h = self.h
        x, xl, ike, net = self.watch
        self.effects = []
        original_command = h['command']
        original_x = self.units[x]['MainPID']

        def sc(*argv, **kw):
            if argv == ('list-jobs', '--no-legend', '--plain'):
                return b''
            self.effects.append(argv)
            if len(argv) == 2 and argv[0] == 'stop' and argv[1] in (xl, ike, net):
                name = argv[1]
                self.rows = [row for row in self.rows if row[-1][0] not in self.units[name].get('ModelCgroup', [])]
                self.units[name].update(ActiveState='inactive', SubState='dead', MainPID='0')
            elif argv == ('daemon-reload',):
                for name in (xl, ike, net):
                    self.units[name].update(self.manifest['before']['units'][name])
            elif argv == ('restart', x):
                self.units[x].update(MainPID='51', InvocationID='9' * 32)
                self.rows = [(p, a, port, ['51'] if owners == [original_x] else owners)
                             for p, a, port, owners in self.rows if port not in self.reserved]
            else:
                self.fail(f'unexpected removal systemctl operation {argv}')

        def command(*argv, **kw):
            if argv[:4] == ('/usr/sbin/ip', '-4', 'rule', 'del'):
                self.effects.append(('rule',))
                self.rules = [rule for rule in self.rules if rule['priority'] != h['PRIORITY']]
            elif argv[:4] == ('/usr/sbin/ip', '-4', 'route', 'del'):
                self.effects.append(('route',))
                self.routes = []
            elif argv == ('/usr/sbin/nft', 'delete', 'table', 'inet', h['TABLE']):
                self.effects.append(('nft',))
                self.nft = self.nft[:1]
            else:
                return original_command(*argv, **kw)

        self.reserved = {i['port'] for i in json.loads(self.physical(h['MAIN']).read_bytes())['inbounds']
                         if i['tag'] == h['FOLLOW_RELAY_SOCKS'] or i['tag'].startswith('relay-l2tp-')}
        h.update(command=command, sc=sc)

    def check_package_refusal(self, edit, expected):
        self.seed_u7()
        self.upgrade('u9')
        self.package_status('u9', edit)
        self.assert_foreign()
        self.assertTrue(self.queries, 'the refusal must follow a native package query')
        for result in self.queries:
            self.assertIn(expected, result.stdout + result.stderr)

    def test_refuse_obsolete_conffile(self):
        self.check_package_refusal(lambda s: s.replace(charon_row(s), charon_row(s) + ' obsolete'), b' obsolete')

    def test_refuse_duplicate_conffile(self):
        self.check_package_refusal(lambda s: s.replace(charon_row(s), charon_row(s) + '\n' + charon_row(s)),
                                   f' {CHARON} '.encode())
        self.assertEqual(self.queries[0].stdout.count(f' {CHARON} '.encode()), 2)

    def test_refuse_other_package_owns_conffile(self):
        self.check_package_refusal(lambda s: s.replace(f'Package: {PACKAGE}', 'Package: charon-systemd'), b'no packages found')
        self.assertNotEqual(self.queries[0].returncode, 0)

    def test_refuse_non_installed_status(self):
        self.check_package_refusal(lambda s: s.replace('install ok installed', 'install ok unpacked'), b'install ok unpacked')

    def test_refuse_unreviewed_version(self):
        self.check_package_refusal(lambda s: s.replace('deb13u9', 'deb13u10'), b'6.0.1-6+deb13u10')

    def test_refuse_wrong_md5_claim(self):
        self.check_package_refusal(lambda s: s.replace(charon_row(s), f' {CHARON} ' + '0' * 32), b'0' * 32)

    def test_refuse_conffile_missing_from_package(self):
        self.check_package_refusal(lambda s: ''.join(line for line in s.splitlines(keepends=True)
                                                      if not line.startswith(f' {CHARON} ')), b'install ok installed')
        self.assertNotIn(CHARON.encode(), self.queries[0].stdout)

    def check_file_refusal(self, mutate, *, different_stock_set=False):
        self.seed_u7(ADDONS)
        self.upgrade('u9')
        self.reply('reattest-runtime')
        h = self.h
        self.assertEqual(h['swan_inputs'](True, 'ROLLBACK_DRIFT'), U7_FULL)
        mutate()
        if different_stock_set:
            self.assertNotEqual(h['swan_inputs'](True, 'ROLLBACK_DRIFT'), U7_FULL)
        else:
            with self.assertRaisesRegex(h['Refusal'], '^ROLLBACK_DRIFT$'):
                h['swan_inputs'](True, 'ROLLBACK_DRIFT')
        self.assert_foreign()
        image = self.image()
        self.assertEqual(self.call('prepare-remove', currentUsers=[]), (70, '', 'DIRECT_ROLLBACK_DRIFT\n'))
        self.assertEqual(self.image(), image)

    def test_refuse_admin_edit(self):
        charon = self.physical(CHARON)
        self.check_file_refusal(lambda: charon.write_bytes(charon.read_bytes() + b'\n# local administrator edit\n'))

    def test_refuse_non_stock_mode(self):
        self.check_file_refusal(lambda: self.physical(CHARON).chmod(0o600))

    def set_charon_owner(self, uid, gid):
        with self.physical(CHARON).open('rb') as stream:
            self.h['os'].fchown(stream.fileno(), uid, gid)

    def test_refuse_non_root_file_owner(self):
        self.check_file_refusal(lambda: self.set_charon_owner(65534, 0))

    def test_refuse_non_root_file_group(self):
        self.check_file_refusal(lambda: self.set_charon_owner(0, 65534))

    def test_refuse_missing_plugin(self):
        self.check_file_refusal(lambda: self.physical('/etc/strongswan.d/charon/openssl.conf').unlink())

    def test_refuse_extra_conffile(self):
        self.check_file_refusal(lambda: self.put('/etc/strongswan.d/foreign.conf', b'# local\n', 0o644))

    def test_refuse_complete_addon_set_changed_since_receipt(self):
        def drop_swanctl():
            for path in files('u9', ADDONS).keys() - files('u9', ADDONS[:-1]).keys():
                self.physical(path).unlink()
        self.check_file_refusal(drop_swanctl, different_stock_set=True)


if __name__ == '__main__':
    # Load just the new cases, sharing the existing harness implementation.
    cases = [SwanUpgrade(name) for name in SwanUpgrade.__dict__ if name.startswith('test_')]
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(cases))
    raise SystemExit(not result.wasSuccessful())
