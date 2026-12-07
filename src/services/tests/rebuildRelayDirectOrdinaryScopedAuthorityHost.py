"""Exercise the stock authority projection with an actual held directory flock."""
import copy
import fcntl
import os
from pathlib import Path
import runpy
import tempfile
from typing import Any
import unittest


class Authority(unittest.TestCase):
    def test_settled_main_change_and_independent_drift(self):
        source = Path(__file__).resolve().parents[1] / 'rebuildRelayDirectHost.py'
        host = runpy.run_path(str(source))['observe_ordinary_scoped_authority'].__globals__
        request = dict(action=host['SCOPED_AUTHORITY_READ'], machineId='a' * 32, backupId='b' * 32,
                       nodeId='c' * 24, network=dict(clientCidr='10.12.34.0/24', tproxyPort=12345,
                                                      fwmark=100, routeTable=100))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            system, vault = root / 'system', root / 'vault'
            owner = vault / request['backupId']
            system.mkdir()
            owner.mkdir(parents=True)
            path = owner / 'manifest.json'
            main = root / 'main'
            bridge = root / 'bridge'
            main.write_bytes(b'MAIN-1')
            bridge.write_bytes(b'BRIDGE')
            def generation(file):
                return host['remove_generation'](file)
            backup: dict[str, Any] = dict(after={'nft': {'data': 'owned'}}, runtime=dict(boot='boot',
                invocations=['old', 'xl', 'ike', 'net'], pids=['10', '20', '30', '0']), currentApply=dict(
                nodeId=request['nodeId'], files={'main': generation(main), 'bridge': generation(bridge)},
                bridgeActive=False, bridgeUnit=None, tcp='old tcp'))
            policy = {'nft': 'live table', 'rule': True, 'route': True}
            runtime = backup['runtime']
            X, XL, IKE, NET, B = (host[k] for k in ('X', 'XL', 'IKE', 'NET_UNIT', 'B'))
            units = {name: {'FragmentPath': 'fragment-' + name} for name in (X, XL, IKE, NET)}
            units[X].update(dict.fromkeys(('DropInPaths', 'User', 'Group', 'UnitFileState', 'Type',
                                'ControlGroup', 'KillMode', 'PrivateNetwork'), ''))
            def publish_manifest():
                temp = path.with_suffix('.next')
                temp.write_bytes(host['encode'](backup))
                os.replace(temp, path)
            def manifest_read(file, *_):
                return host['entry'](Path(file).read_bytes())
            def installation(_):
                return str(path), manifest_read(path), copy.deepcopy(backup), ''
            def files(value):
                host['need'](value['currentApply']['files'] == {'main': generation(main), 'bridge': generation(bridge)},
                             'ROLLBACK_DRIFT')
                return {'net': 'physical net unit'}
            def sample(_, __):
                pid = runtime['pids'][0]
                units[X].update(MainPID=pid, InvocationID=runtime['invocations'][0], ExecStart='exec pid=' + pid)
                return (copy.deepcopy(runtime), copy.deepcopy(units), {pid: 11, '20': 21, '30': 31}, b'connections',
                        dict(policy), [('tcp', '*', 12345, [pid]), ('udp', '*', 1701, ['20'])])
            def directory(file, private=False):
                class Open:
                    def __enter__(self):
                        self.fd = os.open(file, os.O_RDONLY | os.O_DIRECTORY)
                        return self.fd
                    def __exit__(self, *_):
                        os.close(self.fd)
                return Open()
            host.update(SYSTEM=str(system), VAULT=str(vault), XRAY=str(main) + '.binary', directory=directory,
                        require_machine=lambda _: None, foreign_no_pending=lambda: None, package_no_pending=lambda: None,
                        removal_owned_dirs=lambda: None, require_network_observers=lambda: None, ppp_device=lambda: True,
                        ppp_registered=lambda: True, owned_installation=installation, reattest_files=files,
                        network_kind=lambda *_: 'pinned', reattest_sample=sample, unit=lambda _: {'bridge': 'idle'},
                        apply_bridge_state=lambda *_: None, sock_rows=lambda: [], apply_tcp_pin=lambda *_: 'bridge only',
                        apply_profile_read=lambda _: (host['entry'](b'pinned'), [1, 2, 3]), read=manifest_read,
                        write=lambda *_: self.fail('observation attempted a write'))
            Path(host['XRAY']).touch()
            observe = lambda: host['observe_ordinary_scoped_authority'](request)
            publish_manifest()
            with directory(system) as fd:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                pin = observe()
                self.assertRegex(pin['authority'], r'^[a-f0-9]{64}$')
                main.write_bytes(b'MAIN-2')
                backup['currentApply']['files']['main'] = generation(main)
                backup['currentApply']['tcp'] = 'new tcp'
                runtime['invocations'][0], runtime['pids'][0] = 'new', '40'
                publish_manifest()
                advanced = observe()
                self.assertEqual(advanced['authority'], pin['authority'])
                self.assertNotEqual(advanced['receipt'], pin['receipt'])
                self.assertNotEqual(advanced['generation'], pin['generation'])
                policy['nft'] = 'different live table'
                self.assertNotEqual(observe()['authority'], pin['authority'])
                policy['nft'] = 'live table'
                original = bridge.read_bytes()
                replacement = bridge.with_suffix('.new')
                replacement.write_bytes(original)
                os.replace(replacement, bridge)
                with self.assertRaises(host['Refusal']):
                    observe()


if __name__ == '__main__':
    unittest.main()
