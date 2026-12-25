import asyncio
from contextlib import redirect_stdout
from copy import deepcopy
import io
import os
from pathlib import Path
import runpy
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import rebuildPathControllerRuntime as runtime
import rebuildPathControllerHost as host

MACHINE = 'a' * 32
BOOT = '12345678-1234-4321-abcd-123456789abc'
GROUP_ID = 'b' * 24
INVOCATION = 'c' * 32
CONFIG = {'version': 1, 'apiPort': 9010, 'groups': [{
    'groupId': GROUP_ID, 'balancerTag': 'route-balancer', 'returnDelaySec': 3,
    'paths': [{'pathId': 'v6', 'family': 6, 'tag': 'v6-original', 'priority': 0, 'probePort': 30006},
              {'pathId': 'v4', 'family': 4, 'tag': 'original', 'priority': 1, 'probePort': 30004}],
}]}
GROUP = CONFIG['groups'][0]
PANEL_RELEASE = '1.6.79'
COMPAT = runtime.decode((Path(runtime.__file__).parent / 'rebuildPathControllerCompat' / 'releases.json').read_bytes())


def relay_config(family=4):
    return dict(version=1, apiPort=9010, groups=[dict(groupId=GROUP_ID, balancerTag='relay-balancer',
                                                    returnDelaySec=3, paths=[
        dict(pathId='primary', family=family, tag='relay-primary', priority=0, probePort=31000),
        dict(pathId='reserve', family=family, tag='relay-reserve', priority=1, probePort=31001),
    ])])


def grouped_relay_config(family=4):
    config = relay_config(family)
    config['groups'][0]['probeHosts'] = ['geo.fixture.invalid', 'default.fixture.invalid']
    for path in config['groups'][0]['paths']:
        port = path.pop('probePort')
        path['probePorts'] = [port + 2, port]
    return config


class FakeApi:
    target = None
    unavailable = False

    async def info(self, _group):
        if self.unavailable:
            raise runtime.Unavailable()
        return self.target

    async def change(self, _group, target):
        self.target = target


class SelectionTests(unittest.IsolatedAsyncioTestCase):
    def test_grouped_config_uses_both_ordered_ports_and_refuses_mixed_paths(self):
        config = grouped_relay_config(6)
        reversed_paths = deepcopy(config)
        reversed_paths['groups'][0]['paths'].reverse()
        self.assertEqual(runtime.config_for(reversed_paths), config)
        self.assertEqual(runtime.encode(runtime.config_for(CONFIG)), runtime.encode(CONFIG))
        for bad in (dict(probePorts=[31002]), dict(probePorts=[31002, 31002]),
                    dict(probePorts=[31002, 31001]), dict(probePorts=[31002, 9010]),
                    dict(probePorts=[31002, True]), dict(probePorts=[31002, '31000']),
                    dict(probePort=31000), dict(probePorts=[31002, 31000, 31004])):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                changed = deepcopy(config)
                changed['groups'][0]['paths'][0].update(bad)
                runtime.config_for(changed)
        mixed = deepcopy(config)
        primary = mixed['groups'][0]['paths'][0]
        primary['probePort'] = primary.pop('probePorts')[0]
        with self.assertRaises(ValueError):
            runtime.config_for(mixed)
        missing = deepcopy(config)
        del missing['groups'][0]['probeHosts']
        with self.assertRaises(ValueError):
            runtime.config_for(missing)
        for hosts in (None, [], ['geo.fixture.invalid'], ['geo.fixture.invalid'] * 2,
                      ['geo.fixture.invalid', 'https://default.fixture.invalid'],
                      ['geo.fixture.invalid', '127.0.0.1'], ['geo.fixture.invalid\r\n', 'default.fixture.invalid'],
                      ['geo.fixture.invalid.', 'default.fixture.invalid'], ['Geo.fixture.invalid', 'default.fixture.invalid']):
            changed = deepcopy(config)
            changed['groups'][0]['probeHosts'] = hosts
            with self.subTest(hosts=hosts), self.assertRaises(ValueError):
                runtime.config_for(changed)
        legacy_with_hosts = relay_config()
        legacy_with_hosts['groups'][0]['probeHosts'] = config['groups'][0]['probeHosts']
        with self.assertRaises(ValueError):
            runtime.config_for(legacy_with_hosts)
        with self.assertRaises(ValueError):
            runtime.config_for(config, allow_grouped=False)

    async def test_grouped_rounds_require_both_probes_and_one_central_override(self):
        group = grouped_relay_config()['groups'][0]
        api, selector = FakeApi(), runtime.Selection(group)
        api.change = AsyncMock(wraps=api.change)

        async def sample(t, failed):
            started = []
            all_started = asyncio.Event()

            async def check(port, host):
                started.append((port, host))
                if len(started) == 4:
                    all_started.set()
                await all_started.wait()
                return port not in failed

            row = await asyncio.wait_for(runtime.observe(selector, api, check, lambda: t, lambda: f'at-{t}'), 1)
            self.assertCountEqual(started, [(31002, 'geo.fixture.invalid'), (31000, 'default.fixture.invalid'),
                                           (31003, 'geo.fixture.invalid'), (31001, 'default.fixture.invalid')])
            self.assertEqual(row['paths'], [dict(pathId=path['pathId'], family=4,
                                                 ok=not failed.intersection(path['probePorts'])) for path in group['paths']])
            return row['activePathId']

        with redirect_stdout(io.StringIO()) as journal:
            self.assertEqual(await sample(0, set()), 'primary')
            # Each fresh primary sample loses one leg; reserve cannot win with one leg either.
            for i in range(1, runtime.RELAY_FAILURES + 1):
                self.assertNotEqual(await sample(i * 0.625, {31000 if i % 2 else 31002, 31003}), 'reserve')
            self.assertEqual(await sample(5.625, {31002}), 'reserve')
            for i in range(10, 18):
                self.assertEqual(await sample(i * 0.625, {31000 if i % 2 else 31002}), 'reserve')
            self.assertEqual(await sample(11.25, set()), 'reserve')
            self.assertEqual(await sample(11.875, {31002}), 'reserve')
            # A sampling gap cannot be charged to a previous all-pass round.
            self.assertEqual(await sample(12.5, set()), 'reserve')
            for i in range(32, 37):
                self.assertEqual(await sample(i * 0.625, set()), 'reserve')
            self.assertEqual(await sample(23.125, set()), 'primary')
        self.assertEqual([args.args[0]['balancerTag'] for args in api.change.await_args_list], ['relay-balancer'] * 4)
        self.assertEqual([args.args[1] for args in api.change.await_args_list],
                         ['relay-primary', None, 'relay-reserve', 'relay-primary'])
        self.assertEqual([runtime.decode(row)['pathId'] for row in journal.getvalue().splitlines()],
                         ['primary', None, 'reserve', 'primary'])

    async def test_unhealthy_grouped_reserve_does_not_bypass_primary_return_delay(self):
        group = grouped_relay_config()['groups'][0]
        group['returnDelaySec'] = 10
        api, selector = FakeApi(), runtime.Selection(group)
        api.target = 'relay-reserve'

        async def check(port, _host):
            return port != 31001

        with redirect_stdout(io.StringIO()):
            for i in range(16):
                if i == 5:
                    api.target = None  # Xray lost the override during the dwell.
                row = await runtime.observe(selector, api, check, lambda: i * 0.625)
                self.assertEqual(row['activePathId'], 'reserve')
            row = await runtime.observe(selector, api, check, lambda: 10)
            self.assertEqual(row['activePathId'], 'primary')

    async def test_grouped_round_that_expires_during_readback_cannot_switch(self):
        group = grouped_relay_config()['groups'][0]
        api, selector = FakeApi(), runtime.Selection(group)
        api.target = 'relay-reserve'
        api.change = AsyncMock(wraps=api.change)
        check = AsyncMock(return_value=True)
        with redirect_stdout(io.StringIO()):
            for i in range(5):
                await runtime.observe(selector, api, check, lambda: i * 0.625)
            late = iter([3.125, 3.125, 3.125 + runtime.GROUPED_MAX_GAP + 0.01])
            row = await runtime.observe(selector, api, check, lambda: next(late))
            self.assertIsNone(row['observedAt'])
            self.assertEqual(selector.passing_since, {})
            self.assertEqual((await runtime.observe(selector, api, check, lambda: 5))['activePathId'], 'reserve')
        api.change.assert_not_awaited()

    async def test_grouped_loopback_listeners_are_each_probed_and_missing_bindings_break_recovery(self):
        config = grouped_relay_config()
        group = config['groups'][0]
        async def listen():
            async def handle(_reader, writer):
                writer.close()
                await writer.wait_closed()

            server = await asyncio.start_server(handle, '127.0.0.1', 0)
            self.addAsyncCleanup(server.wait_closed)
            self.addCleanup(server.close)  # Close before awaiting, including on assertion failure.
            return server, server.sockets[0].getsockname()[1]

        _, config['apiPort'] = await listen()
        _, pa = await listen()
        primary_b, pb = await listen()
        _, ra = await listen()
        _, rb = await listen()
        group['paths'][0]['probePorts'] = [pa, pb]
        group['paths'][1]['probePorts'] = [ra, rb]
        api, selector = FakeApi(), runtime.Selection(group)
        api.target = 'relay-reserve'

        def bindings():
            return runtime.probe_bindings(config)

        async def sample(t):
            return await runtime.observe(selector, api, AsyncMock(return_value=True),
                                         monotonic=lambda: t, bindings=(bindings(), bindings))

        with redirect_stdout(io.StringIO()):
            self.assertEqual(set(bindings()), {pa, pb, ra, rb})
            self.assertEqual((await sample(0))['activePathId'], 'reserve')
            self.assertEqual(selector.passing_since['primary'], 0)

            primary_b.close()
            await primary_b.wait_closed()
            self.assertEqual(set(bindings()), {pa, ra, rb})
            row = await sample(0.625)
            self.assertEqual(row['activePathId'], 'reserve')
            self.assertFalse(row['paths'][0]['ok'])
            self.assertTrue(row['paths'][1]['ok'])
            self.assertNotIn('primary', selector.passing_since)
            claimed_pass = await runtime.observe(selector, api, AsyncMock(return_value=True), lambda: 1.25,
                                                 bindings=(bindings(), bindings))
            self.assertFalse(claimed_pass['paths'][0]['ok'])
            self.assertNotIn('primary', selector.passing_since)

    def test_relay_failover_requires_eight_consecutive_misses(self):
        selector = runtime.Selection(relay_config()['groups'][0])
        for miss in range(1, 8):
            self.assertEqual(selector.choose('relay-primary', {'primary': False, 'reserve': True}, miss),
                             'relay-primary', f'miss {miss}')
        self.assertEqual(selector.choose('relay-primary', {'primary': False, 'reserve': True}, 8),
                         'relay-reserve')

    def test_family_failover_requires_two_consecutive_misses(self):
        selector = runtime.Selection(GROUP)
        self.assertEqual(selector.choose('v6-original', {'v6': False, 'v4': True}, 1), 'v6-original')
        self.assertEqual(selector.choose('v6-original', {'v6': False, 'v4': True}, 2), 'original')

    def test_two_probes_fit_failover_budget(self):
        self.assertEqual(runtime.FAILURES, 2)
        # Loss just after a successful probe, without API and scheduler latency.
        period = max(runtime.PERIOD, runtime.PROBE_TIMEOUT)
        self.assertLessEqual(runtime.PERIOD + period + runtime.PROBE_TIMEOUT, 1.9)
        self.assertGreaterEqual(runtime.PROBE_TIMEOUT, 0.5)

    async def test_failover_return_delay_restart_and_outage(self):
        api = FakeApi()
        selector = runtime.Selection(GROUP)

        async def sample(t, v6, v4):
            async def check(port):
                return {30006: v6, 30004: v4}[port]
            return await runtime.observe(selector, api, check, lambda: t, lambda: f'at-{t}')

        with redirect_stdout(io.StringIO()) as journal:
            self.assertEqual((await sample(0, True, True))['activeFamily'], 6)
            self.assertEqual((await sample(1, False, True))['activeFamily'], 6)
            self.assertEqual((await sample(2, False, True))['activeFamily'], 4)
            self.assertEqual((await sample(3, True, True))['activeFamily'], 4)
            self.assertEqual((await sample(4, False, True))['activeFamily'], 4)
            self.assertEqual((await sample(5, True, True))['activeFamily'], 4)
            api.target = None  # An independent Xray restart clears overrides.
            self.assertEqual((await sample(6, True, True))['activeFamily'], 4)
            self.assertEqual(api.target, 'original')
            self.assertEqual((await sample(8, True, True))['activeFamily'], 6)
            self.assertEqual((await sample(9, False, False))['activeFamily'], 6)
            lost = await sample(10, False, False)
        self.assertIsNone(lost['activeFamily'])
        self.assertEqual(lost['paths'], [{'family': 6, 'ok': False}, {'family': 4, 'ok': False}])
        self.assertIsNone(api.target)
        rows = [runtime.decode(line) for line in journal.getvalue().splitlines()]
        self.assertEqual([(r['at'], r['pathId']) for r in rows],
                         [('at-0', 'v6'), ('at-2', 'v4'), ('at-8', 'v6'), ('at-10', None)])

    async def test_start_on_reserve_and_api_gap_breaks_hysteresis(self):
        api = FakeApi()
        selector = runtime.Selection(GROUP)
        can_v6 = False

        async def check(port):
            return port == 30004 or can_v6

        async def sample(t):
            return (await runtime.observe(selector, api, check, lambda: t))['activeFamily']

        with redirect_stdout(io.StringIO()):
            self.assertEqual(await sample(0), 4)
            can_v6 = True
            self.assertEqual(await sample(1), 4)
            api.unavailable = True
            self.assertIsNone(await sample(2))
            api.unavailable = False
            self.assertEqual(await sample(5), 4)
            self.assertEqual(await sample(8), 6)

    async def test_same_family_health_and_hysteresis_follow_path_id(self):
        group = relay_config(6)['groups'][0]
        api, selector = FakeApi(), runtime.Selection(group)

        async def sample(t, primary, reserve):
            async def check(port):
                return {31000: primary, 31001: reserve}[port]
            return await runtime.observe(selector, api, check, lambda: t, lambda: f'at-{t}')

        cases = [
            (0, True, True, 'primary'),
            *((t, False, True, 'primary') for t in range(1, 8)),
            (8, False, True, 'reserve'), (9, True, True, 'reserve'), (10, False, True, 'reserve'),
            (11, True, True, 'reserve'), (13, True, True, 'reserve'), (14, True, True, 'primary'),
            *((t, False, False, 'primary') for t in range(15, 22)), (22, False, False, None),
        ]
        with redirect_stdout(io.StringIO()) as journal:
            for t, primary, reserve, active in cases:
                if t == 13:
                    api.target = None  # An Xray restart cleared the override.
                result = await sample(t, primary, reserve)
                self.assertEqual(result['activePathId'], active)
                self.assertEqual(result['activeFamily'], 6 if active else None)
                self.assertEqual(result['paths'], [dict(pathId='primary', family=6, ok=primary),
                                                   dict(pathId='reserve', family=6, ok=reserve)])
                self.assertEqual(api.target, 'relay-' + active if active else None)
        events = [runtime.decode(line) for line in journal.getvalue().splitlines()]
        self.assertEqual([(event['at'], event['pathId']) for event in events],
                         [('at-0', 'primary'), ('at-8', 'reserve'), ('at-14', 'primary'), ('at-22', None)])
        api.unavailable = True
        self.assertEqual(await sample(23, True, True), dict(activePathId=None, activeFamily=None, lastSwitchAt=None,
                         observedAt=None, controller='running', paths=[dict(pathId=role, family=6, ok=None)
                                                                        for role in ('primary', 'reserve')]))

    async def test_restarted_relay_controls_a_warm_reserve_until_primary_is_stable(self):
        group = relay_config()['groups'][0]
        api = FakeApi()
        api.target = 'relay-reserve'

        async def healthy(_port):
            return True

        self.assertTrue(await runtime.reset_group(api, group))
        self.assertEqual(api.target, 'relay-reserve')
        selector = runtime.Selection(group)
        with redirect_stdout(io.StringIO()):
            await runtime.observe(selector, api, healthy, lambda: 10)
            self.assertEqual(api.target, 'relay-reserve')
            await runtime.observe(selector, api, healthy, lambda: 12.9)
            self.assertEqual(api.target, 'relay-reserve')
            await runtime.observe(selector, api, healthy, lambda: 13)
            self.assertEqual(api.target, 'relay-primary')

        api.target = 'relay-reserve'

        self.assertTrue(await runtime.reset_group(api, group, stopping=True))
        self.assertIsNone(api.target)

    async def test_grouped_reset_retains_warm_reserve_only_on_automatic_restart(self):
        group = grouped_relay_config()['groups'][0]
        api = FakeApi()
        api.target = 'relay-reserve'
        with patch.object(runtime, 'RoutingApi', return_value=api), patch.object(runtime, 'stop_job', return_value=False):
            self.assertTrue(await runtime.reset(grouped_relay_config()))
            self.assertEqual(api.target, group['paths'][1]['tag'])
        with patch.object(runtime, 'RoutingApi', return_value=api), patch.object(runtime, 'stop_job', return_value=True):
            self.assertTrue(await runtime.reset(grouped_relay_config()))
            self.assertIsNone(api.target)

    def test_only_a_running_own_stop_job_clears_the_reserve_override(self):
        unit = 'c3-path-controller.service'
        self.assertTrue(runtime.is_stopping(f'492 {unit} stop running\n'.encode()))
        for line in ('', f'492 {unit} restart running', f'492 {unit} stop waiting',
                     '492 foreign.service stop running', f'492 {unit} restart running\n493 {unit} stop running'):
            self.assertFalse(runtime.is_stopping(line.encode()))
        with patch.object(runtime.subprocess, 'check_output', side_effect=OSError()):
            self.assertFalse(runtime.stop_job())

    async def test_stock_readback_and_post_stop_reset(self):
        blank = b'  - Selecting Override:\n    1                 \n  - Selects:\n'
        chosen = b'  - Selecting Override:\n    1   original      \n  - Selects:\n    1   v6-original   \n'
        self.assertEqual(runtime.parse_override(chosen, GROUP), 'original')
        self.assertIsNone(runtime.parse_override(blank, GROUP))
        self.assertIsNone(runtime.parse_override(blank + b'    1                 \n', GROUP))
        with self.assertRaises(runtime.Unavailable):
            runtime.parse_override(blank + b'    1                 \n    2   unexpected  \n', GROUP)
        with self.assertRaises(runtime.Unavailable):
            runtime.parse_override(chosen.replace(b'original      ', b'foreign       '), GROUP)
        api = runtime.RoutingApi(9010)
        api.call = AsyncMock(side_effect=[chosen, b'', blank])
        self.assertTrue(await runtime.reset_group(api, GROUP))
        self.assertEqual([entry.args for entry in api.call.await_args_list],
                         [('bi', 'route-balancer'), ('bo', '-r', '-b', 'route-balancer'), ('bi', 'route-balancer')])
        api.call = AsyncMock(side_effect=[b'', chosen])
        with self.assertRaisesRegex(runtime.Unavailable, 'unverified'):
            await api.change(GROUP, 'v6-original')

    async def test_reserve_override_is_verified_by_tag(self):
        group = relay_config()['groups'][0]
        primary = b'  - Selecting Override:\n    1   relay-primary\n  - Selects:\n    1   relay-primary\n'
        reserve = b'  - Selecting Override:\n    1   relay-reserve\n  - Selects:\n    1   relay-primary\n'
        api = runtime.RoutingApi(9010)
        api.call = AsyncMock(side_effect=[b'', reserve])
        await api.change(group, 'relay-reserve')
        self.assertEqual([entry.args for entry in api.call.await_args_list],
                         [('bo', '-b', 'relay-balancer', 'relay-reserve'), ('bi', 'relay-balancer')])
        api.call = AsyncMock(side_effect=[b'', primary])
        with self.assertRaisesRegex(runtime.Unavailable, 'unverified'):
            await api.change(group, 'relay-reserve')
        with self.assertRaisesRegex(runtime.Unavailable, 'unexpected balancer candidates'):
            runtime.parse_override(reserve.replace(b'Selects:\n    1   relay-primary', b'Selects:\n    1   relay-reserve'), group)

    async def test_http_403_is_required(self):
        writer = AsyncMock()
        writer.write = io.BytesIO().write
        writer.close = lambda: None
        cases = [(b'HTTP/1.1 403 Forbidden\r\n', True), (b'HTTP/1.1 200 OK\r\n', False), (b'', False)]
        for response, expected in cases:
            reader = AsyncMock()
            reader.readline.return_value = response
            with patch.object(runtime.asyncio, 'open_connection', AsyncMock(return_value=(reader, writer))) as connect:
                self.assertIs(await runtime.probe(30006), expected)
                connect.assert_awaited_once_with('127.0.0.1', 30006, limit=1024)
        async def forever():
            await asyncio.Event().wait()
        reader.readline.side_effect = forever
        with patch.object(runtime.asyncio, 'open_connection', AsyncMock(return_value=(reader, writer))), \
                patch.object(runtime, 'PROBE_TIMEOUT', 0.01):
            self.assertIs(await runtime.probe(30006), False)

    async def test_https_uses_verified_sni_fixed_request_and_only_direct_200(self):
        name = 'geo.fixture.invalid'
        context = runtime.probe_tls_context()
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        writer = AsyncMock()
        writer.write = Mock()
        writer.transport.abort = Mock()
        for response, expected in [(b'HTTP/1.1 200 OK\r\n', True), (b'HTTP/1.0 302 Found\r\n', False),
                                   (b'HTTP/1.1 403 Forbidden\r\n', False), (b'', False)]:
            writer.reset_mock()
            reader = AsyncMock()
            reader.readline.return_value = response
            with patch.object(runtime.asyncio, 'open_connection', AsyncMock(return_value=(reader, writer))) as connect:
                self.assertIs(await runtime.probe_https(31002, name, context=context), expected)
                connect.assert_awaited_once_with('127.0.0.1', 31002, limit=1024, ssl=context, server_hostname=name)
                writer.write.assert_called_once_with(b'GET / HTTP/1.1\r\nHost: geo.fixture.invalid\r\nConnection: close\r\n\r\n')
                writer.transport.abort.assert_called_once()

    async def test_dual_single_probe_preserves_exact_legacy_http_worker(self):
        compat = Path(runtime.__file__).with_name('rebuildPathControllerCompat')
        previous = [runpy.run_path(str(compat / name / 'controller.py')) for name in ('legacy', 'v1.6.67')]
        requests = []
        passes = {}

        async def listen(family):
            async def handle(reader, writer):
                requests.append((family, await reader.readuntil(b'\r\n\r\n')))
                writer.write(b'HTTP/1.1 403 Forbidden\r\n\r\n' if passes[family] else b'HTTP/1.1 200 OK\r\n\r\n')
                await writer.drain()
                writer.close()
                await writer.wait_closed()
            return await asyncio.start_server(handle, '127.0.0.1', 0)

        v6, v4 = await listen(6), await listen(4)
        paths = GROUP['paths']
        assert isinstance(paths, list)
        group = dict(GROUP, paths=[dict(path, probePort=server.sockets[0].getsockname()[1])
                                  for path, server in zip(paths, (v6, v4))])
        async with v6, v4:
            for family in (6, 4):
                passes = {6: family == 6, 4: family == 4}
                with redirect_stdout(io.StringIO()):
                    rows = [await code['observe'](code['Selection'](group), FakeApi(), clock=lambda: 'sampled')
                            for code in [vars(runtime), *previous]]
                self.assertEqual(rows[0]['activeFamily'], family)
                self.assertEqual(rows[0]['paths'], [dict(family=f, ok=passes[f]) for f in (6, 4)])
                self.assertEqual(rows, [rows[0]] * 3)
        request = b'GET /health HTTP/1.1\r\nHost: 192.0.2.60:25400\r\nConnection: close\r\n\r\n'
        self.assertCountEqual(requests, [(6, request), (4, request)] * 6)


class OwnedBindingsTests(unittest.TestCase):
    def test_grouped_observer_joins_all_four_listeners_to_serving_pid(self):
        config = grouped_relay_config()
        group = config['groups'][0]

        def listener():
            conn = self.enterContext(socket.socket())
            conn.bind(('127.0.0.1', 0))
            conn.listen()
            return conn

        api = listener()
        config['apiPort'] = api.getsockname()[1]
        probes = [listener() for _ in range(4)]
        for i, path in enumerate(group['paths']):
            path['probePorts'] = [probe.getsockname()[1] for probe in probes[i * 2:i * 2 + 2]]
        api_inode = os.fstat(api.fileno()).st_ino
        expected = [[api_inode, os.fstat(probe.fileno()).st_ino] for probe in probes]
        manager = subprocess.CompletedProcess([], 0, f'LoadState=loaded\nActiveState=active\n'
            f'MainPID={os.getpid()}\nInvocationID={INVOCATION}\n'.encode(), b'')
        with patch.object(host, 'XRAY', sys.executable), patch.object(host, 'systemctl', return_value=manager):
            self.assertEqual(host.main_owned_bindings(config, group), expected)
            probes[-1].close()
            with self.assertRaises(host.Refused):
                host.main_owned_bindings(config, group)


class HostTests(unittest.TestCase):
    def setUp(self):
        previous_umask = os.umask(0o022)
        self.addCleanup(os.umask, previous_umask)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        # In an unprivileged suite, model the guest owner only for files
        # created by this fixture. Keep modes, inode and link checks real.
        if os.geteuid() != 0:
            def guest_owner(info, path):
                if (info.st_uid, info.st_gid) != (os.geteuid(), os.getegid()) or not path.is_relative_to(root):
                    return info
                return os.stat_result((*info[:4], 0, 0, *info[6:]))
            lstat, fstat = Path.lstat, os.fstat
            self.enterContext(patch.object(Path, 'lstat', lambda path: guest_owner(lstat(path), path)))
            self.enterContext(patch.object(os, 'fstat', lambda fd: guest_owner(
                fstat(fd), Path(os.readlink(f'/proc/self/fd/{fd}')))))
        etc = root / 'etc'
        self.system = etc / 'systemd' / 'system'
        self.system.mkdir(parents=True)
        self.vendor = root / 'vendor-units'
        self.vendor.mkdir()
        self.package = etc / 'c3-path-controller'
        self.unit = self.system / 'c3-path-controller.service'
        self.wants = self.system / 'multi-user.target.wants'
        self.want = self.wants / self.unit.name
        self.machine = etc / 'machine-id'
        self.boot = root / 'boot-id'
        self.runtime = root / 'run' / 'c3-path-controller'
        self.runtime.parent.mkdir()
        self.machine.write_text(MACHINE + '\n')
        self.boot.write_text(BOOT + '\n')
        self.active = False
        self.calls = []
        self.start_error = False
        self.recovery_error = False
        self.job = ''
        self.src = Path(runtime.__file__).resolve().parent
        compat = self.src / 'rebuildPathControllerCompat'
        pairs = {name: ((compat / name / 'controller.py').read_bytes(), (compat / name / self.unit.name).read_bytes())
                 for name in COMPAT}
        self.legacy_pair = pairs['legacy']
        self.single_pair = pairs['v1.6.67']
        self.grouped_pair = pairs['v1.6.77']
        self.current_pair = ((self.src / 'rebuildPathControllerRuntime.py').read_bytes(), (self.src / self.unit.name).read_bytes())
        edits = dict(SYSTEMD=self.system, UNIT=self.unit, WANTS=self.wants, WANT=self.want,
                     DIRECTORY=self.package, MANIFEST=self.package / 'owner.json', INTENT=self.package / 'intent.json',
                     CONFIG=self.package / 'config.json', PROGRAM=self.package / 'controller.py',
                     MACHINE_ID=self.machine, BOOT_ID=self.boot, RUNTIME=self.runtime, runtime_uid=lambda pid: 0,
                     manager=self.manager, write_manager=self.write_manager,
                     main_owned_bindings=lambda config, group: [[11, 12], [11, 13]],
                     unit_paths=lambda: {self.system, self.vendor}, guard_binary=lambda: None,
                     LEGACY_RELEASES=COMPAT['legacy']['releases'],
                     GROUPED_PROBE_RELEASES=[PANEL_RELEASE, *(release for entry in COMPAT.values()
                         if entry.get('groupedProbes') is True for release in entry['releases'])],
                     SHIPPED_ARTIFACTS={**{release: pairs[name] for name, entry in COMPAT.items()
                                           for release in entry['releases']}, PANEL_RELEASE: self.current_pair})
        patcher = patch.multiple(host, create=True, **edits)
        patcher.start()
        self.addCleanup(patcher.stop)

    def manager(self):
        loaded = self.unit.is_file()
        return dict(LoadState='loaded' if loaded else 'not-found', ActiveState='active' if self.active else 'inactive',
                    SubState='running' if self.active else 'dead', FragmentPath=str(self.unit) if loaded else '',
                    DropInPaths='', NeedDaemonReload='no', UnitFileState=('enabled' if self.want.is_symlink() else 'disabled') if loaded else 'not-found',
                    ControlPID='0', Job=self.job,
                    InvocationID=INVOCATION if self.active else '', MainPID='123' if self.active else '0')

    def write_manager(self, verb, *_args):
        self.calls.append(verb)
        if verb == 'start':
            if self.start_error:
                self.start_error = False
                raise host.Refused('service')
            self.runtime.mkdir()
            self.active = True
        if verb == 'stop':
            (self.runtime / 'status.json').unlink(missing_ok=True)
            self.runtime.rmdir()
            self.active = False
        if verb == 'daemon-reload' and self.recovery_error and self.calls.count('daemon-reload') > 1:
            raise subprocess.TimeoutExpired('fixture', 1)

    def request(self, op='inspect', **fields):
        reply = host.request(dict(op=op, machineId=MACHINE, **fields))
        if op in ('status', 'observe-status'):
            self.assertEqual(reply['groupId'], fields['groupId'])
            return reply['status']
        return reply

    def change(self, before, revision, config, enabled=True, running=True, release=PANEL_RELEASE):
        return self.request('change', expected=before,
                            target=dict(generation=revision * 32, config=config, enabled=enabled, running=running,
                                        release=release if config is not None else None))

    def test_observation_uses_no_host_lock_and_discards_a_racing_generation(self):
        self.change(self.request(), '1', CONFIG)
        self.calls.clear()
        with patch.object(host.fcntl, 'flock', side_effect=AssertionError('unexpected host lock')):
            self.assertEqual(self.request('observe-status', groupId=GROUP_ID), runtime.status_for(GROUP, 'running'))
        self.assertEqual(self.calls, [])
        opening = host.inspect(BOOT, host.unit_paths())
        closing = dict(opening[0], generation='b' * 32), opening[1]
        with patch.object(host, 'inspect', side_effect=[opening, closing]):
            with self.assertRaisesRegex(host.Refused, 'stale'):
                self.request('observe-status', groupId=GROUP_ID)

    def test_install_reboot_remove_and_inverse(self):
        before = self.request()
        self.assertEqual(before, host.empty_state(BOOT))
        self.assertFalse(self.package.exists())
        installed = self.change(before, '1', CONFIG)
        self.assertEqual(installed['release'], PANEL_RELEASE)
        self.assertTrue(installed['running'] and self.want.is_symlink())
        self.assertEqual(host.CONFIG.read_bytes(), runtime.encode(CONFIG))
        self.assertEqual(self.request('status', groupId=GROUP_ID), runtime.status_for(GROUP, 'running'))
        sampled = runtime.status_for(GROUP, 'running', runtime.stamp(), runtime.stamp(), GROUP['paths'][0], {'v6': True, 'v4': False})
        status_path = self.runtime / 'status.json'
        state = dict(version=1, invocation=INVOCATION, configSha256=runtime.sha256(runtime.encode(CONFIG)).hexdigest(),
                     groups={GROUP_ID: dict(status=sampled, bindings=[[11, 12], [11, 13]])})
        runtime.atomic_write(status_path, runtime.encode(state), 0o600)
        self.assertEqual(self.request('status', groupId=GROUP_ID), sampled)
        with patch.object(host, 'main_owned_bindings', return_value=[[21, 22], [21, 23]]):
            self.assertEqual(self.request('status', groupId=GROUP_ID), runtime.status_for(GROUP, 'running'))
        runtime.atomic_write(status_path, runtime.encode(dict(state, invocation='d' * 32)), 0o600)
        self.assertEqual(self.request('status', groupId=GROUP_ID), runtime.status_for(GROUP, 'running'))
        self.boot.write_text('b' * 8 + BOOT[8:] + '\n')
        newer = self.request()
        self.assertEqual(installed['generation'], newer['generation'])
        with self.assertRaisesRegex(host.Refused, 'stale'):
            self.change(installed, '2', None, False, False)
        removed = self.change(newer, '2', None, False, False)
        self.assertIsNone(removed['release'])
        self.assertFalse(self.unit.exists() or self.want.is_symlink() or host.PROGRAM.exists())
        self.assertEqual(self.request(), removed)
        self.assertEqual(self.request('status', groupId=GROUP_ID), runtime.status_for(None, 'unknown'))
        restored = self.change(removed, '3', CONFIG)
        self.assertEqual(restored, self.request())
        self.assertEqual(restored['config'], installed['config'])
        with self.assertRaisesRegex(host.Refused, 'stale'):
            self.change(removed, '4', CONFIG)

    def test_reserve_status_requires_matching_roles_bindings_and_invocation(self):
        cfg = relay_config()
        legacy_id = 'e' * 24
        legacy = dict(GROUP, groupId=legacy_id)
        cfg['groups'].append(legacy)
        installed = self.change(self.request(), '1', cfg)
        self.assertEqual(installed['config'], cfg)
        paths = [dict(pathId='primary', family=4, ok=None), dict(pathId='reserve', family=4, ok=None)]
        stale = dict(activePathId=None, activeFamily=None, observedAt=None, lastSwitchAt=None, paths=paths,
                     controller='running')
        self.assertEqual(self.request('status', groupId=GROUP_ID), stale)
        observed = runtime.stamp()
        samples = [dict(paths[0], ok=True), dict(paths[1], ok=False)]
        sampled = dict(stale, activePathId='reserve', activeFamily=4, observedAt=observed, lastSwitchAt=observed,
                       paths=samples)
        legacy_sample = dict(activeFamily=6, lastSwitchAt=observed, observedAt=observed, controller='running',
                             paths=[dict(family=6, ok=True), dict(family=4, ok=False)])
        bindings = [[11, 12], [11, 13]]
        status_path = self.runtime / 'status.json'

        def publish(sample=sampled, invocation=INVOCATION, config_hash=None, proof=bindings):
            state = dict(version=1, invocation=invocation,
                         configSha256=config_hash or runtime.sha256(runtime.encode(cfg)).hexdigest(),
                         groups={GROUP_ID: dict(status=sample, bindings=proof),
                                 legacy_id: dict(status=legacy_sample, bindings=bindings)})
            runtime.atomic_write(status_path, runtime.encode(state), 0o600)

        publish()
        self.assertEqual(self.request('status', groupId=GROUP_ID), sampled)
        self.assertEqual(self.request('status', groupId=legacy_id), legacy_sample)
        for invalid in (dict(sampled, activePathId='other'), dict(sampled, activePathId=None),
                        dict(sampled, activeFamily=None), dict(sampled, activeFamily=6),
                        dict(sampled, paths=samples[::-1]), dict(sampled, paths=[samples[0], samples[0]]),
                        dict(sampled, paths=[dict(samples[0], ok=1), samples[1]]),
                        dict(sampled, paths=[dict(samples[0], tag='private'), samples[1]]),
                        dict(sampled, observedAt='2020-12-14T00:00:01.000Z')):
            with self.subTest(status=invalid):
                publish(invalid)
                self.assertEqual(self.request('status', groupId=GROUP_ID), stale)
        for mismatch in (dict(invocation='d' * 32), dict(config_hash='0' * 64), dict(proof=bindings[::-1])):
            with self.subTest(proof=mismatch):
                publish(**mismatch)
                self.assertEqual(self.request('status', groupId=GROUP_ID), stale)
        publish()
        with patch.object(host, 'manager', side_effect=[self.manager(), dict(self.manager(), MainPID='124')]):
            self.assertEqual(self.request('status', groupId=GROUP_ID), dict(stale, controller='unknown'))
        self.change(installed, '2', cfg, running=False)
        self.assertEqual(self.request('status', groupId=GROUP_ID), dict(stale, controller='stopped'))

    def test_reserve_manifest_refusals_precede_manager_dispatch(self):
        cfg = relay_config()
        before = self.request()
        for fields in (dict(pathId='v4'), dict(pathId='primary'), dict(priority=2), dict(family=6),
                       dict(tag='relay-primary'), dict(probePort=31000)):
            bad = deepcopy(cfg)
            bad['groups'][0]['paths'][1].update(fields)
            with self.subTest(fields=fields), self.assertRaisesRegex(host.Refused, 'invalid'):
                self.change(before, '1', bad)
        for release in COMPAT['legacy']['releases']:
            with self.subTest(release=release), self.assertRaisesRegex(host.Refused, 'invalid'):
                self.change(before, '1', cfg, release=release)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.request(), before)

    def test_grouped_upgrade_attests_four_ordered_bindings_and_restores_exact_1676_pair(self):
        old_config = relay_config()
        before = self.change(self.request(), '1', old_config, release='1.6.76')
        old_paths = (host.PROGRAM, self.unit, host.CONFIG)
        old_bytes = tuple(path.read_bytes() for path in old_paths)
        self.assertEqual(old_bytes[:2], self.single_pair)
        grouped = grouped_relay_config()
        for release in COMPAT['v1.6.67']['releases']:
            with self.subTest(release=release), self.assertRaisesRegex(host.Refused, 'invalid'):
                self.change(before, '2', grouped, release=release)
        self.assertEqual(self.request(), before)
        old_owner = host.MANIFEST.read_bytes()
        host.CONFIG.write_bytes(runtime.encode(grouped))
        host.MANIFEST.write_bytes(runtime.encode(host.manifest(before['generation'], grouped, before['release'])))
        with self.assertRaisesRegex(host.Refused, 'foreign'):
            self.request()
        host.CONFIG.write_bytes(old_bytes[2])
        host.MANIFEST.write_bytes(old_owner)

        candidate = self.change(before, '2', grouped)
        self.assertEqual(candidate['release'], PANEL_RELEASE)
        group = grouped['groups'][0]
        sampled = runtime.status_for(group, 'running', observed=runtime.stamp(), selected=group['paths'][0],
                                     checks=dict(primary=True, reserve=True))
        bindings = [[11, inode] for inode in range(12, 16)]
        state = dict(version=1, invocation=INVOCATION, configSha256=runtime.sha256(runtime.encode(grouped)).hexdigest())
        with patch.object(host, 'main_owned_bindings', return_value=bindings):
            for claim in (bindings, bindings[:-1], bindings[::-1]):
                published = dict(state, groups={GROUP_ID: dict(status=sampled, bindings=claim)})
                runtime.atomic_write(self.runtime / 'status.json', runtime.encode(published), 0o600)
                expected = sampled if claim == bindings else runtime.status_for(group, 'running')
                self.assertEqual(self.request('status', groupId=GROUP_ID), expected)

        back = self.change(candidate, '3', old_config, release='1.6.76')
        self.assertEqual(back, dict(before, generation='3' * 32))
        self.assertEqual(tuple(path.read_bytes() for path in old_paths), old_bytes)

    def test_grouped_1677_controller_can_be_read_updated_and_restored(self):
        self.check_grouped_predecessor('1.6.77')

    def test_grouped_1678_controller_can_be_read_updated_and_restored(self):
        self.check_grouped_predecessor('1.6.78')

    def test_grouped_1679_controller_can_be_read_updated_and_restored(self):
        self.check_grouped_predecessor('1.6.79')

    def test_grouped_1685_controller_can_be_read_updated_and_restored(self):
        self.check_grouped_predecessor('1.6.85')

    def test_grouped_1686_controller_can_be_read_updated_and_restored(self):
        self.check_grouped_predecessor('1.6.86')

    def test_grouped_1696_controller_can_be_read_updated_and_restored(self):
        self.check_grouped_predecessor('1.6.96')

    def test_grouped_1698_controller_can_be_read_updated_and_restored(self):
        self.check_grouped_predecessor('1.6.98')

    def check_grouped_predecessor(self, release):
        grouped = grouped_relay_config()
        owner = self.seed_predecessor(release, grouped, pair=self.grouped_pair)
        before = self.request()
        self.assertEqual((before['release'], before['config']), (release, grouped))
        group = grouped['groups'][0]
        self.assertEqual(self.request('status', groupId=GROUP_ID), runtime.status_for(group, 'running'))
        self.assertEqual(self.calls, [])
        self.assertEqual(host.MANIFEST.read_bytes(), runtime.encode(owner))
        changed = self.change(before, '2', grouped)
        self.assertEqual(changed['release'], PANEL_RELEASE)
        restored = self.change(changed, '3', grouped, release=release)
        self.assertEqual(restored, dict(before, generation='3' * 32))
        self.assertEqual(restored, self.request())
        self.assertEqual((host.PROGRAM.read_bytes(), self.unit.read_bytes()), self.grouped_pair)

    def test_versioned_1662_legacy_controller_inspects_without_manager_writes(self):
        owner = self.seed_predecessor('1.6.62')
        before = self.request()
        self.assertEqual((before['release'], before['config'], before['running']), ('1.6.62', CONFIG, True))
        self.assertEqual(self.request('status', groupId=GROUP_ID), runtime.status_for(GROUP, 'running'))
        self.assertEqual(host.MANIFEST.read_bytes(), runtime.encode(owner))
        self.assertEqual(self.calls, [])

    def seed_predecessor(self, release='legacy', config=CONFIG, pair=None):
        runtime_bytes, unit_bytes = self.legacy_pair if pair is None else pair
        self.package.mkdir(mode=0o755)
        self.wants.mkdir(mode=0o755)
        runtime.atomic_write(host.PROGRAM, runtime_bytes, 0o644)
        runtime.atomic_write(host.CONFIG, runtime.encode(config), 0o644)
        runtime.atomic_write(self.unit, unit_bytes, 0o644)
        owner = dict(owner='c3-rebuild-path-controller', version=1, generation='1' * 32,
                     configSha256=runtime.sha256(runtime.encode(config)).hexdigest())
        if release != 'legacy':
            owner.update(version=2, release=release)
        runtime.atomic_write(host.MANIFEST, runtime.encode(owner), 0o600)
        self.want.symlink_to(self.unit)
        self.runtime.mkdir()
        self.active = True
        return owner

    def test_legacy_preflight_update_and_rollback_keep_prior_artifacts(self):
        owner = self.seed_predecessor()
        paths = (host.PROGRAM, host.CONFIG, self.unit)
        old_bytes = tuple(path.read_bytes() for path in paths)
        before = self.request('preflight')
        self.assertEqual((before['release'], before['config']), ('legacy', CONFIG))
        self.assertEqual(self.calls, [])
        self.assertEqual(host.MANIFEST.read_bytes(), runtime.encode(owner))
        self.assertEqual(self.request('status', groupId=GROUP_ID), runtime.status_for(GROUP, 'running'))

        after = self.change(before, '2', CONFIG)
        self.assertEqual(after['release'], PANEL_RELEASE)
        self.assertEqual(runtime.decode(host.MANIFEST.read_bytes()),
                         dict(owner, version=2, release=PANEL_RELEASE, generation='2' * 32))
        with self.assertRaisesRegex(host.Refused, 'stale'):
            self.change(dict(after, release='legacy'), '3', CONFIG)
        restored = self.change(after, '3', CONFIG, release='legacy')
        self.assertEqual(restored, dict(before, generation='3' * 32))
        self.assertEqual(tuple(path.read_bytes() for path in paths), old_bytes)
        self.assertEqual(host.MANIFEST.read_bytes(), runtime.encode(dict(owner, generation='3' * 32)))
        self.assertEqual(os.readlink(self.want), str(self.unit))
        with self.assertRaisesRegex(host.Refused, 'stale'):
            self.change(before, '4', CONFIG)

    def test_versioned_predecessor_survives_failed_and_explicit_rollback_across_different_artifacts(self):
        owner = self.seed_predecessor('1.6.63')
        newer_release = PANEL_RELEASE
        newer_pair = self.current_pair
        paths = (host.PROGRAM, self.unit, host.CONFIG, host.MANIFEST)
        old_bytes = tuple(path.read_bytes() for path in paths)
        with patch.dict(host.SHIPPED_ARTIFACTS, {newer_release: newer_pair}):
            before = self.request('preflight')
            self.assertEqual(before['release'], '1.6.63')
            self.start_error = True
            with self.assertRaisesRegex(host.Refused, 'restored'):
                self.change(before, '2', CONFIG, release=newer_release)
            self.assertEqual(self.request(), before)
            self.assertEqual(tuple(path.read_bytes() for path in paths), old_bytes)
            self.assertFalse(host.INTENT.exists())

            after = self.change(before, '3', CONFIG, release=newer_release)
            self.assertEqual(after['release'], newer_release)
            self.assertEqual(tuple(path.read_bytes() for path in paths[:2]), newer_pair)
            restored = self.change(after, '4', CONFIG, release='1.6.63')
            self.assertEqual(restored, dict(before, generation='4' * 32))
            self.assertEqual(tuple(path.read_bytes() for path in paths[:3]), old_bytes[:3])
            self.assertEqual(host.MANIFEST.read_bytes(), runtime.encode(dict(owner, generation='4' * 32)))

    def test_tampered_release_files_and_frame_bytes_fail_closed(self):
        owner = self.seed_predecessor('1.6.60')
        before = self.request()
        for path, data in ((host.MANIFEST, runtime.encode(dict(owner, release='99.0.0'))),
                           (host.MANIFEST, runtime.encode(dict(owner, version=1))),
                           (host.PROGRAM, self.legacy_pair[0] + b'\n'),
                           (self.unit, self.legacy_pair[1] + b'\n')):
            with self.subTest(path=path, data_size=len(data)):
                previous = path.read_bytes()
                path.write_bytes(data)
                with self.assertRaisesRegex(host.Refused, 'foreign'):
                    self.request('preflight')
                with self.assertRaisesRegex(host.Refused, 'foreign'):
                    self.change(before, '2', CONFIG)
                self.assertEqual(path.read_bytes(), data)
                path.write_bytes(previous)

        for target in (dict(release='99.0.0'), dict(release=None), dict(release='legacy', runtime='untrusted')):
            with self.subTest(target=target), self.assertRaisesRegex(host.Refused, 'invalid'):
                self.request('change', expected=before,
                             target=dict(generation='2' * 32, config=CONFIG, enabled=True, running=True, **target))
        self.assertFalse(host.INTENT.exists())
        self.assertEqual(self.calls, [])

    def test_foreign_file_symlink_and_machine_mismatch_never_dispatch(self):
        before = self.request()
        self.job = '7'
        with self.assertRaisesRegex(host.Refused, 'busy'):
            self.change(before, '1', CONFIG)
        self.job = ''
        self.runtime.mkdir()
        with self.assertRaisesRegex(host.Refused, 'foreign'):
            self.change(before, '1', CONFIG)
        self.runtime.rmdir()
        self.unit.symlink_to('/dev/null')
        with self.assertRaisesRegex(host.Refused, 'foreign'):
            self.change(before, '1', CONFIG)
        self.unit.unlink()
        self.package.mkdir()
        host.MANIFEST.write_bytes(b'other owner\n')
        with self.assertRaisesRegex(host.Refused, 'foreign'):
            self.change(before, '1', CONFIG)
        self.machine.write_text('f' * 32 + '\n')
        with self.assertRaisesRegex(host.Refused, 'identity'):
            self.change(before, '1', CONFIG)
        self.assertEqual(host.MANIFEST.read_bytes(), b'other owner\n')
        self.assertEqual(self.calls, [])

    def test_other_owner_declined(self):
        with self.assertRaisesRegex(host.Refused, 'foreign'):
            host.directory(self.system, uid=50001)
        with self.assertRaisesRegex(host.Refused, 'foreign'):
            host.read_fixed(self.machine, 0o644, 128, uid=50001)

    def test_dynamic_runtime_link_and_foreign_link(self):
        before = self.request()
        self.change(before, '1', CONFIG)
        private = self.runtime.parent / 'private'
        private.mkdir(mode=0o700)
        inside = private / self.runtime.name
        self.runtime.rename(inside)
        self.runtime.symlink_to('private/' + self.runtime.name)
        self.assertEqual(self.request('status', groupId=GROUP_ID), runtime.status_for(GROUP, 'running'))
        self.runtime.unlink()
        self.runtime.symlink_to(self.vendor)
        with self.assertRaisesRegex(host.Refused, 'foreign'):
            self.request()

    def test_prerequisite_refusal_before_intent(self):
        before = self.request()
        with patch.object(host, 'guard_binary', side_effect=FileNotFoundError):
            with self.assertRaisesRegex(host.Refused, 'prerequisite'):
                self.request('preflight')
            with self.assertRaisesRegex(host.Refused, 'prerequisite'):
                self.change(before, '1', CONFIG)
        self.assertEqual(self.request(), before)
        self.assertFalse(self.package.exists())
        self.assertEqual(self.calls, [])

    def test_failed_start_restores_fresh_absence(self):
        before = self.request()
        self.start_error = True
        with self.assertRaisesRegex(host.Refused, 'restored'):
            self.change(before, '1', CONFIG)
        self.assertEqual(self.request(), before)
        self.assertFalse(self.package.exists() or self.unit.exists() or self.want.is_symlink())

    def test_failed_restore_blocks_subsequent_requests_on_durable_intent(self):
        before = self.request()
        self.start_error = True
        self.recovery_error = True
        with self.assertRaises(host.Unknown):
            self.change(before, '1', CONFIG)
        self.assertTrue(host.INTENT.is_file())
        with self.assertRaisesRegex(host.Refused, 'unsettled'):
            self.request()


if __name__ == '__main__':
    unittest.main()
