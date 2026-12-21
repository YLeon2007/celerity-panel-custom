"""No VM or provisioner invocation. Exercise scoped wire and evidence constraints."""
import copy
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qsl, urlencode

import launcher
import native as assets
import vm_guest
import vm_onboarding_wizard as wizard
import vm_panel
import vm_prepare
import vm_setup_identity as identity


TASK = '00000000-0000-4000-a000-000000000001'
BOOT = '00000000-0000-4000-a000-000000000002'
ACCOUNT = '00000000-0000-4000-a000-000000000003'
MEMBER, ACTOR, GROUP, USER = (char * 24 for char in 'abcd')
TAG = '"' + 'e'*64 + '"'
NONCE = 'f'*32
BASE = '/panel/wizard/progress/'+TASK
NODE = BASE+'/nodes/'+MEMBER
SUB = {'userId': 'admin', 'url': 'https://panel.testb.invalid/api/files/'+'9'*16}
PUBLIC, SHORT = ('ab'*21+'a'), '1'*16
FP = identity.fingerprint('2'*64)
META = {'cache-control': 'no-store', 'content-type': 'application/json; charset=utf-8'}


def uri(**patches):
    query = dict(type='tcp', security='reality', flow=wizard.FLOW, sni=wizard.COVER_SNI, fp='chrome', pbk=PUBLIC, sid=SHORT)
    query.update(patches)
    return f'vless://{ACCOUNT}@{wizard.ROLE_IP}:8443?{urlencode(query)}#Local%20Xray'.encode()


def snapshot(installed=False):
    unit = lambda pid: {'pid': pid, 'invocation': 'c'*32}
    host = {'boot': BOOT, 'machineId': '1'*32, 'keySha256': '2'*64, 'xraySha256': assets.ASSETS['xray'],
            'ssh': [3, 2, 0] if installed else [1, 1, 0], 'bridge': 'not-seeded',
            'mainSha256': '4'*64 if installed else None, 'agentSha256': identity.AGENT_SHA if installed else None,
            'agentConfigSha256': '6'*64 if installed else None, 'xray': unit(10) if installed else 'loaded',
            'agent': unit(11) if installed else 'not-found'}
    account = wizard.sha(['admin', ACCOUNT, wizard.FLOW]) if installed else None
    return {'native': host, 'accountSha256': account,
            'persisted': {'accountSha256': account, 'generation': '7:8:9:10'} if installed else None}


def view(state, code=None):
    step = {'awaiting': 'stage-cards', 'running': 'node-config', 'succeeded': 'complete-onboarding'}[state]
    current = {'step': step, 'index': 1, 'count': 1}
    row = {'id': MEMBER, 'name': 'Local Xray', 'type': 'xray', 'state': 'failed' if code else state}
    if code:
        row['code'] = code
    body = {'taskId': TASK, 'state': state, 'nodes': [row], 'progress': {'operationId': TASK,
            'kind': 'onboarding-wizard', 'status': 'succeeded' if state == 'succeeded' else 'running',
            'current': current, 'events': [current]}}
    if state == 'succeeded':
        body['subscription'] = SUB
    return body


class WizardWire(unittest.TestCase):
    def test_outcome_hold_projects_only_closed_state_fields(self):
        row = view('running')
        self.assertIsNone(wizard.outcome_hold(row))
        row['state'] = row['nodes'][0]['state'] = 'unknown'
        row['nodes'][0]['code'] = 'WIZARD_SETUP_OUTCOME_UNKNOWN'
        row['progress']['current']['step'] = 'verify'
        self.assertEqual(wizard.outcome_hold(row), 'OUTCOME_U_U_VERIFY_SETUP')
        row['nodes'][0]['code'] = 'WIZARD_PRIVATE_VALUE_NOT_ON_THE_ALLOWLIST'
        row['progress']['current']['step'] = 'private value'
        self.assertEqual(wizard.outcome_hold(row), 'OUTCOME_U_U_OTHER_OTHER')
        row['state'], row['nodes'][0]['state'] = 'failed', 'succeeded'
        row['nodes'][0].pop('code')
        row['progress']['current']['step'] = 'complete-onboarding'
        row['finishRetryAllowed'] = True
        self.assertEqual(wizard.outcome_hold(row), 'OUTCOME_F_S_COMPLETE_ONBOARDING_NONE_RETRY')

    def test_vm_only_roster_is_distinct(self):
        case = 'onboarding-wizard'
        self.assertEqual(launcher.exercise_modules({}, case), ('vm_setup_identity.py', 'vm_onboarding_wizard.py'))
        with self.assertRaisesRegex(launcher.Hold, 'VM_EXERCISE_ROSTER'):
            launcher.exercise_modules({'vm_fork_entry.py': 'unused'}, case)
        for mode, backend in [('bootstrap', 'vm'), ('test-b', 'oci')]:
            with self.assertRaisesRegex(launcher.Hold, 'VM_EXERCISE_MODE'):
                launcher.scope_command('/unused', 'x', mode, backend, case, factor=1)

    def test_real_loopback_serializer_accepts_only_closed_wizard_forms(self):
        session = vm_panel.PanelSession(lambda: 120, 'fixture-cookie', 'fixture-csrf', onboarding_wizard=True)
        form = [('_csrf', 'fixture-csrf'), ('scenario', 'self-host')]
        location = '/panel/wizard/self-host'
        with patch.object(vm_panel, '_http_request', return_value=(303, {'location': location}, b'')) as wire:
            for invalid in ([('_csrf', 'other'), ('scenario', 'self-host')], form + [('scenario', 'remote')]):
                with self.assertRaisesRegex(RuntimeError, 'WIZARD_FORM'):
                    session.wizard_request('POST', '/panel/wizard/scenario', form=invalid)
            wire.assert_not_called()
            self.assertEqual(session.wizard_request('POST', '/panel/wizard/scenario', form=form)[:2],
                             (303, {'location': location}))
            args = wire.call_args.args
            self.assertEqual(args[3]['Cookie'], 'fixture-cookie')
            self.assertNotIn('X-CSRF-Token', args[3])
            self.assertEqual(args[3]['Content-Type'], 'application/x-www-form-urlencoded')
            self.assertEqual(parse_qsl(args[4].decode()), form)
            with self.assertRaisesRegex(RuntimeError, 'REPLAY'):
                session.wizard_request('POST', '/panel/wizard/scenario', form=form)
            with self.assertRaisesRegex(RuntimeError, 'WIZARD_ROUTE'):
                session.wizard_request('GET', 'http://external.invalid/panel/wizard')
            self.assertEqual(wire.call_count, 1)

    def test_stock_unencrypted_subscription_omits_encryption_parameter(self):
        self.assertEqual(wizard.parse_subscription(uri()), (ACCOUNT, PUBLIC, SHORT))
        for value in (uri(encryption='unsupported'), uri(sni='elsewhere.invalid'), uri()+b'\nvless://extra'):
            with self.assertRaisesRegex(RuntimeError, 'WIZARD_SUBSCRIPTION_'):
                wizard.parse_subscription(value)

    def test_wizard_origin_route_is_required_and_exact_without_opening_other_routes(self):
        ip = '192.0.0.52'
        for role in ('P', 'R1'):
            private = vm_guest.ROLES[role]
            links = [{'ifname': 'lo'}, {'ifname': 'test0', 'address': '52:54:00:00:00:01',
                      'flags': ['UP'], 'addr_info': [{'family': 'inet', 'local': private, 'prefixlen': 24}]}]
            base = [{'dst': '10.77.57.0/24', 'dev': 'test0', 'protocol': 'kernel'},
                    {'table': 'local', 'type': 'local', 'dst': private, 'dev': 'test0', 'protocol': 'kernel'}]
            pin = ({'table': 'local', 'type': 'local', 'dst': ip, 'dev': 'lo', 'protocol': 'kernel',
                    'scope': 'host', 'prefsrc': ip, 'flags': []} if role == 'P' else
                   {'dst': ip, 'dev': 'test0', 'protocol': 'static', 'scope': 'link', 'flags': []})
            check = lambda routes, **kw: vm_guest.network_ok(role, links[1]['address'], links, routes, [], **kw)
            check(base)
            check([*base, pin], wizard_origin=True)
            with self.assertRaisesRegex(RuntimeError, 'GUEST_ROUTES'):
                check([*base, pin])
            with self.assertRaisesRegex(RuntimeError, 'GUEST_ROUTES'):
                check(base, wizard_origin=True)
            for extra in ({'dst': 'default', 'dev': 'test0', 'protocol': 'static'},
                          {**pin, 'dst': '192.0.0.53'}, {**pin, 'gateway': vm_guest.ROLES['P']},
                          {**pin, 'table': '234'}, pin):
                with self.assertRaisesRegex(RuntimeError, 'GUEST_ROUTES'):
                    check([*base, pin, extra], wizard_origin=True)

    def test_pinned_seed_sources_and_guest_worker_bound(self):
        here = Path(__file__).resolve().parent
        names = (*launcher.VM_HARNESS, launcher.VM_SETUP_MODULE, launcher.VM_WIZARD_MODULE)
        pins = {name: launcher.digest(here/name) for name in names}
        sources = vm_prepare.exercise_sources(pins, here, launcher.VM_ONBOARDING)
        self.assertEqual(set(sources), {vm_guest.SETUP_SOURCE, vm_guest.WIZARD_SOURCE})
        for role in launcher.ROLES:
            files = {k: None for k in sources}
            if role == 'P':
                files.update(panel_worker=None, panel_payload=None)
            if role in ('P', 'R1'):
                self.assertEqual(vm_guest.seed_destinations(role, files)[vm_guest.WIZARD_SOURCE][1], 0o400)
            else:
                with self.assertRaisesRegex(RuntimeError, 'SEED_SETUP_ROSTER'):
                    vm_guest.seed_destinations(role, files)
        worker = vm_prepare.worker_payload()
        self.assertLessEqual(len(worker), 65535)
        self.assertEqual(worker, vm_prepare.worker_payload())
        # The actual wrapper executes in the same namespace as the guest
        # worker in the seed loader; do not invoke main or change the host.
        result = subprocess.run(['/usr/bin/python3', '-IB', '-c',
            'import sys\nns = {"__name__": "vm_seed_worker"}\n'
            'exec(compile(sys.stdin.buffer.read(), "vm_seed_worker", "exec"), ns)\n'
            'assert callable(ns["main"]) and ns["WIZARD_ORIGIN"] == "192.0.0.52"'],
            input=worker, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        pins[launcher.VM_WIZARD_MODULE] = 'f'*64
        with self.assertRaisesRegex(launcher.Hold, 'VM_EXERCISE_SOURCE_PIN'):
            vm_prepare.exercise_sources(pins, here, launcher.VM_ONBOARDING)

    def test_unknown_stage_ack_cannot_reach_any_more_writes(self):
        session = vm_panel.PanelSession(lambda: 60, 'fixture-cookie', 'fixture-csrf', onboarding_wizard=True)
        with patch.object(vm_panel, '_http_request') as wire:
            wire.return_value = (303, {'location': wizard.SELF_HOST}, b'')
            session.wizard_request('POST', wizard.WIZARD+'/scenario', form=wizard.scenario_fields(session._csrf))
            wire.side_effect = OSError('synthetic secret must not escape')
            form = wizard.setup_fields(session._csrf, 'fixture-ssh-key')
            with self.assertRaisesRegex(RuntimeError, '^WIZARD_HTTP_REPLY$'):
                session.wizard_request('POST', wizard.SELF_HOST, form=form)
            with self.assertRaisesRegex(RuntimeError, '^WIZARD_WRITE_UNKNOWN$'):
                session.wizard_request('POST', wizard.SELF_HOST, form=form)
            self.assertEqual(wire.call_count, 2)


class WizardPersistence(unittest.TestCase):
    def test_waits_for_exact_client_bound_to_main_file_then_rejects_rewrite(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)/'config.json'
            def install(clients):
                other = path.with_suffix('.tmp')
                other.write_text(json.dumps({'inbounds': [
                    {'tag': 'api', 'protocol': 'dokodemo-door'},
                    {'tag': wizard.TAG, 'protocol': 'vless', 'settings': {'clients': clients}},
                ]}))
                other.replace(path)
            client = {'email': 'admin', 'id': ACCOUNT, 'flow': wizard.FLOW, 'level': 0}
            account = wizard.sha(['admin', ACCOUNT, wizard.FLOW])
            install([])
            self.assertIsNone(wizard.main_account(path)['accountSha256'])
            with patch.object(wizard.time, 'sleep', side_effect=lambda _: install([client])) as sleep:
                persisted = wizard.wait_main_account(path, account, 1)
            sleep.assert_called_once()
            self.assertEqual(persisted['accountSha256'], account)
            self.assertEqual(persisted['mainSha256'], wizard.hashlib.sha256(path.read_bytes()).hexdigest())
            install([client])
            rewritten = wizard.main_account(path)
            self.assertEqual(persisted['mainSha256'], rewritten['mainSha256'])
            self.assertNotEqual(persisted['generation'], rewritten['generation'])
            for clients in ([{**client, 'id': BOOT}], [client, client]):
                install(clients)
                with self.assertRaisesRegex(RuntimeError, '^WIZARD_MAIN_ACCOUNT_TIMEOUT$'):
                    wizard.wait_main_account(path, account, 0)


class WizardScenario(unittest.TestCase):
    def exercise(self, no_consent):
        csrf = 'fixture-csrf'
        session = vm_panel.PanelSession(lambda: 10000, 'fixture-cookie', csrf, onboarding_wizard=True)
        journal, serial, calls = [], [], []
        address = {'host': wizard.ROLE_IP, 'port': 22, 'username': 'root'}
        admin = {'_id': ACTOR, 'username': 'testb-admin', 'lastLogin': '2026-12-21T00:00:00Z'}
        roster = {'admins': [admin], 'settings': [], 'cards': [], 'groups': [], 'users': []}
        task = {'id': TASK, 'owner': 'a'*64, 'phase': 'ready', 'nodes': [{'id': MEMBER, 'state': 'awaiting'}]}
        card = {'_id': MEMBER, 'name': 'Local Xray', 'ip': wizard.ROLE_IP, 'type': 'xray', 'port': 8443,
                'active': False, 'cascadeRole': 'standalone', 'ssh': {'port': 22, 'username': 'root'},
                'status': 'offline', 'agentStatus': 'unknown'}
        staged = {**roster, 'settings': [{'_id': 'settings', 'deployment': {'setupTask': task}}], 'cards': [card]}
        final = {**roster, 'settings': [{'_id': 'settings', 'deployment': {'completed': True, 'profile': 'self-host',
                 'completedAt': '2026-12-21T00:00:00Z', 'setupTask': {**task, 'phase': 'succeeded', 'subscription': SUB,
                 'nodes': [{'id': MEMBER, 'state': 'succeeded'}]}}}],
                 'cards': [{**card, 'active': True, 'groups': [GROUP], 'status': 'online', 'agentStatus': 'online',
                    'agentVersion': '1.5.1', 'sshHostKeySha256': '2'*64, 'machineId': '1'*32,
                    'setupIdentityTrustSource': 'fingerprint', 'xray': {'realityPublicKey': PUBLIC, 'realityShortIds': ['', SHORT]}}],
                 'groups': [{'_id': GROUP, 'name': 'Celerity Primary Access', 'active': True}],
                 'users': [{'_id': USER, 'userId': 'admin', 'username': 'Administrator', 'enabled': True,
                            'groups': [GROUP], 'nodes': [], 'xrayUuid': ACCOUNT, 'subscriptionToken': '9'*16}]}
        reads = iter((roster, staged, staged, final, final))
        session._observer = lambda *_: lambda _timeout: copy.deepcopy(next(reads))

        class Context:
            def record(self, row):
                journal.append({**row, 'atNs': (len(journal)+1)*10, 'nonce': NONCE,
                                'seq': len(journal)+1, 'sha256': wizard.sha(row)})

            def _rpc(self, op, query, timeout):
                assert op == 'setup-witness' and timeout > 0
                result = snapshot(query['phase'] in ('terminal', 'unchanged'))
                serial.append({**query, 'atNs': len(journal)*10+5, 'snapshot': result})
                return result

        def dto(obj, rc=200):
            return rc, META, json.dumps(obj).encode()

        def redirect(path, rc=303):
            return rc, {'location': path}, b''

        def html(markup):
            return 200, {'cache-control': 'no-store', 'content-type': 'text/html'}, markup.encode()

        progress_html = f'<section id="wizard-setup" data-task-id="{TASK}"></section><script src="/js/wizard-setup.js"></script>'
        def stock(path, controls):
            return html(f'<form method="post" action="{path}"><input name="_csrf" value="{csrf}">{controls}</form>')

        controls = ''.join(f'<input name="{k}">' for k in (wizard.FORM_FIELDS - {'_csrf', 'selfHostAction'}) | {'installHysteria'})
        controls += ''.join(f'<button name="selfHostAction" value="{v}"></button>' for v in ('setup', 'save-cards'))
        refused = dto({'code': wizard.REFUSAL}, 409) if no_consent == 409 else dto({'taskId': TASK}, 202)
        rounds = iter((
            ('GET', wizard.WIZARD, stock(wizard.WIZARD+'/scenario', '<input name="scenario" value="self-host">')),
            ('POST', wizard.WIZARD+'/scenario', redirect(wizard.SELF_HOST)),
            ('GET', wizard.SELF_HOST, stock(wizard.SELF_HOST, controls)), ('POST', wizard.SELF_HOST, redirect(BASE)),
            ('GET', BASE+'/status', dto(view('awaiting'))), ('GET', wizard.WIZARD, redirect(BASE)),
            ('GET', wizard.SELF_HOST, redirect(BASE)), ('GET', BASE, html(progress_html)),
            ('GET', NODE+'/identity', dto({'endpoint': address, 'status': 'unbound', 'cardTag': TAG})),
            ('POST', NODE+'/setup', refused), ('GET', BASE+'/status', dto(view('awaiting', wizard.REFUSAL))),
            ('GET', NODE+'/identity', dto({'endpoint': address, 'status': 'unbound', 'cardTag': TAG})),
            ('POST', NODE+'/setup', dto({'taskId': TASK}, 202)), ('GET', BASE, html(progress_html)),
            ('GET', BASE+'/status', dto(view('running'))), ('GET', BASE+'/status', dto(view('succeeded'))),
            ('GET', BASE+'/status', redirect('/panel/login', 302)),
            ('GET', '/api/files/'+'9'*16+'?format=uri', (200, {'content-type': 'text/plain'}, uri())),
            ('POST', NODE+'/setup', dto({'code': 'WIZARD_SETUP_BUSY'}, 409)),
            ('POST', wizard.SELF_HOST, redirect('/panel', 302)), ('GET', BASE, html(progress_html)),
            ('GET', BASE+'/status', dto(view('succeeded'))),
        ))

        def transport(method, path, timeout, headers, data, *, wizard):
            expected = next(rounds)
            self.assertEqual((method, path), expected[:2])
            self.assertTrue(wizard and timeout > 0)
            if method == 'POST':
                calls.append((path, data))
            if (expected[2][0] == 302 and path.endswith('/status')) or path.startswith('/api/files/'):
                self.assertNotIn('Cookie', headers)
            return expected[2]

        plane = {'peer': 'R1', 'tls': 'TLSv1.3', 'http': 200, 'clientWait': -15}
        with patch.object(vm_panel, '_http_request', side_effect=transport), \
             patch.object(Path, 'read_text', return_value='fixture-key'), \
             patch.object(wizard, 'https_probe', return_value=plane) as probe, \
             patch('socket.socket', side_effect=AssertionError('socket not allowed')):
            result = wizard.run(session, Context())
            self.assertEqual(probe.call_args.args[0], (ACCOUNT, PUBLIC, SHORT))
        self.assertEqual(list(rounds), [])
        self.assertEqual([raw for path, raw in calls if path == NODE+'/setup'],
                         [b'{}', *[json.dumps({'identity': {'fingerprint': FP}}, separators=(',', ':')).encode()]*2])
        self.assertEqual(calls[1], calls[-1])
        self.assertEqual(result['http']['noConsent'], no_consent)
        self.assertEqual(result['majority']['actorId'], ACTOR)
        self.assertNotIn(ACCOUNT, json.dumps([result, journal, serial]))
        runtime = {'R1': {'boot': BOOT}}
        def joined(rows, events):
            wizard.check_case(result, rows, runtime, events, nonce=NONCE, after=1, before=140)
        joined(serial, journal)
        bad = copy.deepcopy(serial)
        bad[2]['snapshot']['native']['ssh'][0] += 1
        with self.assertRaisesRegex(RuntimeError, 'ZERO_SSH'):
            joined(bad, journal)
        bad = copy.deepcopy(serial)
        bad[-1]['snapshot']['native']['xray']['invocation'] = 'd'*32
        with self.assertRaisesRegex(RuntimeError, 'REPLAY_NATIVE_JOIN'):
            joined(bad, journal)
        bad = copy.deepcopy(serial)
        bad[-1]['snapshot']['persisted']['generation'] = '7:11:12:13'
        with self.assertRaisesRegex(RuntimeError, 'REPLAY_NATIVE_JOIN'):
            joined(bad, journal)
        bad[-1]['snapshot']['persisted']['accountSha256'] = 'e'*64
        with self.assertRaisesRegex(RuntimeError, 'WITNESS_DTO'):
            joined(bad, journal)
        bad = copy.deepcopy(journal)
        bad[5]['sha256'] = '0'*64
        with self.assertRaisesRegex(RuntimeError, 'EVENT_JOIN'):
            joined(serial, bad)

    def test_modelled_scenario_and_original_receipt_join(self):
        for code in (409, 202):
            with self.subTest(code=code):
                self.exercise(code)
