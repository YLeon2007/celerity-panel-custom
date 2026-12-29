"""Offline failure transport only: no native guests, admissions, or mounts."""
import ast
from contextlib import contextmanager, redirect_stdout
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import launcher
from simple_fork_baseline import Baseline
import vm
import vm_five_insert as insert
import vm_five_relay as relay
import vm_fork_ppp as ppp
import vm_guest as guest
import vm_panel


REASON = 'FIVE_INSERT_CARD_DRIFT'
NONCE = 'a'*32
BOOT = 'b'*32


class InsertReason(unittest.TestCase):
    def unwind(self, error):
        retained, snapshots, stops = [], [], []

        def stop(unit, identity):
            stops.append((unit, identity))
            if unit == ppp.XL_UNIT:
                raise ppp.Hold('FORK_PPP_STOP_FAILED')

        with self.assertRaises(type(error)) as raised:
            with ppp._lac_unwind(stop, snapshots.append, lambda _: None,
                                 lambda pin, raw: retained.append((pin, raw))) as own:
                own(ppp.IPSEC_UNIT, 'ike-owner')
                own(ppp.XL_UNIT, 'lac-owner')
                raise error
        self.assertIs(raised.exception, error)
        self.assertEqual(stops, [(ppp.XL_UNIT, 'lac-owner'), (ppp.IPSEC_UNIT, 'ike-owner')])
        (pin, raw), = retained
        self.assertEqual(guest.check_evidence(pin, raw), 'fork-ppp-failure')
        self.assertEqual(json.loads(raw)['primary'], snapshots[0])
        return raw

    def test_typed_reason_survives_lac_cleanup_and_host_failure_receipt(self):
        raw = self.unwind(insert.Hold(REASON))
        self.assertEqual(json.loads(raw)['primary']['code'], REASON)
        with TemporaryDirectory() as root:
            work = Path(root)
            (work/'vm').mkdir()
            (work/'vm'/'fork-ppp-failure.json').write_bytes(raw)
            receipt = vm.failure_receipt(work, REASON, [])
            launcher.save(work/'failure.json', receipt)
            result = launcher.load(work/'failure.json')
        self.assertEqual(result['error'], REASON)
        self.assertEqual(result['primary']['code'], REASON)
        self.assertEqual([row['code'] for row in result['cleanup']], ['FORK_PPP_STOP_FAILED'])

    def test_lac_failure_does_not_surface_untyped_or_malformed_insert_reason(self):
        for error in (RuntimeError(REASON), insert.Hold(REASON+'\nPRIVATE'),
                      insert.Hold('FIVE_INSERT_' + 'A'*59)):
            with self.subTest(error=error):
                reply = json.loads(self.unwind(error))
                self.assertEqual(reply['primary']['code'], 'FORK_PPP_LOCAL_OR_OBSERVATION')
                self.assertNotIn(str(error), json.dumps(reply))

    def activation_frames(self, root, fault, evidence=None):
        worker, payload = root/'worker.py', root/'payload'
        worker.write_text('''
def install_exercise_traces(app):
    pass
def unpack(media, runtime, app, *, check, progress):
    progress('EXTRACTED_PINS')
class Refusal(Exception):
    waits = {}
    disposed = False
def probe(runtime, plan, nonce, *, exercise, progress, **kwargs):
    from vm import ACTIVATION_PHASES
    for label in ACTIVATION_PHASES[ACTIVATION_PHASES.index('EXTRACTED_PINS')+1:ACTIVATION_PHASES.index('EXERCISE')]:
        progress(label)
    try:
        exercise(None)
    except Exception:
        progress('CLEANUP')
        raise Refusal('PANEL_EXERCISE_FAILED') from None
    raise AssertionError('expected a refusal')
''', encoding='ascii')
        payload.write_bytes(b'local-payload')
        files = {**dict.fromkeys(guest.INSERT_ROSTER), 'panel_worker': (0, guest.digest(worker)),
                 'panel_payload': (0, guest.digest(payload))}
        manifest = {'role': 'P', 'mac': 'fixture', 'files': files}
        identity = {'nonce': NONCE, 'boot': BOOT, 'payloadSha256': files['panel_payload'][1]}
        activation = {'roles': {'P': {'nonce': 'modelled'}}}
        frames = []

        def progress(phase):
            frames.append(guest.serial_frame(f'PANEL_PHASE {NONCE} {phase}'))

        def activate(panel, data, attested, session, rpc, emit):
            if evidence is not None:
                context = guest.ActivationContext.__new__(guest.ActivationContext)
                context.nonce, context._evidence, context._emit = NONCE, {}, emit
                context.remaining = lambda: 60
                context.retain(ppp.stock.sha(evidence), evidence)
            raise fault

        progress('ACCEPTED')
        with (patch.multiple(guest, RUN=root, PANEL_WORKER=worker, PANEL_PAYLOAD=payload, AGENT_KIT_FILES={}),
              patch.object(guest, 'observe', return_value={'nonce': 'modelled'}),
              patch.object(guest, 'panel_identity', return_value=identity),
              patch.object(guest, 'net', return_value=()), patch.object(guest, 'network_ok'),
              patch.object(guest, 'run_activation', side_effect=activate)):
            terminal = guest.panel_probe(NONCE, 60, manifest, progress, lambda: False,
                                         activation=activation, rpc=object(), emit=frames.append)
        frames.append(guest.serial_frame('PANEL', terminal))
        return identity, frames

    def test_activation_hold_frame_cannot_be_forged_by_generic_exception(self):
        for fault, expected in ((insert.Hold(REASON), REASON), (RuntimeError(REASON), 'PANEL_ACTIVATION_FAILED'),
                                (insert.Hold('FIVE_INSERT_'+'A'*59), 'PANEL_ACTIVATION_FAILED')):
            with self.subTest(expected=expected), TemporaryDirectory() as root:
                _, frames = self.activation_frames(Path(root), fault)
                hold, = (json.loads(frame.split(b' ', 1)[1]) for frame in frames if frame.startswith(b'PANEL_CASE_HOLD '))
                self.assertEqual(hold, {'nonce': NONCE, 'reason': expected})

    def test_received_activation_reason_matches_host_failure_primary(self):
        fault = insert.Hold(REASON)
        evidence = self.unwind(fault)
        with TemporaryDirectory() as root:
            work = Path(root)
            output = work/'vm'
            output.mkdir()
            identity, frames = self.activation_frames(work, fault, evidence)
            rows = {'P': {'boot': BOOT}}
            portal = {'role': 'P', 'socket': Mock()}
            bridge = SimpleNamespace(nonce=NONCE, exercise=launcher.VM_FIVE_INSERT)
            with (patch.object(vm, 'WORK', output), patch.object(vm, 'gate'),
                  patch.object(vm, 'activation_command', return_value=b'ACTIVATE mock\n'),
                  patch.object(vm, 'serial_line', side_effect=[row.decode().rstrip('\n') for row in frames])):
                terminal = vm.qualify_panel([portal], rows, identity, time.monotonic()+180,
                                            activation=(None,)*4, bridge=bridge)
            self.assertEqual(terminal['status'], 'HOLD')
            joined = launcher.load(output/'activation-receipt.json')
            self.assertEqual({k: joined[k] for k in ('nonce','reason','case')},
                             {'nonce': NONCE, 'reason': REASON, 'case': None})
            launcher.save(work/'failure.json', vm.failure_receipt(work, joined['reason'], []))
            self.assertEqual(launcher.load(work/'failure.json')['error'], REASON)
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                launcher._print_scope_hold(work, 78)
            self.assertEqual(stdout.getvalue(), f'HOLD: {REASON}\n')

    def test_insert_launcher_reports_exact_reason_before_bad_outer_cleanup(self):
        # Reuse the actual launch tail after the original wait. No process,
        # scope, run allocation or admission function can execute here.
        entry = next(node for node in ast.parse(Path(launcher.__file__).read_bytes()).body
                     if isinstance(node, ast.FunctionDef) and node.name == '_launch')
        launch_try = entry.body[-1]
        wait_row, = (node for node in launch_try.body if isinstance(node, ast.Expr) and
                     isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name) and
                     node.value.func.id == 'save' and 'creator-wait.json' in ast.unparse(node))
        entry.body = ast.parse('stop = None').body + launch_try.body[launch_try.body.index(wait_row):]
        entry.name = 'after_wait'
        with TemporaryDirectory() as root:
            run = Path(root)
            launcher.save(run/'failure.json', {'error': REASON})
            stdout = io.StringIO()
            env = dict(vars(launcher), run=run, rc=78, name='fixture', before='gateway', watch='guard', stop=None,
                       save=Mock(), gateway=lambda:'gateway', scope_state=lambda _:'still-active', kernel_guard=Mock())
            exec(compile(ast.Module(body=[entry],type_ignores=[]), '<launch-tail>', 'exec'), env)
            with redirect_stdout(stdout), self.assertRaisesRegex(launcher.Hold, 'OUTER_TEARDOWN_OR_WATCH_HOLD'):
                env['after_wait']('a'*40,'b'*40,'test-b','vm',exercise=launcher.VM_FIVE_INSERT)
            self.assertEqual(stdout.getvalue(), f'HOLD: {REASON}\n')
            env['scope_state'] = lambda _:'empty'
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(env['after_wait']('a'*40,'b'*40,'test-b','vm',exercise=launcher.VM_FIVE_INSERT), 78)
            self.assertEqual(stdout.getvalue(), f'HOLD: {REASON}\n')

    def ppp_active_fault(self, *, before_dial=False):
        primary = insert.Hold(REASON)
        secondary = ppp.observer.Hold('PPP_CALLER_READ')
        events, receipts = [], []
        session = vm_panel.PanelSession(lambda: 180, 'fixture-cookie', 'fixture-csrf')
        main = 'f'*64
        book = Baseline(SimpleNamespace(primary='a'*24),
                        (('A','R1',100,'a'*24,main), ('B','R1',101,'b'*24,main)),
                        'unused', '1'*8+'-1111-4111-8111-'+'1'*12, '2'*8+'-2222-4222-8222-'+'2'*12,
                        settled_read_unix_ns=(1,2))
        session._simple_fork_baseline_ack = book
        session.start_five()
        session.bind_five(book)
        prep = ppp.PreparedLac({}, 'host-boot', main, 'p-boot', 'p-dmi', 'r-boot', 'r-dmi', (1,2))

        def stop(unit, identity):
            events.append((unit, identity, session._five_insert_end))
            raise ppp.Hold('FORK_PPP_STOP_FAILED')

        def retain(pin, raw):
            self.assertEqual(guest.check_evidence(pin, raw), 'fork-ppp-failure')
            receipts.append(json.loads(raw))

        @contextmanager
        def dial(*args, **kwargs):
            self.assertIs(kwargs.pop('insertion'), True)
            with ppp._lac_unwind(stop, lambda _: None, lambda _: None, retain, **kwargs) as own:
                own(ppp.XL_UNIT, 'lac-owner')
                yield lambda end: None, None, time.monotonic()+120

        @contextmanager
        def window(*args, **kwargs):
            try:
                yield None
            finally:
                events.append('r1-close')
                raise secondary

        five = Mock(active_verified=True)
        if before_dial:
            five.before_dial.side_effect = primary
        lifecycle = SimpleNamespace(standard_read=None, installed=None, deadline=time.monotonic()+180,
                                    default='default-client')
        with (patch.object(ppp.stock, 'guest_identity'), patch.object(ppp, '_claim_identity', return_value=prep.claim),
              patch.object(ppp, '_r1_receipt'), patch.object(ppp, '_host_pin', return_value=main),
              patch.object(ppp, '_r1_read', return_value={'main':main, 'machine':'machine'}),
              patch.object(relay, 'Lifecycle', return_value=lifecycle), patch.object(ppp, '_FiveOrdinary', return_value=five),
              patch.object(ppp, '_stock_calls', return_value=('lac-client','peer','fixture-psk',None)),
              patch.object(ppp, '_dial', side_effect=dial), patch.object(ppp.runner, 'window_from_substrate', side_effect=window),
              patch.object(ppp._InsertionWatch, 'inventory')):
            with self.assertRaises(insert.Hold) as raised:
                with ppp.active(session,book,prep,{},readback=lambda:None,r1_source=b'x',r1_source_sha256=ppp.stock.sha(b'x'),
                                deadline=time.monotonic()+160,record=lambda _:None,retain=retain,ordinary=True,insertion=True):
                    self.assertFalse(before_dial, 'a pre-dial refusal must not enter the caller')
                    raise primary
        self.assertIs(raised.exception, primary)
        self.assertTrue(session._unknown)
        self.assertIsNone(session._five_insert_end)
        five.finish.assert_not_called()
        return events, receipts

    def test_insert_reason_survives_r1_close_and_lac_stop_failures(self):
        events, receipts = self.ppp_active_fault()
        self.assertEqual(events, ['r1-close',(ppp.XL_UNIT,'lac-owner',None)])
        (receipt,) = receipts
        self.assertEqual(receipt['primary']['code'], REASON)
        self.assertEqual([row['code'] for row in receipt['cleanup']], ['FORK_PPP_CALLER_READ','FORK_PPP_STOP_FAILED'])

    def test_typed_insert_refusal_before_dial_is_not_wrapped(self):
        events, receipts = self.ppp_active_fault(before_dial=True)
        self.assertEqual((events,receipts), ([],[]))


if __name__ == '__main__':
    unittest.main()
