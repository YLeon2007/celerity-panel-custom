"""Local CAS, typed-plan and cold-journal regressions (no daemons)."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from rebuildMembershipJournal import MembershipJournal, image_pin, observe
from rebuildMembershipPlan import API, API_PORT, MembershipPlan, NamedUser, VISION
from rebuildMembershipWindow import _Stage, _read
from rebuildTransitMainWindow import WindowError

USERS = (NamedUser('a@example.invalid', '10000000-0000-4000-8000-000000000000'),)


def profiles():
    def doc(rows):
        return json.dumps(rows).encode()
    keep = dict(tag='vless-in', port=19001, listen='127.0.0.1', protocol='vless',
                streamSettings=dict(network='tcp', security='tls'), settings=dict(decryption='none', clients=[
                    dict(email=USERS[0].email, id=USERS[0].uuid, level=0, flow=VISION)]))
    extra = dict(tag='one-extra', port=19002, listen='127.0.0.1', protocol='vless',
                 streamSettings=dict(network='ws', security='none'), settings=dict(decryption='none', clients=[]))
    api = dict(tag=API, port=API_PORT, listen='127.0.0.1', protocol='dokodemo-door', settings=dict(address='127.0.0.1'))
    agent = dict(listen='127.0.0.1:19003', data_dir='/unused', xray_api=f'127.0.0.1:{API_PORT}',
                 inbound_tag='vless-in', token='fixture-only', inbounds=[dict(tag='vless-in', flow=VISION)])
    before = dict(inbounds=[api, keep], unrelated=dict(field=0))
    after = dict(before, inbounds=[api, keep, extra])
    next_agent = dict(agent, inbounds=[*agent['inbounds'], dict(tag='one-extra', flow='')])
    return dict(tag='one-extra', main_before=doc(before), agent_before=doc(agent),
                main_after=doc(after), agent_after=doc(next_agent))


class PlanTest(unittest.TestCase):
    def test_seed_only_new_handler_keep_exact_retained_clients(self):
        inputs = profiles()
        result = json.loads(MembershipPlan(**inputs).frozen_main(inputs['main_before'], USERS))
        before = json.loads(inputs['main_before'])
        self.assertEqual(result['inbounds'][:-1], before['inbounds'])
        self.assertEqual(result['inbounds'][-1]['settings']['clients'], [dict(id=USERS[0].uuid, email=USERS[0].email, level=0)])

    def test_foreign_keys_case_alias_flow_and_typed_retained_delta(self):
        for image, mutate in (
            ('agent_after', lambda doc: doc.update(data_dir='/elsewhere')),
            ('agent_after', lambda doc: doc.update(XRAY_API=doc['xray_api'])),
            ('agent_after', lambda doc: doc['inbounds'][-1].update(flow=VISION)),
            ('main_after', lambda doc: doc['unrelated'].update(field=False)),
            ('main_after', lambda doc: doc['inbounds'][-1].update(port=65536)),
            ('main_after', lambda doc: doc['inbounds'][-1]['settings'].update(clients=[{'id': USERS[0].uuid}])),
        ):
            with self.subTest(image=image, case=mutate.__code__.co_firstlineno):
                args = profiles()
                doc = json.loads(args[image])
                mutate(doc)
                args[image] = json.dumps(doc).encode()
                with self.assertRaises(WindowError):
                    MembershipPlan(**args)

    def test_drain_refuses_nonmatching_users_or_protected_state(self):
        args = profiles()
        plan = MembershipPlan(**args)
        with self.assertRaises(WindowError):
            plan.frozen_main(args['main_before'], (NamedUser('other@example.invalid', USERS[0].uuid),))
        doc = json.loads(args['main_before'])
        doc['unrelated']['field'] = False
        with self.assertRaises(WindowError):
            plan.frozen_main(json.dumps(doc).encode(), USERS)


class JournalTest(unittest.TestCase):
    def test_stage_refuses_identical_byte_replacement_and_mode_drift(self):
        for change in ('inode', 'mode'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as root, ExitStack() as stack:
                path = Path(root) / 'main'
                path.write_bytes(b'old')
                stage = _Stage(stack, path, _read(path), b'new')
                if change == 'inode':
                    new = path.with_suffix('.foreign')
                    new.write_bytes(b'old')
                    new.replace(path)
                else:
                    path.chmod(0o640 if path.stat().st_mode & 0o777 != 0o640 else 0o600)
                with self.assertRaises(WindowError):
                    stage.replace(lambda: self.fail('guard should not be called'))
                self.assertEqual(path.read_bytes(), b'old')

    def test_final_guard_failure_keeps_name_and_stage(self):
        with tempfile.TemporaryDirectory() as root, ExitStack() as stack:
            path = Path(root) / 'main'
            path.write_bytes(b'old')
            stage = _Stage(stack, path, _read(path), b'new')
            with self.assertRaisesRegex(OSError, 'authority'):
                stage.replace(lambda: (_ for _ in ()).throw(OSError('authority')))
            self.assertEqual(path.read_bytes(), b'old')
            self.assertEqual((path.parent / stage.name).read_bytes(), b'new')

    def test_sigkill_after_real_replace_keeps_pending_and_refuses_replay(self):
        with tempfile.TemporaryDirectory() as root:
            slot, main = Path(root) / 'operation', Path(root) / 'main'
            main.write_bytes(b'old')
            worker = '''
import os, signal, sys
from contextlib import ExitStack
from pathlib import Path
from rebuildMembershipJournal import MembershipJournal, image_pin
from rebuildMembershipWindow import _Stage, _read
slot, main = map(Path, sys.argv[1:])
with MembershipJournal(slot) as journal, ExitStack() as stack:
    journal.prepare({'before-main': b'old', 'before-agent': b'a', 'template-main': b'new', 'template-agent': b'b'}, {})
    journal.pending('stop-agent'); journal.ack('stop-agent', {})
    journal.pending('capture'); journal.ack('capture', {}, artifacts={'drained-main': b'old', 'desired-main': b'new'})
    stage = _Stage(stack, main, _read(main), journal.open_artifact('desired-main'))
    journal.pending('replace-main', {'before': image_pin(stage.before), 'staged': image_pin(stage.image)})
    stage.replace(lambda: None)
    os.kill(os.getpid(), signal.SIGKILL)
'''
            env = {'PYTHONPATH': str(Path(__file__).resolve().parents[1])}
            status = subprocess.run([sys.executable, '-B', '-c', worker, slot, main], env=env, timeout=5).returncode
            self.assertEqual(status, -signal.SIGKILL)
            self.assertEqual(main.read_bytes(), b'new')
            seen = observe(slot)
            self.assertEqual(seen, dict(outcome='UNKNOWN', pending='replace-main',
                                        acknowledged=['stop-agent','capture'], artifacts_verified=True))
            with self.assertRaises(FileExistsError), MembershipJournal(slot):
                self.fail('slot was reused')
            self.assertEqual(observe(slot), seen)
            # Same-byte replacement invalidates the observed artifact generation.
            artifact = slot / 'desired-main'
            other = slot / 'foreign'
            other.write_bytes(artifact.read_bytes())
            other.chmod(0o600)
            other.replace(artifact)
            self.assertFalse(observe(slot)['artifacts_verified'])


if __name__ == '__main__':
    unittest.main()
