"""Managed Add publication acceptance; synthetic projection fixtures, no VMs."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import vm_fork_snapshot as snapshot
import vm_panel


ROLES = ('P', 'R1', 'R2', 'A', 'B')
# An owned leg can sort before the selected primary anchor in actual Mongo.
NODES = dict(zip(ROLES, (f'{n:024x}' for n in (3, 5, 2, 4, 1))))
ANCHOR = f'{15:024x}'
PAIR = [('P', 'R1'), ('P', 'R2'), ('R1', 'A'), ('R1', 'B'), ('R2', 'A'), ('R2', 'B')]
OLD = {'version': '26.3.27', 'digest': '8255dd939c34cf966cc91517b6324dd3c8d0bcf49ffac8beca049a38c46845ed'}
NEW = {'version': '26.11.9', 'digest': 'e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d'}
OPEN = 'a' * 32


def frame(updated=(), *, pinned=False):
    ids = sorted(NODES.values())
    rows = sorted([[ANCHOR if i == 0 else f'{i + 6:024x}', NODES[a], NODES[b], OPEN, 'c'*64, 'd'*64]
                   for i, (a, b) in enumerate(PAIR)])
    identities = sorted([[node, (NEW if role not in ('P', 'R2') or role in updated else OLD).copy()]
                         for role, node in NODES.items()]) if updated or pinned else []
    return {'anchor': ANCHOR, 'scopeId': rows[0][0], 'generation': 'b'*32 if updated else OPEN,
            'nodes': [[node, '1'*64] for node in ids], 'links': rows,
            'profiles': [{'nodeId': node, 'profile': profile, 'sha256': '2'*64}
                         for node in ids for profile in ('bridge', 'main')],
            'versions': [], 'coreIdentities': identities, 'publicationSha256': '3'*64, 'locks': 0}


class Successor(unittest.TestCase):
    def test_original_add_without_core_pins_and_exact_stock_successor(self):
        snapshot.verify_successor(frame(), frame(('P', 'R2')), nodes=NODES)

    def test_opening_pins_are_preserved_for_unselected_roles(self):
        before, after = frame(pinned=True), frame(('P', 'R2'))
        for value in (before, after):
            value['versions'] = [[NODES['R2'], dict(value['coreIdentities'])[NODES['R2']]['version']]]
            dict(value['coreIdentities'])[NODES['A']].update(version='26.5.9', digest='7'*64)
        snapshot.verify_successor(before, after, nodes=NODES)
        dict(after['coreIdentities'])[NODES['A']]['digest'] = '4'*64
        with self.assertRaises(snapshot.Hold):
            snapshot.verify_successor(before, after, nodes=NODES)

    def test_stale_generation_and_partial_or_substituted_core_hold(self):
        for edit in (lambda a: a.update(generation=OPEN),
                     lambda a: dict(a['coreIdentities'])[NODES['R2']].update(OLD),
                     lambda a: dict(a['coreIdentities'])[NODES['P']].update(digest='c'*64),
                     lambda a: dict(a['coreIdentities'])[NODES['P']].update(version=OLD['version']),
                     lambda a: a['coreIdentities'].reverse(),
                     lambda a: a['coreIdentities'][0].__setitem__(0, 'f'*24)):
            after = frame(('P', 'R2'))
            edit(after)
            with self.assertRaises(snapshot.Hold):
                snapshot.verify_successor(frame(), after, nodes=NODES)

    def test_profile_link_role_and_closed_shape_substitutions_hold(self):
        for edit in (lambda a: a['profiles'][0].update(sha256='4'*64),
                     lambda a: a['profiles'][0].update(extra='not-public'),
                     lambda a: a['links'][0].__setitem__(2, NODES['B']),
                     lambda a: a['links'][0].__setitem__(5, '4'*64),
                     lambda a: a['nodes'][0].__setitem__(1, '4'*64),
                     lambda a: a.update(publicationSha256='4'*64),
                     lambda a: a.update(locks=1), lambda a: a.update(locks=False),
                     lambda a: a.update(unknown='not-public'),
                     lambda a: a.update(versions=[[NODES['P'], NEW['version']]])):
            after = frame(('P', 'R2'))
            edit(after)
            with self.assertRaises(snapshot.Hold):
                snapshot.verify_successor(frame(), after, nodes=NODES)
        with self.assertRaises(snapshot.Hold):
            snapshot.verify_successor(frame(), frame(('P', 'R2')), nodes={**NODES, 'P': NODES['R2'], 'R2': NODES['P']})

    def test_prior_core_attestation_does_not_make_old_add_epoch_fresh(self):
        before, after = frame(pinned=True), frame(('P', 'R2'))
        before['generation'] = 'c'*32
        after['generation'] = OPEN
        with self.assertRaises(snapshot.Hold):
            snapshot.verify_successor(before, after, nodes=NODES)


class Observer(unittest.TestCase):
    def binding(self):
        db = 'c3_testb_' + 'e'*24
        return dict(uri=f'mongodb://{vm_panel.LO}:{vm_panel.PORTS["mongo"]}/{db}?replicaSet=testb_{db[-24:]}&w=majority',
                    db=db, replica='d'*24, verify=lambda: None, anchor=ANCHOR, nodes=NODES.copy())

    def test_guarded_runtime_exact_binding_and_copied_roster(self):
        opts = self.binding()
        verify = opts['verify'] = Mock()
        read = snapshot.majority_reader(Path('/test-runtime'), Path('/test-app'), {}, 2150, **opts)
        opts['nodes']['P'] = 'f'*24
        def run(args, **kw):
            self.assertEqual(verify.call_count, 1)
            self.assertEqual(args[:2], [Path('/test-runtime/bin/node'), '-e'])
            self.assertEqual(kw['cwd'], Path('/test-app'))
            self.assertEqual((kw['user'], kw['group'], kw['extra_groups']), (2150, 2150, ()))
            self.assertEqual(json.loads(kw['input'])['nodes'], NODES)
            self.assertNotIn(opts['uri'], str(args))
            return SimpleNamespace(returncode=0, stdout=json.dumps(frame()).encode(), stderr=b'')
        with patch.object(snapshot.subprocess, 'run', side_effect=run):
            self.assertEqual(read(4), frame())
        self.assertEqual(verify.call_count, 2)

    def test_binding_refuses_before_subprocess(self):
        for key, val in [('uri', 'mongodb://127.0.0.1:1'), ('db', 'foreign'), ('replica', ['d'*24]),
                         ('anchor', ANCHOR+'\n'), ('nodes', {**NODES, 'P': NODES['R1']}), ('verify', None)]:
            opts = self.binding()
            opts[key] = val
            with patch.object(snapshot.subprocess, 'run') as run, self.assertRaises(snapshot.Hold):
                snapshot.majority_reader(Path('/x'), Path('/y'), {}, None, **opts)
            run.assert_not_called()

    def test_invalid_or_untrusted_output_and_failed_child_are_redacted(self):
        bad = deepcopy(frame())
        bad['anchor'] = '5'*24
        for result in (SimpleNamespace(returncode=1, stdout=b'private value', stderr=b'private value'),
                       SimpleNamespace(returncode=0, stdout=b'{}' * 32768, stderr=b''),
                       SimpleNamespace(returncode=0, stdout=json.dumps(bad).encode(), stderr=b''),
                       SimpleNamespace(returncode=0, stdout=b'{"anchor":"a","anchor":"b"}', stderr=b''),
                       subprocess.TimeoutExpired(['private value'], 1, stderr=b'private value')):
            opts = self.binding()
            verify = opts['verify'] = Mock()
            read = snapshot.majority_reader(Path('/x'), Path('/y'), {}, None, **opts)
            effect = [result] if isinstance(result, Exception) else None
            with patch.object(snapshot.subprocess, 'run', side_effect=effect, return_value=result), self.assertRaises(snapshot.Hold) as refused:
                read(4)
            self.assertNotIn('private value', str(refused.exception))
            self.assertEqual(verify.call_count, 2)


if __name__ == '__main__':
    unittest.main()
