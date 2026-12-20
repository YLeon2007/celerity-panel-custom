import base64
from hashlib import sha256
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import vm_fork_entry as e
import vm_guest as g


class AssembleTests(unittest.TestCase):
    def test_identify_uses_exact_private_roles_and_refuses_drift(self):
        roles = {k: {'boot': f'aaaaaaaa-aaaa-4aaa-8aaa-{i:012d}', 'dmi': f'dddddddd-dddd-4ddd-8ddd-{i:012d}'}
                 for i,k in enumerate(g.ROLES,1)}
        data = []
        for i,ip in enumerate(g.ROLES.values(),1):
            pub = b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20'+i.to_bytes(32,'big')
            data.append(f'{ip} ssh-ed25519 {base64.b64encode(pub).decode()}')
        fake = SimpleNamespace(roles=roles,remaining=lambda:50)
        drift = False
        calls = []
        def ssh(args, **options):
            role = next(r for r in g.ROLES if args[:-1] == list(g.ssh_argv(r)))
            self.assertEqual(args[-1],e.IDENTITY)
            calls.append(role)
            row = roles[role]
            boot = roles['P']['boot'] if drift and role == 'R2' else row['boot']
            return subprocess.CompletedProcess(args,0,f'{g.ROLES[role].split(".")[-1].zfill(32)}\n{boot}\n{row["dmi"]}\n'.encode(),b'')
        with patch.object(e.provision,'read_owned',return_value=('\n'.join(data)+'\n').encode()),\
             patch.object(e.subprocess,'run',side_effect=ssh):
            found = e.identify(fake,'9'*32,40)
            self.assertCountEqual(calls,g.ROLES)
            self.assertEqual(tuple(row.role for row in found),tuple(g.ROLES))
            self.assertEqual(found[0].host_key_sha256,sha256(base64.b64decode(data[0].split()[-1])).hexdigest())
            drift = True
            with self.assertRaisesRegex(e.Hold,'IDENTITY_GENERATION'):
                e.identify(fake,'8'*32,40)

    def test_witness_must_check_lac_before_arming_exact_carriers(self):
        lac, arm, native = Mock(), Mock(), Mock()
        witness = e.EnrolledWitness(native,SimpleNamespace(arm=arm),lac)
        value = witness.enroll('plan','challenge',5)
        self.assertIs(value,native.enroll.return_value)
        arm.assert_called_once_with(value)
        lac.side_effect = e.Hold('LAC_NOT_UP')
        with self.assertRaisesRegex(e.Hold,'LAC_NOT_UP'):
            witness.flow('flow',5)
        native.flow.assert_not_called()

    def test_insufficient_budget_does_not_open_stock_session_actions(self):
        session = Mock()
        context = SimpleNamespace(roles=g.ROLES,remaining=lambda: 100,record=Mock())
        with self.assertRaisesRegex(e.Hold,'ENTRY_BUDGET'):
            e.run(session,context)
        session.bind_observer.assert_not_called()

    def test_route_witness_emits_the_exact_serial_evidence_shape(self):
        runtime = e.traffic
        sent = []
        def keep(row, deadline, repeat=False):
            raw = runtime.encode(row)
            self.assertEqual(g.check_evidence(sha256(raw).hexdigest(),raw),'route')
            sent.append(row)
        anchor = '1'*24
        fixture = SimpleNamespace(rt=None,deadline=lambda _:10,keep=keep,rows={'P':{'boot':'2'*36}})
        witness = runtime.Witness(fixture,SimpleNamespace(plan=SimpleNamespace(anchor=anchor,dwell_seconds=10)),None,
                                  tproxy=runtime.TproxyPolicy('10.255.193.0/24',100,100),wires=[],read_wires=None)
        witness.enrolled = True
        status = {'activePathId':'reserve','paths':[{'ok':False},{'ok':False}]}
        probes = {'geo':{'error':'timeout','elapsedMs':552},'default':{'error':None,'elapsedMs':12}}
        with patch.object(runtime,'guest'), patch.object(runtime,'route_read',return_value=({},status,'local fixture read',7,6,probes)):
            sample = witness.route(anchor,10,5)
            self.assertEqual(sample.active,'reserve')
            self.assertFalse(sample.reserve_healthy)
        self.assertEqual(sent[0]['nativeRpcSha256'],sha256(b'local fixture read').hexdigest())
        self.assertEqual(sent[0]['reserveProbes'],probes)
        self.assertNotIn('nativeRpcReply',sent[0])
        for malformed in ({'geo':probes['geo']}, probes | {'default':{'error':'some raw exception','elapsedMs':12}},
                          probes | {'geo':{'error':'timeout','elapsedMs':True}}):
            raw = runtime.encode(sent[0] | {'reserveProbes':malformed})
            with self.assertRaisesRegex(RuntimeError,'PANEL_ACTIVATION_PROBE_DIAGNOSTIC'):
                g.check_evidence(sha256(raw).hexdigest(),raw)


if __name__ == '__main__':
    unittest.main()
