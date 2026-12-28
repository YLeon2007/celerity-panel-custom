import socket
import unittest
from unittest.mock import patch

import acceptance_170 as obs

A = 'a' * 24
B = 'b' * 24
BOOT = 'c7683439-2f85-42f0-9019-0d121c4b79f0'
BEGIN = b'# BEGIN CELERITY MANAGED L2TP USERS\n'
END = b'# END CELERITY MANAGED L2TP USERS\n'
OLD = b'# fixture\r\n' + BEGIN + b'  # inactive\r\n\n' + END + b'# keep neighbouring lines\r\n'
MODE = (0o600, 0, 0)


def working(secret, extra=b''):
    return OLD + b'\n' + BEGIN + b'"fixture" l2tpd "' + secret + b'" 10.77.50.9\n' + extra + END


class Ports(unittest.TestCase):
    def test_same_numeric_port_can_be_tcp_busy_and_udp_free(self):
        self.assertEqual([name for _, name in socket.if_nameindex()], ['lo'])
        # Simultaneously reserve the same ephemeral port on both protocols.
        with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            tcp.bind(('127.0.0.1', 0))
            port = tcp.getsockname()[1]
            udp.bind(('127.0.0.1', port))
            tcp.listen()
            self.assertEqual(obs.observe_local_listener('tcp', port), 'occupied')
            self.assertEqual(obs.observe_local_listener('udp', port), 'occupied')
            udp.close()
            self.assertEqual(obs.observe_local_listener('udp', port), 'free')
            self.assertEqual(obs.observe_local_listener('tcp', port), 'occupied')
        self.assertEqual(obs.observe_local_listener('tcp', port), 'free')

    def test_status_matrix_and_owner(self):
        for proto, listener, mode in [('tcp', A, 'reverse'), ('udp', B, 'forward')]:
            for state in ('free', 'occupied', 'not-checked'):
                other = 44441 if state == 'occupied' else None
                data = dict(listenerId=listener, protocol=proto, tunnelPort=44440, state=state, suggestedPort=other)
                independent = None if state == 'not-checked' else state
                self.assertEqual(obs.check_port_reply(mode, A, B, proto, 44440, (44441,), independent, data), state)
                for wrong in [dict(data, listenerId=B if listener == A else A), dict(data, state='garbage'),
                              dict(data, extra='not public'), dict(data, suggestedPort=True)]:
                    with self.assertRaises(obs.Hold):
                        obs.check_port_reply(mode, A, B, proto, 44440, (44441,), independent, wrong)
        with self.assertRaises(obs.Hold):
            obs.check_port_reply('reverse', A, B, 'tcp', 44440, (), None,
                                 dict(listenerId=A, protocol='tcp', tunnelPort=44440, state='free', suggestedPort=None))

    def test_failed_or_malformed_ss_is_not_free(self):
        with patch.object(obs, 'run', side_effect=TimeoutError('private detail')):
            with self.assertRaisesRegex(obs.Hold, '^PORT_OBSERVER_UNAVAILABLE$'):
                obs.observe_local_listener('udp', 44440)
        for line in [b'udp UNCONN 0 0 127.0.0.1:44441 0.0.0.0:*\n', b'tcp LISTEN 0 128 127.0.0.1:44440 0.0.0.0:*\n', b'garbled\n']:
            with patch.object(obs, 'run', return_value=type('Reply', (), {'stdout': line, 'returncode': 0})()):
                with self.assertRaisesRegex(obs.Hold, '^PORT_OBSERVER_REPLY$'):
                    obs.observe_local_listener('udp', 44440)


class Chap(unittest.TestCase):
    def test_only_before_sync_and_remove_with_exact_prefix(self):
        before, after = working(b'fixture-before'), working(b'fixture-after')
        self.assertEqual(obs.check_chap_lifecycle(OLD, (before, MODE), (after, MODE), (OLD + b'\n', MODE)),
                         {'inactivePrefixPreserved': True, 'workingBlockChanged': True, 'workingBlockRemoved': True})

    def test_rejects_prefix_mode_extra_or_missing_pairs(self):
        before, after = working(b'fixture-before'), working(b'fixture-after')
        for wrong in (after.replace(b'keep', b'lose'), after + BEGIN + END, after[:-1],
                      after.replace(BEGIN, b' ' + BEGIN, 1), OLD + b'\n', before):
            with self.assertRaises(obs.Hold):
                obs.check_chap_lifecycle(OLD, (before, MODE), (wrong, MODE), (OLD + b'\n', MODE))
        for removed in (OLD, b'', OLD + b'\n' + BEGIN + END):
            with self.assertRaises(obs.Hold):
                obs.check_chap_lifecycle(OLD, (before, MODE), (after, MODE), (removed, MODE))
        with self.assertRaises(obs.Hold):
            obs.check_chap_lifecycle(OLD, (before, MODE), (after, (0o640, 0, 0)), (OLD + b'\n', MODE))

    def test_old_block_cannot_contain_an_active_row(self):
        preimage = OLD.replace(b'  # inactive', b'"fixture" l2tpd "x" 10.77.50.10')
        before = working(b'old').replace(OLD, preimage)
        after = working(b'new').replace(OLD, preimage)
        with self.assertRaises(obs.Hold):
            obs.check_chap_lifecycle(preimage, (before, MODE), (after, MODE), (preimage + b'\n', MODE))


class Ppp(unittest.TestCase):
    def test_zero_one_many_and_unknown_distinct(self):
        for n in range(3):
            v = (BOOT, tuple((9+i, 10, 25+i) for i in range(n)))
            self.assertEqual(obs.check_ppp_reply(A, v, v, {'nodeId': A, 'activeSessions': n}), n)
        self.assertIsNone(obs.check_ppp_reply(A, None, None, {'nodeId': A, 'activeSessions': None}))
        for left, right, answer in [
            ((BOOT, ((1, 2, 3),)), (BOOT, ((1, 2, 4),)), 1),
            ((BOOT, ((1, 2, 3), (1, 2, 3))), (BOOT, ((1, 2, 3), (1, 2, 3))), 2),
            ((BOOT, ()), (BOOT, ()), False), (None, None, 0), ((BOOT, ()), None, None),
        ]:
            with self.assertRaises(obs.Hold):
                obs.check_ppp_reply(A, left, right, {'nodeId': A, 'activeSessions': answer})
