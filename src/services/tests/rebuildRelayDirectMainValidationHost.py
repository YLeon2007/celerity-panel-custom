"""Socket-free DIRECT MAIN validation against the real local Xray composer."""
from copy import deepcopy
from pathlib import Path
import hashlib
import json
import os
import runpy
import subprocess
import unittest
from unittest.mock import patch


SOURCE = Path(__file__).resolve().parents[1] / 'rebuildRelayDirectHost.py'
NODE = '3'.zfill(24)
TPROXY = 12345
TAG = 'relay-l2tp-x-' + '5'.zfill(24)
PREFIX = 'rebuild-account-exit-' + '5'.zfill(24) + '-'
STOCK_SHA256 = '25dbc963a5596e17ccc98ef2e0b600e5ab7960a9767e1e4b9f3e47f43b12ee8a'

# The resolver selects explicit compiled edges; use the actual composer for
# ingress, guards, denies, reverse/forward policy, and allocated port order.
COMPOSE = r'''
const { composeRebuildProfilesWithAccountExits: compose } =
    require('./src/modules/relay-l2tp/tests/helpers/rebuildComposerFixture');
const id = n => n.toString(16).padStart(24, '0');
const node = (n, cascadeRole, extra) => ({ _id: id(n), cascadeRole, type: 'xray', active: true,
    ip: `192.0.2.${n}`, port: 23000 + n, xray: { security: 'none', transport: 'tcp', inboundTag: `client-${n}` }, ...extra });
const link = (n, source, target, extra) => ({ _id: id(n), portalNode: id(source), bridgeNode: id(target), active: true,
    tunnelPort: 13000 + n, tunnelUuid: `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`, tunnelEncryption: 'none', ...extra });
const row = (n, exit, relayGeo) => ({ ipAddress: `10.255.1.${n}`, exit: { nodeId: id(exit), relayGeo } });
function fixture(rows) {
    const { profiles, accountPortMapByRelay } = compose({
        nodes: [node(1, 'portal'), node(3, 'relay', { aclRules: ['reject(denied.invalid)', 'reject(198.51.100.8)'] }),
            node(5, 'bridge'), node(6, 'bridge')],
        links: [link(11, 1, 3, { mode: 'forward' }), link(13, 3, 5),
            link(14, 3, 6, { mode: 'forward', geoRouting: { enabled: true, domains: ['full:geo.invalid'], geoip: ['ru'] } })],
        followRelayStates: [{ node: id(3), desiredState: 'installed', status: 'installed', routingMode: 'follow-relay',
            routingVersion: 1, secretRevision: 1, tproxyPort: 12345 }],
        controlPlaneAddresses: ['panel.invalid', '192.0.2.100'], accountExitsByRelay: { [id(3)]: rows },
        resolveAccountExit(graph, relay, exit) {
            const defaultLink = graph.byLinkId.get(id(exit.nodeId === id(5) ? 13 : 14));
            return { path: [defaultLink], defaultLink, geoLinks: exit.relayGeo ? graph.byNodeId.get(relay).geoLinks : [] };
        },
    });
    const configs = profiles.filter(p => p.nodeId === id(3));
    return { main: configs[0].config, bridge: configs[1].config,
        ports: [...new Set((accountPortMapByRelay.get(id(3)) ?? []).map(x => x.port))].sort((a, b) => a - b) };
}
console.log(JSON.stringify([fixture([]), fixture([row(4, 5, true)]),
    fixture([row(4, 5, true), row(5, 5, false), row(6, 6, false), row(7, 5, true)])]));
'''


class MainValidation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.h = runpy.run_path(os.environ.get('DIRECT_MAIN_VALIDATION_TEST_SOURCE', str(SOURCE)))
        raw = subprocess.check_output(['node', '-e', COMPOSE], cwd=SOURCE.parents[2], timeout=10,
                                      env={'PATH': os.environ['PATH'], 'LC_ALL': 'C'})
        cls.stock, cls.single, cls.multiple = json.loads(raw)

    def entry(self, cfg):
        return self.h['entry'](json.dumps(cfg, separators=(',', ':')).encode(), 0o640, 1234)

    def subtract(self, cfg, side, tproxy=TPROXY):
        record = self.entry(cfg)
        current = self.h['unique_profile'](record)
        out = self.h['subtract_follow_relay'](record, current, deepcopy(side), NODE, tproxy)
        self.assertEqual({**out[0]['main'], 'data': record['data']}, record)
        return out

    def test_stock_subtraction_bytes_and_empty_ports(self):
        out = self.subtract(self.stock['main'], self.stock['bridge'])
        self.assertEqual(hashlib.sha256(self.h['raw'](out[0]['main'])).hexdigest(), STOCK_SHA256)
        self.assertEqual(out[1:], (19209, self.h['X'], []))

    def test_composer_single_and_multiple_subtract_to_exact_stock_bytes(self):
        expected = self.subtract(self.stock['main'], self.stock['bridge'])
        for fixture in (self.single, self.multiple):
            with self.subTest(ports=fixture['ports']):
                got = self.subtract(fixture['main'], fixture['bridge'])
                self.assertEqual(got[:3], expected[:3])
                self.assertEqual(got[3], fixture['ports'])
        self.assertEqual(len(self.single['ports']), 1)
        self.assertEqual(len(self.multiple['ports']), 3)
        self.assertEqual(self.multiple['main']['inbounds'][-1]['tag'], TAG + '-no-geo')

    def test_inbound_rejects_noncanonical_shape_or_collisions(self):
        for case in ('tag', 'port-type', 'below', 'above', 'ppp', 'socks', 'duplicate-port', 'duplicate-tag',
                     'sniffing', 'false', 'protocol', 'listen', 'extra', 'order', 'interleaved', 'main-conflict',
                     'side-conflict', 'side-account'):
            with self.subTest(case=case):
                cfg, side = deepcopy((self.multiple['main'], self.multiple['bridge']))
                rows = cfg['inbounds']
                own = [i for i in rows if i['tag'].startswith('relay-l2tp-x-')]
                row, tproxy = own[0], TPROXY
                if case == 'tag': row['tag'] = row['tag'].upper()
                if case == 'port-type': row['port'] = float(row['port'])
                if case == 'below': row['port'] = 31999
                if case == 'above': row['port'] = 32768
                if case == 'ppp': rows[-5]['port'] = tproxy = row['port']
                if case == 'socks': row['port'] = rows[-4]['port']
                if case == 'duplicate-port': row['port'] = own[1]['port']
                if case == 'duplicate-tag': row['tag'] = own[1]['tag']
                if case == 'sniffing': row['sniffing']['destOverride'].pop()
                if case == 'false': row['sniffing']['routeOnly'] = False
                if case == 'protocol': row['protocol'] = 'socks'
                if case == 'listen': row['listen'] = '127.0.0.1'
                if case == 'extra': row['streamSettings']['sockopt']['mark'] = 2
                if case == 'order': rows[-4], rows[-3] = rows[-3], rows[-4]
                if case == 'interleaved': rows.insert(-1, rows.pop(0))
                if case == 'main-conflict': rows[0]['port'] = str(row['port'] - 1) + '-' + str(row['port'] + 1)
                if case == 'side-conflict': side['inbounds'] = [{'tag': 'other', 'port': row['port']}]
                if case == 'side-account': side['inbounds'] = [deepcopy(row)]
                with self.assertRaisesRegex(self.h['Refusal'], '^CANDIDATE_INVALID$'):
                    self.subtract(cfg, side, tproxy)

    def test_rules_reject_wrong_scope_shape_guard_deny_target_or_order(self):
        for case in ('mixed', 'unscoped', 'wrong-inlet', 'wrong-label', 'unlabelled', 'extra-field', 'guard-drift',
                     'guard-missing', 'guard-swap', 'deny-drift', 'deny-missing', 'deny-target', 'unknown-target',
                     'freedom-target', 'handoff-target', 'empty-geo', 'geo-index', 'geo-order', 'default-missing',
                     'duplicate', 'late', 'outbound-ref', 'orphan-label', 'side-ref'):
            with self.subTest(case=case):
                cfg, side = deepcopy((self.multiple['main'], self.multiple['bridge']))
                rules = cfg['routing']['rules']
                indices = {r['ruleTag'][len(PREFIX):]: i for i, r in enumerate(rules)
                           if r.get('inboundTag') == [TAG] and r.get('ruleTag', '').startswith(PREFIX)}
                guard, deny, geo, default = (rules[indices[k]] for k in ('guard-0', 'deny-0', 'geo-0-domain', 'default'))
                if case == 'mixed': guard['inboundTag'].append('client-3')
                if case == 'unscoped': guard.pop('inboundTag')
                if case == 'wrong-inlet': guard['inboundTag'] = [TAG + '-no-geo']
                if case == 'wrong-label': guard['ruleTag'] = PREFIX + 'guard-00'
                if case == 'unlabelled': guard.pop('ruleTag')
                if case == 'extra-field': guard['network'] = 'tcp'
                if case == 'guard-drift': guard['domain'] = ['full:other.invalid']
                if case == 'guard-missing': rules.remove(guard)
                if case == 'guard-swap': i = indices['guard-0']; rules[i], rules[i + 1] = rules[i + 1], rules[i]
                if case == 'deny-drift': deny['domain'] = ['full:other.invalid']
                if case == 'deny-missing': rules.remove(deny)
                if case == 'deny-target': deny['outboundTag'] = default['outboundTag']
                if case == 'unknown-target': default['outboundTag'] = 'not-present'
                if case == 'freedom-target':
                    default['outboundTag'] = 'escape'
                    cfg['outbounds'].append(dict(tag='escape', protocol='freedom'))
                if case == 'handoff-target': default['outboundTag'] = self.h['FOLLOW_RELAY_HOP']
                if case == 'empty-geo': geo['domain'] = []
                if case == 'geo-index': geo['ruleTag'] = PREFIX + 'geo-2-domain'
                if case == 'geo-order': i = indices['geo-0-domain']; rules[i], rules[i + 1] = rules[i + 1], rules[i]
                if case == 'default-missing': rules.remove(default)
                if case == 'duplicate': rules.insert(indices['default'], deepcopy(default))
                if case == 'late': rules.append(rules.pop(indices['default']))
                if case == 'outbound-ref': cfg['outbounds'][0]['proxySettings'] = {'tag': TAG}
                if case == 'orphan-label': rules.append(dict(type='field', ruleTag=PREFIX + 'default', inboundTag=['client-3'], outboundTag='block'))
                if case == 'side-ref': side['routing']['rules'].append(dict(type='field', ruleTag=PREFIX + 'default', outboundTag='block'))
                with self.assertRaisesRegex(self.h['Refusal'], '^CANDIDATE_INVALID$'):
                    self.subtract(cfg, side)

    def test_udp_check_requires_dedicated_main_tcp_and_udp_on_all_account_ports(self):
        ports = self.multiple['ports']
        cfg = deepcopy(self.multiple['main'])
        cfg['inbounds'].insert(0, dict(tag='retained', protocol='dokodemo-door', listen='127.0.0.3', port=40000,
                                       settings={'network': 'udp'}))
        records = {'main': self.entry(cfg), 'bridge': self.entry(self.multiple['bridge'])}
        main = {'MainPID': '42'}
        account = [(p, a, n, ['42']) for n, a in zip(ports, ('0.0.0.0', '*', '[::]')) for p in ('tcp', 'udp')]
        retained = [('udp', '127.0.0.3', 40000, ['42']), ('udp', '0.0.0.0', 47900, ['42'])]
        check = self.h['apply_udp_check']
        check(records, account + retained, main, None, TPROXY)
        check({'main': self.entry(self.stock['main'])}, retained[1:], main, None, TPROXY)
        for case, bad_rows in {
            'missing-tcp': account[1:], 'missing-udp': account[:1] + account[2:], 'duplicate': account + account[:1],
            'co-owned': [('tcp', '0.0.0.0', ports[0], ['42', '76'])] + account[1:],
            'wrong-bind': [('tcp', '127.0.0.1', ports[0], ['42'])] + account[1:],
            'foreign-extra-udp': [('udp', '127.0.0.1', ports[0], ['76'])] + account,
            'no-owner': [('tcp', '*', ports[0], [])] + account[1:],
        }.items():
            with self.subTest(case=case), self.assertRaisesRegex(self.h['Refusal'], '^RUNTIME_UNPROVED$'):
                check(records, bad_rows + retained, main, None, TPROXY)
        with self.assertRaisesRegex(self.h['Refusal'], '^RUNTIME_UNPROVED$'):
            check(records, account + retained[1:], main, None, TPROXY)

    def test_profile_publication_requires_exact_internal_network_roster_before_any_write(self):
        publish = self.h['publish_apply_profiles']
        h = publish.__globals__
        main, bridge = h['MAIN'], h['BRIDGE']
        # Use exact pins and stage hashes; no file or unit change is allowed.
        original = {main: self.entry(self.stock['main']), bridge: self.entry(self.stock['bridge'])}
        staged = {p + '.rebuild-local.json': {**self.entry(self.multiple[key]), 'mode': 0o600}
                  for key, p in (('main', main), ('bridge', bridge))}
        generation = [1, 2, 3]
        pins = {k: h['file_pin'](original[p], generation) for k, p in (('main', main), ('bridge', bridge))}
        backup = dict(after={k: v[0] for k, v in pins.items()}, before={'units': {}},
                      runtime={'files': {k: v[1] for k, v in pins.items()}})
        request = dict(nodeId=NODE, stageId='local', network={'tproxyPort': TPROXY}, profiles={
            k: h['digest'](h['raw'](staged[p + '.rebuild-local.json'])) for k, p in (('main', main), ('bridge', bridge))})

        class UnitReadBoundary(Exception):
            pass

        with patch.dict(h, dict(read=staged.__getitem__, write=lambda *_: self.fail('unexpected write'),
                                apply_profile_read=lambda p: (original[p], generation),
                                unit=lambda _: (_ for _ in ()).throw(UnitReadBoundary()))):
            request.update(backupId='1' * 32, network={'tproxyPort': TPROXY, 'clientCidr': '10.255.16.0/24'})
            with self.assertRaisesRegex(h['Refusal'], '^CANDIDATE_INVALID$'):
                publish(request, None, None, backup, None)


if __name__ == '__main__':
    unittest.main()
