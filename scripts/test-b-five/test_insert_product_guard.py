"""Post-DELETE R1 guard contract and safe refusal on the real profile shape."""
from copy import deepcopy
from dataclasses import make_dataclass
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

import insert_product_fixture as product
import vm_fork_ppp as ppp
import vm_fork_traffic as traffic
import vm_five_insert as insert
import vm_guest as guest


class ProductGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cards = {role:f'{i:024x}' for i,role in enumerate(traffic.ADDRESSES,1)}
        cls.wires = [[a,b,port,f'{i:08x}'] for i,((a,b),port) in enumerate(traffic.INSERT_PORTS.items(),1)
                     if (a,b) in traffic.INSERT_POST_DELETE]
        cls.image = product.profiles(cls.cards,cls.wires)
        cls.l2tp = 'relay-l2tp-'+cls.cards['R1']
        cls.b = traffic.ADDRESSES['B']

    def test_two_stock_denies_are_scoped_and_all_five_inventories_pass(self):
        c = self.image['R1']['main']
        rows = [r for r in c['routing']['rules'] if self.b in r.get('ip',[])]
        self.assertEqual({tuple(r['inboundTag']) for r in rows},{(self.l2tp,),(traffic.L2TP_HANDOFF,)})
        self.assertEqual(len(rows),2)
        self.assertTrue(all(r['outboundTag']==traffic.L2TP_BLOCK for r in rows))
        actual = product.inventory(self.cards,self.wires)
        expected = product.profile_bytes(self.cards,self.wires)
        self.assertEqual({r:{s:v['profile'] for s,v in slots.items()} for r,slots in actual.items()},
                         {r:{s:traffic.digest(raw.encode('utf-8')) for s,raw in slots.items()}
                          for r,slots in expected.items()})

    def test_native_read_joins_five_stock_pairs_to_observed_delete_postimage(self):
        cards, wires = self.cards,self.wires
        native = product.inventory(cards,wires)
        expected, rows = {}, []
        for source,target,port,short in wires:
            lid = short.rjust(24,'0')
            edge = insert.Edge(lid,cards[source],cards[target],port,100 if target=='A' else 50)
            expected[lid] = edge,True
            uuid = '12345678-1234-4123-8123-'+short.rjust(12,'0')
            rows.append(dict(edge.save_body(),id=lid,source=edge.source,target=edge.target,reserved=False,
                geoRouting=dict(enabled=True,domains=['full:geo.example.invalid'],geoip=[]) if target=='A' else None,
                applied=dict(listener=edge.source,mode='reverse',protocol='vless',port=port,uuid=uuid),
                tunnelUuid=uuid,epoch=short*4,businessSha256=short*8,mainSha256=native[source]['main']['profile']))
        def pin(card):
            data = dict(_id=card.rjust(43,'0'))
            return dict(settings=data,telemetry={},settingsSha256=traffic.digest(traffic.encode(data)[:-1]),
                        telemetrySha256=traffic.digest(b'{}'))
        dto = dict(locks=0,profileSnapshots=[],links=rows,insert=dict(forbidden=[1,1,0,0],
                   cardPins=[[c,pin(c)] for c in cards.values()]),cards=[dict(id=cards[r],name=r,
                   address=traffic.ADDRESSES[r],kind=k,active=True) for r,k in zip(cards,
                   ('portal','relay','relay','bridge','bridge'),strict=True)])
        plan = SimpleNamespace(portal=cards['P'],primary=cards['R1'],reserve=cards['R2'],geo=cards['A'],
                               default=cards['B'],geo_target=SimpleNamespace(host='geo.example.invalid'))
        initial = [(b,a,p,s.rjust(24,'0'),'1'*64) for a,b,p,s in wires if (a,b) in insert.STOCK]
        epoch = make_dataclass('Epoch',[('pid',int),('start_ticks',int),('ifindex',int),('socket_inode',int),('ids',list)])
        watch = SimpleNamespace(epoch=epoch(40,5,4,3,[1,2,3,4]),inventory=Mock(),check=Mock())
        def observe(actual,_end,*,tproxy,r1_id):
            self.assertEqual({tuple(w) for w in actual},{tuple(w) for w in wires})
            self.assertEqual(r1_id,cards['R1'])
            return product.inventory(cards,actual)
        retain = Mock()
        read = insert.NativeRead(SimpleNamespace(bind_observer=lambda *_a,**_k:lambda _:dto),
            SimpleNamespace(insertion_inventory=observe),SimpleNamespace(plan=plan,links=initial),retain,
            owner=SimpleNamespace(links=initial),watch=watch,tproxy=None,record=Mock())
        s = read(expected,time.monotonic()+10)
        self.assertEqual(s.native,native)
        retain.assert_called_once()
        payload = traffic.decode(retain.call_args.args[1])
        self.assertEqual(payload['native'],native)
        self.assertEqual(set(payload['links']),set(expected))
        with self.assertRaisesRegex(insert.Hold,'LIVE_MAIN_PIN'):
            rows[0]['mainSha256'] = 'e'*64
            read(expected,time.monotonic()+10)
        retain.assert_called_once()

    def test_refuses_wrong_target_scope_fields_collision_and_any_outbound(self):
        for scenario in ('forward-rule','blackhole-shape','duplicate','portal-collision','bridge-collision',
                         'mixed','foreign','extra','missing-inlet','missing-handoff','inbound-renamed',
                         'joint-handoff-port','handoff-settings','handoff-sniffing',
                         'wrong-pin','vless-dial','address-on-blackhole','mapped-dial','bridge-slot'):
            with self.subTest(scenario=scenario):
                pair = deepcopy(self.image['R1'])
                c = pair['main']
                out = next(r for r in c['outbounds'] if r['tag']==traffic.L2TP_BLOCK)
                index, row = next((i,r) for i,r in enumerate(c['routing']['rules']) if self.b in r.get('ip',[]))
                keyword = self.l2tp
                expected_rule, expected_slot = index, 'main'
                secret = 'syntheticPrivateSentinel'
                if scenario=='forward-rule':
                    row['outboundTag'] = 'freedom'
                    c['outbounds'].append({'tag':'freedom','protocol':'freedom'})
                elif scenario=='blackhole-shape':
                    out.update(protocol='freedom')
                elif scenario=='duplicate':
                    c['outbounds'].append(dict(out))
                elif scenario.endswith('-collision'):
                    reverse = 'portals' if scenario.startswith('portal') else 'bridges'
                    c.setdefault('reverse',{}).setdefault(reverse,[]).append({'tag':traffic.L2TP_BLOCK})
                elif scenario=='mixed':
                    row['inboundTag'].append('vless-in')
                elif scenario=='foreign':
                    row['inboundTag'] = ['relay-l2tp-'+'f'*24]
                elif scenario=='extra':
                    row.update(extra=secret)
                    row[secret] = secret
                elif scenario in ('missing-inlet','missing-handoff'):
                    scope = self.l2tp if scenario=='missing-inlet' else traffic.L2TP_HANDOFF
                    c['inbounds'] = [r for r in c['inbounds'] if r['tag']!=scope]
                    if scenario=='missing-handoff':
                        expected_rule = next(i for i,r in enumerate(c['routing']['rules'])
                            if self.b in r.get('ip',[]) and r['inboundTag']==[scope])
                elif scenario=='inbound-renamed':
                    next(r for r in c['inbounds'] if r['tag']==self.l2tp)['tag'] = 'relay-l2tp-'+'f'*24
                elif scenario.startswith('handoff-') or scenario=='joint-handoff-port':
                    expected_rule = next(i for i,r in enumerate(c['routing']['rules'])
                        if self.b in r.get('ip',[]) and r['inboundTag']==[traffic.L2TP_HANDOFF])
                    inlet = next(r for r in c['inbounds'] if r['tag']==traffic.L2TP_HANDOFF)
                    if scenario=='joint-handoff-port':
                        old_port = inlet['port']
                        inlet['port'] = 18000+(old_port-18000+1)%2000
                        server, = next(r for r in c['outbounds']
                            if r['tag']=='rebuild-l2tp-handoff')['settings']['servers']
                        server['port'] = inlet['port']
                    elif scenario=='handoff-settings':
                        inlet['settings']['udp'] = 1
                    else:
                        inlet['sniffing']['destOverride'] = ['http','tls']
                elif scenario=='wrong-pin':
                    keyword = 'relay-l2tp-'+'f'*24
                elif scenario=='address-on-blackhole':
                    out.update(settings={'address':self.b})
                    expected_rule = None
                else:
                    slot = 'bridge' if scenario=='bridge-slot' else 'main'
                    pair[slot]['outbounds'].append(dict(tag=secret,protocol='vless',settings={
                        'address':'[::ffff:a4d:3906]' if scenario=='mapped-dial' else self.b,'id':secret}))
                    expected_rule,expected_slot = None,slot
                try:
                    if scenario=='wrong-pin':
                        traffic._insert_no_direct_config(c,slot='main',l2tp_tag=keyword)
                    else:
                        product.role_inventory('R1',self.wires,
                            {slot:traffic.encode(config).decode('ascii') for slot,config in pair.items()},
                            r1_id=self.cards['R1'])
                except traffic.NoDirectConfigHold as exc:
                    self.assertEqual((exc.detail['slot'],exc.detail['rule']),(expected_slot,expected_rule))
                    self.assertNotIn(secret,str(exc.detail))
                    self.assertNotIn(self.b,str(exc.detail))
                    if scenario=='extra':
                        self.assertIn('extra',exc.detail['fields'])
                    diagnostic = ppp._lac_failure_item(exc)
                    self.assertEqual(diagnostic['noDirectConfig'],exc.detail)
                    guest.check_lac_failure(dict(primary=diagnostic,cleanup=[]))
                    frame = traffic.refusal_frame(exc)
                    with tempfile.TemporaryFile() as wire_file:
                        wire_file.write(traffic.encode(frame)); wire_file.seek(0)
                        wire = object.__new__(traffic.Wire)
                        wire.__dict__.update(role='R1',buf=bytearray(),gate=lambda:None,output=wire_file)
                        with self.assertRaises(traffic.NoDirectConfigHold) as read:
                            wire.receive(time.monotonic()+2)
                        self.assertEqual(read.exception.detail,exc.detail)
                else:
                    self.fail('no-direct check accepted a mutation')
