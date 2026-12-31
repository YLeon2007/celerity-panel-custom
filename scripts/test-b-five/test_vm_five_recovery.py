import unittest
from concurrent.futures import Future
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

import vm_five_recovery as recovery


class RecoveryModel(unittest.TestCase):
    def test_exact_caller_rosters_reach_real_window_spawn_boundary(self):
        import r1_ppp_runner as runner
        source=Path(runner.__file__).with_name('r1_ppp.py').read_bytes()
        for kind in ('apply','delete'):
            with self.subTest(kind=kind), patch.object(runner.sp,'Popen',side_effect=StopIteration) as spawn:
                labels=recovery.ppp_labels(kind)
                self.assertNotIn('opening',labels)
                self.assertNotIn('closing',labels)
                with self.assertRaisesRegex(RuntimeError,'generator raised StopIteration'):
                    with runner.window(lambda:None,source,recovery.sha(source),boot=uuid(1),dmi=uuid(2),labels=labels):
                        self.fail('unexpected observer birth')
                spawn.assert_called_once()

    def test_joint_window_does_not_arm_a_second_cut(self):
        from vm_timing import scaled
        with self.assertRaisesRegex(RuntimeError,'^FIVE_RECOVERY_BUDGET_BEFORE_SECOND_CUT$'):
            recovery.admit_window(('apply','delete'),scaled(585))
        for kind in ('apply','delete'):
            recovery.admit_window((kind,),scaled(555))

    def test_natural_finish_is_not_panel_cut(self):
        done = Future()
        done.set_result({'status': 'succeeded'})
        with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_FINISHED_BEFORE_CUT'):
            recovery.acquire_journal(Mock(), SimpleNamespace(sent_ns=1, operation_id='op'), done, lambda: 1, 1)

    def test_missing_journal_never_authorizes_signal(self):
        wire = Mock()
        wire.journal.return_value = None
        with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_JOURNAL_MISSING'):
            recovery.acquire_journal(wire, SimpleNamespace(sent_ns=1, operation_id='op'), Future(), lambda: 1, 0)
        wire.journal.assert_not_called()

    def test_early_unlock_is_hold(self):
        with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_EARLY_UNLOCK'):
            recovery.require_retained({'lock': {'locked': False}})

    def test_direct_exit_cannot_count_as_a_probe(self):
        with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_DIRECT_EXIT'):
            recovery.path_guard('default', ['P', 'R1'], 'main')

    def test_lost_receipt_except_original_cut_is_hold(self):
        with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_RECEIPT_LOST'):
            recovery.ack(None, 'delete', 'x', 'succeeded')
        with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_RECEIPT_LOST'):
            recovery.ack({'operationId': 'x', 'kind': 'delete', 'status': 'eof'}, 'delete', 'x', 'succeeded')

    def test_signal_without_original_negative_wait_is_not_a_cut(self):
        with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_CUT_UNPROVED'):
            recovery.kill_guard({'old': panel_pin(0), 'signal': 9, 'wait': 0, 'signalNs': [4, 5]}, panel_pin(0))


def uuid(n):
    return f'565edc76-3eec-44ce-8c5c-{n:012x}'


def panel_pin(n):
    return dict(pid=340+n, start=12+n, namespace=30+n, boot=uuid(1), data=[2, 3], lock=[2, 4])


def modeled_book(kind='apply'):
    import r1_ppp as ppp
    target, relay = 'a'*24, 'b'*24
    h = 'c'*64
    opening, edited = ({'id':target, 'source':relay, 'edited':flag} for flag in (False, True))
    checkpoints = []
    rows=[]
    for i, label in enumerate(recovery.steps_for(kind)):
        t = 1000 + i*100
        phase = recovery.form(label)
        deleting = label.startswith('delete-')
        is_final_delete = deleting and phase=='settled'
        n = 21 if deleting else 11
        op = uuid(n+1 if phase=='settled' else n)
        stage = uuid(n+2)
        state = dict(link=None if is_final_delete else opening if deleting or label in ('opening','apply-settled') else edited,
                     status=dict(operationId=op, stageId=stage, status='succeeded'), lock={'locked':False}, journal=None,
                     neighbors={'d'*24:{}, 'e'*24:{}}, xray={'geoListener':'absent' if is_final_delete else 'main',
                         'main':dict(pid=77, startTicks='13', profileSha256=h)},readNs=[str(t+1),str(t+2)])
        journal=dict(operationId=op, stageId=stage, boot=uuid(2), state='pair', writer={'pid':751},
                     originalWriterGone=False, manifestSha256=h, journalSha256=h)
        lock = dict(locked=True, kind='online-delete' if deleting else 'ordinary', operationId=op, linkId=target,
                    ownerSha256=h)
        if phase in ('down','restarted','action','released','new-preview'):
            state['status']['status']='running'
            state['journal']=dict(journal, originalWriterGone=phase!='down',
                                  state='returned' if phase in ('action','released','new-preview') else 'pair')
        if phase in ('down','restarted') or phase=='action' and deleting:
            state['lock']=lock
        if label in ('opening','edited') or phase=='preview':
            state['status']['operationId']=uuid(5 if label=='opening' or deleting else 6)
        effect={}
        if label=='edited':
            effect['edit']=dict(operationId=uuid(6))
        elif phase in ('preview','new-preview'):
            effect['preview']=dict(operationId=uuid(n+5+(phase=='new-preview')),linkId=target)
        elif phase=='down':
            effect=dict(cut=dict(old=panel_pin(int(deleting)), signal=9, wait=-9, signalNs=[t-8,t-7]), journal=journal,
                        eof=dict(operationId=op, kind=label.split('-')[0], status='eof'), sentNs=t-10,
                        cutBeforeNs=t-9, cutAfterNs=t-5, eofNs=t-6)
        elif phase=='restarted':
            effect=dict(panel=panel_pin(1+int(deleting)), report=dict(operationId=op))
        elif phase=='action':
            effect=dict(actions=[dict(operationId=op, nodeId=relay)], seen=[state],
                        unlock=None if deleting else {'locked':False})
        elif phase=='released':
            effect={'release':dict(operationId=op, state='released', linkState='not-committed') if deleting else
                               dict(operationId=op,state='locally-settled')}
        elif phase=='settled':
            effect={'ack':dict(operationId=op,kind=label.split('-')[0],status='succeeded')}
        traffic=[]
        for j,lane in enumerate(recovery.LANES if phase in recovery.PROBE_STEPS else ()):
            path=['R1','B'] if lane=='ppp' else ['P','R1','A' if lane=='geo' and not label.startswith('delete-') else 'B']
            nonce=f'{i*3+j:032x}'
            proof=dict(path=path, origin=dict(nonce=nonce,gateway=path[-1]), tlsSha256=h,
                       access={r:[['event']] if r in path else [] for r in ('P','R1','R2','A','B')},
                       rawWindowSha256=dict.fromkeys(('P','R1','R2','A','B'),h))
            traffic.append(dict(lane=lane, nonce=nonce, proof=proof, r1Epoch=[77,'13'], r1ProfileSha256=h,
                                atNs=[t+3+j*3,t+4+j*3]))
        rows.append(dict(kind='five-recovery-step', label=label, state=state, effect=effect, traffic=traffic, atNs=[t,t+22]))
    for i,label in enumerate(('opening',*recovery.ppp_labels(kind),'closing')):
        t=rows[i-5]['atNs'][0]+18 if 5 <= i < 5+len(rows) else 20+3*i if i<5 else rows[-1]['atNs'][1]+3*i
        checkpoints.append(dict(label=label, guestNs=40+i, callerBeforeNs=t, callerAfterNs=t+1))
    def proc(binary,pid):
        return dict(pid=pid,startTicks=15,exeDev=1,exeInode=3,exeSha256=ppp.STOCK[binary])
    r1=dict(ifname='ppp0',ifindex=14,netnsInode=55,xl2tpd=dict(proc(ppp.XL,85),invocation='f'*32),pppd=proc(ppp.PPP,86),
            l2tp=dict(socketInode=43,ids=[30,40,10,20],ipv4Mode='pass'))
    return rows, dict(kind='five-recovery-book',schema=recovery.SCHEMA,target=target,r1=relay,steps=[],operation=kind,
                      ppp=dict(pBoot=uuid(1),r1Boot=uuid(2),r1SourceSha256=h,p={'ids':[10,20,30,40]},r1=r1,
                               sshExit=0,callerIntentNs=1,callerJoinedNs=4000,checkpoints=checkpoints))


class BookModel(unittest.TestCase):
    def closed(self, steps, book, root):
        import vm
        def keep(row):
            raw=recovery.encode(row)
            pin=recovery.sha(raw)
            file=root/(pin+'.json')
            file.write_bytes(raw)
            file.chmod(0o600)
            return pin

        book['steps']=[keep(row) for row in steps]
        pin=keep(book)
        ledger={'carriers':[], 'restores':[], 'unwound':False}
        evidence=dict.fromkeys(book['steps'],'five-recovery-step') | {pin:'five-recovery-book'}
        return vm.check_recovery_case(dict(schema=recovery.SCHEMA,bookSha256=pin,operation=book['operation']),ledger,root,evidence,
                                      boots=(uuid(1),uuid(2)),ppp_source='c'*64,operation=book['operation'])

    def test_split_cuts_complete_books_and_refuse_resealed_false_receipts(self):
        rows,book=modeled_book()
        with TemporaryDirectory() as tmp:
            self.closed(rows,deepcopy(book),Path(tmp))
        with TemporaryDirectory() as tmp:
            d,b=modeled_book('delete')
            self.closed(d,b,Path(tmp))
        cases = (
            ('CUT_UNPROVED',lambda r,b:r[3]['effect']['cut'].update(wait=0)),
            ('CUT_UNPROVED',lambda r,b:r[3]['effect'].update(eofNs=r[3]['effect']['cut']['signalNs'][0])),
            ('EARLY_UNLOCK',lambda r,b:r[3]['state'].update(lock={'locked':False})),
            ('DIRECT_EXIT',lambda r,b:r[3]['traffic'][0]['proof'].update(path=['P','R1'])),
            ('RECEIPT_LOST',lambda r,b:r[-1]['effect'].update(ack=None)),
            ('GUEST_GENERATION',lambda r,b:b['ppp'].update(pBoot=uuid(3))),
        )
        for code,mutate in cases:
            with self.subTest(code=code), TemporaryDirectory() as tmp:
                altered,other=deepcopy(rows),deepcopy(book)
                mutate(altered,other)
                with self.assertRaisesRegex(RuntimeError, '^FIVE_RECOVERY_'+code+'$'):
                    self.closed(altered,other,Path(tmp))


if __name__ == '__main__':
    unittest.main()
