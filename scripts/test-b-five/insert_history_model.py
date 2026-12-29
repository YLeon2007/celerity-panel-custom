"""Historical offline observation model; never seeded or mounted by the launcher."""
from contextlib import contextmanager
from dataclasses import dataclass
from queue import Empty
import time

from topology_window import hexstr
from vm_five_insert import Hold, need
import vm_fork_ppp as ppp
from vm_timing import scaled


@dataclass(frozen=True)
class Sample:
    nonce: str
    path: tuple            # actual roles, never the scheduled path
    status: str            # ok or miss (completed on the owned wire)
    digest: str
    ppp_epoch: ppp.LacEpoch | None = None  # private join; not a published row field


class ProbeWindow:
    """Join subscriber Main/Geo and an independently attributed PPP lane.

    open_samples(phase, deadline) enters a bounded context yielding a queue of
    (lane, observation_monotonic, Sample) or a producer exception. The producers
    run while the P owner is in HTTP; they never use the owner's PanelSession.
    For a native window, successful context exit must join the original producer.
    """

    def __init__(self, open_samples, record, *, ppp_epoch=None):
        self.open_samples, self.record = open_samples, record
        need(ppp_epoch is None or type(ppp_epoch) is ppp.LacEpoch, 'PPP_SCOPE')
        self.ppp_epoch = ppp_epoch
        self.nonces = set()

    @contextmanager
    def _joined_samples(self, phase, deadline):
        failure = None
        with self.open_samples(phase, deadline) as receipts:
            try:
                yield receipts
            except BaseException as exc:
                failure = exc
                raise
        # The producer owns its cleanup, not the consumer's STOP decision.
        if failure is not None:
            raise failure

    def __call__(self, phase, before, after, write, deadline):
        lanes = ('default','geo','ppp')
        need(set(before)==set(after)==set(lanes) and all(before[lane] and after[lane] for lane in lanes),
             'FLOW_SCOPE')
        last_ok, interruptions, stamps, switched = {}, {}, {}, set()
        ppp_during = False
        receipt_floor = None
        opening = time.monotonic()
        with self._joined_samples(phase,deadline) as receipts:
            def next_one(writing=None, settled=None, *, ready_only=False):
                nonlocal ppp_during
                left = deadline-time.monotonic()
                need(left>0, 'FLOW_NOT_RESTORED')
                try:
                    item = receipts.get(timeout=0 if ready_only else min(.25,left))
                except Empty:
                    return
                if isinstance(item,BaseException):
                    raise item
                lane, at, s = item
                need(lane in lanes and type(at) in (int,float) and opening<=at<=time.monotonic() and
                     at>stamps.get(lane,0) and type(s) is Sample and hexstr(s.nonce,32) and
                     s.nonce not in self.nonces and hexstr(s.digest,64), 'FLOW_RECEIPT')
                # An observer/generation loss is a STOP, even if the payload
                # producer also reports a completed miss on the old socket.
                epoch = self.ppp_epoch if lane == 'ppp' else None
                need(type(s.ppp_epoch) is type(epoch) and s.ppp_epoch == epoch, 'PPP_SESSION_CHANGED')
                self.nonces.add(s.nonce)
                stamps[lane] = at
                b,a = before[lane],after[lane]
                paths = (b,) if writing is None or at<writing else (a,) if at>=settled or lane in switched else (b,a)
                if s.status=='ok':
                    need(type(s.path) is tuple and s.path and s.path in paths, 'FLOW_WRONG_PATH')
                    if a!=b and s.path==a:
                        switched.add(lane)
                    if interruptions.get(lane) and interruptions[lane][-1][-1] is None:
                        interruptions[lane][-1][-1] = at
                    last_ok[lane] = at
                else:
                    need(s.status=='miss' and s.path==(), 'FLOW_UNPROVED')
                    need(writing is not None and at>=writing, 'FLOW_OPENING')
                    episodes = interruptions.setdefault(lane,[])
                    if episodes and episodes[-1][-1] is None:
                        episodes[-1][2] = at
                    else:
                        episodes.append([last_ok.get(lane),at,at,None])
                if epoch is not None and writing is not None and writing < at < receipt_floor:
                    ppp_during = True
                self.record(dict(kind='insert-flow',phase=phase,lane=lane,status=s.status,path=s.path,
                                 evidenceSha256=s.digest,observedNs=round(at*1e9)))
                target = b if writing is None else a
                ready = s.status=='ok' and s.path==target and (
                    settled is None or at>=settled)
                return lane, ready

            def collect(writing=None, settled=None):
                ready = set()
                while len(ready)<len(lanes):
                    result = next_one(writing,settled)
                    if result is not None:
                        lane, valid = result
                        if valid:
                            ready.add(lane)
                        else:
                            ready.discard(lane)

            collect()
            writing = settled = None

            def before_dispatch():
                if self.ppp_epoch is not None:
                    # The original R1/P fence can take time. Do not submit
                    # while an already delivered sampler failure is pending.
                    for _ in range(64):
                        if next_one(ready_only=True) is None:
                            break
                    else:
                        raise Hold('FIVE_INSERT_FLOW_BACKLOG')

            def dispatch():
                nonlocal writing
                # Timestamp only after the original request bytes were sent.
                need(writing is None and time.monotonic() < deadline, 'FLOW_DISPATCH')
                writing = time.monotonic()

            def reply(body_read_start):
                nonlocal settled, receipt_floor
                now = time.monotonic()
                need(writing is not None and settled is None and type(body_read_start) in (int,float) and
                     writing <= body_read_start <= now < deadline, 'FLOW_REPLY')
                receipt_floor, settled = body_read_start, now

            if self.ppp_epoch is None:
                dispatch()
                write()
                reply(time.monotonic())
            else:
                write(before_dispatch=before_dispatch, on_dispatch=dispatch, on_reply=reply)
                need(settled is not None, 'FLOW_REPLY')
            collect(writing,settled)
        # The original context has joined its producer. Consume its final
        # queued frames, including a STOP queued after the first three OKs.
        # No tail may leave an open interruption or advance the writer.
        if self.ppp_epoch is not None:
            for _ in range(64):
                if next_one(writing,settled,ready_only=True) is None:
                    break
            else:
                raise Hold('FIVE_INSERT_FLOW_BACKLOG')
            need(all(row[-1] is not None for episodes in interruptions.values() for row in episodes),
                 'FLOW_NOT_RESTORED')
            need(ppp_during, 'PPP_DURING_UNPROVED')
        for lane in lanes:
            self.record(dict(kind='insert-interruption',phase=phase,lane=lane,
                             boundsNs=[[None if t is None else round(t*1e9) for t in row]
                                       for row in interruptions.get(lane,[])]))
