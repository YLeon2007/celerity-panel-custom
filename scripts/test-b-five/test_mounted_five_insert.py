#!/usr/bin/env python3
"""Mounted five-insert: use mounted_five_wire.py --mode fixed --insert.

Run in a private loopback-only netns. The stock Window runs through DELETE
with the actual absolute reader and hooks. The stock composer provides the
post-DELETE profiles; host observations, PPP and the cut remain modeled.
A separate suffix preserves the historical
mounted withdrawal roster; it does not exercise native teardown.
Add --insert-rate-control for an independent stock limiter saturation run.
"""
import hashlib
import http.client
import json
from threading import get_ident
import time
from types import SimpleNamespace
from unittest.mock import patch

import topology_window as stock
import vm_five_insert as insert
from insert_product_fixture import inventory


def check(ok, label):
    if not ok:
        raise AssertionError(label)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def trace(ready, state, emit):
    session = SimpleNamespace(check=lambda: end - time.monotonic(), _unknown=False,
                              _spent=set(), _operations=set(), _setup_identity=False,
                              _onboarding_wizard=False, _broadcast_wire=None,
                              _cookie=ready['cookie'], _csrf=ready['csrf'])
    records, calls = [], []
    end = time.monotonic() + 300  # admit the production pre-dispatch reservations
    owner = get_ident()
    stage = 'native-window'
    force_chunked = False
    force_card_drift = False
    pending_fence = None
    framing = None

    def read(_expected=None, _deadline=None):
        # This is the mounted process's independent model-store postimage, not
        # the outgoing Window expectations and not the HTTP response.
        raw = json.loads((state/'insert-model.json').read_bytes())
        cards = raw['cards']
        rows = {r['id']: (stock.Edge(r['id'], r['source'], r['target'], r['port'], r['priority']),
                         r['epoch'], r['businessSha256']) for r in raw['links']}
        return cards, insert.State(tuple(raw['cardPins'][cards[r]] for r in insert.baseline.ROLES),
                                   rows, raw['profiles'], digest(raw))

    cards, before = read()
    opening = {(a, b): next(r[0] for r in before.edges.values()
                            if (r[0].source, r[0].target) == (cards[a], cards[b]))
               for a, b in insert.STOCK}
    old_id=opening['R1','B'].id
    precheck=insert.PRECHECK+old_id

    # CORS can finish OPTIONS before the precheck route itself is reached.
    # This verifies the upstream noStore ordering, not deletion admission.
    conn=http.client.HTTPConnection('127.0.0.1',ready['port'],timeout=4)
    try:
        conn.request('OPTIONS',precheck,headers={'Origin':'http://fixture.invalid',
                      'Access-Control-Request-Method':'GET','Connection':'close'})
        with conn.getresponse() as response:
            cors=dict(group='middleware-control',method='OPTIONS',path=precheck,status=response.status,
                      cacheControl=response.getheader('Cache-Control'),cors=response.getheader('Access-Control-Allow-Origin'),
                      helmet=response.getheader('Referrer-Policy'))
            check(response.read()==b'', 'preflight body')
        emit(cors)
        check((cors['status'],cors['cacheControl'],cors['cors'],cors['helmet'])==
              (204,'no-store','http://fixture.invalid','same-origin'), 'precheck noStore before CORS')
    finally:
        conn.close()

    def body_seen(row, raw):
        row.update(bodyRead=True, finishedNs=time.monotonic_ns(), bodySha256=hashlib.sha256(raw).hexdigest())
        dto = json.loads(raw)
        if type(dto) is not dict:
            return
        row['dtoKeys'] = sorted(dto)
        row['dto'] = {k: dto[k] for k in (
            'allowed', 'desiredSaved', 'executionMode', 'status', 'operationId', 'kind', 'linkId',
            'noChanges', 'transitBlocked', 'transitRefusal', 'scopedModeIssue', 'deleted', 'deleteOutcome') if k in dto}
        if type(dto.get('previewId')) is str:
            row['dto']['previewIdSha256'] = hashlib.sha256(dto['previewId'].encode()).hexdigest()
        if type(dto.get('error')) is dict:
            row['dto']['errorCode'] = dto['error'].get('code')
        if type(dto.get('nodes')) is list:
            row['dto']['nodes'] = [dict(nodeId=n['nodeId'], keys=sorted(n), profiles=n['profiles'])
                                    for n in dto['nodes']]

    class Observe(http.client.HTTPConnection):
        def request(self, method, url, body=None, headers=None, **kwargs):
            check(self.host == '127.0.0.1' and self.port == ready['port'], 'outside mounted listener')
            check(framing is not None, 'no fixed reader')
            self.row = dict(group='insert-window', stage=stage, method=method, path=url,
                            startedNs=time.monotonic_ns(), **framing)
            if body is not None:
                self.row.update(inputKeys=sorted(json.loads(body)), operationId=headers['X-Rebuild-Operation-Id'],
                                inputSha256=hashlib.sha256(body).hexdigest())
            calls.append(self.row)
            if force_chunked:
                check(method=='GET' and url.endswith('/journal'), 'chunked control scope')
                headers = {**headers, 'X-Fixture-Framing':'chunked-journal'}
            if force_card_drift:
                check(method=='GET' and url.endswith('/journal'), 'settings control scope')
                headers = {**headers, 'X-Fixture-Card':'settings-drift'}
            return super().request(method, url, body, headers or {}, **kwargs)

    class ObserveFixed(stock.panel_wire._FixedResponse):
        def fields(self, *, trailers=False):
            fields = super().fields(trailers=trailers)
            if not trailers:
                row = calls[-1]
                values = lambda key: [v.decode('latin-1') for v in fields.get(key.encode('ascii'), ())]
                first = lambda key: next(iter(values(key)), None)
                row.update(status=self.status, chunked=values('transfer-encoding')==['chunked'],
                           contentLength=values('content-length'), transferEncoding=values('transfer-encoding'),
                           contentEncoding=values('content-encoding'), vary=first('vary'),
                           cacheControl=first('cache-control'), retryAfter=first('retry-after'),
                           helmet=first('referrer-policy'), cors=first('access-control-allow-origin'),
                           bodyRead=False, bodyReadCalls=0)
            return fields

        def read(self, count):
            calls[-1]['bodyReadCalls'] += 1
            return super().read(count)

        def chunks(self):
            calls[-1]['bodyReadCalls'] += 1
            return super().chunks()

        def response(self, *args, **opts):
            answer = super().response(*args, **opts)
            body_seen(calls[-1], answer[2])
            return answer

    fixed_request = stock.panel_wire._fixed_http_request

    def observe_request(method, path, *args, **opts):
        nonlocal framing, pending_fence
        absolute = opts.get('deadline') is not None
        length_only = opts.get('length_only') is True
        check(length_only == absolute == (not path.startswith(insert.PRECHECK)), 'fixed reader policy')
        dispatch, reply = opts.get('on_dispatch'), opts.get('on_reply')
        check((dispatch is not None and reply is not None and pending_fence is not None) ==
              (stage=='native-window' and method!='GET'), 'stock hook roster')
        framing = dict(absoluteBudget=absolute, lengthOnly=length_only)
        if pending_fence is not None:
            framing['fence'] = pending_fence
            pending_fence = None

            def dispatched():
                calls[-1]['dispatchNs'] = time.monotonic_ns()
                dispatch()

            def replied(start):
                calls[-1].update(bodyReadStartNs=int(start*1e9), replyNs=time.monotonic_ns())
                reply(start)

            opts.update(on_dispatch=dispatched, on_reply=replied)
        try:
            return fixed_request(method, path, *args, **opts)
        finally:
            framing = None

    def fence(label, deadline):
        nonlocal pending_fence
        check(get_ident()==owner and pending_fence is None and time.monotonic()<deadline<=end, 'modeled dispatch fence scope')
        pending_fence = dict(label=label,atNs=time.monotonic_ns())

    def around(phase, before, after, write, deadline):
        check(get_ident()==owner and time.monotonic()<deadline<=end, 'modeled sampler owner')
        before()
        marks = {}
        def on_reply(start):
            marks.update(bodyReadStartNs=int(start*1e9), afterReplyNs=time.monotonic_ns())
        write(before_dispatch=lambda:marks.update(beforeDispatchNs=time.monotonic_ns()),
              on_dispatch=lambda:marks.update(dispatchedNs=time.monotonic_ns()),on_reply=on_reply)
        after()
        check(marks['beforeDispatchNs']<marks['dispatchedNs']<=marks['bodyReadStartNs']<=marks['afterReplyNs'], 'modeled hook order')
        emit(dict(group='model-seam',phase=phase,nativeTrafficObserved=False,**marks))
        return marks

    window = insert.Window(session, read=lambda *_: read()[1], probes=SimpleNamespace(around=around),
                           retain=records.append, timeout=300, ppp_fence=fence,
                           keep_proof=lambda _pin,_raw:None)
    check(window.panel.absolute_budget is True, 'Window must select the absolute reader')

    def cut_boundary(op, old, middle, wires, current, paths):
        check(old==old_id and old not in current.edges and middle in current.edges and
              {tuple(wire[:3]) for wire in wires}=={('P','R1',25101),('R1','A',25103),
                                                   ('R2','B',25104),('R1','R2',25105)} and
              paths==dict(default=insert.NEW_DEFAULT,geo=insert.GEO,ppp=insert.NEW_PPP), 'modeled cut boundary')
        check(window.operations[-1]==('delete-old',old,op), 'DELETE must settle before the cut boundary')
        # Use the mounted store's IDs and surviving roster with the unmodified
        # product composer and a modeled installed R1. Kernel facts stay modeled.
        native = inventory(cards,wires)
        check(len(native)==5 and all(slots.keys()=={'main','bridge'} for slots in native.values()) and
              not any(row[0]==25102 for row in native['R1']['main']['in']), 'stock post-DELETE inventory')
        emit(dict(group='model-seam',phase='cut-boundary',nativeTrafficObserved=False,stockProfiles=len(native)*2))
        return current

    with patch.dict(stock.panel_wire.PORTS, panel=ready['port']), \
         patch.object(http.client, 'HTTPConnection', Observe), \
         patch.object(stock.panel_wire, '_FixedResponse', ObserveFixed), \
         patch.object(stock.panel_wire, '_fixed_http_request', observe_request):
        try:
            native_end = window.run(cards, opening, exercise_cut=cut_boundary)
            check(len(calls)==24 and tuple(window.writes)==insert.PHASES, 'native Window prefix')
            # Continue only the fixture's historical 44-response comparison.
            # No guest, real cut, teardown verdict or extra live writer.
            stage = 'model-withdrawal'
            window.ppp_fence = None
            expected = {lid:(row[0],True) for lid,row in native_end.edges.items()}
            geo = opening['R1','A']
            window.precheck(geo.id,{lid:e for lid,(e,_) in expected.items()},single=True)
            window.change(geo,expected,'delete-geo',remove=True)
            remaining = {lid:e for lid,(e,_) in expected.items()}
            anchor = opening['P','R1'].id
            middle = next(lid for lid,e in remaining.items() if e.port==insert.INSERT_MIDDLE_PORT)
            while remaining:
                lid = window.precheck(middle if len(remaining)==3 else anchor,remaining)
                window.change(remaining[lid],expected,'delete-chain',remove=True)
                del remaining[lid]
            window.record(kind='complete',digest=window.current.digest)
            after=read()[1]
            effects=json.loads((state/'insert-model.json').read_bytes())['cardEffects']
            check(effects==[dict(seq=i,kind=kind,side=side) for i,(kind,side) in enumerate(
                  ((kind,side) for kind in ('apply',)*3+('delete',)*5 for side in ('before','after')),1)],
                  'telemetry writes surround every Apply and DELETE')
            telemetry=[r for r in records if r['kind']=='insert-card-telemetry']
            expected={'agentLastSeen','lastSync','traffic.lastUpdate','traffic.tx','traffic.rx',
                      'updatedAt','xray.accessLogs.lastBatchAt','xrayVersion','agentVersion'}
            check(len(telemetry)==16 and all(expected <= set(r['fields']) and r['role']==('P','R1')[i%2]
                                           for i,r in enumerate(telemetry)), 'telemetry-only events for both cards')

            stage = 'framing-negative'
            force_chunked = True
            negative_path = calls[-1]['path']
            try:
                window.request('GET',negative_path)
            except stock.Hold as exc:
                calls[-1]['refusal'] = str(exc)
                check(str(exc)=='FIVE_TOPOLOGY_HTTP_FRAMING', 'wrong refusal for forced journal framing')
            else:
                check(False, 'chunked journal was accepted by the length-only reader')
            negative = calls.pop()
            check(negative['lengthOnly'] and negative['absoluteBudget'] and negative['status']==200 and
                  negative['transferEncoding']==['chunked'] and not negative['contentLength'] and
                  not negative['bodyRead'] and negative['bodyReadCalls']==0, 'journal must refuse before body read')
            emit(negative)
            force_chunked = False
            force_card_drift = True
            stage = 'settings-negative'
            window.request('GET',negative_path)
            settings_control = calls.pop()
            check(settings_control['status']==200 and settings_control['bodyRead'], 'settings control HTTP')
            try:
                window.state({},unchanged=True)
            except insert.CardDrift as exc:
                settings_control['refusal'] = str(exc)
            else:
                check(False,'settings drift did not stop readback')
            settings_drift=records.pop()
            check(settings_drift==dict(kind='insert-card-drift',phase='state',role='R1',
                                       fields=['xray.accessLogs.enabled']), 'settings drift evidence')
            check(window.current == after, 'settings refusal adopted the drifted card')
            emit(settings_control)
            emit(dict(group='settings-negative', **settings_drift))
        except (insert.Hold, stock.Hold) as exc:
            reason = str(exc)
        else:
            reason = 'MOUNTED_WINDOW_COMPLETE_NO_NATIVE_CREDIT'
        finally:
            for row in calls:
                emit(row)
    for row in records:
        emit(dict(group='window-record', **row))

    check(reason=='MOUNTED_WINDOW_COMPLETE_NO_NATIVE_CREDIT' and not session._unknown, 'Window: '+reason)
    prefix = calls[:20]
    check(prefix[-1]['path']==precheck and prefix[-1]['method']=='GET' and prefix[-1]['bodyRead'], 'precheck read')
    check(len(calls)==44 and all(row['status']==200 and row['helmet']=='same-origin' for row in calls), 'Window statuses/Helmet')
    strict = [r for r in calls if not r['path'].startswith(insert.PRECHECK)]
    check(len(strict)==39 and all(r['absoluteBudget'] and r['lengthOnly'] and len(r['contentLength'])==1 and
                                 not r['transferEncoding'] and r['bodyRead'] for r in strict), 'strict roster')
    hooked = [r for r in calls if 'fence' in r]
    check(len(hooked)==11 and all(r['fence']['atNs']<r['startedNs']<=r['dispatchNs']<=r['bodyReadStartNs']
                                 <=r['finishedNs']<=r['replyNs'] for r in hooked), 'ordered hook timestamps')
    check([r['fence']['label'] for r in hooked]==[
        'dispatch-save-priority','dispatch-preview-apply-priority','dispatch-apply-priority',
        'dispatch-save-tail','dispatch-preview-apply-tail','dispatch-apply-tail','dispatch-save-middle',
        'dispatch-preview-apply-middle','dispatch-apply-middle','dispatch-preview-delete-old','dispatch-delete-old'],
        'dispatch phase roster')
    check(all(row['cors']==(None if row['method']=='GET' else 'http://fixture.invalid') for row in calls), 'route CORS')
    check(all('Accept-Encoding' in row['vary'].split(', ') and not row['contentEncoding'] for row in calls),
          'compression negotiation for stock identity requests')
    check(prefix[-1]['cacheControl']=='no-store' and prefix[-1]['transferEncoding']==['chunked'] and
          not prefix[-1]['contentLength'] and not prefix[-1]['contentEncoding'], 'original framing/no-store')
    writes=[row for row in prefix if 'operationId' in row]
    journals=[row for row in prefix if row['path'].endswith('/journal')]
    check(len(writes)==9 and len(journals)==10 and all(row['cacheControl']=='no-store' for row in journals), 'operation roster')
    check([(row['dto']['operationId'],row['dto']['kind']) for row in journals if row['dto']['status']=='succeeded']==
          [(row['operationId'],kind) for row,kind in zip(writes,('link-draft','preview','apply')*3)], 'journal join')
    check(journals[0]['path']==journals[1]['path'] and journals[0]['dto']['status']=='running', 'poll repeat')
    poll_ns=journals[1]['startedNs']-journals[0]['finishedNs']
    check(poll_ns>=100_000_000, 'poll earlier than stock cadence')
    check([r['phase'] for r in records if r['kind']=='ack'][:6]==
          ['save-priority','apply-priority','save-tail','apply-tail','save-middle','apply-middle'], 'Window ACK roster')
    for preview,apply in zip(writes[1::3],writes[2::3]):
        check(preview['dto']['previewIdSha256']==apply['dto']['previewIdSha256'],'fresh Preview/Apply token')
    check(any(r['kind']=='precheck' and r['linkId']==old_id and r['nextLinkId']==old_id for r in records),
          'Window did not accept old-link precheck')
    deletes=[r for r in records if r['kind']=='ack' and r['phase'].startswith('delete-')]
    saved={r['phase']:r['linkId'] for r in records if r['kind']=='ack' and r['phase'].startswith('save-')}
    geo=opening['R1','A'].id
    anchor=opening['P','R1'].id
    delete_ids=[old_id,geo,saved['save-tail'],saved['save-middle'],anchor]
    check([r['linkId'] for r in deletes]==delete_ids,'delete order')
    check(len(records)>0 and records[-1]['kind']=='complete','completion row')
    for i, ack in enumerate(deletes):
        preview, preview_journal, delete, delete_journal = calls[20+i*5:24+i*5]
        precheck_row=calls[19+i*5]
        lid=delete_ids[i]
        check(precheck_row['path'].startswith(insert.PRECHECK) and precheck_row['cacheControl']=='no-store', 'fresh precheck')
        check(preview['method']=='POST' and preview['path']==insert.PREVIEW and preview['inputKeys']==['linkId','remove'] and
              delete['method']=='DELETE' and delete['path']==insert.LINKS+'/'+lid and delete['inputKeys']==['expectedPreview'], 'deletion wire')
        check(delete['dto']['previewIdSha256']==preview['dto']['previewIdSha256'] and
              (delete['dto']['kind'],delete['dto']['deleteOutcome'],delete['dto']['deleted'])==('delete','applied',lid) and
              delete['dto']['operationId']==ack['operationId']==delete['operationId'], 'delete ACK join')
        for journal, request, kind in ((preview_journal,preview,'preview'),(delete_journal,delete,'delete')):
            check((journal['dto']['operationId'],journal['dto']['kind'],journal['dto']['status'])==
                  (request['operationId'],kind,'succeeded') and journal['cacheControl']=='no-store', 'delete journal join')
    check(len(before.edges)==3 and not after.edges and records[-1]['digest']==after.digest, 'independent model postimage')
    return dict(reason=reason, fenced=session._unknown, windowHttp200=sum(r.get('status')==200 for r in calls),
                absoluteLengthOnly=len(strict), nativeWindowHttp200=sum(r['stage']=='native-window' for r in calls), dispatchHookWrites=len(hooked),
                chunkedPrechecks=len(calls)-len(strict), chunkedJournalRefused=negative['refusal'],
                chunkedJournalBodyReadCalls=negative['bodyReadCalls'], http429=sum(r['status']==429 for r in calls+[negative,settings_control]),
                cardTelemetryWrites=len(effects),cardTelemetryEvents=len(telemetry),settingsDriftRefusal=settings_control['refusal'],
                journalPollGapNs=poll_ns, deleteAcks=len(deletes), oldLinkStillPresent=False, nativeTrafficObserved=False,
                modelBeforeSha256=before.digest,modelAfterSha256=after.digest)
