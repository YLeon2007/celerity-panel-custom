#!/usr/bin/env python3
"""Mounted five-insert: use mounted_five_wire.py --mode fixed --insert.

Run in a private loopback-only netns. The stock Window reads the mounted
wire; this fixture supplies modeled inventory/readback and invokes the
owner-thread write callback without claiming traffic observations.
Add --insert-rate-control for an independent stock limiter saturation run.
"""
import hashlib
import http.client
import json
import time
from types import SimpleNamespace
from unittest.mock import patch

import topology_window as stock
import vm_five_insert as insert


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
    end = time.monotonic() + 18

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
            self.row = dict(group='insert-window', method=method, path=url, startedNs=time.monotonic_ns())
            if body is not None:
                self.row.update(inputKeys=sorted(json.loads(body)), operationId=headers['X-Rebuild-Operation-Id'],
                                inputSha256=hashlib.sha256(body).hexdigest())
            calls.append(self.row)
            return super().request(method, url, body, headers or {}, **kwargs)

        def getresponse(self):
            response = super().getresponse()
            row = self.row
            row.update(status=response.status, chunked=response.chunked,
                       contentLength=response.headers.get_all('Content-Length', []),
                       transferEncoding=response.headers.get_all('Transfer-Encoding', []),
                       contentEncoding=response.headers.get_all('Content-Encoding', []),
                       vary=response.headers.get('Vary'),
                       cacheControl=response.headers.get('Cache-Control'),
                       retryAfter=response.headers.get('Retry-After'),
                       helmet=response.headers.get('Referrer-Policy'),
                       cors=response.headers.get('Access-Control-Allow-Origin'), bodyRead=False)
            read_response = response.read

            def tap(*args, **kwargs):
                raw = read_response(*args, **kwargs)
                if response.headers.get_content_type() == 'application/json':
                    body_seen(row, raw)
                return raw

            response.read = tap
            return response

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
                           helmet=first('referrer-policy'), cors=first('access-control-allow-origin'), bodyRead=False)
            return fields

        def response(self, *args, **opts):
            answer = super().response(*args, **opts)
            body_seen(calls[-1], answer[2])
            return answer

    def mounted_write_only(phase, _before, _after, write, _deadline):
        # Exact Window callback handoff, on its owner thread; no Sample,
        # ProbeWindow, traffic result or product outcome is synthesized.
        emit(dict(group='model-seam', phase=phase, nativeTrafficObserved=False))
        write()

    window = insert.Window(session, read=lambda *_: read()[1], probes=mounted_write_only,
                           retain=records.append, timeout=18)
    with patch.dict(stock.panel_wire.PORTS, panel=ready['port']), \
         patch.object(http.client, 'HTTPConnection', Observe), \
         patch.object(stock.panel_wire, '_FixedResponse', ObserveFixed):
        try:
            window.run(cards, opening)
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
    after=read()[1]
    check(len(before.edges)==3 and not after.edges and records[-1]['digest']==after.digest, 'independent model postimage')
    return dict(reason=reason, fenced=session._unknown, windowHttp200=sum(r.get('status')==200 for r in calls),
                journalPollGapNs=poll_ns, deleteAcks=len(deletes), oldLinkStillPresent=False, nativeTrafficObserved=False,
                modelBeforeSha256=before.digest,modelAfterSha256=after.digest)
