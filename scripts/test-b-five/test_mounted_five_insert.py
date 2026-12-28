#!/usr/bin/env python3
"""Mounted five-insert RED: use mounted_five_wire.py --mode fixed --insert.

Run in a private loopback-only netns. Window and its strict wire are unchanged;
the fixture supplies independent modeled inventory/native readback and invokes
the owner-thread write callback without claiming traffic observations. The
precheck's original body is diagnostic only. No later removal HTTP is sent.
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
    records, calls, rejected_bodies = [], [], []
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

    class Observe(http.client.HTTPConnection):
        def request(self, method, url, body=None, headers=None, **kwargs):
            check(self.host == '127.0.0.1' and self.port == ready['port'], 'outside mounted listener')
            self.row = dict(group='unchanged-window', method=method, path=url, startedNs=time.monotonic_ns())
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
            read_response, close_response = response.read, response.close

            def tap(*args, **kwargs):
                raw = read_response(*args, **kwargs)
                row.update(bodyRead=True, finishedNs=time.monotonic_ns(), bodySha256=hashlib.sha256(raw).hexdigest())
                if response.headers.get_content_type() == 'application/json':
                    dto = json.loads(raw)
                    if type(dto) is dict:
                        row['dtoKeys'] = sorted(dto)
                        row['dto'] = {k: dto[k] for k in (
                            'allowed', 'desiredSaved', 'executionMode', 'status', 'operationId', 'kind', 'linkId',
                            'noChanges', 'transitBlocked', 'transitRefusal', 'scopedModeIssue') if k in dto}
                        if type(dto.get('previewId')) is str:
                            row['dto']['previewIdSha256'] = hashlib.sha256(dto['previewId'].encode()).hexdigest()
                        if type(dto.get('error')) is dict:
                            row['dto']['errorCode'] = dto['error'].get('code')
                        if type(dto.get('nodes')) is list:
                            row['dto']['nodes'] = [dict(nodeId=n['nodeId'], keys=sorted(n), profiles=n['profiles'])
                                                    for n in dto['nodes']]
                return raw

            response.read = tap
            if row['path']==precheck and response.chunked:
                def close():
                    try:
                        if not row['bodyRead'] and not rejected_bodies:
                            # Capture from this very response on context exit,
                            # after the Window's framing check. Never return the
                            # decoded body to Window or retry the precheck.
                            rejected_bodies.append(read_response(stock.panel_wire.HTTP_LIMIT+1))
                    finally:
                        close_response()
                response.close=close
            return response

    def mounted_write_only(phase, _before, _after, write, _deadline):
        # Exact Window callback handoff, on its owner thread; no Sample,
        # ProbeWindow, traffic result or product outcome is synthesized.
        emit(dict(group='model-seam', phase=phase, nativeTrafficObserved=False))
        write()

    window = insert.Window(session, read=lambda *_: read()[1], probes=mounted_write_only,
                           retain=records.append, timeout=18)
    with patch.dict(stock.panel_wire.PORTS, panel=ready['port']), \
         patch.object(http.client, 'HTTPConnection', Observe):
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

    check(reason=='FIVE_TOPOLOGY_HTTP_FRAMING' and session._unknown, 'unexpected Window disposition: '+reason)
    check(calls[-1]['path']==precheck and calls[-1]['method']=='GET' and not calls[-1]['bodyRead'], 'first divergence')
    check(all(row['status']==200 and row['helmet']=='same-origin' for row in calls), 'Window statuses/Helmet')
    check(all(row['cors']==(None if row['method']=='GET' else 'http://fixture.invalid') for row in calls), 'route CORS')
    check(all('Accept-Encoding' in row['vary'].split(', ') and not row['contentEncoding'] for row in calls),
          'compression negotiation for stock identity requests')
    check(calls[-1]['cacheControl']=='no-store' and calls[-1]['transferEncoding']==['chunked'] and
          not calls[-1]['contentLength'] and not calls[-1]['contentEncoding'], 'original framing/no-store')
    check(len(calls)==20 and all(row['method']!='DELETE' for row in calls), 'unsafe request after refusal')
    writes=[row for row in calls if 'operationId' in row]
    journals=[row for row in calls if row['path'].endswith('/journal')]
    check(len(writes)==9 and len(journals)==10 and all(row['cacheControl']=='no-store' for row in journals), 'operation roster')
    check([(row['dto']['operationId'],row['dto']['kind']) for row in journals if row['dto']['status']=='succeeded']==
          [(row['operationId'],kind) for row,kind in zip(writes,('link-draft','preview','apply')*3)], 'journal join')
    check(journals[0]['path']==journals[1]['path'] and journals[0]['dto']['status']=='running', 'poll repeat')
    poll_ns=journals[1]['startedNs']-journals[0]['finishedNs']
    check(poll_ns>=100_000_000, 'poll earlier than stock cadence')
    check([r['phase'] for r in records if r['kind']=='ack']==
          ['save-priority','apply-priority','save-tail','apply-tail','save-middle','apply-middle'], 'Window ACK roster')
    for preview,apply in zip(writes[1::3],writes[2::3]):
        check(preview['dto']['previewIdSha256']==apply['dto']['previewIdSha256'],'fresh Preview/Apply token')
    after=read()[1]
    check(len(after.edges)==5 and after.edges[old_id][0].priority==200 and
          before.edges[old_id][1]!=after.edges[old_id][1] and all(row[1] for row in after.edges.values()), 'independent model postimage')
    raw,=rejected_bodies
    check(0<len(raw)<=stock.panel_wire.HTTP_LIMIT,'diagnostic body bound')
    dto=json.loads(raw, object_pairs_hook=stock._StockWire.unique)
    # Pure predicate only, after fencing; this is not a ticket or permission
    # to continue. Show that the complete DTO cannot reach Window.choose
    # on the actual wire solely because the frame is rejected first.
    check(insert.choose(dto,old_id,{lid:row[0] for lid,row in after.edges.items()},single=True)==(old_id,()),
          'precheck diagnostic projection')
    emit(dict(group='rejected-precheck-diagnostic', originalResponse=True, dto=dto,
              bodySha256=hashlib.sha256(raw).hexdigest()))
    return dict(reason=reason, fenced=session._unknown, windowHttp200=len(calls),
                journalPollGapNs=poll_ns, oldLinkStillPresent=True, nativeTrafficObserved=False,
                modelBeforeSha256=before.digest,modelAfterSha256=after.digest)
