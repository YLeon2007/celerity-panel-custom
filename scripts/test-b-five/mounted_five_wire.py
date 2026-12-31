#!/usr/bin/env python3
"""Loopback mounted-route receipt; no launcher, guest, VM, or external I/O."""
import argparse
from collections import Counter
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import select
import subprocess
import sys
import time
from urllib.parse import parse_qs, urlsplit
from uuid import UUID

P = argparse.ArgumentParser(description=__doc__)
P.add_argument('--mode', choices=('stock', 'fixed-red', 'fixed'), required=True)
P.add_argument('--out', type=Path, required=True)
P.add_argument('--node', required=True)
P.add_argument('--app', type=Path, default=Path(__file__).resolve().parents[2])
P.add_argument('--reader', type=Path, help='Directory containing vm_panel.py; default: app/scripts/test-b-five')
P.add_argument('--retained', type=Path, help='Read the exact retained trial (stock replay extension)')
P.add_argument('--continuation', action='store_true')
P.add_argument('--managed-controls', action='store_true', help='Also sample the non-ordinary optional agent status/Sync calls')
P.add_argument('--insert', action='store_true', help='Run the five-insert HTTP Window over modeled inventory and effects')
P.add_argument('--insert-rate-control', action='store_true', help='Separate loopback saturation control at the stock limit')
args = P.parse_args()
if args.insert_rate_control and not args.insert:
    P.error('--insert-rate-control requires --insert')
if args.insert and (args.mode != 'fixed' or args.retained or args.continuation or args.managed_controls or args.reader):
    P.error('--insert requires its own exact-app fixed-mode run')
if args.retained and (args.mode == 'fixed-red' or args.continuation or args.managed_controls):
    P.error('--retained requires stock or fixed ordinary mode')
root = args.app.resolve()
sys.path.insert(0, str(args.reader or root/'scripts/test-b-five'))
import vm_panel as panel

# Never import a launcher, even just to share a DTO predicate. Extract only
# the audited HTML consumer and pure baseline request builder with their globals.
import ast
from types import SimpleNamespace
from html.parser import HTMLParser

def isolated(file, name, env):
    source = root/'scripts/test-b-five'/file
    tree = ast.parse(source.read_bytes(),str(source))
    fn, = [x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name == name]
    exec(compile(ast.Module(body=[fn],type_ignores=[]),str(source),'exec'),env)
    return env[name]

def require(ok, code):
    if not ok:
        raise AssertionError(code)

hex64 = r'[a-f0-9]{64}'
literal = lambda pattern, value: type(value) is str and re.fullmatch(pattern,value) is not None
remove_ticket = isolated('vm_five_relay.py','_five_remove_ticket',dict(HTMLParser=HTMLParser,
    ppp=SimpleNamespace(need=require, HEX64=hex64, stock=SimpleNamespace(literal=literal),
        RELAY_ROUTE='/panel/rebuild/relays/{node}/l2tp')))
chain_request = isolated('simple_fork_baseline.py','chain_request',dict(need=require, STOCK_DWELL_SECONDS=10,
    EDGES=(('P','R1',25101),('R1','B',25102),('R1','A',25103))))

def exact(row, expected):
    if type(row) is not type(expected):
        return False
    if type(expected) is dict:
        return row.keys() == expected.keys() and all(exact(row[k],v) for k,v in expected.items())
    if type(expected) is list:
        return len(row) == len(expected) and all(exact(a,b) for a,b in zip(row,expected))
    return row == expected

def uuid4(s):
    return literal(panel.OPERATION_ID,s) and str(UUID(s)) == s

out = args.out.resolve()
out.mkdir(mode=0o700)
state = out/'state'
state.mkdir(mode=0o700)
os.environ.update(FIVE_STATE=str(state), FIVE_APP=str(root), TMPDIR=str(state))
os.environ.pop('FIVE_INSERT_TRACE', None)
os.environ.pop('FIVE_INSERT_CARD_SOURCE', None)
if args.insert:
    os.environ['FIVE_INSERT_TRACE'] = '1'
    code, = (ast.literal_eval(item.value) for item in ast.parse(
        (root/'scripts/test-b-five/simple_fork_baseline.py').read_bytes()).body if isinstance(item,ast.Assign) and
        any(isinstance(t,ast.Name) and t.id=='_INSERT_CARD_PROJECTOR' for t in item.targets))
    os.environ['FIVE_INSERT_CARD_SOURCE'] = code
host = None
os.environ.pop('FIVE_HOST_COUNTS', None)
if args.retained:
    from mounted_five_wire_host import replay
    require(os.environ.get('FIVE_OUTER_NET') != os.readlink('/proc/self/ns/net') and os.environ.get('FIVE_OUTER_NET'), 'HOST_REPLAY_NETNS')
    def ip(*params):
        return subprocess.run(['/usr/sbin/ip',*params],check=True,capture_output=True,timeout=2).stdout
    require([row['ifname'] for row in json.loads(ip('-j','link','show'))]==['lo'] and
            all(not ip(family,'route','show') for family in ('-4','-6')), 'HOST_REPLAY_LOOPBACK_ONLY')
    host = replay(root, args.retained)
    (out/'host.json').write_text(json.dumps(host, indent=2)+'\n')
    os.environ['FIVE_HOST_COUNTS'] = json.dumps(host['samples'])
server_script = Path(__file__).with_name('mounted_five_wire.cjs')
log = (out/'server.log').open('x', encoding='utf-8')
conf = (out/'run.json').open('x', encoding='utf-8')
json.dump({'mode':args.mode,'insert':args.insert,'retainedHostReplay':host is not None,'continuation':args.continuation,'managedControls':args.managed_controls,'app':str(root), 'node':args.node,
    'argv':[sys.executable,'-B',*sys.argv], 'driverSha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
    'fixtureSha256':hashlib.sha256(server_script.read_bytes()).hexdigest(),
    'reader':str(Path(panel.__file__).resolve()),'readerSha256':hashlib.sha256(Path(panel.__file__).read_bytes()).hexdigest(),
    'indexSha256':hashlib.sha256((root/'index.js').read_bytes()).hexdigest(),
    'namespace':os.readlink('/proc/self/ns/net'),'outer':os.environ.get('FIVE_OUTER_NET')},conf,indent=2)
conf.close()
server = subprocess.Popen([args.node,str(server_script)], cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, text=True)
wire = (out/'wire.jsonl').open('x', encoding='utf-8')
rows=[]

def emit(row):
    rows.append(row)
    print(json.dumps(row,sort_keys=True), file=wire, flush=True)

real_connection = panel.http.client.HTTPConnection
observation = {}
class RawHeaderTap:
    # Observe the original socket reads, never transform them or replay a request.
    def __init__(self, sock):
        self.sock, self.header = sock, bytearray()

    def __getattr__(self, name):
        return getattr(self.sock, name)

    def recv(self, *args):
        part = self.sock.recv(*args)
        if self.header is None:
            return part
        self.header.extend(part)
        end = self.header.find(b'\r\n\r\n')
        if end < 0:
            require(len(self.header) <= 65536, 'HEADER_CAPTURE_LIMIT')
            return part
        status, *lines = self.header[:end].decode('latin-1').split('\r\n')
        fields = {}
        for line in lines:
            key, value = line.split(':', 1)
            fields.setdefault(key.lower(), []).append(value.strip())
        observed = {k:fields.get(k.lower(),[]) for k in ('Content-Type','Content-Length',
                    'Transfer-Encoding','Content-Encoding','Vary','Cache-Control','ETag','Location',
                    'Referrer-Policy','X-Content-Type-Options','Access-Control-Allow-Origin','Access-Control-Allow-Credentials',
                    'Retry-After','Allow','X-RateLimit-Limit','X-RateLimit-Remaining')}
        observation.update(status=int(status.split(' ',2)[1]), headers=observed,
                           chunked=observed['Transfer-Encoding']==['chunked'])
        self.header = None
        return part


class ObserveConnection(real_connection):
    def putheader(self, header, *values):
        # Observe automatic Host, Content-Length and Accept-Encoding too.
        name=header.decode('ascii') if isinstance(header,bytes) else header
        observation.setdefault('wireRequestHeaderNames',[]).append(name.lower())
        if name.lower() in ('content-length','accept-encoding'):
            observation['wireRequest'+name.title().replace('-','')]=str(values[0])
        return super().putheader(header,*values)

    def connect(self):
        super().connect()
        if args.mode == 'fixed' and hasattr(panel, '_FixedResponse'):
            self.sock = RawHeaderTap(self.sock)

    def getresponse(self):
        reply = super().getresponse()
        observation.update(status=reply.status, headers={k:reply.headers.get_all(k, []) for k in (
            'Content-Type','Content-Length','Transfer-Encoding','Content-Encoding','Vary','Cache-Control','ETag','Location',
            'Referrer-Policy','X-Content-Type-Options','Access-Control-Allow-Origin','Access-Control-Allow-Credentials',
            'Retry-After','Allow')},
            chunked=reply.chunked,bodyReadCalls=0)
        read=reply.read
        def observe_read(*a,**k):
            observation['bodyReadCalls']+=1
            return read(*a,**k)
        reply.read=observe_read
        return reply

def req(label, method, path, status=200, body=None, *, typ='application/json', validator=None, anonymous=False,
        origin=True, no_store=False, tag=None, journal=None, continuation=False, credit='stock-route',
        group='ordinary', model_input=False, redacted_path=None, no_session=False, csrf_ok=True, origin_override=None,
        encoded=None):
    headers = {'Connection':'close'}
    if origin or anonymous:
        headers['Accept']=typ
    if anonymous:
        headers['User-Agent'] = 'C3-TestB-Five/1'
    elif not no_session:
        headers.update(Cookie=ready['cookie'])
    if origin and not anonymous:
        headers.update({'Sec-Fetch-Site':'same-origin','Origin':origin_override or f'http://127.0.0.1:{ready["port"]}'})
    raw = encoded if encoded is not None else json.dumps(body,sort_keys=True,separators=(',',':'),allow_nan=False).encode() if body is not None else None
    if raw is not None: headers['Content-Type']='application/json'
    if method != 'GET': headers['X-CSRF-Token']=ready['csrf'] if csrf_ok else 'z'*43
    if tag: headers['If-Match']=tag
    if journal: headers.update({'X-Rebuild-Operation-Id':journal,'X-Rebuild-Operation-Journal':'1'})
    if continuation: headers['x-rebuild-l2tp-install-continuation']='1'
    observation.clear()
    shown = redacted_path or (path if not anonymous else '/api/files/[fixture-token]?format=raw')
    row = {'case':label,'method':method,'path':shown,'requestHeaderNames':sorted(headers),
        'requestBodyKeys':sorted(body) if type(body) is dict else None,'requestBytes':len(raw or b''),'credit':credit,'group':group}
    if args.insert: row['startedNs']=time.monotonic_ns()
    if model_input:
        row['modeledPrerequisite']='previous HTTP reply refused by parser; fixed fixture value for independent measurement'
    try:
        code, meta, data = panel._http_request(method,path,4,headers,raw,wizard=True,complete=True,fixed=args.mode!='stock')
        require(code == observation['status'],'STATUS_CAPTURE')
        require(observation.get('wireRequestAcceptEncoding')=='identity','REQUEST_ENCODING')
        require(observation.get('wireRequestContentLength')==str(len(raw)) if raw is not None else True,'REQUEST_LENGTH')
        row.update(bodyBytes=len(data), bodySha256=hashlib.sha256(data).hexdigest(),parser='accepted')
        require(code==status,'STATUS_EXPECTED')
        require((meta['content-type'] or '').partition(';')[0].lower()==typ,'RESPONSE_TYPE')
        if host or args.insert:
            require(observation['headers']['Referrer-Policy']==['same-origin'] and
                    observation['headers']['X-Content-Type-Options']==['nosniff'],'HELMET')
        if no_store: require('no-store' in {v.strip().lower() for v in (meta['cache-control'] or '').split(',')},'NO_STORE')
        lengths=observation['headers']['Content-Length']
        if lengths: require(lengths==[str(len(data))],'RESPONSE_LENGTH')
        require(b'fixture-private-do-not-project' not in data,'PRIVATE_PROJECTION')
        value = panel._five_json(data) if typ=='application/json' else data
        if validator:
            require(validator(value),'DTO_REJECTED')
        row.update(dto=('matched' if validator else 'decoded'), keys=(sorted(value) if type(value) is dict else None))
        if label.startswith('session-census-'):
            row['activeSessions']=value['activeSessions']
        if credit in ('stock-route/model-identity','stock-route/model-report','stock-route/model-snapshot',
                'stock-route/model-managed-sync') or label in ('setup-P','setup-R1','setup-R2'):
            row['dtoProvenance']='partly-or-wholly-modeled-service-result'
        else:
            row['dtoProvenance']='stock-route-or-renderer-over-modeled-input'
        return value
    except Exception as e:
        # HEAD is a deliberate non-lifecycle negative control. Its advertised
        # length describes the GET representation, not bytes sent on this wire.
        head_refusal = 'PANEL_HTTP_TRUNCATED' if args.mode == 'fixed' else 'PANEL_HTTP_FRAMING'
        if (host and label=='census-head-denied' and str(e)==head_refusal and observation.get('status')==405
                and observation.get('bodyReadCalls',0)==0 and validator(b'')):
            row.update(parser='head-framing-refusal-verified',dto='not-applicable')
            return None
        row['error']=str(e) if re.fullmatch(r'[A-Z_]{3,72}',str(e)) else type(e).__name__
        if 'parser' not in row: row['parser']='rejected'
        row.setdefault('dto','not-checked' if row['parser']=='rejected' else 'mismatch')
        return None
    finally:
        row.update(observation)
        emit(row)

def insert_subscription():
    subscriber=ready['subscriber']
    require(literal(panel.FIVE_SUB_TOKEN,subscriber.get('token')) and uuid4(subscriber.get('uuid')),'SUBSCRIBER_SEED')
    path='/api/files/'+subscriber['token']+'?format=raw'
    group='rate-saturation-control' if args.insert_rate_control else 'normal-issue'
    def uri_matches(data):
        url,=data.decode('ascii').splitlines()
        uri=urlsplit(url)
        return uri.scheme=='vless' and uri.netloc==f'{subscriber["uuid"]}@192.0.2.2:443'
    for i in range(100 if args.insert_rate_control else 1):
        require(req(f'insert-subscription-{i+1}','GET',path,typ='text/plain',anonymous=True,group=group,
                    validator=uri_matches) is not None,'INSERT_SUBSCRIPTION')
        require(observation['headers']['X-RateLimit-Limit']==['100'] and
                observation['headers']['X-RateLimit-Remaining']==[str(99-i)],'STOCK_RATE_BUCKET')
    if args.insert_rate_control:
        require(req('insert-subscription-blocked','GET',path,429,typ='text/plain',anonymous=True,group=group,
                    validator=lambda b:b==b'# Too many requests') is not None,'INSERT_RATE_CONTROL')
        retry,=observation['headers']['Retry-After']
        require(retry.isdecimal() and 1<=int(retry)<=60,'INSERT_STOCK_RETRY_AFTER')

def go():
    node, lid = ready['node'], ready['link']
    ids={'P':'b'*24,'R1':node,'R2':'c'*24,'A':'d'*24,'B':'f'*24}
    addrs={role:'192.0.2.'+str(i) for i,role in enumerate(ids,2)}
    kinds=dict(zip(ids,('portal','relay','relay','bridge','bridge')))
    suffix='123456789abc'
    xray={'transport':'tcp','security':'none','flow':'','inboundTag':'vless-in','apiPort':61000,'agentPort':62080,'agentTls':True,'extraInbounds':[]}
    rebuild='/api/cascade/rebuild'
    req('panel-mode','GET',rebuild+'/mode',validator=lambda x: exact(x,{'mode':'rebuild'}), origin=False,group='bootstrap')
    req('panel-csrf','GET',rebuild+'/csrf-token',validator=lambda x: exact(x,{'csrfRequired':True,'csrfToken':ready['csrf']}),
        origin=False,no_store=True,group='bootstrap')
    req('opening-cards','GET','/api/nodes',validator=lambda x: type(x) is list and not x and (not host or (
        observation['headers']['Access-Control-Allow-Origin']==['http://fixture.invalid'] and
        observation['headers']['Access-Control-Allow-Credentials']==['true'])))
    pin='SHA256:'+'A'*43
    tag='"'+'e'*64+'"'
    for role, nid in ids.items():
        public={'name':role,'type':'xray','ip':addrs[role],'port':443,'cascadeRole':kinds[role],'groups':[]}
        def card(x):
            return type(x) is dict and x.get('_id')==nid and x.get('active') is True and all(x.get(k)==v for k,v in public.items()) and \
                all(x.get('xray',{}).get(k)==v for k,v in xray.items()) and x['xray']['accessLogs']['enabled'] is True
        req('card-create-'+role,'POST','/api/nodes',201,{**public,'xray':{**xray,'accessLogs':{'enabled':True}},
            'ssh':{'port':22,'username':'root','privateKey':'fixture-key-not-authentic'}},validator=card)
        req('card-read-'+role,'GET','/api/nodes/'+nid,validator=card)
        endpoint={'host':addrs[role],'port':22,'username':'root'}
        identity={'nodeId':nid,'endpoint':endpoint,'endpointTag':tag,'pinnedFingerprint':None,'status':'unbound'}
        uri=f'/panel/nodes/{nid}/portal-identity'
        req('identity-read-'+role,'GET',uri,validator=lambda x:exact(x,identity),no_store=True,credit='stock-route/model-identity')
        req('identity-probe-'+role,'POST',uri+'/probe',body={}, validator=lambda x: type(x) is dict and x.get('fingerprint')==pin and
            x.get('pinnedFingerprint') is None and x.get('endpointTag')==tag and x.get('changed') is False,no_store=True,credit='stock-route/model-identity')
        req('identity-pin-'+role,'POST',uri,body={'sshHostKeySha256':pin},tag=tag,
            validator=lambda x:exact(x,{'nodeId':nid,'status':'pinned'}),no_store=True,credit='stock-route/model-identity')
        req('identity-read-pinned-'+role,'GET',uri,validator=lambda x:exact(x,{**identity,'status':'pinned','pinnedFingerprint':pin}),
            no_store=True,credit='stock-route/model-identity')
    group_name='testb-'+suffix
    group = req('subscriber-group','POST','/api/groups',201,{'name':group_name},
        validator=lambda x:type(x) is dict and x.get('success') is True and literal(panel.OBJECT_ID,x.get('group',{}).get('_id')))
    gid=group['group']['_id'] if group else 'e'*24
    pcard='/api/nodes/'+ids['P']
    req('subscriber-assign-group','PUT',pcard,body={'groups':[gid]},validator=lambda x:type(x) is dict and x.get('_id')==ids['P'])
    req('subscriber-card-read','GET',pcard,validator=lambda x:x.get('_id')==ids['P'] and [item.get('_id') for item in x['groups']]==[gid])
    user_id='testb-user-'+suffix
    user = req('subscriber-create','POST','/api/users',201,{'userId':user_id,'groups':[gid],'enabled':True},
        validator=lambda x:type(x) is dict and x.get('userId')==user_id and x.get('enabled') is True and x.get('groups')==[gid]
            and uuid4(x.get('xrayUuid')) and literal(r'[a-f0-9]{16}',x.get('subscriptionToken')))
    token=user['subscriptionToken'] if user else '1234567890abcdef'
    for role,nid in ids.items():
        uri='/api/nodes/'+nid
        start=kinds[role]!='bridge'
        req('setup-'+role,'POST',uri+'/setup',body={'installHysteria':False,'setupPortHopping':False,'restartService':start},
            validator=lambda x:x.get('success') is True and 'error' not in x and (not start or x.get('xray_status')=='online'),credit='stock-route/model-setup')
        req('setup-read-'+role,'GET',uri,validator=lambda x:x.get('_id')==nid and (x.get('agentVersion')=='1.5.1' if start else x.get('status')=='offline'))
    for role in (('P','R2') if args.managed_controls else ()):
        uri='/api/nodes/'+ids[role]
        for name,method,suffix2,check in [('status','GET','/status',lambda x:x.get('status')=='online'),
                ('sync','POST','/sync',lambda x:x.get('success') is True),('verify','GET','/status',lambda x:x.get('status')=='online')]:
            req('managed-agent-'+role+'-'+name,method,uri+suffix2,validator=check,credit='stock-route/model-managed-sync',group='non-ordinary-control')
    batch='11111111-1111-4111-8111-123456789abc'
    chain=rebuild+'/chain-drafts'
    draft=chain_request(ids,batch,SimpleNamespace(host='geo.example.invalid'),10)
    def chain_dto(x):
        links=x.get('linkIds')
        return type(links) is list and len(links)==3 and all(literal(panel.OBJECT_ID,i) for i in links) and \
            len(set(links))==3 and not set(links)&set(ids.values()) and exact(x,{'batchId':batch,'linkId':lid,'linkIds':links,
                'reserveRelayId':None,'desiredSaved':True}) and links[0]==lid
    chain_ack=req('chain-save','POST',chain,body=draft,no_store=True,validator=chain_dto,credit='stock-route/model-chain-store')
    req('chain-read','GET',chain+'/'+batch,no_store=True,validator=lambda x: chain_ack is not None and chain_dto(x) and x==chain_ack,
        credit='stock-route/model-chain-store')
    preview_op,apply_op='22222222-1111-4111-8111-123456789abc','33333333-1111-4111-8111-123456789abc'
    preview_id='8'*128
    def preview_dto(x):
        if (type(x) is not dict or x.get('allowed') is not True or x.get('previewId')!=preview_id or 'error' in x
                or any(x.get(k) for k in ('transitBlocked','noChanges','clientChanges','clientChangesConfirmable',
                    'acceptClientChanges','portalRestart','reserveRestart'))):
            return False
        nodes=x.get('nodes')
        expect={ids[k] for k in ('P','R1','A','B')}
        if type(nodes) is not list or len(nodes)!=len(expect): return False
        covered,changed=set(),set()
        for row in nodes:
            if type(row) is not dict or row.get('nodeId') not in expect-covered or row.get('routingServiceRequired'): return False
            nid,profiles=row['nodeId'],row.get('profiles')
            if type(profiles) is not list or len(profiles)!=2: return False
            slots=set()
            for p in profiles:
                if (type(p) is not dict or p.get('profile') not in ('main','bridge') or p.get('change') not in
                        ('create','replace','unchanged') or p.get('protectedChanged') is not False): return False
                slots.add(p['profile'])
                if p['change']!='unchanged': changed.add((nid,p['profile']))
            if slots!={'main','bridge'}: return False
            covered.add(nid)
        return {(ids[k],slot) for k,slot in (('P','main'),('R1','main'),('A','bridge'),('B','bridge'))}<=changed
    def journal_dto(x,op,kind):
        return type(x) is dict and x.get('operationId')==op and x.get('kind')==kind and x.get('status')=='succeeded' and x.get('error') is None
    req('fork-preview','POST',rebuild+'/preview',body={'linkId':lid},journal=preview_op,credit='stock-route/model-report',
        validator=preview_dto)
    req('fork-preview-journal','GET',rebuild+'/operations/'+preview_op+'/journal',no_store=True,
        validator=lambda x:journal_dto(x,preview_op,'preview'),credit='stock-route/model-journal-store')
    req('fork-apply','POST','/api/cascade/topology/deploy',body={'linkId':lid,'expectedPreview':preview_id},journal=apply_op,credit='stock-route/model-report',
        validator=lambda x:type(x) is dict and 'error' not in x and exact({k:x.get(k) for k in
            ('executionMode','allowed','status','previewId','operationId')},
            {'executionMode':'rebuild','allowed':True,'status':'succeeded','previewId':preview_id,'operationId':apply_op}))
    req('fork-apply-status','GET',rebuild+'/operations/'+apply_op,validator=lambda x:exact(x,{'operationId':apply_op,'status':'succeeded'}),no_store=True)
    req('fork-apply-journal','GET',rebuild+'/operations/'+apply_op+'/journal',no_store=True,
        validator=lambda x:journal_dto(x,apply_op,'apply'),credit='stock-route/model-journal-store')
    req('reserve-opening','GET',rebuild+'/relay-reserve/'+node,no_store=True,
        validator=lambda x:exact(x,{'chains':[{'linkId':lid,'gatewayId':ids['B'],'gatewayName':'B','geoGatewayId':ids['A'],
            'geoGatewayName':'A','reserveNodeId':None,'appliedReserveNodeId':None,'options':[{'nodeId':ids['R2'],'name':'R2'}]}]}),
        credit='stock-route/model-reserve-inventory')
    relay=f'/panel/rebuild/relays/{node}/l2tp'
    acct='/panel/rebuild/relays/l2tp/accounts'
    login='testb-fork-lac'
    base={'nodeId':node,'host':addrs['R1'],'port':22,'username':'root','sshHostKeySha256':'b'*64}
    def adm(label,data,expected,**kwargs):
        return req('admission-'+label,'POST',relay+'/admission/'+label,body=data,no_store=True,
            validator=lambda x:exact(x,expected) and not observation['headers']['ETag'],credit='stock-route/model-grant',**kwargs)
    one,two='1'*64,'2'*64
    first=adm('probe',{},dict(base,challenge=one,sshHostKeyType='ssh-ed25519'))
    second=adm('verify',{'challenge':first['challenge'] if first else one},
        dict(base,machineId='d'*32,challenge=two,sshHostKeyType='ssh-ed25519'),model_input=not first)
    install={'continuationTicket':'4'*64} if args.continuation else {}
    confirmed=adm('confirm',{'challenge':second['challenge'] if second else two},dict(base,machineId='d'*32,**install),
        continuation=args.continuation,model_input=not second)
    if confirmed and args.continuation: install={'continuationTicket':confirmed['continuationTicket']}
    req('install','POST',relay+'/install',body=install,no_store=True,model_input=not confirmed,
        validator=lambda x:exact(x,{'executionMode':'rebuild','status':'installed','nodeId':node}),credit='stock-route/model-install')
    account_credit='stock-route/stock-account-planner/modeled-ssh-and-store' if host else 'stock-route/model-account'
    req('account-create','POST',acct+'/create',201,{'login':login,'password':'q'*32},no_store=True,
        validator=lambda x:exact(x,{'executionMode':'rebuild','status':'created','login':login,'relayCount':1}),credit=account_credit)
    req('psk-reveal','POST',relay+'/psk/reveal',body={},no_store=True,
        validator=lambda x:exact(x,{'secret':'s'*32}) and not observation['headers']['ETag'],credit='stock-route/model-secret')
    census_path=relay+'/session-census'
    if host:
        def refused(code):
            return lambda x: exact(x, {'error':{'code':code}}) and not observation['headers']['Access-Control-Allow-Origin']
        negative='mounted-negative-control'
        req('census-get-denied','GET',census_path,405,no_store=True,group=negative,
            validator=lambda x:refused('METHOD_NOT_ALLOWED')(x) and observation['headers']['Allow']==['POST'])
        req('census-head-denied','HEAD',census_path,405,no_store=True,group=negative,
            validator=lambda x:x==b'' and observation['headers']['Allow']==['POST'] and
                    observation['headers']['Content-Length']==['39'] and not observation['headers']['Transfer-Encoding'] and
                    observation['headers']['Cache-Control']==['no-store'] and not observation['headers']['Access-Control-Allow-Origin'])
        req('census-no-session','POST',census_path,403,{},no_store=True,no_session=True,group=negative,
            validator=refused('REBUILD_L2TP_SESSION_REQUIRED'))
        req('census-wrong-csrf','POST',census_path,403,{},no_store=True,csrf_ok=False,group=negative,
            validator=lambda x:x.get('code')=='CSRF_TOKEN_INVALID' and not observation['headers']['Access-Control-Allow-Origin'])
        req('census-foreign-origin','POST',census_path,403,{},no_store=True,origin_override='http://foreign.invalid',group=negative,
            validator=lambda x:x.get('code')=='CSRF_ORIGIN_INVALID' and not observation['headers']['Access-Control-Allow-Origin'])
        req('census-malformed-json','POST',census_path,400,no_store=True,encoded=b'{"x":0,"x":1}',group=negative,
            validator=lambda x:exact(x,{'error':{'code':'REBUILD_INVALID_REQUEST'}}) and not observation['headers']['Access-Control-Allow-Origin'])
        req('census-body-limit','POST',census_path,400,no_store=True,encoded=b'{' + b' '*1024 + b'}',group=negative,
            validator=lambda x:exact(x,{'error':{'code':'REBUILD_INVALID_REQUEST'}}))
        precheck='/panel/delete-precheck/node/'+('0'*24)
        req('delete-precheck-no-session','GET',precheck,403,no_store=True,no_session=True,group=negative,
            validator=refused('panel-session-required'))
        req('delete-precheck-invalid-target','GET','/panel/delete-precheck/node/invalid',400,no_store=True,group=negative,
            validator=refused('invalid-target'))
        req('delete-precheck-exact-absence','GET',precheck,no_store=True,group='mounted-control',
            validator=lambda x:x.get('target',{}).get('presence') == 'absent' and not observation['headers']['ETag']
                               and not observation['headers']['Access-Control-Allow-Origin'])
    for i,n in enumerate((0,1,0)):
        req('session-census-'+str(i),'POST',relay+'/session-census',body={},no_store=True,
            validator=lambda x:exact(x,{'nodeId':node,'activeSessions':n}),credit=(
                ['stock-route/host-parser/modeled-idle','stock-route/host-parser/retained-active','stock-route/host-parser/modeled-drain'][i]
                if host else 'stock-route/model-census'))
        if i==1:
            if host:
                def no_remove_ticket(html):
                    try:
                        remove_ticket(html,node)
                    except AssertionError as error:
                        return str(error)=='FIVE_REMOVE_PREVIEW'
                    return False
                req('remove-preview-busy','GET','/panel/nodes/'+node,typ='text/html',no_store=True,
                    validator=no_remove_ticket,credit='stock-route/stock-ejs/remove-planner/modeled-ssh',group='mounted-negative-control')
            req('profile-snapshot','POST',rebuild+'/applied-profile-snapshot',body={'linkId':lid},
                validator=lambda x:exact(x,{'status':'prepared'}),credit='stock-route/model-snapshot')
            # Wire predicate from applied_login; independent MAIN/PID/readback is not modeled as passing.
            def subscription_dto(raw):
                if not 0<len(raw)<4096: return False
                line,=raw.decode('ascii').splitlines()
                if any(c.isspace() or ord(c)<32 for c in line): return False
                uri=urlsplit(line)
                q=parse_qs(uri.query,keep_blank_values=True,strict_parsing=True,max_num_fields=3)
                return (uri.scheme=='vless' and uri.netloc==f'{uri.username}@{addrs["P"]}:443' and not uri.path
                    and uri.hostname==addrs['P'] and uri.password is None and user is not None and uri.username==user['xrayUuid']
                    and uuid4(uri.username) and q in ({'type':['tcp'],'security':['none']},
                        {'type':['tcp'],'security':['none'],'encryption':['none']}))
            req('subscription-raw','GET','/api/files/'+token+'?format=raw',typ='text/plain',anonymous=True,
                validator=subscription_dto,credit='stock-route/model-publication')
            if host:
                # Arm stock shared limiter last in this bucket; no sleep or configured cap outside this process.
                probe='/api/files/'+token+'?format=raw'
                req('subscription-limit-allowed','GET',probe,typ='text/plain',anonymous=True,
                    validator=subscription_dto,group='mounted-control')
                req('subscription-limited','GET',probe,429,typ='text/plain',anonymous=True,group='mounted-negative-control',
                    validator=lambda raw:raw==b'# Too many requests' and observation['headers']['Retry-After']==['60'])
    req('session-census-unavailable-control','POST',relay+'/session-census',body={},no_store=True,
        validator=lambda x:exact(x,{'nodeId':node,'activeSessions':None}),credit='stock-route/model-census-unavailable',
        group='modeled-negative-control')
    req('account-disable','POST',acct+'/disable',body={'login':login},no_store=True,
        validator=lambda x:exact(x,{'executionMode':'rebuild','status':'disabled','login':login,'relayCount':1,'sessionsTerminated':0}),
        credit=account_credit)
    html=req('remove-preview-html','GET','/panel/nodes/'+node,typ='text/html',no_store=True,
        validator=lambda x:literal(hex64,remove_ticket(x,node)),credit=(
            'stock-route/stock-ejs/remove-planner/modeled-ssh' if host else 'stock-route/stock-ejs/model-estimate'))
    if html:
        ticket=remove_ticket(html,node)
        req('remove','POST',relay+'/remove',body={'decision':'confirm','ticket':ticket},no_store=True,
            validator=lambda x:exact(x,{'executionMode':'rebuild','status':'not_installed','nodeId':node}),
            credit='stock-route/remove-planner/modeled-ssh-and-commit' if host else 'stock-route/model-remove')
        if host:
            req('remove-spent-ticket-denied','POST',relay+'/remove',409,{'decision':'confirm','ticket':ticket},no_store=True,
                validator=lambda x:exact(x,{'error':{'code':'REBUILD_L2TP_REMOVE_CONFIRMATION_REQUIRED'}}),group='mounted-negative-control')
    else:
        emit({'case':'remove','group':'ordinary','unavailable':'no real ticket extracted from prior HTML'})
    if host:
        # Shared effect budget: the two previews and spent-ticket control also count.
        req('l2tp-effect-budget-limited','POST',relay+'/admission/confirm',429,{'challenge':'f'*64},typ='text/html',no_store=True,
            validator=lambda x:x==b'Too many requests, please try again later.' and observation['headers']['Retry-After']==['60'],
            group='mounted-negative-control')
    else:
        # Deliberately modeled unknown, neither authorization nor a retry of the confirmed input.
        req('admission-confirm-unknown-control','POST',relay+'/admission/confirm',503,{'challenge':'f'*64},no_store=True,
            validator=lambda x:exact(x,{'error':'Internal Server Error'}),credit='stock-route/model-unknown/sanitizer',group='modeled-negative-control')

try:
    require(bool(select.select([server.stdout],[],[],10)[0]),'SERVER_READY_TIMEOUT')
    ready = json.loads(server.stdout.readline())
    require(set(ready)==({'port','cookie','csrf','node','link','nodeVersion'}|({'subscriber'} if args.insert else set())),'READY_SHAPE')
    require(type(ready['port']) is int and 1023 < ready['port'] < 65536,'READY_PORT')
    require(panel.LO=='127.0.0.1','READER_LOOPBACK')
    panel.PORTS['panel']=ready['port']
    if args.insert:
        panel.http.client.HTTPConnection=ObserveConnection
        insert_subscription()
        panel.http.client.HTTPConnection=real_connection
        if not args.insert_rate_control:
            from test_mounted_five_insert import trace
            insert_result = trace(ready, state, emit)
    else:
        panel.http.client.HTTPConnection=ObserveConnection
        go()
finally:
    panel.http.client.HTTPConnection=real_connection
    server.stdin.close()
    try:
        server.wait(timeout=5)
    except subprocess.TimeoutExpired:
        server.kill(); server.wait(); raise
    wire.close(); log.close()

if args.insert:
    require(server.returncode==0,'SERVER_EXIT')
    if args.insert_rate_control:
        print('STOCK_LIMIT_CONTROL: 100 x 200, 1 x 429')
        raise SystemExit(0)
    print(json.dumps(dict(nodeVersion=ready['nodeVersion'], **insert_result),sort_keys=True))
    raise SystemExit(0)  # Credit the mounted HTTP seam only, never native acceptance.

require(len(rows)==len({r['case'] for r in rows}),'CASE_DUPLICATE')
red=[r['case'] for r in rows if r.get('parser')=='rejected' and r.get('error')=='PANEL_HTTP_FRAMING' and r.get('chunked')
    and r.get('status')==200 and r.get('bodyReadCalls')==0 and r['headers']['Transfer-Encoding']==['chunked']
    and not r['headers']['Content-Length']]
expected_red=['admission-probe','admission-verify','admission-confirm','psk-reveal',
    *[f'session-census-{i}' for i in range(3)],'session-census-unavailable-control']
errors=[r['case'] for r in rows if (r.get('error') and not (args.mode=='fixed-red' and r['case'] in red)) or 'unavailable' in r]
if server.returncode!=0:
    errors.append('SERVER_EXIT')
if args.mode=='fixed-red' and red!=expected_red:
    errors.append('WRONG_RED_ROSTER')
expected_stock=expected_red[:4]+['delete-precheck-exact-absence']+expected_red[4:] if host else expected_red
if args.mode in ('stock','fixed') and [r['case'] for r in rows if r.get('chunked')] != expected_stock:
    errors.append('WRONG_STOCK_CHUNKED_ROSTER')
summary={'nodeVersion':ready['nodeVersion'],'mode':args.mode,'cases':len(rows),'serverExit':server.returncode,
    'dto':dict(Counter(r.get('dto','not-sent') for r in rows)),
    'groups':dict(Counter(r['group'] for r in rows)),
    'dtoProvenance':dict(Counter(r['dtoProvenance'] for r in rows if 'dtoProvenance' in r)),
    'chunked':[r['case'] for r in rows if r.get('chunked')],'strictChunkedRefusals':red,
    'headFramingRefusals':[r['case'] for r in rows if r.get('parser')=='head-framing-refusal-verified'],
    'unavailable':{r['case']:r['unavailable'] for r in rows if 'unavailable' in r},'errors':errors}
(out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
print(json.dumps(summary,sort_keys=True))
raise SystemExit(bool(errors))
