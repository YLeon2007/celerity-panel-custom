"""Exercise the stock three-stage reverse family switch in run.sh's private netns."""

from contextlib import ExitStack, contextmanager
from copy import deepcopy
from hashlib import sha256
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess as sp
import sys
import time
from typing import Any

EVIDENCE = Path('/evidence')
ACCESS = Path('/var/log/xray/access.log')
ORIGIN = '192.0.2.59'
LOOPBACK = '127.0.0.1'
RELAY_V4 = '127.0.0.2'
RELAY_V6 = '2001:db8:59::2'
FIRST_V4 = '127.0.0.3'
FIRST, GATEWAY, REVERSE = 25120, 25121, 25122
SOCKS = {'primary': 25130, 'extra': 25131}
CHANGED = {'relay-main', 'pinned-bridge'}
STABLE = {'portal-main', 'first-main', 'first-bridge', 'pinned-main'}
BODY = 65536


def require(condition, detail):
    if not condition:
        raise AssertionError(detail)


def command(*args):
    return sp.check_output(args, text=True, timeout=5).strip()


def eventually(check, detail):
    end = time.monotonic() + 5
    while time.monotonic() < end:
        value = check()
        if value:
            return value
        time.sleep(0.025)
    raise AssertionError(detail)


def save(path, data):
    path.write_text(json.dumps(data, indent=2) + '\n')


def digest(data):
    return sha256(data).hexdigest()


def tagged(rows, tag):
    (row,) = [row for row in rows if row['tag'] == tag]
    return row


def check_reverse(plan, images, link, port, address, listener, dialer):
    suffix = link['_id'][:8]
    keys = plan['stages'][0]['preparedKeysByLink'][link['_id']]
    conn = tagged(images[listener]['inbounds'], f'rebuild-rp-conn-{suffix}')
    dial = tagged(images[dialer]['outbounds'], f'rebuild-rp-dial-{suffix}')
    require(link['mode'] == 'reverse' and link['tunnelEncryption'] == 'vless-enc'
            and conn['protocol'] == dial['protocol'] == 'vless', 'expected encrypted VLESS reverse')
    require(conn['listen'] == '0.0.0.0' and conn['port'] == port and conn['settings'] == {
        'decryption': keys['decryption'],
        'clients': [{'id': link['tunnelUuid'], 'reverse': {'tag': f'rebuild-rp-egress-{suffix}'}}],
    } and dial['settings'] == {
        'address': address, 'port': port, 'id': link['tunnelUuid'], 'encryption': keys['encryption'],
        'reverse': {'tag': f'rebuild-rp-ingress-{suffix}'},
    }, 'wrong reverse endpoint or wire settings')
    return conn, dial


def validate_composition(plan):
    opening, changed, returned = plan['stages']
    require([s['family'] for s in plan['stages']] == [4, 6, 4], 'wrong stage roster')
    require(opening['images'] == returned['images'] and opening['input'] == returned['input'], 'inexact inverse')
    require(all(s['preparedKeysByLink'] == opening['preparedKeysByLink'] for s in plan['stages']), 'link key drift')
    only_family = deepcopy(opening['input'])
    ids = plan['ids']
    (gateway,) = [link for link in opening['input']['links'] if link['tunnelPort'] == GATEWAY]
    (link,) = [link for link in only_family['links'] if link['_id'] == plan['changingId']]
    require((gateway['portalNode'], gateway['bridgeNode'], gateway['ipVersion']) == (ids['portal'], ids['relay'], 4)
            and (link['portalNode'], link['bridgeNode'], link['ipVersion']) == (ids['relay'], ids['pinned'], 4),
            'unexpected pinned path')
    link['ipVersion'] = 6
    require(only_family == changed['input'], 'graph, pins or accounts changed')
    require(opening['images'].keys() == changed['images'].keys(), 'profile roster changed')
    require({name for name, image in opening['images'].items() if image != changed['images'][name]} == CHANGED,
            'unexpected changed profiles')
    old = {name: json.loads(raw) for name, raw in opening['images'].items()}
    new = {name: json.loads(raw) for name, raw in changed['images'].items()}
    check_reverse(plan, old, gateway, GATEWAY, LOOPBACK, 'portal-main', 'relay-main')
    conn, dial = check_reverse(plan, old, link, REVERSE, RELAY_V4, 'relay-main', 'pinned-bridge')
    conn['listen'] = RELAY_V6
    dial['settings']['address'] = RELAY_V6
    require(old == new, 'profile drift beyond reverse listen/dial addresses')
    portal = new['portal-main']
    subscriber = [tagged(portal['inbounds'], plan[tag]) for tag in ('primary', 'extra')]
    require(subscriber[0]['port'] != subscriber[1]['port']
            and all([c['id'] for c in row['settings']['clients']] == [plan['uuid']] for row in subscriber),
            'subscriber ports or accounts')
    # Check the omission control with the actual composer. It must inherit the
    # first path, while the explicit selector uses the IPv4 reverse gateway.
    def selected(config, tag):
        return next(rule['outboundTag'] for rule in config['routing']['rules']
                    if tag in rule.get('inboundTag', []) and rule['ruleTag'].endswith('-default'))

    inherited = json.loads(plan['withoutPin']['images']['portal-main'])
    require(selected(portal, plan['primary']) == selected(inherited, plan['extra']) == 'fwd-aaaaaaaa'
            and selected(portal, plan['extra']) == 'rebuild-rp-egress-bbbbbbbb',
            'wrong explicit pin or inherited control')
    require(plan['stages'][0]['input']['nodes'][0]['xray']['extraInbounds'][0]['relayExitNodeId']
            == plan['ids']['pinned'], 'wrong persisted extra selection input')
    return {tag: cfg['port'] for tag, cfg in zip(('primary', 'extra'), subscriber)}


def endpoint(value):
    host, port = value.rsplit(':', 1)
    ip = ipaddress.ip_address(host.strip('[]'))
    return str(getattr(ip, 'ipv4_mapped', None) or ip), int(port)


def owners(row):
    return list(map(int, re.findall(r'\bpid=(\d+)', row)))


def listener(core, port):
    rows = command('ss', '-Hlnpte', f'sport = :{port}').splitlines()
    if len(rows) != 1 or owners(rows[0]) != [core.child.pid]:
        return None
    cookie = re.search(r'\bsk:([0-9a-f]+)', rows[0])
    if cookie is None:
        raise AssertionError('missing listener socket cookie')
    return {'local': rows[0].split()[3], 'cookie': cookie[1]}


def registered_reverse(core, tag):
    api = tagged(json.loads(core.image.read_bytes())['inbounds'], 'API_INBOUND')
    port = api['port']
    require(api['listen'] == LOOPBACK and listener(core, port), f'{core.name}: API ownership')
    raw = command(core.binary, 'api', 'lso', f'--server={LOOPBACK}:{port}', '-t=1')
    tags = [row['tag'] for row in json.loads(raw)['outbounds']]
    require(tags.count(tag) <= 1, f'{core.name}: duplicate reverse handler')
    return tag in tags


class Core:
    def __init__(self, name, binary, image):
        self.name, self.binary = name, binary
        self.image = Path(f'{name}.json')
        data = image.encode()
        candidate = self.image.with_suffix('.next.json')
        candidate.write_bytes(data)
        self.sha = digest(data)
        Path('/tmp/debug').mkdir(exist_ok=True)
        self.debug = Path('/tmp/debug') / (name + '.log')
        with self.debug.open('ab') as log:
            sp.run([binary, 'run', '-test', '-c', candidate],
                   stdout=log, stderr=sp.STDOUT, check=True, timeout=4)
            candidate.replace(self.image)
            self.inode = self.image.stat().st_ino
            self.child = sp.Popen([binary, 'run', '-c', self.image], stdin=sp.DEVNULL, stdout=log, stderr=sp.STDOUT)

    def generation(self):
        pid = self.child.pid
        if self.child.poll() is not None:
            tail = self.debug.read_text(errors='replace').splitlines()[-6:]
            raise AssertionError((self.name, self.child.returncode, tail))
        if not os.path.samefile(f'/proc/{pid}/exe', self.binary):
            return None
        start = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19]
        require(self.image.stat().st_ino == self.inode and digest(self.image.read_bytes()) == self.sha,
                f'{self.name} boot image drift')
        return {'pid': pid, 'startTick': int(start), 'inode': self.inode, 'sha256': self.sha}

    def stop(self):
        if self.child.poll() is None:
            self.child.terminate()
        try:
            code = self.child.wait(timeout=2)
        except sp.TimeoutExpired:
            self.child.kill()
            self.child.wait(timeout=2)
            raise AssertionError(f'{self.name} required SIGKILL') from None
        require(code == 0, f'{self.name} shutdown {code}')
        return code


def start(stack, name, binary, raw):
    child = Core(name, binary, raw)
    stack.callback(child.stop)
    eventually(child.generation, f'{name} executable')
    for inbound in json.loads(raw)['inbounds']:
        eventually(lambda: listener(child, inbound['port']), f"{name} listener {inbound['tag']}")
    return child


def tcp_rows(port, family):
    # A dual-stack wildcard has native IPv6 accepted FDs for IPv4 peers.
    # Check both raw endpoints and classify mapped addresses as IPv4 on wire.
    text = command('ss', '-Htnpie', 'state', 'established', f'( sport = :{port} or dport = :{port} )')
    rows, counters = [], None
    for line in text.splitlines():
        if m := re.search(r'\bsk:([0-9a-f]+)', line):
            socket_endpoints = line.split()[2:4]
            local, peer = map(endpoint, socket_endpoints)
            counters = None
            if {ipaddress.ip_address(value[0]).version for value in (local, peer)} == {family}:
                counters = {}
                rows.append({'local': local, 'peer': peer, 'rawEndpoints': socket_endpoints,
                             'cookie': m[1], 'pids': owners(line), 'counters': counters})
        if counters is not None:
            counters.update({key: int(value) for key, value in re.findall(
                r'\b(bytes_acked|bytes_received):(\d+)', line)})
    return rows


def socket_pairs(port, family, address, dialer, receiver):
    rows = tcp_rows(port, family)
    target = (address, port)
    return {(out['cookie'], inc['cookie']): (out, inc) for out in rows for inc in rows
            if out['peer'] == target and inc['local'] == target and out['local'] == inc['peer']
            and out['pids'] == [dialer.child.pid] and inc['pids'] == [receiver.child.pid]}


def carrier_snapshot(hops):
    return {name: socket_pairs(*args) for name, args in hops.items()}


def measured_carriers(hops, before):
    after = carrier_snapshot(hops)
    proved = {}
    for name, bookends in before.items():
        found = []
        for cookies in bookends.keys() & after[name].keys():
            old, new = bookends[cookies], after[name][cookies]
            if any((a['local'], a['peer'], a['pids']) != (b['local'], b['peer'], b['pids']) for a, b in zip(old, new)):
                continue
            deltas = [{key: row['counters'].get(key, 0) - baseline['counters'].get(key, 0)
                       for key in ('bytes_acked', 'bytes_received')} for baseline, row in zip(old, new)]
            if all(value >= BODY for counters in deltas for value in counters.values()):
                found.append({'family': hops[name][1], 'dialer': {**new[0], 'delta': deltas[0], 'before': old[0]['counters']},
                              'listener': {**new[1], 'delta': deltas[1], 'before': old[1]['counters']}})
        require(len(found) <= 1, f'{name}: ambiguous payload carrier')
        if not found:
            return None
        proved[name] = found[0]
    return proved


def recv(sock, count):
    data = bytearray()
    while len(data) < count:
        part = sock.recv(count - len(data))
        require(part, 'early TCP EOF')
        data.extend(part)
    return data


class OriginTimeout(TimeoutError):
    def __init__(self, entry, port):
        super().__init__(f'{entry}: origin {ORIGIN}:{port} did not accept TCP')
        self.port = port


@contextmanager
def flow(label):
    with socket.socket() as origin, socket.create_connection((LOOPBACK, SOCKS[label]), timeout=4) as consumer:
        origin.bind((ORIGIN, 0))
        origin.listen(1)
        origin.settimeout(4)
        port = origin.getsockname()[1]
        consumer.sendall(b'\x05\x01\x00')
        require(recv(consumer, 2) == b'\x05\x00', 'SOCKS method')
        consumer.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(ORIGIN) + struct.pack('!H', port))
        head = recv(consumer, 4)
        require(head[:3] == b'\x05\x00\x00' and head[3] in (1, 4), 'SOCKS connect')
        recv(consumer, {1: 4, 4: 16}[head[3]] + 2)
        nonce = os.urandom(32)
        consumer.sendall(nonce)
        try:
            peer, remote = origin.accept()
        except TimeoutError as exc:
            raise OriginTimeout(label, port) from exc
        with peer:
            peer.settimeout(4)
            require(recv(peer, len(nonce)) == nonce, 'wrong origin nonce')
            yield consumer, peer, remote, port


def exchange(consumer, peer, size):
    for source, destination in ((consumer, peer), (peer, consumer)):
        data = os.urandom(size)
        source.sendall(data)
        require(recv(destination, size) == data, 'wrong echo payload')


def access_routes(offset, port, expected):
    data = ACCESS.read_bytes()[offset:].decode()
    pattern = rf' accepted tcp:{re.escape(ORIGIN)}:{port} \[([^\s]+) (?:->|>>) ([^\s\]]+)\]'
    routes = [m.groups() for line in data.split('\n')[:-1] if (m := re.search(pattern, line))]
    require(set(routes) <= expected and len(routes) == len(set(routes)), ('unexpected access trace', routes, expected))
    return sorted(routes) if set(routes) == expected else None


def transfer(label, running, family, plan):
    portal, relay = (running[name] for name in ('portal-main', 'relay-main'))
    first, pinned = (running[name] for name in ('first-bridge', 'pinned-bridge'))
    reverse_address = RELAY_V6 if family == 6 else RELAY_V4
    if label == 'primary':
        exit_core = first
        hops = {'portal-first': (FIRST, 4, FIRST_V4, portal, first)}
        expected = {(plan['primary'], 'fwd-aaaaaaaa'), ('fwd-hop-aaaaaaaa', 'freedom')}
    else:
        exit_core = pinned
        hops = {'relay-dials-portal': (GATEWAY, 4, LOOPBACK, relay, portal),
                'pinned-dials-relay': (REVERSE, family, reverse_address, pinned, relay)}
        expected = {(plan['extra'], 'rebuild-rp-egress-bbbbbbbb'),
                    ('rebuild-rp-ingress-bbbbbbbb', 'rebuild-rp-egress-cccccccc'),
                    ('rebuild-rp-ingress-cccccccc', 'freedom')}
    offset = ACCESS.stat().st_size if ACCESS.exists() else 0
    with flow(label) as (consumer, peer, remote, port):
        (origin_dialer,) = [row for row in tcp_rows(port, 4) if row['local'] == remote and row['peer'] == (ORIGIN, port)]
        require(origin_dialer['pids'] == [exit_core.child.pid], 'origin socket belongs to wrong exit')
        before = carrier_snapshot(hops)
        require(all(before.values()), f'{label}: missing pre-transfer socket pair')
        exchange(consumer, peer, BODY)
        carriers = eventually(lambda: measured_carriers(hops, before), f'{label}: missing per-cookie byte evidence')
        routes = eventually(lambda: access_routes(offset, port, expected), f'{label}: missing access trace')
    return {'entry': label, 'payloadPerDirection': BODY, 'originOwner': exit_core.name, 'originSocket': origin_dialer,
            'routes': routes, 'carriers': carriers}


def client_config(ports, uuid):
    return json.dumps({'inbounds': [{'tag': label, 'listen': LOOPBACK, 'port': SOCKS[label], 'protocol': 'socks'}
                                     for label in SOCKS],
                       'outbounds': [{'tag': label, 'protocol': 'vless', 'settings': {'vnext': [{
                           'address': LOOPBACK, 'port': ports[label], 'users': [{'id': uuid, 'encryption': 'none'}],
                       }]}} for label in SOCKS],
                       'routing': {'rules': [{'type': 'field', 'inboundTag': [label], 'outboundTag': label}
                                             for label in SOCKS]}})


def write_geoip():
    # Same namespace-local PRIVATE asset as native-mixed-family. Leave the
    # composer’s protective rules enabled and use an RFC 5737 origin on lo.
    def field(tag, data):
        require(len(data) < 128, 'geo fixture size')
        return bytes((tag, len(data))) + data

    data = field(10, b'PRIVATE')
    for block in ('127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'):
        net = ipaddress.ip_network(block)
        data += field(18, field(10, net.network_address.packed) + bytes((16, net.prefixlen)))
    Path('assets').mkdir()
    Path('assets/geoip.dat').write_bytes(field(10, data))


def scenario(plan, ports, cores):
    waits, settled, heartbeat, attempts, first_misses = [], [], [], [], []
    running = {}

    def activate(stack, stage, name):
        running[name] = start(stack, name, cores[name.rsplit('-', 1)[0]], stage['images'][name])

    with ExitStack() as stack:
        for name in ('first-main', 'first-bridge', 'portal-main', 'relay-main', 'pinned-main', 'pinned-bridge'):
            activate(stack, plan['stages'][0], name)
        client = start(stack, 'subscriber', cores['portal'], client_config(ports, plan['uuid']))
        portal = running['portal-main']
        stable = {name: running[name].generation() for name in STABLE}
        portal_ports = {**ports, 'relay-reverse': GATEWAY}
        ingress = {tag: listener(portal, port) for tag, port in portal_ports.items()}
        require(all(ingress.values()), 'initial portal listener pins')
        client_generation = client.generation()

        def portal_online(label, persistent):
            require({name: running[name].generation() for name in STABLE} == stable
                    and client.generation() == client_generation,
                    'a retained core changed generation')
            require({tag: listener(portal, port) for tag, port in portal_ports.items()} == ingress,
                    'portal listener changed')
            exchange(*persistent[:2], 256)
            heartbeat.append(label)
            save(EVIDENCE / 'primary-heartbeats.json', {'heartbeats': heartbeat, 'listeners': ingress,
                                                        'portal': stable['portal-main']})

        def replace(stage, name, persistent):
            label = stage['name']
            previous = running[name]
            old_generation = previous.generation()
            wait = {'stage': label, 'profile': name, 'previous': old_generation, 'exit': previous.stop()}
            waits.append(wait)
            save(EVIDENCE / 'restart-waits.json', waits)
            portal_online(f'{label}:stopped-{name}', persistent)
            if name == 'relay-main':
                require(not command('ss', '-Hltn', f'sport = :{REVERSE}'), 'old reverse listener remains')
            activate(stack, stage, name)
            new_generation = running[name].generation()
            require(new_generation['pid'] != old_generation['pid']
                    and new_generation['inode'] != old_generation['inode'], 'stale process or file generation')
            wait['successor'] = new_generation
            save(EVIDENCE / 'restart-waits.json', waits)
            portal_online(f'{label}:started-{name}', persistent)

        worker = stack.enter_context(sp.Popen(['node','/app/scripts/native-pinned-family/controller.cjs'],
                                               stdin=sp.PIPE, stdout=sp.PIPE, text=True))
        stack.callback(lambda: worker.kill() if worker.poll() is None else None)

        def send(row):
            assert worker.stdin is not None
            print(json.dumps(row,separators=(',',':')),file=worker.stdin,flush=True)

        def receive():
            assert worker.stdout is not None
            raw = worker.stdout.readline()
            require(raw and len(raw) < 50000, 'missing controller reply')
            return json.loads(raw)

        send(plan)
        observer = receive()
        require(observer['action']=='probe','missing runtime observer')
        # The namespace owns its children directly. Supply their binary/PID
        # in place of the production systemd query. Run the actual probe body.
        api: dict[str, Any] = {'__name__':'fixture'}
        exec(compile(observer['probe'],'family-readiness','exec'),api)
        receipts = []

        def apply(stage, persistent):
            send({'name':stage['name']})
            changed, probes, ready = [], [], []
            while True:
                event = receive()
                if event['action']=='applied':
                    require(event['name']==stage['name'] and event['preview'] and event['apply'] and
                            event['locks']==0 and not event['clientChanges'], 'coordinator outcome')
                    require(changed==['relay-main','pinned-bridge'], 'profile writer scope')
                    require(len(probes)==(2 if stage['family']==6 else 0), 'IPv6 admission count')
                    require(set(ready)=={'relay-main','portal-main'}, 'readiness roster')
                    receipts.append(dict(event,changed=changed,tcp6=probes,ready=ready))
                    save(EVIDENCE / 'coordinator.json',receipts)
                    return
                if event['action']=='ipv6':
                    require((event['address'],event['port'],event['previousIpv4Profile']) ==
                            (RELAY_V6,REVERSE,'main'),'unexpected IPv6 tuple')
                    with socket.socket(socket.AF_INET6,socket.SOCK_STREAM) as sock:
                        sock.settimeout(2)
                        sock.connect((RELAY_V6,REVERSE))
                        probes.append(sock.getpeername()[:2])
                elif event['action']=='replace':
                    key = event['key']
                    require(key == ('relay-main','pinned-bridge')[len(changed)] and
                            running[key].sha == event['before'] and
                            digest(stage['images'][key].encode()) == event['after'], 'coordinator image mismatch')
                    old_pinned = running['pinned-bridge'].generation()
                    replace(stage,key,persistent)
                    if key=='relay-main':
                        require(running['pinned-bridge'].generation()==old_pinned,'premature BRIDGE restart')
                        waits[-1]['retainedPinnedBridge']=old_pinned
                    changed.append(key)
                elif event['action']=='ready':
                    key, check = event['key'], event['check']
                    core = running[key]
                    api['CORE'] = core.binary
                    api['current_pid'] = lambda: core.generation()['pid']
                    saved = sys.argv
                    try:
                        sys.argv = ['probe',check['address'],str(check['port']),str(check['apiPort']),check['tag']]
                        require(api['ready'](), 'reverse probe failed: '+key)
                    finally:
                        sys.argv = saved
                    ready.append(key)
                else:
                    raise AssertionError('unknown controller event')
                send({'ok':True})

        with flow('primary') as persistent:
            for index, stage in enumerate(plan['stages']):
                label, family = stage['name'], stage['family']
                address = RELAY_V6 if family == 6 else RELAY_V4
                portal_online(f'{label}:enter', persistent)
                if index:
                    apply(stage,persistent)
                dialer, receiver = running['pinned-bridge'], running['relay-main']
                pinned_listener = listener(receiver, REVERSE)
                wrong_family = 10 - family
                require(pinned_listener, 'missing reverse listener')
                if family == 6:
                    require(endpoint(pinned_listener['local']) == (address, REVERSE)
                            and not command('ss', '-H4ltnp', f'sport = :{REVERSE}'), 'wrong IPv6 listener binding')
                else:
                    require(pinned_listener['local'] in (f'*:{REVERSE}', f'0.0.0.0:{REVERSE}'), 'expected wildcard bind')
                handlers = {'portal-main': 'rebuild-rp-egress-bbbbbbbb', 'relay-main': 'rebuild-rp-egress-cccccccc'}

                def ready_reverse_pairs():
                    # A TCP connection can precede handler registration, and
                    # a registered handler can outlive its dialer. Require both
                    # reads and attribute payload separately to the live pair.
                    if not all(registered_reverse(running[owner], tag) for owner, tag in handlers.items()):
                        return None
                    pairs = carrier_snapshot({'relay-dials-portal': (GATEWAY, 4, LOOPBACK, receiver, portal),
                                              'pinned-dials-relay': (REVERSE, family, address, dialer, receiver)})
                    return {hop: list(rows.values()) for hop, rows in pairs.items()} if all(pairs.values()) else None

                registration = eventually(ready_reverse_pairs, 'missing reverse handler or owned TCP pair')
                require(not tcp_rows(REVERSE, wrong_family), 'wrong-family reverse sockets survived')
                generations = {name: core.generation() for name, core in running.items()}
                state = {'stage': label, 'family': family, 'reverseListener': pinned_listener,
                         'generations': generations, 'reverseTcpPairs': registration, 'registeredTags': handlers}
                save(EVIDENCE / f'{label}-ready.json', state)
                # First extra request after the transition, with no warm-up or retry.
                attempt = {'stage': label, 'entry': 'extra', 'attempt': 1, 'outcome': 'started'}
                attempts.append(attempt)
                save(EVIDENCE / 'first-extra-attempts.json', attempts)
                extra = None
                try:
                    extra = transfer('extra', running, family, plan)
                except OriginTimeout as exc:
                    attempt.update(outcome='origin-accept-timeout', originPort=exc.port)
                    first_misses.append(attempt.copy())
                    save(EVIDENCE / 'first-misses.json', first_misses)
                    print(f'MISS {label} {exc}', flush=True)
                except Exception as exc:
                    attempt.update(outcome='failed', error=type(exc).__name__)
                    raise
                else:
                    attempt['outcome'] = 'PASS'
                    save(EVIDENCE / f'{label}-extra.json', extra)
                finally:
                    save(EVIDENCE / 'first-extra-attempts.json', attempts)
                primary = transfer('primary', running, family, plan)
                save(EVIDENCE / f'{label}-primary.json', primary)
                portal_online(f'{label}:sampled', persistent)
                require({name: core.generation() for name, core in running.items()} == generations,
                        'core generation changed during stage sampling')
                receipt = {**state, 'firstExtra': attempt, 'flows': [primary] if extra is None else [primary, extra]}
                save(EVIDENCE / f'{label}.json', receipt)
                if extra is not None:
                    settled.append(receipt)
                    print(f'PASS {label} primary via first bridge, extra via two reverse hops with IPv{family} suffix',
                          flush=True)
        require(worker.wait(timeout=3)==0 and len(receipts)==2, 'controller exit')
    require(not command('ss', '-Hltnp'), 'leftover TCP listener')
    require(all(core.child.returncode == 0 for core in [*running.values(), client]), 'missing clean final waits')
    return {'settled': settled, 'restartWaits': waits, 'portalListeners': ingress, 'primaryContinuity': heartbeat,
            'firstExtraAttempts': attempts, 'firstExtraMisses': first_misses}


def main():
    netns = os.readlink('/proc/self/ns/net')
    require(__debug__ and netns != sys.argv[1], 'expected private namespace')
    links = json.loads(command('ip', '-j', 'link'))
    require([link['ifname'] for link in links] == ['lo'] and 'UP' in links[0]['flags'], 'expected only lo up')
    defaults = {family: command('ip', family, 'route', 'show', 'default') for family in ('-4', '-6')}
    require(not any(defaults.values()), 'default route')
    cgroup = Path('/sys/fs/cgroup')
    require(os.statvfs(cgroup).f_flag & os.ST_RDONLY, 'expected read-only scope mount')
    limits = {name: (cgroup / name).read_text().strip()
              for name in ('memory.max', 'memory.high', 'memory.swap.max', 'cpu.max')}
    require(all(value.split()[0].isdigit() for value in limits.values()), 'expected finite CPU and memory limits')
    save(EVIDENCE / 'isolation.json', {'parentNetns': sys.argv[1], 'netns': netns,
                                       'interfaces': ['lo'], 'defaultRoutes': defaults, 'limits': limits})
    write_geoip()
    adapter = '/app/scripts/native-pinned-family/compose.cjs'
    plan = json.loads(command('node', adapter))
    ports = validate_composition(plan)
    save(EVIDENCE / 'composition.json', {'source': 'stock composer with synthetic inputs',
         'stages': [{'name': stage['name'], 'links': [{field: link[field] for field in (
             '_id', 'portalNode', 'bridgeNode', 'mode', 'ipVersion', 'tunnelPort', 'tunnelEncryption',
         )} for link in stage['input']['links']],
             'profileSha256': {name: digest(raw.encode()) for name, raw in stage['images'].items()}}
             for stage in plan['stages']], 'ids': plan['ids'], 'versions': plan['versions']})
    cores = {role: '/tools/xray-' + ('old' if ver == '26.3.27' else 'new') for role, ver in plan['versions'].items()}
    for role, binary in cores.items():
        require(command(binary, 'version').split()[1] == plan['versions'][role], f'{role} binary version')
    try:
        result = scenario(plan, ports, cores)
    finally:
        if ACCESS.exists():
            (EVIDENCE / 'access.log').write_bytes(ACCESS.read_bytes())
        for log in Path('/tmp/debug').glob('*.log'):
            (EVIDENCE / (log.stem + '.xray.log')).write_bytes(log.read_bytes())
    status = 'HOLD' if result['firstExtraMisses'] else 'PASS'
    save(EVIDENCE / 'native-result.json', {'status': status, **result})
    return 0 if status == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
