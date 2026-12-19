# Embedded after the stock family/path/link helpers, using their number tokens.
import hashlib
import hmac
import json
import os
import re


RESERVE_SCOPE = re.compile(r'relay-reserve:(portal|reserve|gateway):(add|remove)' + (':(' + WIRE_ID + ')') * 4 +
                           r'(:dual-primary)?(:hot-portal|:restart-portal)?')
RESERVE_RESPONSE = {'tag': RESPONSE, 'protocol': 'blackhole', 'settings': {'response': {'type': 'http'}}}


def reserve_encode(value):
    """Reproduce compact composer bytes, preserving key order and number spelling."""
    def emit(item):
        if type(item) is dict:
            return '{' + ','.join(emit(key) + ':' + emit(val) for key, val in item.items()) + '}'
        if type(item) is list:
            return '[' + ','.join(map(emit, item)) + ']'
        if type(item) is tuple:
            return item[0]
        text = json.dumps(item, ensure_ascii=False, separators=(',', ':'))
        return re.sub('[\ud800-\udfff]', lambda match: '\\u%04x' % ord(match[0]), text)
    return emit(value).encode('utf-8')


def reserve_tag(kind, link):
    return 'rebuild-rp-' + kind + '-' + link[-8:]


def reserve_has(value, names):
    if type(value) is dict:
        return any(reserve_has(key, names) or reserve_has(item, names) for key, item in value.items())
    if type(value) is list:
        return any(reserve_has(item, names) for item in value)
    return type(value) is str and value in names


def reserve_strip(rows, key, names):
    found = [row for row in rows if row.get(key) in names]
    assert len(found) == len(names) and {row[key] for row in found} == set(names)
    rows[:] = [row for row in rows if row.get(key) not in names]
    return found


def reserve_dns(value):
    return (type(value) is str and 0 < len(value) <= 253 and
            all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', part) for part in value.split('.')))


def reserve_stream(stream, listener):
    assert stream['network'] == 'tcp'
    security = stream['security']
    assert security in ('none', 'tls', 'reality')
    assert set(stream) == {'network', 'security', 'sockopt'} | ({security + 'Settings'} if security != 'none' else set())
    sock = stream['sockopt']
    assert set(sock) == {'tcpFastOpen', 'tcpKeepAliveIdle', 'tcpNoDelay'}
    assert type(sock['tcpFastOpen']) is type(sock['tcpNoDelay']) is bool
    port_number(sock['tcpKeepAliveIdle'])
    if security == 'tls':
        tls = stream['tlsSettings']
        assert reserve_dns(tls['serverName'])
        if listener:
            assert set(tls) == {'serverName', 'minVersion', 'certificates'} and tls['minVersion'] == '1.2'
            cert, = tls['certificates']
            if 'certificateFile' in cert:
                assert cert == {'certificateFile': '/usr/local/etc/xray/cert.pem', 'keyFile': '/usr/local/etc/xray/key.pem'}
            else:
                assert set(cert) == {'ocspStapling', 'certificate', 'key'} and cert['ocspStapling'] == json_int(3600)
                assert all(type(cert[k]) is list and 0 < len(cert[k]) <= 1024 and all(
                    type(line) is str and len(line) <= 4096 and not any(c in line for c in '\r\n\0') for line in cert[k])
                           for k in ('certificate', 'key'))
        else:
            assert tls == {'serverName': tls['serverName'], 'useSystemCA': True}
    if security == 'reality':
        settings = stream['realitySettings']
        key = 'privateKey' if listener else 'publicKey'
        assert re.fullmatch(r'[A-Za-z0-9_-]{43}', settings[key])
        if listener:
            assert set(settings) == {'dest', 'serverNames', 'privateKey', 'shortIds'}
            host, sep, port = settings['dest'].rpartition(':')
            assert sep and (reserve_dns(host) or host.startswith('[') and host.endswith(']') and path_address(host[1:-1]).version == 6)
            port_number((port,))
            names, short_ids = settings['serverNames'], settings['shortIds']
            assert type(names) is list and 1 <= len(names) <= 64 and all(map(link_sni, names))
            assert len({name.lower() for name in names}) == len(names)
            assert type(short_ids) is list and 1 <= len(short_ids) <= 64
        else:
            assert set(settings) == {'serverName', 'fingerprint', 'publicKey', 'shortId'}
            assert link_sni(settings['serverName']) and settings['fingerprint'] in LINK_FINGERPRINTS
            short_ids = [settings['shortId']]
        assert all(re.fullmatch(r'(?:[0-9a-fA-F]{2}){0,8}', sid) for sid in short_ids)
    return security


def reserve_wire(row, link, listener, new=True, ipv6_alias=False):
    kind, route = ('conn', 'egress') if listener else ('dial', 'ingress')
    prefix = 'v6-' if ipv6_alias else ''
    assert row['tag'] == prefix + reserve_tag(kind, link) and row['protocol'] == 'vless'
    settings = row['settings']
    if listener:
        assert set(row) == {'tag', 'protocol', 'settings', 'streamSettings', 'listen', 'port'}
        assert set(settings) == {'clients', 'decryption'}
        auth, = settings['clients']
        address, port, crypt = row['listen'], row['port'], settings['decryption']
    else:
        assert set(row) == {'tag', 'protocol', 'settings', 'streamSettings'}
        assert set(settings) == {'address', 'port', 'id', 'encryption', 'reverse'}
        auth = settings
        address, port, crypt = settings['address'], settings['port'], settings['encryption']
    addr = path_address(address)
    assert not addr.is_multicast and not addr.is_loopback and not addr.is_link_local
    if listener:
        assert addr.is_unspecified == (addr.version == 4)
    else:
        assert not addr.is_unspecified
    assert re.fullmatch(UUID, auth['id'], re.I) and auth['reverse'] == {'tag': prefix + reserve_tag(route, link)}
    if new:
        security = reserve_stream(row['streamSettings'], listener)
        ticket = '600s' if listener else '0rtt'
        assert crypt == 'none' or (security == 'none' and
                                  re.fullmatch(r'mlkem768x25519plus\.native\.' + ticket + r'\.[A-Za-z0-9_-]{43}', crypt))
        if listener:
            fields = {'id', 'reverse'}
            if security == 'reality':
                identity = hashlib.sha256(auth['id'].lower().encode('ascii')).hexdigest()
                assert auth['email'] == f'rproof-{link}-{identity}@rebuild.invalid'
                fields.add('email')
            assert set(auth) == fields
    else:
        assert row['streamSettings']['network'] == 'tcp'
    return addr, port_number(port), auth['id'].lower()


def reserve_api(config):
    rule = config['routing']['rules'][0]
    assert config['api']['tag'] == 'API' and rule == {'inboundTag': ['API_INBOUND'], 'outboundTag': 'API', 'type': 'field'}
    api = tagged(config['inbounds'])['API_INBOUND']
    assert api['protocol'] == 'dokodemo-door' and api['listen'] == '127.0.0.1' and api['settings'] == {'address': '127.0.0.1'}


def reserve_rule(tag, inbound, target):
    return {'type': 'field', 'ruleTag': tag, 'inboundTag': inbound, 'outboundTag': target}


def reserve_sentinel(tag, inbound, target=RESPONSE):
    return {**reserve_rule(tag, inbound, target), 'ip': [PATH_CIDR], 'port': json_int(25400), 'network': 'tcp'}


def detach_primary_probe(config, role, anchor, primary, dual):
    if role == 'portal':
        tag = PROBE_PREFIX + anchor + '-primary'
        row = tagged(config['inbounds']).get(tag)
        if row is None:
            return
        domain = row['settings']['address']
        assert re.fullmatch(r'health-[0-9a-f]{48}\.invalid', domain)
        assert 20000 <= port_number(row['port']) < 26000
        assert row == {'tag': tag, 'port': row['port'], 'listen': '127.0.0.1', 'protocol': 'dokodemo-door',
                       'settings': {'address': domain, 'port': json_int(25400), 'network': 'tcp'}}
        assert config['routing']['rules'][1].get('ruleTag') == tag and config['inbounds'][-1] is row
        rule, = reserve_strip(config['routing']['rules'], 'ruleTag', [tag])
        assert rule == reserve_rule(tag, [tag], reserve_tag('egress', anchor))
        reserve_strip(config['inbounds'], 'tag', [tag])
        return port_number(row['port'])
    if role == 'gateway':
        ingress = reserve_tag('ingress', primary)
        tag = 'rebuild-path-detached-sentinel-' + anchor
        rules = config['routing']['rules']
        if not any(rule.get('ruleTag') == tag for rule in rules):
            return
        ingress_tags = [ingress, 'v6-' + ingress] if dual else [ingress]
        expected_index = len(ingress_tags) if dual else 0
        assert rules[expected_index].get('ruleTag') == tag and rules[-1]['inboundTag'] == ingress_tags
        dialer = tagged(config['outbounds'])[reserve_tag('dial', primary)]
        _, _, auth = reserve_wire(dialer, primary, False, new=False)
        digest = hmac.new(auth.encode('ascii'), f'rebuild-detached-v1:{anchor}:{primary}'.encode('ascii'), 'sha256').hexdigest()
        rule, = reserve_strip(rules, 'ruleTag', [tag])
        assert rule == {**reserve_rule(tag, ingress_tags, RESPONSE), 'domain': [f'full:health-{digest[:48]}.invalid'],
                        'port': json_int(25400), 'network': 'tcp'}
        assert config['outbounds'][-1] == RESERVE_RESPONSE
        if not dual:
            response, = reserve_strip(config['outbounds'], 'tag', [RESPONSE])
            assert response == RESERVE_RESPONSE


def reserve_portal(old, new, anchor, incoming, dual):
    reserve_api(old)
    assert old['outbounds'][0] == {'protocol': 'blackhole', 'tag': 'block'}
    isolated = (reserve_tag('egress', anchor), reserve_tag('egress', incoming))
    conn = reserve_tag('conn', incoming)
    group = GROUP_PREFIX + anchor
    probes = [PROBE_PREFIX + anchor + '-' + role for role in ('primary', 'reserve')]
    assert 'burstObservatory' not in old and not reserve_has(old, {conn, group, isolated[1], *probes})
    inbounds = tagged(new['inbounds'])
    anchor_address, _, anchor_auth = reserve_wire(inbounds[reserve_tag('conn', anchor)], anchor, True, new=False)
    address, port, auth = reserve_wire(inbounds[conn], incoming, True)
    assert address == anchor_address and auth != anchor_auth
    ports = [port]
    for tag in probes:
        number = inbounds[tag]['port']
        assert 20000 <= port_number(number) < 26000
        assert inbounds[tag] == {'tag': tag, 'port': number, 'listen': '127.0.0.1', 'protocol': 'dokodemo-door',
                                 'settings': {'address': PATH_IP, 'port': json_int(25400), 'network': 'tcp'}}
        ports.append(port_number(number))
    reserve_strip(new['inbounds'], 'tag', [conn, *probes])
    balancers = new['routing']['balancers']
    entry, = reserve_strip(balancers, 'tag', [group])
    assert entry == {'tag': group, 'selector': [isolated[0]],
                     'strategy': {'type': 'random' if dual else 'leastPing'},
                     **({} if dual else {'fallbackTag': isolated[1]})}
    assert all(not tag.startswith(prefix) for row in balancers for prefix in row['selector'] for tag in isolated)
    if 'balancers' not in old['routing']:
        assert not balancers
        del new['routing']['balancers']
    assert all(not tag.startswith(path) for tag in [*inbounds, *tagged(new['outbounds']), new['api']['tag']]
               for path in isolated)
    reverse = [account['reverse']['tag'] for inbound in inbounds.values() for account in inbound['settings'].get('clients', [])
               if 'reverse' in account]
    assert all(sum(tag.startswith(path) for tag in reverse) == 1 for path in isolated)
    previous = old.get('observatory', {}).get('subjectSelector', [])
    assert not any(tag.startswith(prefix) for prefix in previous for tag in isolated)
    if not dual:
        observatory = new['observatory']
        assert observatory == {'subjectSelector': [*previous, *isolated], 'probeUrl': f'http://{PATH_IP}:25400/health',
                               'probeInterval': '1s', 'enableConcurrency': True}
        if 'observatory' in old:
            assert previous
            observatory['subjectSelector'] = previous
        else:
            del new['observatory']
    rules = new['routing']['rules']
    index = next(i for i, rule in enumerate(rules) if rule.get('ruleTag') == probes[0])
    assert index >= 1 and all(str(rule.get('ruleTag', '')).startswith(PROBE_PREFIX) for rule in rules[1:index])
    assert rules[index:index + 2] == [reserve_rule(tag, [tag], path) for tag, path in zip(probes, isolated)]
    del rules[index:index + 2]
    labels = set()
    for rule in rules:
        if rule.get('balancerTag') != group:
            assert rule.get('outboundTag') != isolated[0]
            continue
        label, tags = rule['ruleTag'], rule['inboundTag']
        assert re.fullmatch(r'(?:rebuild-policy-(?:(?:portal|transit)-[0-9a-f]{8}-)?|'
                            r'rebuild-extra-inbound-[0-9]+-|rebuild-cascade-publication-)default', label)
        assert label not in labels and type(tags) is list and tags and len(set(tags)) == len(tags)
        assert 'API_INBOUND' not in tags and conn not in tags and not set(tags) & set(probes)
        assert rule == {'type': 'field', 'ruleTag': label, 'inboundTag': tags, 'balancerTag': group}
        labels.add(label)
        # Replace one key in its original position. The final byte comparison
        # also authenticates the rule order and the exact stock predicates.
        items = [('outboundTag', isolated[0]) if key == 'balancerTag' else (key, value)
                 for key, value in rule.items()]
        rule.clear()
        rule.update(items)
    if 'rebuild-policy-default' not in labels:
        assert dual and len(labels) == 1
        label, = labels
        assert re.fullmatch(r'rebuild-extra-inbound-[0-9]+-default', label)
        pinned, = (rule for rule in rules if rule.get('ruleTag') == label)
        assert len(pinned['inboundTag']) == 1
    assert not reserve_has(new, {conn, group, isolated[1], *probes})
    return ports


def reserve_relay(old, new, incoming, exit_link, dual):
    reserve_api(old)
    conn, dial = reserve_tag('conn', exit_link), reserve_tag('dial', incoming)
    ingress, egress = reserve_tag('ingress', incoming), reserve_tag('egress', exit_link)
    label = 'rebuild-path-reserve-transit-' + incoming
    claimed = {conn, dial, ingress, egress, label}
    assert not reserve_has(old, claimed)
    assert not any(key in old for key in ('observatory', 'burstObservatory', 'reverse'))
    assert old['outbounds'] == [{'protocol': 'blackhole', 'tag': 'block'}]
    subscribers = [row for row in old['inbounds'] if row['tag'] != 'API_INBOUND']
    assert subscribers and all(row['protocol'] == 'vless' and not row['settings'].get('fallbacks') and
                               all('reverse' not in client for client in row['settings']['clients']) for row in subscribers)
    tags = [row['tag'] for row in subscribers]
    rules = new['routing']['rules']
    assert rules[-1] == reserve_rule('rebuild-policy-default', tags, 'block')
    assert rules[-2] == reserve_rule(label, [ingress], egress)
    assert all(rule['type'] == 'field' and rule['outboundTag'] == 'block' and type(rule['inboundTag']) is list and
               rule['inboundTag'] and set(rule['inboundTag']) <= set(tags) for rule in rules[1:-2])
    del rules[-2]
    listener, = reserve_strip(new['inbounds'], 'tag', [conn])
    assert len(new['outbounds']) == 2 and new['outbounds'][1]['tag'] == dial
    dialer, = reserve_strip(new['outbounds'], 'tag', [dial])
    a, port, auth1 = reserve_wire(listener, exit_link, True)
    b, _, auth2 = reserve_wire(dialer, incoming, False)
    assert (dual or a.version == b.version) and auth1 != auth2
    assert not reserve_has(new, claimed)
    return [port]


def reserve_gateway(old, new, primary, exit_link, dual):
    primary_tag, new_tag = reserve_tag('ingress', primary), reserve_tag('ingress', exit_link)
    primary_dial, new_dial = reserve_tag('dial', primary), reserve_tag('dial', exit_link)
    assert 'api' not in old and not reserve_has(old, {new_tag, new_dial})
    assert old['outbounds'][0] == new['outbounds'][0] == {'tag': 'block', 'protocol': 'blackhole'}
    outbounds = tagged(old['outbounds'])
    assert outbounds['freedom'] == {
        'tag': 'freedom', 'protocol': 'freedom', 'settings': {
            'domainStrategy': 'UseIPv4', 'finalRules': [{'action': 'block', 'ip': ['geoip:private']}, {'action': 'allow'}]}}
    new_tags = [row['tag'] for row in new['outbounds']]
    assert 0 < new_tags.index(new_dial) < new_tags.index('freedom') and new_tags[-1] == RESPONSE
    a, primary_port, auth1 = reserve_wire(outbounds[primary_dial], primary, False, new=False)
    dialer, = reserve_strip(new['outbounds'], 'tag', [new_dial])
    b, _, auth2 = reserve_wire(dialer, exit_link, False)
    assert a != b and auth1 != auth2
    existing = old['routing']['rules']
    previous = existing[-1]['inboundTag']
    assert type(previous) is list and len(previous) == len(set(previous)) and primary_tag in previous
    current = new['routing']['rules'][-1]['inboundTag']
    assert type(current) is list and current.count(new_tag) == 1 and [tag for tag in current if tag != new_tag] == previous

    def policy(tags):
        return [{'type': 'field', 'ip': ['geoip:private'], 'inboundTag': tags, 'outboundTag': 'block'},
                {'type': 'field', 'inboundTag': tags, 'outboundTag': 'freedom'}]

    assert existing[-2:] == policy(previous)
    assert new['routing']['rules'][-2:] == policy(current)
    served = {primary_tag, new_tag}
    if dual:
        v6_tag = 'v6-' + primary_tag
        v6_dial = 'v6-' + primary_dial
        v6, v6_port, v6_auth = reserve_wire(outbounds[v6_dial], primary, False, new=False, ipv6_alias=True)
        assert a.version == 4 and v6.version == 6 and b != v6 and v6_port == primary_port
        assert len({auth1, auth2, v6_auth}) == 3
        assert previous == [primary_tag, v6_tag] and outbounds[RESPONSE] == RESERVE_RESPONSE
        assert existing[:-2] == [reserve_sentinel(SENTINEL_PREFIX + tag, [tag]) for tag in (v6_tag, primary_tag)]
        served.add(v6_tag)
    else:
        assert a.version == b.version
        for rule in existing[:-2]:
            tag, = rule['inboundTag']
            assert tag in previous and tag not in served and rule == reserve_sentinel(SENTINEL_PREFIX + tag, [tag])
            served.add(tag)
    extras = [reserve_sentinel(SENTINEL_PREFIX + tag, [tag]) for tag in ((new_tag,) if dual else (primary_tag, new_tag))]
    other = [tag for tag in previous if tag not in served]
    if other:
        extras.append(reserve_sentinel('rebuild-path-reserve-sentinel-block', other, 'block'))
    assert new['routing']['rules'] == [*existing[:-2], *extras, *policy(current)]
    del new['routing']['rules'][len(existing) - 2:-2]
    for rule in new['routing']['rules'][-2:]:
        rule['inboundTag'].remove(new_tag)
    assert tagged(new['outbounds'])[RESPONSE] == RESERVE_RESPONSE
    if RESPONSE not in outbounds:
        assert not existing[:-2] and not reserve_has(old, {RESPONSE})
        assert new['outbounds'].pop() == RESERVE_RESPONSE
    assert not reserve_has(new, {new_tag, new_dial})
    return []


def reserve_delta(profile, before, after, scope, parse):
    role, direction, anchor, primary, incoming, exit_link, dual, mode = scope.groups()
    assert not mode or (role == 'portal' and dual)
    assert len({link[-8:] for link in (anchor, primary, incoming, exit_link)}) == 4
    assert profile == ('bridge' if role == 'gateway' else 'main')
    detached, attached = (before, after) if direction == 'add' else (after, before)
    old, new = parse(detached), parse(attached)
    assert reserve_encode(new) == attached and reserve_encode(old) == detached
    for config in (old, new):
        for section in ('inbounds', 'outbounds'):
            assert type(config[section]) is list
            tagged(config[section])
        rules = config['routing']['rules']
        assert type(rules) is list
        labels = [rule['ruleTag'] for rule in rules if 'ruleTag' in rule]
        assert len(labels) == len(set(labels))
    detached_probe_port = detach_primary_probe(old, role, anchor, primary, dual)
    if role == 'portal':
        # Derive the shared portal from the image so omitting selector flags
        # cannot route a shared reserve through the ordinary cold writer.
        assert bool(mode) == bool(reserve_portal_siblings(old, anchor, incoming))
        ports = reserve_portal(old, new, anchor, incoming, dual)
        if detached_probe_port is not None:
            assert detached_probe_port not in (ports[0], ports[2])
            if detached_probe_port == ports[1]:
                del ports[1]
    elif role == 'reserve':
        ports = reserve_relay(old, new, incoming, exit_link, dual)
    else:
        ports = reserve_gateway(old, new, primary, exit_link, dual)
    # Keep each retained route, account and profile field byte identical after
    # projecting away the validated delta and undoing its exact selector edit.
    assert reserve_encode(new) == reserve_encode(old)
    assert len(set(ports)) == len(ports) and 25400 not in ports
    assert not any(link_peer_uses_port(row, port) for port in ports for row in old['inbounds'])
    return ports if direction == 'add' else []


SIMPLE_FORK_PREFIX = 'rebuild-simple-fork-'
SIMPLE_FORK_SCOPE = re.compile(r'simple-fork-reserve:(portal|reserve|gateway):(add|remove)' +
                               (':(' + WIRE_ID + ')') * 8 + ':(' + WIRE_ID + r'|-)(:hot-portal|:restart-portal)?')
SIMPLE_FORK_BLOCK = {'protocol': 'blackhole', 'tag': 'block'}
SIMPLE_FORK_FREEDOM = {'tag': 'freedom', 'protocol': 'freedom', 'settings': {
    'domainStrategy': 'UseIPv4', 'finalRules': [{'action': 'block', 'ip': ['geoip:private']}, {'action': 'allow'}]}}
SIMPLE_FORK_DOMAIN = r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?'


def simple_fork_scope(scope):
    role, direction, anchor, primary_default, incoming, exit_default, primary_geo, exit_geo, geo, default, gateway, mode = scope.groups()
    assert len({anchor, primary_default, incoming, exit_default, primary_geo, exit_geo, geo, default}) == 8
    assert len({edge[-8:] for edge in (anchor, primary_default, incoming, exit_default, primary_geo, exit_geo)}) == 6
    assert (gateway in (geo, default) if role == 'gateway' else gateway == '-') and (not mode or role == 'portal')
    return role, direction, anchor, incoming, (primary_geo, primary_default), (exit_geo, exit_default), (geo, default), gateway


def simple_fork_inventory(config):
    for section in ('inbounds', 'outbounds'):
        assert type(config[section]) is list
        tagged(config[section])
    rules = config['routing']['rules']
    assert type(rules) is list
    labels = [row['ruleTag'] for row in rules if 'ruleTag' in row]
    assert len(labels) == len(set(labels))


def simple_fork_probes(anchor, gateways):
    return [SIMPLE_FORK_PREFIX + 'probe-' + anchor + '-' + path + '-' + gateway
            for path in ('primary', 'reserve') for gateway in gateways]


def simple_fork_portal_image(config, scope, attached):
    role, _, anchor, incoming, _, _, gateways, _ = simple_fork_scope(scope)
    assert role == 'portal'
    simple_fork_inventory(config)
    reserve_hot_config(config)
    assert config['outbounds'][0] == SIMPLE_FORK_BLOCK
    inbounds = tagged(config['inbounds'])
    previous, conn = (reserve_tag('conn', edge) for edge in (anchor, incoming))
    assert {tag for tag in inbounds if re.fullmatch(r'(?:v6-)?rebuild-rp-conn-[a-f0-9]{8}', tag)} == (
        {previous, conn} if attached else {previous})
    reserve_wire(inbounds[previous], anchor, True, new=False)
    if attached:
        reserve_wire(inbounds[conn], incoming, True)
    primary, reserve = (reserve_tag('egress', edge) for edge in (anchor, incoming))
    paths = (primary, reserve) if attached else (primary,)
    accounts = [row['reverse']['tag'] for inbound in inbounds.values() for row in inbound['settings'].get('clients', [])
                if 'reverse' in row]
    assert all(sum(tag.startswith(path) for tag in accounts) == 1 for path in paths)
    assert all(not tag.startswith(path) for tag in [*inbounds, *tagged(config['outbounds']), config['api']['tag']] for path in paths)
    group = SIMPLE_FORK_PREFIX + anchor
    assert config['routing'].get('balancers', []) == ([{'tag': group, 'selector': [primary],
                                                        'strategy': {'type': 'random'}}] if attached else [])
    probes = simple_fork_probes(anchor, gateways)
    assert {tag for tag in inbounds if tag.startswith(SIMPLE_FORK_PREFIX)} == (set(probes) if attached else set())
    return port_number(inbounds['API_INBOUND']['port'])


def simple_fork_portal(old, new, scope):
    _, _, anchor, incoming, _, _, gateways, _ = simple_fork_scope(scope)
    simple_fork_portal_image(old, scope, False)
    simple_fork_portal_image(new, scope, True)
    probes = simple_fork_probes(anchor, gateways)
    previous, conn = (reserve_tag('conn', edge) for edge in (anchor, incoming))
    primary, reserve = (reserve_tag('egress', edge) for edge in (anchor, incoming))
    group = SIMPLE_FORK_PREFIX + anchor
    owned = {conn, reserve, group, *probes}
    assert not reserve_has(old, owned)
    anchor_host, _, anchor_auth = reserve_wire(tagged(old['inbounds'])[previous], anchor, True, new=False)
    assert [row['tag'] for row in new['inbounds'][-5:]] == [conn, *probes]
    listener, *probe_rows = new['inbounds'][-5:]
    host, port, auth = reserve_wire(listener, incoming, True)
    assert host == anchor_host and auth != anchor_auth
    ports, addresses = [port], []
    for probe in probe_rows:
        number = probe['port']
        assert 20000 <= port_number(number) < 26000
        address = probe['settings']['address']
        assert type(address) is str and 0 < len(address) <= 253
        if not re.fullmatch(SIMPLE_FORK_DOMAIN, address):
            addr = path_address(address)
            assert not (addr.is_unspecified or addr.is_multicast or addr.is_loopback or addr.is_link_local)
        assert probe == {'tag': probe['tag'], 'port': number, 'listen': '127.0.0.1', 'protocol': 'dokodemo-door',
                         'settings': {'address': address, 'port': json_int(443), 'network': 'tcp'}}
        addresses.append(address)
        ports.append(port_number(number))
    assert addresses[:2] == addresses[2:] and addresses[0] != addresses[1]
    del new['inbounds'][-5:]
    if 'balancers' in old['routing']:
        new['routing']['balancers'] = []
    else:
        del new['routing']['balancers']
    rules = new['routing']['rules']
    assert rules[1:5] == [reserve_rule(tag, [tag], primary if i < 2 else reserve) for i, tag in enumerate(probes)]
    del rules[1:5]
    default, = (row for row in rules if row.get('ruleTag') == 'rebuild-policy-default')
    tags = default['inboundTag']
    assert type(tags) is list and tags and len(tags) == len(set(tags)) and 'API_INBOUND' not in tags
    assert set(tags) <= set(tagged(old['inbounds']))
    assert default == {'type': 'field', 'ruleTag': 'rebuild-policy-default', 'inboundTag': tags, 'balancerTag': group}
    assert all(row.get('outboundTag') != primary for row in rules)
    del default['balancerTag']
    default['outboundTag'] = primary
    assert not reserve_has(new, owned)
    return ports


def simple_fork_selectors(kind, values):
    assert type(values) is list and 0 < len(values) <= 4096 and all(type(value) is str and 0 < len(value) <= 512 for value in values)
    assert len(set(values)) == len(values)
    for value in values:
        if kind == 'ip':
            if not re.fullmatch(r'geoip:(?:[a-z]{2}|private)', value):
                if '/' in value:
                    ipaddress.ip_network(value, strict=False)
                else:
                    path_address(value)
        else:
            assert re.fullmatch(r'(?:domain|full):' + SIMPLE_FORK_DOMAIN, value) or re.fullmatch(r'geosite:[a-z0-9_-]+(?:@[a-z0-9_-]+)?', value)


def simple_fork_relay(old, new, incoming, exits):
    reserve_api(old)
    assert not any(key in old for key in ('observatory', 'burstObservatory', 'reverse'))
    assert not old['routing'].get('balancers') and 'script' not in old['routing']
    assert old['outbounds'] == [SIMPLE_FORK_BLOCK]
    subscribers = {row['tag'] for row in old['inbounds'] if row['tag'] != 'API_INBOUND'}
    assert all(row['protocol'] == 'vless' and row['settings']['clients'] == [] and not row['settings'].get('fallbacks')
               for row in old['inbounds'] if row['tag'] in subscribers)
    previous = old['routing']['rules']
    assert all(rule['type'] == 'field' and rule.get('outboundTag') == 'block' and type(rule['inboundTag']) is list
               and rule['inboundTag'] and set(rule['inboundTag']) <= subscribers for rule in previous[1:])
    conn = [reserve_tag('conn', edge) for edge in exits]
    geo, default = (reserve_tag('egress', edge) for edge in exits)
    ingress, dial = (reserve_tag(kind, incoming) for kind in ('ingress', 'dial'))
    assert [row['tag'] for row in new['inbounds'][-2:]] == conn and new['outbounds'][-1]['tag'] == dial
    wires = [reserve_wire(row, edge, True) for row, edge in zip(new['inbounds'][-2:], exits)]
    _, _, inbound_auth = reserve_wire(new['outbounds'][-1], incoming, False)
    assert len({inbound_auth, *(auth for _, _, auth in wires)}) == 3
    rules = new['routing']['rules']
    classifiers = rules[len(previous):]
    assert 2 <= len(classifiers) <= 3
    parts = []
    for index, row in enumerate(classifiers):
        label = SIMPLE_FORK_PREFIX + 'classify-' + str(index)
        last = index == len(classifiers) - 1
        if last:
            assert row == reserve_rule(label, [ingress], default)
        else:
            kind, = set(row) - {'type', 'ruleTag', 'inboundTag', 'outboundTag'}
            assert kind in ('domain', 'ip')
            simple_fork_selectors(kind, row[kind])
            assert row == {**reserve_rule(label, [ingress], geo), kind: row[kind]}
            parts.append(kind)
    assert parts in (['domain'], ['ip'], ['domain', 'ip'])
    strategy = new['routing']['domainStrategy']
    assert strategy == ('IPOnDemand' if 'ip' in parts else 'IPIfNonMatch')
    assert old['routing']['domainStrategy'] == 'IPIfNonMatch'
    claimed = {*conn, ingress, dial, geo, default, *(row['ruleTag'] for row in classifiers)}
    assert not reserve_has(old, claimed)
    del rules[len(previous):]
    del new['inbounds'][-2:]
    new['outbounds'].pop()
    new['routing']['domainStrategy'] = old['routing']['domainStrategy']
    return [port for _, port, _ in wires]


def simple_fork_gateway(old, new, primary, reserve):
    old_dial, new_dial = (reserve_tag('dial', edge) for edge in (primary, reserve))
    old_in, new_in = (reserve_tag('ingress', edge) for edge in (primary, reserve))
    assert old['inbounds'] == [] and not any(key in old for key in ('api', 'observatory', 'burstObservatory', 'reverse'))
    assert not old['routing'].get('balancers') and 'script' not in old['routing']
    assert [row['tag'] for row in old['outbounds']] == ['block', old_dial, 'freedom']
    assert old['outbounds'][0] == SIMPLE_FORK_BLOCK and old['outbounds'][-1] == SIMPLE_FORK_FREEDOM
    assert new['outbounds'][-1]['tag'] == new_dial and not reserve_has(old, {new_in, new_dial})
    old_addr, _, old_auth = reserve_wire(old['outbounds'][1], primary, False, new=False)
    addr, _, auth = reserve_wire(new['outbounds'].pop(), reserve, False)
    assert addr.version == old_addr.version and addr != old_addr and auth != old_auth

    def policy(tag):
        return [{'type': 'field', 'ip': ['geoip:private'], 'inboundTag': [tag], 'outboundTag': 'block'},
                {'type': 'field', 'inboundTag': [tag], 'outboundTag': 'freedom'}]

    assert old['routing']['rules'] == policy(old_in)
    assert new['routing']['rules'] == policy(old_in) + policy(new_in)
    del new['routing']['rules'][-2:]
    return []


def simple_fork_delta(profile, before, after, scope, parse):
    role, direction, _, incoming, primary, exits, gateways, gateway = simple_fork_scope(scope)
    assert profile == ('bridge' if role == 'gateway' else 'main')
    detached, attached = (before, after) if direction == 'add' else (after, before)
    old, new = parse(detached), parse(attached)
    assert reserve_encode(old) == detached and reserve_encode(new) == attached
    simple_fork_inventory(old)
    simple_fork_inventory(new)
    if role == 'portal':
        ports = simple_fork_portal(old, new, scope)
    elif role == 'reserve':
        ports = simple_fork_relay(old, new, incoming, exits)
    else:
        index = gateways.index(gateway)
        ports = simple_fork_gateway(old, new, primary[index], exits[index])
    # Authenticate the entire retained configuration, ordering and numeric tokens
    # after projecting away the exact role-specific additions.
    assert reserve_encode(new) == detached
    assert len(set(ports)) == len(ports) and 25400 not in ports
    assert not any(link_peer_uses_port(row, port) for port in ports for row in old['inbounds'])
    return ports if direction == 'add' else []


def simple_fork_portal_plan(before, after, scope):
    _, direction, anchor, incoming, _, _, gateways, _ = simple_fork_scope(scope)
    simple_fork_portal_image(before, scope, direction == 'remove')
    simple_fork_portal_image(after, scope, direction == 'add')
    assert before['routing']['domainStrategy'] == after['routing']['domainStrategy']
    assert before['api'] == after['api'] and before['outbounds'] == after['outbounds']
    old, new = (tagged(config['inbounds']) for config in (before, after))
    retired = [tag for tag, row in old.items() if new.get(tag) != row]
    introduced = [row for tag, row in new.items() if old.get(tag) != row]
    owned = [reserve_tag('conn', incoming), *simple_fork_probes(anchor, gateways)]
    assert (retired, [row['tag'] for row in introduced]) == ((owned, []) if direction == 'remove' else ([], owned))
    return retired, introduced


# The router replaces its ordered rule slice atomically on this stock build.
# Earlier stock builds mutate the live slice during ReloadRules.
HOT_PORTAL_CORE = 'e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d'
RESTART_PORTAL_CORE = '8255dd939c34cf966cc91517b6324dd3c8d0bcf49ffac8beca049a38c46845ed'


def reserve_hot_config(config):
    reserve_api(config)
    assert {'HandlerService', 'RoutingService'} <= set(config['api']['services'])
    assert not any(name in config for name in ('observatory', 'burstObservatory', 'reverse'))
    assert 'script' not in config['routing']
    assert all(not rule.get('webhook') for rule in config['routing']['rules'])


def reserve_portal_siblings(config, anchor, incoming):
    owned = {reserve_tag('conn', link) for link in (anchor, incoming)}
    inbounds = tagged(config['inbounds'])
    return [row for tag, row in inbounds.items() if re.fullmatch(r'rebuild-rp-conn-[a-f0-9]{8}', tag)
            and tag not in owned and 'v6-' + tag not in inbounds]


def reserve_portal_image(config, scope, attached):
    role, _, anchor, _, incoming, _, dual, mode = scope.groups()
    assert role == 'portal' and dual and mode
    reserve_hot_config(config)
    assert config['outbounds'][0] == {'protocol': 'blackhole', 'tag': 'block'}
    inbounds = tagged(config['inbounds'])
    sibling, = reserve_portal_siblings(config, anchor, incoming)
    reserve_wire(sibling, sibling['tag'][-8:], True, new=False)
    reserve_wire(inbounds[reserve_tag('conn', anchor)], anchor, True, new=False)
    conn = reserve_tag('conn', incoming)
    group = GROUP_PREFIX + anchor
    assert (conn in inbounds) == attached
    if attached:
        reserve_wire(inbounds[conn], incoming, True)
    assert {row['tag'] for row in config['routing'].get('balancers', [])} == ({group} if attached else set())
    return port_number(inbounds['API_INBOUND']['port'])


def reserve_portal_plan(before, after, scope):
    _, direction, anchor, _, incoming, _, _, _ = scope.groups()
    conn = reserve_tag('conn', incoming)
    owned = {conn, PROBE_PREFIX + anchor + '-primary', PROBE_PREFIX + anchor + '-reserve'}
    reserve_portal_image(before, scope, direction == 'remove')
    reserve_portal_image(after, scope, direction == 'add')
    assert before['routing'].get('domainStrategy') == after['routing'].get('domainStrategy')
    assert before['api'] == after['api'] and before['outbounds'] == after['outbounds']
    old, new = (tagged(config['inbounds']) for config in (before, after))
    retired = [tag for tag, row in old.items() if new.get(tag) != row]
    introduced = [row for tag, row in new.items() if old.get(tag) != row]
    assert set(retired) | {row['tag'] for row in introduced} <= owned
    assert (conn in retired) == (direction == 'remove')
    assert (conn in {row['tag'] for row in introduced}) == (direction == 'add')
    return retired, introduced


def reserve_portal_core(xray, binary_stat):
    with os.fdopen(os.open(xray, REG), 'rb') as opened:
        s = os.fstat(opened.fileno())
        assert generation(s) == binary_stat and 0 < s.st_size <= (128 << 20)
        result = hashlib.file_digest(opened, 'sha256').hexdigest()
        assert generation(os.fstat(opened.fileno())) == binary_stat == generation(xray.lstat())
    return result


def reserve_portal_start(process, xray, binary_stat):
    assert generation((process / 'exe').stat()) == binary_stat == generation(xray.lstat())
    return (process / 'stat').read_text().rsplit(')', 1)[1].split()[19]


def reserve_owned_listener(process, port):
    import os
    import sys
    from pathlib import Path

    addresses = (('tcp', bytes.fromhex('7f000001')),
                 ('tcp6', bytes.fromhex('00000000000000000000ffff7f000001')))
    inodes = []
    for table, address in addresses:
        packed = ''.join(f'{int.from_bytes(address[i:i+4], sys.byteorder):08X}' for i in range(0, len(address), 4))
        endpoint = f'{packed}:{port:04X}'
        with (Path('/proc/self/net') / table).open(encoding='ascii') as stream:
            next(stream)
            inodes.extend(fields[9] for line in stream if (fields := line.split())[1] == endpoint and fields[3] == '0A')
    inode, = inodes
    assert inode.isdecimal() and int(inode) > 0
    for fd in (process / 'fd').iterdir():
        try:
            if os.readlink(fd) == f'socket:[{inode}]':
                return inode
        except FileNotFoundError:
            continue
    raise ValueError()


class ReservePortalApi:
    def __init__(self, xray, process, binary_stat, port, binding):
        self.xray = xray
        self.process = process
        self.port = port
        self.binary_stat = binary_stat
        self.binding = binding

    def observe(self):
        return reserve_portal_start(self.process, self.xray, self.binary_stat), reserve_owned_listener(self.process, self.port)

    def call(self, verb, *args, value=None):
        import subprocess

        assert self.observe() == self.binding
        argv = [str(self.xray), 'api', verb, f'-s=127.0.0.1:{self.port}', '-t=2', *args]
        payload = None
        if value is not None:
            argv.append('stdin:')
            payload = reserve_encode(value)
        reply = subprocess.run(argv, input=payload or b'', capture_output=True, timeout=4, check=True)
        assert not reply.stderr and len(reply.stdout) <= (1 << 20) and self.observe() == self.binding
        return reply.stdout

    def verify(self, config):
        expect = [{**({'ruleTag': row['ruleTag']} if row.get('ruleTag') else {}),
                   **({'tag': row['outboundTag']} if row.get('outboundTag') else {})} for row in config['routing']['rules']]
        assert json.loads(self.call('lsrules')) == {'rules': expect}
        live = json.loads(self.call('lsi', '-isOnlyTags=true'))['inbounds']
        assert len(live) == len(config['inbounds'])
        assert {row['tag'] for row in live} == set(tagged(config['inbounds']))

    def reverse_present(self, tag):
        outbounds = json.loads(self.call('lso')).get('outbounds', [])
        return any(row.get('tag') == tag for row in outbounds)

    def edit(self, before, after, scope, mark):
        import time

        assert scope.groups()[-1] == ':hot-portal'
        simple = scope.re is SIMPLE_FORK_SCOPE
        plan = simple_fork_portal_plan if simple else reserve_portal_plan
        retired, introduced = plan(before, after, scope)
        direction, incoming = scope[2], scope[5]
        reverse = reserve_tag('egress', incoming)
        mark('hot-verify-before')
        self.verify(before)
        if direction == 'remove':
            mark('hot-rules')
            self.call('adrules', value={'routing': after['routing']})
        mark('hot-inbounds')
        for tag in retired:
            self.call('rmi', value={'inbounds': [{'tag': tag}]})
        if introduced:
            self.call('adi', value={'inbounds': introduced})
        if direction == 'add':
            mark('hot-reverse')
            deadline = time.monotonic() + 12
            while not self.reverse_present(reverse):
                assert time.monotonic() < deadline
                time.sleep(0.25)
            mark('hot-rules')
            self.call('adrules', value={'routing': after['routing']})
        else:
            mark('hot-reverse')
            if self.reverse_present(reverse):
                self.call('rmo', value={'outbounds': [{'tag': reverse}]})
        mark('hot-verify-after')
        self.verify(after)
        assert self.reverse_present(reverse) == (direction == 'add')


def reserve_probe_primary(before, anchor, pid, parse, xray_path):
    import os
    import socket
    import sys
    import time
    from pathlib import Path

    config = parse(before)
    probe = tagged(config['inbounds'])[PROBE_PREFIX + anchor + '-primary']
    port = port_number(probe['port'])
    process = Path('/proc') / pid

    def binding():
        assert os.path.samefile(process / 'exe', xray_path)
        inodes = []
        addresses = (('tcp', bytes.fromhex('7f000001')),
                     ('tcp6', bytes.fromhex('00000000000000000000ffff7f000001')))
        for table, address in addresses:
            packed = ''.join(f'{int.from_bytes(address[i:i+4], sys.byteorder):08X}'
                             for i in range(0, len(address), 4))
            endpoint = f'{packed}:{port:04X}'
            with open('/proc/self/net/' + table, encoding='ascii') as stream:
                next(stream)
                for line in stream:
                    fields = line.split()
                    if fields[1] == endpoint and fields[3] == '0A':
                        inodes.append(fields[9])
        inode, = inodes
        assert inode.isdecimal() and int(inode) > 0
        expected = f'socket:[{inode}]'
        for fd in (process / 'fd').iterdir():
            try:
                if os.readlink(fd) == expected:
                    return inode
            except FileNotFoundError:
                continue
        raise ValueError()

    pinned = binding()
    deadline = time.monotonic() + 1.0
    request = b'GET /health HTTP/1.1\r\nHost: 192.0.2.60:25400\r\nConnection: close\r\n\r\n'
    with socket.create_connection(('127.0.0.1', port), timeout=1.0) as conn:
        conn.sendall(request)
        reply = b''
        while b'\r\n' not in reply and len(reply) < 256:
            remaining = deadline - time.monotonic()
            assert remaining > 0
            conn.settimeout(remaining)
            chunk = conn.recv(256 - len(reply))
            assert chunk
            reply += chunk
    assert b'\r\n' in reply and re.fullmatch(rb'HTTP/1\.[01] 403 [\x20-\x7e]*', reply.split(b'\r\n', 1)[0])
    assert binding() == pinned
