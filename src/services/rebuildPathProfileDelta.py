# Embedded in the guarded family receiver. Compare the two complete images
# after undoing only the composer's dual-stack transform for one physical link.
import copy
import hashlib
import hmac
import ipaddress
import re
import uuid


PATH_IP = '192.0.2.60'
PATH_CIDR = PATH_IP + '/32'
RESPONSE = 'rebuild-path-probe-response'
PROBE_PREFIX = 'rebuild-path-probe-'
SENTINEL_PREFIX = 'rebuild-path-sentinel-'
DETACHED_PREFIX = 'rebuild-path-detached-sentinel-'
GROUP_PREFIX = 'rebuild-path-group-'
WIRE_ID = r'[0-9a-f]{24}'
UUID = r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
# Wire section, tag prefix, payload-side tag prefix, and whether this is the
# source of payload (it owns the group, even in native reverse mode).
WIRES = (('inbounds', 'rebuild-rp-conn-', 'rebuild-rp-egress-', True),
         ('outbounds', 'rebuild-rp-dial-', 'rebuild-rp-ingress-', False),
         ('outbounds', 'fwd-', 'fwd-', True),
         ('inbounds', 'fwd-hop-', 'fwd-hop-', False))


def json_int(n):
    return (str(n),)  # The enclosing receiver retains the original number tokens.


def port_number(token):
    assert type(token) is tuple and re.fullmatch('[1-9][0-9]{0,4}', token[0])
    number = int(token[0])
    assert number <= 65535
    return number


def path_address(value):
    assert type(value) is str and '%' not in value
    address = ipaddress.ip_address(value)
    assert not getattr(address, 'ipv4_mapped', None)
    return address


def tagged(rows):
    result = {row['tag']: row for row in rows}
    assert len(rows) == len(result) and all(type(tag) is str for tag in result)
    return result


def tunnel_parts(row, section, prefix):
    settings = row['settings']
    assert row['protocol'] in (('vless',) if prefix.startswith('rebuild-rp-') else ('vless', 'vmess'))
    if section == 'inbounds':
        client, = settings['clients']
        return row, 'listen', client
    if prefix == 'rebuild-rp-dial-':
        return settings, 'address', settings
    endpoint, = settings['vnext']
    client, = endpoint['users']
    return endpoint, 'address', client


def same_wire_kind(left, right):
    return left['protocol'] == right['protocol'] and left['streamSettings'] == right['streamSettings']


def path_pair(single, four, six, section, prefix, route, wire_id, suffix):
    original, fallback, primary = (copy.deepcopy(row) for row in (single, four, six))
    old_endpoint, address, old_auth = tunnel_parts(original, section, prefix)
    v4, _, auth4 = tunnel_parts(fallback, section, prefix)
    v6, _, auth6 = tunnel_parts(primary, section, prefix)
    assert port_number(v4['port']) == port_number(v6['port']) == port_number(old_endpoint['port'])
    a, b, prior = (path_address(endpoint[address]) for endpoint in (v4, v6, old_endpoint))
    assert a.version == 4 and b.version == 6 and not a.is_unspecified and not b.is_unspecified
    assert (prior == b if prior.version == 6 else prior == a or (section == 'inbounds' and prior.is_unspecified))
    assert re.fullmatch(UUID, old_auth['id'], re.I) and auth4['id'] == old_auth['id']
    assert re.fullmatch(UUID, auth6['id']) and auth6['id'] != old_auth['id']
    if wire_id is not None:
        key = old_auth['id'].lower().encode('ascii')
        value = bytearray(hmac.digest(key, b'rebuild-link-ipv6-v1\0' + wire_id.encode('ascii'), 'sha256')[:16])
        value[6] = (value[6] & 15) | 64
        value[8] = (value[8] & 63) | 128
        assert auth6['id'] == str(uuid.UUID(bytes=bytes(value)))
    else:
        # The receiver-side image of a derived channel carries its short ID.
        # The full ID and derived UUID are checked in the source image.
        assert auth6['id'][14] == '4' and auth6['id'][19] in '89ab'
    if prefix.startswith('rebuild-rp-'):
        reverse = route + suffix
        assert old_auth['reverse'] == auth4['reverse'] == {'tag': reverse}
        assert auth6.pop('reverse') == {'tag': 'v6-' + reverse}
        auth6['reverse'] = old_auth['reverse']
        if section == 'inbounds' and 'email' in old_auth:
            assert wire_id is not None
            for account in (old_auth, auth4, auth6):
                identity = hashlib.sha256(account['id'].lower().encode('ascii')).hexdigest()
                assert account['email'] == f'rproof-{wire_id}-{identity}@rebuild.invalid'
            auth6['email'] = old_auth['email']
    auth6['id'] = old_auth['id']
    primary['tag'] = original['tag']
    v4[address] = v6[address] = old_endpoint[address]
    if section == 'inbounds':
        stream = primary['streamSettings']
        assert stream['sockopt'].pop('v6only') is True
        if not stream['sockopt'] and 'sockopt' not in original['streamSettings']:
            del stream['sockopt']
        if prefix == 'fwd-hop-':
            for peer in (fallback, primary):
                assert peer['sniffing'].pop('ipsExcluded') == [PATH_CIDR]
    assert fallback == primary == original
    return (a, b), old_endpoint['port']


def scoped_destination(rule, bridge):
    if bridge:
        return (rule == {'type': 'field', 'inboundTag': rule['inboundTag'], 'outboundTag': 'freedom'} or
                rule == {'type': 'field', 'inboundTag': rule['inboundTag'], 'outboundTag': 'block', 'ip': ['geoip:private']})
    return re.fullmatch(r'rebuild-policy-(?:(?:portal|transit)-[0-9a-f]{8}-)?(?:default|geo-[0-9]+-(?:ip|domain))',
                        rule.get('ruleTag', '')) is not None


def detached_destination(rule, ingress, bridge):
    label = rule.get('ruleTag', '')
    domains = rule.get('domain', [])
    return (bridge and ingress.startswith('rebuild-rp-ingress-') and
            re.fullmatch(DETACHED_PREFIX + WIRE_ID, label) and len(domains) == 1 and
            re.fullmatch(r'full:health-[0-9a-f]{48}\.invalid', domains[0]) and
            rule == {'type': 'field', 'ruleTag': label, 'inboundTag': [ingress, 'v6-' + ingress],
                     'outboundTag': RESPONSE, 'domain': domains, 'port': json_int(25400), 'network': 'tcp'})


def scoped_source(rule):
    return re.fullmatch(r'(?:rebuild-policy-(?:(?:portal|transit)-[0-9a-f]{8}-)?(?:default|geo-[0-9]+-(?:ip|domain))|'
                        r'rebuild-extra-inbound-[0-9]+-default|rebuild-cascade-publication-(?:default|exit-[0-9]+)|'
                        r'rebuild-account-exit-[0-9a-f]{24}(?:-no-geo)?-(?:default|geo-[0-9]+-(?:ip|domain)))',
                        rule.get('ruleTag', '')) is not None


def path_delta(profile, before, after, link_id, parse):
    single, dual = parse(before), parse(after)
    suffix = link_id[-8:]
    singles = {section: tagged(single[section]) for section in ('inbounds', 'outbounds')}
    matches = [wire for wire in WIRES if wire[1] + suffix in singles[wire[0]]]
    assert len(matches) == 1
    section, prefix, route, source = matches[0]
    base_tag = prefix + suffix
    if 'v6-' + base_tag in singles[section]:
        single, dual = dual, single
        singles = {key: tagged(single[key]) for key in singles}
    assert base_tag in singles[section] and 'v6-' + base_tag not in singles[section]
    assert not source or profile == 'main'
    pairs = {key: tagged(dual[key]) for key in singles}
    rules = dual['routing']['rules']
    old_rules = single['routing']['rules']
    ids = {suffix: link_id}
    groups = {}
    if source:
        balancers = dual['routing']['balancers']
        old_balancers = single['routing'].get('balancers', [])
        assert 'burstObservatory' not in single and 'burstObservatory' not in dual
        for name, row in tagged(balancers).items():
            match = re.fullmatch(GROUP_PREFIX + link_id + '(?:-(' + WIRE_ID + '))?', name)
            if match is None:
                continue
            wire_id = match[1] or link_id
            short = wire_id[-8:]
            egress = route + short
            assert row == {'tag': name, 'selector': ['v6-' + egress], 'strategy': {'type': 'leastPing'},
                           'fallbackTag': egress}
            assert short not in groups and (short not in ids or wire_id == link_id)
            ids[short], groups[short] = wire_id, (name, egress)
        assert suffix in groups and len(balancers) <= len(old_balancers) + 32
    else:
        # Only an ingress already used by a generated transit policy can be
        # a derived wire on this side. Physical links use the shared rules or
        # the separate portal-policy tag family, never the transit prefix.
        transit_suffixes = set()
        for rule in old_rules:
            match = re.fullmatch(r'rebuild-policy-transit-([0-9a-f]{8})-default', rule.get('ruleTag', ''))
            if match and rule.get('inboundTag') == [route + match[1]]:
                transit_suffixes.add(match[1])
        for name in pairs[section].keys() - singles[section].keys():
            match = re.fullmatch('v6-' + prefix + '([0-9a-f]{8})', name)
            if match and match[1] != suffix:
                short = match[1]
                assert profile == 'main' and short in transit_suffixes
                ids[short] = None
        assert len(ids) <= 32

    indices = {row['tag']: i for i, row in enumerate(dual[section])}
    addresses, _ = path_pair(singles[section][base_tag], pairs[section][base_tag], pairs[section]['v6-' + base_tag],
                             section, prefix, route, link_id, suffix)
    wire_tags = set()
    physical = singles[section][base_tag]
    if not source and len(ids) > 1:
        # A target profile omits the full derived ID. The exact composition
        # attests that ID on the source. On the target we require a unique
        # physical parent with the same local wire kind and endpoint.
        for name, row in singles[section].items():
            if name == base_tag or not re.fullmatch(prefix + r'[0-9a-f]{8}', name) or name[-8:] in transit_suffixes:
                continue
            if same_wire_kind(row, physical):
                endpoint, field, _ = tunnel_parts(row, section, prefix)
                address = path_address(endpoint[field])
                assert not address.is_unspecified and address not in addresses
    for short, wire_id in ids.items():
        tag = prefix + short
        assert indices['v6-' + tag] + 1 == indices[tag]
        if short != suffix:
            peer_addresses, port = path_pair(singles[section][tag], pairs[section][tag], pairs[section]['v6-' + tag],
                                             section, prefix, route, wire_id, short)
            assert peer_addresses == addresses and 26000 <= port_number(port) < 32000
            assert same_wire_kind(physical, singles[section][tag])
        wire_tags.add(tag)
        if section == 'inbounds':
            port = pairs[section][tag]['port']
            assert sum(row.get('port') == port for row in dual['inbounds']) == 2
    ipv6_tags = {'v6-' + tag for tag in wire_tags}
    dual[section] = [singles[section][row['tag']] if row['tag'] in wire_tags else row for row in dual[section]
                     if row['tag'] not in ipv6_tags]

    probe_rules = {}
    if source:
        names = {name: egress for name, egress in groups.values()}
        assert not set(names) & set(tagged(old_balancers))
        subjects = [tag for row in balancers if row['tag'] in names
                    for tag in ('v6-' + names[row['tag']], names[row['tag']])]
        remaining = [row for row in balancers if row['tag'] not in names]
        if 'balancers' in single['routing']:
            dual['routing']['balancers'] = remaining
        else:
            assert not remaining
            del dual['routing']['balancers']
        observatory = dual['observatory']
        selector = observatory['subjectSelector']
        assert observatory == {'subjectSelector': selector, 'probeUrl': f'http://{PATH_IP}:25400/health',
                               'probeInterval': '1s', 'enableConcurrency': True}
        assert [tag for tag in selector if tag in subjects] == subjects
        unselected = [tag for tag in selector if tag not in subjects]
        if 'observatory' in single:
            observatory['subjectSelector'] = unselected
        else:
            assert not unselected
            del dual['observatory']
        probes = set()
        for short, wire_id in ids.items():
            egress = groups[short][1]
            for family in ('v6', 'v4'):
                tag = PROBE_PREFIX + wire_id + '-' + family
                inbound = pairs['inbounds'][tag]
                port = inbound['port']
                assert 20000 <= port_number(port) < 26000
                assert sum(row.get('port') == port for row in pairs['inbounds'].values()) == 1
                assert inbound == {'tag': tag, 'listen': '127.0.0.1', 'port': port, 'protocol': 'dokodemo-door',
                                   'settings': {'address': PATH_IP, 'port': json_int(25400), 'network': 'tcp'}}
                probes.add(tag)
                probe_rules[tag] = {'type': 'field', 'ruleTag': tag, 'inboundTag': [tag],
                                    'outboundTag': ('v6-' if family == 'v6' else '') + egress}
        dual['inbounds'] = [row for row in dual['inbounds'] if row['tag'] not in probes]
    else:
        assert pairs['outbounds'][RESPONSE] == {'tag': RESPONSE, 'protocol': 'blackhole',
                                               'settings': {'response': {'type': 'http'}}}
        for short in ids:
            for ingress in ('v6-' + route + short, route + short):
                tag = SENTINEL_PREFIX + ingress
                probe_rules[tag] = {'type': 'field', 'ruleTag': tag, 'inboundTag': [ingress], 'outboundTag': RESPONSE,
                                    'ip': [PATH_CIDR], 'port': json_int(25400), 'network': 'tcp'}
        if RESPONSE not in singles['outbounds']:
            assert dual['outbounds'][-1]['tag'] == RESPONSE
            dual['outbounds'].pop()

    # Probe rules must preempt all normal routing while leaving the API route
    # first. All ordinary rule changes are the same path's selector rewrite.
    def rule_tag(rule):
        return rule.get('ruleTag', '')

    first_probe = 1 if 'api' in dual else 0
    past_probes = False
    seen = set()
    kept = []
    for index, rule in enumerate(rules):
        label = rule_tag(rule)
        if label in probe_rules:
            assert index >= first_probe and not past_probes and label not in seen and rule == probe_rules[label]
            seen.add(label)
            continue
        if index >= first_probe and not label.startswith((PROBE_PREFIX, SENTINEL_PREFIX, DETACHED_PREFIX)):
            past_probes = True
        kept.append(rule)
        if source:
            balancer = rule.get('balancerTag')
            if balancer in names:
                assert 'outboundTag' not in rule and scoped_source(rule) and rule['type'] == 'field'
                rule['outboundTag'] = names[rule.pop('balancerTag')]
            elif rule.get('outboundTag') in names.values() and scoped_source(rule):
                raise ValueError('missing path balancer')
        else:
            for short in ids:
                ingress = route + short
                tags = rule.get('inboundTag', [])
                if 'v6-' + ingress not in tags and ingress not in tags:
                    continue
                assert (scoped_destination(rule, profile == 'bridge') or
                        detached_destination(rule, ingress, profile == 'bridge')) and tags.count(ingress) == 1
                index_v4 = tags.index(ingress)
                assert tags[index_v4:index_v4 + 2] == [ingress, 'v6-' + ingress]
                assert tags.count('v6-' + ingress) == 1
                tags.pop(index_v4 + 1)
    assert seen == probe_rules.keys()
    dual['routing']['rules'] = kept
    assert dual == single
