# Embedded in the guarded receiver after rebuildPathProfileDelta.py.
# A single snapshot proves a local delta. It cannot prove remote continuity.
LINK_FINGERPRINTS = frozenset('chrome firefox safari ios android edge 360 qq random randomized'.split())
LINK_DNS_LABEL = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?')


def link_sni(value):
    return (type(value) is str and 0 < len(value) <= 253 and not re.fullmatch(r'[0-9.]+', value)
            and all(LINK_DNS_LABEL.fullmatch(label) for label in value.split('.')))


def link_reality_values(row, listener):
    stream = row['streamSettings']
    assert stream['security'] == 'reality'
    settings = stream['realitySettings']
    if listener:
        names = settings['serverNames']
        assert type(names) is list and 0 < len(names) <= 64 and all(map(link_sni, names))
        assert len({name.lower() for name in names}) == len(names)
        return settings, ('serverNames',)
    assert link_sni(settings['serverName']) and settings['fingerprint'] in LINK_FINGERPRINTS
    return settings, ('serverName', 'fingerprint')


def link_peer_uses_port(row, port):
    # Xray accepts a numeric inbound port or a string of ports/ranges. Match
    # the decoded key case-insensitively just as its struct decoder does.
    token = next((value for key, value in row.items() if key.casefold() == 'port'), None)
    if token is None:
        assert not any(key.casefold() == 'port' for key in row)
        return False
    if type(token) is tuple:
        return port_number(token) == port
    assert type(token) is str and token
    occupied = False
    for item in token.split(','):
        assert re.fullmatch(r'[1-9][0-9]{0,4}(?:-[1-9][0-9]{0,4})?', item)
        lo, _, hi = item.partition('-')
        lo, hi = int(lo), int(hi or lo)
        assert 1 <= lo <= hi <= 65535
        occupied |= lo <= port <= hi
    return occupied


def link_delta(profile, before, after, link_id, parse):
    old, new = parse(before), parse(after)
    suffix = link_id[-8:]
    old_rows = {section: tagged(old[section]) for section in ('inbounds', 'outbounds')}
    new_rows = {section: tagged(new[section]) for section in old_rows}
    wires = [wire for wire in WIRES[:2] if any(prefix + wire[1] + suffix in old_rows[wire[0]]
                                               for prefix in ('', 'v6-'))]
    assert len(wires) == 1
    section, prefix, route, listener = wires[0]
    assert not listener or profile == 'main'
    tag = prefix + suffix
    tags = [tag] + (['v6-' + tag] if 'v6-' + tag in old_rows[section] else [])
    ports = []
    endpoints = []
    credentials = []
    pairs = []
    for name in tags:
        left, right = old_rows[section][name], new_rows[section][name]
        left_endpoint, address_key, auth = tunnel_parts(left, section, prefix)
        right_endpoint, _, _ = tunnel_parts(right, section, prefix)
        assert left['streamSettings']['network'] == 'tcp'
        family = 'v6-' if name != tag else ''
        assert auth['reverse'] == {'tag': family + route + suffix} and re.fullmatch(UUID, auth['id'], re.I)
        endpoints.append(path_address(left_endpoint[address_key]))
        if family and listener:
            assert left['streamSettings']['sockopt']['v6only'] is True
        credentials.append(auth['id'].lower())
        ports.append((port_number(left_endpoint['port']), port_number(right_endpoint['port'])))
        pairs.append((left, right, left_endpoint, right_endpoint))
    if len(tags) == 2:
        assert [ip.version for ip in endpoints] == [4, 6] and not any(ip.is_unspecified for ip in endpoints)
        assert credentials[0] != credentials[1] and ports[0] == ports[1]
    old_port, new_port = ports[0]

    if old_port != new_port:
        if listener:
            for port, rows in ((old_port, old_rows), (new_port, new_rows)):
                assert not any(link_peer_uses_port(row, port) for name, row in rows[section].items() if name not in tags)
        for _, _, left_endpoint, right_endpoint in pairs:
            right_endpoint['port'] = left_endpoint['port']
    else:
        settings_pairs = []
        for left, right, _, _ in pairs:
            previous, keys = link_reality_values(left, listener)
            candidate, _ = link_reality_values(right, listener)
            prior_values = tuple(previous[key] for key in keys)
            next_values = tuple(candidate[key] for key in keys)
            settings_pairs.append((prior_values, next_values))
            for key in keys:
                candidate[key] = previous[key]
        assert settings_pairs[0][0] != settings_pairs[0][1]
        assert all(pair == settings_pairs[0] for pair in settings_pairs)

    assert old == new
    return new_port if listener and old_port != new_port else None
