"""Private, type-exact two-image membership delta (no dispatch)."""
import base64
import copy
from datetime import datetime, timezone
import re
from typing import NamedTuple

from rebuildTransitMainRuntime import API_PORT, MAX_USERS, _canonical, _EMAIL, _UUID
from rebuildTransitMainSession import _json_bytes
from rebuildTransitMainWindow import MAX_MAIN, TAG, WindowError, parse_json, require

PLAN = 'REBUILD_MEMBERSHIP_PLAN_UNPROVED'
AGENT_LIMIT = 65536
API = 'API_INBOUND'
VISION = 'xtls-rprx-vision'
AGENT_TLS = {'enabled': True, 'cert': '/etc/cc-agent/cert.pem', 'key': '/etc/cc-agent/key.pem'}
_REVERSE = re.compile(r'rebuild-rp-conn-([0-9a-f]{8})')
_GEO = re.compile(r'rebuild-policy-geo-[0-9]+-(ip|domain)')
_LINK_DECRYPTION = 'mlkem768x25519plus.native.600s.'
_DNS_LABEL = r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
_COVER_SNI = re.compile(rf'{_DNS_LABEL}(?:\.{_DNS_LABEL})+')


class NamedUser(NamedTuple):
    email: str
    uuid: str


def _need(ok):
    require(ok, PLAN)


def _doc(raw, limit):
    _need(type(raw) is bytes and 0 < len(raw) <= limit)
    obj = parse_json(raw.decode('utf-8'))
    _need(type(obj) is dict)
    return obj


def _tag(value):
    return type(value) is str and TAG.fullmatch(value) is not None


def _port(value):
    _need(type(value) is int and 0 < value <= 65535)
    return value


def _agent(raw):
    obj = _doc(raw, AGENT_LIMIT)
    # Exact two supported schemas. In particular refuse wildcard plaintext,
    # optional shipper/mutation policy, implicit and legacy-only rosters.
    stock = 'tls' in obj
    _need(obj.keys() == {'listen', 'xray_api', 'inbound_tag', 'inbounds', 'token', 'data_dir'}
          | ({'tls'} if stock else set()))
    if stock:
        _need(_json_bytes(obj['tls']) == _json_bytes(AGENT_TLS) and obj['data_dir'] == '/var/lib/cc-agent')
    listen = obj['listen']
    bind = '0.0.0.0' if stock else '127.0.0.1'
    _need(type(listen) is str and re.fullmatch(re.escape(bind) + r':[1-9][0-9]{0,4}', listen)
          and obj['xray_api'] == f'127.0.0.1:{API_PORT}' and _tag(obj['inbound_tag'])
          and type(obj['token']) is str and re.fullmatch(r'[!-~]{1,512}', obj['token'])
          and type(obj['data_dir']) is str and obj['data_dir'].startswith('/'))
    roster = obj['inbounds']
    _need(type(roster) is list and 1 <= len(roster) <= 2)
    for row in roster:
        _need(type(row) is dict and row.keys() == {'tag', 'flow'} and _tag(row['tag'])
              and row['flow'] in ('', VISION))
    _need(roster[0]['tag'] == obj['inbound_tag'] and len({r['tag'] for r in roster}) == len(roster))
    return obj, _port(int(listen.split(':')[1])), {r['tag']: r['flow'] for r in roster}


def _users(rows, flow):
    _need(type(rows) is list and len(rows) <= MAX_USERS)
    users = []
    for r in rows:
        _need(type(r) is dict and {'id', 'email'} <= r.keys() <= {'id', 'email', 'flow', 'level'}
              and type(r['id']) is str and _UUID.fullmatch(r['id'])
              and type(r['email']) is str and _EMAIL.fullmatch(r['email']) and r['email'] == r['email'].lower()
              and type(r.get('level', 0)) is int and r.get('level', 0) == 0 and r.get('flow', '') == flow)
        users.append(NamedUser(r['email'], r['id']))
    _need(len({u.email for u in users}) == len({u.uuid for u in users}) == len(users))
    return tuple(sorted(users))


def _key32(value):
    if type(value) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{43}', value):
        return False
    decoded = base64.urlsafe_b64decode(value + '=')
    return any(decoded) and base64.urlsafe_b64encode(decoded).decode('ascii') == value + '='


def _retained_reality(settings):
    """Only the generated RAW server schema with a local, numeric TLS cover."""
    _need(type(settings) is dict and settings.keys() == {'dest', 'serverNames', 'privateKey', 'shortIds'})
    dest, names, short_ids = settings['dest'], settings['serverNames'], settings['shortIds']
    port = re.fullmatch(r'127\.0\.0\.1:([1-9][0-9]{0,4})', dest) if type(dest) is str else None
    if port is None:
        raise WindowError(PLAN)
    _need(type(names) is list and len(names) == 1 and type(names[0]) is str
          and len(names[0]) <= 253 and _COVER_SNI.fullmatch(names[0]) and _key32(settings['privateKey']))
    if type(short_ids) is not list or not 1 <= len(short_ids) <= 16:
        raise WindowError(PLAN)
    normalized = set()
    for value in short_ids:
        if type(value) is not str or not re.fullmatch(r'(?:[0-9a-fA-F]{2}){0,8}', value):
            raise WindowError(PLAN)
        normalized.add(value.lower().ljust(16, '0'))
    _need(len(normalized) == len(short_ids))
    return _port(int(port[1]))


def _retained_reverse(row, match, fixture_native):
    """Only the composed native TCP/no-security listener.

    The single tunnel identity is immutable data, not a managed subscriber or
    a proof of the live reverse worker/authentication table.
    """
    _need(row.keys() == {'tag', 'port', 'listen', 'protocol', 'settings', 'streamSettings'})
    s, stream = row['settings'], row['streamSettings']
    _need(type(s) is dict and s.keys() == {'clients', 'decryption'}
          and type(s['clients']) is list and len(s['clients']) == 1)
    dec = s['decryption']
    _need(dec == 'none' or (fixture_native and type(dec) is str and dec.startswith(_LINK_DECRYPTION)
                           and _key32(dec[len(_LINK_DECRYPTION):])))
    client = s['clients'][0]
    _need(type(client) is dict and client.keys() == {'id', 'reverse'} and type(client['id']) is str
          and _UUID.fullmatch(client['id']) and client['reverse'] == {'tag': 'rebuild-rp-egress-' + match[1]})
    _need(_json_bytes(stream) == _json_bytes(dict(network='tcp', security='none',
          sockopt=dict(tcpFastOpen=True, tcpKeepAliveIdle=100, tcpNoDelay=True))))


def _profile(raw, roster, agent_port, stock=False, *, retained_primary=None):
    obj = _canonical(_doc(raw, MAX_MAIN), 'inbounds', 'outbounds', 'routing', 'api', 'reverse')
    rows = obj.get('inbounds')
    if type(rows) is not list:
        raise WindowError(PLAN)
    _need(len(roster) + 1 <= len(rows) <= len(roster) + (17 if stock else 1)
          and 'reverse' not in obj)
    ports, clients, cover_port = {}, {}, None
    for raw_row in rows:
        r = _canonical(raw_row, 'tag', 'listen', 'port', 'protocol', 'settings', 'streamSettings')
        tag, port = r.get('tag'), _port(r.get('port'))
        bind = '0.0.0.0' if stock and tag != API else '127.0.0.1'
        if not isinstance(tag, str):
            raise WindowError(PLAN)
        _need(_tag(tag) and tag not in ports and port not in ports.values() and port != agent_port
              and r.get('listen') == bind)
        ports[tag] = port
        if tag == API:
            _need(port == API_PORT and r == dict(tag=API, listen='127.0.0.1', port=API_PORT,
                                               protocol='dokodemo-door', settings={'address': '127.0.0.1'}))
            continue
        _need(r.get('protocol') == 'vless' and all(k.casefold() != 'allocate' for k in r))
        match = _REVERSE.fullmatch(tag) if stock else None
        if match:
            _need(tag not in roster)
            _retained_reverse(r, match, retained_primary is not None)
            continue
        _need(tag in roster)
        s = _canonical(r.get('settings'), 'clients', 'decryption', 'flow', 'users', 'fallbacks')
        _need(s.keys() == {'clients', 'decryption'} and type(s['decryption']) is str)
        stream = _canonical(r.get('streamSettings'), 'network', 'security', 'sockopt')
        network, security = stream.get('network'), stream.get('security')
        _need(network in ('tcp', 'ws') and security in ('tls', 'reality', 'none')
              and 'sockopt' not in stream)
        if stock:
            # Only raw TCP without transport overrides (e.g. PROXY protocol).
            security_keys = {'tls': {'tlsSettings'}, 'none': set()}
            if tag == retained_primary:
                security_keys['reality'] = {'realitySettings'}
            _need(network == 'tcp' and security in security_keys and s['decryption'] == 'none'
                  and stream.keys() == {'network', 'security'} | security_keys[security]
                  and r.keys() <= {'tag', 'port', 'listen', 'protocol', 'settings', 'streamSettings', 'sniffing'})
            if security == 'reality':
                cover_port = _retained_reality(stream['realitySettings'])
        # Same stock flow policy for this slice; custom flow and extra wire
        # variants require a separate admission and native compatibility proof.
        _need(roster[tag] == (VISION if network == 'tcp' and security in ('tls', 'reality') else ''))
        _users(s['clients'], roster[tag])
        clients[tag] = s['clients']
    _need(API in ports and set(clients) == set(roster) and cover_port not in (*ports.values(), agent_port))
    return obj, ports, clients


def _inherit(obj, roster):
    # Every primary-scoped ACL/geo/default must gain/lose the extra in the
    # same order. No dedicated extra or API rule is eligible for subtraction.
    primary, *extra = roster
    router = _canonical(obj.get('routing'), 'rules', 'domainStrategy', 'balancers')
    rules = router.get('rules')
    _need(type(rules) is list)
    defaults = 0
    for raw in rules:
        rule = _canonical(raw, 'type', 'ruleTag', 'inboundTag', 'outboundTag', 'ip', 'domain')
        scope = rule.get('inboundTag', [])
        _need(type(scope) is list and all(_tag(t) for t in scope) and len(set(scope)) == len(scope))
        name = rule.get('ruleTag')
        is_default = name == 'rebuild-policy-default'
        geo = _GEO.fullmatch(name) if type(name) is str else None
        if primary not in scope and not any(tag in scope for tag in extra):
            _need(not is_default and not geo)
            continue
        common = {'type', 'inboundTag', 'outboundTag'}
        _need(rule.get('type') == 'field' and scope == list(roster) and _tag(rule.get('outboundTag')))
        if is_default:
            _need(rule.keys() == common | {'ruleTag'} and rule is rules[-1])
            defaults += 1
        elif geo:
            _need(rule.keys() == common | {'ruleTag', geo[1]})
        else:
            _need(rule['outboundTag'] == 'block' and any(rule.keys() == common | selector
                  for selector in ({'ip'}, {'domain'}, set())))
    _need(defaults == 1)


def _subtracted(obj, changed, *, agent=False, managed=(), inherited=False):
    obj = copy.deepcopy(obj)
    obj['inbounds'] = [r for r in obj['inbounds'] if r['tag'] != changed]
    if not agent:
        for row in obj['inbounds']:
            if row['tag'] in managed:
                del row['settings']['clients']
        if inherited and changed is not None:
            for rule in obj['routing']['rules']:
                if changed in rule.get('inboundTag', []):
                    rule['inboundTag'].remove(changed)
    return _json_bytes(obj)


class MembershipPlan:
    """One caller-authorized named extra; only array membership can change.

    `main_after` is the authorized template, not the user's roster authority.
    Preserve the exact target bytes when seeding produces the same JSON.
    """
    def __init__(self, *, tag, main_before, agent_before, main_after, agent_after, _fixture_retained_native=False):
        old, self.agent_port, self.before = _agent(agent_before)
        new, new_port, self.after = _agent(agent_after)
        self.stock_portal = 'tls' in old
        _need(type(_fixture_retained_native) is bool and (not _fixture_retained_native or self.stock_portal))
        # In-process private rehearsal only. The disabled wire has no field for it.
        self._fixture_retained_native = _fixture_retained_native
        _need(_tag(tag) and tag not in (API, old['inbound_tag'], new['inbound_tag'])
              and new_port == self.agent_port and set(self.before) ^ set(self.after) == {tag}
              and _subtracted(old, tag, agent=True) == _subtracted(new, tag, agent=True))
        self.agent_before, self.agent_after = agent_before, agent_after
        self.main_before, self.main_after = main_before, main_after
        self._old, self.old_ports, _ = self._profile(main_before, self.before)
        self._new, self.new_ports, _ = self._profile(main_after, self.after)
        if self.stock_portal:
            _need(not any(re.match(r'(?:bridge-conn-|conn-down-|fwd-hop-|cascade-|rebuild-|relay-l2tp-)', t)
                          for t in set(self.before) | set(self.after)))
            _inherit(self._old, self.before)
            _inherit(self._new, self.after)
        _need(_subtracted(self._old, tag, managed=self.before, inherited=self.stock_portal)
              == _subtracted(self._new, tag, managed=self.after, inherited=self.stock_portal))
        self.tag, self.adding = tag, tag in self.after
        self.changed_port = (self.new_ports if self.adding else self.old_ports)[tag]

    def _profile(self, raw, roster):
        return _profile(raw, roster, self.agent_port, self.stock_portal,
                        retained_primary=next(iter(roster)) if self._fixture_retained_native else None)

    def frozen_main(self, drained, authorized):
        """Carry exact retained client arrays; seed only the added handler."""
        _need(type(authorized) is tuple and 0 < len(authorized) <= MAX_USERS // 2
              and all(type(u) is NamedUser for u in authorized))
        frozen, _, live = self._profile(drained, self.before)
        _need(_subtracted(frozen, None, managed=self.before) == _subtracted(self._old, None, managed=self.before))
        for tag, rows in live.items():
            _need(_users(rows, self.before[tag]) == authorized)
        target, _, clients = self._profile(self.main_after, self.after)
        for tag, rows in clients.items():
            if tag in live:
                rows[:] = live[tag]
            else:
                flow = self.after[tag]
                rows[:] = [{'id': u.uuid, 'email': u.email, 'level': 0,
                            **({'flow': flow} if flow else {})} for u in authorized]
        merged = _json_bytes(target)
        _need(len(merged) <= MAX_MAIN)
        return self.main_after if merged == _json_bytes(self._new) else merged

    def clients_changed(self, drained):
        # A same-byte or formatting-only generation replacement is not a
        # stock user drain. The persister skips semantically equal clients.
        _, _, old = self._profile(self.main_before, self.before)
        _, _, new = self._profile(drained, self.before)
        return any(_users(old[tag], flow) != _users(new[tag], flow) for tag, flow in self.before.items())

    def check_store(self, raw, authorized):
        obj = _doc(raw, MAX_MAIN)
        _need(obj.keys() == {'users', 'lastSync'} and type(obj['lastSync']) is str and type(obj['users']) is list)
        sync = datetime.fromisoformat(obj['lastSync'])
        _need(sync.tzinfo is not None and sync > datetime(1, 1, 1, tzinfo=timezone.utc))
        rows = obj['users']
        _need(all(type(r) is dict and r.keys() == {'email', 'id', 'flow'} and r['flow'] in ('', VISION) for r in rows))
        _need(_users([dict(r, flow='') for r in rows], '') == authorized)
