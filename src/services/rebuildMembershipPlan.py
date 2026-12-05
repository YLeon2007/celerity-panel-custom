"""Private, type-exact two-image membership delta (no dispatch)."""
import copy
from datetime import datetime, timezone
import re
from typing import NamedTuple

from rebuildTransitMainRuntime import API_PORT, MAX_USERS, _canonical, _EMAIL, _UUID
from rebuildTransitMainSession import _json_bytes
from rebuildTransitMainWindow import MAX_MAIN, TAG, parse_json, require

PLAN = 'REBUILD_MEMBERSHIP_PLAN_UNPROVED'
AGENT_LIMIT = 65536
API = 'API_INBOUND'
VISION = 'xtls-rprx-vision'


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
    # Deliberately narrower than the deployed shape; no TLS-agent, optional
    # shipper, HTTP mutation policy, implicit or legacy-only roster.
    _need(obj.keys() == {'listen', 'xray_api', 'inbound_tag', 'inbounds', 'token', 'data_dir'})
    listen = obj['listen']
    _need(type(listen) is str and re.fullmatch(r'127\.0\.0\.1:[1-9][0-9]{0,4}', listen)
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


def _profile(raw, roster, agent_port):
    obj = _canonical(_doc(raw, MAX_MAIN), 'inbounds', 'outbounds', 'routing', 'api', 'reverse')
    rows = obj.get('inbounds')
    _need(type(rows) is list and len(rows) == len(roster) + 1 and 'reverse' not in obj)
    ports, clients = {}, {}
    for r in rows:
        _canonical(r, 'tag', 'listen', 'port', 'protocol', 'settings', 'streamSettings')
        tag, port = r.get('tag'), _port(r.get('port'))
        _need(_tag(tag) and tag not in ports and port not in ports.values() and port != agent_port
              and r.get('listen') == '127.0.0.1')
        ports[tag] = port
        if tag == API:
            _need(port == API_PORT and r == dict(tag=API, listen='127.0.0.1', port=API_PORT,
                                               protocol='dokodemo-door', settings={'address': '127.0.0.1'}))
            continue
        _need(tag in roster and r.get('protocol') == 'vless' and 'allocate' not in r)
        s = _canonical(r.get('settings'), 'clients', 'decryption', 'flow', 'users', 'fallbacks')
        _need(s.keys() == {'clients', 'decryption'} and type(s['decryption']) is str)
        stream = _canonical(r.get('streamSettings'), 'network', 'security', 'sockopt')
        network, security = stream.get('network'), stream.get('security')
        _need(network in ('tcp', 'ws') and security in ('tls', 'reality', 'none')
              and 'sockopt' not in stream and all(k.casefold() != 'allocate' for k in r))
        # Same stock flow policy for this slice; custom flow and extra wire
        # variants require a separate admission and native compatibility proof.
        _need(roster[tag] == (VISION if network == 'tcp' and security in ('tls', 'reality') else ''))
        _users(s['clients'], roster[tag])
        clients[tag] = s['clients']
    _need(API in ports and set(clients) == set(roster))
    return obj, ports, clients


def _subtracted(obj, changed, *, agent=False):
    obj = copy.deepcopy(obj)
    obj['inbounds'] = [r for r in obj['inbounds'] if r['tag'] != changed]
    if not agent:
        for row in obj['inbounds']:
            if row['tag'] != API:
                del row['settings']['clients']
    return _json_bytes(obj)


class MembershipPlan:
    """One caller-authorized named extra; only array membership can change.

    `main_after` is the authorized template, not the user's roster authority.
    Preserve the exact target bytes when seeding produces the same JSON.
    """
    def __init__(self, *, tag, main_before, agent_before, main_after, agent_after):
        old, self.agent_port, self.before = _agent(agent_before)
        new, new_port, self.after = _agent(agent_after)
        _need(_tag(tag) and tag not in (API, old['inbound_tag'], new['inbound_tag'])
              and new_port == self.agent_port and set(self.before) ^ set(self.after) == {tag}
              and _subtracted(old, tag, agent=True) == _subtracted(new, tag, agent=True))
        self.agent_before, self.agent_after = agent_before, agent_after
        self.main_before, self.main_after = main_before, main_after
        self._old, self.old_ports, _ = _profile(main_before, self.before, self.agent_port)
        self._new, self.new_ports, _ = _profile(main_after, self.after, self.agent_port)
        _need(_subtracted(self._old, tag) == _subtracted(self._new, tag))
        self.tag, self.adding = tag, tag in self.after
        self.changed_port = (self.new_ports if self.adding else self.old_ports)[tag]

    def frozen_main(self, drained, authorized):
        """Carry exact retained client arrays; seed only the added handler."""
        _need(type(authorized) is tuple and 0 < len(authorized) <= MAX_USERS // 2
              and all(type(u) is NamedUser for u in authorized))
        frozen, _, live = _profile(drained, self.before, self.agent_port)
        _need(_subtracted(frozen, None) == _subtracted(self._old, None))
        for tag, rows in live.items():
            _need(_users(rows, self.before[tag]) == authorized)
        target, _, clients = _profile(self.main_after, self.after, self.agent_port)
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
        _, _, old = _profile(self.main_before, self.before, self.agent_port)
        _, _, new = _profile(drained, self.before, self.agent_port)
        return any(_users(old[tag], flow) != _users(new[tag], flow) for tag, flow in self.before.items())

    def check_store(self, raw, authorized):
        obj = _doc(raw, MAX_MAIN)
        _need(obj.keys() == {'users', 'lastSync'} and type(obj['lastSync']) is str and type(obj['users']) is list)
        sync = datetime.fromisoformat(obj['lastSync'])
        _need(sync.tzinfo is not None and sync > datetime(1, 1, 1, tzinfo=timezone.utc))
        rows = obj['users']
        _need(all(type(r) is dict and r.keys() == {'email', 'id', 'flow'} and r['flow'] in ('', VISION) for r in rows))
        _need(_users([dict(r, flow='') for r in rows], '') == authorized)
