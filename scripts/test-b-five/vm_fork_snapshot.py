"""Independent, read-only primary/majority bookends for the managed TEST B Add.

Bind through the original PanelSession; this observer never captures, repairs,
replays or authorizes a product operation. Only IDs, versions and digests leave
its Node subprocess. Stable link evidence omits the stock health telemetry.
"""
import json
import math
import re
import subprocess

import vm_panel
from vm_timing import environment as timing_env, scaled
from vm_fork_traffic import OLD_XRAY_SHA256
from subscriber_flow import XRAY_SHA256

ROLES = {'P': 'portal', 'R1': 'relay', 'R2': 'relay', 'A': 'bridge', 'B': 'bridge'}
PAIRS = (('P', 'R1'), ('P', 'R2'), ('R1', 'A'), ('R1', 'B'), ('R2', 'A'), ('R2', 'B'))
UPDATED = frozenset(('P', 'R2'))
OLD = ('26.3.27', OLD_XRAY_SHA256)
NEW = ('26.11.9', XRAY_SHA256)
LIMIT = 8192
VERSION = r'[0-9]{1,4}(?:\.[0-9]{1,4}){2}'
FIELDS = {'anchor', 'scopeId', 'generation', 'nodes', 'links', 'profiles', 'versions',
          'coreIdentities', 'publicationSha256', 'locks'}


class Hold(RuntimeError):
    """Only fixed TEST B refusal codes cross the subprocess boundary."""


def _need(ok, code):
    if not ok:
        raise Hold('SIMPLE_FORK_SNAPSHOT_' + code)


def _literal(value, pattern):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def _hex(value, n):
    return type(value) is str and len(value) == n and re.fullmatch('[a-f0-9]+', value) is not None


def _roster(nodes):
    _need(type(nodes) is dict and nodes.keys() == ROLES.keys() and
          all(_hex(node, 24) for node in nodes.values()) and len(set(nodes.values())) == 5, 'ROSTER')
    return sorted(nodes.values())


def _rows(rows, width, max_count):
    _need(type(rows) is list and len(rows) <= max_count and
          all(type(row) is list and len(row) == width and _hex(row[0], 24) for row in rows), 'ROWS')
    ids = [row[0] for row in rows]
    _need(ids == sorted(set(ids)), 'ROW_ORDER')
    return ids


def _validate(value, nodes, anchor=None):
    roster = _roster(nodes)
    _need(type(value) is dict and value.keys() == FIELDS and _hex(value['anchor'], 24) and
          (anchor is None or value['anchor'] == anchor) and _hex(value['scopeId'], 24) and
          _hex(value['generation'], 32) and _hex(value['publicationSha256'], 64) and
          type(value['locks']) is int and value['locks'] == 0, 'FRAME')
    _need(_rows(value['nodes'], 2, 5) == roster and all(_hex(pin, 64) for _, pin in value['nodes']), 'NODES')
    link_ids = _rows(value['links'], 6, 6)
    _need(len(link_ids) == 6 and link_ids[0] == value['scopeId'], 'SCOPE')
    expected = {(nodes[left], nodes[right]) for left, right in PAIRS}
    actual = set()
    anchor_epoch = None
    for link, source, target, epoch, main, pin in value['links']:
        _need(_hex(source, 24) and _hex(target, 24) and _hex(epoch, 32) and _hex(main, 64) and _hex(pin, 64), 'LINK')
        actual.add((source, target))
        if link == value['anchor']:
            _need((source, target) == (nodes['P'], nodes['R1']), 'ANCHOR')
            anchor_epoch = epoch
    _need(actual == expected and anchor_epoch is not None, 'COMPONENT')
    profiles = value['profiles']
    _need(type(profiles) is list and len(profiles) == 10, 'PROFILES')
    slots = [(node, name) for node in roster for name in ('bridge', 'main')]
    for row, (node, name) in zip(profiles, slots):
        fields = {'nodeId', 'profile', 'sha256'}
        _need(type(row) is dict and row.keys() in (fields, fields | {'installBaseMainSha256'}) and
              row['nodeId'] == node and row['profile'] == name and _hex(row['sha256'], 64), 'PROFILE')
        if 'installBaseMainSha256' in row:
            _need(node in (nodes['R1'], nodes['R2']) and name == 'main' and
                  _hex(row['installBaseMainSha256'], 64) and row['installBaseMainSha256'] != row['sha256'], 'PROFILE_BASE')
    versions = value['versions']
    _need(set(_rows(versions, 2, 5)) <= set(roster) and
          all(_literal(version, VERSION) for _, version in versions), 'VERSIONS')
    cores = value['coreIdentities']
    if _rows(cores, 2, 5):
        _need([node for node, _ in cores] == roster, 'CORES')
        for _, core in cores:
            _need(type(core) is dict and core.keys() == {'version', 'digest'} and
                  _literal(core['version'], VERSION) and _hex(core['digest'], 64), 'CORE')
        by_node = dict(cores)
        _need(all(by_node[node]['version'] == version for node, version in versions), 'CORE_VERSION')
    else:
        _need(value['generation'] == anchor_epoch, 'ADD_GENERATION')


def verify_successor(before, after, *, nodes):
    """Raise Hold unless P and R2 have the exact new core in a new publication.

    Reserve Add normally has no core pins, and reverse TCP without version-
    dependent settings has an empty ``versions`` roster even after reattestation.
    When present, opening pins for the untouched roles remain authoritative.
    """
    _validate(before, nodes)
    _validate(after, nodes, before['anchor'])
    mutable = {'generation', 'versions', 'coreIdentities'}
    add_epoch = next(link[3] for link in before['links'] if link[0] == before['anchor'])
    _need(after['generation'] not in (before['generation'], add_epoch) and
          all(before[key] == after[key] for key in FIELDS - mutable), 'SUCCESSOR_GENERATION_OR_EVIDENCE')
    opening = dict(before['coreIdentities'])
    closing = dict(after['coreIdentities'])
    _need(len(closing) == 5, 'SUCCESSOR_CORES')
    old_versions = dict(before['versions'])
    new_versions = dict(after['versions'])
    _need(old_versions.keys() == new_versions.keys(), 'SUCCESSOR_VERSION_ROSTER')
    for role, node in nodes.items():
        old = opening.get(node)
        expected = NEW if role in UPDATED or not opening else (old['version'], old['digest'])
        if role in UPDATED:
            _need(old is None or (old['version'], old['digest']) == OLD, 'OPENING_CORE')
        _need((closing[node]['version'], closing[node]['digest']) == expected, 'SUCCESSOR_CORE')
        if node in old_versions:
            _need(old_versions[node] == (OLD[0] if role in UPDATED else expected[0]) and
                  new_versions[node] == expected[0], 'SUCCESSOR_VERSION')


_READ_MAJORITY = r'''
const { readFileSync } = require('node:fs');
const { createHash } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { MongoClient, ObjectId } = require('mongodb');
const { linkSnapshot, linkSnapshotBytes } = require('./src/services/rebuildLinkSnapshot');
const { uri, name, replica, member, anchor, nodes, roles } = JSON.parse(readFileSync(0, 'utf8'));
const need = pass => { if (!pass) throw Error(); };
const hex = (x, n) => typeof x === 'string' && x.length === n && /^[a-f0-9]+(?![\s\S])/.test(x);
const version = v => typeof v === 'string' && /^[0-9]{1,4}(?:\.[0-9]{1,4}){2}(?![\s\S])/.test(v);
const oid = x => { need(x instanceof ObjectId); return x.toHexString(); };
const sha = x => createHash('sha256').update(linkSnapshotBytes(x)).digest('hex');
const keys = (obj, fields) => obj && equal(Object.keys(obj).sort(), fields.split(' ').sort());
const project = cols => Object.fromEntries(cols.split(' ').map(k => [k, 1]));
const majors = { level: 'majority' };
const ms = 3000 * Number(process.env.TCG_SLOWDOWN || 1);
const client = new MongoClient(uri, { retryReads: false, retryWrites: false, readPreference: 'primary',
    readConcern: majors, maxPoolSize: 1, serverSelectionTimeoutMS: ms, connectTimeoutMS: ms, socketTimeoutMS: ms + 500 });
const idOf = row => oid(row._id);
const stockIdentity = (card, top, nested, n) => {
    const v = card[top] ?? card.ssh?.[nested];
    need(hex(v, n) && (card.ssh?.[nested] == null || card.ssh[nested] === v));
    return v;
};
const confirmed = new Set(['deployed', 'online', 'offline']);

function publication(snapshot, cards, rows) {
    const { generation, versions, coreIdentities = [], ...evidence } = snapshot;
    const required = '_id version nodes links profiles bridgeClientIds followRelayStates simpleForkProbeTargets';
    need(keys(evidence, required) || keys(evidence, required + ' simpleForkDirect'));
    // The writer keys frozen probe targets by actual gateway card IDs, not lane names.
    need(evidence.version === 'rebuild-short-link-scope-v2' &&
        keys(evidence.simpleForkProbeTargets, `${nodes.A} ${nodes.B}`));
    const roster = Object.values(nodes).sort();
    need(hex(generation, 32) && Array.isArray(versions) && versions.length <= 5 && versions.every(row =>
        Array.isArray(row) && row.length === 2 && roster.includes(row[0]) && version(row[1])));
    need(Array.isArray(coreIdentities) && (coreIdentities.length === 0 || coreIdentities.length === 5 &&
        coreIdentities.every((row, i) => Array.isArray(row) && row.length === 2 && row[0] === roster[i] &&
            keys(row[1], 'version digest') && version(row[1].version) && hex(row[1].digest, 64))));
    const slots = roster.flatMap(nodeId => ['bridge', 'main'].map(profile => [nodeId, profile]));
    need(Array.isArray(evidence.profiles) && evidence.profiles.length === slots.length && evidence.profiles.every((pin, i) =>
        (keys(pin, 'nodeId profile sha256') || keys(pin, 'nodeId profile sha256 installBaseMainSha256') &&
            hex(pin.installBaseMainSha256, 64)) && equal([pin.nodeId, pin.profile], slots[i]) && hex(pin.sha256, 64)));
    need(equal(cards.map(idOf), roster));
    const rolesById = new Map(Object.keys(roles).map(role => [nodes[role], roles[role]]));
    const nodePins = cards.map(card => {
        const id = idOf(card), { ip, ipv6, role, cascadeRole } = card;
        need(card.active === true && card.type === 'xray' && card.useCustomConfig !== true &&
            rolesById.get(id) === cascadeRole && typeof ip === 'string' && ip && ip.trim() === ip);
        const machineId = stockIdentity(card, 'machineId', 'machineId', 32);
        const sshHostKeySha256 = stockIdentity(card, 'sshHostKeySha256', 'hostKeySha256', 64);
        return [id, sha({ ip, ipv6, sshPort: card.ssh?.port ?? 22, sshUser: card.ssh?.username ?? 'root',
            machineId, sshHostKeySha256, role, cascadeRole })];
    });
    need(equal(evidence.nodes, nodePins) && evidence._id === idOf(rows[0]));
    need(Array.isArray(evidence.links) && evidence.links.length === 6);
    const primary = rows.find(row => idOf(row) === anchor);
    const selected = primary?.rebuildAppliedRelayReserve;
    need(keys(selected, 'nodeId inboundLinkId outboundLinkId geoOutboundLinkId') && oid(selected.nodeId) === nodes.R2);
    const owned = new Map([[oid(selected.inboundLinkId), [nodes.P, nodes.R2]],
        [oid(selected.outboundLinkId), [nodes.R2, nodes.B]], [oid(selected.geoOutboundLinkId), [nodes.R2, nodes.A]]]);
    need(owned.size === 3);
    const links = rows.map((row, i) => {
        const id = idOf(row), source = oid(row.portalNode), target = oid(row.bridgeNode);
        const { rebuildApplyEpoch: epoch, rebuildAppliedMainSha256: main, rebuildApplied: receipt } = row;
        need(row.active === true && confirmed.has(row.status) && row.lifecycle == null && row.rebuildDelete !== true &&
            row.source === undefined && row.target === undefined &&
            [undefined, false].includes(row.rebuildDesiredEdited) && (row.tunnelTransport ?? 'tcp') === 'tcp');
        need(keys(receipt, 'mode protocol port uuid listener') && receipt.mode === 'reverse' &&
            (row.mode ?? 'reverse') === 'reverse' && receipt.protocol === 'vless' && oid(receipt.listener) === source &&
            Number.isInteger(receipt.port) && receipt.port >= 1 && receipt.port <= 65535 &&
            receipt.port === row.tunnelPort && typeof receipt.uuid === 'string' && /^\S+(?![\s\S])/.test(receipt.uuid) &&
            receipt.uuid === row.tunnelUuid && hex(epoch, 32) && hex(main, 64));
        if (owned.has(id)) need(oid(row.rebuildRelayReserveFor) === anchor && equal(owned.get(id), [source, target]) &&
            epoch === primary.rebuildApplyEpoch);
        else need(row.rebuildRelayReserveFor == null && ![source, target].includes(nodes.R2));
        need(row === primary || row.rebuildAppliedRelayReserve == null);
        const { __v, ...working } = linkSnapshot(row);
        const wire = sha({ receipt, exit: row.rebuildAppliedExit, paths: row.rebuildAppliedPathGroup, kcp: row.rebuildKcpApplied });
        const pin = evidence.links[i];
        need(Array.isArray(pin) && pin.length === 6 && equal(pin.slice(0, 5), [id, epoch, main, wire, sha(working)]));
        return [id, source, target, epoch, main, sha(row)];
    });
    return { anchor, scopeId: evidence._id, generation, nodes: nodePins, links, profiles: evidence.profiles,
        versions, coreIdentities, publicationSha256: sha(evidence), locks: 0 };
}

(async () => {
    const db = client.db(name), admin = db.admin();
    const set = `testb_${name.slice(-24)}`;
    const check = async () => {
        const hello = await admin.command({ hello: 1, maxTimeMS: ms });
        const cfg = await admin.command({ replSetGetConfig: 1, commitmentStatus: true, maxTimeMS: ms });
        need(hello.isWritablePrimary === true && hello.setName === set && hello.me === member && hello.primary === member &&
            equal(hello.hosts, [member]) && cfg.commitmentStatus === true && cfg.config?._id === set &&
            cfg.config.members.length === 1 && cfg.config.members[0]._id === 0 && cfg.config.members[0].host === member &&
            oid(cfg.config.settings.replicaSetId) === replica && Number.isSafeInteger(hello.setVersion));
        return [oid(hello.electionId), hello.setVersion];
    };
    const find = (col, limit, projection, query, session) => db.collection(col)
        .find(query ?? {}, { session, maxTimeMS: ms, limit, projection }).sort({ _id: 1 }).toArray();
    const unlocked = async session => {
        need((await find('c3_rebuild_locks', 1, { _id: 1 }, null, session)).length === 0);
        need((await find('c3_rebuild_relay_accounts', 1, { _id: 1 }, { _id: 'pending' }, session)).length === 0);
        need((await find('c3_rebuild_core_snapshot_status', 1, { _id: 1 }, null, session)).length === 0);
    };
    let out;
    try {
        const opening = await check();
        const session = client.startSession({ causalConsistency: false });
        try {
            // Same primary and committed view for all finite find commands;
            // the transaction has no business writes, even on refusal.
            session.startTransaction({ readPreference: 'primary', readConcern: majors,
                writeConcern: { w: 'majority' }, maxCommitTimeMS: ms });
            await unlocked(session);
            const snapshots = await find('c3_rebuild_applied_profile_snapshots', 2, null, null, session);
            const cards = await find('hynodes', 6, project('_id type active ip ipv6 role cascadeRole useCustomConfig ' +
                'machineId sshHostKeySha256 ssh.port ssh.username ssh.machineId ssh.hostKeySha256'), null, session);
            const links = await find('cascadelinks', 7, null, null, session);
            need(snapshots.length === 1 && cards.length === 5 && links.length === 6);
            out = publication(snapshots[0], cards, links);
            await session.commitTransaction();
        } finally { await session.endSession(); }
        await unlocked();
        need(equal(await check(), opening));
    } finally { await client.close(); }
    const bytes = JSON.stringify(out);
    need(Buffer.byteLength(bytes) <= 8192);
    process.stdout.write(bytes);
})().catch(() => { process.exitCode = 1; });
'''


def _closed_pairs(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError
    return out


def majority_reader(runtime, app, env, uid, *, uri, db, replica, verify, anchor, nodes):
    """Return read(timeout) for the original enrolled TEST B panel/Mongo pair."""
    _roster(nodes)
    nodes = nodes.copy()
    member = f'{vm_panel.LO}:{vm_panel.PORTS["mongo"]}'
    _need(_literal(db, r'c3_testb_[a-f0-9]{24}') and _hex(replica, 24) and _hex(anchor, 24) and
          type(uri) is str and uri == f'mongodb://{member}/{db}?replicaSet=testb_{db[-24:]}&w=majority' and
          callable(verify), 'BINDING')
    wire = json.dumps(dict(uri=uri, name=db, replica=replica, member=member, anchor=anchor, nodes=nodes, roles=ROLES)).encode()

    def read(timeout):
        _need(type(timeout) in (int, float) and 0 < timeout <= scaled(180) and math.isfinite(timeout), 'TIMEOUT')
        verify()
        try:
            proc = subprocess.run([runtime/'bin/node', '-e', _READ_MAJORITY], cwd=app, env={**env, **timing_env()},
                                  user=uid, group=uid, extra_groups=() if uid is not None else None,
                                  input=wire, capture_output=True, timeout=timeout, umask=0o077)
        except (OSError, subprocess.SubprocessError, ValueError):
            raise Hold('SIMPLE_FORK_SNAPSHOT_MONGO_EXEC') from None
        finally:
            verify()
        _need(proc.returncode == 0 and not proc.stderr and 0 < len(proc.stdout) <= LIMIT, 'MONGO_READ')
        try:
            value = json.loads(proc.stdout, object_pairs_hook=_closed_pairs)
        except (ValueError, RecursionError):
            raise Hold('SIMPLE_FORK_SNAPSHOT_MONGO_FRAME') from None
        _validate(value, nodes, anchor)
        return value

    return read
