'use strict';

const { createHash } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { buildAgentConfig } = require('./buildAgentConfig');
const { MAIN, BRIDGE } = require('./classicAppliedConfig');
const { normalizeAgentConfig } = require('./rebuildTransitMainApply');

const digest = data => createHash('sha256').update(data).digest('hex');
// Same JSON value as the stock builder, not alternate field aliases or
// agent defaults. The observer's codec sorts these ASCII schema keys.
const semanticAgentDigest = config => digest(JSON.stringify(config, (_, value) => value &&
    Object.getPrototypeOf(value) === Object.prototype ? Object.fromEntries(Object.keys(value).sort().map(key => [key, value[key]])) : value));
const sha = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const port = n => Number.isInteger(n) && n >= 1 && n <= 65535;
const tag = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}(?![\s\S])/.test(value);
const unavailable = detail => Object.assign(new Error('REBUILD_MAIN_AUTHORITY_UNPROVED'),
    { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED', ...(detail && { detail }) });
const need = condition => { if (!condition) throw unavailable(); };

// Same option resolution as classic refresh, without Settings.get() (which
// can insert) or ensureIngestToken() (which can mint or replace a credential).
// A missing default settings document is equivalent to shipping disabled.
async function readAgentRefreshOptions(node, readSettings = () => require('../models/settingsModel').findById('settings')
    .select('accessLogs.enabled accessLogs.nodeScope accessLogs.nodeIds accessLogs.ingestUrl nodeAuth.insecure')
    .read('primary').readConcern('majority').exec()) {
    const { nodeShouldShip, resolveIngestUrl, accessLogPathForNode } = require('./accessLogs/provisionService');
    const settings = await readSettings();
    const ingestUrl = nodeShouldShip(node, settings) && resolveIngestUrl(settings);
    if (!ingestUrl) return { enabled: false };
    const { ingestTokenEncrypted, ingestTokenHash } = node.xray?.accessLogs ?? {};
    need(typeof ingestTokenEncrypted === 'string' && ingestTokenEncrypted && sha(ingestTokenHash));
    const ingestToken = require('./cryptoService').decrypt(ingestTokenEncrypted);
    need(typeof ingestToken === 'string' && ingestToken && digest(ingestToken) === ingestTokenHash);
    // Remaining limits are the exact defaults in buildAgentConfig.
    return { enabled: true, path: accessLogPathForNode(node), ingestUrl, ingestToken, insecureTls: !!settings.nodeAuth?.insecure };
}

function agentConfigSuccessor(node, change, observed, accessLogs) {
    try {
        const xray = node.xray ?? {}, { agentToken } = xray;
        // Match refresh's fallback, but do not accept a non-stock native API
        // endpoint or a card port whose observer uses a different default.
        const agentPort = xray.agentPort || 62080, apiPort = xray.apiPort || 61000;
        need(typeof agentToken === 'string' && agentToken && port(agentPort) &&
            agentPort === (xray.agentPort ?? 62080) && apiPort === 61000 && accessLogs &&
            sha(observed?.agentConfigPin?.sha256));
        const build = logs => buildAgentConfig(node, agentToken, agentPort, apiPort, xray.agentTls !== false, logs);
        let config = build(accessLogs);
        const current = observed.flows, added = change.added.length === 1, changed = (added ? change.added : change.removed)[0];
        need(change.edited.length === 0 && change.added.length + change.removed.length === 1 && tag(changed) &&
            changed !== config.inbound_tag && Array.isArray(current) && current.length > 0 && current.length <= 16 &&
            current.every(pair => Array.isArray(pair) && pair.length === 2 && tag(pair[0]) && ['', 'xtls-rprx-vision'].includes(pair[1])) &&
            new Set(current.map(([name]) => name)).size === current.length && current[0][0] === config.inbound_tag);
        const next = config.inbounds.map(({ tag, flow }) => [tag, flow]);
        need(current.some(([name]) => name === changed) === !added && next.some(([name]) => name === changed) === added &&
            equal(current.filter(([name]) => name !== changed), next.filter(([name]) => name !== changed)));
        const encode = value => Buffer.from(JSON.stringify(value, null, 2));
        // For Drop, recover only the removed tag/flow from the native loaded
        // roster; never try to reconstruct a vanished card descriptor. Exact
        // hash equality proves every other config field, not just the roster.
        const matchesCurrent = candidate => {
            const expected = { ...candidate, inbounds: current.map(([tag, flow]) => ({ tag, flow })) };
            return digest(encode(expected)) === observed.agentConfigPin.sha256 ||
                semanticAgentDigest(expected) === observed.agentConfigSemanticSha256;
        };
        if (!matchesCurrent(config)) {
            // Stock Install omits access_logs. With shipping disabled preserve
            // that omission in both directions, including native rollback.
            need(accessLogs.enabled === false);
            config = build(undefined);
            need(matchesCurrent(config));
        }
        const input = { tag: changed, beforeSha256: observed.agentConfigPin.sha256, after: encode(config) };
        normalizeAgentConfig(input, current.map(([name]) => name).sort());
        return input;
    } catch { return undefined; }
}

// Only fixed paths and a bounded, stdin-free observer, on the existing
// attested MAIN transport. Compare both open descriptors and both original
// names before returning hashes; no profile or agent content leaves here.
const bridgeMissingCheck = 'profile-pins-bridge-missing';
const bridgeMissing = `STEP:${bridgeMissingCheck}`;
const profilePinChecks = new Map(['profile-pins-open', 'profile-pins-metadata', 'profile-pins-read', 'profile-pins-json',
    'profile-pins-hash', 'profile-pins-generation', 'profile-pins-encode'].map(check => [`STEP:${check}\n`, `STEP:${check}`]));
const profileProbe = String.raw`import hashlib, json, os, stat, sys
from contextlib import ExitStack

def stamp(s):
    return [str(s.st_dev), str(s.st_ino), str(s.st_ctime_ns)]

def unique(items):
    result = dict(items)
    assert len(result) == len(items)
    return result

try:
    check = 'profile-pins-open'
    with_metadata = sys.argv[1] == '--metadata'
    with ExitStack() as stack:
        rows = []
        for path in sys.argv[2 if with_metadata else 1:]:
            check = 'profile-pins-open'
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            except FileNotFoundError:
                # Only the paired command opens BRIDGE after reading a valid MAIN.
                if rows:
                    check = '${bridgeMissingCheck}'
                raise
            stack.callback(os.close, fd)
            check = 'profile-pins-metadata'
            s = os.fstat(fd)
            assert stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_uid == 0 and not s.st_mode & 0o7022
            check = 'profile-pins-read'
            with open(fd, 'rb', closefd=False) as f:
                raw = f.read((8 << 20) + 1)
            assert 0 < len(raw) <= 8 << 20
            check = 'profile-pins-json'
            assert type(json.loads(raw.decode('utf-8'), object_pairs_hook=unique)) is dict
            check = 'profile-pins-hash'
            metadata = [stat.S_IMODE(s.st_mode), s.st_uid, s.st_gid]
            rows.append((path, fd, stamp(s), hashlib.sha256(raw).hexdigest(), metadata))
        check = 'profile-pins-generation'
        for path, fd, generation, _, _ in rows:
            assert stamp(os.fstat(fd)) == stamp(os.stat(path, follow_symlinks=False)) == generation
    check = 'profile-pins-encode'
    print(json.dumps([[value, generation] + ([metadata] if with_metadata else [])
                      for _, _, generation, value, metadata in rows]))
except Exception:
    print('STEP:' + check)
    sys.exit(70)
`;
const quote = str => `'${str.replaceAll("'", "'\\''")}'`;
const observedPair = `exec /usr/bin/timeout -k 1s 10s /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -c ${quote(profileProbe)} ${MAIN} ${BRIDGE}`;
const observedMain = `exec /usr/bin/timeout -k 1s 10s /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -c ${quote(profileProbe)} ${MAIN}`;
const observedBridge = `exec /usr/bin/timeout -k 1s 10s /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -c ${quote(profileProbe)} ${BRIDGE}`;
const observedMainMetadata = `exec /usr/bin/timeout -k 1s 10s /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -c ${quote(profileProbe)} --metadata ${MAIN}`;
const generation = value => Array.isArray(value) && value.length === 3 && value.every(leaf =>
    typeof leaf === 'string' && /^(0|[1-9][0-9]{0,24})(?![\s\S])/.test(leaf));
const validMainMetadata = value => Array.isArray(value) && value.length === 3 &&
    [...value].every(n => Number.isSafeInteger(n) && n >= 0);
async function readProfilePins(transport, command, count, withMetadata = false) {
    need(await transport.verifyMainConnection() === true);
    const result = await transport.observeMain(command);
    if (result?.code === 70 && result.stderr === '') {
        if (command === observedPair && result.stdout === `${bridgeMissing}\n`) {
            need(await transport.verifyMainConnection() === true);
            throw unavailable(bridgeMissing);
        }
        throw unavailable(profilePinChecks.get(result.stdout));
    }
    need(result?.code === 0 && result.stderr === '' && typeof result.stdout === 'string' && result.stdout.length <= 512);
    let rows;
    try { rows = JSON.parse(result.stdout); } catch { throw unavailable(); }
    need(Array.isArray(rows) && rows.length === count && rows.every(row =>
        Array.isArray(row) && row.length === (withMetadata ? 3 : 2) && sha(row[0]) && generation(row[1]) &&
        (!withMetadata || validMainMetadata(row[2]))));
    need(await transport.verifyMainConnection() === true);
    return rows;
}

const observeProfilePins = (transport, bridgeOnly = false) =>
    readProfilePins(transport, bridgeOnly ? observedBridge : observedPair, bridgeOnly ? 1 : 2);
const observeSelectedProfilePins = (transport, profiles) => {
    if (profiles.length === 2 && profiles[0] === 'main' && profiles[1] === 'bridge') return observeProfilePins(transport);
    need(profiles.length === 1 && (profiles[0] === 'main' || profiles[0] === 'bridge'));
    return readProfilePins(transport, profiles[0] === 'main' ? observedMain : observedBridge, 1);
};
async function observeMainPreimage(transport) {
    const [[sha256, generation, metadata]] = await readProfilePins(transport, observedMainMetadata, 1, true);
    return { sha256, generation: generation.join(':'), metadata };
}

module.exports = { readAgentRefreshOptions, agentConfigSuccessor, observeProfilePins, observeSelectedProfilePins,
    observeMainPreimage, validMainMetadata, digest };
