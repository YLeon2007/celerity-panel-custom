'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { isDeepStrictEqual: same } = require('node:util');
const { deflateSync } = require('node:zlib');
const { version: CONTROLLER_RELEASE } = require('../../package.json');
const compatibility = require('./rebuildPathControllerCompat/releases.json');

const asset = (...parts) => readFileSync(join(__dirname, ...parts));
const quote = value => "'" + value.replaceAll("'", "'\\''") + "'";
const numeric = '(?:0|[1-9][0-9]*)';
const pre = `(?:${numeric}|[0-9]*[A-Za-z-][0-9A-Za-z-]*)`;
const semver = new RegExp(`^${numeric}\\.${numeric}\\.${numeric}` +
    `(?:-${pre}(?:\\.${pre})*)?(?:\\+[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?(?![\\s\\S])`);
const validRelease = value => typeof value === 'string' && value.length <= 128 && semver.test(value);
if (!validRelease(CONTROLLER_RELEASE)) throw new Error('Invalid panel release for path controller');

const runtime = asset('rebuildPathControllerRuntime.py').toString('base64');
const unit = asset('c3-path-controller.service').toString('base64');
const artifacts = new Map();
const legacyReleases = new Set(compatibility.legacy.releases);
const groupedProbeReleases = new Set([CONTROLLER_RELEASE]);
function historicalAsset(dir, name, hash) {
    const data = asset('rebuildPathControllerCompat', dir, name);
    if (createHash('sha256').update(data).digest('hex') !== hash) throw new Error('Invalid path controller compatibility artifact');
    return data.toString('base64');
}
for (const [dir, entry] of Object.entries(compatibility)) {
    const pair = [historicalAsset(dir, 'controller.py', entry.runtimeSha256),
        historicalAsset(dir, 'c3-path-controller.service', entry.unitSha256)];
    for (const release of entry.releases) {
        if ((release !== 'legacy' && !validRelease(release)) || artifacts.has(release)) {
            throw new Error('Invalid path controller compatibility release');
        }
        artifacts.set(release, pair);
        if (entry.groupedProbes === true) groupedProbeReleases.add(release);
    }
}
if (artifacts.has(CONTROLLER_RELEASE) && !same(artifacts.get(CONTROLLER_RELEASE), [runtime, unit])) {
    throw new Error('Path controller artifacts changed at an existing release');
}
artifacts.set(CONTROLLER_RELEASE, [runtime, unit]);
const host = asset('rebuildPathControllerHost.py').toString('utf8');
const releasesByArtifact = new Map();
for (const [release, [source, service]] of artifacts) {
    const pair = `(base64.b64decode('${source}'), base64.b64decode('${service}'))`;
    if (!releasesByArtifact.has(pair)) releasesByArtifact.set(pair, []);
    releasesByArtifact.get(pair).push(release);
}
const shippedArtifacts = [...releasesByArtifact].map(([pair, releases]) =>
    `**dict.fromkeys(${JSON.stringify(releases)}, ${pair})`).join(',\n');
const program = `import base64, sys, types
CONTROLLER_RELEASE = ${JSON.stringify(CONTROLLER_RELEASE)}
LEGACY_RELEASES = ${JSON.stringify([...legacyReleases])}
GROUPED_PROBE_RELEASES = ${JSON.stringify([...groupedProbeReleases])}
SHIPPED_ARTIFACTS = {${shippedArtifacts}}
module = types.ModuleType('rebuildPathControllerRuntime')
sys.modules[module.__name__] = module
exec(compile(SHIPPED_ARTIFACTS[CONTROLLER_RELEASE][0], '<controller>', 'exec'), module.__dict__)
${host}
raise SystemExit(host_main())`;
const payload = deflateSync(program).toString('base64');
const bootstrap = `import base64, zlib; exec(zlib.decompress(base64.b64decode('${payload}')))`;
const command = seconds => `exec /usr/bin/timeout -k 2s ${seconds}s /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -S -c ${quote(bootstrap)}`;
const readCommand = command(18);
const observeCommand = command(4);
const writeCommand = command(115);
if (Buffer.byteLength(writeCommand) >= 65536) throw new Error('Path controller receiver exceeds SSH command limit');

const unavailable = 'REBUILD_PATH_CONTROLLER_UNAVAILABLE';
const failed = 'REBUILD_PATH_CONTROLLER_FAILED';
const invalid = 'REBUILD_PATH_GROUP_INVALID';
const refusals = new Set(['busy', 'foreign', 'identity', 'invalid', 'prerequisite', 'restored', 'service', 'stale', 'unsettled']);
const error = (code, fields) => Object.assign(new Error(code), { code }, fields);
const exact = (value, ...keys) => value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
const groupIdValid = value => typeof value === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(value);
const generationValid = value => typeof value === 'string' && /^[a-f0-9]{32}(?![\s\S])/.test(value);
const bootIdValid = value => typeof value === 'string' && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}(?![\s\S])/.test(value);
const identifier = value => typeof value === 'string' && /^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,127}(?![\s\S])/.test(value);
const probeHostname = value => typeof value === 'string' && value.length <= 253 &&
    /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?(?![\s\S])/.test(value);
const bounded = (value, min, max) => Number.isInteger(value) && value >= min && value <= max;
const port = value => bounded(value, 1, 65535);
const unique = (set, value) => !set.has(value) && !!set.add(value);
const relayPathIds = ['primary', 'reserve'];
const hasRelayIds = paths => paths.length === relayPathIds.length &&
    relayPathIds.every((pathId, index) => paths[index]?.pathId === pathId);

function normalize(config, allowRelay = true, allowGrouped = true) {
    if (config === null) return null;
    if (!exact(config, 'version', 'apiPort', 'groups') || config.version !== 1 || !port(config.apiPort) ||
        !Array.isArray(config.groups) || !bounded(config.groups.length, 1, 32)) throw error(invalid);
    const ids = new Set(), balancers = new Set(), tags = new Set(), ports = new Set([config.apiPort]);
    const groups = Array.from(config.groups, group => {
        const fields = ['groupId', 'balancerTag', 'returnDelaySec', 'paths'];
        const hasHosts = exact(group, ...fields, 'probeHosts');
        if ((!hasHosts && !exact(group, ...fields)) || !groupIdValid(group.groupId) ||
            !unique(ids, group.groupId) || !identifier(group.balancerTag) || !unique(balancers, group.balancerTag) ||
            !bounded(group.returnDelaySec, 3, 300) || !Array.isArray(group.paths) || !bounded(group.paths.length, 2, 8)) throw error(invalid);
        const pathIds = new Set(), priorities = new Set();
        let groupedCount = 0;
        const paths = Array.from(group.paths, path => {
            const fields = ['pathId', 'family', 'tag', 'priority'];
            const grouped = exact(path, ...fields, 'probePorts');
            if ((!grouped && !exact(path, ...fields, 'probePort')) || !identifier(path.pathId) ||
                !unique(pathIds, path.pathId) || ![4, 6].includes(path.family) || !identifier(path.tag) || !unique(tags, path.tag) ||
                !bounded(path.priority, 0, 255) || !unique(priorities, path.priority)) throw error(invalid);
            if (grouped) {
                if (!allowGrouped || !Array.isArray(path.probePorts) || path.probePorts.length !== 2) throw error(invalid);
                groupedCount++;
            }
            const probes = grouped ? Array.from(path.probePorts) : [path.probePort];
            if (!probes.every(probe => port(probe) && unique(ports, probe))) throw error(invalid);
            return grouped ? { ...path, probePorts: probes } : { ...path };
        }).sort((a, b) => a.priority - b.priority);
        if (groupedCount !== (hasHosts ? paths.length : 0)) throw error(invalid);
        let probeHosts;
        if (hasHosts) {
            if (!Array.isArray(group.probeHosts) || group.probeHosts.length !== 2) throw error(invalid);
            probeHosts = Array.from(group.probeHosts);
            if (!probeHosts.every(probeHostname) || probeHosts[0] === probeHosts[1]) throw error(invalid);
        }
        // Repeated families require role identities. Reserve the role names for
        // the two-path relay manifest, including its primary-first priorities.
        if (groupedCount || relayPathIds.some(id => pathIds.has(id)) || new Set(paths.map(path => path.family)).size !== paths.length) {
            if (!allowRelay || !hasRelayIds(paths) || paths[0].priority !== 0 || paths[1].priority !== 1 ||
                paths[0].family !== paths[1].family) throw error(invalid);
        }
        return hasHosts ? { ...group, paths, probeHosts } : { ...group, paths };
    }).sort((a, b) => a.groupId.localeCompare(b.groupId));
    if (tags.size > 64 || [...tags].some(tag => balancers.has(tag))) throw error(invalid);
    return { version: 1, apiPort: config.apiPort, groups };
}

function snapshot(value, synthetic = false) {
    const fields = ['bootId', 'generation', 'config', 'running', 'enabled'];
    // Keep the planner compatible with older in-process fixtures. An actual
    // receiver reply must explicitly attest a release, even for absence.
    if (synthetic && exact(value, ...fields)) value = { ...value, release: value.config === null ? null : CONTROLLER_RELEASE };
    if (!exact(value, ...fields, 'release') || !bootIdValid(value.bootId) ||
        !(generationValid(value.generation) || value.generation === null && value.config === null) ||
        typeof value.running !== 'boolean' || typeof value.enabled !== 'boolean' ||
        (value.config === null ? value.running || value.enabled || value.release !== null :
            !artifacts.has(value.release))) throw error(invalid);
    return { ...value, config: normalize(value.config, !legacyReleases.has(value.release), groupedProbeReleases.has(value.release)) };
}

function planPathController(before, config) {
    const observed = snapshot(before, true);
    const desired = normalize(config);
    let action = 'keep';
    if (observed.config === null && desired !== null) action = 'install';
    else if (observed.config !== null && desired === null) action = 'remove';
    else if (desired !== null && (observed.release !== CONTROLLER_RELEASE || !same(observed.config, desired) ||
        !observed.running || !observed.enabled)) action = 'update';
    if (!Object.hasOwn(before, 'release')) {
        delete observed.release;
        return { action, before: observed, config: desired };
    }
    // The caller includes this plan in its Preview binding.
    return { action, before: observed, config: desired, release: desired === null ? null : CONTROLLER_RELEASE };
}

function decode(reply) {
    if (reply?.code !== 0 || reply.stderr !== '' || typeof reply.stdout !== 'string' ||
        !reply.stdout.endsWith('\n') || reply.stdout.indexOf('\n') !== reply.stdout.length - 1) throw error(unavailable);
    return JSON.parse(reply.stdout);
}

function refusal(reply) {
    if (reply?.code !== 70 || reply.stderr !== '' || typeof reply.stdout !== 'string') return;
    const detail = /^REFUSED:([a-z]+)\n(?![\s\S])/.exec(reply.stdout)?.[1];
    return refusals.has(detail) ? detail : undefined;
}

const timestamp = value => value === null || typeof value === 'string' &&
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z(?![\s\S])/.test(value) &&
    Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;

function publicStatus(data) {
    const statusFields = ['activeFamily', 'lastSwitchAt', 'observedAt', 'paths', 'controller'];
    const pathFields = ['family', 'ok'];
    const relay = Object.hasOwn(data ?? {}, 'activePathId');
    if (relay) {
        statusFields.push('activePathId');
        pathFields.push('pathId');
    }
    if (!exact(data, ...statusFields) ||
        ![null, 4, 6].includes(data.activeFamily) || !timestamp(data.lastSwitchAt) || !timestamp(data.observedAt) ||
        !['running', 'stopped', 'unknown'].includes(data.controller) || !Array.isArray(data.paths) || data.paths.length !== 2 ||
        data.paths.some(p => !exact(p, ...pathFields) ||
            ![4, 6].includes(p.family) || ![null, true, false].includes(p.ok))) throw error(unavailable);
    const [first, second] = data.paths;
    if (relay) {
        if (!hasRelayIds(data.paths) || first.family !== second.family ||
            (data.activePathId === null ? data.activeFamily !== null :
                !data.paths.some(path => path.pathId === data.activePathId && path.family === data.activeFamily))) {
            throw error(unavailable);
        }
    } else if (first.family !== 6 || second.family !== 4) {
        throw error(unavailable);
    }
    if ((data.controller !== 'running' || data.observedAt === null) && (data.activeFamily !== null ||
        data.lastSwitchAt !== null || data.observedAt !== null || data.paths.some(path => path.ok !== null))) throw error(unavailable);
    return data;
}

/**
 * One node bound to the Rebuild owner and original attested SSH connection.
 * execPinned must run its third argument before submitting mutation stdin. The
 * parent binds verify to the current owner, MAIN binding and pinned socket.
 * onDispatch is optional and synchronous for the parent's effect accounting.
 *
 * Preview uses preflight() for a desired controller or inspect() for removal
 * and calls planPathController(snapshot, desired).
 * Supply the entire node config (null means no groups). Project only `action`
 * publicly. Re-inspect under the Apply lock and compare the accepted plan.
 * Apply a matching plan after verifying the desired Xray profiles. apply()
 * returns null for keep or { action, before, after } after verified publication.
 * Retain each non-null receipt before checking path readiness with status(id).
 * Roll back profiles and controller receipts in the same guarded operation.
 * Restore old Xray profiles before restarting a controller with old config.
 * A transport error after permit handoff can set remoteOutcomeUncertain.
 * Keep the owner fence on that path. An exact 'restored' refusal is verified
 * compensation on the host, and has no additional controller inverse.
 * Boot and generation mismatches require a fresh inspection and reconciliation.
 */
function createPathController({ execPinned, machineId, verify, onDispatch } = {}) {
    if (typeof execPinned !== 'function' || !generationValid(machineId) || machineId === '0'.repeat(32) ||
        typeof verify !== 'function' || (onDispatch !== undefined && typeof onDispatch !== 'function')) throw error(unavailable);
    let busy = false, uncertain = false;
    const guard = async () => {
        if (await verify() !== true) throw error('REBUILD_LOCK_LOST');
    };
    const unknown = () => {
        uncertain = true;
        return error(failed, { remoteOutcomeUncertain: true });
    };
    function options(frame, timeout) {
        return { stdin: JSON.stringify({ ...frame, machineId }) + '\n', timeout, maxOutputBytes: 65536 };
    }
    async function read(frame, validate, receiver = readCommand, timeout = 21000) {
        await guard();
        let data;
        try {
            const reply = await execPinned(receiver, options(frame, timeout));
            const detail = refusal(reply);
            if (detail) throw error(unavailable, { detail });
            data = validate(decode(reply));
        } catch (cause) {
            if (cause?.code === unavailable && cause.detail) throw error(unavailable, { detail: cause.detail });
            throw error(unavailable);
        }
        await guard();
        return data;
    }
    const inspect = () => read({ op: 'inspect' }, snapshot);
    const preflight = () => read({ op: 'preflight' }, snapshot);
    async function change(expected, preimage) {
        if (uncertain) throw unknown();
        if (busy) throw error(failed, { detail: 'busy' });
        busy = true;
        try {
            await guard();
            const { config, running, enabled, release } = preimage;
            const target = { generation: randomBytes(16).toString('hex'), config, running, enabled, release };
            let reply, dispatched = false, refusalBeforeStdin;
            try {
                reply = await execPinned(writeCommand, options({ op: 'change', expected, target }, 119000), async () => {
                    if (dispatched) throw unknown();
                    try {
                        await guard();
                        const result = onDispatch?.();
                        if (result && typeof result.then === 'function') {
                            void Promise.resolve(result).catch(() => {});
                            throw error(failed, { detail: 'invalid' });
                        }
                    } catch (cause) {
                        refusalBeforeStdin = cause;
                        throw cause;
                    }
                    dispatched = true;
                    return true;
                });
            } catch {
                if (!dispatched && refusalBeforeStdin) throw refusalBeforeStdin;
                throw unknown();
            }
            if (!dispatched) throw unknown();
            const detail = refusal(reply);
            if (detail) throw error(failed, { detail });
            let after;
            try {
                after = snapshot(decode(reply));
                if (!same(after, { ...target, bootId: expected.bootId })) throw unknown();
            } catch {
                throw unknown();
            }
            // A matching authenticated readback yields an inverse even if the
            // parent observes loss of the owner immediately after this reply.
            return after;
        } finally {
            busy = false;
        }
    }
    async function apply(plan) {
        const checked = planPathController(snapshot(plan?.before, true), plan?.config);
        if (plan.action !== checked.action ||
            ((Object.hasOwn(plan.before, 'release') || Object.hasOwn(plan, 'release')) && plan.release !== checked.release)) {
            throw error(invalid);
        }
        if (checked.action === 'keep') {
            if (!same(await inspect(), checked.before)) throw error(failed, { detail: 'stale' });
            return null;
        }
        const enabled = checked.config !== null;
        const after = await change(checked.before, { config: checked.config, enabled, running: enabled, release: checked.release });
        return { action: checked.action, before: checked.before, after };
    }
    async function rollback(receipt) {
        if (!receipt || !['install', 'update', 'remove'].includes(receipt.action)) throw error(invalid);
        const before = snapshot(receipt.before), after = snapshot(receipt.after);
        if (before.bootId !== after.bootId || before.generation === after.generation ||
            !generationValid(after.generation) || planPathController(before, after.config).action !== receipt.action ||
            after.release !== (after.config === null ? null : CONTROLLER_RELEASE) ||
            after.running !== (after.config !== null) || after.enabled !== after.running) throw error(invalid);
        return change(after, before);
    }
    async function readStatus(op, groupId, receiver, timeout) {
        if (!groupIdValid(groupId)) throw error(invalid);
        return read({ op, groupId }, reply => {
            if (!exact(reply, 'groupId', 'status') || reply.groupId !== groupId) throw error(unavailable);
            return publicStatus(reply.status);
        }, receiver, timeout);
    }
    return { inspect, preflight, apply, rollback,
        status: groupId => readStatus('status', groupId),
        observeStatus: groupId => readStatus('observe-status', groupId, observeCommand, 6000) };
}

module.exports = { CONTROLLER_RELEASE, createPathController, planPathController };
