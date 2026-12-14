'use strict';

const { isDeepStrictEqual } = require('node:util');
const Node = require('../models/hyNodeModel');
const Link = require('../models/cascadeLinkModel');
const { ipv6ListenerLinkFilter } = require('../utils/cascadeTransport');
const { normalizeIpv6Input, parseGlobalIpv6Addrs, IPV6_ADDR_LIST_COMMAND } = require('../utils/netAddress');
const { invalidateNodesCache } = require('../utils/helpers');
const { validateRebuildMode } = require('./rebuildMode');
const { withNodeWrite, assertNodeEditAllowed } = require('./rebuildRelayRoleGuard');

const failures = {
    REBUILD_NODE_IPV6_DISABLED: [404, 'nodes.rebuildIpv6Unavailable'],
    REBUILD_NODE_IPV6_NOT_FOUND: [404, 'nodes.rebuildIpv6NotFound'],
    REBUILD_INVALID_IPV6: [400, 'nodes.rebuildIpv6Invalid'],
    REBUILD_NODE_IPV6_INVALID_REQUEST: [400, 'nodes.rebuildIpv6InvalidRequest'],
    REBUILD_NODE_IPV6_INELIGIBLE: [400, 'nodes.rebuildIpv6Ineligible'],
    REBUILD_NODE_IPV6_SSH_REQUIRED: [400, 'nodes.rebuildIpv6SshRequired'],
    REBUILD_NODE_IPV6_IN_USE: [409, 'nodes.rebuildIpv6InUse'],
    REBUILD_NODE_IPV6_STALE: [409, 'nodes.rebuildIpv6Stale'],
    REBUILD_NODE_IPV6_BUSY: [429, 'nodes.rebuildIpv6Busy'],
    REBUILD_NODE_IPV6_LINUX_REQUIRED: [422, 'nodes.rebuildIpv6LinuxRequired'],
    REBUILD_NODE_IPV6_DETECT_FAILED: [502, 'nodes.rebuildIpv6DetectFailed'],
};
const fail = code => Object.assign(new Error(code), { code });
const invalidRequest = () => fail('REBUILD_NODE_IPV6_INVALID_REQUEST');
const stale = () => fail('REBUILD_NODE_IPV6_STALE');
const probeFailed = () => fail('REBUILD_NODE_IPV6_DETECT_FAILED');
const primary = query => query.read('primary').readConcern('majority').maxTimeMS(5000);

function describeNodeIpv6Error(error, t = key => key) {
    const code = error?.code;
    if (!Object.hasOwn(failures, code)) return null;
    const [status, key] = failures[code];
    return { status, code, message: t(key) };
}

function validateTarget(id) {
    let enabled;
    try { enabled = validateRebuildMode(); } catch { /* Incompatible writer mode. */ }
    if (!enabled) throw fail('REBUILD_NODE_IPV6_DISABLED');
    if (typeof id !== 'string' || !/^[a-f0-9]{24}(?![\s\S])/i.test(id)) throw invalidRequest();
}

function assertSavedXray(node) {
    if (!node) throw fail('REBUILD_NODE_IPV6_NOT_FOUND');
    if (node.type !== 'xray' || !node.ip) throw fail('REBUILD_NODE_IPV6_INELIGIBLE');
}

function hasIpv6Edit(body) {
    return Object.hasOwn(body ?? {}, 'ipv6') || Object.hasOwn(body ?? {}, 'expectedIpv6');
}

function editValue(input) {
    if (typeof input !== 'string' || input.length > 64) throw fail('REBUILD_INVALID_IPV6');
    const { value, error } = normalizeIpv6Input(input);
    if (error) throw fail(error);
    return value;
}

// Applied state can outlive desired family, orientation and activation edits.
// A receipt predating family metadata cannot prove that a stored IPv6 is unused.
function listenerFilter(id, hadAddress) {
    const { active, ...desired } = ipv6ListenerLinkFilter(id);
    return { $or: [
        { active, ...desired },
        { active, dualStack: true, $or: [{ portalNode: id }, { bridgeNode: id }] },
        { 'rebuildApplied.listener': id, 'rebuildApplied.ipVersion': 6 },
        ...(hadAddress ? [
            { 'rebuildApplied.listener': id, 'rebuildApplied.ipVersion': { $exists: false } },
            { ...desired, rebuildApplied: { $exists: false } },
        ] : []),
    ] };
}

async function saveNodeIpv6(id, body, { requireExpected = false } = {}) {
    validateTarget(id);
    if (!Object.hasOwn(body ?? {}, 'ipv6') || Object.keys(body).some(key => !['ipv6', 'expectedIpv6'].includes(key))
        || (requireExpected && !Object.hasOwn(body, 'expectedIpv6'))) throw invalidRequest();
    const ipv6 = editValue(body.ipv6);
    const expected = Object.hasOwn(body, 'expectedIpv6') ? editValue(body.expectedIpv6) : undefined;
    const result = await withNodeWrite(id, async (options, node, verify) => {
        assertSavedXray(node);
        if (node.$errors?.ipv6) throw stale();
        const before = node.ipv6 ?? '';
        if (expected !== undefined && before !== expected) throw stale();
        if (ipv6 === before) return { ipv6: before, changed: false };
        if (await primary(Link.exists(listenerFilter(id, Boolean(before))))) throw fail('REBUILD_NODE_IPV6_IN_USE');
        await assertNodeEditAllowed(node, { ipv6 });
        await verify();
        const updated = await Node.findOneAndUpdate({ _id: id, type: 'xray',
            ipv6: node.ipv6 === undefined ? { $exists: false } : node.ipv6 }, { $set: { ipv6 } },
        { new: true, runValidators: true, ...options }).select('ipv6');
        if (!updated) throw stale();
        return { ipv6: updated.ipv6, changed: true };
    }, { select: 'type ip ipv6' });
    if (!result) throw fail('REBUILD_NODE_IPV6_NOT_FOUND');
    if (result.changed) await invalidateNodesCache();
    return { _id: id, ipv6: result.ipv6 };
}

const probeCommand = '[ "$(uname -s)" = Linux ] || exit 69; PATH=/usr/sbin:/usr/bin:/sbin:/bin ' + IPV6_ADDR_LIST_COMMAND;
const pending = new Set();
const readProbeNode = id => primary(Node.findById(id).select('type ip ssh sshHostKeySha256')).lean();

async function detectNodeIpv6(id, body = {}) {
    validateTarget(id);
    if (!body || typeof body !== 'object' || Array.isArray(body) || Object.keys(body).length) throw invalidRequest();
    const key = id.toLowerCase();
    if (pending.size >= 4 || pending.has(key)) throw fail('REBUILD_NODE_IPV6_BUSY');
    pending.add(key);
    let observer;
    try {
        const row = await readProbeNode(id);
        assertSavedXray(row);
        if (!row.ssh?.privateKey && !row.ssh?.password) throw fail('REBUILD_NODE_IPV6_SSH_REQUIRED');
        const port = row.ssh.port ?? 22, username = row.ssh.username ?? 'root';
        const pin = row.sshHostKeySha256 ?? row.ssh.hostKeySha256;
        if (row.ssh.hostKeySha256 != null && row.ssh.hostKeySha256 !== pin) throw probeFailed();
        const endpoint = { ip: row.ip, port, username };
        const NodeSSH = require('./nodeSSH');
        observer = new NodeSSH({ _id: row._id, ip: row.ip, ssh: { ...row.ssh, port, username } },
            pin == null ? undefined : { expectedEndpoint: endpoint, expectedHostKeySha256: pin });
        observer.usePool = false;
        const isCurrent = async () => isDeepStrictEqual(row, await readProbeNode(id));
        const exec = await observer.connectObserverOnce(isCurrent);
        const result = await exec(probeCommand);
        if (!await isCurrent()) throw stale();
        if (result.code === 69) throw fail('REBUILD_NODE_IPV6_LINUX_REQUIRED');
        if (result.code === 127) return { addresses: [], toolMissing: true };
        if (result.code !== 0) throw probeFailed();
        return { addresses: parseGlobalIpv6Addrs(result.stdout).slice(0, 16), toolMissing: false };
    } catch (error) {
        // Neither SSH output nor the transport's error is a public diagnostic.
        if (describeNodeIpv6Error(error)) throw error;
        throw probeFailed();
    } finally {
        try { observer?.disconnect(); } finally { pending.delete(key); }
    }
}

module.exports = { describeNodeIpv6Error, hasIpv6Edit, saveNodeIpv6, detectNodeIpv6 };
