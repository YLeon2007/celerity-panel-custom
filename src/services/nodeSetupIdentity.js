'use strict';

const { Client } = require('ssh2');
const { AsyncLocalStorage } = require('node:async_hooks');
const { createHash, createHmac, timingSafeEqual } = require('node:crypto');
const { isDeepStrictEqual } = require('node:util');
const { NodeSetupIdentityError, identityError } = require('./nodeSetupIdentityErrors');
const { normalizeRelayBinding } = require('./rebuildRelayAuthorization');
const { validateRebuildMode } = require('./rebuildMode');

const sources = new Set(['tofu', 'fingerprint']);
const fields = ['updatedAt', 'ip', 'type', 'active', 'cascadeRole', 'role', 'useCustomConfig',
    'ssh.port', 'ssh.username', 'ssh.privateKey', 'ssh.password',
    'machineId', 'sshHostKeySha256', 'ssh.machineId', 'ssh.hostKeySha256', 'setupIdentityTrustSource'];
const roleNames = new Set(['standalone', 'portal', 'bridge', 'relay']);
const connectionFields = fields.filter(key => key !== 'updatedAt');
const projection = Object.fromEntries(fields.map(key => [key, 1]));
const readOptions = { readPreference: 'primary', readConcern: { level: 'majority' }, timeoutMS: 5000, projection };
const field = (row, key) => key.startsWith('ssh.') ? row.ssh?.[key.slice(4)] : row[key];
const same = (a, b, keys) => keys.every(key => isDeepStrictEqual(field(a, key), field(b, key)));
const hex = (s, n) => typeof s === 'string' && s.length === n && /^[0-9a-f]+$/.test(s);
const fail = identityError;
const scope = new AsyncLocalStorage();
const sockets = new Map();

function identity(row) {
    const pairs = [[row.machineId, row.sshHostKeySha256], [row.ssh?.machineId, row.ssh?.hostKeySha256]]
        .filter(pair => pair.some(value => value !== undefined));
    if (!pairs.length) return { status: row.setupIdentityTrustSource === undefined ? 'unbound' : 'review' };
    const [machineId, pin] = pairs[0];
    if (!hex(machineId, 32) || !hex(pin, 64) || pairs.some(([m, k]) => m !== machineId || k !== pin)) {
        return { status: 'review' };
    }
    return { status: 'pinned', machineId, pin,
        ...(sources.has(row.setupIdentityTrustSource) && { trustSource: row.setupIdentityTrustSource }) };
}

function endpoint(row) {
    const host = row.ip, port = row.ssh?.port ?? 22, username = row.ssh?.username ?? 'root';
    if (row.ssh != null && Object.getPrototypeOf(row.ssh) !== Object.prototype) {
        throw fail('REVIEW');
    }
    normalizeRelayBinding({ nodeId: String(row._id), host, port, username,
        machineId: '0'.repeat(32), sshHostKeySha256: '0'.repeat(64) }, () => fail('REVIEW'));
    if ((row.ssh?.port === null) || (row.ssh?.username === null)) throw fail('REVIEW');
    return { host, port, username };
}

function credentials(row) {
    const { privateKey, password } = row.ssh ?? {};
    if ([privateKey, password].some(value => value != null && typeof value !== 'string') || (!privateKey && !password)) {
        throw fail('CREDENTIALS');
    }
    return { privateKey, password };
}

function matchCaller(node, row) {
    const keys = ['ip', 'type', 'cascadeRole', 'active', 'useCustomConfig', 'ssh.port', 'ssh.username', 'ssh.privateKey', 'ssh.password'];
    const defaults = { type: 'hysteria', cascadeRole: 'standalone', active: true, useCustomConfig: false,
        'ssh.port': 22, 'ssh.username': 'root', 'ssh.privateKey': '', 'ssh.password': '' };
    return keys.every(key => isDeepStrictEqual(field(node, key) ?? defaults[key], field(row, key) ?? defaults[key]));
}

function sameSetupTimestamp(a, b, pinnedWithoutTag) {
    return same(a, b, ['updatedAt']) || (pinnedWithoutTag && [a.updatedAt, b.updatedAt].every(
        value => value instanceof Date && Number.isFinite(value.getTime())));
}

function sameCallerConnection(node, row) {
    // A hydrated card can carry schema defaults that were absent on disk,
    // or omit a private field. Require a complete preimage for timestamp drift.
    return connectionFields.every(key => {
        if (typeof node.isSelected !== 'function') return same(node, row, [key]);
        if (!node.isSelected(key)) return false;
        const value = node.$isDefault(key) ? undefined : node.get(key, null, { getters: false });
        return isDeepStrictEqual(value, field(row, key));
    });
}

function cardsFor(nodeId) {
    if (!hex(nodeId, 24)) throw fail('INVALID');
    const Node = require('../models/hyNodeModel');
    try { return { cards: Node.db.collection(Node.collection.name), _id: new Node.base.Types.ObjectId(nodeId) }; }
    catch { throw fail('UNAVAILABLE'); }
}

async function readCard({ cards, _id }) {
    let row;
    try { row = await cards.findOne({ _id }, readOptions); }
    catch { throw fail('UNAVAILABLE'); }
    if (!row) throw fail('NOT_FOUND');
    return row;
}

function forgetOnClose(nodeId, client, getPin, invalidate) {
    const active = sockets.get(nodeId) ?? new Map();
    sockets.set(nodeId, active);
    active.set(client, { getPin, invalidate });
    client.once('close', () => {
        active.delete(client);
        if (!active.size) sockets.delete(nodeId);
    });
}

function invalidateSetupConnections(nodeId, oldPin) {
    for (const { getPin, invalidate } of sockets.get(String(nodeId))?.values() ?? []) {
        if (getPin() === undefined || getPin() === oldPin) invalidate();
    }
}

// No pool or retry for Setup. Retain the very first observed key for this
// client even during rekey; never use the hostVerifier as a mutable approval.
async function dial(row, expectedPin, { allowUnpinned = false } = {}) {
    const target = endpoint(row);
    const { privateKey, password } = credentials(row);
    const cryptoService = require('./cryptoService');
    const client = new Client();
    let digest = expectedPin && Buffer.from(expectedPin, 'hex');
    let keyMismatch = false, handshake = false, authSent = false, live = true;
    const refused = () => fail(keyMismatch ? 'KEY_MISMATCH' : 'UNAVAILABLE');
    try {
        await new Promise((resolve, reject) => {
            client.on('handshake', () => { handshake = true; });
            client.on('error', () => { live = false; reject(refused()); });
            for (const event of ['end', 'close']) client.once(event, () => { live = false; reject(refused()); });
            client.once('ready', () => live && handshake && authSent && (allowUnpinned || digest) ? resolve() : reject(refused()));
            forgetOnClose(String(row._id), client, () => digest?.toString('hex'), () => {
                live = false;
                client.destroy();
            });
            client.connect({ ...target, readyTimeout: 30_000,
                ...(!allowUnpinned && { hostVerifier(key) {
                    if (!live || !Buffer.isBuffer(key) || !key.length) return false;
                    const observed = createHash('sha256').update(key).digest();
                    digest ??= observed;
                    if (!timingSafeEqual(digest, observed)) keyMismatch = true;
                    return !keyMismatch;
                } }),
                authHandler() {
                    if (!live || !handshake || authSent || (!allowUnpinned && !digest)) return false;
                    try {
                        authSent = true;
                        const { username } = target;
                        return privateKey ? { type: 'publickey', username, key: cryptoService.decryptPrivateKey(privateKey) }
                            : { type: 'password', username, password: cryptoService.decryptSafe(password) };
                    } catch { return false; }
                },
            });
        });
        return { client, connectedPin: digest?.toString('hex'), verifyConnection() { if (!live || keyMismatch) throw refused(); } };
    } catch {
        client.destroy();
        throw refused();
    }
}

// This observation is fixed, bounded and has no stdin. A missing exit status,
// signal, malformed value, stderr, late response or broken channel is not proof.
function readMachine(client) {
    return new Promise((resolve, reject) => {
        const out = Buffer.alloc(33);
        let stream, size = 0, done = false, closed = false, stderrEnded = false;
        const timer = setTimeout(() => finish(undefined), 5000);
        function finish(machineId) {
            if (done) return;
            done = true;
            clearTimeout(timer);
            client.off('close', failed);
            if (machineId === undefined) {
                stream?.destroy();
                reject(fail('MACHINE_UNAVAILABLE'));
            } else resolve(machineId);
        }
        const failed = () => finish(undefined);
        function complete() {
            if (done || !closed || !stderrEnded) return;
            const machineId = out.toString('latin1', 0, size === 33 && out[32] === 10 ? 32 : size);
            finish(hex(machineId, 32) ? machineId : undefined);
        }
        client.once('close', failed);
        try {
            client.exec('/usr/bin/head -c 34 /etc/machine-id', (error, channel) => {
                if (done) { channel?.destroy(); return; }
                if (error || !channel) return failed();
                stream = channel;
                stream.on('error', failed).on('data', chunk => {
                    if (done) return;
                    if (!Buffer.isBuffer(chunk) || size + chunk.length > out.length) return failed();
                    chunk.copy(out, size);
                    size += chunk.length;
                });
                stream.stderr.on('error', failed).on('data', failed).once('end', () => { stderrEnded = true; complete(); });
                stream.once('close', (status, signal) => {
                    if (status !== 0 || signal) return failed();
                    closed = true;
                    complete();
                });
                stream.end();
            });
        } catch { failed(); }
    });
}

function validTarget(row) {
    if (!['xray', 'hysteria'].includes(row.type ?? 'hysteria')
        || !roleNames.has(row.cascadeRole ?? 'standalone') || (row.role != null && row.role !== row.cascadeRole)
        || (row.active != null && typeof row.active !== 'boolean')
        || (row.useCustomConfig != null && typeof row.useCustomConfig !== 'boolean')) throw fail('REVIEW');
    return endpoint(row);
}

const fingerprint = pin => `SHA256:${Buffer.from(pin, 'hex').toString('base64').slice(0, -1)}`;
const publicIdentity = binding => ({ status: binding.status,
    ...(binding.pin && { pinnedFingerprint: fingerprint(binding.pin) }),
    ...(binding.trustSource && { trustSource: binding.trustSource }) });

function tagFor(row) {
    // Bind the version and SSH credential preimage without returning it or
    // exposing a password-guessing oracle for legacy plaintext credentials.
    const { SESSION_SECRET } = require('../../config');
    return `"${createHmac('sha256', SESSION_SECRET)
        .update(JSON.stringify(['node-setup-v1', String(row._id), fields.map(key => [key, field(row, key) !== undefined, field(row, key)])]))
        .digest('hex')}"`;
}

async function readSetupIdentity(nodeId) {
    const row = await readCard(cardsFor(nodeId));
    return { ...publicIdentity(identity(row)), endpoint: validTarget(row), cardTag: tagFor(row) };
}

function parseSetupApproval(body, tag, isJson) {
    if (tag !== undefined && (typeof tag !== 'string' || !/^"[a-f0-9]{64}"(?![\s\S])/.test(tag))) throw fail('INVALID');
    if (body === undefined) return { tag };
    if (!body || Object.getPrototypeOf(body) !== Object.prototype) throw fail('INVALID');
    const keys = Object.keys(body);
    if (!keys.length) return { tag };
    if (!isJson || keys.length !== 1 || keys[0] !== 'identity') throw fail('INVALID');
    const { identity: choice } = body;
    if (!choice || Object.getPrototypeOf(choice) !== Object.prototype || Object.keys(choice).length !== 1) throw fail('INVALID');
    if (choice.trustOnFirstUse === true) return { tag, approval: { trustSource: 'tofu' } };
    const value = choice.fingerprint;
    if (typeof value !== 'string' || !/^SHA256:[A-Za-z0-9+/]{43}(?![\s\S])/.test(value)) throw fail('INVALID');
    const pin = Buffer.from(value.slice(7), 'base64').toString('hex');
    if (!hex(pin, 64) || fingerprint(pin) !== value) throw fail('INVALID');
    return { tag, approval: { trustSource: 'fingerprint', pin } };
}

function exactField(row, key) {
    const value = field(row, key);
    return value === undefined ? { $eq: [{ $type: `$${key}` }, 'missing'] }
        : { $eq: [`$${key}`, { $literal: value }] };
}

async function enrollIdentity(held, pin, machineId) {
    const { initial, store: { cards, _id }, fence, enroll } = held;
    const updatedAt = new Date(Math.max(Date.now(), initial.updatedAt.getTime() + 1));
    if (!hex(pin, 64) || !Number.isFinite(updatedAt.getTime())) throw fail('REVIEW');
    const next = { machineId, sshHostKeySha256: pin, setupIdentityTrustSource: enroll.trustSource, updatedAt };
    const predicate = { _id, $expr: { $and: fields.map(key => exactField(initial, key)) } };
    await verifyFence(held);
    if (!held.active) throw fail('STALE');
    const confirmDatabase = await fence.beforeDatabaseMutation?.();
    let uncertain = true;
    try {
        // _id bounds this non-retryable operation to one row. Keep the
        // original exclusion if the write or its readback is unconfirmed.
        const ack = await cards.updateMany(predicate, { $set: next }, {
            collation: { locale: 'simple' }, writeConcern: { w: 'majority' }, timeoutMS: 5000,
        });
        if (ack?.acknowledged === true && ack.matchedCount === 0 && ack.modifiedCount === 0) {
            await confirmDatabase?.();
            uncertain = false;
            throw fail('STALE');
        }
        if (ack?.acknowledged !== true || ack.matchedCount !== 1 || ack.modifiedCount !== 1) throw fail('OUTCOME_UNKNOWN');
        const expected = { ...initial, ...next };
        const current = await readCard(held.store);
        if (!same(expected, current, fields)) throw fail('OUTCOME_UNKNOWN');
        await verifyFence(held);
        if (!held.active) throw fail('OUTCOME_UNKNOWN');
        held.initial = current;
        held.binding = identity(current);
        // The authorized session uses the enrolled key; any legacy direct
        // maintenance borrow opened before that decision is no longer valid.
        require('./nodeSSH').invalidateIdentityConnections(String(_id), undefined);
        await confirmDatabase?.();
    } catch (error) {
        if (!uncertain) throw error;
        fence.retain?.();
        // The row might already be pinned. Never keep an old unpinned borrow
        // usable just because the enrollment did not return an ACK.
        try { require('./nodeSSH').invalidateIdentityConnections(String(_id), undefined); } catch { /* retain original uncertainty */ }
        throw fail('OUTCOME_UNKNOWN');
    }
}

async function setupAliasIds(row, binding) {
    const Node = require('../models/hyNodeModel');
    try {
        // Cascade can use a Hysteria card for a BRIDGE running Xray. Do not
        // separate physical aliases by configured protocol, SSH port or role.
        const aliases = await Node.distinct('_id', { $or: [
            { ip: row.ip },
            ...(binding.machineId ? ['machineId', 'ssh.machineId'].map(key => ({ [key]: new RegExp(`^${binding.machineId}$`, 'i') })) : []),
            ...(binding.pin ? ['sshHostKeySha256', 'ssh.hostKeySha256'].map(key => ({ [key]: new RegExp(`^${binding.pin}$`, 'i') })) : []),
        ] }).read('primary').readConcern('majority').maxTimeMS(5000);
        if (!Array.isArray(aliases) || aliases.length > 128) throw fail('UNAVAILABLE');
        const ids = [...new Set([row._id, ...aliases].map(String))].sort();
        if (!ids.every(id => hex(id, 24))) throw fail('UNAVAILABLE');
        return ids;
    } catch { throw fail('UNAVAILABLE'); }
}

async function assertSetupUnlinked(ids, rebuild) {
    const Link = require('../models/cascadeLinkModel');
    const { cascadeDependencies } = require('./rebuildPortalIdentityReferences');
    let link;
    try {
        link = await Link.collection.findOne(cascadeDependencies(ids, rebuild), {
            ...readOptions, projection: { _id: 1, name: 1 },
        });
    } catch { throw fail('UNAVAILABLE'); }
    // Report only the witness that refused Setup. Never look up a label in a
    // separate read or make a missing label evidence that Setup is safe.
    if (link !== null) throw fail(rebuild ? 'LINKED' : 'CLASSIC_LINKED', link);
}

async function verifyFence(held) {
    try {
        if (validateRebuildMode() !== held.rebuild || (held.fence && await held.fence.verify() === false)) {
            throw fail('FENCE_LOST');
        }
    } catch { throw fail('FENCE_LOST'); }
}

function checkScope(held) {
    if (held.failure) throw held.failure;
    if (!held.active || scope.getStore() !== held) throw fail('STALE');
}

async function checkedEffect(held, work = () => {}) {
    try {
        checkScope(held);
        const current = await readCard(held.store);
        if (!same(held.initial, current, connectionFields)) throw fail('STALE');
        await verifyFence(held);
        checkScope(held);
        held.connection?.verifyConnection();
    } catch (error) {
        held.failure ??= error;
        throw held.failure;
    }
    return work();
}

async function verifySetupIdentity(node) {
    const held = scope.getStore();
    if (held?.node !== node) throw fail('STALE');
    await checkedEffect(held);
}

function guardConnection(held, { client }) {
    // Pinned ssh2 1.17.0 adapter. Use stock channel registration and packet
    // senders, without changing the client, algorithms or packet machinery.
    // Client.exec hides the CHANNEL_OPEN -> EXEC boundary; Writable and SFTP
    // queues can resume sends on WINDOW_ADJUST without calling the application.
    const protocol = client._protocol;
    const channels = client._chanMgr;
    const unavailable = () => (held.failure ??= fail('UNAVAILABLE'));
    if (require('ssh2/package.json').version !== '1.17.0'
        || !protocol || !Object.hasOwn(protocol, '_kexinit') || !Object.hasOwn(protocol, '_queue')
        || !['session', 'exec', 'channelData'].every(name => typeof protocol[name] === 'function')
        || !['add', 'remove'].every(name => typeof channels?.[name] === 'function')) throw unavailable();
    const { MAX_WINDOW, PACKET_SIZE } = require('ssh2/lib/Channel.js');
    const { stdinBuffer } = require('./sshExecStdin');
    const delay = require('node:timers/promises').setTimeout;
    const enter = AsyncLocalStorage.snapshot();
    const blocked = Symbol('pending SSH credit or rekey');
    const transportReady = () => protocol._kexinit === undefined && protocol._queue === undefined;
    const channelWindow = channel => {
        const { outgoing } = channel;
        if (outgoing?.state !== 'open' || !Number.isSafeInteger(outgoing.window) || outgoing.window < 0
            || !Number.isSafeInteger(outgoing.packetSize) || outgoing.packetSize < 1) throw unavailable();
        return outgoing.window;
    };

    // Wait outside ssh2, then refresh admission and send synchronously. In
    // particular do not enqueue application packets for ssh2's rekey drain.
    // An already admitted packet can still be buffered by TCP or run remotely.
    async function dispatch(ready, work, canDispatch = () => true) {
        const deadline = performance.now() + 5000;
        while (canDispatch()) {
            const result = await enter(() => checkedEffect(held, () => {
                if (!canDispatch()) return;
                if (performance.now() >= deadline) throw unavailable();
                if (!transportReady() || !ready()) return blocked;
                return work();
            }));
            if (result !== blocked) return result;
            await delay(20);
        }
    }

    const guardSftp = sftp => {
        const room = () => {
            if (sftp._version !== 3 || !Array.isArray(sftp._buffer) || sftp._buffer.length) throw unavailable();
            return channelWindow(sftp);
        };
        const request = (name, bytes, ...args) => {
            void dispatch(() => room() >= bytes, () => sftp[name](...args)).catch(args.at(-1));
        };
        return Object.freeze({
            // SFTP v3 frame sizes including length/id and mode-only ATTRS.
            lstat: (path, cb) => request('lstat', 13 + Buffer.byteLength(path), path, cb),
            chmod: (path, mode, cb) => request('chmod', 21 + Buffer.byteLength(path), path, mode, cb),
            open: (path, mode, cb) => request('open', 25 + Buffer.byteLength(path), path, 'w', { mode }, cb),
            fchmod: (handle, mode, cb) => request('fchmod', 21 + handle.length, handle, mode, cb),
            close: (handle, cb) => request('close', 13 + handle.length, handle, cb),
            dispose: () => sftp.end(), // CHANNEL_CLOSE only; no deferred WRITE or file-handle CLOSE
            writeChunk(handle, bytes, offset, cb) {
                // Stay below the negotiated size to rule out ssh2's recursive
                // WRITE on ACK, and fit the whole request into the live window.
                const overhead = 25 + handle.length;
                let length;
                void dispatch(() => {
                    if (!Number.isSafeInteger(sftp._maxWriteLen) || sftp._maxWriteLen < 1) throw unavailable();
                    length = Math.min(32 * 1024, sftp._maxWriteLen, room() - overhead, bytes.length - offset);
                    return length > 0;
                }, () => sftp.write(handle, bytes, offset, length, offset, (error, next) => {
                    if (!error && next !== offset + length) return cb(unavailable());
                    cb(error, next);
                })).catch(cb);
            },
        });
    };
    return Object.freeze({
        async sendStdin(channel, input, canDispatch, onComplete) {
            const bytes = stdinBuffer(input);
            for (let offset = 0; offset < bytes.length && canDispatch();) {
                await dispatch(() => channelWindow(channel) > 0, () => {
                    const length = Math.min(bytes.length - offset, channel.outgoing.window, channel.outgoing.packetSize, PACKET_SIZE);
                    protocol.channelData(channel.outgoing.id, bytes.subarray(offset, offset + length));
                    channel.outgoing.window -= length;
                    offset += length;
                }, canDispatch);
            }
            await dispatch(() => { channelWindow(channel); return true; }, () => {
                channel.eof();
                onComplete();
            }, canDispatch);
        },
        exec(command, callback, canDispatch = () => true) {
            checkScope(held);
            // As in ssh2 openChannel('session'), the stock confirmation
            // handler replaces this callback with the real Channel instance.
            const opened = (err, channel) => {
                if (err) return callback(err);
                const close = () => {
                    // Close only: destroy() calls end(), which can send EOF.
                    try { channel.close(); } catch { client.destroy(); }
                };
                if (!canDispatch()) return close();
                void dispatch(() => { channelWindow(channel); return true; }, () => {
                    const replied = failed => {
                        if (failed) { close(); return callback(fail('UNAVAILABLE')); }
                        channel.subtype = 'exec';
                        callback(null, channel);
                    };
                    channel._callbacks.push(replied);
                    try { protocol.exec(channel.outgoing.id, command, true); }
                    catch (error) {
                        channel._callbacks.pop();
                        throw error;
                    }
                }, canDispatch).then(() => { if (!canDispatch()) close(); }, error => {
                    close();
                    callback(error);
                });
            };
            opened.type = 'session';
            void dispatch(() => true, () => {
                const id = channels.add(opened);
                if (id === -1) throw unavailable();
                try { protocol.session(id, MAX_WINDOW, PACKET_SIZE); }
                catch (error) { channels.remove(id); throw error; }
            }, canDispatch).catch(callback);
        },
        sftp(callback) {
            checkScope(held);
            // INIT/SUBSYSTEM can only establish a channel; the handle and
            // every file-affecting request remain behind guardSftp.
            void dispatch(() => true, () => client.sftp((error, sftp) => {
                if (error) return callback(error);
                sftp.on('error', () => { unavailable(); client.destroy(); });
                callback(null, guardSftp(sftp));
            })).catch(callback);
        },
    });
}

async function withSetupIdentity(node, work, request) {
    const prior = scope.getStore();
    if (prior) {
        if (prior.node !== node || request) throw fail('STALE');
        checkScope(prior);
        return work();
    }
    const store = cardsFor(String(node._id));
    const initial = await readCard(store);
    const binding = identity(initial);
    const pinnedWithoutTag = binding.status === 'pinned' && request?.tag === undefined && !request?.approval;
    if (!matchCaller(node, initial) || (node.updatedAt && !same(node, initial, ['updatedAt']) &&
        !(sameSetupTimestamp(node, initial, pinnedWithoutTag) && sameCallerConnection(node, initial)))) throw fail('STALE');
    validTarget(initial);
    if (binding.status === 'review') throw fail('REVIEW');
    if (request?.tag !== undefined && request.tag !== tagFor(initial)) throw fail('STALE');
    let enroll;
    if (!binding.pin) {
        if (!request?.approval) throw fail('APPROVAL_REQUIRED');
        if (!request.tag) throw fail('STALE');
        if (!(initial.updatedAt instanceof Date) || !Number.isFinite(initial.updatedAt.getTime())) throw fail('REVIEW');
        enroll = request.approval;
    } else if (request?.approval) {
        // A first-trust action never authorizes replacement or an implicit rerun.
        throw fail('STALE');
    }
    credentials(initial);
    const rebuild = validateRebuildMode();
    const { nodeSetupIdentityFence, borrowPinnedSetupWriter, withClassicSetupWriter } = require('./rebuildRelayRoleGuard');
    const expectedBinding = binding.pin ? binding : { pin: enroll?.pin };
    const run = async (fence, aliasIds) => {
        const held = { node, store, initial, binding, active: true, enroll, fence, rebuild, request, aliasIds, pinnedWithoutTag };
        try {
            await verifyFence(held);
            const freshAliases = await setupAliasIds(initial, expectedBinding);
            await assertSetupUnlinked(freshAliases, rebuild);
            if (aliasIds && freshAliases.some(id => !aliasIds.includes(id))) throw fail('STALE');
            return await scope.run(held, async () => {
                const result = await work();
                checkScope(held);
                return result;
            });
        } finally {
            held.active = false;
            held.connection?.client.end();
        }
    };
    if (rebuild) {
        const fence = nodeSetupIdentityFence(node) ?? (!enroll ? borrowPinnedSetupWriter(node) : undefined);
        if (!fence) throw fail(enroll ? 'LOCK_REQUIRED' : 'FENCE_LOST');
        return run(fence);
    }
    // The early read may explain a refusal; only the re-read inside the
    // existing shared Classic writer can authorize SSH or the empty-pair CAS.
    const aliasIds = await setupAliasIds(initial, expectedBinding);
    await assertSetupUnlinked(aliasIds, false);
    return withClassicSetupWriter(node, aliasIds, run);
}

async function openSetupSSH(held, onIdentityStage, readOnly = false) {
    const current = await readCard(held.store);
    if (!same(held.initial, current, connectionFields) ||
        !sameSetupTimestamp(held.initial, current, held.pinnedWithoutTag)) throw fail('STALE');
    await verifyFence(held);
    checkScope(held);
    const conn = await dial(current, held.binding.pin ?? held.enroll?.pin);
    try {
        checkScope(held);
        onIdentityStage?.();
        const machineId = await readMachine(conn.client);
        checkScope(held);
        conn.verifyConnection();
        if (!held.enroll && machineId !== held.binding.machineId) throw fail('MACHINE_MISMATCH');
        const attestedAliases = await setupAliasIds(current, { machineId, pin: conn.connectedPin });
        await assertSetupUnlinked(attestedAliases, held.rebuild);
        if (held.aliasIds && attestedAliases.some(id => !held.aliasIds.includes(id))) throw fail('STALE');
        if (held.enroll) {
            await enrollIdentity(held, conn.connectedPin, machineId);
        } else {
            const after = await readCard(held.store);
            if (!same(current, after, connectionFields) || !sameSetupTimestamp(current, after, held.pinnedWithoutTag)) throw fail('STALE');
            await verifyFence(held);
        }
        if (!readOnly) await held.fence.beforeSetupEffects?.();
        checkScope(held);
        conn.verifyConnection();
        held.connection = conn;
        held.attestedAliases = Object.freeze(attestedAliases);
        held.request?.onVerified?.(publicIdentity(held.binding));
        return guardConnection(held, conn);
    } catch (error) {
        conn.client.destroy();
        throw error;
    }
}

function protectedSetupAdmission(node) {
    const held = scope.getStore();
    if (held?.node !== node) throw fail('STALE');
    checkScope(held);
    const admitted = () => held.rebuild && require('./rebuildMode').isRebuildEnabled()
        && require('./rebuildRelayRoleGuard').nodeSetupIdentityFence(node) === held.fence
        && typeof held.fence.retain === 'function' && typeof held.fence.assertHeld === 'function';
    const refusal = held.enroll ? 'Защищённый Setup требует заранее закреплённую SSH-идентичность.'
        : !admitted() ? 'Защищённый Setup требует действующий допуск Rebuild для этой ноды.' : null;
    const assertRosterAdmission = () => {
        checkScope(held);
        if (refusal || !admitted() || !held.attestedAliases
            || !require('./protectedMainMode').isProtectedMain(node)) throw fail('STALE');
        held.fence.assertHeld();
    };
    const verifyRoster = async () => {
        assertRosterAdmission();
        await checkedEffect(held);
        assertRosterAdmission();
    };
    return {
        refusal,
        verifyRoster,
        retain() { if (held.rebuild) held.fence.retain(); },
        async beginEffects() {
            if (!held.effectsDeferred) throw fail('STALE');
            await verifyRoster();
            await held.fence.beforeSetupEffects?.();
            assertRosterAdmission();
            held.effectsDeferred = false;
        },
    };
}

async function connectSetupSSH(node, onIdentityStage, readOnly = false) {
    const held = scope.getStore();
    if (held?.node !== node) throw fail('STALE');
    checkScope(held);
    if (readOnly) {
        if (held.open || protectedSetupAdmission(node).refusal) throw fail('STALE');
        held.effectsDeferred = true;
    } else if (held.effectsDeferred) {
        throw fail('STALE');
    }
    return held.open ??= openSetupSSH(held, onIdentityStage, readOnly).catch(error => {
        held.failure ??= error;
        throw held.failure;
    });
}

async function beginSetupMainWrite(node) {
    const { isMainDriftEnabled, beginMainWrite } = require('./mainDrift');
    if (!isMainDriftEnabled()) return null;
    const held = scope.getStore();
    if (held?.node !== node || !held.attestedAliases) throw fail('STALE');
    checkScope(held);
    // Rebuild Setup already owns Apply plus its card lock. The same Apply
    // singleton fences other full-profile panel writers even on alias cards;
    // Classic's existing Setup owner instead checks its exact per-card roster.
    // A host-side init can affect MAIN regardless of the initiating protocol.
    await verifyFence(held);
    checkScope(held);
    return beginMainWrite(held.attestedAliases, { source: 'setup' });
}

// Maintenance keeps the legacy policy for a blank card. For a pinned card it
// also verifies host and machine, without making maintenance an enrollment path.
async function connectMaintenanceSSH(node, { requirePin = false } = {}) {
    const store = cardsFor(String(node._id));
    const row = await readCard(store);
    if (!matchCaller(node, row)) throw fail('STALE');
    const binding = identity(row);
    if (requirePin) {
        const expected = identity(node);
        if (binding.status !== 'pinned' || expected.status !== 'pinned' ||
            binding.pin !== expected.pin || binding.machineId !== expected.machineId) throw fail('STALE');
    }
    if (binding.status === 'review' || (binding.status === 'unbound' && identity(node).status !== 'unbound')) throw fail('REVIEW');
    const conn = await dial(row, binding.pin, { allowUnpinned: binding.status === 'unbound' });
    try {
        if (binding.pin && await readMachine(conn.client) !== binding.machineId) throw fail('MACHINE_MISMATCH');
        if (!same(row, await readCard(store), connectionFields)) throw fail('STALE');
        conn.verifyConnection();
        return conn.client;
    } catch (error) {
        conn.client.destroy();
        throw error;
    }
}

module.exports = { withSetupIdentity, connectSetupSSH, beginSetupMainWrite, connectMaintenanceSSH, invalidateSetupConnections,
    verifySetupIdentity, readSetupIdentity, parseSetupApproval, NodeSetupIdentityError, protectedSetupAdmission };
