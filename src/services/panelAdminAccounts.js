'use strict';

const { assertNoPanelRollback, pruneRevokedSessions, PanelRollbackRunningError } = require('./panelSessionRollback');

const ID = /^[a-f0-9]{24}$/;
const READ_TIMEOUT_MS = 5000;
const primary = query => query.read('primary').readConcern('majority').setOptions({ timeoutMS: READ_TIMEOUT_MS });
const validId = value => typeof value === 'string' && value.length === 24 && ID.test(value);
const hexId = value => typeof value?.toHexString === 'function' ? value.toHexString() : undefined;
const idOf = row => hexId(row?._id);
const writeOptions = { writeConcern: { w: 'majority' }, timeoutMS: READ_TIMEOUT_MS };
const credentialFields = '_id username passwordHash authVersion';
const versionOf = row => Object.hasOwn(row, 'authVersion') ? row.authVersion : 0;
const validVersion = value => Number.isSafeInteger(value) && value >= 0;
const validUsername = value => typeof value === 'string' && value.length >= 3 && value.length <= 128
    && !/[\u0000-\u001f\u007f]/u.test(value);
const panelHref = /^\/panel\/[a-z0-9-]+(?:\/[a-z0-9-]+)*(?:\?tab=[a-zA-Z0-9-]+)?(?:#[a-zA-Z0-9-]+)?(?![\s\S])/;

class AdminAccountError extends Error {
    constructor(status, code, blocker) {
        super(code);
        this.status = status;
        this.code = code;
        this.blocker = blocker;
    }
}

const sessionRequired = () => new AdminAccountError(401, 'sessionRequired');
const unavailable = () => new AdminAccountError(503, 'unavailable');

function createAdminAccounts({
    Admin = require('../models/adminModel'),
    sessions = require('./panelAdminSessions'),
    admission = require('./panelAdminAdmission'),
    bcrypt = require('bcryptjs'),
    totp = require('./totpService'),
    logger = require('../utils/logger'),
} = {}) {
    async function readActor(session) {
        if (session?.authenticated !== true || !validId(session.adminId)
            || !Number.isSafeInteger(session.authVersion) || session.authVersion < 0) throw sessionRequired();
        const actor = await sessions.readAdmin(session);
        if (!actor || idOf(actor) !== session.adminId || versionOf(actor) !== session.authVersion) throw sessionRequired();
        return actor;
    }

    async function list(session) {
        const actorId = idOf(await readActor(session));
        const rows = await primary(Admin.find({}, { _id: 1, username: 1, 'twoFactor.enabled': 1 }))
            .sort({ username: 1, _id: 1 }).lean();
        if (!rows.some(row => idOf(row) === actorId)) throw sessionRequired();
        return rows.map(row => {
            const _id = idOf(row);
            if (!validId(_id) || typeof row.username !== 'string') throw unavailable();
            return { _id, username: row.username, self: _id === actorId, twoFactorEnabled: row.twoFactor?.enabled === true };
        });
    }

    async function verifyActor(actor, body) {
        if (typeof actor.passwordHash !== 'string' || !actor.passwordHash) throw unavailable();
        if (typeof body.currentPassword !== 'string' || !body.currentPassword
            || !await bcrypt.compare(body.currentPassword, actor.passwordHash)) {
            throw new AdminAccountError(401, 'invalidPassword');
        }
        const enabled = actor.twoFactor?.enabled;
        if (enabled !== undefined && typeof enabled !== 'boolean') throw unavailable();
        if (enabled) {
            if (typeof actor.twoFactor.secretEncrypted !== 'string' || !actor.twoFactor.secretEncrypted) throw unavailable();
            const token = typeof body.totpToken === 'string' ? body.totpToken.replace(/\s+/g, '') : '';
            if (!/^\d{6}$/.test(token)
                || !await totp.verifyToken({ secret: totp.decryptSecret(actor.twoFactor.secretEncrypted), token })) {
                throw new AdminAccountError(401, 'invalidTotp');
            }
        }
    }

    function newPassword(body) {
        if (typeof body.newPassword !== 'string' || body.newPassword.length < 6
            || Buffer.byteLength(body.newPassword, 'utf8') > 72) throw new AdminAccountError(400, 'invalidNewPassword');
        if (body.confirmPassword !== body.newPassword) throw new AdminAccountError(400, 'passwordMismatch');
        return body.newPassword;
    }

    async function readTarget(id) {
        return primary(Admin.findById(id).select(credentialFields)).lean();
    }

    // Never repeat a write when delivery or acknowledgement is uncertain.
    // The exact attempted ID and value, not a matching username/version alone,
    // prove create/reset; only exact absence proves an attempted deletion.
    async function writeOnce({ action, id, write, acknowledged, confirmed, unknown }) {
        let result;
        try { result = await write(); }
        catch (error) {
            if (action === 'create' && error?.code === 11000 && error.keyPattern?.username === 1) {
                throw new AdminAccountError(409, 'duplicate');
            }
        }
        if (acknowledged(result)) return;
        if (result?.acknowledged === true && (result.matchedCount === 0 || result.deletedCount === 0)) {
            throw new AdminAccountError(409, 'targetChanged');
        }
        try {
            if (confirmed(await readTarget(id))) return;
        } catch { /* No reliable storage acknowledgement. */ }
        unknown?.();
        throw new AdminAccountError(503, 'outcomeUnknown');
    }

    async function assertNoBlocker(target, deleting) {
        const blocker = await admission.readRevocationBlocker(target, { deleting });
        if (blocker === null) return;
        const { operation, href } = blocker || {};
        if (typeof operation !== 'string' || !/^[a-z0-9-]{1,64}(?![\s\S])/.test(operation)
            || typeof href !== 'string' || !panelHref.test(href)) throw unavailable();
        throw new AdminAccountError(409, 'busy', { operation, href });
    }

    function mutate(action, session, id, body, store) {
        return admission.withAdminBoundary(async () => {
            const actorId = validId(session?.adminId) ? session.adminId : '-';
            // Preallocate the insert ID before dispatch so even a lost ACK has one exact readback key.
            const inserting = action === 'create';
            const targetId = inserting ? new Admin.base.Types.ObjectId().toHexString() : id;
            const audit = outcome => `[Panel] Admin accounts ${action} actor=${actorId} target=${validId(targetId) ? targetId : '-'} outcome=${outcome}`;
            try {
                const actor = await readActor(session);
                await verifyActor(actor, body);
                if (!validId(targetId)) throw new AdminAccountError(400, 'invalidTarget');
                if (!inserting && actorId === targetId) throw new AdminAccountError(409, 'ownAccount');
                const count = await primary(Admin.countDocuments());
                if (!Number.isSafeInteger(count) || count < 1) throw unavailable();

                if (inserting) {
                    const username = typeof body.username === 'string' ? body.username.toLowerCase().trim() : '';
                    if (!validUsername(username)) throw new AdminAccountError(400, 'invalidUsername');
                    const password = newPassword(body);
                    if (await primary(Admin.exists({ username }))) throw new AdminAccountError(409, 'duplicate');
                    const passwordHash = await bcrypt.hash(password, 12);
                    await writeOnce({ action, id: targetId,
                        write: () => Admin.insertMany([{
                            _id: targetId, username, passwordHash, authVersion: 0,
                            twoFactor: { enabled: false, secretEncrypted: null, enabledAt: null },
                        }], { ...writeOptions, ordered: true, rawResult: true }),
                        acknowledged: result => result?.acknowledged === true && result.insertedCount === 1
                            && hexId(result.insertedIds?.[0]) === targetId,
                        confirmed: row => idOf(row) === targetId && row.username === username
                            && row.passwordHash === passwordHash && row.authVersion === 0,
                    });
                } else {
                    const deleting = action === 'delete';
                    const password = deleting ? undefined : newPassword(body);
                    const target = await readTarget(targetId);
                    if (target === null) throw new AdminAccountError(404, 'targetMissing');
                    if (idOf(target) !== targetId || typeof target.username !== 'string' || !target.username
                        || typeof target.passwordHash !== 'string' || !target.passwordHash
                        || !validVersion(versionOf(target))) throw unavailable();
                    if (deleting && count < 2) throw new AdminAccountError(409, 'lastAdmin');
                    const filter = {
                        _id: target._id, username: target.username, passwordHash: target.passwordHash,
                        authVersion: Object.hasOwn(target, 'authVersion') ? target.authVersion : { $exists: false },
                    };
                    const newVersion = deleting ? undefined : versionOf(target) + 1;
                    if (!deleting && !validVersion(newVersion)) throw unavailable();
                    const passwordHash = deleting ? undefined : await bcrypt.hash(password, 12);
                    await assertNoPanelRollback();
                    await assertNoBlocker(target, deleting);
                    await writeOnce({ action, id: targetId,
                        write: () => deleting ? Admin.deleteOne(filter, writeOptions)
                            : Admin.updateOne(filter, { $set: { passwordHash, authVersion: newVersion } }, { ...writeOptions, runValidators: true }),
                        acknowledged: result => result?.acknowledged === true && (deleting ? result.deletedCount === 1
                            : result.matchedCount === 1 && result.modifiedCount === 1),
                        confirmed: row => deleting ? row === null : idOf(row) === targetId && row.username === target.username
                            && row.passwordHash === passwordHash && row.authVersion === newVersion,
                        // If the write may have landed, fail closed for already open streams as well.
                        // Do not claim a new epoch or change any persisted session on this path.
                        unknown: () => sessions.revokeAdmin(targetId),
                    });
                    if (deleting) sessions.revokeAdmin(targetId);
                    else sessions.revokeAdmin(targetId, { newVersion });
                    if (store) await pruneRevokedSessions(store);
                }
                logger.info(audit('success'));
                return { ok: true, _id: targetId };
            } catch (error) {
                const safe = error instanceof PanelRollbackRunningError ? new AdminAccountError(409, 'rollbackRunning')
                    : error instanceof AdminAccountError ? error : unavailable();
                logger.warn(audit(safe.code));
                throw safe;
            }
        });
    }

    return {
        list,
        create: (session, body) => mutate('create', session, null, body || {}),
        resetPassword: (session, id, body, store) => mutate('reset', session, id, body || {}, store),
        remove: (session, id, body, store) => mutate('delete', session, id, body || {}, store),
    };
}

module.exports = { createAdminAccounts, AdminAccountError, validId };
