'use strict';

const assert = require('node:assert/strict');
const path = require('node:path');
const test = require('node:test');
const express = require('express');
const bcrypt = require('bcryptjs');
const Admin = require('../../models/adminModel');
const Settings = require('../../models/settingsModel');
const { i18nMiddleware, t: translate } = require('../../middleware/i18n');
const { panelAdminFixture } = require('../../services/tests/helpers/panelAdminFixture');
const { request } = require('../../services/tests/helpers/rebuildPanelRequest');
const { withAdminBoundary } = require('../../services/panelAdminAdmission');
const rollback = require('../../services/panelSessionRollback');
const { issuePanelCsrfToken } = require('../panel/csrf');

test.after(() => require('../../services/sshPoolService').closeAll());

test('own password POST shows localized rollback refusal and preserves ordinary and TOTP success redirects', async t => {
    const previous = 'old-fixture-password', next = 'new-fixture-password';
    const identity = panelAdminFixture('fixture-admin');
    const row = { ...identity.admin, passwordHash: await bcrypt.hash(previous, 4) };
    const other = async () => [];
    const query = read => ({
        read() { return this; }, readConcern() { return this; }, setOptions() { return this; },
        select() { return this; }, lean() { return this; }, exec: read, then(...callbacks) { return read().then(...callbacks); },
    });
    t.mock.method(Admin, 'findById', id => query(async () => id === row._id ? { ...row } : null));
    t.mock.method(Admin, 'findOne', ({ username }) => query(async () => username === row.username ? { ...row } : null));
    const writes = t.mock.method(Admin, 'updateOne', async (filter, update, options) => {
        assert.equal(filter._id, row._id);
        assert.equal(filter.username, row.username);
        assert.equal(filter.authVersion, row.authVersion);
        assert.equal(filter.passwordHash, row.passwordHash);
        assert.deepEqual(options.writeConcern, { w: 'majority' });
        Object.assign(row, update.$set);
        return { acknowledged: true, modifiedCount: 1, matchedCount: 1 };
    });
    t.mock.method(Settings, 'get', async () => ({ deployment: { completed: true }, toObject: () => ({}) }));
    t.mock.method(require('../../models/apiKeyModel'), 'listKeys', other);
    t.mock.method(require('../../models/serverGroupModel'), 'find', () => query(other));
    t.mock.method(require('../../models/hyNodeModel'), 'find', () => query(other));
    t.mock.method(require('../../services/hwidDeviceService'), 'topUsersByDeviceCount', other);
    t.mock.method(require('../../services/cacheService'), 'isConnected', () => false);

    const app = express();
    app.set('view engine', 'ejs');
    app.set('views', path.resolve(__dirname, '../../../views'));
    let persisted, writesToSession = 0;
    const sessionID = 'fixture-sid';
    const session = { ...identity.session, save(callback) {
        writesToSession++;
        persisted = { ...session };
        callback();
    } };
    const store = { get(id, callback) {
        assert.equal(id, sessionID);
        callback(null, persisted);
    } };
    const prunes = t.mock.method(rollback, 'pruneRevokedSessions', async selected => assert.equal(selected, store));
    const csrf = issuePanelCsrfToken({ session });
    app.use(i18nMiddleware, (req, res, next) => {
        req.sessionStore = store;
        res.locals.csrfToken = csrf;
        next();
    });
    app.use('/panel', require('../panel/settings'));
    const submit = (oldPassword = previous) => request(app, '/panel/settings/password', {
        session, sessionID, headers: { 'accept-language': 'ru', 'x-csrf-token': csrf },
        body: { currentPassword: oldPassword, newPassword: next, confirmPassword: next },
    });

    const claim = await withAdminBoundary(() => rollback.claimPanelRollback());
    t.after(() => claim.release());
    const refusal = await submit();
    assert.equal(refusal.status, 409);
    assert.match(refusal.headers['content-type'], /^text\/html\b/);
    assert.ok(refusal.body.includes(translate('panelAdmins.rollbackRunning', 'ru')));
    for (const privateValue of [previous, next, row.passwordHash]) assert.ok(!refusal.body.includes(privateValue));
    assert.equal(writes.mock.callCount(), 0);
    assert.equal(writesToSession, 0);
    assert.equal(prunes.mock.callCount(), 0);
    claim.release();

    const changed = await submit();
    assert.equal(changed.status, 302);
    const redirect = new URL(changed.headers.location, 'http://panel.fixture.invalid');
    assert.equal(redirect.pathname, '/panel/settings');
    assert.equal(redirect.searchParams.get('tab'), 'security');
    assert.equal(redirect.searchParams.get('message'), translate('auth.passwordChanged', 'ru'));
    assert.equal(writes.mock.callCount(), 1);
    assert.equal(writesToSession, 1);
    assert.equal(prunes.mock.callCount(), 1);
    assert.equal(session.authVersion, identity.session.authVersion + 1);
    assert.ok(await bcrypt.compare(next, row.passwordHash));

    row.twoFactor = { enabled: true, secretEncrypted: 'opaque-fixture-value' };
    const pending = await submit(next);
    assert.equal(pending.status, 302);
    assert.equal(pending.headers.location, '/panel/totp');
    assert.equal(session.panelTotpPending.action, 'password_change');
    assert.equal(writes.mock.callCount(), 1);
});
