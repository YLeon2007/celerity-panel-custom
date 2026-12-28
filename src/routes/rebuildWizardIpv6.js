'use strict';

const express = require('express');
const cookieParser = require('cookie-parser');
const { performance } = require('node:perf_hooks');
const { isDeepStrictEqual } = require('node:util');
const { originMatchesHost, requirePanelCsrf } = require('./panel/csrf');
const { validSelection, checkWizardIpv6Address } = require('../services/rebuildWizardIpv6AddressProbe');

const wizardIpv6Path = '/api/cascade/rebuild/chain-ipv6/check';
const noStore = res => { res.set('Cache-Control', 'no-store'); res.removeHeader('Access-Control-Allow-Origin'); };
const token = value => typeof value === 'string' && /^[A-Za-z0-9_-]{43}(?![\s\S])/.test(value);
const expires = session => new Date(session?.cookie?.expires ?? 0).getTime();

// Exact early ingress: signed-cookie session reads only, no Redis TTL touch,
// legacy session adoption, API-key metering or operation journal.
function createWizardIpv6Ingress({ store, secret, sessions, redisReady, probe = checkWizardIpv6Address }) {
    const signedCookies = cookieParser(secret);
    const json = express.json({ limit: 256, inflate: false });
    return (req, res) => {
        noStore(res);
        if (req.method !== 'POST' || Object.keys(req.query).length) return res.sendStatus(404);
        if (req.get('Authorization') !== undefined || req.get('X-API-Key') !== undefined
            || !req.get('Origin') || req.get('Origin') === 'null' || !originMatchesHost(req)
            || ![undefined, 'same-origin'].includes(req.get('Sec-Fetch-Site'))
            || !token(req.get('X-CSRF-Token'))) return res.sendStatus(403);
        if (!req.is('application/json')) return res.sendStatus(400);
        if (!redisReady()) return res.sendStatus(503);
        const deadline = performance.now() + 24000;
        const reply = (selection, state = 'not-checked') => res.json({ ...selection, state });
        signedCookies(req, res, error => {
            if (error) return res.sendStatus(403);
            const sid = req.signedCookies?.['connect.sid'];
            if (typeof sid !== 'string' || !sid) return res.sendStatus(401);
            json(req, res, error => {
                if (error || !validSelection(req.body)) return res.sendStatus(400);
                const { sourceId, targetId, mode } = req.body;
                const selection = Object.freeze({ sourceId, targetId, mode });
                let lease;
                const liveResponse = () => !res.destroyed && !res.writableEnded && performance.now() < deadline;
                const timeout = setTimeout(() => {
                    if (!res.destroyed && !res.writableEnded) reply(selection);
                }, Math.max(0, deadline - performance.now()));
                const dispose = () => {
                    clearTimeout(timeout);
                    res.off('finish', dispose).off('close', dispose);
                    lease?.close();
                };
                res.once('finish', dispose).once('close', dispose);
                void (async () => {
                    const session = await sessions.getStoredSession(store, sid);
                    if (!liveResponse()) return;
                    const pin = sessions.binding(session);
                    if (!pin || !(expires(session) > Date.now())) return res.sendStatus(401);
                    if (!token(session.panelCsrfToken)) return res.sendStatus(403);
                    req.session = session;
                    const approved = requirePanelCsrf(req, res, () => true);
                    if (approved !== true) return;
                    lease = await sessions.acquireResponseLease({ session, sessionID: sid }, res);
                    if (!liveResponse()) { lease?.close(); return; }
                    if (!lease?.admitted || lease.signal.aborted) return res.sendStatus(401);
                    const live = () => liveResponse() && redisReady() && lease.admitted && !lease.signal.aborted
                        && lease.pin.version === pin.version && expires(session) > Date.now();
                    const verify = async () => {
                        if (!live()) return false;
                        const [stored, admin] = await Promise.all([
                            sessions.getStoredSession(store, sid), sessions.readAdmin(session),
                        ]);
                        return live() && Boolean(admin) && isDeepStrictEqual(sessions.binding(stored), pin)
                            && expires(stored) > Date.now() && stored.panelCsrfToken === session.panelCsrfToken;
                    };
                    const state = await probe(selection, { live, verify });
                    if (!liveResponse()) return;
                    const reachable = state === 'address-reachable' && await verify() && live();
                    if (liveResponse()) reply(selection, reachable ? 'address-reachable' : 'not-checked');
                })().catch(() => { if (liveResponse()) reply(selection); });
            });
        });
    };
}

module.exports = { wizardIpv6Path, noStore, createWizardIpv6Ingress };
