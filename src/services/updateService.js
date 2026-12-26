'use strict';

/**
 * Panel update service.
 *
 * Two responsibilities, both kept OFF the request path:
 *   1. Version discovery: query GitHub Releases for ClickDevTech/CELERITY-panel,
 *      cache in Redis (long TTL, forced refresh on demand), compare with the
 *      running version from package.json.
 *   2. Updater bridge: talk to the isolated updater sidecar over the internal
 *      network using HMAC-signed requests (status + apply).
 *
 * No new npm dependencies: uses global fetch (Node 20) and the built-in crypto
 * module only.
 */

const crypto = require('crypto');
const path = require('node:path');
const logger = require('../utils/logger');
const cache = require('./cacheService');
const classicSettings = require('../classicSettings');
const { isOperationId, isVersion, operationFiles } = require('../../updater/operationFiles');

const { version: currentVersion } = require('../../package.json');
const panelOperations = operationFiles(path.join(classicSettings?.stateDirectory
    || path.join(__dirname, '../../data'), 'update-operations-v1'));
const backendStartedAt = performance.timeOrigin;
const BACKEND_BOOT_GRACE_MS = 30 * 1000;
const VERIFY_WINDOW_MS = 5 * 60 * 1000;
const UNCONFIRMED_WINDOW_MS = 30 * 60 * 1000;
const SESSION_REVOCATION_VERSION = '1.6.101';
const ROLLBACK_CLEANUP_FAILED = 'rollback-session-cleanup-failed';
const ROLLBACK_RUNNING = 'rollback-running';
const LOCAL_REFUSAL_REASONS = new Set([ROLLBACK_CLEANUP_FAILED, ROLLBACK_RUNNING]);

const GITHUB_REPO = process.env.UPDATE_GITHUB_REPO || 'YLeon2007/celerity-panel-custom';
const RELEASES_URL = `https://api.github.com/repos/${GITHUB_REPO}/releases?per_page=20`;
const CACHE_KEY = 'panel:updates:releases';
const CACHE_TTL_SECONDS = 6 * 60 * 60; // 6 hours

const UPDATER_URL = process.env.UPDATER_URL || '';
const UPDATER_SECRET = process.env.UPDATER_SECRET || '';
const STATUS_MICROCACHE_MS = 20 * 1000;
// While an update is actively running the UI polls every few seconds; serve it
// near-fresh data instead of the long idle-time cache.
const STATUS_MICROCACHE_ACTIVE_MS = 2 * 1000;

// In-memory micro-cache for updater status so the settings page never blocks on
// a network round-trip on every render.
let statusCache = { at: 0, value: null };

// Panel-side update flow state (pre-update backup + trigger call). Kept off the
// HTTP request path: apply-update responds 202 immediately and the UI reads
// this via legacy update-status. It is not recovery evidence for exact runs.
let updateFlow = {
    state: 'idle', // idle | running | done | error
    step: null,    // backup | trigger
    version: null,
    error: null,
    startedAt: null,
    finishedAt: null,
};

/**
 * Parse a semver-ish string into comparable parts. Returns null when it is not
 * a plain X.Y.Z[.W] (optionally prefixed with v) or its parts cannot be
 * compared without losing precision. Pre-release/build metadata is rejected.
 */
function parseVersion(v) {
    const m = /^v?(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?$/.exec(String(v || '').trim());
    if (!m) return null;
    const parts = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4] || 0)];
    return parts.every(Number.isSafeInteger) ? parts : null;
}

/**
 * Compare two versions. Returns 1 if a > b, -1 if a < b, 0 if equal/unknown.
 */
function compareVersions(a, b) {
    const pa = parseVersion(a);
    const pb = parseVersion(b);
    if (!pa || !pb) return 0;
    for (let i = 0; i < 4; i++) {
        if (pa[i] > pb[i]) return 1;
        if (pa[i] < pb[i]) return -1;
    }
    return 0;
}

function requiresRollbackSessionCleanup(version) {
    // compareVersions returns 0 for both equality and unknown; only a
    // positively comparable target at/above the safety floor may skip this.
    return !isVersion(version) || !parseVersion(version) || compareVersions(version, SESSION_REVOCATION_VERSION) < 0;
}

function normalizeReleases(raw) {
    if (!Array.isArray(raw)) return [];
    return raw
        .filter((r) => r && !r.draft && !r.prerelease && parseVersion(r.tag_name))
        .map((r) => ({
            version: String(r.tag_name).replace(/^v/, ''),
            tag: String(r.tag_name),
            name: String(r.name || r.tag_name || '').slice(0, 200),
            body: String(r.body || '').slice(0, 20000),
            publishedAt: r.published_at || null,
            htmlUrl: r.html_url || null,
        }))
        .sort((a, b) => compareVersions(b.version, a.version));
}

async function fetchReleasesFromGitHub() {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    try {
        const res = await fetch(RELEASES_URL, {
            headers: {
                'Accept': 'application/vnd.github+json',
                'User-Agent': 'celerity-panel-updater',
            },
            signal: controller.signal,
        });
        if (!res.ok) {
            throw new Error(`GitHub API returned HTTP ${res.status}`);
        }
        const raw = await res.json();
        return normalizeReleases(raw);
    } finally {
        clearTimeout(timer);
    }
}

/**
 * Get version info. Reads Redis cache unless `force` is set. Never throws to the
 * caller: on failure it returns whatever cache exists plus an `error` field.
 */
async function getVersionInfo({ force = false } = {}) {
    let releases = null;
    let checkedAt = null;
    let error = null;

    if (!force && cache.isConnected()) {
        try {
            const rawCached = await cache.redis.get(CACHE_KEY);
            if (rawCached) {
                const parsed = JSON.parse(rawCached);
                releases = parsed.releases;
                checkedAt = parsed.checkedAt;
            }
        } catch (err) {
            logger.warn(`[Update] Release cache read failed: ${err.message}`);
        }
    }

    if (!releases) {
        try {
            releases = await fetchReleasesFromGitHub();
            checkedAt = new Date().toISOString();
            if (cache.isConnected()) {
                await cache.redis.setex(CACHE_KEY, CACHE_TTL_SECONDS, JSON.stringify({ releases, checkedAt }));
            }
        } catch (err) {
            error = err.message;
            logger.warn(`[Update] Release fetch failed: ${err.message}`);
            // On a failed (possibly forced) fetch fall back to whatever cache
            // exists instead of wiping the release list from the response.
            if (cache.isConnected()) {
                try {
                    const rawCached = await cache.redis.get(CACHE_KEY);
                    if (rawCached) {
                        const parsed = JSON.parse(rawCached);
                        releases = parsed.releases;
                        checkedAt = parsed.checkedAt;
                    }
                } catch (_) { /* keep empty list */ }
            }
            releases = releases || [];
        }
    }

    const latest = releases && releases.length ? releases[0].version : null;
    const updateAvailable = latest ? compareVersions(latest, currentVersion) > 0 : false;

    return {
        currentVersion,
        latestVersion: latest,
        updateAvailable,
        releases: releases || [],
        checkedAt,
        error,
    };
}

/**
 * Return true when `version` matches one of the known released versions. This is
 * the whitelist that prevents arbitrary version strings from ever reaching the
 * updater.
 */
async function isKnownRelease(version) {
    const info = await getVersionInfo();
    const target = String(version || '').replace(/^v/, '');
    return info.releases.some((r) => r.version === target);
}

function signRequest(rawBody) {
    const ts = Date.now().toString();
    const signature = crypto.createHmac('sha256', UPDATER_SECRET).update(`${ts}.${rawBody}`).digest('hex');
    return { ts, signature };
}

function isUpdaterConfigured() {
    return Boolean(UPDATER_URL && UPDATER_SECRET && UPDATER_SECRET.length >= 32);
}

async function requestUpdater(method, path, bodyObj, { exact = false } = {}) {
    const rawBody = bodyObj ? JSON.stringify(bodyObj) : '';
    const { ts, signature } = signRequest(exact && method === 'GET' ? `GET ${path}` : rawBody);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), method === 'POST' ? 10000 : 2500);
    try {
        const res = await fetch(`${UPDATER_URL}${path}`, {
            method,
            headers: {
                'Content-Type': 'application/json',
                'X-Updater-Ts': ts,
                'X-Updater-Signature': signature,
            },
            body: method === 'POST' ? rawBody : undefined,
            signal: controller.signal,
            ...(exact ? { redirect: 'error' } : {}),
        });
        let text;
        if (exact) {
            const chunks = [];
            let size = 0;
            for await (const chunk of res.body || []) {
                size += chunk.length;
                if (size > 4096) throw new Error('Oversized updater receipt');
                chunks.push(chunk);
            }
            text = Buffer.concat(chunks).toString('utf8');
        } else {
            text = await res.text();
        }
        let json = null;
        try { json = text ? JSON.parse(text) : null; } catch (_) { json = null; }
        return { ok: res.ok, status: res.status, json };
    } finally {
        clearTimeout(timer);
    }
}

/**
 * Get updater status. Returns { available: false } when the sidecar is not
 * configured or unreachable (so the UI falls back to manual instructions).
 * Micro-cached to keep the settings page snappy.
 */
async function getUpdaterStatus({ force = false } = {}) {
    if (!isUpdaterConfigured()) {
        return { available: false, reason: 'not_configured' };
    }
    // Shorten the cache while an update is in flight (panel-side flow running or
    // the sidecar itself last reported "running") so progress and errors reach
    // the polling UI within seconds, not after the idle-time TTL.
    const active = updateFlow.state === 'running' || statusCache.value?.state === 'running';
    const ttl = active ? STATUS_MICROCACHE_ACTIVE_MS : STATUS_MICROCACHE_MS;
    if (!force && statusCache.value && (Date.now() - statusCache.at) < ttl) {
        return statusCache.value;
    }
    try {
        const { ok, status, json } = await requestUpdater('GET', '/status', null);
        if (!ok) {
            const value = { available: false, reason: status === 503 ? 'not_configured' : 'error' };
            statusCache = { at: Date.now(), value };
            return value;
        }
        const value = { available: true, ...json };
        statusCache = { at: Date.now(), value };
        return value;
    } catch (err) {
        logger.warn(`[Update] Updater status unreachable: ${err.message}`);
        const value = { available: false, reason: 'unreachable' };
        statusCache = { at: Date.now(), value };
        return value;
    }
}

/**
 * Private transport step. Only startUpdateFlow may dispatch, after backup and
 * the rollback session gate. The HTTP admission enforces re-authentication
 * and the release whitelist before starting that flow.
 */
async function applyUpdate(version, operationId) {
    if (!isUpdaterConfigured()) {
        throw new Error('Updater is not available');
    }
    const requestId = operationId || crypto.randomUUID();
    const { ok, status, json } = await requestUpdater('POST', '/update', {
        version, requestId, ...(operationId ? { operationJournal: 1 } : {}),
    }, { exact: Boolean(operationId) });
    // Invalidate the micro-cache so the UI immediately sees the running state.
    statusCache = { at: 0, value: null };
    if (!ok) {
        const msg = (!operationId && json?.error) || `Updater returned HTTP ${status}`;
        const err = new Error(msg);
        err.statusCode = status;
        err.exactRefused = Boolean(operationId) && status === 409 && json?.operationId === operationId && json.admitted === false;
        throw err;
    }
    return { accepted: true, requestId, version, ...(operationId && {
        exactAccepted: status === 202 && json?.accepted === true && json?.operationId === operationId,
    }) };
}

let currentFlowIsExact = false;

function getUpdateFlow({ legacy = false } = {}) {
    if (legacy && currentFlowIsExact) return {
        state: 'idle', step: null, version: null, error: null, startedAt: null, finishedAt: null,
    };
    return { ...updateFlow };
}

function publishPanelPhase(admission, phase, reason) {
    if (!admission) return;
    try {
        panelOperations.publish(admission.operationId, { operationId: admission.operationId, phase,
            ...(phase === 'trigger-refused' && LOCAL_REFUSAL_REASONS.has(reason) ? { reason } : {}),
        });
    } catch (_) {
        logger.warn('[Update] Could not persist exact panel progress');
    }
}

const SIDECAR_STEPS = {
    hub: ['write-tag', 'pull', 'recreate'],
    source: ['fetch', 'checkout', 'build', 'rollback-checkout', 'recreate'],
};
const canonicalVersion = version => isVersion(version) ? version.replace(/^v/, '') : null;

function exactDto(admission, status, step, mode, stamp) {
    const plan = Object.hasOwn(SIDECAR_STEPS, mode) ? [
        ...(admission.backup ? ['backup'] : []), 'trigger',
        ...SIDECAR_STEPS[mode].filter(s => s !== 'rollback-checkout'), 'verify-version',
    ] : null;
    const index = plan?.indexOf(step === 'rollback-checkout' ? 'build' : step) ?? -1;
    const stepCount = index < 0 ? null : plan.length;
    const completedWeight = index < 0 ? null : status === 'succeeded' ? stepCount : index;
    const startedAt = Number.isSafeInteger(stamp) && stamp >= admission.startedAt && stamp <= Date.now() ? stamp : admission.startedAt;
    return {
        operationId: admission.operationId, kind: 'update', status,
        current: { step, index: 1, count: 1 },
        work: { stepNumber: index < 0 ? null : index + 1, stepCount, completedWeight, totalWeight: stepCount,
            percent: stepCount === null ? null : Math.floor(100 * completedWeight / stepCount), startedAt: new Date(startedAt).toISOString() },
        events: [], targetVersion: admission.targetVersion, currentVersion: canonicalVersion(currentVersion),
    };
}

let activePanelOperationId = null;
let retirePriorUpdateActivity;

async function readSidecarOperation(admission) {
    const { operationId, targetVersion, startedAt } = admission;
    const { ok, status, json } = await requestUpdater('GET', `/status?operationId=${operationId}`, null, { exact: true });
    if (!ok || status !== 200 || json?.operationId !== operationId || !targetVersion || canonicalVersion(json.version) !== targetVersion
        || !Number.isSafeInteger(json.startedAt) || json.startedAt < startedAt || json.startedAt > Date.now()
        || typeof json.mode !== 'string' || !Object.hasOwn(SIDECAR_STEPS, json.mode) || !SIDECAR_STEPS[json.mode].includes(json.step)) {
        return { status };
    }
    return { status, receipt: json };
}

async function sidecarOperationRunning(admission) {
    const { status, receipt } = await readSidecarOperation(admission);
    if (status === 404) return false;
    if (!['running', 'failed', 'recreated', 'unknown'].includes(receipt?.state)) {
        throw new Error('Exact updater activity unavailable');
    }
    return receipt.state === 'running';
}

async function rollbackOperationRunning(admission) {
    const { receipt } = await readSidecarOperation(admission);
    if (receipt?.state === 'running') return true;
    // 404, legacy sidecars and 'unknown' do not prove quiescence. Only a
    // terminal receipt for the exact dispatch can remove the global veto.
    if (!receipt || !Number.isSafeInteger(receipt.finishedAt) || receipt.finishedAt < receipt.startedAt
        || receipt.finishedAt > Date.now()) return undefined;
    if (receipt.state === 'failed') return false;
    if (receipt.state === 'recreated' && receipt.step === 'recreate'
        && Number.isSafeInteger(receipt.recreateStartedAt) && receipt.recreateStartedAt >= receipt.startedAt
        && receipt.recreateStartedAt <= receipt.finishedAt) return false;
    return undefined;
}

async function readExactUpdate(operationId) {
    if (!isOperationId(operationId)) return null;
    const admission = panelOperations.admission(operationId);
    // Retain the original on-disk binding so the predecessor can read its
    // own operation. The candidate authorizes a fresh panel session upstream.
    if (!admission || admission.operationId !== operationId || typeof admission.binding !== 'string' || !admission.binding
        || !isVersion(admission.targetVersion) || !Number.isSafeInteger(admission.startedAt)) return null;

    const result = panelOperations.result(operationId);
    if (result?.operationId === operationId && result.status === 'succeeded') {
        return exactDto(admission, 'succeeded', 'verify-version', result.mode, result.verifiedAt);
    }
    const progress = panelOperations.state(operationId);
    const phase = progress?.operationId === operationId ? progress.phase : null;
    const active = updateFlow.state === 'running' && activePanelOperationId === operationId;
    if (phase === 'backup-failed') return exactDto(admission, 'failed', 'backup');
    if (phase === 'trigger-refused') return {
        ...exactDto(admission, 'failed', 'trigger'),
        ...(LOCAL_REFUSAL_REASONS.has(progress.reason) ? { reason: progress.reason } : {}),
    };
    const initialStep = admission.backup ? 'backup' : 'trigger';
    if (!phase && active) return exactDto(admission, 'running', updateFlow.step);
    if (phase === 'legacy-sidecar') return exactDto(admission, 'unknown', 'trigger');

    let receipt;
    if (isUpdaterConfigured()) {
        try {
            ({ receipt } = await readSidecarOperation(admission));
        } catch (_) { /* no other operation or latest status may substitute */ }
    }
    if (!receipt) {
        if (!phase) return exactDto(admission, active ? 'running' : 'unknown', initialStep);
        return exactDto(admission, Date.now() - admission.startedAt > UNCONFIRMED_WINDOW_MS ? 'unknown' : 'running', 'trigger');
    }
    if (receipt.state === 'running' || receipt.state === 'failed') {
        return exactDto(admission, receipt.state, receipt.step, receipt.mode, receipt.stepStartedAt);
    }
    if (receipt.state !== 'recreated' || receipt.step !== 'recreate') {
        return exactDto(admission, 'unknown', receipt.step, receipt.mode, receipt.stepStartedAt);
    }

    // A new process must report its actual loaded version. Compose exit alone
    // (or a copy already running at that version) cannot prove completion.
    const { recreateStartedAt, finishedAt } = receipt;
    const now = Date.now();
    if (!Number.isSafeInteger(recreateStartedAt) || !Number.isSafeInteger(finishedAt)
        || recreateStartedAt < receipt.startedAt || finishedAt < recreateStartedAt || finishedAt > now) {
        return exactDto(admission, 'unknown', 'verify-version');
    }
    if (backendStartedAt >= recreateStartedAt && backendStartedAt <= finishedAt + BACKEND_BOOT_GRACE_MS
        && canonicalVersion(currentVersion) === admission.targetVersion) {
        try { panelOperations.settle(operationId, { operationId, status: 'succeeded', mode: receipt.mode, verifiedAt: now }); }
        catch (err) {
            const saved = err.code === 'EEXIST' ? panelOperations.result(operationId) : null;
            if (saved?.operationId === operationId && saved.status === 'succeeded') {
                return exactDto(admission, 'succeeded', 'verify-version', saved.mode, saved.verifiedAt);
            }
            logger.warn('[Update] Could not persist exact version verification');
            return exactDto(admission, 'running', 'verify-version', receipt.mode, finishedAt);
        }
        return exactDto(admission, 'succeeded', 'verify-version', receipt.mode, now);
    }
    return exactDto(admission, now - finishedAt > VERIFY_WINDOW_MS ? 'unknown' : 'running', 'verify-version', receipt.mode, finishedAt);
}

async function armRollback(sessionStore) {
    const { withAdminBoundary } = require('./panelAdminAdmission');
    const { assertNoPanelRollback, purgePanelSessions, claimPanelRollback } = require('./panelSessionRollback');
    return withAdminBoundary(async () => {
        try {
            await assertNoPanelRollback();
        } catch (error) {
            return { reason: error?.code === 'PANEL_ROLLBACK_RUNNING' && error.statusCode === 409
                ? ROLLBACK_RUNNING : ROLLBACK_CLEANUP_FAILED };
        }
        try {
            // With no request store (e.g. the standalone entry), the sweep
            // opens and closes its own connection using REDIS_URL.
            await purgePanelSessions(sessionStore, { rollback: true });
            return { mark: claimPanelRollback() };
        } catch {
            return { reason: ROLLBACK_CLEANUP_FAILED };
        }
    });
}

/**
 * Start the full update flow in the background: optional pre-update backup,
 * then the HMAC-signed trigger call to the updater sidecar. Returns
 * synchronously once the flow is accepted; progress and errors are exposed via
 * getUpdateFlow() for the polling UI. Throws immediately when a flow is
 * already running.
 *
 * mongodump on a large database can take minutes, which is far beyond what an
 * HTTP request (and any reverse proxy in front) should be kept open for -
 * hence fire-and-forget with observable state instead of awaiting inline.
 */
function startUpdateFlow(version, { backup = true, operationId, binding, sessionStore } = {}, activity) {
    if (updateFlow.state === 'running') {
        const err = new Error('An update is already in progress');
        err.statusCode = 409;
        throw err;
    }
    if (!isUpdaterConfigured()) {
        throw new Error('Updater is not available');
    }

    let admission = null;
    if (operationId !== undefined) {
        const targetVersion = canonicalVersion(version);
        if (!isOperationId(operationId) || typeof binding !== 'string' || !binding || !targetVersion) {
            throw Object.assign(new Error('Invalid operation parameters'), { statusCode: 400 });
        }
        admission = { operationId, binding, targetVersion, backup, startedAt: Date.now() };
        try {
            panelOperations.admit(operationId, admission);
        } catch (err) {
            if (err.code === 'EEXIST') throw Object.assign(new Error('Duplicate operation'), { statusCode: 409 });
            throw Object.assign(new Error('Operation admission unavailable'), { statusCode: 503 });
        }
    }
    activePanelOperationId = admission?.operationId || null;
    currentFlowIsExact = Boolean(admission);
    updateFlow = {
        state: 'running',
        step: backup ? 'backup' : 'trigger',
        version,
        error: null,
        startedAt: new Date().toISOString(),
        finishedAt: null,
    };

    setImmediate(async () => {
        let handedOff = false, dispatchStarted = false;
        let rollbackMark, refused = false;
        let dispatchAdmission = admission;
        const handoff = confirmed => {
            if (confirmed) {
                retirePriorUpdateActivity?.();
                retirePriorUpdateActivity = activity.finish;
            }
            activity.observeRunning(() => sidecarOperationRunning(admission));
            handedOff = true;
        };
        try {
            if (backup) {
                const backupService = require('./backupService');
                const Settings = require('../models/settingsModel');
                const settings = await Settings.get();
                const result = await backupService.createBackup(settings);
                logger.info(`[Update] Pre-update backup created: ${result.filename} (${result.sizeMB} MB)`);
            }

            updateFlow.step = 'trigger';
            if (requiresRollbackSessionCleanup(version)) {
                // Old clients/direct callers keep the stock response, but a
                // rollback dispatch always has its own exact sidecar ID.
                dispatchAdmission ||= { operationId: crypto.randomUUID(), targetVersion: canonicalVersion(version), startedAt: Date.now() };
                let armed;
                try { armed = await armRollback(sessionStore); }
                catch { armed = { reason: ROLLBACK_CLEANUP_FAILED }; }
                if (!armed.mark) {
                    const reason = armed.reason || ROLLBACK_CLEANUP_FAILED;
                    publishPanelPhase(admission, 'trigger-refused', reason);
                    updateFlow.reason = reason;
                    throw new Error(reason); // Fixed code; no Redis/Mongo details.
                }
                rollbackMark = armed.mark;
            }
            publishPanelPhase(admission, 'dispatching');
            dispatchStarted = true;
            const dispatched = await applyUpdate(version, dispatchAdmission?.operationId);
            if (admission && !dispatched.exactAccepted) {
                publishPanelPhase(admission, 'legacy-sidecar');
                if (activity) {
                    try { if (await sidecarOperationRunning(admission)) handoff(true); }
                    catch { /* Legacy acceptance does not pin an exact sidecar ID. */ }
                }
            }
            if (activity && admission && dispatched.exactAccepted) handoff(true);

            updateFlow.state = 'done';
            updateFlow.finishedAt = new Date().toISOString();
        } catch (err) {
            logger.error(`[Update] Update flow failed at step "${updateFlow.step}": ${err.message}`);
            refused = err.exactRefused === true;
            if (updateFlow.step === 'backup') publishPanelPhase(admission, 'backup-failed');
            else if (refused) publishPanelPhase(admission, 'trigger-refused');
            // The original ID was sent, but did not return a known refusal.
            // Ask only for that ID at revocation. Unavailable is not 409, and
            // a terminal unknown result independently retires the live marker.
            else if (dispatchStarted && activity && admission) handoff(false);
            updateFlow.state = 'error';
            updateFlow.error = `${updateFlow.step}: ${err.message}`;
            updateFlow.finishedAt = new Date().toISOString();
        } finally {
            if (rollbackMark) {
                if (!dispatchStarted || refused) rollbackMark.release();
                else rollbackMark.follow(() => rollbackOperationRunning(dispatchAdmission));
            }
            activePanelOperationId = null;
            if (!handedOff) activity?.finish();
        }
    });

    return getUpdateFlow();
}

async function startPanelUpdate(req, version, options) {
    const { startPanelOperation } = require('./panelAdminAdmission');
    const { claimed } = await startPanelOperation(req, 'update', {}, (finish, observeRunning) =>
        startUpdateFlow(version, { ...options, sessionStore: req.sessionStore }, { finish, observeRunning }));
    return claimed;
}

module.exports = {
    getVersionInfo,
    getUpdaterStatus,
    startUpdateFlow,
    startPanelUpdate,
    getUpdateFlow,
    readExactUpdate,
    isKnownRelease,
    isUpdaterConfigured,
    compareVersions,
    parseVersion,
    currentVersion,
};
