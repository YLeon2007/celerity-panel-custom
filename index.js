/**
 * C³ CELERITY - Management panel for Hysteria 2 nodes
 * by Click Connect
 */

// Resolve and validate the mode before models, lifecycle, or other side effects.
const { validateRebuildMode, rejectRebuildRoute } = require('./src/services/rebuildMode');
const classicSettings = require('./src/classicSettings');
const config = require('./config');
const rebuildEnabled = validateRebuildMode();
if (rebuildEnabled && process.env.C3_REBUILD_CHAIN_APPLY === '1') {
    require('./src/services/rebuildMainStorage').initializeRebuildMainStorage();
}
const mongoose = require('mongoose');
const logger = require('./src/utils/logger');
const { createL2tpRootLifecycle, productionSchemaConnectionOptions } = require('./src/modules/l2tpRuntimeLifecycleHook');
const l2tpRootLifecycle = createL2tpRootLifecycle();
const HyUser = require('./src/models/hyUserModel');
const HyNode = require('./src/models/hyNodeModel');

// Start the existing automatic schema work before the remaining synchronous
// route/service imports. Cold Mongo DDL and module compilation are independent;
// HTTP still waits for the same complete readiness/migration/runtime barriers.
if (classicSettings || rebuildEnabled) {
    if (!rebuildEnabled) require('./src/modules/relay-l2tp').registerModels();
    // Compile the complete ordinary schema catalog before opening Mongo. This
    // lets automatic DDL progress during route assembly instead of admitting
    // late model/index work after the long synchronous dependency imports.
    const ordinaryModels = [HyNode, HyUser];
    for (const model of ['settingsModel', 'serverGroupModel', 'statsSnapshotModel',
        'userDeviceModel', 'cascadeLinkModel', 'uaSnapshotModel', 'adminModel', 'apiKeyModel']) {
        ordinaryModels.push(require(`./src/models/${model}`));
    }
    if (rebuildEnabled) ordinaryModels.push(require('./src/models/rebuildOperationModel'));
    // Rebuild can still import strict schemas for read-only classic vetoes and
    // projections. Disable their automatic DDL, including lazy imports after
    // connect, without turning off normal classic schema initialization.
    if (rebuildEnabled && productionSchemaConnectionOptions(process.env).autoCreate !== false) {
        for (const { schema } of ordinaryModels) {
            schema.set('autoCreate', true);
            schema.set('autoIndex', true);
        }
    }
}
let bootstrapSignal;
const stopBootstrap = signal => { bootstrapSignal ||= signal; };
const bootstrapSignalHandlers = new Map(['SIGTERM', 'SIGINT'].map(signal => {
    const handler = () => stopBootstrap(signal);
    process.on(signal, handler);
    return [signal, handler];
}));

async function connectMongo(retries = 5, delayMs = 3000) {
    for (let attempt = 1; attempt <= retries; attempt++) {
        try {
            await mongoose.connect(config.MONGO_URI, {
                maxPoolSize: 10,
                minPoolSize: 2,
                serverSelectionTimeoutMS: 10000,
                socketTimeoutMS: 45000,
                ...productionSchemaConnectionOptions(process.env),
                ...(rebuildEnabled ? { autoCreate: false, autoIndex: false } : {}),
            });
            return;
        } catch (err) {
            if (attempt === retries) throw err;
            logger.warn(`[MongoDB] Connection attempt ${attempt}/${retries} failed: ${err.message}. Retrying in ${delayMs / 1000}s...`);
            await new Promise(r => setTimeout(r, delayMs));
            delayMs = Math.min(delayMs * 2, 30000);
        }
    }
}

// Bootstrap can fail after connect has already admitted automatic Model.init
// work, but before the runtime lifecycle has started. Its stop() alone cannot
// join that DDL. Keep this local drain bounded just like the runtime shutdown.
const BOOTSTRAP_DRAIN_DEADLINE_MS = 30 * 60 * 1000;
let bootstrapDrainPromise;
function drainBootstrap(failed = false) {
    if (bootstrapDrainPromise !== undefined) return bootstrapDrainPromise;
    // Mongoose 8.24.1 caches every admitted init in $init, and deletes it on
    // disconnect. Snapshot NOW, including models imported during async route
    // assembly. Never call init() here: dormant models must not start new DDL.
    const admittedInits = Object.values(mongoose.models).map(model => model.$init).filter(Boolean);
    let expired = false;
    const deadline = setTimeout(() => {
        expired = true;
        logger.error('[Server] Bootstrap drain deadline exceeded; admitted schema/runtime completion is uncertain. Retain durable admissions/locks for authoritative recovery.');
        process.exit(1);
    }, BOOTSTRAP_DRAIN_DEADLINE_MS);
    bootstrapDrainPromise = Promise.resolve().then(async () => {
        const [inits, runtime] = await Promise.allSettled([
            Promise.allSettled(admittedInits),
            Promise.resolve().then(() => l2tpRootLifecycle.stop()),
        ]);
        if (expired) return;
        const rejectedInit = inits.value.find(result => result.status === 'rejected');
        if (rejectedInit) {
            failed = true;
            logger.error('[Server] Admitted schema initialization failed during bootstrap drain:', rejectedInit.reason);
        }
        if (runtime.status === 'rejected') throw runtime.reason;
        if (runtime.value?.drainUncertain === true) {
            failed = true;
            logger.error('[Server] Bootstrap runtime drain joined with unresolved ownership; retain durable admissions/locks for authoritative recovery.');
        }
        await mongoose.disconnect();
        if (!expired) process.exit(failed ? 1 : 0);
    }).catch(error => {
        if (expired) return;
        logger.error('[Server] Bootstrap drain failed; completion is uncertain; retain durable admissions/locks:', error);
        process.exit(1);
    }).finally(() => {
        clearTimeout(deadline);
        for (const [signal, handler] of bootstrapSignalHandlers) process.off(signal, handler);
    });
    return bootstrapDrainPromise;
}

async function assembleApplication() {
const databaseReady = classicSettings ? connectMongo() : null;
if (databaseReady) {
    await databaseReady;
    // Give admitted automatic initialization an I/O turn before compiling
    // the route graph. Ordinary environment-based startup is unchanged.
    await new Promise(resolve => setImmediate(resolve));
}
if (bootstrapSignal) {
    await drainBootstrap();
    return;
}
const express = require('express');
const cors = require('cors');
const compression = require('compression');
const cookieParser = require('cookie-parser');
const cron = require('node-cron');
const session = require('express-session');
const RedisStore = require('connect-redis').default;
const path = require('path');
const fs = require('fs');
const { WebSocketServer } = require('ws');
const panelAdminSessions = require('./src/services/panelAdminSessions');
const { panelSessionSerializer } = require('./src/services/panelSessionRollback');

const requireAuth = require('./src/middleware/auth');
const { requireScope } = requireAuth;
const { i18nMiddleware, LANGUAGE_OPTIONS, normalizeLanguage } = require('./src/middleware/i18n');
const { countRequest } = require('./src/middleware/rpsCounter');
if (databaseReady) await new Promise(resolve => setImmediate(resolve));
const syncService = require('./src/services/syncService');
const sshPool = require('./src/services/sshPoolService');
const expireScheduler = require('./src/services/expireScheduler');
const cacheService = require('./src/services/cacheService');
const statsService = require('./src/services/statsService');
if (databaseReady) await new Promise(resolve => setImmediate(resolve));
const backupService = require('./src/services/backupService');
const homepageService = require('./src/services/homepageService');
if (databaseReady) await new Promise(resolve => setImmediate(resolve));
const usersRoutes = require('./src/routes/users');
const nodesRoutes = require('./src/routes/nodes');
const cascadeRoutes = require('./src/routes/cascade');
const cascadeRouteGroupsRoutes = require('./src/routes/cascadeRouteGroups');
const topologyTransferDraftsRoutes = rebuildEnabled ? rejectRebuildRoute : require('./src/routes/topologyTransferDrafts');
const cascadeTopologyDeployRoutes = require('./src/routes/cascadeTopologyDeploy');
const cascadeTopologyClients = require('./src/routes/cascadeTopologyClients');
if (databaseReady) await new Promise(resolve => setImmediate(resolve));
const groupsRoutes = require('./src/routes/groups');
const subscriptionRoutes = require('./src/routes/subscription');
const authRoutes = require('./src/routes/auth');
if (databaseReady) await new Promise(resolve => setImmediate(resolve));
const panelRoutes = require('./src/routes/panel');
const mcpRoutes = require('./src/routes/mcp');
const marzbanCompat = require('./src/routes/marzbanCompat');
const { subscriptionLimiter, authLimiter, applyRateLimits } = require('./src/utils/rateLimiters');
const { buildSessionCookieOptions } = require('./src/utils/sessionCookie');

if (databaseReady) await new Promise(resolve => setImmediate(resolve));
const helmet = require('helmet');
const app = express();
let classicStartupComplete = false;

app.set('trust proxy', 1);

// ==================== MIDDLEWARE ====================

app.use(helmet({
    contentSecurityPolicy: false,
    crossOriginEmbedderPolicy: false,
    referrerPolicy: { policy: 'same-origin' },
}));

app.use(compression({
    filter: (req, res) => {
        if (req.headers['x-no-compression']) {
            return false;
        }
        return compression.filter(req, res);
    },
    level: 6,
}));

const { wizardIpv6Path, noStore: wizardIpv6NoStore, createWizardIpv6Ingress } =
    rebuildEnabled ? require('./src/routes/rebuildWizardIpv6') : {};
let rebuildWizardIpv6Ingress;
if (rebuildEnabled) app.use((req, res, next) => {
    if (req.path !== wizardIpv6Path) return next();
    if (rebuildWizardIpv6Ingress) return rebuildWizardIpv6Ingress(req, res);
    wizardIpv6NoStore(res);
    return res.sendStatus(503);
});

if (rebuildEnabled) {
    // Rebuild L2TP reveal/reconcile requests get a bounded parser and no-store before the
    // CORS preflight or general body parser can complete the response.
    app.use(require('./src/routes/panel/rebuildL2tp').rebuildL2tpIngress);
    app.all('/api/cascade/rebuild/operations/:id/journal', (_req, res, next) => {
        res.set('Cache-Control', 'no-store');
        next();
    });
}

app.all(cascadeTopologyClients.path, cascadeTopologyClients.noStore);
app.use(require('./src/routes/panel/deletePrecheck').noStore);
app.use(cors({
    origin: config.BASE_URL,
    credentials: true,
}));

// Access-logs ingest is mounted BEFORE the JSON body parser: it reads the raw
// gzipped NDJSON body itself. It authenticates via a per-node Bearer token
// (not a session), so it lives outside the normal /api auth chain. A generous
// rate limit guards against a misbehaving agent while allowing normal batch
// cadence from many nodes.
{
    const rateLimitLib = require('express-rate-limit');
    const accessLogsIngestLimiter = rateLimitLib({
        windowMs: 60 * 1000,
        max: 600, // ~10 batches/sec/IP; agents batch every few seconds
        standardHeaders: true,
        legacyHeaders: false,
        message: { error: 'too many ingest requests' },
    });
    const accessLogsIngestRoutes = require('./src/routes/accessLogsIngest');
    app.use('/api/access-logs', accessLogsIngestLimiter, accessLogsIngestRoutes);
}

app.use(express.json());
app.use(require('./src/middleware/mcpJsonLimitError'));
app.use(express.urlencoded({ extended: true }));

const { isChainCheckPath, chainCheckSession } = require('./src/routes/rebuildChainSubscriptionCheck');
let sessionMiddleware = null;
let updateSessionProbe = null;
let rebuildCascadeRouter = null;
let rebuildChainCheckSession = null;

function initSessionMiddleware() {
    const redis = cacheService.redis;
    const store = new RedisStore({ client: redis, prefix: 'sess:', serializer: panelSessionSerializer });
    panelAdminSessions.guardPanelSessionWrites(store);
    sessionMiddleware = session({
        store,
        secret: config.SESSION_SECRET,
        resave: false,
        saveUninitialized: false,
        cookie: buildSessionCookieOptions()
    });
    updateSessionProbe = panelAdminSessions.createUpdateSessionProbe(store, config.SESSION_SECRET, () => redis.status === 'ready');
    if (rebuildEnabled) rebuildWizardIpv6Ingress = createWizardIpv6Ingress({ store, secret: config.SESSION_SECRET,
        sessions: panelAdminSessions, redisReady: () => redis.status === 'ready' });
    if (rebuildEnabled) rebuildChainCheckSession = chainCheckSession({ store, secret: config.SESSION_SECRET,
        sessions: panelAdminSessions, redisReady: () => redis.status === 'ready' });
}

if (rebuildEnabled) app.use('/api/cascade', (req, res, next) => {
    if (!isChainCheckPath(req.path)) return next();
    const unavailable = () => {
        res.removeHeader('Access-Control-Allow-Origin');
        return res.set('Cache-Control', 'no-store').sendStatus(503);
    };
    if (!rebuildChainCheckSession || !rebuildCascadeRouter?.chainCheckRouter) return unavailable();
    return rebuildChainCheckSession(req, res, () => rebuildCascadeRouter.chainCheckRouter(req, res, unavailable));
});
app.use((req, res, next) => {
    if (panelAdminSessions.isUpdateSessionProbe(req)) {
        if (!updateSessionProbe) return res.set('Cache-Control', 'private, no-store').status(503).end();
        return updateSessionProbe(req, res);
    }
    if (sessionMiddleware) {
        return sessionMiddleware(req, res, next);
    }
    next();
});

if (rebuildEnabled) app.use(require('./src/routes/panel/rebuildL2tp').rebuildL2tpSessionCensus);
app.use(panelAdminSessions.validatePanelSession);
app.use(cookieParser());
// Card inventory must not enter panel settings initialization or CSRF/onboarding middleware.
require('./src/routes/panel/deletePrecheck').mount(app);
if (rebuildEnabled) require('./src/routes/panel/rebuildIncidentLinks').mount(app);
// Session-only; mount before API-key handling in both classic and Rebuild.
cascadeTopologyClients.mountClientsRoute(app);
app.use(i18nMiddleware);

const { version: appVersion } = require('./package.json');
app.use((req, res, next) => {
    res.locals.appVersion = appVersion;
    res.locals.c3Rebuild = rebuildEnabled;
    next();
});

// Exact session-bound reads use Redis sessions and file receipts. Mount them
// before the sidebar, Marzban compatibility and onboarding can query Mongo.
app.use('/panel', require('./src/routes/panel/maintenanceRead'));

// Expose the access-logs feature flag to views (drives the sidebar nav entry).
// Cached briefly so it is effectively free per request; only computed for panel
// HTML routes to avoid work on API/static traffic.
let _accessLogsNavCache = { value: false, at: 0 };
const ACCESS_LOGS_NAV_TTL_MS = 30 * 1000;
app.use(async (req, res, next) => {
    if (!req.path.startsWith('/panel')) return next();
    try {
        const now = Date.now();
        if (now - _accessLogsNavCache.at > ACCESS_LOGS_NAV_TTL_MS) {
            const Settings = require('./src/models/settingsModel');
            const s = await Settings.get();
            _accessLogsNavCache = { value: !!s?.accessLogs?.enabled, at: now };
        }
        res.locals.accessLogsEnabled = _accessLogsNavCache.value;
    } catch (_) {
        res.locals.accessLogsEnabled = false;
    }
    next();
});

app.use(countRequest);
app.use(express.static(path.join(__dirname, 'public'), {
    maxAge: process.env.NODE_ENV === 'production' ? '1d' : 0,
}));

// Sanitize error details from 500 responses in production
app.use((req, res, next) => {
    const originalJson = res.json.bind(res);
    const recoveryNode = req.method === 'POST'
        ? /^\/panel\/rebuild\/relays\/([a-f0-9]{24})\/l2tp\/install\/recover$/.exec(req.originalUrl)?.[1] : undefined;
    const chainDraft = (req.method === 'POST' && req.originalUrl === '/api/cascade/rebuild/chain-drafts') ||
        (['GET', 'DELETE'].includes(req.method) &&
        /^\/api\/cascade\/rebuild\/chain-drafts\/[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])$/.test(req.originalUrl));
    const setupIdentityPath = (req.method === 'GET' && (/^\/panel\/nodes\/[a-f0-9]{24}\/setup-identity$/.test(req.path) ||
        /^\/panel\/wizard\/progress\/[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}\/nodes\/[a-f0-9]{24}\/identity$/.test(req.path))) ||
        (req.method === 'POST' && /^\/panel\/nodes\/[a-f0-9]{24}\/setup$/.test(req.path)) ||
        (req.method === 'POST' && /^\/api\/nodes\/[a-f0-9]{24}\/setup$/.test(req.path));
    res.json = function(body) {
        if (res.statusCode >= 500 && process.env.NODE_ENV !== 'development') {
            const recheck = 'REBUILD_L2TP_INSTALL_RECOVERY_RECHECK';
            // Project the one safe recovery signal; never forward a backend message or details.
            const setupError = res.statusCode === 503 && setupIdentityPath &&
                require('./src/services/nodeSetupIdentityErrors').publicSetupUnavailable(body?.code);
            body = setupError ? { code: body.code, error: setupError }
                : res.statusCode === 503 && recoveryNode && body?.nodeId === recoveryNode
                && body.error?.code === recheck && body.error.retryAllowed === false
                && body.error.outcome === undefined && body.outcome === undefined
                ? { error: { code: recheck, retryAllowed: false }, nodeId: recoveryNode }
                : res.statusCode === 503 && chainDraft && ['REBUILD_CHAIN_DRAFT_UNAVAILABLE', 'REBUILD_CHAIN_DRAFT_OUTCOME_UNKNOWN'].includes(body?.error?.code)
                ? { error: { code: body.error.code } }
                : { error: 'Internal Server Error' };
        }
        return originalJson(body);
    };
    next();
});

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use((req, res, next) => {
    const skipPaths = ['/css', '/js', '/api/auth', '/api/files', '/health'];
    const shouldSkip = skipPaths.some(p => req.path.startsWith(p));
    
    if (!shouldSkip) {
        logger.debug(`${req.method} ${req.path}`);
    }
    next();
});

// ==================== HEALTH CHECK ====================

// A separate opt-in serving witness: never replace the ordinary dynamic /health.
// Pinned body bytes prove serving + completed boot + current DB/cache replies,
// not node/dataplane health, physical isolation, or ownership handback.
// Ordinary TEST must explicitly opt in using trusted server configuration; never
// expose this by default on production or derive the opt-in from a request.
const ordinaryTestReadiness = process.env.C3_TEST_CLASSIC_READY === 'true'
    && config.PANEL_DOMAIN === 'test.infograd.online';
if (classicSettings || ordinaryTestReadiness) app.get('/classic-ready', async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
        if (!classicStartupComplete || shutdownPromise !== undefined
            || mongoose.connection.readyState !== 1 || cacheService.redis?.status !== 'ready') {
            return res.status(503).type('text/plain').end('c3-classic-not-ready-v1\n');
        }
        await Promise.all([mongoose.connection.db.command({ ping: 1 }, { timeoutMS: 1000 }), cacheService.redis.ping()]);
        if (shutdownPromise !== undefined) return res.status(503).type('text/plain').end('c3-classic-not-ready-v1\n');
        res.type('text/plain').end('c3-classic-ready-v1\n');
    } catch (_) {
        res.status(503).type('text/plain').end('c3-classic-not-ready-v1\n');
    }
});

app.get('/health', async (req, res) => {
    const cacheStats = await cacheService.getStats();
    
    res.json({
        status: 'ok',
        uptime: process.uptime(),
        lastSync: syncService.lastSyncTime,
        isSyncing: syncService.isSyncing,
        cache: cacheStats,
    });
});

// ==================== API ROUTES ====================

app.use('/api/auth', authLimiter, authRoutes);

const Admin = require('./src/models/adminModel');
const totpService = require('./src/services/totpService');
const rateLimit = require('express-rate-limit');

const apiLoginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 10,
    message: { error: 'Too many attempts. Try again in 15 minutes.' },
});

const apiTotpVerifyLimiter = rateLimit({
    windowMs: 10 * 60 * 1000,
    max: 8,
    message: { error: 'Too many verification attempts. Try again later.' },
});

app.post('/api/login', apiLoginLimiter, async (req, res) => {
    try {
        const { username, password } = req.body;

        if (!username || !password) {
            return res.status(400).json({ error: 'Username and password required' });
        }

        const admin = await Admin.verifyPassword(username, password);
        const proof = panelAdminSessions.proofFor(admin);
        if (!proof) {
            logger.warn(`[API] Failed login: ${username} (IP: ${req.ip})`);
            return res.status(401).json({ error: 'Invalid username or password' });
        }

        if (proof.factorEnabled) {
            if (!await panelAdminSessions.beginTotpLogin(req, 'api', { ...proof, createdAt: Date.now() }, admin.passwordHash)) {
                return res.status(401).json({ error: 'Invalid username or password' });
            }

            logger.info(`[API] 2FA required for ${admin.username} (IP: ${req.ip})`);
            return res.status(202).json({
                success: false,
                requiresTwoFactor: true,
                message: 'Two-factor verification required',
            });
        }

        if (!await panelAdminSessions.completeLogin(req, proof, { passwordHash: admin.passwordHash })) {
            return res.status(401).json({ error: 'Invalid username or password' });
        }

        logger.info(`[API] Login: ${admin.username} (IP: ${req.ip})`);
        return res.json({
            success: true,
            username: admin.username,
            message: 'Authentication successful. Use cookies for subsequent requests.',
        });
    } catch (error) {
        return res.status(500).json({ error: error.message });
    }
});

app.post('/api/login/totp', apiTotpVerifyLimiter, async (req, res) => {
    try {
        const pending = panelAdminSessions.getLoginChallenge(req.session, 'api');
        if (!pending) {
            panelAdminSessions.clearLoginChallenge(req, 'api');
            return res.status(401).json({ error: 'Invalid username or password' });
        }

        const token = String(req.body?.token || '').trim();
        if (!token) {
            return res.status(400).json({ error: 'Verification code required' });
        }

        const secret = totpService.decryptSecret(pending.secretEncrypted);
        const isValid = await totpService.verifyToken({ secret, token });
        if (!isValid) {
            logger.warn(`[API] Failed login 2FA confirmation: ${pending.username} (IP: ${req.ip})`);
            return res.status(401).json({ error: 'Invalid username or password' });
        }

        if (!await panelAdminSessions.completeLogin(req, pending, { surface: 'api' })) {
            panelAdminSessions.clearLoginChallenge(req, 'api');
            return res.status(401).json({ error: 'Invalid username or password' });
        }

        logger.info(`[API] Login with 2FA: ${pending.username} (IP: ${req.ip})`);
        return res.json({
            success: true,
            username: pending.username,
            message: 'Authentication successful. Use cookies for subsequent requests.',
        });
    } catch (error) {
        return res.status(500).json({ error: error.message });
    }
});

app.post('/api/logout', (req, res) => {
    const username = req.session?.adminUsername;
    panelAdminSessions.destroyPanelSession(req, (err) => {
        if (err) logger.error('[API] Session destroy error on logout:', err.message);
        if (username) {
            logger.info(`[API] Logout: ${username}`);
        }
        res.json({ success: true });
    });
});

async function reloadSettings() {
    const Settings = require('./src/models/settingsModel');
    const hwidDeviceService = require('./src/services/hwidDeviceService');
    const settings = await Settings.get();

    cacheService.updateTTL(settings);
    hwidDeviceService.updateFromSettings(settings);
    applyRateLimits(settings);

    // Marzban compat regex/secret are cached at module scope and must be
    // rebuilt whenever Settings.migration.marzban changes (path, secret,
    // enabled flag, salt mode).
    marzbanCompat.invalidate();
}
module.exports = { reloadSettings };

app.use('/api/files', subscriptionLimiter);
app.use('/api/info', subscriptionLimiter);
app.use('/api', subscriptionRoutes);

// Marzban legacy-link compatibility — middleware no-ops when disabled in
// settings. Mounted BEFORE panel/static handlers but AFTER /api so it never
// shadows real endpoints; in-handler regex further refuses blacklisted paths.
app.use(marzbanCompat);

app.use('/api/users', requireAuth, usersRoutes);
app.use('/api/nodes', requireAuth, nodesRoutes);
if (rebuildEnabled) {
    rebuildCascadeRouter = require('./src/routes/cascadeRebuild').routerForRebuild();
    app.use('/api/cascade', requireAuth, rebuildCascadeRouter);
}
app.use('/api/cascade/route-groups', requireAuth, cascadeRouteGroupsRoutes);
app.use('/api/cascade/topology-transfer-drafts', topologyTransferDraftsRoutes);
app.use('/api/cascade/topology', cascadeTopologyDeployRoutes);
app.use('/api/cascade/topology-test', rebuildEnabled ? rejectRebuildRoute
    : require('./src/routes/topologyTestActivation').createTopologyTestActivationRouter());
app.use('/api/cascade', requireAuth, cascadeRoutes);
app.use('/api/mcp', requireAuth, mcpRoutes);
app.use('/api/groups', requireAuth, groupsRoutes);

app.get('/api/stats', requireAuth, requireScope('stats:read'), async (req, res) => {
    try {
        const [usersTotal, usersEnabled, nodesTotal, nodesOnline] = await Promise.all([
            HyUser.countDocuments(),
            HyUser.countDocuments({ enabled: true }),
            HyNode.countDocuments(),
            HyNode.countDocuments({ status: 'online' }),
        ]);
        
        const nodes = await HyNode.find({ active: true }).select('name onlineUsers');
        const totalOnline = nodes.reduce((sum, n) => sum + (n.onlineUsers || 0), 0);
        
        res.json({
            users: { total: usersTotal, enabled: usersEnabled },
            nodes: { total: nodesTotal, online: nodesOnline },
            onlineUsers: totalOnline,
            nodesList: nodes.map(n => ({ name: n.name, online: n.onlineUsers })),
            lastSync: syncService.lastSyncTime,
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post('/api/sync', requireAuth, requireScope('sync:write'), async (req, res) => {
    if (syncService.isSyncing) {
        return res.status(409).json({ error: 'Sync already in progress' });
    }
    
    syncService.syncAllNodes().catch(err => {
        logger.error(`[API] Sync error: ${err.message}`);
    });
    
    res.json({ message: 'Sync started' });
});

app.post('/api/kick/:userId', requireAuth, requireScope('sync:write'), async (req, res) => {
    try {
        await syncService.kickUser(req.params.userId);
        await cacheService.clearDeviceIPs(req.params.userId);
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// ==================== API DOCS ====================

if (config.API_DOCS_ENABLED) {
    const { buildSpec } = require('./src/docs/openapi');
    const docsLanguageOptions = LANGUAGE_OPTIONS.map(({ code, label }) => ({ code, label }));
    const getDocsLanguage = (req) => normalizeLanguage(req.query?.lang) || 'en';

    // Serve spec in requested language (?lang=ru|en|zh-CN)
    app.get('/api/docs/openapi.json', (req, res) => {
        const lang = getDocsLanguage(req);
        res.json(buildSpec(lang));
    });

    app.get('/api/docs', (req, res) => {
        const lang = getDocsLanguage(req);
        const specUrl = `/api/docs/openapi.json?lang=${encodeURIComponent(lang)}`;
        const languageLinks = docsLanguageOptions.map(option => {
            const activeClass = option.code === lang ? ' active' : '';
            return `<a class="lang-toggle${activeClass}" href="/api/docs?lang=${encodeURIComponent(option.code)}">${option.label}</a>`;
        }).join('');

        res.send(`<!doctype html>
<html lang="${lang}">
  <head>
    <title>C³ CELERITY — API Reference</title>
    <meta charset="utf-8"/>
    <meta name="viewport" content="width=device-width, initial-scale=1"/>
    <style>
      body { margin: 0; }
      #lang-switch {
        position: fixed; top: 14px; right: 16px; z-index: 9999;
        display: flex; gap: 6px; font-family: sans-serif;
      }
      .lang-toggle {
        padding: 5px 12px; border-radius: 6px; border: 1px solid #a78bfa;
        background: #1e1e2e; color: #a78bfa; font-size: 13px;
        cursor: pointer; text-decoration: none;
      }
      .lang-toggle:hover,
      .lang-toggle.active { background: #2e2e3e; }
    </style>
  </head>
  <body>
    <nav id="lang-switch" aria-label="API docs language">${languageLinks}</nav>
    <script
      id="api-reference"
      data-url="${specUrl}"
      data-configuration='{"theme":"purple","layout":"modern"}'
    ></script>
    <script src="https://cdn.jsdelivr.net/npm/@scalar/api-reference"></script>
  </body>
</html>`);
    });

    logger.info('[Docs] API docs available at /api/docs');
}

// ==================== WEB PANEL ====================

app.use('/panel', panelRoutes);

// Public root: serves a configurable decoy/landing page (see homepageService).
// Hot path is in-memory only; no DB/disk reads per request.
app.get('/', (req, res) => homepageService.respond(req, res));
app.head('/', (req, res) => homepageService.respond(req, res));

// ==================== ERROR HANDLING ====================

// 404
app.use((req, res) => {
    if (req.path.startsWith('/api')) {
        res.status(404).json({ error: 'Not Found' });
    } else {
        res.status(404).send('404 - Not Found');
    }
});

// Error handler
app.use((err, req, res, next) => {
    logger.error(`[Error] ${err.message}`);
    const msg = process.env.NODE_ENV !== 'development' ? 'Internal Server Error' : err.message;
    if (req.path.startsWith('/api')) {
        res.status(500).json({ error: msg });
    } else {
        res.status(500).send('Internal Server Error');
    }
});

// ==================== START SERVER ====================

async function startServer() {
    try {
        await (databaseReady || connectMongo());
        if (shutdownPromise !== undefined) return;
        logger.info('[MongoDB] Connected');

        const { configureMainDrift, resetMainDrift } = require('./src/services/mainDrift');
        const db = mongoose.connection.db;
        configureMainDrift(db, { enabled: rebuildEnabled });
        // Wait only for the first bounded attempt. OFF writers never depend on
        // the reset ACK, and subsequent attempts do not gate startup.
        if (!rebuildEnabled) {
            await resetDisabledMainDrift(() => resetMainDrift(db, 'mode-disabled'));
        }
        if (shutdownPromise !== undefined) return;

        await l2tpRootLifecycle.startAfterDatabase();
        if (classicSettings || rebuildEnabled) {
            // The topology proof joins its own catalog, but classic models also
            // own required indexes. Join every admitted init before HTTP, even
            // when Mongo is still processing automatic DDL. allSettled retains
            // the drain barrier on failure; never initialize dormant models.
            const inits = await Promise.allSettled(Object.values(mongoose.models).map(model => model.$init).filter(Boolean));
            const failed = inits.find(result => result.status === 'rejected');
            if (failed) throw failed.reason;
        }
        if (shutdownPromise !== undefined) return;
        
        await cacheService.connect();
        if (shutdownPromise !== undefined) return;

        initSessionMiddleware();
        logger.info('[Redis] Session store initialized');

        // Migration: drop legacy unique index on ip (replaced by compound {ip, type} index)
        try {
            await mongoose.connection.collection('hynodes').dropIndex('ip_1');
            logger.info('[Migration] Dropped legacy ip_1 unique index from hynodes');
        } catch (_e) {
            // Index already dropped or never existed — safe to ignore
        }

        // Migration: rebuild compound {ip, type} unique index when it exists
        // without a partial filter expression. Virtual nodes have ip=null, so the
        // unique constraint must skip non-string ip values; Mongoose will not
        // rewrite an existing index with new options on its own.
        try {
            const indexes = await mongoose.connection.collection('hynodes').indexes();
            const ipType = indexes.find(idx => idx.name === 'ip_1_type_1');
            if (ipType && !ipType.partialFilterExpression) {
                await mongoose.connection.collection('hynodes').dropIndex('ip_1_type_1');
                logger.info('[Migration] Dropped legacy ip_1_type_1 (non-partial) index');
                await HyNode.syncIndexes();
                logger.info('[Migration] Recreated hynodes indexes with partialFilterExpression');
            }
        } catch (e) {
            logger.warn(`[Migration] hynodes index sync skipped: ${e.message}`);
        }

        // Migration: ensure all users have xrayUuid (for Xray VLESS support)
        const usersWithoutUuid = await HyUser.find({
            $or: [{ xrayUuid: { $exists: false } }, { xrayUuid: null }, { xrayUuid: '' }]
        }).select('_id');
        if (usersWithoutUuid.length > 0) {
            const crypto = require('crypto');
            const bulkOps = usersWithoutUuid.map(u => ({
                updateOne: {
                    filter: { _id: u._id },
                    update: { $set: { xrayUuid: crypto.randomUUID() } }
                }
            }));
            await HyUser.bulkWrite(bulkOps, { ordered: false });
            logger.info(`[Migration] Generated xrayUuid for ${usersWithoutUuid.length} existing users`);
        }

        // Migration: ensure all users have a non-public subscription token.
        const usersWithoutSubscriptionToken = await HyUser.find({
            $or: [
                { subscriptionToken: { $exists: false } },
                { subscriptionToken: null },
                { subscriptionToken: '' },
            ],
        }).select('_id userId');
        if (usersWithoutSubscriptionToken.length > 0) {
            const crypto = require('crypto');
            const bulkOps = usersWithoutSubscriptionToken.map(u => {
                const token = crypto.createHash('sha256')
                    .update(u.userId + crypto.randomBytes(8).toString('hex'))
                    .digest('hex')
                    .substring(0, 16);
                return {
                    updateOne: {
                        filter: { _id: u._id },
                        update: { $set: { subscriptionToken: token } },
                    },
                };
            });
            await HyUser.bulkWrite(bulkOps, { ordered: false });
            logger.info(`[Migration] Generated subscriptionToken for ${usersWithoutSubscriptionToken.length} existing users`);
        }

        // Migration: backfill xray.tlsSource for legacy Xray nodes that were
        // created before the TLS-source picker existed. Any TLS node without
        // an explicit source defaults to 'panel' — matches the new default
        // and keeps existing setups working without manual intervention.
        try {
            const tlsBackfill = await HyNode.updateMany(
                {
                    type: 'xray',
                    'xray.security': 'tls',
                    $or: [
                        { 'xray.tlsSource': { $exists: false } },
                        { 'xray.tlsSource': null },
                        { 'xray.tlsSource': '' },
                    ],
                },
                { $set: { 'xray.tlsSource': 'panel' } }
            );
            if (tlsBackfill?.modifiedCount > 0) {
                logger.info(`[Migration] Backfilled xray.tlsSource='panel' on ${tlsBackfill.modifiedCount} legacy node(s)`);
            }
        } catch (migErr) {
            logger.warn(`[Migration] Xray tlsSource backfill warning: ${migErr.message}`);
        }

        // Migration: mark onboarding as completed for existing installations
        // Prevents the wizard from showing to users who already have nodes set up
        try {
            const Settings = require('./src/models/settingsModel');
            const existingSettings = await Settings.get();
            if (!existingSettings.deployment?.completed && await HyNode.exists({ active: { $ne: false } })
                .read('primary').readConcern('majority').maxTimeMS(5000)) {
                // A saved inactive card is not an installed legacy node. A
                // wizard receipt (including interrupted publication) wins
                // over the legacy shortcut even when a card is already active.
                const ack = await Settings.updateOne({ _id: 'settings', 'deployment.completed': { $ne: true },
                    'deployment.setupTask': { $exists: false } }, { $set: { 'deployment.completed': true,
                    'deployment.completedAt': new Date() } }, { writeConcern: { w: 'majority' }, timeoutMS: 5000 });
                if (ack.acknowledged && ack.matchedCount === 1) logger.info('[Migration] Marked onboarding as completed (existing installation detected)');
            }
        } catch (migErr) {
            logger.warn(`[Migration] Deployment migration warning: ${migErr.message}`);
        }

        const hwidBackfill = await HyUser.updateMany(
            { hwidMode: { $exists: false } },
            { $set: { hwidMode: 'inherit', hwidEnforceFrom: null } }
        );
        if (hwidBackfill.modifiedCount > 0) {
            logger.info(`[Migration] HWID defaults applied to ${hwidBackfill.modifiedCount} users`);
        }

        require('./src/models/userDeviceModel');

        await reloadSettings();
        await homepageService.init();

        // Boot catchup + arm next-fire-time timer for subscription expiry.
        // Also sweeps over-traffic users one time (migration of dirty state).
        await expireScheduler.init();
        if (shutdownPromise !== undefined) return;
        
        const PORT = process.env.PORT || 3000;
        const useCaddy = process.env.USE_CADDY === 'true';
        
        if (useCaddy) {
            const http = require('http');
            const server = http.createServer(app);
            
            setupWebSocketServer(server);
            activeServers.push(server);
            
            server.listen(...(classicSettings ? [PORT, classicSettings.listenAddress] : [PORT]), () => {
                logger.info(`[Server] HTTP listening on port ${PORT} (behind Caddy)`);
                logger.info(`[Server] Panel: https://${config.PANEL_DOMAIN}/panel`);
            });
        } else {
            // Standalone HTTPS via Greenlock (requires a real public domain
            // and reachable ports 80/443 for the ACME challenge).
            // For local HTTP-only testing use USE_CADDY=true (docker-compose.local.yml).
        logger.info(`[Server] Starting HTTPS for ${config.PANEL_DOMAIN}`);
        
        const Greenlock = require('@root/greenlock-express');
            const greenlockDir = path.join(__dirname, 'greenlock.d');
            
            const livePath = path.join(greenlockDir, 'live', config.PANEL_DOMAIN);
            if (!fs.existsSync(livePath)) {
                fs.mkdirSync(livePath, { recursive: true });
            }
            
            const configPath = path.join(greenlockDir, 'config.json');
        try {
            const glConfig = JSON.parse(fs.readFileSync(configPath, 'utf8'));
            const siteExists = glConfig.sites.some(s => s.subject === config.PANEL_DOMAIN);
            
            if (!siteExists) {
                glConfig.sites.push({
                    subject: config.PANEL_DOMAIN,
                    altnames: [config.PANEL_DOMAIN],
                });
            }
            glConfig.defaults.subscriberEmail = config.ACME_EMAIL;
                glConfig.defaults.store = {
                    module: 'greenlock-store-fs',
                    basePath: greenlockDir,
                };
            fs.writeFileSync(configPath, JSON.stringify(glConfig, null, 2));
        } catch (err) {
                logger.warn(`[Greenlock] Config error: ${err.message}`);
        }
        
            const glInstance = Greenlock.init({
            packageRoot: __dirname,
                configDir: greenlockDir,
            maintainerEmail: config.ACME_EMAIL,
            cluster: false,
                staging: false,
            });
            
            glInstance.ready((glx) => {
            if (shutdownPromise !== undefined) return;
            const httpServer = glx.httpServer();
            activeServers.push(httpServer);
            httpServer.listen(80, () => {
                    logger.info('[Server] HTTP listening on port 80');
            });
            
            const httpsServer = glx.httpsServer(null, app);
            setupWebSocketServer(httpsServer);
            activeServers.push(httpsServer);
            
            httpsServer.listen(443, () => {
                logger.info('[Server] HTTPS listening on port 443');
                logger.info(`[Server] Panel: https://${config.PANEL_DOMAIN}/panel`);
            });
        });
        }
        
            // Cron jobs
        setupCronJobs();

        // Access-logs spool processor. Always started: it is idle when the spool
        // is empty (feature off / ClickHouse not configured) and picks up batches
        // immediately once collection is enabled, without needing a restart.
        try {
            require('./src/services/accessLogs/processService').start();
        } catch (e) {
            logger.warn(`[AccessLogs] processor start skipped: ${e.message}`);
        }

        // Ensure the ClickHouse schema exists on boot when credentials are set,
        // so the pipeline can insert immediately. Idempotent (IF NOT EXISTS) and
        // best-effort: a missing/unreachable ClickHouse just logs and retries on
        // the next settings save.
        setTimeout(async () => {
            try {
                const clickhouse = require('./src/services/accessLogs/clickhouseService');
                if (await clickhouse.isConfigured()) {
                    await clickhouse.ensureSchema();
                }
            } catch (e) {
                logger.warn(`[AccessLogs] ClickHouse schema ensure at boot skipped: ${e.message}`);
            }
        }, 15 * 1000);

        // Crash recovery: if the panel died mid-reconcile the access-logs state
        // stays stuck in a transitional value. Re-run reconciliation once on
        // boot (delayed so nodes/DB settle first); it is a no-op fast path when
        // every node already matches the desired config.
        setTimeout(async () => {
            try {
                const Settings = require('./src/models/settingsModel');
                const s = await Settings.get();
                const state = s?.accessLogs?.state;
                if (state === 'enabling' || state === 'disabling' || state === 'error') {
                    logger.info(`[AccessLogs] state '${state}' at boot — resuming reconciliation`);
                    await require('./src/services/accessLogs/provisionService').reconcileAll();
                }
            } catch (e) {
                logger.warn(`[AccessLogs] boot reconcile skipped: ${e.message}`);
            }
        }, 30 * 1000);
        classicStartupComplete = true;

    } catch (err) {
        logger.error(`[Server] Startup failed: ${err.message}`);
        await shutdown('startupFailure');
    }
}

function setupWebSocketServer(server) {
    const wssTerminal = new WebSocketServer({ noServer: true });
    const wssLogs = new WebSocketServer({ noServer: true });
    const wssBroadcast = new WebSocketServer({ noServer: true });
    const sshTerminal = require('./src/services/sshTerminal');
    const BroadcastSession = require('./src/services/broadcastTerminal');
    const crypto = require('crypto');
    
    server.on('upgrade', (request, socket, head) => {
        const pathname = request.url;
        const wss = pathname?.startsWith('/ws/terminal/') ? wssTerminal
            : pathname === '/ws/logs' ? wssLogs : pathname === '/ws/broadcast' ? wssBroadcast : null;
        if (!wss) return socket.destroy();

        const transport = new AbortController();
        const disconnect = () => transport.abort();
        socket.once('close', disconnect);
        socket.once('end', disconnect);
        socket.on('error', disconnect);
        const unbind = () => {
            socket.off('close', disconnect);
            socket.off('end', disconnect);
            socket.off('error', disconnect);
        };
        const refuse = (status) => {
            if (!transport.signal.aborted && !socket.destroyed) {
                socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
            } else socket.destroy();
        };

        const fakeRes = {
            writeHead: () => {},
            end: () => {},
            write: () => {},
            getHeader: () => {},
            setHeader: () => {},
        };

        if (!sessionMiddleware) return refuse('503 Service Unavailable');
        sessionMiddleware(request, fakeRes, async (err) => {
            if (err) return refuse('503 Service Unavailable');
            let lease, upgraded = false;
            try {
                lease = await panelAdminSessions.acquireRequestLease(request, transport.signal);
                if (!lease || lease.signal.aborted || socket.destroyed || transport.signal.aborted) return refuse('401 Unauthorized');
                request.adminLease = lease;
                wss.handleUpgrade(request, socket, head, (ws) => {
                    upgraded = true;
                    const revoked = () => ws.terminate();
                    lease.signal.addEventListener('abort', revoked, { once: true });
                    const closed = () => {
                        lease.signal.removeEventListener('abort', revoked);
                        lease.close();
                    };
                    ws.once('close', closed);
                    ws.once('error', () => lease.close());
                    wss.emit('connection', ws, request);
                });
            } catch {
                if (!lease) return refuse('503 Service Unavailable');
                lease.close();
                socket.destroy();
            } finally {
                if (upgraded) unbind();
                else lease?.close();
            }
        });
    });
    
    // SSH Terminal WebSocket
    wssTerminal.on('connection', async (ws, req) => {
        const urlParts = req.url.split('/');
        const nodeId = urlParts[urlParts.length - 1];
        const sessionId = crypto.randomUUID();
        const { signal } = req.adminLease;
        const live = () => !signal.aborted && ws.readyState === 1;
        
        logger.info(`[WS] SSH terminal for node ${nodeId}`);
        
        try {
            const node = await HyNode.findById(nodeId);
            if (!live()) return;
            
            if (!node) {
                ws.send(JSON.stringify({ type: 'error', message: 'Node not found' }));
                ws.close();
                return;
            }
            
            if (!node.ssh?.password && !node.ssh?.privateKey) {
                ws.send(JSON.stringify({ type: 'error', message: 'SSH credentials not configured' }));
                ws.close();
                return;
            }
            
            await sshTerminal.createSession(sessionId, node, ws, { signal });
            if (!live()) return;
            ws.send(JSON.stringify({ type: 'connected', sessionId }));
            
            ws.on('message', (message) => {
                if (!live()) return;
                try {
                    const msg = JSON.parse(message.toString());
                    
                    switch (msg.type) {
                        case 'input':
                            sshTerminal.write(sessionId, msg.data);
                            break;
                        case 'resize':
                            sshTerminal.resize(sessionId, msg.cols, msg.rows);
                            break;
                    }
                } catch (err) {
                    logger.error(`[WS] Error: ${err.message}`);
                }
            });
            
        } catch (error) {
            if (!live()) return;
            logger.error(`[WS] Terminal error: ${error.message}`);
            ws.send(JSON.stringify({ type: 'error', message: error.message }));
            ws.close();
        }
    });
    
    // Broadcast Terminal WebSocket
    wssBroadcast.on('connection', async (ws, req) => {
        logger.info(`[WS] Broadcast terminal connected`);
        const { signal } = req.adminLease;
        const live = () => !signal.aborted && ws.readyState === 1;

        const safeSend = (data) => {
            if (live()) ws.send(JSON.stringify(data));
        };

        const session = new BroadcastSession(ws, { signal });
        safeSend({ type: 'ready' });

        ws.on('message', async (message) => {
            if (!live()) return;
            try {
                const msg = JSON.parse(message.toString());

                if (msg.type === 'exec') {
                    const command = (msg.command || '').trim();
                    const timeoutMs = typeof msg.timeout === 'number' ? msg.timeout * 1000 : undefined;

                    let nodeIds = msg.nodeIds;
                    let nodes;

                    if (nodeIds === 'all') {
                        nodes = await HyNode.find({}).lean();
                    } else if (Array.isArray(nodeIds) && nodeIds.length > 0) {
                        nodes = await HyNode.find({ _id: { $in: nodeIds } }).lean();
                    } else {
                        safeSend({ type: 'error', message: 'No nodes specified' });
                        return;
                    }

                    if (!live()) return;
                    // Filter to nodes with SSH credentials, deduplicate by IP
                    const seenIps = new Set();
                    nodes = nodes.filter((n) => {
                        if (!n.ssh?.password && !n.ssh?.privateKey) return false;
                        if (seenIps.has(n.ip)) return false;
                        seenIps.add(n.ip);
                        return true;
                    });

                    if (nodes.length === 0) {
                        safeSend({ type: 'error', message: 'No nodes with SSH credentials found' });
                        return;
                    }

                    logger.info(`[WS] Broadcast exec: "${command.substring(0, 100)}" on ${nodes.length} nodes`);
                    await session.exec(nodes, command, timeoutMs);

                } else if (msg.type === 'cancel') {
                    session.cancel();
                }
            } catch (err) {
                if (!live()) return;
                logger.error(`[WS] Broadcast error: ${err.message}`);
                safeSend({ type: 'error', message: err.message });
            }
        });

    });

    // Real-time Logs WebSocket
    wssLogs.on('connection', (ws, req) => {
        logger.info(`[WS] Logs stream connected`);
        const { signal } = req.adminLease;
        
        // Send recent logs buffer on connect
        const recentLogs = logger.getRecentLogs();
        ws.send(JSON.stringify({ type: 'history', logs: recentLogs }));
        
        // Subscribe to new logs
        const onLog = (logEntry) => {
            if (!signal.aborted && ws.readyState === 1) { // WebSocket.OPEN
                ws.send(JSON.stringify({ type: 'log', ...logEntry }));
            }
        };
        
        logger.logEmitter.on('log', onLog);
        
        signal.addEventListener('abort', () => {
            logger.logEmitter.off('log', onLog);
            logger.info(`[WS] Logs stream disconnected`);
        }, { once: true });
    });
    
    logger.info('[WS] WebSocket server initialized (terminal + logs)');
}

function setupCronJobs() {
    if (classicCronStopping) return;

    // Join every admitted Reality Guard tick before closing its dependencies.
    // The guard checks only explicitly configured nodes and owns no startup timer.
    scheduleCronJob('*/15 * * * *', async () => {
        try {
            if (await require('./src/models/realityGuardPolicy').isGloballyEnabled() !== true) {
                realityGuard?.pause();
                return;
            }
            if (classicCronStopping) return;
            realityGuard ??= require('./src/services/realityGuardService').createRuntimeRealityGuard();
            await realityGuard.checkAll();
        } catch {
            realityGuard?.pause();
            logger.warn('[Cron] Reality Guard unavailable');
        }
    });
    // Independent of the legacy minute health chain: node checks must not
    // delay reverse evidence or cause it to inherit any write/SSH fallback.
    if (rebuildEnabled) scheduleCronJob('15,45 * * * * *', async () => {
        try {
            await require('./src/services/cascadeService').healthCheckRebuildReverse();
        } catch {
            logger.warn('[Cron] Rebuild reverse observation sweep failed');
        }
    });
    // Refresh log evidence every 5s without resetting traffic counters. Publish
    // the union with recent traffic to both the node counts and the users cache.
    scheduleCronJob('*/5 * * * * *', async () => {
        try {
            await syncService.collectXrayAgentOnlineStates();
        } catch (error) {
            logger.error(`[Cron] Xray online collection failed: ${error.message}`);
        }
    });

    // Collect traffic stats separately; this is heavier and must not gate the
    // users-list online lamp.
    scheduleCronJob('*/30 * * * * *', async () => {
        try {
            logger.debug('[Cron] Collecting live stats');
            await syncService.collectAllStats();
        } catch (error) {
            logger.error(`[Cron] Live stats collection failed: ${error.message}`);
        }
    });

    clearClientConnectionsOnStop = () => syncService.clearXrayClientConnections?.();
    scheduleCronJob('*/15 * * * * *', async () => {
        try {
            await syncService.collectXrayClientConnections();
        } catch {
            logger.error('[Cron] Xray client connections collection failed');
        }
    });

    // Save stats snapshot for charts every 5 minutes
    scheduleCronJob('*/5 * * * *', async () => {
        try {
            await statsService.saveHourlySnapshot();
        } catch (error) {
            logger.error(`[Cron] Stats snapshot failed: ${error.message}`);
        }
    });
    
    // Health check every minute
    scheduleCronJob('* * * * *', async () => {
        try {
            await syncService.healthCheck();
        } catch (error) {
            logger.error(`[Cron] Health check failed: ${error.message}`);
        }
        try {
            const cascadeService = require('./src/services/cascadeService');
            await cascadeService.healthCheckAll();
        } catch (error) {
            logger.error(`[Cron] Cascade health check failed: ${error.message}`);
        }
        try {
            await require('./src/services/diskMonitorService').check();
        } catch (error) {
            logger.error(`[Cron] Disk monitor failed: ${error.message}`);
        }
    });

    // Panel cert rotation watcher — every 5 minutes.
    // Detects fresh LE cert on disk (Caddy/Greenlock) and re-pushes config.json
    // to every Xray node that masquerades under the panel domain so the inline
    // PEM stays in sync. No-op for setups without a panel domain.
    // Also runs the expire-scheduler watchdog as a safety net in case the
    // in-process timer was dropped by an unexpected fault.
    scheduleCronJob('*/5 * * * *', async () => {
        try {
            await syncService.checkPanelCertRotation();
        } catch (error) {
            logger.error(`[Cron] Panel cert rotation watcher failed: ${error.message}`);
        }
        try {
            await expireScheduler.processExpired();
            // Re-arm in case the in-process timer was lost (e.g. unhandled
            // crash, missed save without notify). Cheap: single index-covered findOne.
            await expireScheduler.scheduleNext();
        } catch (error) {
            logger.error(`[Cron] Expire watchdog failed: ${error.message}`);
        }
    });
    
    // Save daily snapshot every hour
    scheduleCronJob('0 * * * *', async () => {
        try {
            logger.debug('[Cron] Saving daily stats snapshot');
            await statsService.saveDailySnapshot();
        } catch (error) {
            logger.error(`[Cron] Daily snapshot failed: ${error.message}`);
        }
    });
    
    // Save monthly snapshot and cleanup at 00:05
    scheduleCronJob('5 0 * * *', async () => {
        try {
            logger.info('[Cron] Saving monthly stats snapshot');
            await statsService.saveMonthlySnapshot();
            await statsService.cleanup();
        } catch (error) {
            logger.error(`[Cron] Monthly maintenance failed: ${error.message}`);
        }
    });

    // Flush yesterday's UA client stats from Redis to MongoDB at 00:15
    scheduleCronJob('15 0 * * *', async () => {
        try {
            const uaStatsService = require('./src/services/uaStatsService');
            await uaStatsService.flushYesterday();
            await uaStatsService.cleanup();
        } catch (error) {
            logger.error(`[Cron] UA stats flush failed: ${error.message}`);
        }
    });
    
    // Access-logs retention is enforced natively by the ClickHouse TTL on the
    // access_events table (set via settings), so the panel runs no retention job.

    // Clean inactive HWID device rows (daily 03:30)
    scheduleCronJob('30 3 * * *', async () => {
        try {
            const Settings = require('./src/models/settingsModel');
            const hwidDeviceService = require('./src/services/hwidDeviceService');
            const settings = await Settings.get();
            const days = settings?.subscription?.happ?.hwid?.inactiveDeviceCleanupDays ?? 90;
            await hwidDeviceService.cleanupStale(days);
        } catch (error) {
            logger.error(`[Cron] HWID device cleanup failed: ${error.message}`);
        }
    });
    
    // Clean old logs daily at 3:00
    scheduleCronJob('0 3 * * *', () => {
        try {
            logger.info('[Cron] Cleaning old logs');
            cleanOldLogs(30);
        } catch (error) {
            logger.error(`[Cron] Log cleanup failed: ${error.message}`);
        }
    });
    
    // Check for scheduled backup every hour
    scheduleCronJob('0 * * * *', async () => {
        try {
            await backupService.scheduledBackup();
        } catch (error) {
            logger.error(`[Cron] Scheduled backup failed: ${error.message}`);
        }
    });
    
    // Initial health check and stats snapshot after 5 seconds
    initialCheckTimer = setTimeout(() => runCronJob(async () => {
        try {
            logger.info('[Startup] Checking nodes status');
            await syncService.healthCheck();
            
            // Initial stats snapshot
            await statsService.saveHourlySnapshot();
            logger.info('[Startup] Initial stats snapshot saved');
        } catch (error) {
            logger.error(`[Startup] Initial checks failed: ${error.message}`);
        }
    }), 5000);
}

/**
 * Clean logs older than N days
 */
function cleanOldLogs(days) {
    try {
        const logsDir = classicSettings?.logsDirectory || path.join(__dirname, 'logs');
        
        if (!fs.existsSync(logsDir)) {
            return;
        }
        
        const files = fs.readdirSync(logsDir);
        const now = Date.now();
        const maxAge = days * 24 * 60 * 60 * 1000;
        
        // Active Winston files (skip)
        const activeFiles = ['error.log', 'combined.log'];
        for (let i = 1; i <= 5; i++) {
            activeFiles.push(`combined${i}.log`);
        }
        
        let deleted = 0;
        
        files.forEach(file => {
            if (activeFiles.includes(file)) {
                return;
            }
            
            const filePath = path.join(logsDir, file);
            const stats = fs.statSync(filePath);
            
            if (now - stats.mtime.getTime() > maxAge) {
                fs.unlinkSync(filePath);
                deleted++;
                logger.info(`[Cleanup] Deleted old log: ${file}`);
            }
        });
        
        if (deleted > 0) {
            logger.info(`[Cleanup] Removed ${deleted} old log files`);
        }
    } catch (err) {
        logger.error(`[Cleanup] Failed to clean logs: ${err.message}`);
    }
}

// Graceful shutdown
// node-cron.stop() cancels future ticks, not callbacks already awaiting node I/O.
// Admit the complete callback before it starts and join it before SSH/Redis/Mongo
// close, including a Redis write reached only after that node I/O completes.
const classicCronTasks = new Set();
const classicCronRuns = new Set();
let classicCronStopping = false;
let classicCronStopPromise;
let initialCheckTimer;
let realityGuard;
let clearClientConnectionsOnStop;
function runCronJob(work) {
    if (classicCronStopping) return Promise.resolve();
    const run = Promise.resolve().then(work);
    classicCronRuns.add(run);
    const settled = () => classicCronRuns.delete(run);
    run.then(settled, settled);
    return run;
}
function scheduleCronJob(expression, work) {
    if (classicCronStopping) return;
    classicCronTasks.add(cron.schedule(expression, () => runCronJob(work)));
}
function stopCronJobs() {
    if (classicCronStopPromise !== undefined) return classicCronStopPromise;
    classicCronStopping = true;
    clearTimeout(initialCheckTimer);
    // All stop attempts and admitted callbacks settle before a failure escapes.
    classicCronStopPromise = Promise.allSettled([
        Promise.resolve().then(() => realityGuard?.drain()),
        ...[...classicCronTasks].map(task => Promise.resolve().then(() => task.stop())),
        ...classicCronRuns,
    ]).then(results => {
        clearClientConnectionsOnStop?.();
        const failed = results.find(result => result.status === 'rejected');
        if (failed) throw failed.reason;
    });
    return classicCronStopPromise;
}
const activeServers = [];
// The HTTP grace period is NOT a worker-drain deadline. Remote commands can
// take 120-600s, with multiple commands per operation. The outer supervisor's
// stop timeout must exceed this bounded local drain budget. Expiry is uncertain,
// never a successful restart or evidence that remote writers have stopped.
const HTTP_CLOSE_GRACE_MS = 10000;
const SHUTDOWN_DEADLINE_MS = 30 * 60 * 1000;
const MAIN_DRIFT_MODE_RETRY_MS = 30_000;

let shutdownPromise;
let shutdownExitCode = 0;
let mainDriftModeReset;
let mainDriftModeRetry;

async function resetDisabledMainDrift(reset) {
    if (shutdownPromise !== undefined) return;
    // Register the admitted attempt before invoking the DB and make its
    // uncertain outcome advisory even when shutdown is already joining it.
    mainDriftModeReset = Promise.resolve().then(async () => {
        if (shutdownPromise !== undefined) return true;
        try {
            await reset();
            return true;
        } catch {
            logger.warn('[MainDrift] Disabled-mode reset not confirmed (C3_MAIN_DRIFT_MARK_UNCONFIRMED)');
            return false;
        }
    });
    const confirmed = await mainDriftModeReset;
    mainDriftModeReset = undefined;
    if (!confirmed && shutdownPromise === undefined) {
        mainDriftModeRetry = setTimeout(() => {
            mainDriftModeRetry = undefined;
            void resetDisabledMainDrift(reset);
        }, MAIN_DRIFT_MODE_RETRY_MS);
        mainDriftModeRetry.unref();
    }
}

function shutdown(signal) {
    if (signal === 'uncaughtException' || signal === 'startupFailure') shutdownExitCode = 1;
    if (shutdownPromise !== undefined) return shutdownPromise;
    clearTimeout(mainDriftModeRetry);
    mainDriftModeRetry = undefined;
    // A bootstrap signal can arrive during route-import yields, before the
    // lifecycle starts. Join the same admitted automatic DDL on this path too.
    const admittedInits = Object.values(mongoose.models).map(model => model.$init).filter(Boolean);
    const admittedModeReset = mainDriftModeReset;
    logger.info(`[Server] ${signal} received, shutting down...`);
    let expired = false;
    const deadline = setTimeout(() => {
        expired = true;
        logger.error('[Server] Shutdown deadline exceeded; remote completion is uncertain. Retain durable admissions/locks for authoritative recovery.');
        process.exit(1);
    }, SHUTDOWN_DEADLINE_MS);
    // Keep this deadline referenced: an unresolved Promise is not an event-loop
    // handle, and must not permit a silent successful exit before the drain.
    shutdownPromise = Promise.resolve().then(async () => {
        sshPool.beginDrain();
        const cronStopped = stopCronJobs();
        const restoreStopped = backupService.stopRestoreWrites();
        const serversClosed = Promise.all(activeServers.map(server => new Promise((resolve, reject) => {
            const grace = setTimeout(() => {
                shutdownExitCode = 1;
                logger.error('[Server] HTTP close grace exceeded; closing connections while supervised workers continue draining');
                server.closeAllConnections?.();
                resolve();
            }, HTTP_CLOSE_GRACE_MS);
            try {
                server.close(error => {
                    clearTimeout(grace);
                    if (error && error.code !== 'ERR_SERVER_NOT_RUNNING') reject(error);
                    else resolve();
                });
            } catch (error) {
                clearTimeout(grace);
                reject(error);
            }
        })));
        // Stop worker admission immediately, not after HTTP keepalives or WS
        // clients close. Keep Mongo/Redis open until the supervised drain joins.
        const drains = await Promise.allSettled([
            serversClosed, l2tpRootLifecycle.stop(), Promise.allSettled(admittedInits), cronStopped, restoreStopped,
            admittedModeReset,
        ]);
        if (expired) return;
        // SSH is a dependency of the worker drain, not an independent signal
        // subscriber. A joined failed drain still must never report success.
        sshPool.closeAll();
        const failedDrain = drains.find(result => result.status === 'rejected');
        if (failedDrain) throw failedDrain.reason;
        const rejectedInit = drains[2].value.find(result => result.status === 'rejected');
        if (rejectedInit) {
            shutdownExitCode = 1;
            logger.error('[Server] Admitted schema initialization failed during shutdown:', rejectedInit.reason);
        }
        if (drains[1].value?.drainUncertain === true) {
            shutdownExitCode = 1;
            logger.error('[Server] Worker drain joined with unresolved ownership; retain durable admissions/locks for authoritative recovery.');
        }
        if (cacheService.isConnected()) await cacheService.redis.quit();
        await mongoose.disconnect();
        clearTimeout(deadline);
        process.exit(shutdownExitCode);
    }).catch(error => {
        clearTimeout(deadline);
        logger.error('[Server] Shutdown failed; remote completion is uncertain; retain durable admissions/locks:', error);
        process.exit(1);
    });
    return shutdownPromise;
}

for (const [signal, handler] of bootstrapSignalHandlers) process.off(signal, handler);
for (const sig of ['SIGTERM', 'SIGINT']) {
    // Repeated signals join the same bounded drain rather than bypassing it.
    process.on(sig, () => { shutdown(sig); });
}

process.on('unhandledRejection', (reason) => {
    logger.error('[Process] Unhandled rejection:', reason);
});

process.on('uncaughtException', (err) => {
    logger.error('[Process] Uncaught exception:', err);
    shutdown('uncaughtException').catch(() => process.exit(1));
});

// End graceful shutdown registration; application bootstrap remains async.
if (bootstrapSignal) await shutdown(bootstrapSignal);
else await startServer();
}

assembleApplication().catch(async error => {
    logger.error('[Server] Application assembly failed:', error);
    await drainBootstrap(true);
});
