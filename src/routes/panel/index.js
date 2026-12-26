/**
 * Panel routes aggregator.
 * Mounts sub-routers for auth, nodes, users, settings, system, and modules.
 */

const express = require('express');
const rateLimit = require('express-rate-limit');
const { isRebuildEnabled, rejectRebuildRoute } = require('../../services/rebuildMode');

const l2tpModuleEntry = require('../../modules/relay-l2tp');
const {
    createL2tpRouteBindings,
    l2tpActiveHostProvider,
} = require('../../modules/l2tpActiveHostProvider');
const { checkIpWhitelist, requireAuth, requireOnboarding, render } = require('./helpers');
const { issuePanelCsrfToken, requirePanelCsrf } = require('./csrf');
const { submitRemoval, cancelRemoval } = require('./rebuildRelayRemove');
const { accountHandler } = require('./rebuildRelayAccounts');
const { readSetupCardJournal } = require('../../services/panelOperationObserver');
const { setupOperationEvents, setupOperationJournal } = require('./setupOperationEvents');
const { mountEvents: mountWizardSetupEvents } = require('./onboardingSetupRoutes');

const authRoutes = require('./auth');
const wizardRoutes = require('./wizard');
const nodesRoutes = require('./nodes');
const usersRoutes = require('./users');
const settingsRoutes = require('./settings');
const adminAccountsRoutes = require('./admins');
const systemRoutes = require('./system');
const migrationRoutes = require('./migration');
const accessLogsRoutes = require('./accessLogs');

const l2tpRateLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 10,
    standardHeaders: true,
    legacyHeaders: false,
});

function exposePanelCsrfToken(req, res, next) {
    if (req.session?.authenticated) {
        res.locals.csrfToken = issuePanelCsrfToken(req);
    }
    next();
}

function renderL2tpPage(res, data) {
    return render(res, 'l2tp', data);
}

function createPanelRouter({
    activeHostProvider = l2tpActiveHostProvider,
    l2tpModuleEntry: injectedL2tpModuleEntry = l2tpModuleEntry,
    l2tpRateLimiter: injectedL2tpRateLimiter = l2tpRateLimiter,
    renderL2tpPage: injectedRenderL2tpPage = renderL2tpPage,
    rebuildL2tpOverview,
    rebuildRelayAdmission,
} = {}) {
    const router = express.Router();
    const rebuildEnabled = isRebuildEnabled();
    const rebuildL2tp = rebuildEnabled ? require('./rebuildL2tp').createRoutes(rebuildL2tpOverview, rebuildRelayAdmission) : null;

    // Cache control must be set even if a guard denies the request.
    rebuildL2tp?.mountNoStore(router);
    const installProgress = rebuildEnabled ? require('./rebuildRelayInstallProgress') : null;
    if (installProgress) router.all(installProgress.path, (_req, res, next) => {
        res.set('Cache-Control', 'no-store');
        next();
    });

    // Also cover refusals before the node router (IP/session/onboarding).
    const setupEventsPath = '/nodes/:id/setup/:operationId/events';
    const setupJournalPath = '/nodes/:id/setup/:operationId/journal';
    router.all(['/nodes/:id/setup-identity', '/nodes/:id/setup', setupEventsPath, setupJournalPath], (_req, res, next) => {
        res.set('Cache-Control', 'no-store');
        next();
    });
    router.use('/wizard/progress', (_req, res, next) => {
        res.set('Cache-Control', 'no-store');
        res.set('Referrer-Policy', 'no-referrer');
        next();
    });

    // IP whitelist applies to all panel routes
    router.use(checkIpWhitelist);

    // Exact session-owned reads do not issue CSRF tokens or redirect to login
    // or onboarding. The scoped readers refuse before opening a stream.
    router.get(setupEventsPath, setupOperationEvents(readSetupCardJournal));
    router.get(setupJournalPath, setupOperationJournal(readSetupCardJournal));
    mountWizardSetupEvents(router);

    rebuildL2tp?.mountOverview(router, exposePanelCsrfToken);
    rebuildL2tp?.mountReconcile(router, injectedL2tpRateLimiter);
    if (rebuildEnabled) router.use(['/l2tp', '/nodes/:id/l2tp'], rejectRebuildRoute);

    // Auth routes are public (login, setup, totp, logout)
    router.use('/', authRoutes);

    // Authenticated templates and scripts can submit the session-bound CSRF token.
    router.use('/', exposePanelCsrfToken);

    rebuildL2tp?.mountReveals(router);
    rebuildL2tp?.mountAccountExits(router, injectedL2tpRateLimiter);
    rebuildL2tp?.mountAdmission(router, injectedL2tpRateLimiter);
    rebuildL2tp?.mountRetire(router, injectedL2tpRateLimiter);
    rebuildL2tp?.mountInstallRecovery(router, injectedL2tpRateLimiter);
    rebuildL2tp?.mountMainReattest(router, injectedL2tpRateLimiter);

    // Wizard routes require auth but bypass requireOnboarding (they ARE the onboarding)
    router.use('/', requireAuth, wizardRoutes);

    // All other routes require authentication and completed onboarding
    if (rebuildEnabled) {
        router.get('/nodes/:id', (_req, res, next) => {
            res.locals.rebuildRemovalLimiter = injectedL2tpRateLimiter;
            next();
        });
    }
    router.use('/', requireAuth, requireOnboarding, nodesRoutes);
    router.use('/', requireAuth, requireOnboarding, usersRoutes);
    router.use('/', requireAuth, requireOnboarding, settingsRoutes);
    router.use('/settings/admins', requireAuth, requireOnboarding, adminAccountsRoutes);
    router.use('/', requireAuth, requireOnboarding, systemRoutes);
    router.use('/', requireAuth, requireOnboarding, migrationRoutes);
    router.use('/', requireAuth, requireOnboarding, accessLogsRoutes);

    if (rebuildEnabled) {
        const { observedRoute, dispositionFor } = installProgress;
        const sameNode = (req, body) => body.nodeId === req.params.id;
        const removed = dispositionFor(['not_installed'], sameNode);
        const canceled = dispositionFor([]);
        router.get(installProgress.path, requireAuth, requireOnboarding, installProgress.handler());

        // Same panel IP whitelist, authenticated session, onboarding, CSRF and
        // rate limiter as the stock installer. No API-key-only install route.
        router.post('/rebuild/relays/:id/l2tp/install', requireAuth, requireOnboarding,
            requirePanelCsrf, injectedL2tpRateLimiter, observedRoute('l2tp-install', rebuildL2tp.installRelay,
                dispositionFor(['installed'], sameNode)));
        router.post('/rebuild/relays/:id/l2tp/remove', requireAuth, requireOnboarding,
            requirePanelCsrf, injectedL2tpRateLimiter, observedRoute('l2tp-remove', submitRemoval,
                (req, res, body) => res.statusCode === 303 && res.getHeader('Location') === '/panel/l2tp' ? 'succeeded'
                    : removed(req, res, body)));
        router.post('/rebuild/relays/:id/l2tp/remove/cancel', requireAuth, requireOnboarding,
            requirePanelCsrf, injectedL2tpRateLimiter, observedRoute('l2tp-cancel', cancelRemoval,
                (req, res, body) => res.statusCode === 303 && res.getHeader('Location') === '/panel/nodes' ? 'succeeded'
                    : canceled(req, res, body)));
        for (const [action, status] of [['create', 'created'], ['disable', 'disabled'], ['delete', 'deleted']]) {
            router.post(`/rebuild/relays/l2tp/accounts/${action}`, requireAuth, requireOnboarding,
                requirePanelCsrf, injectedL2tpRateLimiter, observedRoute('l2tp-accounts', accountHandler(action),
                    dispositionFor([status, 'canceled'], (req, body) => body.login === req.body.login)));
        }
        return router;
    }

    const routeBindings = createL2tpRouteBindings(activeHostProvider);
    injectedL2tpModuleEntry.registerRoutes({
        panelRouter: router,
        l2tpService: routeBindings.l2tpService,
        stateManagementService: routeBindings.stateManagementService,
        userManagementService: routeBindings.userManagementService,
        simpleService: routeBindings.simpleService,
        requireAuth,
        requireOnboarding,
        csrf: requirePanelCsrf,
        rateLimiter: injectedL2tpRateLimiter,
        loadPanelOverview: routeBindings.loadPanelOverview,
        renderPage: injectedRenderL2tpPage,
    });

    return router;
}

const router = createPanelRouter();
Object.defineProperties(router, {
    createPanelRouter: { value: createPanelRouter },
    exposePanelCsrfToken: { value: exposePanelCsrfToken },
    l2tpRateLimiter: { value: l2tpRateLimiter },
    renderL2tpPage: { value: renderL2tpPage },
});

module.exports = router;
