'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const express = require('express');

const {
    createCascadeLinksRouter,
    selectLinkApplyBaselineLinkIds,
} = require('../cascadeLinks');
const sshPool = require('../../services/sshPoolService');

// The route import starts the SSH pool's recurring cleanup timer.
test.after(() => sshPool.closeAll());

const PORTAL_A = '507f1f77bcf86cd799439031';
const PORTAL_B = '507f1f77bcf86cd799439033';
const RELAY_A = '507f1f77bcf86cd799439034';
const RELAY_B = '507f1f77bcf86cd799439035';
const BRIDGE_A = '507f1f77bcf86cd799439032';
const FOREIGN_PORTAL = '507f1f77bcf86cd799439036';
const FOREIGN_BRIDGE = '507f1f77bcf86cd799439037';

const LINK_DEPLOYED_PORTAL_TO_RELAY = '507f1f77bcf86cd799439041';
const LINK_PENDING_SHARED_RELAY = '507f1f77bcf86cd799439042';
const LINK_ONLINE_RELAY_TO_RELAY = '507f1f77bcf86cd799439043';
const LINK_DISABLED_DEPLOYED = '507f1f77bcf86cd799439044';
const LINK_FOREIGN_DEPLOYED = '507f1f77bcf86cd799439045';
const LINK_STAGED_FIRST_HOP = '507f1f77bcf86cd799439046';
const LINK_EDITED = '507f1f77bcf86cd799439047';
const CLASSIC_ENV = Object.freeze({
    PANEL_DOMAIN: 'lm1.infograd.online',
    L2TP_PRODUCTION_EXECUTION_ENABLED: 'true',
    L2TP_EXECUTION_ENABLED: 'true',
    L2TP_MIGRATIONS_ENABLED: 'true',
    CLASSIC_TOPOLOGY_PRODUCTION_EXECUTION_ENABLED: 'true',
    CLASSIC_TOPOLOGY_PRODUCTION_LINK_IDS: LINK_DEPLOYED_PORTAL_TO_RELAY,
    TOPOLOGY_PRODUCTION_EXECUTION_ENABLED: 'false',
    TOPOLOGY_TEST_EXECUTION_ENABLED: 'false',
});

function queryResult(result) {
    return {
        populate() { return this; },
        sort() { return this; },
        select() { return this; },
        async lean() { return result; },
    };
}

async function request(router, { method = 'GET', path = '/', body } = {}) {
    const app = express();
    app.use(express.json());
    app.use((req, res, next) => {
        req.session = { authenticated: true };
        next();
    });
    app.use(router);
    const server = await new Promise(resolve => {
        const listening = app.listen(0, '127.0.0.1', () => resolve(listening));
    });
    try {
        const response = await fetch(`http://127.0.0.1:${server.address().port}${path}`, {
            method,
            headers: body === undefined ? {} : { 'content-type': 'application/json' },
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        const text = await response.text();
        return { status: response.status, body: text ? JSON.parse(text) : null };
    } finally {
        await new Promise((resolve, reject) => {
            server.close(error => (error ? reject(error) : resolve()));
        });
    }
}

function nodeRef(id) {
    return { _id: id, name: `node-${id.slice(-4)}` };
}

function createBody(overrides = {}) {
    return {
        expectedTopologyRevision: 8,
        name: 'Relay to bridge',
        portalNodeId: RELAY_B,
        bridgeNodeId: BRIDGE_A,
        mode: 'reverse',
        tunnelPort: 10087,
        autoDeploy: true,
        ...overrides,
    };
}

// A realistic post-create snapshot: one deployed chain portal->relayA->relayB,
// an OLD pending link from a second portal onto the same shared relayB (the
// pre-upgrade rev112 record that must never be silently activated), a disabled
// deployed link, and a deployed link in a completely separate component.
function componentLinks() {
    return [
        {
            _id: LINK_DEPLOYED_PORTAL_TO_RELAY,
            portalNode: nodeRef(PORTAL_A),
            bridgeNode: nodeRef(RELAY_A),
            active: true,
            status: 'deployed',
        },
        {
            _id: LINK_ONLINE_RELAY_TO_RELAY,
            portalNode: nodeRef(RELAY_A),
            bridgeNode: nodeRef(RELAY_B),
            active: true,
            status: 'online',
        },
        {
            _id: LINK_PENDING_SHARED_RELAY,
            portalNode: nodeRef(PORTAL_B),
            bridgeNode: nodeRef(RELAY_B),
            active: true,
            status: 'pending',
        },
        {
            _id: LINK_DISABLED_DEPLOYED,
            portalNode: nodeRef(PORTAL_B),
            bridgeNode: nodeRef(RELAY_A),
            active: false,
            status: 'deployed',
        },
        {
            _id: LINK_FOREIGN_DEPLOYED,
            portalNode: nodeRef(FOREIGN_PORTAL),
            bridgeNode: nodeRef(FOREIGN_BRIDGE),
            active: true,
            status: 'online',
        },
    ];
}

function createAutoDeployHarness({
    links = componentLinks(),
    coordinator,
    maintenanceRevision = 9,
    prepareL2tpIngressFn,
    editedLink,
    updateError,
    // These pre-v2 tests characterize the retained legacy route orchestration
    // with injected queue doubles, NOT selected/native acceptance. The latter
    // is exercised with real intent/draft services in cascadeAnyOrderHttp.
    deploymentEnv = CLASSIC_ENV,
    standaloneClassicDraft = false,
    maintainAutoL2tpPathsFn,
} = {}) {
    const calls = { queue: [], maintenance: 0 };
    let storedLinks = links.map(link => ({ ...link }));
    if (editedLink) storedLinks.push({ ...editedLink });
    const Link = {
        find() { return queryResult(storedLinks); },
        async findById(id) { return storedLinks.find(link => String(link._id) === String(id)) || null; },
        async findOne() { return null; },
    };
    const Node = {
        async findById(id) { return { _id: id, name: `node-${String(id).slice(-4)}` }; },
    };
    const topologyDraftWriteService = {
        async createLink(input) {
            calls.createLink = input;
            // The draft write persists the new link with the model default
            // status 'pending'; it is NOT part of the deployed baseline.
            storedLinks = [...storedLinks, { ...input.link, status: 'pending' }];
            return { revision: 8, deployedRevision: 5, ...(standaloneClassicDraft ? { standaloneClassicDraft: true } : {}) };
        },
        async updateLink(input) {
            calls.updateLink = input;
            if (updateError) throw updateError;
            const link = storedLinks.find(candidate => String(candidate._id) === String(input.linkId));
            if (!link) {
                const error = new Error('The cascade link was not found');
                error.code = 'CASCADE_LINK_NOT_FOUND';
                throw error;
            }
            Object.assign(link, input.changes);
            return { revision: 8, deployedRevision: 5, ...(standaloneClassicDraft ? { standaloneClassicDraft: true } : {}) };
        },
    };
    const resolvedCoordinator = coordinator ?? {
        async queue(input) {
            calls.queue.push(input);
            return { operationId: 'op-auto-1', topologyRevision: input.expectedTopologyRevision, status: 'queued' };
        },
    };
    const router = createCascadeLinksRouter({
        Link,
        Node,
        topologyDraftWriteService,
        maintainAutoL2tpPathsFn: async input => {
            calls.maintenance += 1;
            if (maintainAutoL2tpPathsFn) return maintainAutoL2tpPathsFn(input);
            return maintenanceRevision === null ? undefined : { updated: 1, revision: maintenanceRevision };
        },
        prepareL2tpIngressFn: prepareL2tpIngressFn ?? (async ({ expectedTopologyRevision }) => ({
            revision: expectedTopologyRevision,
        })),
        invalidateSubscriptions: async () => {},
        invalidateTopology: async () => {},
        deploymentEnv,
        topologyCoordinator: resolvedCoordinator,
    });
    return { calls, router };
}



test('baseline selection walks only confirmed deployed active links of the component', () => {
    const baseline = selectLinkApplyBaselineLinkIds({
        links: componentLinks(),
        linkId: '507f1f77bcf86cd799439099',
        portalNodeId: RELAY_B,
        bridgeNodeId: BRIDGE_A,
    });
    assert.deepEqual(baseline, [
        LINK_DEPLOYED_PORTAL_TO_RELAY,
        LINK_ONLINE_RELAY_TO_RELAY,
    ].sort());
    assert.ok(!baseline.includes(LINK_PENDING_SHARED_RELAY),
        'the old pending shared-relay link must never enter the baseline');
    assert.ok(!baseline.includes(LINK_DISABLED_DEPLOYED),
        'a user-disabled link is not part of the deployed component');
    assert.ok(!baseline.includes(LINK_FOREIGN_DEPLOYED),
        'a deployed link of another component is never pulled in');
});

test('baseline selection starts from both endpoints of the new link', () => {
    const baseline = selectLinkApplyBaselineLinkIds({
        links: [{
            _id: LINK_DEPLOYED_PORTAL_TO_RELAY,
            portalNode: nodeRef(BRIDGE_A),
            bridgeNode: nodeRef(FOREIGN_BRIDGE),
            active: true,
            status: 'online',
        }],
        linkId: '507f1f77bcf86cd799439099',
        portalNodeId: RELAY_B,
        bridgeNodeId: BRIDGE_A,
    });
    assert.deepEqual(baseline, [LINK_DEPLOYED_PORTAL_TO_RELAY]);
});




test('POST without the autoDeploy opt-in never queues a scoped operation', async () => {
    const { calls, router } = createAutoDeployHarness();
    const body = createBody({ autoDeploy: false });
    const response = await request(router, { method: 'POST', body });

    assert.equal(response.status, 201);
    assert.equal(calls.queue.length, 0,
        'a disabled opt-in must stay an explicit operator choice: no self-activation');
    assert.equal(response.body.autoDeployOperation, undefined);
    assert.equal(response.body.autoDeployStatus, undefined);
    assert.equal(response.body.topologyRevision, 9);
});

test('POST classic autoDeploy persists then uses the fenced create-and-apply path', async () => {
    const calls = [];
    const { router } = createAutoDeployHarness({
        coordinator: {
            beginCreatedLinkCapability() { return { token: 'test-capability' }; },
            confirmCreatedLinkCapability(capability) { return capability; },
            async queue() { throw new Error('public queue must not be selected'); },
            async queueCreatedLink(input) {
                calls.push(input);
                return { status: 'succeeded', executionMode: 'classic', topologyRevision: input.expectedTopologyRevision };
            },
        },
        deploymentEnv: CLASSIC_ENV,
    });
    const response = await request(router, { method: 'POST', body: createBody({ autoDeploy: true }) });
    assert.equal(response.status, 201);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].scope.kind, 'link.apply');
    assert.deepEqual(response.body.autoDeployResult,
        { status: 'succeeded', executionMode: 'classic', topologyRevision: 9 });
    assert.equal(response.body.autoDeployOperation, undefined);
    assert.equal(response.body.autoDeployStatus, undefined);
});

test('POST classic autoDeploy refuses forward mode before persisting a draft', async () => {
    const { calls, router } = createAutoDeployHarness({ deploymentEnv: CLASSIC_ENV });
    const response = await request(router, {
        method: 'POST',
        body: createBody({ mode: 'forward', autoDeploy: true }),
    });
    assert.equal(response.status, 400);
    assert.equal(response.body.error.code, 'CLASSIC_DEPLOY_UNSUPPORTED');
    assert.equal(calls.createLink, undefined);
});

test('baseline selection treats a persisted staged link as physically applied, never pending', () => {
    const links = [
        {
            // The previous link.apply finished applying portal->relayA to its
            // endpoints; the component is not client-ready yet, but the link
            // IS a valid baseline for the next auto-deployed hop.
            _id: LINK_STAGED_FIRST_HOP,
            portalNode: nodeRef(PORTAL_A),
            bridgeNode: nodeRef(RELAY_B),
            active: true,
            status: 'staged',
        },
        {
            _id: LINK_PENDING_SHARED_RELAY,
            portalNode: nodeRef(PORTAL_B),
            bridgeNode: nodeRef(RELAY_B),
            active: true,
            status: 'pending',
        },
    ];
    const baseline = selectLinkApplyBaselineLinkIds({
        links,
        linkId: '507f1f77bcf86cd799439099',
        portalNodeId: RELAY_B,
        bridgeNodeId: BRIDGE_A,
    });
    assert.deepEqual(baseline, [LINK_STAGED_FIRST_HOP]);
});








function editedLink(overrides = {}) {
    return {
        _id: LINK_EDITED,
        portalNode: nodeRef(RELAY_B),
        bridgeNode: nodeRef(BRIDGE_A),
        active: true,
        autoDeploy: false,
        status: 'pending',
        ...overrides,
    };
}

function editBody(overrides = {}) {
    return { expectedTopologyRevision: 8, name: 'Edited hop', ...overrides };
}

async function putEdit(router, body = editBody()) {
    return request(router, { method: 'PUT', path: `/${LINK_EDITED}`, body });
}

test('PUT prepares L2TP ingress before freezing the explicit autoDeploy operation', async () => {
    const order = [];
    const { router } = createAutoDeployHarness({
        editedLink: editedLink(),
        prepareL2tpIngressFn: async ({ expectedTopologyRevision }) => {
            order.push('prepare');
            return { revision: expectedTopologyRevision };
        },
        coordinator: { async queue(input) {
            order.push('queue');
            return { operationId: 'op-auto-1', topologyRevision: input.expectedTopologyRevision, status: 'queued' };
        } },
    });
    const response = await putEdit(router, editBody({ autoDeploy: true }));
    assert.equal(response.status, 200);
    assert.deepEqual(order, ['prepare', 'queue']);
});

test('PUT trusted classic capability skips native ingress for online and changed pending links', async () => {
    for (const [status, changes, maintenanceRevision, revision] of [
        ['online', {}, null, 8],
        ['pending', { tunnelPort: 10088 }, 9, 9],
    ]) {
        let preparations = 0;
        const queued = [];
        const classic = require('../../services/classicScopedCascadeDeploymentService')
            .createClassicScopedCascadeDeploymentService({ env: {} });
        const { calls, router } = createAutoDeployHarness({
            editedLink: editedLink({ status }), maintenanceRevision,
            prepareL2tpIngressFn: async () => {
                preparations++;
                throw Object.assign(new Error('native pending-only ingress must not mutate groups'),
                    { code: 'SIMPLE_TOPOLOGY_CONFLICT' });
            },
            coordinator: {
                requiresL2tpIngressPreparation: false,
                selectBaselineLinkIds: classic.selectBaselineLinkIds,
                async queue(input) {
                    queued.push(input);
                    return { status: 'succeeded', executionMode: 'classic', topologyRevision: revision };
                },
            },
        });
        const response = await putEdit(router, { expectedTopologyRevision: 8, autoDeploy: true, ...changes });
        assert.equal(response.status, 200);
        assert.equal(preparations, 0);
        assert.deepEqual(calls.updateLink.changes, { autoDeploy: true, ...changes });
        assert.deepEqual(queued, [{ expectedTopologyRevision: revision, scope: {
            kind: 'link.apply', linkId: LINK_EDITED,
            linkIds: [LINK_EDITED, LINK_DEPLOYED_PORTAL_TO_RELAY, LINK_ONLINE_RELAY_TO_RELAY],
        } }]);
        assert.equal(response.body.topologyRevision, revision);
        assert.deepEqual(response.body.autoDeployResult,
            { status: 'succeeded', executionMode: 'classic', topologyRevision: revision });
        assert.equal(response.body.autoDeployOperation, undefined);
        assert.equal(response.body.autoDeployStatus, undefined);
        assert.equal(response.body.deployedRevision, 5);
    }
});

test('PUT only literal trusted false skips ingress; native preparation refusal never queues', async () => {
    for (const capability of [undefined, true, null, 0, 'false']) {
        let preparations = 0;
        let queues = 0;
        const { router } = createAutoDeployHarness({ editedLink: editedLink({ status: 'online' }),
            coordinator: { requiresL2tpIngressPreparation: capability,
                async queue() { queues++; } },
            prepareL2tpIngressFn: async ({ expectedTopologyRevision, link }) => {
                preparations++;
                assert.equal(expectedTopologyRevision, 9);
                assert.equal(link.status, 'online');
                throw Object.assign(new Error('pending required password=secret'),
                    { code: 'SIMPLE_TOPOLOGY_CONFLICT' });
            },
        });
        const response = await putEdit(router, { expectedTopologyRevision: 8, autoDeploy: true,
            requiresL2tpIngressPreparation: false });
        assert.equal(response.status, 200);
        assert.equal(preparations, 1);
        assert.equal(queues, 0);
        assert.equal(response.body.autoDeployStatus, 'blocked');
        assert.equal(response.body.autoDeployError.code, 'TOPOLOGY_OPERATION_QUEUE_FAILED');
        assert.equal(response.body.autoDeployResult, undefined);
        assert.doesNotMatch(JSON.stringify(response.body), /password|secret/);
    }
});

test('PUT explicit autoDeploy true queues only the edited enabled link and confirmed baseline after maintenance', async () => {
    const { calls, router } = createAutoDeployHarness({ editedLink: editedLink() });
    const response = await putEdit(router, editBody({ autoDeploy: true }));

    assert.equal(response.status, 200);
    assert.deepEqual(calls.updateLink.changes, { name: 'Edited hop', autoDeploy: true });
    assert.equal(calls.queue.length, 1);
    assert.deepEqual(calls.queue[0], {
        expectedTopologyRevision: 9,
        scope: {
            kind: 'link.apply',
            linkId: LINK_EDITED,
            linkIds: [LINK_EDITED, LINK_DEPLOYED_PORTAL_TO_RELAY, LINK_ONLINE_RELAY_TO_RELAY],
        },
    });
    assert.deepEqual(response.body.autoDeployOperation, {
        operationId: 'op-auto-1', topologyRevision: 9, status: 'queued',
    });
    assert.equal(response.body.topologyRevision, 9);
    assert.equal(response.body.deployedRevision, 5);
    assert.ok(Array.isArray(response.body.links));
});

test('PUT without explicit autoDeploy never queues even when stored autoDeploy is true', async () => {
    const { calls, router } = createAutoDeployHarness({ editedLink: editedLink({ autoDeploy: true }) });
    const response = await putEdit(router);
    assert.equal(response.status, 200);
    assert.equal(calls.queue.length, 0);
    assert.equal(response.body.autoDeployOperation, undefined);
    assert.equal(response.body.autoDeployStatus, undefined);
});

test('PUT explicit autoDeploy false never queues even when stored autoDeploy is true', async () => {
    const { calls, router } = createAutoDeployHarness({ editedLink: editedLink({ autoDeploy: true }) });
    const response = await putEdit(router, editBody({ autoDeploy: false }));
    assert.equal(response.status, 200);
    assert.equal(calls.updateLink.changes.autoDeploy, false);
    assert.equal(calls.queue.length, 0);
    assert.equal(response.body.autoDeployOperation, undefined);
});

test('PUT cannot auto-deploy a link explicitly disabled in the same mutation', async () => {
    const { calls, router } = createAutoDeployHarness({ editedLink: editedLink() });
    const response = await putEdit(router, editBody({ autoDeploy: true, active: false }));
    assert.equal(response.status, 200);
    assert.equal(calls.queue.length, 0);
    assert.equal(response.body.autoDeployOperation, undefined);
    assert.equal(response.body.links.find(link => link._id === LINK_EDITED).active, false);
});

test('PUT cannot auto-deploy a previously disabled link without enabling it', async () => {
    const { calls, router } = createAutoDeployHarness({ editedLink: editedLink({ active: false }) });
    const response = await putEdit(router, editBody({ autoDeploy: true }));
    assert.equal(response.status, 200);
    assert.equal(calls.queue.length, 0);
    assert.equal(response.body.autoDeployOperation, undefined);
});

test('PUT explicit opt-in uses the draft revision when maintenance does not advance it', async () => {
    const { calls, router } = createAutoDeployHarness({
        editedLink: editedLink(), maintenanceRevision: null,
    });
    const response = await putEdit(router, editBody({ autoDeploy: true }));
    assert.equal(response.status, 200);
    assert.equal(calls.queue[0].expectedTopologyRevision, 8);
    assert.equal(response.body.autoDeployOperation.topologyRevision, 8);
});

test('PUT stale revision never mutates or queues despite explicit opt-in', async () => {
    const error = new Error('Revision changed');
    error.code = 'STALE_TOPOLOGY_REVISION';
    const { calls, router } = createAutoDeployHarness({ editedLink: editedLink(), updateError: error });
    const response = await putEdit(router, editBody({ autoDeploy: true }));
    assert.equal(response.status, 409);
    assert.equal(response.body.error.code, 'STALE_TOPOLOGY_REVISION');
    assert.equal(calls.queue.length, 0);
});

test('PUT rejects malformed opt-in before mutating or queuing', async () => {
    const { calls, router } = createAutoDeployHarness({ editedLink: editedLink() });
    const response = await putEdit(router, editBody({ autoDeploy: 'yes' }));
    assert.equal(response.status, 400);
    assert.equal(response.body.error.code, 'INVALID_AUTO_DEPLOY');
    assert.equal(calls.updateLink, undefined);
    assert.equal(calls.queue.length, 0);
});

test('PUT queue errors remain blocked with safe codes and preserve the edited snapshot', async () => {
    const error = new Error('password=secret-value');
    error.code = 'CREDENTIAL_SECRET';
    const { router } = createAutoDeployHarness({
        editedLink: editedLink(),
        coordinator: { async queue() { throw error; } },
    });
    const response = await putEdit(router, editBody({ autoDeploy: true }));
    assert.equal(response.status, 200);
    assert.equal(response.body.topologyRevision, 9);
    assert.equal(response.body.links.find(link => link._id === LINK_EDITED).name, 'Edited hop');
    assert.equal(response.body.autoDeployOperation, undefined);
    assert.equal(response.body.autoDeployStatus, 'blocked');
    assert.equal(response.body.autoDeployError.code, 'TOPOLOGY_OPERATION_QUEUE_FAILED');
    assert.doesNotMatch(JSON.stringify(response.body), /secret-value|CREDENTIAL_SECRET/);
});

test('PUT classic auto-deploy uses the preservation selector for offline neighbors', async () => {
    const neighbor = { _id: LINK_ONLINE_RELAY_TO_RELAY, portalNode: nodeRef(PORTAL_A),
        bridgeNode: nodeRef(BRIDGE_A), active: true, status: 'offline' };
    const classic = require('../../services/classicScopedCascadeDeploymentService')
        .createClassicScopedCascadeDeploymentService({ env: {} });
    let queued;
    const { router } = createAutoDeployHarness({ links: [neighbor], editedLink: editedLink(),
        coordinator: { selectBaselineLinkIds: classic.selectBaselineLinkIds,
            async queue(input) { queued = input; return { status: 'succeeded', executionMode: 'classic', topologyRevision: 9 }; } } });
    const response = await putEdit(router, editBody({ autoDeploy: true }));
    assert.equal(response.status, 200);
    assert.deepEqual(queued.scope.linkIds, [LINK_EDITED, LINK_ONLINE_RELAY_TO_RELAY]);
    assert.equal(response.body.autoDeployResult.status, 'succeeded');
});

test('PUT exact completed classic result has its own truthful contract without operation/job IDs', async () => {
    const { router } = createAutoDeployHarness({ editedLink: editedLink(),
        coordinator: { async queue() { return { status: 'succeeded', executionMode: 'classic', topologyRevision: 9 }; } } });
    const response = await putEdit(router, editBody({ autoDeploy: true }));
    assert.equal(response.status, 200);
    assert.deepEqual(response.body.autoDeployResult, { status: 'succeeded', executionMode: 'classic', topologyRevision: 9 });
    assert.equal(response.body.autoDeployOperation, undefined);
    assert.equal(response.body.autoDeployJob, undefined);
    assert.equal(response.body.autoDeployStatus, undefined);
    assert.equal(response.body.deployedRevision, 5);
});

test('PUT classic refusals preserve safe codes and never pretend that completion was queued', async () => {
    for (const code of ['CLASSIC_DEPLOY_BUSY', 'CLASSIC_DEPLOY_NODE_BUSY', 'CLASSIC_DEPLOY_PREFLIGHT_FAILED', 'CLASSIC_DEPLOY_UNSUPPORTED', 'CLASSIC_DEPLOY_SCOPE_CHANGED',
        'CLASSIC_DEPLOY_IN_USE', 'CLASSIC_DEPLOY_OWNER_VETO', 'CLASSIC_DEPLOY_PORT_CONFLICT',
        'CLASSIC_DEPLOY_TUNNEL_UNCONFIRMED',
        'CLASSIC_DEPLOY_PORT_CHECK_UNAVAILABLE', 'CLASSIC_DEPLOY_UNCERTAIN', 'CLASSIC_DEPLOY_FENCE_LOST']) {
        const { router } = createAutoDeployHarness({ editedLink: editedLink(),
            coordinator: { async queue() { throw Object.assign(new Error('password=secret'), { code }); } } });
        const response = await putEdit(router, editBody({ autoDeploy: true }));
        assert.equal(response.body.autoDeployStatus, 'blocked');
        assert.equal(response.body.autoDeployError.code, code);
        if (code === 'CLASSIC_DEPLOY_TUNNEL_UNCONFIRMED') {
            assert.match(response.body.autoDeployError.message, /configuration.*verified/i);
            assert.doesNotMatch(response.body.autoDeployError.message, /retained ownership/i);
        }
        assert.equal(response.body.autoDeployResult, undefined);
        assert.equal(response.body.autoDeployOperation, undefined);
        assert.doesNotMatch(JSON.stringify(response.body), /password|secret/);
    }
});

test('classic MAIN mark refusal is projected for POST and PUT auto-deploy and checked DELETE', async () => {
    const code = 'C3_MAIN_DRIFT_MARK_UNCONFIRMED';
    const refuse = async () => { throw Object.assign(Error('transport-secret'), { code, remoteOutcomeUncertain: true }); };
    const expect = { code, message: require('../../locales/ru.json').network.rebuildPreview.operationErrors[code] };
    const makeRouter = () => createAutoDeployHarness({ deploymentEnv: CLASSIC_ENV, editedLink: editedLink(),
        coordinator: { queue: refuse, queueCreatedLink: refuse, deleteLink: refuse,
            beginCreatedLinkCapability() { return {}; }, confirmCreatedLinkCapability() {} } }).router;
    const created = await request(makeRouter(), { method: 'POST', path: '/?lang=ru', body: createBody({ autoDeploy: true }) });
    assert.equal(created.status, 201);
    assert.equal(created.body.desiredSaved, true);
    assert.equal(created.body.autoDeployStatus, 'blocked');
    assert.deepEqual(created.body.autoDeployError, expect);
    assert.equal(created.body.autoDeployResult, undefined);
    const updated = await request(makeRouter(), { method: 'PUT', path: `/${LINK_EDITED}?lang=ru`, body: editBody({ autoDeploy: true }) });
    assert.equal(updated.status, 200);
    assert.equal(updated.body.desiredSaved, true);
    assert.equal(updated.body.autoDeployStatus, 'blocked');
    assert.deepEqual(updated.body.autoDeployError, expect);
    assert.equal(updated.body.autoDeployResult, undefined);
    const removed = await request(makeRouter(), { method: 'DELETE', path: `/${LINK_EDITED}?lang=ru`, body: { expectedTopologyRevision: 8 } });
    assert.equal(removed.status, 409);
    assert.deepEqual(removed.body, { error: expect });
});

test('DELETE selected-node busy and trusted preflight refusals are safe 409 responses', async () => {
    for (const code of ['CLASSIC_DEPLOY_NODE_BUSY', 'CLASSIC_DEPLOY_PREFLIGHT_FAILED']) {
        const { router } = createAutoDeployHarness({ deploymentEnv: CLASSIC_ENV,
            coordinator: { async deleteLink() {
                throw Object.assign(Error('password=transport-secret'), { code, details: { secret: 'transport-secret' } });
            } } });
        const response = await request(router, { method: 'DELETE', path: `/${LINK_EDITED}`,
            body: { expectedTopologyRevision: 8 } });
        assert.equal(response.status, 409);
        assert.equal(response.body.error.code, code);
        assert.equal(response.body.error.details, undefined);
        assert.doesNotMatch(JSON.stringify(response.body), /password|transport-secret/);
    }
});

test('classic standalone save-only POST omits unrelated global maintenance', async () => {
    const { router, calls } = createAutoDeployHarness({ deploymentEnv: CLASSIC_ENV,
        standaloneClassicDraft: true, links: [],
        maintainAutoL2tpPathsFn: async () => { throw Error('unrelated relay busy'); } });
    const response = await request(router, { method: 'POST', body: createBody({
        portalNodeId: PORTAL_A, autoDeploy: false }) });
    assert.equal(response.status, 201);
    assert.equal(calls.maintenance, 0);
    assert.equal(response.body.topologyRevision, 8);
    assert.equal(calls.queue.length, 0);
});

test('classic standalone auto POST applies exact draft revision without maintenance', async () => {
    let begun = 0, confirmed = 0, queued = 0;
    const { router, calls } = createAutoDeployHarness({ deploymentEnv: CLASSIC_ENV,
        standaloneClassicDraft: true, links: [],
        coordinator: {
            beginCreatedLinkCapability() { begun++; return {}; },
            confirmCreatedLinkCapability(cap, input) { confirmed++; assert.equal(input.expectedTopologyRevision, 8); },
            async queueCreatedLink(input) { queued++; assert.equal(input.expectedTopologyRevision, 8);
                return { status: 'succeeded', executionMode: 'classic', topologyRevision: 8 }; },
            async queue() { throw Error('must use creation capability'); },
        } });
    const response = await request(router, { method: 'POST', body: createBody({ portalNodeId: PORTAL_A }) });
    assert.equal(response.status, 201);
    assert.equal(calls.maintenance, 0);
    assert.equal(begun, 1); assert.equal(confirmed, 1); assert.equal(queued, 1);
    assert.equal(response.body.autoDeployResult.status, 'succeeded');
});

test('classic standalone PUT skips global maintenance and ingress but still uses checked queue', async () => {
    const { router, calls } = createAutoDeployHarness({ deploymentEnv: CLASSIC_ENV,
        standaloneClassicDraft: true, links: [], editedLink: editedLink(),
        prepareL2tpIngressFn: async () => { throw Error('unrelated ingress busy'); },
    });
    const response = await putEdit(router, editBody({ autoDeploy: true }));
    assert.equal(response.status, 200);
    assert.equal(calls.maintenance, 0);
    assert.equal(calls.queue.length, 1);
    assert.equal(calls.queue[0].expectedTopologyRevision, 8);
});

test('request standalone flag cannot bypass strict chain maintenance', async () => {
    const { router, calls } = createAutoDeployHarness({ editedLink: editedLink(),
        maintainAutoL2tpPathsFn: async () => { throw Object.assign(Error('busy'), { code: 'TOPOLOGY_DEPLOY_BUSY' }); } });
    const response = await putEdit(router, editBody({ autoDeploy: true, standaloneClassicDraft: true }));
    assert.equal(response.status, 200);
    assert.equal(calls.maintenance, 1);
    assert.equal(calls.queue.length, 0);
    assert.equal(response.body.autoDeployStatus, 'blocked');
});

test('PUT malformed queue result fails closed rather than claiming a queued operation', async () => {
    const { router } = createAutoDeployHarness({
        editedLink: editedLink(),
        coordinator: { async queue() { return { operationId: 'op-wrong-revision', topologyRevision: 8, status: 'queued' }; } },
    });
    const response = await putEdit(router, editBody({ autoDeploy: true }));
    assert.equal(response.status, 200);
    assert.equal(response.body.autoDeployOperation, undefined);
    assert.equal(response.body.autoDeployStatus, 'blocked');
    assert.equal(response.body.autoDeployError.code, 'TOPOLOGY_OPERATION_QUEUE_FAILED');
});
