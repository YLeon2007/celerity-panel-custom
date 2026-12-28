import { createRebuildClient, isBatchId, isObjectId, isPreviewId, linkIdOf, RebuildRequestError, SessionChanged } from './api.js';
import { runChainDraft } from './chain-draft.js';
import { editPatch, InvalidEditFields } from './edit-fields.js';
import { t } from './i18n.js';
import { toast } from '../ui/dom.js';
import linkState from '../../../network-link-state.js';

const kcpRefusals = new Set([
    'REBUILD_KCP_XRAY_VERSION_UNSUPPORTED', 'REBUILD_KCP_UDP_PORT_CONFLICT', 'REBUILD_L2TP_KCP_LISTENER_UNSUPPORTED',
]);
const stale = new Set(['REBUILD_PREVIEW_CHANGED', 'REBUILD_LINK_CHANGED', 'REBUILD_PREVIEW_REQUIRED']);
const editUnavailable = new Set(['REBUILD_LINK_NOT_FOUND', 'REBUILD_DELETION_PENDING', 'REBUILD_INVALID_EDGE_ROLE', 'REBUILD_REPLACE_WITH_DELETE_CREATE']);
const tlsRefusals = new Set(['REBUILD_TLS_SERVER_NAME_REQUIRED', 'REBUILD_TLS_NAME_MISMATCH', 'REBUILD_TLS_TRUST_UNVERIFIED', 'REBUILD_TLS_CERT_UNREADABLE']);
const statuses = new Set(['pending', 'staged', 'deployed', 'online', 'offline', 'error']);
const changes = new Set(['create', 'replace', 'unchanged']);
const sections = new Set(['inbounds', 'outbounds', 'routing', 'reverse', 'log', 'api', 'stats', 'policy', 'dns', 'observatory']);

function validReport(report) {
    // The ordinary coordinator reads both profiles; reserve changes show only mutated profiles.
    if (typeof report?.allowed !== 'boolean' || !isPreviewId(report.previewId)
        || !Array.isArray(report.nodes) || !report.nodes.length || Object.hasOwn(report, 'error')) return false;
    const seen = new Set();
    const reserve = Object.hasOwn(report, 'reserveRestart') || Object.hasOwn(report, 'portalRestart');
    for (const node of report.nodes) {
        if (!isObjectId(node?.nodeId) || seen.has(node.nodeId) || !Array.isArray(node.profiles) ||
            !(reserve ? [1, 2].includes(node.profiles.length) : node.profiles.length === 2)) return false;
        seen.add(node.nodeId);
        const profiles = new Set(node.profiles.map(p => p?.profile));
        if (profiles.size !== node.profiles.length || [...profiles].some(profile => !['main', 'bridge'].includes(profile))) return false;
        if (!node.profiles.every(p => changes.has(p.change) && typeof p.protectedChanged === 'boolean'
            && Array.isArray(p.sections) && p.sections.every(s => sections.has(s)))) return false;
    }
    return true;
}

function allowsApply(report) {
    const clear = obj => !Object.hasOwn(obj, 'protectedChanged') || obj.protectedChanged === false;
    return report.allowed === true && report.transitBlocked !== true && clear(report)
        && report.nodes.every(node => clear(node) && node.profiles.every(p => p.protectedChanged === false));
}

function refusalInfo(err, editing = false) {
    const error = err instanceof RebuildRequestError ? err.body?.error : null;
    const code = error?.code;
    if (err instanceof SessionChanged || err instanceof RebuildRequestError && err.status === 403) {
        return { message: t('map.rebuild.sessionChanged'), notSaved: err instanceof SessionChanged || err.csrfRejected };
    }
    if (err instanceof RebuildRequestError) {
        const failure = window.C3RebuildPreview?.describeApplyFailure?.(err.status, error);
        if (failure) return failure;
    }
    if (err instanceof RebuildRequestError && err.status === 409 && kcpRefusals.has(code)) {
        return { message: window.C3RebuildPreview?.operationErrorText?.(error) || t('map.rebuild.kcpRefused'), notSaved: true };
    }
    if (err instanceof RebuildRequestError && err.status === 400 && code === 'INVALID_KCP_LINK_SETTINGS') {
        return { message: t('map.rebuild.kcpRefused'), notSaved: true };
    }
    if (err instanceof RebuildRequestError && [400, 409].includes(err.status)) {
        if (code === 'REBUILD_IPV6_ADDRESS_REQUIRED' || code === 'REBUILD_IPV6_TRANSPORT_UNSUPPORTED') {
            return { message: t(`rebuildPreview.operationErrors.${code}`), notSaved: true };
        }
        if (code === 'REBUILD_DEFAULT_EXIT_AMBIGUOUS') {
            const failure = window.C3RebuildPreview?.describeOperationFailure?.(err.status, error);
            return { ...failure, notSaved: editing };
        }
        if (code === 'REBUILD_PORTAL_EXIT_INVALID' || code === 'REBUILD_INVALID_EXIT') {
            return { message: t('map.portalExit.badExit'), notSaved: true };
        }
        if (code === 'REBUILD_PORTAL_EXIT_AMBIGUOUS') return { message: t('map.portalExit.ambiguous'), notSaved: true };
        if (code === 'REBUILD_PORTAL_EXIT_UNSUPPORTED') return { message: t('map.portalExit.unsupported'), notSaved: true };
        if (code === 'REBUILD_EXIT_IN_USE') {
            const names = portalNames(error, err.body.details);
            return { message: names ? t('map.portalExit.inUseNamed', { names }) : t('map.portalExit.inUse'), notSaved: true };
        }
    }
    if (editing && err instanceof RebuildRequestError) {
        if ((err.status === 404 || err.status === 409) && editUnavailable.has(code)) {
            const localized = window.C3RebuildPreview?.describeOperationFailure?.(err.status, error);
            return { message: localized?.message || t('map.edit.unavailable'), title: localized?.title, notSaved: true, reloadEdit: true };
        }
        if (err.status === 409 && tlsRefusals.has(code)) return { message: t('map.edit.tlsRefused'), notSaved: true };
        if (err.status === 400 && code === 'REBUILD_INVALID_REQUEST') return { message: t('map.create.badSettings'), notSaved: true };
    }
    if (stale.has(code)) return { message: t('map.rebuild.previewChanged') };
    const localized = err instanceof RebuildRequestError && window.C3RebuildPreview?.describeOperationFailure?.(err.status, error);
    return { ...localized, notSaved: err instanceof RebuildRequestError && err.status === 400 && code === 'REBUILD_INVALID_REQUEST' };
}

function publicText(value) {
    return typeof value === 'string' && value.trim().length > 0 && !/[\p{Cc}\p{Bidi_Control}]/u.test(value);
}

function portalNames(error, details) {
    const lists = [error.portals, error.portalNames, error.details?.portals, error.details?.portalNames,
        error.details, details?.portals, details?.portalNames, details];
    const names = lists.filter(Array.isArray).flatMap(rows => rows.slice(0, 100)).map(row => {
        const name = typeof row === 'string' ? row : row?.name;
        return publicText(name) && !/[<>\u2028\u2029]/u.test(name) && !isObjectId(name.trim()) ? name.trim().slice(0, 120) : '';
    }).filter(Boolean);
    return [...new Set(names)].slice(0, 10).join(', ');
}

async function showRefusal(message, title) {
    const dialog = window.C3RebuildPreview;
    if (typeof dialog?.showRefusal === 'function') {
        try { await dialog.showRefusal(message, title); return; } catch (_) { /* Fall back to the map toast. */ }
    }
    toast(message, 'error');
}

const draftResult = (status, linkId = null) => ({ status, desiredSaved: linkId !== null, linkId });

async function readChainChecks(client, batchId, operationId) {
    if (!isBatchId(batchId) || !isBatchId(operationId)) return;
    try {
        client.assertSession();
        const url = new URL(`/api/cascade/rebuild/chain-drafts/${batchId}/checks/${operationId}`, window.location.origin);
        const response = await fetch(url.href, { method: 'GET', mode: 'same-origin', credentials: 'same-origin',
            redirect: 'error', cache: 'no-store', headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(6500) });
        if (response.status !== 200 || response.redirected || response.url !== url.href ||
            !/^application\/json(?:\s*;|$)/i.test(response.headers.get('content-type') || '')) return;
        const result = await response.json();
        client.assertSession();
        if (result?.batchId === batchId && result.operationId === operationId && !Object.hasOwn(result, 'error') &&
            result.applied === 'settled' && result.subscription === 'unverified' && result.traffic?.main === 'unverified' &&
            ['unverified', 'not-applicable'].includes(result.traffic.geo)) return result.traffic.geo;
    } catch (_) { /* Advisory only: never retry or reclassify Apply. */ }
}

function chainCheckDetail(geo) {
    return [geo ? 'settled' : 'settlementUnverified', 'mainUnverified',
        geo === 'not-applicable' ? 'geoNotApplicable' : 'geoUnverified', 'subscriptionUnverified']
        .map(key => t(`map.chainBuilder.checks.${key}`)).join(' ');
}

function matchesChainApplyNodes(body, nodes) {
    if (!Array.isArray(body.relayIds) || !Array.isArray(body.gatewayIds) || !Array.isArray(nodes)) return false;
    const planned = [body.portalId, ...body.relayIds, ...body.gatewayIds];
    const applied = new Set(nodes.map(node => node?.nodeId));
    return planned.length === nodes.length && applied.size === nodes.length && new Set(planned).size === planned.length &&
        planned.every(id => isObjectId(id) && applied.has(id));
}

/** Rebuild-only controller. Callers own the buttons and form; construction is idle. */
export function createActions(store) {
    let busy = false;
    // At most one open edit. Keep the read's client and baseline private;
    // neither caller-supplied fields nor a new token can rebind a save.
    let openedEdit = null;
    let uncertainChain = null;

    async function run(task, onBusy) {
        if (busy || window.C3RebuildPreview?.isRemovingUnreachable?.()) return onBusy;
        busy = true;
        let needsRefresh = false;
        const refresh = () => {
            if (!needsRefresh) return;
            needsRefresh = false;
            return store.refreshAfterWrite();
        };
        // Start readback even if the operator leaves the refusal dialog open.
        const refuse = (message, title, operationId) => Promise.all([refresh(), operationId
            ? window.C3RebuildPreview.showApplyUnknown(operationId, message, () => store.refreshAfterWrite())
            : showRefusal(message, title)]);
        try {
            return await task(() => { needsRefresh = true; }, refuse);
        } finally {
            try {
                await refresh();
            } finally {
                busy = false;
            }
        }
    }

    function selectedLinkId(edgeId) {
        return store.index.links.has(edgeId) ? linkIdOf(edgeId) : null;
    }

    function editableEdge(edgeId, edit) {
        const edge = store.index.links.get(edgeId);
        const id = linkIdOf(edgeId)?.toLowerCase();
        if (!id || edge?.canEdit !== true || !isObjectId(edge.source) || !isObjectId(edge.target)
            || edge.source.toLowerCase() === edge.target.toLowerCase()) return false;
        if (edge.linkId != null && (!isObjectId(edge.linkId) || edge.linkId.toLowerCase() !== id)) return false;
        return !edit || (edit._id === id && edit.portalNode === edge.source.toLowerCase()
            && edit.bridgeNode === edge.target.toLowerCase());
    }

    async function loadEdit(edgeId) {
        return run(async (_, refuse) => {
            openedEdit = null;
            try {
                if (!editableEdge(edgeId)) throw new Error('Selected link is not editable');
                const client = createRebuildClient();
                const edit = await client.getEditLink(linkIdOf(edgeId).toLowerCase());
                if (!editableEdge(edgeId, edit)) throw new Error('Selected link changed');
                openedEdit = { edgeId, client, edit };
                return edit;
            } catch (err) {
                await refuse(err instanceof InvalidEditFields && err.key === 'badExit' ? t('map.portalExit.badExit')
                    : refusalInfo(err).message || t('map.edit.unavailable'));
                return null;
            }
        }, null);
    }

    function lookupNode(nodeId) {
        const node = store.index.nodes.get(nodeId);
        return node ? { label: node.label, role: store.model.roleOf(node) } : null;
    }

    async function previewAndWrite(client, linkId, operation, markWrite, refuse, stillEditable, adjustment, chain) {
        const dialog = window.C3RebuildPreview;
        const removing = operation === 'remove';
        if (typeof (removing ? dialog?.confirmRemove : dialog?.confirmReport) !== 'function') {
            await refuse(t('map.rebuild.previewUnavailable'));
            return false;
        }
        if (stillEditable && !stillEditable()) {
            await refuse(t('map.edit.unavailable'));
            return false;
        }
        if (dialog.applyPending?.()) {
            await dialog.showApplyUnknown();
            return false;
        }
        let report;
        store.setLinkSshRefusal?.(linkId);
        try {
            report = await client.preview(linkId, removing);
            client.assertSession();
        } catch (err) {
            const timeout = dialog.previewTimeoutMessage?.(err);
            if (timeout) {
                await refuse(timeout, window._networkRebuildPreviewI18n?.operationErrorTitle);
                return false;
            }
            if (err instanceof RebuildRequestError) {
                const node = linkState.sshRefusalNode(err.status, err.body?.error);
                if (node) {
                    try { client.assertSession(); store.setLinkSshRefusal?.(linkId, node); } catch { /* Session changed. */ }
                }
            }
            const explanation = err instanceof RebuildRequestError && (removing
                ? dialog.describeRemovalFailure?.(err.status, err.body, lookupNode)
                : dialog.describePreviewFailure?.(err.status, err.body?.error));
            const info = explanation || refusalInfo(err);
            await refuse(info.message || t('map.rebuild.previewUnavailable'), info.title);
            if (removing && explanation?.message) window.C3DeleteWindow?.previewRefused?.(linkId, explanation.message);
            return false;
        }
        if (!validReport(report)) {
            const info = removing && dialog.describeRemovalFailure?.(200, report, lookupNode);
            await refuse(info?.message || t('map.rebuild.previewUnavailable'), info?.title);
            if (info?.message) window.C3DeleteWindow?.previewRefused?.(linkId, info.message);
            return false;
        }
        // Use only the token from this report. Client changes need their own
        // explicit, server-authorized consent in addition to the stock token.
        const token = report.previewId;
        const allowed = allowsApply(report);
        const edge = store.index.links.get(`link-${linkId}`);
        const desiredFork = Boolean(edge?.rebuildRelayReserve?.geoOutboundLinkId);
        const appliedFork = Boolean(edge?.rebuildAppliedRelayReserve?.geoOutboundLinkId);
        const requireReserveRestart = !removing && desiredFork !== appliedFork;
        const restartOffered = requireReserveRestart || Object.hasOwn(report, 'reserveRestart') || Object.hasOwn(report, 'portalRestart');
        const restart = restartOffered && operation === 'deploy' && !chain && dialog.allPortalRelayReserve === true
            && typeof dialog.confirmDeploy === 'function';
        if (restartOffered && !restart && !removing) {
            await refuse(t('map.rebuild.previewUnavailable'));
            return false;
        }
        const optIn = !chain && report.clientChangesConfirmable === true && (removing ? report.removal === true : typeof dialog.confirmDeploy === 'function');
        const consentToken = report.acceptClientChanges;
        let approved, consent, restartConsent;
        try {
            const shownReport = allowed || optIn ? report : { ...report, allowed: false };
            if (removing || optIn || restart) {
                const result = removing ? await dialog.confirmRemove({ report: shownReport, lookupNode, linkId })
                    : await dialog.confirmDeploy({ report: shownReport, removing, lookupNode, linkId, requireReserveRestart });
                approved = result?.expectedPreview ?? null;
                consent = result?.acceptClientChanges;
                restartConsent = result?.acceptPortalRestart;
            } else {
                approved = await dialog.confirmReport({ report: shownReport, removing, lookupNode,
                    ...(chain?.cancel && { onCancel: chain.cancel, cancelWarning: t('map.chainBuilder.cancelWarning') }) });
            }
        } catch (_) {
            await refuse(t('map.rebuild.previewUnavailable'));
            return false;
        }
        if ((!allowed && !optIn) || approved === null) return false;
        const offeredRestartConsent = (report.reserveRestart ?? report.portalRestart)?.consentToken;
        if (approved !== token || (optIn ? consent !== consentToken || typeof consent !== 'string' : consent !== undefined) ||
            (restart ? optIn || typeof restartConsent !== 'string' || restartConsent !== offeredRestartConsent : restartConsent !== undefined)) {
            await refuse(t('map.rebuild.previewUnavailable'));
            return false;
        }
        if (stillEditable && !stillEditable()) {
            await refuse(t('map.edit.unavailable'));
            return false;
        }
        const operationId = dialog.beginApply?.(removing ? 'delete' : 'apply');
        if (operationId === null) {
            await dialog.showApplyUnknown();
            return false;
        }
        if ((removing || chain) && !operationId) {
            await refuse(t('map.rebuild.previewUnavailable'));
            return false;
        }
        const deleteRefused = err => err instanceof RebuildRequestError &&
            dialog.deleteReceipt?.({ status: err.status, data: err.body }, linkId, token, operationId) === 'failed';
        try {
            client.assertSession();
            markWrite();
            if (!removing) store.setLinkApplying?.(linkId);
            const send = () => restart ? client.deployReserve(linkId, token, restartConsent, operationId)
                : client[operation](linkId, token, consent, operationId);
            const matches = reply => removing ? dialog.deleteReceipt({ status: 200, data: reply }, linkId, token, operationId) === 'succeeded'
                : reply?.executionMode === 'rebuild' && reply.allowed === true && reply.previewId === token
                    && !Object.hasOwn(reply, 'error') && reply.status === 'succeeded'
                    && (!operationId || dialog.applySucceeded(reply, operationId, token));
            const tracked = operationId && await window.C3RebuildProgress?.track(operationId, removing ? 'delete' : 'apply', send,
                ({ value, error }) => matches(value) ? 'succeeded' : error instanceof SessionChanged || error?.csrfRejected ||
                    (removing ? deleteRefused(error) : error && dialog.applyRefused(error.status, error.body, operationId)) ? 'failed' : undefined);
            if (!tracked?.recovered && tracked?.error) throw tracked.error;
            if (!tracked?.recovered) {
                const reply = tracked ? tracked.value : await send();
                if (!matches(reply)) throw new Error('Unconfirmed Rebuild write');
                chain?.acknowledged(operationId, reply);
            }
        } catch (err) {
            const confirmedDeleteRefusal = removing && operationId && deleteRefused(err);
            const info = confirmedDeleteRefusal && dialog.describeRemovalFailure?.(err.status, err.body, lookupNode) || refusalInfo(err);
            if (operationId && !(err instanceof SessionChanged) && !err.csrfRejected
                && !(removing ? confirmedDeleteRefusal : dialog.applyRefused(err.status, err.body, operationId))) {
                const related = err.status === 409 && err.body?.operationId === operationId && err.body.applyOutcome === 'unknown';
                const detail = related && dialog.describeOperationFailure?.(err.status, err.body.error)?.message;
                // A stale code without a receipt must not suggest starting a new Preview.
                chain?.unknown();
                await refuse(removing ? undefined : detail, undefined, operationId);
                return false;
            }
            dialog.finishApply?.(operationId);
            const labels = window._networkRebuildPreviewI18n;
            const code = err.body?.error?.code;
            const message = code === 'REBUILD_APPLY_STATUS_FULL' ? labels?.applyStatusFull
                : code === 'REBUILD_REALITY_FINGERPRINT_UNSUPPORTED' ? labels?.fingerprint?.refused
                    : info.message || (confirmedDeleteRefusal ? dialog.operationErrorText?.(err.body?.error) || labels?.refused
                        : operationId ? labels?.applyNotDispatched : null);
            await refuse(message || t('map.rebuild.writeUnconfirmed'),
                info.title || (!removing && !operationId && !info.message ? labels?.applyUnknownTitle : undefined));
            return false;
        } finally {
            if (!removing) store.setLinkApplying?.(null);
        }
        dialog.finishApply?.(operationId);
        toast([adjustment, removing ? t('map.rebuild.removed') : t('map.rebuild.applied')].filter(Boolean).join(' '));
        return true;
    }

    async function runExistingLink(linkId, operation, markWrite, refuse) {
        let client;
        try { client = createRebuildClient(); } catch (err) {
            await refuse(refusalInfo(err).message || t('map.rebuild.previewUnavailable'));
            return false;
        }
        return previewAndWrite(client, linkId, operation, markWrite, refuse);
    }

    async function applySelection(edgeId, operation) {
        const linkId = selectedLinkId(edgeId);
        if (!linkId) return false;
        const preview = window.C3RebuildPreview;
        const canRemoveUnreachable = window._networkRebuildPreviewI18n?.removeUnreachable && typeof preview?.removeUnreachable === 'function';
        const proceed = () => operation === 'remove' && canRemoveUnreachable
            ? run(() => preview.removeUnreachable({ linkId, lookupNode, ordinaryOnly: true }), false)
            : run((markWrite, refuse) => runExistingLink(linkId, operation, markWrite, refuse), false);
        const deleteWindow = window.C3DeleteWindow;
        if (operation === 'remove' && typeof deleteWindow?.open === 'function') {
            const edge = store.index.links.get(edgeId);
            if (busy || preview?.isRemovingUnreachable?.() || edge.isInternetEdge || edge.isCdnEdge) return false;
            try { createRebuildClient(); } catch (_) { return false; }
            const unreachable = canRemoveUnreachable ? () => run(() => preview.removeUnreachable({ linkId, lookupNode }), false) : undefined;
            const chainStep = typeof preview?.removeUnreachable === 'function'
                ? (id, onStepReceipt) => run(() => preview.removeUnreachable({ linkId: id, lookupNode, ordinaryOnly: true, onStepReceipt }), false) : undefined;
            return deleteWindow.open({ kind: 'link', id: linkId, proceed, unreachable, chainStep });
        }
        return proceed();
    }

    async function saveAndDeploy(body, markWrite, refuse, binding = null) {
        if (window.C3RebuildPreview?.applyPending?.()) {
            await window.C3RebuildPreview.showApplyUnknown();
            return draftResult('not_saved');
        }
        if (typeof window.C3RebuildPreview?.confirmReport !== 'function') {
            await refuse(t('map.rebuild.previewUnavailable'));
            return draftResult('not_saved');
        }
        const expectedId = binding?.edit._id;
        const matchingId = id => isObjectId(id) && (!binding || id.toLowerCase() === expectedId);
        const saved = reply => reply?.executionMode === 'rebuild' && reply.status === 'saved' && !Object.hasOwn(reply, 'error')
            && reply.desiredSaved === true && matchingId(reply.linkId);
        const stillEditable = binding && (() => editableEdge(binding.edgeId, binding.edit));
        let client, reply;
        try {
            client = binding ? binding.client : createRebuildClient();
            client.assertSession();
            // Consume before a possible save. Only a definite, correctable
            // pre-write refusal can leave this same baseline open for retry.
            openedEdit = null;
            markWrite();
            reply = binding ? await client.updateDraft(expectedId, body, saved) : await client.saveDraft(body, saved);
            if (!saved(reply)) throw new Error('Unconfirmed draft save');
        } catch (err) {
            // An acknowledged draft can survive failed cleanup. Such a
            // partial reply must match the target and cannot authorize Apply.
            const partial = err instanceof RebuildRequestError && [400, 404, 409, 428].includes(err.status)
                && typeof err.body?.error?.code === 'string' ? err.body : null;
            const claimed = err instanceof RebuildRequestError && err.body
                && (Object.hasOwn(err.body, 'desiredSaved') || Object.hasOwn(err.body, 'linkId'));
            const linkId = partial?.desiredSaved === true && matchingId(partial.linkId) ? expectedId ?? partial.linkId : null;
            const info = binding && claimed && !linkId ? {} : refusalInfo(err, !!binding);
            if (binding && info.notSaved && !linkId && !info.reloadEdit && !(err instanceof SessionChanged) && !err.csrfRejected) {
                try {
                    client.assertSession();
                    if (stillEditable()) openedEdit = binding;
                } catch (_) { /* A changed session always needs a fresh load. */ }
            } else if (binding) openedEdit = null;
            await refuse(info.message || t('map.rebuild.saveUnconfirmed'), info.title);
            if (linkId) toast(t('map.rebuild.draftSaved'), 'warning');
            return linkId ? draftResult('saved', linkId) : draftResult(info.notSaved ? 'not_saved' : 'unknown');
        }
        const linkId = expectedId ?? reply.linkId;
        const adjustment = !binding && window.C3RebuildPreview?.adjustedPriorityText?.(reply);
        if (await previewAndWrite(client, linkId, 'deploy', markWrite, refuse, stillEditable, adjustment)) return draftResult('applied', linkId);
        toast([adjustment, t('map.rebuild.draftSaved')].filter(Boolean).join(' '), 'warning');
        return draftResult('saved', linkId);
    }

    function createAndDeploy(body) {
        return run((markWrite, refuse) => saveAndDeploy(body, markWrite, refuse), draftResult('busy'));
    }

    function createChainAndDeploy(body) {
        return run(async (markWrite, refuse) => {
            if (uncertainChain) return uncertainChain;
            const dialog = window.C3RebuildPreview;
            if (dialog?.applyPending?.()) {
                await dialog.showApplyUnknown();
                return { status: 'notSaved' };
            }
            if (typeof dialog?.confirmReport !== 'function' || typeof dialog?.beginApply !== 'function') return { status: 'notSaved' };
            let client;
            try { client = createRebuildClient(); } catch (_) { return { status: 'notSaved' }; }
            markWrite();
            let error, applyId;
            const result = await runChainDraft(client, body, async (linkId, canCancel) => {
                let outcome = 'retained';
                const chain = { ...(canCancel && { cancel: () => { outcome = 'cancelled'; } }), unknown: () => { outcome = 'applyUnknown'; },
                    acknowledged: (id, reply) => { if (matchesChainApplyNodes(body, reply.nodes)) applyId = id; } };
                if (await previewAndWrite(client, linkId, 'deploy', markWrite, refuse, null, null, chain)) return 'applied';
                return outcome;
            }, err => { error = err; });
            if (result.status === 'saveUnknown' && error) {
                result.detail = dialog.operationErrorText?.(error.body?.error) || '';
            }
            if (['saveUnknown', 'cancelUnknown'].includes(result.status)) {
                uncertainChain = { ...result, batchId: body.batchId };
            }
            if (result.status === 'applied') {
                result.detail = chainCheckDetail(await readChainChecks(client, result.receipt.batchId, applyId));
            }
            if (result.status === 'applied' && result.receipt.reserveRelayId) {
                const intent = { relayId: body.relayIds[0], gatewayId: body.gatewayIds[0], linkId: result.receipt.linkId,
                    ...(body.gatewayIds.length === 2 && { geoGatewayId: body.gatewayIds[1] }),
                    reserveId: result.receipt.reserveRelayId, nodeName: lookupNode(body.relayIds[0])?.label,
                    reserveName: lookupNode(result.receipt.reserveRelayId)?.label };
                result.openReserve = (opener, unavailable) => run(async () => {
                    try {
                        client.assertSession();
                        const shared = window.C3RebuildPreview;
                        // An older shared dialog only binds the default gateway.
                        if (intent.geoGatewayId && shared?.allPortalRelayReserve !== true) return false;
                        intent.unavailable = unavailable;
                        return await shared?.openChainRelayReserve?.(intent, opener);
                    } catch (_) { return false; }
                }, false);
            }
            return result;
        }, { status: 'busy' });
    }

    async function editAndDeploy(edgeId, changes) {
        return run(async (markWrite, refuse) => {
            const binding = openedEdit;
            if (!binding || binding.edgeId !== edgeId || !editableEdge(edgeId, binding.edit)) {
                openedEdit = null;
                await refuse(t('map.edit.unavailable'));
                return draftResult('not_saved');
            }
            let patch;
            try {
                binding.client.assertSession();
                patch = editPatch(binding.edit, changes);
            } catch (err) {
                if (err instanceof SessionChanged) openedEdit = null;
                await refuse(err instanceof InvalidEditFields ? t(err.key === 'badExit' ? 'map.portalExit.badExit' : `map.create.${err.key}`)
                    : refusalInfo(err).message || t('map.edit.unavailable'));
                return draftResult('not_saved');
            }
            if (!Object.keys(patch).length) return draftResult('unchanged');
            return saveAndDeploy(patch, markWrite, refuse, binding);
        }, draftResult('busy'));
    }

    async function checkHealth(edgeId) {
        const linkId = selectedLinkId(edgeId);
        if (!linkId) return false;
        return run(async markWrite => {
            try {
                const client = createRebuildClient();
                // The GET can record an observation. Never infer a status from
                // the legacy `healthy` field or update the edge optimistically.
                markWrite();
                const { status } = await client.checkHealth(linkId);
                if (!statuses.has(status)) throw new Error('Invalid health status');
                const label = status === 'staged' ? t('map.rebuild.healthStaged') : t(`map.status.${status}`);
                toast(t('map.rebuild.healthStatus', { status: label }), status === 'online' ? 'success' : 'warning');
                return true;
            } catch (_) {
                toast(t('map.rebuild.healthUnavailable'), 'error');
                return false;
            }
        }, false);
    }

    return {
        isBusy: () => busy,
        deploy: edgeId => applySelection(edgeId, 'deploy'),
        deployChain: edgeId => applySelection(edgeId, 'deployChain'),
        remove: edgeId => applySelection(edgeId, 'remove'),
        removeUnreachable(edgeId) {
            const linkId = selectedLinkId(edgeId);
            const edge = store.index.links.get(edgeId);
            const preview = window.C3RebuildPreview;
            if (!linkId || edge.isInternetEdge || edge.isCdnEdge || typeof preview?.removeUnreachable !== 'function') return false;
            return run(() => preview.removeUnreachable({ linkId, lookupNode }), false);
        },
        checkHealth,
        createAndDeploy,
        createChainAndDeploy,
        loadEdit,
        editAndDeploy,
    };
}
