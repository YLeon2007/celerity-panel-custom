/** Panel transport for the Rebuild map. No Classic API or retry path. */
import { editPatch, projectEditFields } from './edit-fields.js';

const TIMEOUT_MS = 20000;
const CASCADE = '/api/cascade';
const CHAIN_DRAFTS = '/rebuild/chain-drafts';

export async function fetchTopology() {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
    try {
        const res = await fetch('/api/cascade/topology', {
            method: 'GET',
            credentials: 'same-origin',
            redirect: 'error',
            cache: 'no-store',
            headers: { Accept: 'application/json' },
            signal: ctrl.signal,
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        if (!Array.isArray(data?.nodes) || !Array.isArray(data?.edges)) {
            throw new Error('Invalid topology response');
        }
        return data;
    } finally {
        clearTimeout(timer);
    }
}

export function isObjectId(id) {
    return typeof id === 'string' && /^[0-9a-f]{24}(?![\s\S])/i.test(id);
}

export async function fetchClientConnections(id, signal) {
    const query = new URLSearchParams({ nodeId: id });
    const res = await fetch(`${CASCADE}/topology/clients?${query}`, {
        method: 'GET', mode: 'same-origin', credentials: 'same-origin', redirect: 'error',
        cache: 'no-store', headers: { Accept: 'application/json' }, signal,
    });
    if (res.status === 401 || res.status === 403) return { state: 'forbidden' };
    if (!res.ok) return { state: 'unavailable' };
    const state = res.headers.get('x-client-connections-state');
    if (state === 'old-agent') return { state };
    if (state !== 'ready' && state !== 'no-data') return { state: 'unavailable' };
    if (signal.aborted) return { state: 'unavailable' };
    const rows = await res.json();
    return Array.isArray(rows) && (state === 'ready' || rows.length === 0)
        ? { state, rows } : { state: 'unavailable' };
}

export function linkIdOf(edgeId) {
    const id = typeof edgeId === 'string' && edgeId.startsWith('link-') ? edgeId.slice(5) : '';
    return isObjectId(id) ? id : null;
}

export function isPreviewId(value) {
    return typeof value === 'string' && /^(?:[0-9a-f]{64}|[0-9a-f]{128})(?![\s\S])/.test(value);
}

export const isBatchId = id => typeof id === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/.test(id);
function chainDraftPath(id) {
    if (!isBatchId(id)) throw new Error('Invalid chain draft ID');
    return `${CHAIN_DRAFTS}/${id}`;
}

export class SessionChanged extends Error {}

export class RebuildRequestError extends Error {
    constructor(status, body) {
        super(`HTTP ${status}`);
        this.status = status;
        this.body = body;
    }

    get csrfRejected() {
        return this.status === 403 && this.body?.error === 'CSRF validation failed'
            && Object.keys(this.body).length === 2
            && ['CSRF_TOKEN_INVALID', 'CSRF_AUTH_REQUIRED', 'CSRF_ORIGIN_INVALID'].includes(this.body.code);
    }
}

function linkPath(linkId) {
    if (!isObjectId(linkId)) throw new Error('Invalid cascade link ID');
    return `/links/${linkId}`;
}

const normalizedId = value => isObjectId(value) ? value.toLowerCase() : null;
const endpointId = value => normalizedId(value && typeof value === 'object' && !Array.isArray(value) ? value._id : value);

function projectEditLink(row, id) {
    const _id = normalizedId(row?._id);
    const portalNode = endpointId(row?.portalNode), bridgeNode = endpointId(row?.bridgeNode);
    // Check both the public lifecycle projection and any raw markers before
    // dropping them. The GET need not expose the private deletion state.
    if (!_id || _id !== normalizedId(id) || !portalNode || !bridgeNode || portalNode === bridgeNode
        || row.active !== true || row.applicationState === 'deleting' || row.lifecycle != null
        || (row.rebuildDelete != null && row.rebuildDelete !== false) || Object.hasOwn(row, 'error')) {
        throw new Error('Link details are not editable');
    }
    return Object.freeze({ _id, portalNode, bridgeNode, active: true, ...projectEditFields(row) });
}

// Scope the token to one workflow. Do not reread/rotate it or retry a write.
export function createRebuildClient() {
    const token = window._networkCsrfToken;
    if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{43}(?![\s\S])/.test(token)) throw new SessionChanged();
    let editBaseline = null;
    const assertSession = () => {
        if (window._networkCsrfToken !== token) throw new SessionChanged();
    };

    async function request(path, method, body, operationId, signal, success = [200], progressHeaders) {
        const url = new URL(CASCADE + path, window.location.origin);
        const write = method !== 'GET';
        const preview = window.C3RebuildPreview;
        // Health GET can record an observation; topology and edit reads stay available.
        if ((write || path.endsWith('/health')) && preview?.applyPending?.(operationId)) {
            await preview.showApplyUnknown();
            throw new Error('Previous Rebuild Apply remains unresolved');
        }
        const headers = { Accept: 'application/json', ...progressHeaders };
        if (write) Object.assign(headers, { 'Content-Type': 'application/json', 'x-csrf-token': token });
        if (operationId) {
            headers['X-Rebuild-Operation-Id'] = operationId;
            if (method === 'DELETE' || window.C3RebuildProgress) headers['X-Rebuild-Operation-Journal'] = '1';
        }
        const json = write ? JSON.stringify(body) : undefined;
        assertSession();
        // Rebuild is synchronous server-side and may span several nodes;
        // the topology poll's short timeout is not a mutation deadline.
        const res = await fetch(url.href, {
            method, headers, body: json, mode: 'same-origin', credentials: 'same-origin',
            redirect: 'error', cache: 'no-store', ...(signal && { signal }),
        });
        if (res.redirected || res.url !== url.href) throw new Error('Unexpected panel response URL');
        if (!/^application\/json(?:\s*;|$)/i.test(res.headers.get('content-type') || '')) {
            throw new RebuildRequestError(res.status);
        }
        const data = await res.json();
        if (!res.ok || !success.includes(res.status)) throw new RebuildRequestError(res.status, data);
        return data;
    }

    function saveObserved(kind, path, method, body, success, acknowledge) {
        const send = headers => request(path, method, body, undefined, undefined, success, headers);
        const preview = window.C3RebuildPreview;
        return preview?.observeRequest ? preview.observeRequest(kind, send, acknowledge) : send();
    }

    function apply(path, method, expectedPreview, fields, acceptClientChanges, operationId) {
        if (!isPreviewId(expectedPreview)) throw new Error('Invalid preview ID');
        if (acceptClientChanges !== undefined && (typeof acceptClientChanges !== 'string' ||
            !/^[a-f0-9]{64}(?![\s\S])/.test(acceptClientChanges))) throw new Error('Invalid client change consent');
        return request(path, method, { ...fields, expectedPreview, ...(acceptClientChanges !== undefined && { acceptClientChanges }) }, operationId);
    }

    return Object.freeze({
        assertSession,
        saveChainDraft(body, acknowledge) {
            if (!isBatchId(body?.batchId)) throw new Error('Invalid chain draft ID');
            return saveObserved('chain-draft', CHAIN_DRAFTS, 'POST', body, [200, 201], acknowledge);
        },
        getChainDraft: id => request(chainDraftPath(id), 'GET', undefined, undefined, AbortSignal.timeout(TIMEOUT_MS)),
        deleteChainDraft: id => request(chainDraftPath(id), 'DELETE'),
        preview(linkId, removing) {
            if (!isObjectId(linkId)) throw new Error('Invalid cascade link ID');
            return window.C3RebuildPreview.withPreviewRequest((signal, headers) =>
                request('/rebuild/preview', 'POST', { linkId, ...(removing === true && { remove: true }) }, undefined, signal, undefined, headers));
        },
        deploy: (id, expectedPreview, consent, operationId) => apply(`${linkPath(id)}/deploy`, 'POST', expectedPreview, undefined, consent, operationId),
        deployReserve(linkId, expectedPreview, acceptPortalRestart, operationId) {
            if (!isObjectId(linkId) || typeof expectedPreview !== 'string' || !/^[a-f0-9]{128}(?![\s\S])/.test(expectedPreview) ||
                typeof acceptPortalRestart !== 'string' || !/^[a-f0-9]{64}(?![\s\S])/.test(acceptPortalRestart)) {
                throw new Error('Invalid relay restart approval');
            }
            return request('/topology/deploy', 'POST', { linkId, expectedPreview, acceptPortalRestart }, operationId);
        },
        deployChain(id, expectedPreview, consent, operationId) {
            if (!isObjectId(id)) throw new Error('Invalid cascade link ID');
            return apply('/chain/deploy', 'POST', expectedPreview, { linkId: id }, consent, operationId);
        },
        remove: (id, expectedPreview, consent, operationId) => apply(linkPath(id), 'DELETE', expectedPreview, undefined, consent, operationId),
        checkHealth: id => request(`${linkPath(id)}/health`, 'GET'),
        async getEditLink(id) {
            editBaseline = null;
            const path = linkPath(id);
            let row;
            try {
                row = await request(path, 'GET');
            } catch (err) {
                assertSession();
                if (err instanceof RebuildRequestError && [401, 403].includes(err.status)) throw new SessionChanged();
                // Never surface a raw details body, including on failed reads.
                throw new Error('Link details unavailable');
            }
            assertSession();
            editBaseline = projectEditLink(row, id);
            return editBaseline;
        },
        updateDraft(id, changes, acknowledge) {
            const path = linkPath(id);
            assertSession();
            if (!editBaseline || normalizedId(id) !== editBaseline._id) throw new Error('No matching edit read');
            const fields = editPatch(editBaseline, changes);
            if (!Object.keys(fields).length) throw new Error('Empty edit');
            return saveObserved('link-draft', path, 'PUT', fields, undefined, acknowledge);
        },
        async savePositions(rows) {
            const positions = new Map();
            for (const { id, x, y } of rows) {
                if (id !== 'internet' && !isObjectId(id)) continue;
                if (![x, y].every(v => Number.isFinite(v) && Math.abs(v) <= 1e6)) throw new Error('Invalid coordinates');
                const key = id.toLowerCase();
                positions.set(key, { id: key, x: Math.round(x * 10) / 10, y: Math.round(y * 10) / 10 });
            }
            if (!positions.size || positions.size > 1000) throw new Error('Invalid layout size');
            const data = await request('/topology/positions', 'POST', { positions: Array.from(positions.values()) });
            if (data?.success !== true) throw new Error('Position save not acknowledged');
        },
        saveDraft(body, acknowledge) {
            // The form provides desired settings, not authority to deploy or
            // override the CSRF header. Keep this route strictly save-only.
            const draft = { ...body };
            for (const key of ['autoDeploy', '_csrf', 'expectedPreview', 'toJSON']) delete draft[key];
            return saveObserved('link-draft', '/links', 'POST', draft, undefined, acknowledge);
        },
    });
}

export const api = Object.freeze({ topology: fetchTopology });
