/* Read-only setup for the stock delete / retirement flows. No write or polling API here. */
(() => {
    'use strict';
    const part = suffix => document.getElementById(`deleteWindow${suffix}`);
    const dialog = part('');
    if (typeof dialog?.showModal !== 'function' || window.C3DeleteWindow) return;

    const copy = JSON.parse(part('Copy').textContent);
    const title = part('Title'), subject = part('Target'), status = part('Status'), body = part('Body');
    const details = part('Details'), codes = part('Codes'), graphArea = part('Graph'), graphFallback = part('GraphFallback');
    const progress = part('Progress');
    const actions = part('Actions'), close = part('Close');
    const graphUrl = '/js/network/dist/preview-graph.js?v=9640072fd55205bd';
    const MAX_ROWS = 128, MAX_BYTES = 256 * 1024, READ_MS = 7500;
    const kinds = ['node', 'link'];
    const roles = ['portal', 'relay', 'bridge', 'standalone', 'cdn'];
    const dispositions = ['panel-only', 'not-verified', 'settings-change'];
    const actionKeys = ['standard', 'unreachable', 'retire', 'chain'];
    const blockedDuringRead = ['operation-running', 'operation-unknown', 'inventory-changed'];
    let active, graphOff, graphVersion = 0, actionVersion = 0;

    const idOk = value => typeof value === 'string' && value.length === 24 && /^[a-f0-9]{24}$/.test(value);
    const operationIdOk = id => typeof id === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/.test(id);
    const tokenOk = value => typeof value === 'string' && value.length > 0 && value.length <= 96 && !/[^\w.:-]/.test(value);
    const labelOk = value => typeof value === 'string' && value.length <= 256;
    const flagOk = value => value === undefined || typeof value === 'string' &&
        /^\p{RGI_Emoji_Flag_Sequence}(?![\s\S])/v.test(value);
    const isObject = value => !!value && typeof value === 'object' && !Array.isArray(value);
    const rows = (value, predicate) => Array.isArray(value) && value.length <= MAX_ROWS && value.every(predicate);
    const unique = values => new Set(values).size === values.length;
    const fmt = (text, values) => text.replace(/\{(\w+)\}/g, (raw, key) => Object.hasOwn(values, key) ? values[key] : raw);
    const display = (label, id) => label && label !== id ? label : copy.unnamed;
    const knownCopy = (group, key, fallback) => group && Object.hasOwn(group, key) ? group[key] : fallback;

    function validReport(value, kind, id) {
        if (!isObject(value) || value.version !== 1 || Object.hasOwn(value, 'error')) return false;
        const { target, coverage, dependencies, blockers, hosts, links, chain, clientImpact, actions: allowed, operation, exitRefusals } = value;
        return isObject(target) && target.kind === kind && target.id === id && labelOk(target.label) &&
            ['present', 'absent'].includes(target.presence) && ['complete', 'partial'].includes(coverage) &&
            rows(dependencies, row => isObject(row) && tokenOk(row.kind) && tokenOk(row.id) && labelOk(row.label)) &&
            rows(blockers, tokenOk) && rows(hosts, row => isObject(row) && idOk(row.id) && labelOk(row.label) &&
                tokenOk(row.role) && flagOk(row.flag) && dispositions.includes(row.disposition)) && unique(hosts.map(row => row.id)) &&
            rows(links, row => isObject(row) && idOk(row.id) && idOk(row.source) && idOk(row.target) &&
                labelOk(row.label)) && unique(links.map(row => row.id)) &&
            (exitRefusals === undefined || rows(exitRefusals, row => isObject(row) &&
                links.some(link => link.id === row.linkId) && rows(row.portalNames, labelOk))) &&
            isObject(chain) && ['ordered', 'ambiguous', 'none'].includes(chain.state) &&
            rows(chain.steps, idOk) && unique(chain.steps) && ((chain.state === 'ordered') === (chain.steps.length > 0)) &&
            (coverage === 'partial' || chain.steps.every(step => links.some(link => link.id === step))) &&
            isObject(clientImpact) && ['unknown', 'assignments', 'traffic'].includes(clientImpact.kind) &&
            (clientImpact.assigned === undefined || Number.isSafeInteger(clientImpact.assigned) && clientImpact.assigned >= 0) &&
            isObject(allowed) && actionKeys.every(key => typeof allowed[key] === 'boolean') &&
            (!blockers.some(code => blockedDuringRead.includes(code)) || actionKeys.every(key => !allowed[key])) &&
            (operation === undefined || isObject(operation) && operationIdOk(operation.id) &&
                ['apply', 'journal'].includes(operation.status) && blockers.some(code => blockedDuringRead.includes(code)));
    }

    function confirmedAbsent(report) {
        // The server can prove the exact row absent without scanning its old
        // component. In that case `partial` has the sole `target-absent` reason.
        return report?.target.presence === 'absent' && report.coverage === 'partial' &&
            !report.dependencies.length && !report.hosts.length &&
            !report.links.length && report.chain.state === 'none' && actionKeys.every(key => !report.actions[key]) &&
            report.blockers.length === 1 && report.blockers[0] === 'target-absent' &&
            report.clientImpact.kind === 'unknown' && report.clientImpact.assigned === undefined;
    }

    async function boundedJson(response) {
        if (response.status !== 200 || !/^application\/json(?:\s*;|$)/i.test(response.headers.get('content-type') || '')) {
            throw Error('Unavailable precheck');
        }
        const reader = response.body.getReader();
        const decoder = new TextDecoder('utf-8', { fatal: true });
        let result = '', bytes = 0, ended = false;
        try {
            for (;;) {
                const { done, value } = await reader.read();
                if (done) { ended = true; break; }
                bytes += value.byteLength;
                if (bytes > MAX_BYTES) throw Error('Oversize precheck');
                result += decoder.decode(value, { stream: true });
            }
            return JSON.parse(result + decoder.decode());
        } finally {
            if (!ended) void reader.cancel().catch(() => {});
            reader.releaseLock();
        }
    }

    async function read(state, kind, id) {
        const controller = new AbortController();
        state.request = controller;
        const timer = setTimeout(() => controller.abort(), READ_MS);
        const aborted = new Promise(resolve => controller.signal.addEventListener('abort', () => resolve(null), { once: true }));
        try {
            const report = await Promise.race([aborted, fetch(`/panel/delete-precheck/${kind}/${id}`, {
                method: 'GET', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
                headers: { Accept: 'application/json' }, signal: controller.signal,
            }).then(boundedJson)]);
            return !controller.signal.aborted && validReport(report, kind, id) ? report : null;
        } catch (_) {
            controller.abort();
            return null;
        } finally {
            clearTimeout(timer);
            if (state.request === controller) state.request = null;
        }
    }

    function text(tag, value) {
        const element = document.createElement(tag);
        element.textContent = value;
        return element;
    }

    function list(container, heading, values, tag = 'ul') {
        if (!values.length) return;
        const rows = document.createElement(tag);
        rows.append(...values.map(value => text('li', value)));
        container.append(text('h3', heading), rows);
    }

    function roleCopy(role) {
        return roles.includes(role) ? copy.graph.roles[role] : copy.unknownRole;
    }

    function setStatus(value, warning = false) {
        status.textContent = value;
        status.dataset.tone = warning ? 'warning' : '';
    }

    function clearGraph() {
        graphVersion++;
        graphOff?.();
        graphOff = undefined;
        graphArea.hidden = graphFallback.hidden = true;
        graphArea.replaceChildren();
    }

    function showGraph(state, report, links, blockingLinks) {
        const { kind, id, label } = report.target;
        // This is only the reported topology and the selected target, not a prediction of the result.
        if (kind === 'link' && !links.some(link => link.id === id)) return;
        const hostById = new Map(report.hosts.map(host => [host.id, host]));
        const nodes = new Map();
        function addNode(nodeId) {
            if (nodes.has(nodeId)) return;
            const host = hostById.get(nodeId);
            const selected = kind === 'node' && nodeId === id;
            nodes.set(nodeId, { id: nodeId, label: display(selected ? label : host?.label, nodeId),
                role: roles.includes(host?.role) ? host.role : 'unknown', flag: host?.flag || '',
                status: 'unknown', state: selected ? 'removed' : 'retained' });
        }
        if (kind === 'node') addNode(id);
        const edges = links.map(({ id: linkId, source, target, label }) => {
            addNode(source); addNode(target);
            return { id: linkId, source, target, label: display(label, linkId), state: blockingLinks.has(linkId) ? 'blocking'
                : kind === 'link' && linkId === id ? 'removed' : 'retained' };
        });
        if (nodes.size > MAX_ROWS) return;
        const payload = { version: 1, kind: kind === 'node' ? 'remove-node' : 'remove-link', nodes: [...nodes.values()], edges };
        const version = graphVersion;
        const current = () => active === state && dialog.open && graphVersion === version;
        const failed = () => {
            if (!current()) return;
            clearGraph();
            graphFallback.hidden = false;
        };
        const timeout = setTimeout(failed, 2500);
        graphOff = () => clearTimeout(timeout);
        void import(graphUrl).then(module => {
            if (!current()) return;
            clearTimeout(timeout);
            graphArea.hidden = false;
            const dispose = module.mount(graphArea, payload, copy.graph, failed);
            if (current()) graphOff = dispose;
            else dispose?.();
        }).catch(failed);
    }

    function button(state, name, label, run) {
        const element = text('button', label);
        element.type = 'button';
        element.className = 'btn btn-secondary';
        element.dataset.deleteAction = name;
        const version = actionVersion;
        element.addEventListener('click', () => {
            if (active === state && dialog.open && version === actionVersion) run();
        });
        actions.append(element);
    }

    function clearActions() {
        actionVersion++;
        actions.replaceChildren();
    }

    function chainSteps(report) {
        if (report.chain.state !== 'ordered' || !report.actions.chain) return [];
        const links = new Map(report.links.map(link => [link.id, link]));
        const steps = report.chain.steps.map(id => links.get(id));
        return steps.every(Boolean) ? steps : [];
    }

    function matchesOrder(report, steps, kind) {
        if (report.chain.state !== 'ordered' || !report.actions.chain || report.chain.steps.length !== steps.length ||
            !steps.every((step, i) => step.id === report.chain.steps[i])) return false;
        const scoped = kind === 'link' ? report.links : report.links.filter(link =>
            link.source === report.target.id || link.target === report.target.id);
        return scoped.length === steps.length && steps.every(({ id, source, target }, i) =>
            source !== target && scoped.some(link => link.id === id) && (i === 0 || target === steps[i - 1].source));
    }

    function passageBlocker(report, kind) {
        if (!report) return copy.refreshUnavailable;
        const refused = report.exitRefusals?.[0];
        if (refused) {
            const link = report.links.find(row => row.id === refused.linkId);
            return fmt(refused.portalNames.length ? copy.exitPortal : copy.reasons['exit-in-use'],
                { link: display(link?.label, refused.linkId), portals: refused.portalNames.join(', ') });
        }
        const blocker = report.blockers.find(code => code !== 'unreachable-dependencies' &&
            !(kind === 'node' && ['bare-delete-dependencies', 'retire-required'].includes(code)));
        if (blocker && blocker !== 'target-absent') return knownCopy(copy.reasons, blocker, copy.blocked);
        if (report.target.presence !== 'present') return copy.chainChanged;
        if (report.coverage !== 'complete') return copy.truncated;
    }

    function pinPassage(state, report) {
        if (!report || typeof state.chainStep !== 'function' || !state.session || state.refusal || state.recheck ||
            passageBlocker(report, state.kind)) return;
        const steps = chainSteps(report);
        if (!steps.length || !matchesOrder(report, steps, state.kind) ||
            state.kind === 'link' && !steps.some(step => step.id === state.id)) return;
        // Retain values, not the mutable render/report. Names are for display only.
        return { target: { ...report.target }, links: report.links.map(link => ({ ...link })),
            steps: steps.map(step => step.id), removed: [], labels: new Map(steps.map(step => [step.id, step.label])) };
    }

    function renderProgress(passage) {
        const next = passage.steps[passage.removed.length];
        const name = id => display(passage.labels.get(id), id);
        list(progress, copy.chainRemoved, passage.removed.map(name), 'ol');
        if (next) progress.append(text('p', fmt(copy.chainCurrent, { link: name(next) })));
        list(progress, copy.chainRemaining, passage.steps.slice(passage.removed.length + 1).map(name), 'ol');
    }

    function renderPassage(state) {
        const passage = state.passage;
        if (passage.stopped) {
            setStatus(passage.stopped, true);
            body.append(text('p', copy.chainReopen));
            if (passage.operation) appendOperationStatus(passage.operation.id, passage.operation.status);
            return;
        }
        if (passage.done) {
            setStatus(state.kind === 'node' ? copy.chainNodeDone : copy.chainDone);
            return;
        }
        if (passage.flight || passage.checking) {
            setStatus(passage.checking ? copy.loading : copy.chainWaiting);
            return;
        }
        const next = passage.steps[passage.removed.length];
        const link = state.report.links.find(link => link.id === next);
        setStatus(copy.chainNext);
        button(state, passage.singleton ? 'standard' : 'chain', passage.singleton ? copy.standardLink :
            fmt(copy.chainPreview, { link: display(link.label, link.id) }), () => runChainStep(state));
        showGraph(state, { ...state.report, target: { ...link, kind: 'link' } }, state.report.links, new Set());
    }

    function stopPassage(state, reason, operation) {
        state.passage.stopped = reason;
        state.passage.operation = operation;
        render(state);
    }

    async function checkPassage(state) {
        const passage = state.passage;
        const nextSteps = passage.steps.slice(passage.removed.length);
        if (state.kind === 'link' && !nextSteps.length) {
            passage.done = true; // The last original DELETE itself proved the last removal.
            render(state);
            return;
        }
        passage.checking = true;
        render(state);
        // The last link still spans the surviving component even if the
        // originally selected link was in its middle and is now gone.
        const anchor = state.kind === 'link' ? passage.steps.at(-1) : state.id;
        const report = await read(state, state.kind, anchor);
        if (active !== state || !dialog.open) return;
        passage.checking = false;
        if (window._networkCsrfToken !== state.session) return stopPassage(state, copy.chainSessionChanged);
        const blocker = passageBlocker(report, state.kind);
        if (blocker) return stopPassage(state, blocker, report?.operation);
        if (!nextSteps.length) {
            // The passage never approves a bare node DELETE or retirement.
            if (report.links.length || report.chain.state !== 'none') return stopPassage(state, copy.chainChanged);
            passage.done = true;
            render(state);
            return;
        }
        const expected = passage.links.filter(link => !passage.removed.includes(link.id));
        if (report.links.length !== expected.length || !expected.every(({ id, source, target }) =>
            report.links.some(link => link.id === id && link.source === source && link.target === target))) {
            return stopPassage(state, copy.chainChanged);
        }
        const singleton = state.kind === 'link' && nextSteps.length === 1 && report.chain.state === 'none';
        if (singleton ? !report.actions.standard : !matchesOrder(report, nextSteps.map(id => expected.find(link => link.id === id)), state.kind)) {
            return stopPassage(state, copy.chainChanged);
        }
        for (const link of report.links) passage.labels.set(link.id, link.label);
        state.report = report;
        passage.singleton = singleton;
        render(state);
    }

    function bindStep(receive, current, links, linkId) {
        // Order belongs to precheck; Preview binds the directed edges and one removal.
        const remaining = new Map(links.map(link => [link.id, { source: link.source, target: link.target }]));
        receive.current = current;
        receive.matchesGraph = graph => !!graph && remaining.has(linkId) && graph.edges.length === remaining.size && graph.edges.every(edge => {
            const link = remaining.get(edge.id);
            return link && edge.source === link.source && edge.target === link.target &&
                edge.state === (edge.id === linkId ? 'removed' : 'retained');
        });
    }

    async function runChainStep(state) {
        const passage = state.passage;
        if (passage.flight || passage.stopped || passage.done || passage.checking) return;
        if (window._networkCsrfToken !== state.session) return stopPassage(state, copy.chainSessionChanged);
        const linkId = passage.steps[passage.removed.length];
        const flight = {};
        passage.flight = flight;
        passage.started = true;
        render(state);
        close.focus({ preventScroll: true });
        const currentWindow = () => active === state && dialog.open && passage.flight === flight;
        const current = () => currentWindow() && window._networkCsrfToken === state.session;
        let original;
        const receive = receipt => {
            if (!current() || original || receipt?.kind !== 'delete' || receipt.linkId !== linkId || receipt.status !== 'succeeded' ||
                !operationIdOk(receipt.operationId) || typeof receipt.expectedPreview !== 'string' ||
                !/^(?:[a-f0-9]{64}|[a-f0-9]{128})(?![\s\S])/.test(receipt.expectedPreview)) return false;
            original = receipt;
            return true;
        };
        bindStep(receive, current, passage.links.filter(link => !passage.removed.includes(link.id)), linkId);

        let result;
        try { result = await state.chainStep(linkId, receive); } catch (_) { /* Unconfirmed, never retry. */ }
        if (!currentWindow()) return;
        passage.flight = undefined;
        if (original && result === original) passage.removed.push(linkId);
        if (window._networkCsrfToken !== state.session) return stopPassage(state, copy.chainSessionChanged);
        if (original && result === original) {
            if (result.manualRecheck === true) return stopPassage(state, copy.chainPreviewMissing);
            return checkPassage(state);
        }
        const reason = ({ cancelled: copy.chainCancelled, refused: copy.chainRefused,
            'graph-changed': copy.chainChanged, 'not-dispatched': copy.chainNotSent })[result?.status] || copy.chainUnknown;
        stopPassage(state, reason, operationIdOk(result?.operationId) ? { id: result.operationId, status: 'journal' } : undefined);
    }

    function appendOperationStatus(operationId, lookup = 'journal') {
        if (!operationIdOk(operationId)) return;
        const link = text('a', fmt(copy.chainOperationStatus, { id: operationId }));
        link.href = `/api/cascade/rebuild/operations/${operationId}${lookup === 'apply' ? '' : '/journal'}`;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        body.append(link);
    }

    function originalActions(state, report) {
        if (report.actions.standard && typeof state.proceed === 'function') {
            button(state, 'standard', state.kind === 'node' ? copy.standardNode : copy.standardLink,
                () => handoff(state.proceed, state.kind === 'link' ? state.id : undefined));
        }
        if (report.actions.unreachable && typeof state.unreachable === 'function') {
            button(state, 'unreachable', copy.unreachable, () => handoff(state.unreachable, state.id));
        }
        if (state.kind === 'node' && report.actions.retire && typeof state.proceed === 'function') {
            button(state, 'retire', copy.retire, () => handoff(state.proceed));
        }
    }

    function render(state) {
        clearActions();
        clearGraph();
        body.replaceChildren();
        progress.replaceChildren();
        codes.replaceChildren();
        details.hidden = true;
        details.open = false;
        title.textContent = state.kind === 'node' ? copy.nodeTitle : copy.linkTitle;
        const report = state.report;
        const target = state.passage?.target || report?.target;
        subject.hidden = !target;
        subject.textContent = target ? display(target.label, target.id) : '';
        if (state.passage) {
            renderProgress(state.passage);
            if (state.passage.started || state.passage.stopped) return renderPassage(state);
        }
        if (!report) {
            const loading = state.phase === 'loading';
            if (state.refusal) {
                setStatus(state.refusal, true);
                body.append(text('p', loading ? copy.loading : copy.refreshUnavailable));
            } else {
                setStatus(loading ? copy.loading : copy.unavailable, !loading);
            }
            return;
        }

        list(body, copy.dependencies, report.dependencies
            .map(row => `${display(row.label, row.id)} · ${knownCopy(copy.dependencyKinds, row.kind, copy.dependencyUnknown)}`));
        list(body, copy.links, report.links.map(link => display(link.label, link.id)));
        list(body, copy.hosts, report.hosts.map(host => [display(host.label, host.id), roleCopy(host.role),
            host.disposition !== 'not-verified' && copy.dispositions[host.disposition]].filter(Boolean).join(' · ')));
        if (report.hosts.some(host => host.disposition === 'not-verified')) body.append(text('p', copy.dispositions['not-verified']));
        body.append(text('h3', copy.clientImpact));
        const { kind, assigned } = report.clientImpact;
        const impact = kind === 'assignments' ? copy.impactAssignments : kind === 'traffic' ? copy.impactTraffic : copy.impactUnknown;
        body.append(text('p', impact));
        if (kind === 'assignments' && assigned !== undefined) body.append(text('p', fmt(copy.impactCount, { count: assigned })));
        const linkLabels = new Map(report.links.map(link => [link.id, display(link.label, link.id)]));
        const refused = (report.exitRefusals || []).map(row => fmt(row.portalNames.length ? copy.exitPortal : copy.reasons['exit-in-use'],
            { link: linkLabels.get(row.linkId), portals: row.portalNames.join(', ') }));
        if (report.blockers.length) {
            list(body, copy.blockers, [...refused, ...new Set(report.blockers.filter(code => code !== 'exit-in-use' || !refused.length)
                .map(code => knownCopy(copy.reasons, code, copy.reasonUnknown)))]);
            codes.append(...report.blockers.map(code => text('li', code)));
            details.hidden = false;
        }
        const activity = report.blockers.find(code => blockedDuringRead.includes(code));
        if (state.refusal && (activity || report.coverage !== 'complete' || target.presence !== 'present')) {
            body.append(text('p', state.refusal));
        }
        if (activity) {
            setStatus(knownCopy(copy.reasons, activity, copy.blocked), true);
            if (report.operation) appendOperationStatus(report.operation.id, report.operation.status);
            return;
        }
        if (confirmedAbsent(report)) { setStatus(copy.absent); return; }
        if (report.coverage !== 'complete') { setStatus(copy.truncated, true); return; }
        if (report.target.presence !== 'present') { setStatus(copy.unavailable, true); return; }
        const steps = chainSteps(report);
        const first = steps[0];
        const blockingLinks = new Set(report.exitRefusals?.map(row => row.linkId));
        const prerequisite = first && (state.kind === 'node' || first.id !== state.id) ? first : undefined;
        if (prerequisite) blockingLinks.add(prerequisite.id);
        if (state.refusedLink) blockingLinks.add(state.refusedLink);
        if (steps.length) {
            body.append(text('p', state.passage ? copy.chainConsent : copy.chainOrdered));
            list(body, copy.chainTitle, steps.map(step => display(step.label, step.id)), 'ol');
            if (!state.refusal && typeof state.chainStep === 'function') {
                button(state, 'chain', fmt(copy.chainPreview, { link: display(first.label, first.id) }),
                    () => state.passage ? runChainStep(state) : handoff(receive => state.chainStep(first.id, receive), first.id, true));
            }
        } else {
            if (report.chain.state !== 'none') body.append(text('p', copy.chainAmbiguous));
            if (!state.refusal) originalActions(state, report);
        }
        const actionable = actions.childElementCount > 0;
        const lead = state.refusal || (actionable && prerequisite ? fmt(copy.firstLink, {
            target: display(target.label, target.id), link: linkLabels.get(prerequisite.id),
        })
            : actionable ? copy.ready : refused[0] || copy.blocked);
        setStatus(lead, !actionable || !!prerequisite);
        showGraph(state, report, report.links, blockingLinks);
    }

    function restoreFocus(state) {
        if (state?.trigger?.isConnected) state.trigger.focus({ preventScroll: true });
    }

    function dismiss(restore = true) {
        const state = active;
        active = undefined;
        state?.request?.abort();
        clearActions();
        clearGraph();
        if (dialog.open) dialog.close();
        if (restore) restoreFocus(state);
    }

    let pendingPreview;
    function handoff(callback, linkId, chain = false) {
        const state = active;
        dismiss();
        // The selected stock entry point owns every confirmation and any mutation.
        // Only its original operation-bound success may offer a fresh check.
        const pending = linkId && { state, linkId };
        pendingPreview = pending;
        const current = () => pendingPreview === pending && !!state.session && window._networkCsrfToken === state.session;
        const receive = receipt => {
            if (!current() || receipt?.kind !== 'delete' || receipt.linkId !== linkId || receipt.status !== 'succeeded' ||
                !operationIdOk(receipt.operationId)) return;
            if (state.kind === 'link' && state.id === linkId) return { absent: copy.absent };
            return {
                label: copy.checkAgain,
                target: display(state.report.target.label, state.id),
                open() {
                    if (!current() || active || document.querySelector('dialog[open]')) return;
                    const { kind, id, proceed, unreachable, chainStep, trigger, session } = state;
                    pendingPreview = undefined;
                    active = { kind, id, proceed, unreachable, chainStep, trigger, session, recheck: true };
                    dialog.showModal();
                    void load(active);
                },
            };
        };
        if (chain) bindStep(receive, current, state.report.links, linkId);
        const settled = result => {
            if (pendingPreview !== pending || !pending) return;
            pendingPreview = undefined;
            if (active || document.querySelector('dialog[open]')) return;
            if (chain && (result?.status === 'graph-changed' || result?.status === 'not-dispatched')) {
                const refusal = window._networkCsrfToken !== state.session ? copy.chainSessionChanged
                    : result.status === 'graph-changed' ? copy.chainChanged : copy.chainNotSent;
                // The advisory is closed during a one-step handoff. Show the
                // stop reason without old inventory or an automatic new read.
                active = { ...state, report: undefined, phase: 'unavailable', refusal };
                dialog.showModal();
                close.focus({ preventScroll: true });
                render(active);
                return;
            }
            if (!pending.message) return;
            active = { ...state, refusal: pending.message, refusedLink: linkId };
            dialog.showModal();
            void load(active);
        };
        try { void Promise.resolve(callback(chain ? receive : undefined)).then(settled, settled); }
        catch { settled(); }
    }

    async function load(state) {
        state.report = undefined;
        state.phase = 'loading';
        close.focus({ preventScroll: true });
        part('Scroll').scrollTop = 0;
        render(state);
        const report = await read(state, state.kind, state.id);
        if (active !== state || !dialog.open) return;
        if (state.recheck && window._networkCsrfToken !== state.session) { dismiss(); return; }
        state.report = report;
        state.phase = report ? 'ready' : 'unavailable';
        state.passage = pinPassage(state, report);
        render(state);
    }

    close.addEventListener('click', () => dismiss());
    dialog.addEventListener('cancel', event => { event.preventDefault(); dismiss(); });
    dialog.addEventListener('close', () => {
        // A close queued by a previous opening must not dismiss a newer one.
        if (active && !dialog.open) dismiss();
    });
    window.addEventListener('pagehide', () => { pendingPreview = undefined; dismiss(false); });

    window.C3DeleteWindow = Object.freeze({ open(options = {}) {
        const { kind, id, proceed, unreachable, chainStep } = options || {};
        if (!kinds.includes(kind) || !idOk(id)) return false;
        if (document.querySelector('dialog[open]:not(#deleteWindow)')) return false;
        pendingPreview = undefined;
        const trigger = active?.trigger && dialog.open ? active.trigger : document.activeElement;
        active?.request?.abort();
        active = { kind, id, proceed, unreachable, chainStep, trigger, session: window._networkCsrfToken, phase: 'loading' };
        if (!dialog.open) {
            dialog.showModal();
            close.focus({ preventScroll: true });
        }
        void load(active);
        return true;
    }, previewRefused(linkId, message) {
        if (pendingPreview && pendingPreview.linkId === linkId && typeof message === 'string' && message.trim() && message.length <= 4096) {
            pendingPreview.message = message;
        }
    } });
})();