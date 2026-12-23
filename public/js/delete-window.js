/* Read-only setup for the stock delete / retirement flows. No write or polling API here. */
(() => {
    'use strict';
    const part = suffix => document.getElementById(`deleteWindow${suffix}`);
    const dialog = part('');
    if (typeof dialog?.showModal !== 'function' || window.C3DeleteWindow) return;

    const copy = JSON.parse(part('Copy').textContent);
    const title = part('Title'), subject = part('Target'), status = part('Status'), body = part('Body');
    const details = part('Details'), codes = part('Codes'), graphArea = part('Graph'), graphFallback = part('GraphFallback');
    const actions = part('Actions'), close = part('Close');
    const graphUrl = '/js/network/dist/preview-graph.js?v=73ca3653c52131d5';
    const MAX_ROWS = 128, MAX_BYTES = 256 * 1024, READ_MS = 7500;
    const kinds = ['node', 'link'];
    const roles = ['portal', 'relay', 'bridge', 'standalone', 'cdn'];
    const dispositions = ['panel-only', 'not-verified', 'settings-change'];
    const actionKeys = ['standard', 'unreachable', 'retire', 'chain'];
    const blockedDuringRead = ['operation-running', 'operation-unknown', 'inventory-changed'];
    const retained = new Map();
    let active, graphOff, graphVersion = 0, actionVersion = 0;

    const idOk = value => typeof value === 'string' && value.length === 24 && /^[a-f0-9]{24}$/.test(value);
    const operationIdOk = id => typeof id === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/.test(id);
    const tokenOk = value => typeof value === 'string' && value.length > 0 && value.length <= 96 && !/[^\w.:-]/.test(value);
    const labelOk = value => typeof value === 'string' && value.length <= 256;
    const isObject = value => !!value && typeof value === 'object' && !Array.isArray(value);
    const rows = (value, predicate) => Array.isArray(value) && value.length <= MAX_ROWS && value.every(predicate);
    const unique = values => new Set(values).size === values.length;
    const fmt = (text, values) => text.replace(/\{(\w+)\}/g, (raw, key) => Object.hasOwn(values, key) ? values[key] : raw);
    const display = (label, id) => label && label !== id ? label : copy.unnamed;
    const knownCopy = (group, key, fallback) => group && Object.hasOwn(group, key) ? group[key] : fallback;

    function validReport(value, kind, id) {
        if (!isObject(value) || value.version !== 1 || Object.hasOwn(value, 'error')) return false;
        const { target, coverage, dependencies, blockers, hosts, links, chain, clientImpact, actions: allowed, operation } = value;
        return isObject(target) && target.kind === kind && target.id === id && labelOk(target.label) &&
            ['present', 'absent'].includes(target.presence) && ['complete', 'partial'].includes(coverage) &&
            rows(dependencies, row => isObject(row) && tokenOk(row.kind) && tokenOk(row.id) && labelOk(row.label)) &&
            rows(blockers, tokenOk) && rows(hosts, row => isObject(row) && idOk(row.id) && labelOk(row.label) &&
                tokenOk(row.role) && dispositions.includes(row.disposition)) && unique(hosts.map(row => row.id)) &&
            rows(links, row => isObject(row) && idOk(row.id) && idOk(row.source) && idOk(row.target) &&
                labelOk(row.label)) && unique(links.map(row => row.id)) &&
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

    function showGraph(state, report, links) {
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
                role: roles.includes(host?.role) ? host.role : 'unknown', flag: '',
                status: 'unknown', state: selected ? 'removed' : 'retained' });
        }
        if (kind === 'node') addNode(id);
        const edges = links.map(({ id: linkId, source, target }) => {
            addNode(source); addNode(target);
            return { id: linkId, source, target, state: kind === 'link' && linkId === id ? 'removed' : 'retained' };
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

    const targetKey = (kind, id) => `${kind}:${id}`;
    const checking = state => ['handoff', 'checking-absence', 'checking-plan'].includes(state?.phase);
    const stopped = state => ['unknown', 'chain-changed', 'chain-refused'].includes(state?.phase);

    function overlap(state, report) {
        for (const chain of retained.values()) {
            if (chain === state || ['chain-finished', 'chain-original'].includes(chain.phase) ||
                chain.phase === 'chain-refused' && !chain.done.length) continue;
            if (chain.plan.some(step => (state.kind === 'link' ? state.id === step.id :
                state.id === step.source || state.id === step.target) || report?.links.some(row => row.id === step.id))) return chain;
        }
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
            button(state, 'standard', state.kind === 'node' ? copy.standardNode : copy.standardLink, () => handoff(state.proceed));
        }
        if (report.actions.unreachable && typeof state.unreachable === 'function') {
            button(state, 'unreachable', copy.unreachable, () => handoff(state.unreachable));
        }
        if (state.kind === 'node' && report.actions.retire && typeof state.proceed === 'function') {
            button(state, 'retire', copy.retire, () => handoff(state.proceed));
        }
    }

    function render(state) {
        clearActions();
        clearGraph();
        body.replaceChildren();
        codes.replaceChildren();
        details.hidden = true;
        details.open = false;
        title.textContent = state.kind === 'node' ? copy.nodeTitle : copy.linkTitle;
        const report = state.report;
        const target = state.original ?? report?.target;
        subject.hidden = !target;
        subject.textContent = target ? display(target.label, target.id) : '';
        const blockedBy = overlap(state, report);
        if (blockedBy && !stopped(state)) {
            setStatus(copy.chainRelated, true);
            if (stopped(blockedBy)) appendOperationStatus(blockedBy.operationId);
            return;
        }
        if (!report) {
            setStatus(state.phase === 'loading' ? copy.loading : copy.unavailable, state.phase !== 'loading');
            return;
        }

        list(body, copy.dependencies, report.dependencies
            .map(row => `${display(row.label, row.id)} · ${knownCopy(copy.dependencyKinds, row.kind, copy.dependencyUnknown)}`));
        list(body, copy.links, report.links.map(link => display(link.label, link.id)));
        list(body, copy.hosts, report.hosts.map(host => `${display(host.label, host.id)} · ${roleCopy(host.role)} — ${copy.dispositions[host.disposition]}`));
        body.append(text('h3', copy.clientImpact));
        const { kind, assigned } = report.clientImpact;
        const impact = kind === 'assignments' ? copy.impactAssignments : kind === 'traffic' ? copy.impactTraffic : copy.impactUnknown;
        body.append(text('p', impact));
        if (kind === 'assignments' && assigned !== undefined) body.append(text('p', fmt(copy.impactCount, { count: assigned })));
        if (report.blockers.length) {
            list(body, copy.blockers, [...new Set(report.blockers.map(code =>
                knownCopy(copy.reasons, code, copy.reasonUnknown)))]);
            codes.append(...report.blockers.map(code => text('li', code)));
            details.hidden = false;
        }
        if (state.done.length) list(body, copy.chainVerified, state.done.map(step => display(step.label, step.id)), 'ol');

        if (stopped(state)) {
            setStatus(state.phase === 'unknown' ? copy.chainUnknown : state.phase === 'chain-changed' ? copy.chainChanged : copy.chainRefused, true);
            appendOperationStatus(state.operationId);
            return;
        }
        if (checking(state)) {
            setStatus(state.phase === 'checking-absence' ? copy.chainChecking : copy.chainRefreshing);
            return;
        }
        if (state.phase === 'chain-finished') {
            setStatus(confirmedAbsent(report) ? copy.chainFinishedAbsent : copy.chainFinished);
            if (!confirmedAbsent(report)) button(state, 'refresh', copy.chainCheckOriginal, () => reviewChain(state, true));
            return;
        }
        const activity = report.blockers.find(code => blockedDuringRead.includes(code));
        if (activity) {
            setStatus(knownCopy(copy.reasons, activity, copy.blocked), true);
            if (report.operation) appendOperationStatus(report.operation.id, report.operation.status);
            return;
        }
        if (confirmedAbsent(report)) { setStatus(copy.absent); return; }
        if (report.coverage !== 'complete') { setStatus(copy.truncated, true); return; }
        if (report.target.presence !== 'present') { setStatus(copy.unavailable, true); return; }
        const steps = state.plan ? state.remaining ?? [] : chainSteps(report);
        if (steps.length) {
            body.append(text('p', copy.chainOrdered));
            list(body, copy.chainTitle, steps.map(step => display(step.label, step.id)), 'ol');
            if (typeof state.chainStep === 'function') {
                const step = steps[0];
                button(state, 'chain', fmt(copy.chainPreview, { link: display(step.label, step.id) }), () => runStep(state, steps));
            }
        } else if (!state.plan && (report.chain.state === 'ambiguous' || report.chain.state === 'ordered')) {
            body.append(text('p', copy.chainAmbiguous));
        }
        // The original writer is a separate, explicit action after the last read.
        if (!state.plan || state.phase === 'chain-original') originalActions(state, report);
        const actionable = actions.childElementCount > 0;
        setStatus(actionable ? copy.ready : copy.blocked, !actionable);
        if (!state.original || report.target.kind === state.kind && report.target.id === state.id) showGraph(state, report, report.links);
    }

    function restoreFocus(state) {
        if (state?.trigger?.isConnected) state.trigger.focus({ preventScroll: true });
    }

    function dismiss(restore = true) {
        const state = active;
        active = undefined;
        if (checking(state)) state.phase = 'unknown';
        state?.request?.abort();
        clearActions();
        clearGraph();
        if (dialog.open) dialog.close();
        if (restore) restoreFocus(state);
    }

    function handoff(callback) {
        dismiss();
        // The selected stock entry point owns every confirmation and any mutation.
        void callback();
    }

    function show(state) {
        if (!dialog.open) {
            if (document.querySelector('dialog[open]')) return false;
            dialog.showModal();
            close.focus({ preventScroll: true });
        }
        state.suspended = false;
        render(state);
        return true;
    }

    function resume(state) {
        return active === state && show(state);
    }

    const sameEdge = (edge, pin) => !!pin && edge.source === pin.source && edge.target === pin.target;

    function freshSteps(state, report, remaining, viaLink) {
        if (report?.coverage !== 'complete' || report.target.presence !== 'present') return;
        const links = new Map(report.links.map(link => [link.id, link]));
        const done = new Set(state.done.map(step => step.id));
        if (report.links.some(row => done.has(row.id) || !sameEdge(row, state.context.get(row.id))) ||
            remaining.some(step => !links.has(step.id)) || viaLink && links.size !== remaining.length) return;
        if (remaining.length) {
            const ordered = chainSteps(report);
            // The stock inventory reports no ordered chain for a true singleton.
            if (report.chain.state === 'none') {
                if (report.target.kind !== 'link' || remaining.length !== 1 || links.size !== 1 || !report.actions.standard) return;
            } else if (ordered.length !== remaining.length || ordered.some((row, i) => row.id !== remaining[i].id)) return;
        } else if (report.chain.state !== 'none') return;
        return remaining.map(step => links.get(step.id));
    }

    async function reviewChain(state, allowOriginal = false) {
        state.phase = 'checking-plan';
        if (!resume(state)) { state.phase = 'unknown'; return; }
        const original = await read(state, state.kind, state.id);
        if (active !== state || !dialog.open) return;
        const done = new Set(state.done.map(step => step.id));
        const remaining = state.plan.filter(step => !done.has(step.id));
        // Absence of the original is evidence only of row absence, never of
        // completion. A selected link can be absent because a prior, separately
        // acknowledged and checked step removed it. Re-anchor only to the exact
        // next admitted link and require its complete component to match.
        const originalRemoved = state.kind === 'link' && done.has(state.id);
        let fresh = original, steps;
        if (originalRemoved && confirmedAbsent(original)) {
            if (!remaining.length) steps = [];
            else {
                fresh = await read(state, 'link', remaining[0].id);
                if (active !== state || !dialog.open) return;
                steps = freshSteps(state, fresh, remaining, true);
            }
        } else if (!originalRemoved) steps = freshSteps(state, fresh, remaining, false);
        if (!steps || overlap(state, fresh)) {
            state.phase = 'chain-changed';
            state.report = original ?? state.report;
        } else {
            state.remaining = steps;
            state.report = fresh;
            state.phase = steps.length ? 'chain-next' : allowOriginal ? 'chain-original' : 'chain-finished';
        }
        resume(state);
    }

    async function runStep(state, steps) {
        const step = steps[0];
        if (!state.plan) {
            state.plan = steps.map(row => ({ ...row }));
            state.context = new Map(state.report.links.map(row => [row.id, { ...row }]));
            state.original = { ...state.report.target };
            state.receipts = new Set();
            retained.set(targetKey(state.kind, state.id), state);
        }
        clearActions();
        clearGraph();
        state.phase = 'handoff';
        state.suspended = true;
        state.operationId = undefined;
        dialog.close();
        restoreFocus(state);
        let outcome;
        try { outcome = await state.chainStep(step.id); } catch (_) { /* Not proof of non-dispatch. */ }
        const bound = isObject(outcome) && outcome.kind === 'delete' && outcome.linkId === step.id;
        const operationId = bound && operationIdOk(outcome.operationId) && !state.receipts.has(outcome.operationId) ? outcome.operationId : undefined;
        state.operationId = operationId;
        if (active !== state || state.phase !== 'handoff') return;
        const clean = bound && !Object.hasOwn(outcome, 'error');
        if (clean && outcome.status === 'refused' && (operationId || outcome.operationId === undefined)) {
            state.phase = 'chain-refused';
            resume(state);
            return;
        }
        if (clean && operationId && outcome.status === 'succeeded') {
            state.receipts.add(operationId);
            state.phase = 'checking-absence';
            if (!resume(state)) { state.phase = 'unknown'; return; }
            const confirmed = await read(state, 'link', step.id);
            if (active !== state || !dialog.open) return;
            if (confirmedAbsent(confirmed)) {
                state.done.push(step);
                await reviewChain(state);
                return;
            }
        }
        // Do not replace or poll the stock operation dialog. Its own dismissal
        // or later advisory reopening must not create another Preview.
        state.phase = 'unknown';
        resume(state);
    }

    async function load(state) {
        state.report = undefined;
        state.done = [];
        state.phase = 'loading';
        close.focus({ preventScroll: true });
        part('Scroll').scrollTop = 0;
        render(state);
        const report = await read(state, state.kind, state.id);
        if (active !== state || !dialog.open) return;
        state.report = report;
        state.phase = report ? 'ready' : 'unavailable';
        render(state);
    }

    close.addEventListener('click', () => dismiss());
    dialog.addEventListener('cancel', event => { event.preventDefault(); dismiss(); });
    dialog.addEventListener('close', () => {
        // Native close events are queued; do not invalidate a newer open or the
        // intentional suspension while stock owns a chain step.
        if (active && !dialog.open && !active.suspended) dismiss();
    });
    window.addEventListener('pagehide', () => dismiss(false));

    window.C3DeleteWindow = Object.freeze({ open(options = {}) {
        const { kind, id, proceed, unreachable, chainStep } = options || {};
        if (!kinds.includes(kind) || !idOk(id)) return false;
        if (checking(active)) return false;
        if (!dialog.open && document.querySelector('dialog[open]')) return false;
        const trigger = active?.trigger && dialog.open ? active.trigger : document.activeElement;
        active?.request?.abort();
        const saved = retained.get(targetKey(kind, id));
        if (saved) {
            active = saved;
            Object.assign(saved, { trigger, proceed, unreachable, chainStep });
            if (stopped(saved)) return show(saved);
            void reviewChain(saved);
            return true;
        }
        active = { kind, id, proceed, unreachable, chainStep, trigger, done: [], phase: 'loading' };
        if (overlap(active)) return show(active);
        if (!dialog.open) {
            dialog.showModal();
            close.focus({ preventScroll: true });
        }
        void load(active);
        return true;
    } });
})();
