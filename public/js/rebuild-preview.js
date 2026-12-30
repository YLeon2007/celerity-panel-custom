(function () {
    'use strict';

    const previewRoles = ['portal', 'bridge', 'relay', 'standalone'];
    const previewSections = ['inbounds', 'outbounds', 'routing', 'reverse', 'log', 'api', 'stats', 'policy', 'dns', 'observatory'];
    // In Russian the verb can agree with the first named section.
    const pluralPreviewSections = new Set(['routing', 'reverse', 'policy']);
    const exitWarningKeys = new Map([['lost', 'exitLost'], ['blocked', 'exitBlocked'], ['default-lost', 'defaultExitLost']]);
    let previewDialogPending = false;

    const publicId = value => typeof value === 'string' && value.length === 24 && /^[a-f0-9]+$/i.test(value);
    const signedPreview = value => typeof value === 'string' && /^[a-f0-9]{128}(?![\s\S])/.test(value);
    const consentToken = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
    const portalCoreUnsupported = 'REBUILD_RELAY_RESERVE_PORTAL_CORE_UNSUPPORTED';
    const portalRestartRequired = 'REBUILD_RELAY_RESERVE_PORTAL_RESTART_CONFIRMATION_REQUIRED';
    const portalRestartRefused = (status, error) => status === 409 && error?.code === portalRestartRequired &&
        error.outcome === 'not-dispatched';
    const channelRef = value => typeof value === 'string' && /^[a-f0-9]{8}(?![\s\S])/.test(value);
    const oneLine = value => typeof value === 'string' ? value.replace(/[\s\p{Cc}\p{Bidi_Control}]+/gu, ' ').trim().slice(0, 120) : '';
    const validPort = value => Number.isInteger(value) && value > 0 && value <= 65535;
    const namingFields = ['label', 'uniqueName', 'flag'];
    const clientFields = ['tag', 'port', 'protocol', 'transport', 'security', 'dest', 'sni', 'keys', 'privateKey', 'publicKey', 'shortIds', 'flow', 'cascadePublication', 'fingerprint', ...namingFields];
    const hiddenClientFields = new Set(['keys', 'privateKey', 'publicKey', 'shortIds']);
    const publicationCodes = new Set(['REBUILD_PUBLICATION_INVALID', 'REBUILD_PUBLICATION_UNSUPPORTED', 'REBUILD_PUBLICATION_STALE']);
    const publicationRouteId = value => Number.isInteger(value) && value >= 1 && value <= 4095;
    const publicProbeUrl = value => {
        if (typeof value !== 'string' || value.length > 255 || !/^https:\/\/[^\s\p{Cc}\p{Bidi_Control}"'<>\\]+(?![\s\S])/iu.test(value)) return false;
        try {
            const { hostname, username, password } = new URL(value);
            return Boolean(hostname && !username && !password);
        } catch (_) { return false; }
    };
    const publicationSettings = (settings, copy) => Boolean(fixedLabel(copy.modes, settings?.publishMode) &&
        fixedLabel(copy.strategies, settings.balancerStrategy) && fixedLabel(copy.fallbacks, settings.fallback) &&
        publicProbeUrl(settings.probeUrl) &&
        typeof settings.probeInterval === 'string' && /^\d{1,5}(?:ms|s|m|h)(?![\s\S])/.test(settings.probeInterval));

    const fingerprints = new Set(['chrome', 'firefox', 'safari', 'ios', 'android', 'edge', '360', 'qq', 'random', 'randomized', 'unknown']);
    function clientValue(field, value, copy) {
        if (field === 'fingerprint') {
            if (Array.isArray(value)) return value.length > 0 && value.length <= fingerprints.size && value.every(item => fingerprints.has(item))
                ? `${copy.fingerprintPool} (${value.join(', ')})` : null;
            return fingerprints.has(value) ? value : null;
        }
        if (field === 'uniqueName') return typeof value === 'boolean' ? (value ? copy.enabled : copy.disabled) : null;
        if (field === 'label' || field === 'flag') return typeof value === 'string' ? oneLine(value) || '—' : null;
        if (value == null || value === '') return '—';
        if (field === 'port') return validPort(value) ? String(value) : null;
        if (field === 'tag') return oneLine(value) || null;
        if (field === 'dest') {
            // The host alone can be 253 characters; keep the complete port.
            const match = typeof value === 'string' && /^(?:\[[0-9a-fA-F:.]{1,251}\]|[a-zA-Z0-9.-]{1,253}):(\d{1,5})(?![\s\S])/.exec(value);
            return match && validPort(Number(match[1])) ? value : null;
        }
        if (['sni', 'flow'].includes(field)) {
            const pattern = field === 'flow' ? /^[\w.-]{0,40}(?![\s\S])/u : /^[\w.*:\[\]-]{1,253}(?![\s\S])/u;
            const list = Array.isArray(value) ? value : [value];
            return list.length <= 32 && list.every(item => typeof item === 'string' && pattern.test(item))
                ? list.map(item => item || '—').join(', ') || '—' : null;
        }
        return typeof value === 'string' && /^[\w.-]{1,40}(?![\s\S])/.test(value) ? value : null;
    }

    function clientChangeLines(report, copy) {
        if (!copy || !Array.isArray(report.clientChanges) || !report.clientChanges.length) return null;
        const nodes = new Map(report.nodes.map(node => [node.nodeId, node]));
        const lines = new Map();
        for (const row of report.clientChanges) {
            if (!publicId(row?.nodeId) || !nodes.has(row.nodeId) || lines.has(row.nodeId) ||
                !Array.isArray(row.inbounds) || !row.inbounds.length) return null;
            const inbounds = [];
            for (const inbound of row.inbounds) {
                if (!Array.isArray(inbound?.changes) || !inbound.changes.length) return null;
                const lifecycle = inbound.changes.length === 1 && inbound.changes[0]?.field;
                if (lifecycle === 'added' || lifecycle === 'removed') {
                    const tag = oneLine(inbound.tag);
                    const template = lifecycle === 'added' ? copy.inboundAdded : copy.inboundRemoved;
                    if (!tag || !validPort(inbound.port) || !template) return null;
                    // A listener change has a public identity, not before/after values.
                    inbounds.push(template.replace(/\{(tag|port)\}/g, (_, key) => key === 'tag' ? tag : String(inbound.port)));
                    continue;
                }
                const heading = copy.inbound.replace(/\{(tag|port)\}/g, (_, key) => key === 'tag'
                    ? oneLine(inbound.tag) || '—' : validPort(inbound.port) ? String(inbound.port) : '—');
                const fields = [heading];
                for (const change of inbound.changes) {
                    const field = change?.field;
                    if (!clientFields.includes(field)) return null;
                    if (field === 'cascadePublication') {
                        if (!copy.fields.cascadePublication || typeof change.before !== 'string' || typeof change.after !== 'string') return null;
                        fields.push(`  • ${copy.fields.cascadePublication}: ${copy.changed}`);
                        continue;
                    }
                    const hidden = hiddenClientFields.has(field);
                    const before = hidden ? null : clientValue(field, change.before, copy);
                    const after = hidden ? null : clientValue(field, change.after, copy);
                    if (field === 'fingerprint' && (!copy.fields.fingerprint || !copy.fingerprintPool || before === null || after === null)) return null;
                    const label = copy.fields[field] || copy.fields.keys;
                    fields.push(`  • ${label}: ${hidden ? (field === 'keys' ? copy.keyChanged : copy.changed)
                        : before === null || after === null || before === after ? copy.changed : `${before} → ${after}`}`);
                }
                inbounds.push(fields.join('\n'));
            }
            lines.set(row.nodeId, { name: oneLine(row.nodeName), inbounds });
        }
        return lines;
    }

    function publicationPreview(report, copy) {
        // The sidecar supplies public display values. Each row must match a single protected MAIN change.
        const changes = new Map();
        if (Array.isArray(report.clientChanges)) {
            for (const row of report.clientChanges) {
                if (!Array.isArray(row?.inbounds)) continue;
                for (const inbound of row.inbounds) {
                    if (!Array.isArray(inbound?.changes)) continue;
                    for (const change of inbound.changes) if (change?.field === 'cascadePublication') {
                        changes.set(row.nodeId, (changes.get(row.nodeId) || 0) + 1);
                    }
                }
            }
        }
        const rows = report.cascadePublications;
        const lines = new Map();
        if (!changes.size && (rows === undefined || Array.isArray(rows) && rows.length === 0)) return { lines, direct: false };
        if (!copy || !Array.isArray(rows) || rows.length !== changes.size) return null;

        const known = new Set(report.nodes.map(node => node.nodeId));
        let direct = false;
        for (const row of rows) {
            if (!publicId(row?.nodeId) || !known.has(row.nodeId) || changes.get(row.nodeId) !== 1 || lines.has(row.nodeId) ||
                row.before === null && row.after === null) return null;
            const before = publicationSnapshotLines(row.before, copy), after = publicationSnapshotLines(row.after, copy);
            if (!before || !after) return null;
            const probeChanged = row.before && row.after && row.before.settings.probeUrl !== row.after.settings.probeUrl;
            lines.set(row.nodeId, [`  ${copy.before}: ${before.join('\n    ')}`, `  ${copy.after}: ${after.join('\n    ')}`,
                ...(probeChanged ? [`  ${copy.probeChanged}`] : [])]);
            direct ||= row.after?.settings.fallback === 'direct';
        }
        return { lines, direct };
    }

    function publicationSnapshotLines(snapshot, copy) {
        if (snapshot === null) return [copy.legacy];
        if (snapshot?.schema !== 1 || !publicationSettings(snapshot.settings, copy) ||
            !Array.isArray(snapshot.exits) || snapshot.exits.length > 4095) return null;
        const { publishMode, balancerStrategy, fallback, probeInterval } = snapshot.settings;
        const result = [copy.modes[publishMode], `${copy.strategy}: ${copy.strategies[balancerStrategy]}`,
            `${copy.fallback}: ${copy.fallbacks[fallback]}`, `${copy.probeInterval}: ${probeInterval}`];
        const routeIds = new Set(), linkIds = new Set();
        for (const exit of snapshot.exits) {
            if (!publicId(exit?.linkId) || !publicId(exit.bridgeId) || !publicationRouteId(exit.routeId) ||
                routeIds.has(exit.routeId) || linkIds.has(exit.linkId) || typeof exit.label !== 'string' ||
                exit.label.length > 64 || !oneLine(exit.label) || typeof exit.publishInSubscription !== 'boolean' ||
                typeof exit.includeInBalancer !== 'boolean') return null;
            routeIds.add(exit.routeId);
            linkIds.add(exit.linkId);
            const state = [exit.publishInSubscription ? copy.exitPublished : copy.exitHidden,
                exit.includeInBalancer ? copy.exitInBalancer : copy.exitOutsideBalancer];
            result.push(`#${exit.routeId} · ${oneLine(exit.label)} (${state.join(', ')})`);
        }
        if (!routeIds.size) result.push(copy.noLinks);
        return result;
    }

    function exitName(exit, lookupNode, labels) {
        if (exit === null) return labels.noPortalExit;
        if (!publicId(exit?.nodeId)) return labels.unknownPortalExit;
        const name = [exit.name, lookupNode(exit.nodeId)?.label].map(oneLine)
            .find(value => value && value.toLowerCase() !== exit.nodeId.toLowerCase()) || labels.unknownPortalExit;
        const suffix = publicId(exit.linkId) ? exit.linkId.slice(-8) : channelRef(exit.channelRef) ? exit.channelRef : null;
        if (!suffix) return name;
        const label = oneLine(exit.linkName);
        const shortId = '#' + suffix;
        return `${name} (${label ? `${label} · ${shortId}` : shortId})`;
    }

    function extraInboundExitLines(report, labels) {
        const lines = new Map();
        const knownNodes = new Set(report.nodes.map(node => node.nodeId));
        const append = (nodeId, line) => {
            if (!lines.has(nodeId)) lines.set(nodeId, []);
            lines.get(nodeId).push(line);
        };
        if (labels.extraInboundRelayPath && Array.isArray(report.extraInboundRelayPaths)) {
            for (const row of report.extraInboundRelayPaths) {
                if (!publicId(row?.nodeId) || !knownNodes.has(row.nodeId) || !Array.isArray(row.path)
                    || row.path.length < 2 || row.path.length > report.nodes.length - 1
                    || !row.path.every(hop => publicId(hop?.nodeId) && hop.nodeId !== row.nodeId && knownNodes.has(hop.nodeId))) continue;
                const tag = oneLine(row.inboundTag);
                if (tag) {
                    const path = row.path.map(hop => oneLine(hop.name) || labels.unknownPortalExit).join(' → ');
                    append(row.nodeId, labels.extraInboundRelayPath.replace(/\{(tag|path)\}/g, (_, key) => key === 'tag' ? tag : path));
                }
            }
        }
        if (!Array.isArray(report.extraInboundExitChanges) || !labels.extraInboundExitChange || !labels.extraInboundExitInherit) return lines;
        const exitLabel = value => value === null ? labels.extraInboundExitInherit : oneLine(value);
        for (const row of report.extraInboundExitChanges) {
            if (!publicId(row?.nodeId) || !knownNodes.has(row.nodeId)) continue;
            const tag = oneLine(row.inboundTag), before = exitLabel(row.before), after = exitLabel(row.after);
            if (!tag || !before || !after || (row.before === null && row.after === null)) continue;
            const values = { tag, before, after };
            const line = labels.extraInboundExitChange.replace(/\{(tag|before|after)\}/g, (_, key) => values[key]);
            append(row.nodeId, line);
        }
        return lines;
    }

    function rebuildPreviewText(nodes, removing, lookupNode, labels, transit, clientChanges, inboundExitChanges) {
        const details = [], warnings = [];
        let protectedChanged = false;
        let mainRestart = false;
        const listFormat = typeof Intl.ListFormat === 'function' ? new Intl.ListFormat(labels.lang) : null;
        const names = new Map(), nameCounts = new Map();
        nodes.forEach((node, index) => {
            const inventory = lookupNode(node.nodeId);
            const label = [clientChanges?.get(node.nodeId)?.name, inventory?.label].map(oneLine)
                .find(value => value && value.toLowerCase() !== node.nodeId.toLowerCase());
            const name = label || labels.unknownNode.replace('{number}', index + 1);
            names.set(node, { name, inventory });
            const key = name.toLowerCase();
            nameCounts.set(key, (nameCounts.get(key) || 0) + 1);
        });
        nodes.forEach(node => {
            const { name: baseName, inventory } = names.get(node);
            const client = clientChanges?.get(node.nodeId);
            const name = nameCounts.get(baseName.toLowerCase()) > 1 && publicId(node.nodeId) ? `${baseName} (#${node.nodeId})` : baseName;
            const role = previewRoles.includes(node.role) ? node.role
                : previewRoles.includes(inventory?.role) ? inventory.role : 'standalone';
            const changed = node.profiles.filter(profile => profile.change !== 'unchanged');
            const sections = new Set(changed.flatMap(profile => profile.sections));
            const namedSections = previewSections.filter(section => sections.has(section));
            const sectionLabels = namedSections.map(section => labels[section]);
            const changes = pluralPreviewSections.has(namedSections[0]) ? labels.changesPlural : labels.changes;
            const summary = sectionLabels.length
                ? changes.replace('{sections}', listFormat?.format(sectionLabels) ?? sectionLabels.join(', '))
                : changed.length ? labels.otherChanges : labels.unchanged;
            const settingsChanged = node.profiles.some(profile => profile.protectedChanged === true);
            protectedChanged ||= settingsChanged;
            const lines = [name + ' — ' + labels[role] + ': ' + summary,
                settingsChanged ? labels.settingsChanged : labels.settingsUnchanged];
            if (client) lines.push(...client.inbounds);
            if (inboundExitChanges.has(node.nodeId)) lines.push(...inboundExitChanges.get(node.nodeId));
            if (node.routingServiceRequired === true && labels.routingServiceRequired) lines.push(labels.routingServiceRequired);
            if (node.accountExitChange === 'xray-restart' && labels.accountExitRestart) lines.push(labels.accountExitRestart);
            if (node.accountExitChange === 'xray-unchanged' && labels.accountExitXrayUnchanged) lines.push(labels.accountExitXrayUnchanged);
            if (labels.mainRestartCount && Number.isSafeInteger(node.mainRestartCount) && node.mainRestartCount > 0) {
                mainRestart = true;
                lines.push(labels.mainRestartCount.replace('{count}', node.mainRestartCount));
            }
            if (node.bridgeRestartCount === 1 && labels.pinnedBridgeRestart) lines.push(labels.pinnedBridgeRestart);
            if (node.profiles.some(profile => profile.tunnelMigration === 'legacy-to-vless-reverse')) lines.push(labels.migration);
            if (transit) {
                const changes = { create: labels.transitCreate, replace: labels.transitReplace, unchanged: labels.unchanged };
                for (const { profile, change } of node.profiles) {
                    if (profile === 'main' || profile === 'bridge') lines.push(`${profile.toUpperCase()}: ${changes[change]}`);
                }
            }
            const path = node.portalExitPath;
            const formatPath = hops => Array.isArray(hops) && hops.length
                ? hops.map(hop => exitName(hop, lookupNode, labels)).join(' → ') : labels.unknownPortalExit;
            if (role === 'portal' && labels.transitPath && path) {
                lines.push(labels.transitPath.replace(/\{(before|after)\}/g, (_, key) => formatPath(path[key])));
            }
            const geoPaths = node.portalExitGeoPaths;
            if (role === 'portal' && labels.transitGeoPaths && Array.isArray(geoPaths?.before) && Array.isArray(geoPaths.after)) {
                const formatPaths = list => list.map(formatPath).join('; ') || '—';
                lines.push(labels.transitGeoPaths.replace(/\{(before|after)\}/g, (_, key) => formatPaths(geoPaths[key])));
            }
            if (labels.transitListeners && Array.isArray(node.transitListeners)) {
                const port = value => Number.isInteger(value) && value > 0 && value <= 65535 ? String(value) : '—';
                for (const listener of node.transitListeners) {
                    const suffix = publicId(listener?.channelId) ? listener.channelId.slice(-8)
                        : channelRef(listener?.channelRef) ? listener.channelRef : null;
                    if (suffix) lines.push(`${labels.transitListeners} #${suffix}: ${port(listener.before)} → ${port(listener.after)}`);
                }
            }
            const exitChange = node.portalExitChange;
            const hasChannels = publicId(exitChange?.before?.linkId) && publicId(exitChange?.after?.linkId);
            const defaultLabel = labels.portalExitChange || (hasChannels && labels.portalExitChannelChange);
            if (defaultLabel && role === 'portal' && exitChange
                && Object.hasOwn(exitChange, 'before') && Object.hasOwn(exitChange, 'after')) {
                const exits = Object.fromEntries(['before', 'after'].map(key => [key, exitName(exitChange[key], lookupNode, labels)]));
                if (exitChange.before?.nodeId !== exitChange.after?.nodeId || exits.before !== exits.after
                    || (hasChannels && exitChange.before.linkId !== exitChange.after.linkId)) {
                    lines.push(defaultLabel.replace(/\{(before|after)\}/g, (_, key) => exits[key]));
                }
                const geo = node.portalExitRelayGeoChange;
                if (labels.portalExitChange && typeof geo?.before === 'boolean' && typeof geo.after === 'boolean' && geo.before !== geo.after) {
                    lines.push(geo.after ? labels.portalExitRelayGeoOn : labels.portalExitRelayGeoOff);
                }
            }
            const geo = node.portalExitGeoChange;
            if (role === 'portal' && labels.portalExitGeo && Array.isArray(geo?.before) && Array.isArray(geo.after)) {
                const format = exits => {
                    const names = exits.map(exit => exitName(exit, lookupNode, labels));
                    return names.length ? (listFormat?.format(names) ?? names.join(', ')) : '—';
                };
                const before = format(geo.before), after = format(geo.after);
                // The matcher changed even if the safe exit labels are identical.
                const summary = before === after ? labels.changesPlural.replace('{sections}', () => labels.routing) : `${before} → ${after}`;
                lines.push(`${labels.portalExitGeo}: ${summary}`);
            }
            details.push(lines.join('\n'));
            const warningKey = removing && exitWarningKeys.get(node.exitImpact);
            if (warningKey) warnings.push(labels[warningKey].replace('{name}', () => name));
        });
        if (mainRestart && labels.mainRestartWarning) warnings.unshift(labels.mainRestartWarning);
        return { details: details.join('\n\n'), warning: warnings.join('\n\n'), protectedChanged };
    }

    function previewGraphFor(graph, kinds, retireTarget) {
        if (!exactFields(graph, ['version', 'kind', 'nodes', 'edges']) || graph.version !== 1 ||
            !kinds.includes(graph.kind) ||
            !Array.isArray(graph.nodes) || !graph.nodes.length || graph.nodes.length > 128 ||
            !Array.isArray(graph.edges) || graph.edges.length > 256) return;
        const added = graph.kind === 'apply' ? 'added' : graph.kind === 'add-reserve' ? 'reserve-added' : undefined;
        const newPlan = !!added || graph.kind === 'retire-node';
        const nodeStates = newPlan ? ['retained', 'updated', 'restarting', 'removed', 'removed-restarting']
            : ['retained', 'changed', 'removed'];
        const edgeStates = added ? ['retained', added] : graph.kind === 'retire-node' ? ['retained', 'removed']
            : ['retained', 'removed', 'reserve-removed'];
        const validId = id => typeof id === 'string' && id.length > 0 && id.length <= 128 &&
            !/[^\w.:-]/.test(id);
        const roles = ['portal', 'relay', 'bridge', 'standalone', 'cdn'];
        const statuses = ['online', 'offline', 'error', 'pending', 'deployed', 'syncing', 'unknown'];
        const countryFlag = /^[\u{1f1e6}-\u{1f1ff}]{2}$/u;
        const nodeIds = new Set(), edgeIds = new Set();
        const nodes = [], edges = [];
        for (const node of graph.nodes) {
            const legacy = exactFields(node, ['id', 'label', 'state']);
            if ((!legacy && (!exactFields(node, ['id', 'label', 'state', 'role', 'flag', 'status']) ||
                !roles.includes(node.role) || !statuses.includes(node.status) ||
                !(node.flag === '' || typeof node.flag === 'string' && node.flag.length === 4 && countryFlag.test(node.flag)))) ||
                !validId(node.id) || nodeIds.has(node.id) ||
                typeof node.label !== 'string' || node.label.length > 160 ||
                !nodeStates.includes(node.state) || newPlan && node.state.startsWith('removed') !== (node.id === retireTarget)) return;
            const label = oneLine(node.label);
            if (!label) return;
            nodeIds.add(node.id);
            nodes.push({ id: node.id, label, state: node.state, role: legacy ? 'standalone' : node.role,
                flag: legacy ? '' : node.flag, status: legacy ? 'unknown' : node.status });
        }
        for (const edge of graph.edges) {
            if (!exactFields(edge, ['id', 'source', 'target', 'state']) || !validId(edge.id) || edgeIds.has(edge.id) ||
                !nodeIds.has(edge.source) || !nodeIds.has(edge.target) ||
                !edgeStates.includes(edge.state) || newPlan && edge.source === edge.target ||
                retireTarget && (edge.state === 'removed') !== (edge.source === retireTarget || edge.target === retireTarget)) return;
            edgeIds.add(edge.id);
            edges.push({ id: edge.id, source: edge.source, target: edge.target, state: edge.state });
        }
        if (retireTarget && !nodeIds.has(retireTarget) || added && !edges.some(edge => edge.state === added)) return;
        return { version: 1, kind: graph.kind, nodes, edges };
    }

    let previewGraphStyles;
    function loadPreviewGraphStyles() {
        // The modern map already owns this stylesheet. Other surfaces keep it inert
        // until a valid Preview actually needs the shared card and line styles.
        const loaded = link => !link?.disabled && Array.from(link?.sheet?.cssRules ?? [])
            .some(rule => rule.selectorText?.includes('.nmg-card'));
        const style = document.getElementById('rebuildPreviewGraphStyles')?.content?.firstElementChild;
        if (!style) {
            if (!loaded(document.getElementById('networkMapStyles'))) throw new Error('Preview graph stylesheet unavailable');
            return;
        }
        return previewGraphStyles ??= new Promise((resolve, reject) => {
            const link = style.cloneNode(true);
            const failed = () => {
                link.remove();
                reject(new Error('Preview graph stylesheet unavailable'));
            };
            link.addEventListener('load', () => {
                try { if (loaded(link)) resolve(); else failed(); } catch (_) { failed(); }
            }, { once: true });
            link.addEventListener('error', failed, { once: true });
            document.head.append(link);
        }).catch(error => {
            previewGraphStyles = undefined;
            throw error;
        });
    }

    // Optional display only: never wait for the renderer or consult a map/API for its data.
    function showPreviewGraph(container, dialog, graph, copy) {
        if (!container?.isConnected || !graph || !copy || typeof container.replaceChildren !== 'function' ||
            typeof window.addEventListener !== 'function' || typeof window.removeEventListener !== 'function') return;
        let active = true, destroy;
        const stop = () => {
            if (!active) return;
            active = false;
            window.removeEventListener('pagehide', stop);
            try { destroy?.(); } catch (_) { /* Stock confirmation must still be usable. */ }
            destroy = undefined;
            container.hidden = true;
            container.replaceChildren();
        };
        try {
            const deadline = performance.now() + 2000;
            const url = new URL('/js/network/dist/preview-graph.js?v=9640072fd55205bd', window.location.origin);
            window.addEventListener('pagehide', stop, { once: true });
            const styles = loadPreviewGraphStyles();
            void Promise.all([import(url.href), styles]).then(([module]) => {
                if (!active || !dialog.open || !container.isConnected || performance.now() > deadline) return;
                container.hidden = false;
                destroy = module.mount(container, graph, copy, stop);
            }).catch(stop);
        } catch (_) { stop(); }
        return stop;
    }

    function showRetireGraph(container, dialog, graph, target) {
        return showPreviewGraph(container, dialog, previewGraphFor(graph, ['retire-node'], target),
            window._networkRebuildPreviewI18n?.previewGraph);
    }

    async function showRebuildPreview({ title, warning, details, allowed, applyLabel = '', followupLabel,
        explicit, lookup, resolution, ordinaryRecovery, onCancel, progressWaiting, previewGraph, success = false, stepCurrent }, labels) {
        const dialog = document.getElementById('rebuildPreview');
        // Never replace a pending question with a different Preview.
        if (previewDialogPending || dialog?.open) return false;
        const waiting = () => progressWaiting ? window.C3RebuildProgress?.waiting?.(dialog) : undefined;
        const endWaiting = cleanup => { if (typeof cleanup === 'function') cleanup(); };
        if (typeof dialog?.showModal !== 'function') {
            const text = [warning, title, details].filter(Boolean).join('\n\n');
            if (!allowed || explicit || stepCurrent) { window.alert(text); return false; }
            const cleanup = waiting();
            try { return window.confirm(text); } finally { endWaiting(cleanup); }
        }
        const get = suffix => document.getElementById('rebuildPreview' + suffix);
        const warningElement = get('Warning'), apply = get('Apply'), cancel = get('Cancel'), followup = get('Followup');
        const lookupButton = get('Lookup'), resolveButton = get('Resolve'), resolutionStatus = get('Resolution');
        const manualButton = get('Manual');
        const journalButton = get('Journal');
        const attachJournal = () => {
            if (!journalButton) return;
            const openJournal = ordinaryRecovery?.();
            journalButton.hidden = !openJournal;
            journalButton.onclick = openJournal ? () => { if (dialog.open && !openJournal()) journalButton.hidden = true; } : null;
        };
        attachJournal();
        if (lookupButton) {
            lookupButton.textContent = labels.lookupOperation;
            lookupButton.hidden = !lookup;
            lookupButton.disabled = false;
        }
        if (resolveButton) {
            resolveButton.textContent = labels.resolveApply;
            resolveButton.hidden = !resolution;
            resolveButton.disabled = false;
        }
        const renderResolution = (message, manual = false) => {
            if (resolutionStatus) resolutionStatus.textContent = message || '';
            if (manualButton) {
                manualButton.textContent = labels.resolveManualConfirm;
                manualButton.hidden = !manual;
            }
        };
        renderResolution(resolution?.message, resolution?.manualAvailable && !resolution?.pending);
        const renderReceipt = title => {
            get('Title').textContent = title;
            warningElement.hidden = true;
            if (lookupButton) lookupButton.hidden = true;
            if (resolveButton) resolveButton.hidden = true;
            if (journalButton) journalButton.hidden = true;
            renderResolution();
        };
        const disableChecks = disabled => {
            if (lookupButton) lookupButton.disabled = disabled;
            if (resolveButton) resolveButton.disabled = disabled;
            if (manualButton) manualButton.disabled = disabled;
            if (journalButton) journalButton.disabled = disabled;
        };
        if (manualButton) {
            manualButton.disabled = false;
            manualButton.onclick = null;
        }
        get('Title').textContent = title;
        get('Details').textContent = details;
        warningElement.textContent = warning;
        warningElement.className = success ? 'rebuild-preview-success' : '';
        warningElement.hidden = !warning;
        apply.textContent = applyLabel;
        apply.hidden = !allowed;
        cancel.textContent = allowed ? labels.cancel : labels.close;
        if (followup) {
            followup.textContent = followupLabel || '';
            followup.hidden = !followupLabel;
            followup.onclick = null;
        }
        previewDialogPending = true;
        let cancelled = false, cleanup, cleanupGraph;
        const markCancelled = () => { cancelled = dialog.open; };
        try {
            const approved = new Promise(resolve => {
                let accepted = false;
                dialog.onclose = () => resolve(accepted);
                cancel.onclick = () => { markCancelled(); dialog.close(); };
                if (onCancel) dialog.addEventListener('cancel', markCancelled);
                apply.onclick = event => {
                    if (!allowed || !dialog.open || (explicit && event?.detail > 1)) return;
                    if (stepCurrent && (!event?.isTrusted || event.detail > 1 || !stepCurrent())) return;
                    accepted = true;
                    dialog.close();
                };
                if (followupLabel && followup) followup.onclick = () => {
                    if (!dialog.open || followup.hidden) return;
                    accepted = true;
                    dialog.close();
                };
                if (lookup && lookupButton) {
                    const check = async () => {
                        if (!dialog.open || lookupButton.hidden || lookupButton.disabled) return;
                        disableChecks(true);
                        try {
                            const current = () => dialog.open && lookupButton.onclick === check;
                            const result = await lookup(current);
                            if (!result || !current()) return;
                            if (typeof result === 'string') renderReceipt(result);
                            else {
                                if (result.title) renderReceipt(result.title);
                                if (result.warning) {
                                    warningElement.textContent = result.warning;
                                    warningElement.hidden = false;
                                }
                                renderResolution(result.message, result.manual);
                            }
                        } finally {
                            if (lookupButton.onclick === check) disableChecks(false);
                        }
                    };
                    lookupButton.onclick = check;
                }
                if (resolution && resolveButton) {
                    const unsubscribe = resolution.subscribe(renderResolution);
                    dialog.addEventListener('close', unsubscribe, { once: true });
                    const observe = async pending => {
                        disableChecks(true);
                        try {
                            const result = await pending;
                            if (!dialog.open || resolveButton.onclick !== check) return;
                            if (result?.title) renderReceipt(result.title);
                            else {
                                renderResolution(result?.message, result?.manual);
                                attachJournal();
                            }
                        } finally {
                            if (resolveButton.onclick === check) disableChecks(false);
                        }
                    };
                    const check = event => {
                        if (!dialog.open || resolveButton.hidden || resolveButton.disabled || event?.detail > 1) return;
                        return observe(resolution.start());
                    };
                    resolveButton.onclick = check;
                    if (resolution.pending) void observe(resolution.pending);
                    if (manualButton) manualButton.onclick = async event => {
                        if (!dialog.open || manualButton.hidden || manualButton.disabled || event?.detail > 1) return;
                        disableChecks(true);
                        try {
                            const current = () => dialog.open && resolveButton.onclick === check;
                            const result = await resolution.dismiss(current);
                            if (!current()) return;
                            if (result?.title) renderReceipt(result.title);
                            else renderResolution(result?.message, result?.manual);
                        } finally {
                            if (resolveButton.onclick === check) disableChecks(false);
                        }
                    };
                }
                dialog.showModal();
                if (allowed || followupLabel && followup) cleanup = waiting();
                if (explicit) cancel.focus?.();
                get('Body').scrollTop = 0;
                if (previewGraph) cleanupGraph = showPreviewGraph(get('Graph'), dialog, previewGraph, labels.previewGraph);
            });
            const accepted = await approved;
            if (!accepted && cancelled) onCancel?.();
            return accepted;
        } finally {
            cleanupGraph?.();
            endWaiting(cleanup);
            if (onCancel) dialog.removeEventListener('cancel', markCancelled);
            dialog.onclose = apply.onclick = cancel.onclick = null;
            if (lookupButton) lookupButton.onclick = null;
            if (resolveButton) resolveButton.onclick = null;
            if (journalButton) journalButton.onclick = null;
            if (followup) {
                followup.onclick = null;
                followup.hidden = true;
            }
            previewDialogPending = false;
        }
    }

    function validReportShape(report) {
        if (typeof report?.allowed !== 'boolean' || !Array.isArray(report.nodes)) return false;
        for (const node of report.nodes) {
            if (typeof node?.nodeId !== 'string' || !node.nodeId || !Array.isArray(node.profiles) || !node.profiles.length) return false;
            for (const profile of node.profiles) {
                if (!['create', 'replace', 'unchanged'].includes(profile?.change) || typeof profile.protectedChanged !== 'boolean'
                    || !Array.isArray(profile.sections)) return false;
                for (const section of profile.sections) if (typeof section !== 'string') return false;
            }
        }
        return true;
    }

    const managerProperties = new Set([
        'RequiredBy', 'RequisiteOf', 'BoundBy', 'UpheldBy', 'ConsistsOf', 'TriggeredBy',
        'PropagatesStopTo', 'PropagatesReloadTo', 'StopPropagatedFrom', 'OnSuccess', 'OnFailure',
        'StopWhenUnneeded', 'RefuseManualStop', 'RefuseManualStart', 'Requires', 'BindsTo',
        'Wants', 'Conflicts', 'ConflictedBy', 'ActiveState', 'PartOf', 'Triggers', 'Upholds', 'Requisite',
        'UnitFile', 'UnitLayout',
    ]);
    const managerChecks = new Set(['list-jobs', 'active-invocations', 'shutdown.target:ActiveState',
        ...['cc-agent.service', 'xray.service'].flatMap(unit => [...managerProperties].map(key => `${unit}:${key}`))]);
    function describeManagerChecks(detail) {
        if (detail?.reason !== 'REBUILD_MAIN_AUTHORITY_UNPROVED' || !Array.isArray(detail.checks) ||
            !detail.checks.length || detail.checks.length > managerChecks.size) return '';
        const checks = [...new Set(detail.checks)];
        return checks.every(check => managerChecks.has(check)) ? `(${checks.join(', ')})` : '';
    }

    const holdChecks = new Set(['machine-id', 'agent-config', 'agent-runtime', 'authority-pin', 'loaded-agent']);
    function describeHold(labels, refusal, lookupNode) {
        const detail = refusal?.detail;
        if (refusal?.code !== 'REBUILD_ORDINARY_SCOPED_WINDOW_READINESS' || detail?.code !== 'SCOPE:ACQUIRE' ||
            detail.reason !== 'OPEN' || !publicId(detail.nodeId) || !labels.scopeHoldCheck) return '';
        const { check, checks, nodeId, checkId } = detail;
        if (checkId !== undefined) return check === undefined && checks === undefined
            ? runtimeReadText(labels.mainCutover?.runtimeRead, nodeId, checkId, lookupNode) : '';
        let text;
        if (checks !== undefined) {
            text = describeManagerChecks({ reason: 'REBUILD_MAIN_AUTHORITY_UNPROVED', checks });
            if (!text || check !== checks[0]) return '';
        } else if (holdChecks.has(check)) text = check;
        else return '';
        const hint = check.endsWith(':UnitFile') ? labels.scopeHoldUnitFile : '';
        return [`${labels.scopeHoldCheck} #${nodeId}: ${text}`, hint].filter(Boolean).join('\n');
    }

    function priorityText(template, priority, links) {
        return template?.replace(/\{(priority|links)\}/g, (_, key) => key === 'priority' ? String(priority) : links) || '';
    }

    function publicLinkNames(names) {
        if (!Array.isArray(names)) return '';
        return names.slice(0, 20).filter(name => typeof name === 'string' && name.trim()
            && name.length <= 160 && !/[<>\p{Cc}\p{Bidi_Control}\u2028\u2029]/u.test(name)).map(name => name.trim()).join(', ');
    }

    function defaultExitConflictText(priority, names) {
        const copy = window._networkRebuildPreviewI18n?.defaultExit;
        const links = publicLinkNames(names);
        return Number.isSafeInteger(priority) && links ? priorityText(copy?.Conflict, priority, links) : copy?.Blocked || '';
    }

    function adjustedPriorityText(reply) {
        if (reply?.priorityAdjusted !== true || !Number.isSafeInteger(reply.priority)) return '';
        const copy = window._networkRebuildPreviewI18n?.defaultExit;
        const links = publicLinkNames(reply.priorityConflict?.linkNames);
        return priorityText(links ? copy?.PriorityAdjusted : copy?.PriorityAdjustedUnnamed, reply.priority, links);
    }

    // Advisory only. Read the desired graph and let the server validate the current inventory.
    function defaultExitHint(edges, candidate) {
        const { source, linkId, priority, label } = candidate;
        const eligible = edge => edge.active !== false && edge.canEdit !== false && edge.applicationState !== 'deleting'
            && !edge.lifecycle && !edge.rebuildDelete && edge.geoRouting?.enabled !== true
            && !edge.isCdnEdge && !edge.isInternetEdge;
        if (!source || !Number.isSafeInteger(priority) || !eligible(candidate)) return '';
        const peers = Array.from(edges).filter(row => publicId(row.linkId) && row.linkId !== linkId
            && row.source === source && row.priority === priority && eligible(row));
        return peers.length ? defaultExitConflictText(priority, [label, ...peers.map(row => row.label)]) : '';
    }

    function operationErrorText(error) {
        const labels = window._networkRebuildPreviewI18n;
        const code = error?.code;
        if (typeof code !== 'string') return '';
        if (code === 'REBUILD_DEFAULT_EXIT_AMBIGUOUS') return defaultExitConflictText(error.priority, error.linkNames);
        if (code === 'REBUILD_L2TP_APPLY_BRIDGE_PLACEHOLDER_UNPROVED') return labels?.bridgePlaceholderUnproved || '';
        if (code === portalCoreUnsupported) {
            const { nodeId, version } = error.portalCore ?? {};
            const template = labels?.portalRestart?.unsupportedCore;
            if (template && publicId(nodeId) && typeof version === 'string' && /^\d{1,4}\.\d{1,4}\.\d{1,4}(?![\s\S])/.test(version)) {
                return template.replace(/\{(nodeId|version)\}/g, (_, key) => key === 'nodeId' ? nodeId : version);
            }
        }
        const ssh = error?.sshFailure;
        const safeName = value => typeof value === 'string' && value.length <= 160 && value.trim() === value
            && /^[\p{L}\p{M}\p{N} ._()#–—-]+(?![\s\S])/u.test(value);
        if (code === 'REBUILD_XRAY_VERSION_UNKNOWN' && publicId(ssh?.nodeId) && labels?.coreSsh) {
            const key = ssh.removeHint === true && labels.removeUnreachable ? 'unreachableRemove' : 'unreachable';
            return labels.coreSsh[key].replace('{nodeName}', () => safeName(ssh.nodeName) ? ssh.nodeName : labels.coreSsh.unnamedNode);
        }
        if (code === 'REBUILD_COMPONENT_SSH_UNAVAILABLE' && !publicId(error.nodeId)) return '';
        const templateFor = {
            REBUILD_KCP_UDP_PORT_CONFLICT: 'rebuildKcpUdpPortConflict',
            REBUILD_L2TP_KCP_LISTENER_UNSUPPORTED: 'rebuildKcpL2tpListenerUnsupported',
            REBUILD_KCP_XRAY_VERSION_UNSUPPORTED: 'rebuildKcpVersionUnknown',
        };
        if (Object.hasOwn(templateFor, code) && labels?.kcpErrors && Array.isArray(error.issues) && error.issues.length <= 64) {
            const triplet = value => typeof value === 'string' && /^\d{1,4}\.\d{1,2}\.\d{1,2}(?![\s\S])/.test(value);
            const lines = error.issues.flatMap(issue => {
                if (!publicId(issue?.nodeId) || !safeName(issue.nodeName)) return [];
                let key = templateFor[code];
                if (code === 'REBUILD_KCP_UDP_PORT_CONFLICT' && !(Number.isInteger(issue.port) && issue.port > 0 && issue.port <= 65535)) return [];
                if (code === 'REBUILD_KCP_XRAY_VERSION_UNSUPPORTED') {
                    if (!triplet(error.minimumVersion) || !['too_old', 'unknown'].includes(issue.reason)) return [];
                    if (issue.reason === 'too_old') {
                        if (!triplet(issue.version)) return [];
                        key = 'rebuildKcpVersionTooOld';
                    }
                }
                const { nodeName, port, version } = issue;
                const fields = { nodeName, port, version, minimumVersion: error.minimumVersion };
                return [labels.kcpErrors[key].replace(/\{(nodeName|port|version|minimumVersion)\}/g, (_, name) => fields[name])];
            });
            if (lines.length) return lines.join(' ');
        }
        return fixedLabel(labels?.operationErrors, code);
    }

    const mainNotDispatchedCode = 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED';
    const scopedUnknownCode = 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN';
    const runtimeUnproved = 'REBUILD_MAIN_RUNTIME_UNPROVED';
    const runtimeNodeId = value => typeof value === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(value);
    const confirmedMainRefusal = (status, error) => status === 409 && error?.code === mainNotDispatchedCode &&
        error.outcome === 'not-dispatched' && error.handbackConfirmed === true && error.retryAllowed === false;
    // The approved Preview supplies the page-local inventory lookup, including on the map.
    let lookupApprovedNode;

    function runtimeReadText(copy, nodeId, checkId, lookupNode) {
        const check = fixedLabel(copy?.checks, checkId);
        if (!copy?.diagnostic || !check || !runtimeNodeId(nodeId)) return '';
        const name = oneLine(lookupNode?.(nodeId)?.label);
        const fields = { node: name ? `${name} (#${nodeId})` : `#${nodeId}`, check, checkId };
        return copy.diagnostic.replace(/\{(node|check|checkId)\}/g, (_, key) => fields[key]);
    }

    function runtimeJournalText(copy, entry, operationId, refused) {
        const { status, kind, transitRefusal } = entry ?? {};
        if (entry?.operationId !== operationId || (kind !== undefined && kind !== 'apply') ||
            status !== (refused ? 'failed' : 'unknown') ||
            transitRefusal?.code !== (refused ? mainNotDispatchedCode : scopedUnknownCode)) return '';
        const { code, action, reason, nodeId, checkId } = transitRefusal.detail ?? {};
        if (action !== 'read' || reason !== runtimeUnproved || !runtimeNodeId(nodeId) ||
            !['prepare', 'cutover', 'retire'].some(phase => code === `STEP:${phase}:NATIVE_STEP:${nodeId}`)) return '';
        return runtimeReadText(copy, nodeId, checkId, lookupApprovedNode);
    }

    function describeOperationFailure(status, error, lookupNode) {
        // The map also calls this formatter when the outer Apply receipt is unknown.
        // While the attempt is pending, an inner non-dispatch claim cannot settle it.
        if (applyAttempt && error?.code === mainNotDispatchedCode) return null;
        if (error?.code === portalRestartRequired && !portalRestartRefused(status, error)) return null;
        const typed = describeApplyFailure(status, error, lookupNode);
        if (typed || ![400, 404, 409, 428, 429].includes(status)) return typed;
        const message = operationErrorText(error);
        return message ? { message, title: window._networkRebuildPreviewI18n.operationErrorTitle } : null;
    }

    // Use page-local copy and fixed check IDs only, never the HTTP message.
    function describeApplyFailure(status, error, lookupNode = lookupApprovedNode) {
        const labels = window._networkRebuildPreviewI18n;
        const copy = labels?.mainCutover;
        if (status !== 409 || !labels) return null;
        if (portalRestartRefused(status, error)) {
            return { title: labels.refused, message: operationErrorText(error) };
        }
        const detail = error?.failure;
        const runtimeRead = detail?.phase === 'read' && detail.reason === runtimeUnproved;
        if (copy && error?.code === scopedUnknownCode) {
            const runtime = error.outcome === 'unknown' && error.retryAllowed === false && error.handbackConfirmed !== true &&
                runtimeRead && runtimeReadText(copy.runtimeRead, detail.nodeId, detail.checkId, lookupNode);
            return { title: copy.title, message: [copy.unknown, runtime].filter(Boolean).join(' ') };
        }
        if (copy && confirmedMainRefusal(status, error) && runtimeRead) {
            const runtime = runtimeReadText(copy.runtimeRead, detail.nodeId, detail.checkId, lookupNode);
            return { title: labels.refused, message: [copy.runtimeRead?.notDispatched || labels.applyNotDispatched,
                runtime || copy.reason?.[runtimeUnproved]].filter(Boolean).join(' ') };
        }
        if (error?.code === 'REBUILD_EXIT_IN_USE' && Array.isArray(error.extraInboundTags) && labels.extraInboundExitInUse) {
            const tags = [...new Set(error.extraInboundTags.slice(0, 100).filter(tag => typeof tag === 'string'
                && /^[a-zA-Z0-9_.-]{1,64}(?![\s\S])/.test(tag)))];
            if (tags.length) return { title: labels.refused,
                message: labels.extraInboundExitInUse.replace('{tags}', () => tags.join(', ')) };
        }
        if (error?.code === 'REBUILD_LISTENER_COLLISION') {
            const { port, nodeName, inboundTag } = error.listenerCollision ?? {};
            let message = labels.listenerCollision;
            if (Number.isInteger(port) && port > 0 && port <= 65535
                && typeof nodeName === 'string' && nodeName.length <= 160 && nodeName.trim() === nodeName
                && /^[\p{L}\p{M}\p{N} ._()#–—-]+(?![\s\S])/u.test(nodeName)
                && typeof inboundTag === 'string' && /^[a-zA-Z0-9_.-]{1,64}(?![\s\S])/.test(inboundTag)) {
                const fields = { port, nodeName, inboundTag };
                message = labels.listenerCollisionNamed?.replace(/\{(port|nodeName|inboundTag)\}/g, (_, key) => fields[key]) || message;
            }
            return { title: labels.refused, message: message || labels.unavailable };
        }
        if (error?.code === 'REBUILD_ACCOUNT_EXIT_LAYOUT_LEGACY' && error.retryAllowed === false) {
            return { title: labels.refused, message: labels.accountExitLayoutLegacy || labels.unavailable };
        }
        if (error?.code === 'REBUILD_ACCOUNT_EXIT_GEO_CHAIN_UNSUPPORTED' || error?.code === 'REBUILD_ACCOUNT_EXIT_PLAIN_CHAIN_UNVERIFIED') {
            const message = error.code === 'REBUILD_ACCOUNT_EXIT_GEO_CHAIN_UNSUPPORTED'
                ? labels.accountExitGeoChainUnsupported : labels.accountExitPlainChainUnverified;
            return { title: labels.refused, message: message || labels.unavailable };
        }
        if (error?.code === 'REBUILD_L2TP_ACCOUNT_PORTS_UNCONFIRMED' || error?.code === 'REBUILD_L2TP_ACCOUNT_PORT_COLLISION') {
            const { protocol, port } = error;
            const collision = error.code === 'REBUILD_L2TP_ACCOUNT_PORT_COLLISION' && ['tcp', 'udp'].includes(protocol)
                && Number.isSafeInteger(port) && port > 0 && port <= 65535;
            const message = collision ? labels.accountExitPortCollision?.replace('{protocol}', protocol.toUpperCase()).replace('{port}', port)
                : labels.accountExitPortsUnconfirmed;
            return { title: labels.refused, message: message || labels.unavailable };
        }
        if (error?.code === 'REBUILD_NODE_PYTHON_STDLIB_MISSING' && error.outcome === 'not-dispatched' &&
            error.retryAllowed === false && publicId(error.nodeId)) {
            const message = ordinaryScopedRefusalText(labels, error.code);
            if (message) return { title: labels.refused, message: `${message} (#${error.nodeId})` };
        }
        if (['REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE', 'REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY'].includes(error?.code) &&
            error.outcome === 'not-dispatched' && error.retryAllowed === false) {
            const message = ordinaryScopedRefusalText(labels, error.reason);
            if (message) return { title: labels.refused, message };
        }
        if (error?.code === 'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE' && error.outcome === 'not-dispatched' &&
            error.retryAllowed === false && error.reason === 'portal-scoped-lifecycle-unavailable') {
            return { title: labels.refused, message: labels.portalScopedLifecycleUnavailable || labels.unavailable };
        }
        if (error?.code === 'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE' && error.outcome === 'not-dispatched' &&
            error.retryAllowed === false && error.reason === 'live-scoped-transition-unavailable') {
            return { title: labels.refused, message: labels.liveScopedTransitionUnavailable };
        }
        if (!copy) return null;
        if (error?.code === 'REBUILD_MAIN_ROUTING_SERVICE_REQUIRED' && error.retryAllowed === false) {
            return { title: labels.refused, message: labels.routingServiceRequired };
        }
        if (error?.code === 'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE') {
            return { title: labels.refused, message: copy.guardedPreflight };
        }
        if (error?.code === 'REBUILD_MAIN_CUTOVER_HANDBACK_UNCONFIRMED' &&
            error.outcome === 'handback-unconfirmed' && error.retryAllowed === false) {
            return { title: labels.refused, message: copy.handbackUnconfirmed };
        }
        const lookup = (map, key) => map && typeof key === 'string' && Object.hasOwn(map, key) ? map[key] : '';
        const noDispatch = error?.code === mainNotDispatchedCode;
        const settled = error?.code === 'REBUILD_MAIN_CUTOVER_ROLLED_BACK' && error.outcome === 'rolled-back' ? copy.rolledBack
            : confirmedMainRefusal(status, error) ?
                (error.reserveReceiptStopped === true && copy.reserveReceiptStopped || copy.notDispatched) : null;
        const sshNodeId = error?.failure?.sshNodeId;
        const ssh = noDispatch && publicId(sshNodeId) && copy.scopedSshUnavailable && `${copy.scopedSshUnavailable} #${sshNodeId}`;
        const busctl = noDispatch && error.reason === 'REBUILD_L2TP_XRAY_BUSCTL_FAILED' &&
            fixedLabel(labels.operationErrors, error.reason);
        if (settled && error.retryAllowed === false) return { title: labels.refused,
            message: [settled, lookup(copy.reason, error.failure?.reason), describeManagerChecks(error.failure), ssh, busctl].filter(Boolean).join(' ') };
        if (error?.code !== 'REBUILD_MAIN_CUTOVER_UNRESOLVED' && !noDispatch) return null;
        // Older servers may send just the error code. That is still unknown,
        // but no phase or reason is attributable without the typed envelope.
        const uncertain = error.outcome === 'unknown' && error.retryAllowed === false ? detail : null;
        return { title: copy.title, message: [copy.unknown, lookup(copy.phase, uncertain?.phase),
            lookup(copy.reason, uncertain?.reason), describeManagerChecks(uncertain)].filter(Boolean).join(' ') };
    }

    function ordinaryScopedRefusalText(labels, reason, modeIssue) {
        if (reason === 'REBUILD_ORDINARY_SCOPED_MODE' && typeof modeIssue === 'string' &&
            Object.hasOwn(labels.scopedModeIssues ?? {}, modeIssue)) return labels.scopedModeIssues[modeIssue];
        if (reason === 'REBUILD_PORTAL_IDENTITY_REQUIRED') return labels.portalIdentityRequired;
        if (reason === 'REBUILD_SCOPED_PEER_IDENTITY_REQUIRED') return labels.peerIdentityRequired;
        const map = labels.ordinaryScopedRefusals;
        return typeof reason === 'string' && map && Object.hasOwn(map, reason) ? map[reason] : undefined;
    }

    async function showRefusal(message, title) {
        const labels = window._networkRebuildPreviewI18n;
        if (!labels) return;
        await showRebuildPreview({ title: title || labels.refused, warning: message || labels.unavailable,
            details: '', allowed: false, applyLabel: labels.apply }, labels);
    }

    function removalFallbackText(rows, copy, lookupNode) {
        if (rows === undefined) return '';
        if (!Array.isArray(rows) || rows.length > 128) return null;
        if (!rows.length) return '';
        if (!copy?.fallbackTitle || !copy.fallbackRow || !copy.fallbackNamedRow) return null;
        const lines = [];
        for (const row of rows) {
            const tag = oneLine(row?.tag);
            if (!publicId(row?.nodeId) || !tag) return null;
            const node = oneLine(row.nodeName) || oneLine(lookupNode(row.nodeId)?.label) || `#${row.nodeId}`;
            const label = oneLine(row.label);
            const fields = { node, tag, label };
            const template = label ? copy.fallbackNamedRow : copy.fallbackRow;
            lines.push('• ' + template.replace(/\{(node|tag|label)\}/g, (_, key) => fields[key]));
        }
        return [copy.fallbackTitle, ...lines].join('\n');
    }

    // Keep this enum aligned with the route's public removal projection.
    const removalRefusalCodes = new Set([
        'REBUILD_EXIT_IN_USE', 'REBUILD_LINK_CHANGED', 'REBUILD_CONFLICTING_LINK_LIFECYCLE', 'REBUILD_CLIENT_CHANGE',
        'REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY', 'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE', 'REBUILD_MAIN_ROUTING_SERVICE_REQUIRED',
    ]);
    function typedRemovalRefusal(status, report) {
        if (status === 200 && report?.removal === true && report.allowed === false && !Object.hasOwn(report, 'error')) {
            return removalRefusalCodes.has(report.removalRefusal?.code) ? report.removalRefusal : undefined;
        }
        const refusal = report?.error?.removalRefusal;
        if (status === 409 && report?.error?.code === refusal?.code && removalRefusalCodes.has(refusal?.code)) return refusal;
    }

    function deleteRecoveryRefusal(status, data) {
        const code = data?.error?.code;
        if (status === 409 && data?.kind === 'delete' && isOperationId(data.operationId) && data.deleteOutcome === 'not-dispatched' &&
            data.error?.outcome === 'not-dispatched' &&
            ['REBUILD_ORDINARY_RECOVERY_BINDING_UNSAVED', 'REBUILD_DELETE_RECOVERY_UNPROVED'].includes(code)) return code;
    }

    function describeRemovalFailure(status, report, lookupNode = () => null) {
        const labels = window._networkRebuildPreviewI18n;
        const copy = labels?.linkRemoval;
        const recovery = fixedLabel(copy?.recoveryRefusals, deleteRecoveryRefusal(status, report));
        if (recovery) return { message: recovery, title: labels.refused };
        const refusal = typedRemovalRefusal(status, report);
        if (!refusal) {
            if (status === 409 && (report?.error?.code === 'REBUILD_PREVIEW_CHANGED' || report?.error?.code === 'REBUILD_CLIENT_CHANGE')) {
                const message = report.error.code === 'REBUILD_PREVIEW_CHANGED' ? labels?.clientChanges?.previewChanged
                    : fixedLabel(copy?.reasons, report.error.code);
                if (message) return { message, title: labels.refused };
            }
            return describeOperationFailure(status, report?.error);
        }
        const reason = fixedLabel(copy?.reasons, refusal.code);
        let message = reason || labels?.unavailable;
        const name = refusal.nodeName;
        const safeName = typeof name === 'string' && name.trim() === name && name.length <= 160 &&
            /^[\p{L}\p{M}\p{N}\p{Extended_Pictographic} ._()#–—-]+(?![\s\S])/u.test(name) &&
            !/[a-f0-9]{24,}|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}/i.test(name);
        const node = reason && ((safeName && oneLine(name)) || (publicId(refusal.nodeId)
            ? oneLine(lookupNode(refusal.nodeId)?.label) || `#${refusal.nodeId}` : ''));
        if (node && copy?.blockedNode) {
            const fields = { node, reason };
            message = copy.blockedNode.replace(/\{(node|reason)\}/g, (_, key) => fields[key]);
        }
        return { message, title: labels?.refused };
    }

    // onStop lets callers distinguish a dismissal from a refused report
    // without changing the stock null-or-confirmed-ID result.
    async function confirmReport(options, onStop = undefined) {
        return (await confirmPreview(options, onStop))?.expectedPreview ?? null;
    }

    function confirmDeploy(options, onStop = undefined) {
        return confirmPreview(options, onStop, 'deploy');
    }

    function confirmRemove(options, onStop = undefined) {
        return confirmPreview({ ...options, removing: true }, onStop, 'delete');
    }

    function noteRemovalPreviewRefusal(linkId, message) {
        if (publicId(linkId)) window.C3DeleteWindow?.previewRefused?.(linkId, message);
    }

    const pathCodes = ['REBUILD_PATH_GROUP_INVALID', 'REBUILD_PATH_CONTROLLER_UNAVAILABLE', 'REBUILD_PATH_CONTROLLER_FAILED',
        'REBUILD_PATHS_UNAVAILABLE', 'REBUILD_IPV4_TCP_UNAVAILABLE', 'REBUILD_PATH_PROBE_UNAVAILABLE'];
    const validFamily = value => value === 4 || value === 6;
    const validDelay = value => Number.isInteger(value) && value >= 3 && value <= 300;
    const pathCopy = () => window._networkRebuildPreviewI18n?.pathGroup;
    const familyName = value => `IPv${value}`;
    function pathPreview(report, lookupNode, labels) {
        const copy = labels.pathGroup;
        if (!copy) return {};
        const checks = Array.isArray(report.ipv6Checks) ? report.ipv6Checks.filter(row => row?.dualStack === true) : [];
        const controllers = report.pathControllers ?? [];
        const name = id => oneLine(lookupNode(id)?.label) || `#${id}`;
        const map = new Map();
        const lines = [], warnings = [];
        let blocked = false;
        for (const row of checks) {
            if (!publicId(row.linkId) || !validFamily(row.family) || typeof row.ok !== 'boolean') { blocked = true; continue; }
            if (!map.has(row.linkId)) map.set(row.linkId, new Map());
            const paths = map.get(row.linkId);
            if (paths.has(row.family)) { blocked = true; continue; }
            paths.set(row.family, row.ok);
            const family = familyName(row.family);
            const path = publicId(row.dialerId) && publicId(row.listenerId) && validPort(row.port)
                ? ` ${name(row.dialerId)} → ${name(row.listenerId)} · ${row.port}` : '';
            const reason = (pathCodes.includes(row.code) || row.code === 'REBUILD_IPV6_TCP_UNAVAILABLE')
                && fixedLabel(labels.operationErrors, row.code);
            lines.push([`TCP/${family}${path} (#${row.linkId})`, row.ok ? copy.ok : copy.failed, reason].filter(Boolean).join(' · '));
        }
        for (const [id, paths] of map) {
            if (paths.size !== 2) continue; // A blocked Preview can terminate during the first check.
            const v6 = paths.get(6), v4 = paths.get(4);
            if (v6 !== v4) warnings.push(copy.degraded.replace('{family}', familyName(v6 ? 6 : 4)).replace('{link}', `#${id}`));
            if (!v6 && !v4) blocked = true;
        }
        const actions = [];
        if (!Array.isArray(controllers)) blocked = true;
        else for (const row of controllers) {
            const label = fixedLabel(copy.actions, row?.action);
            if (!label || !publicId(row.nodeId)) { blocked = true; continue; }
            actions.push(`${name(row.nodeId)} · ${label}`);
        }
        const code = report.error?.code ?? report.transitRefusal?.code ?? report.transitRefusal;
        if (pathCodes.includes(code)) warnings.unshift(fixedLabel(labels.operationErrors, code));
        return { blocked, warning: warnings.filter(Boolean).join('\n'), details: [
            lines.length && [copy.checks, ...lines].join('\n'), actions.length && [copy.controllers, ...actions].join('\n'),
        ].filter(Boolean).join('\n\n') };
    }

    function portalRestartOffer(report) {
        const offer = report.portalRestart;
        if (!offer || typeof offer !== 'object' || Reflect.ownKeys(offer).length !== 3 ||
            !['nodeId', 'version', 'consentToken'].every(key => Object.hasOwn(offer, key)) ||
            !publicId(offer.nodeId) || offer.version !== '26.3.27' || !consentToken(offer.consentToken)) return null;
        const nodes = report.nodes.filter(node => node.nodeId === offer.nodeId);
        if (nodes.length !== 1 || nodes[0].profiles.filter(profile => profile.profile === 'main').length !== 1) return null;
        return { nodeId: offer.nodeId, consentToken: offer.consentToken };
    }

    const exactFields = (row, keys) => row && typeof row === 'object' && Reflect.ownKeys(row).length === keys.length
        && keys.every(key => Object.hasOwn(row, key));

    function reserveRestartOffer(report, copy, lookupNode) {
        const offer = report.reserveRestart;
        if (!exactFields(offer, ['nodes', 'consentToken']) || !consentToken(offer.consentToken) ||
            !Array.isArray(offer.nodes) || ![3, 4].includes(offer.nodes.length) || report.nodes.length !== 4 ||
            !copy?.warning || !copy?.row || !copy?.ppp || !copy?.confirmTitle || !copy?.confirm) return null;
        const roster = new Map();
        for (const node of report.nodes) {
            const { nodeId, profiles } = node;
            if (!publicId(nodeId) || roster.has(nodeId.toLowerCase()) || profiles.length !== 1 ||
                !['main', 'bridge'].includes(profiles[0].profile) || profiles[0].change === 'unchanged') return null;
            roster.set(nodeId.toLowerCase(), node);
        }
        if ([...roster.values()].filter(node => node.profiles[0].profile === 'bridge').length !== 2) return null;
        const remaining = new Map(roster), lines = [];
        for (const row of offer.nodes) {
            if (!exactFields(row, ['nodeId', 'profile', 'estimatedSeconds', 'ppp']) || !publicId(row.nodeId) ||
                !Array.isArray(row.estimatedSeconds) || row.estimatedSeconds.length !== 2 ||
                row.estimatedSeconds[0] !== 5 || row.estimatedSeconds[1] !== 10 || typeof row.ppp !== 'boolean') return null;
            const node = remaining.get(row.nodeId.toLowerCase());
            if (node?.nodeId !== row.nodeId || node.profiles[0].profile !== row.profile) return null;
            remaining.delete(row.nodeId.toLowerCase());
            const name = oneLine(node.name) || oneLine(lookupNode(row.nodeId)?.label);
            const fields = { node: name || `#${row.nodeId}`, profile: row.profile.toUpperCase(),
                from: row.estimatedSeconds[0], to: row.estimatedSeconds[1] };
            const line = copy.row.replace(/\{(node|profile|from|to)\}/g, (_, key) => fields[key]);
            lines.push(row.ppp ? `${line} ${copy.ppp}` : line);
        }
        // Both gateways restart; the portal MAIN can be changed without a restart.
        if ([...remaining.values()].some(node => node.profiles[0].profile !== 'main')) return null;
        return { warning: [copy.warning, ...lines].join('\n'), consentToken: offer.consentToken };
    }

    async function confirmPreview(options, onStop, consentKind) {
        const labels = window._networkRebuildPreviewI18n;
        const { report, removing, lookupNode, linkId, onCancel, cancelWarning, requireReserveRestart, readOnly, stepCurrent, stepGraph } = options ?? {};
        const stop = message => { onStop?.(message); return null; };
        if (!labels || typeof removing !== 'boolean' || typeof lookupNode !== 'function') {
            return stop(labels?.unavailable);
        }
        const removalRefused = removing && (Object.hasOwn(report ?? {}, 'error') || Object.hasOwn(report ?? {}, 'removalRefusal'));
        const refusal = removalRefused && describeRemovalFailure(200, report, lookupNode);
        if (!validReportShape(report)) {
            if (removalRefused) {
                const message = refusal?.message || labels.unavailable;
                await showRefusal(message, refusal?.title);
                noteRemovalPreviewRefusal(linkId, message);
            }
            return stop(removalRefused ? labels.refused : labels.unavailable);
        }
        const guidance = report.previewGuidance;
        const noChangeCopy = labels.previewGuidance;
        if (!removing && report.removal !== true && !Object.hasOwn(report, 'error') && report.allowed === false &&
            report.transitBlocked === true && report.transitRefusal === 'REBUILD_ORDINARY_SCOPED_EXACT_PROFILES' &&
            exactFields(guidance, ['kind']) && guidance.kind === 'no-changes' && noChangeCopy?.noChangesTitle &&
            report.nodes.length && report.nodes.every(node => node.profiles.every(profile =>
                profile.change === 'unchanged' && profile.protectedChanged === false))) {
            if (applyAttempt) {
                await showApplyUnknown();
                return stop(labels.applyUnknownTitle);
            }
            await showRebuildPreview({ title: noChangeCopy.noChangesTitle, details: noChangeCopy.noChangesDetail,
                allowed: false }, labels);
            return stop(noChangeCopy.noChangesTitle);
        }
        const { previewId, acceptClientChanges } = report;
        const copy = labels.clientChanges;
        const removalCopy = labels.linkRemoval;
        const clientLines = clientChangeLines(report, copy);
        const publication = publicationPreview(report, labels.cascadePublication);
        const extraLines = extraInboundExitLines(report, labels);
        for (const [nodeId, lines] of publication?.lines ?? []) {
            extraLines.set(nodeId, [...(extraLines.get(nodeId) ?? []), ...lines]);
        }
        const text = rebuildPreviewText(report.nodes, removing, lookupNode, labels, report.transitBlocked === true,
            clientLines, extraLines);
        const publicationCode = report.error?.code ?? report.transitRefusal?.code ?? report.transitRefusal;
        const publicationRefused = publicationCodes.has(publicationCode);
        if (publicationRefused || !publication || publication.direct) {
            text.warning = [publicationRefused && operationErrorText({ code: publicationCode }), !publication && labels.unavailable,
                publication?.direct && labels.cascadePublication.directWarning, text.warning].filter(Boolean).join('\n\n');
        }
        const fingerprint = report.subscriberFingerprints;
        if (fingerprint && report.nodes.some(row => row.nodeId === fingerprint.nodeId) && copy) {
            const version = typeof fingerprint.version === 'string' && /^\d{1,4}\.\d{1,4}\.\d{1,4}$/.test(fingerprint.version)
                ? fingerprint.version : copy.fingerprintVersionUnknown;
            const warning = Array.isArray(fingerprint.warnings) && fingerprint.warnings.map(row => {
                const tag = oneLine(row?.tag);
                return tag && validPort(row.port) ? `${tag} : ${row.port}` : '';
            }).filter(Boolean).join(', ');
            text.warning = [copy.fingerprintVersion?.replace('{version}', version),
                warning && `${warning} — ${copy.fingerprintRandomWarning}`,
                fingerprint.blocked && copy.fingerprintBlocked, text.warning].filter(Boolean).join('\n\n');
        }
        const ipv6Blocked = Object.hasOwn(report, 'ipv6Refusal');
        if (ipv6Blocked) {
            const reason = ['REBUILD_IPV6_ADDRESS_REQUIRED', 'REBUILD_IPV6_TRANSPORT_UNSUPPORTED',
                'REBUILD_IPV6_TCP_UNAVAILABLE', 'REBUILD_IPV6_PROBE_UNAVAILABLE', ...pathCodes].includes(report.ipv6Refusal)
                && fixedLabel(labels.operationErrors, report.ipv6Refusal);
            const failed = Array.isArray(report.ipv6Checks) && report.ipv6Checks.find(check =>
                check?.dualStack !== true && check?.ok === false && check.code === report.ipv6Refusal && publicId(check.dialerId) &&
                publicId(check.listenerId) && Number.isInteger(check.port) && check.port > 0 && check.port <= 65535);
            const name = id => oneLine(lookupNode(id)?.label) || `#${id}`;
            const path = failed && `TCP/IPv6 ${name(failed.dialerId)} → ${name(failed.listenerId)} · ${failed.port}`;
            text.warning = [reason || labels.unavailable, path, text.warning].filter(Boolean).join('\n');
        }
        const paths = pathPreview(report, lookupNode, labels);
        if (paths.details) text.details = [paths.details, text.details].filter(Boolean).join('\n\n');
        if (paths.warning || paths.blocked) text.warning = [paths.warning || labels.unavailable, text.warning].filter(Boolean).join('\n\n');
        const fallbacks = removing ? removalFallbackText(report.removalFallbacks, removalCopy, lookupNode) : '';
        if (fallbacks) text.details = [fallbacks, text.details].filter(Boolean).join('\n\n');
        if (fallbacks === null) text.warning = [labels.unavailable, text.warning].filter(Boolean).join('\n\n');
        if (report.accountExitPreviewOnly === true && labels.accountExitPreviewOnly) {
            text.warning = [labels.accountExitPreviewOnly, text.warning].filter(Boolean).join('\n');
        }
        if (report.transitBlocked === true) {
            const code = typeof report.transitRefusal === 'object' ? report.transitRefusal?.code : report.transitRefusal;
            const reason = publicationRefused ? '' : ordinaryScopedRefusalText(labels, code, report.scopedModeIssue)
                || (report.transitRefusal === 'portal-scoped-lifecycle-unavailable' ? labels.portalScopedLifecycleUnavailable
                    : report.transitRefusal === 'live-scoped-transition-unavailable' ? labels.liveScopedTransitionUnavailable : labels.transitBlocked);
            const nodeId = report.transitRefusal?.detail?.nodeId;
            const node = code === 'REBUILD_NODE_PYTHON_STDLIB_MISSING' && publicId(nodeId) ? ` (#${nodeId})` : '';
            text.warning = [text.warning, reason && `${reason}${node}`, describeHold(labels, report.transitRefusal, lookupNode)].filter(Boolean).join('\n\n');
        }
        if (report.noChanges === true && !removing) text.details = [labels.scopedNoChanges, text.details].filter(Boolean).join('\n\n');
        const blocked = !publication || publicationRefused || paths.blocked || fingerprint?.blocked === true || ipv6Blocked || removalRefused || Object.hasOwn(report, 'error') || report.accountExitPreviewOnly === true || report.transitBlocked === true ||
            Boolean(report.transitRefusal) || report.nodes.some(node => node.routingServiceRequired === true) || fallbacks === null ||
            (removing ? report.removal !== true || report.nodes.length === 0 : report.removal === true);
        const hasClientChanges = text.protectedChanged || report.protectedChanged === true ||
            report.nodes.some(node => node.protectedChanged === true) ||
            (Array.isArray(report.clientChanges) && report.clientChanges.length > 0) || report.clientChangesConfirmable === true ||
            (removing && (Object.hasOwn(report, 'acceptClientChanges') ||
                Object.hasOwn(report, 'clientChanges') && !Array.isArray(report.clientChanges)));
        const consentAllowed = removing ? consentKind === 'delete' && report.removal === true && previewId?.length === 128 &&
            removalCopy?.review && removalCopy?.confirmTitle && removalCopy?.confirm : consentKind === 'deploy';
        const portalOffered = Object.hasOwn(report, 'portalRestart');
        const reserveOffered = Object.hasOwn(report, 'reserveRestart') || requireReserveRestart === true;
        const restartOffered = portalOffered || reserveOffered || Object.hasOwn(report, 'acceptPortalRestart');
        const optIn = !restartOffered && !!consentAllowed && !blocked && !!clientLines && report.clientChangesConfirmable === true &&
            consentToken(acceptClientChanges);
        const restartCopy = reserveOffered ? labels.reserveRestart : labels.portalRestart;
        const restart = restartOffered && consentKind === 'deploy' && !removing && publicId(linkId) &&
            signedPreview(previewId) && report.allowed && report.noChanges !== true && !blocked && !hasClientChanges &&
            !Object.hasOwn(report, 'acceptClientChanges') && !Object.hasOwn(report, 'acceptPortalRestart') &&
            !(portalOffered && reserveOffered) && copy?.review && restartCopy?.warning && restartCopy?.confirmTitle &&
            restartCopy?.confirm && (reserveOffered ? reserveRestartOffer(report, restartCopy, lookupNode) : portalRestartOffer(report));
        const allowed = !readOnly && !blocked && (restartOffered ? !!restart : optIn || report.allowed && !hasClientChanges);
        if (restartOffered) {
            const name = restart?.nodeId && oneLine(lookupNode(restart.nodeId)?.label);
            const node = restart?.nodeId && (name ? `${name} (#${restart.nodeId})` : `#${restart.nodeId}`);
            const warning = restart ? restart.warning || restartCopy.warning.replace('{node}', () => node) : labels.unavailable;
            text.warning = [warning, text.warning].filter(Boolean).join('\n\n');
        }
        const dns = report.reserveDnsStrategy;
        if (dns && typeof labels.reserveDnsStrategy === 'string' && publicId(dns.nodeId) &&
            ['IPIfNonMatch', 'IPOnDemand'].includes(dns.from) && ['IPIfNonMatch', 'IPOnDemand'].includes(dns.to) && dns.from !== dns.to) {
            const node = oneLine(lookupNode(dns.nodeId)?.label) || `#${dns.nodeId}`;
            const warning = labels.reserveDnsStrategy.replace(/\{(node|from|to)\}/g,
                (_, key) => ({ node, from: dns.from, to: dns.to })[key]);
            text.warning = [text.warning, warning].filter(Boolean).join('\n\n');
        }
        if (allowed && !isPreviewId(previewId)) {
            return stop(labels.unavailable);
        }
        if (applyAttempt) {
            await showApplyUnknown();
            return stop(labels.applyUnknownTitle);
        }
        const title = readOnly && report.allowed && !blocked && labels.previewGuidance?.linkPreviewTitle
            || (allowed ? (removing ? labels.removeTitle : labels.deployTitle) : labels.refused);
        if (clientLines) {
            const fields = report.clientChanges.flatMap(row => row.inbounds.flatMap(inbound => inbound.changes.map(change => change.field)));
            const namingOnly = fields.every(field => namingFields.includes(field));
            const subscriberSettingsOnly = !namingOnly && fields.every(field => field === 'fingerprint' || namingFields.includes(field));
            const warning = namingOnly ? copy.namingWarning : subscriberSettingsOnly ? copy.fingerprintWarning : copy.warning;
            text.warning = [warning, text.warning].filter(Boolean).join('\n\n');
        }
        if (removalRefused) text.warning = [refusal?.message || labels.unavailable, text.warning].filter(Boolean).join('\n\n');
        const explicit = optIn || !!restart;
        const applyLabel = explicit ? (removing ? removalCopy.review : copy.review) : removing ? labels.remove : labels.apply;
        if (allowed && cancelWarning) text.warning = [text.warning, cancelWarning].filter(Boolean).join('\n\n');
        const previewGraph = previewGraphFor(report.previewGraph, removing ? ['remove-link']
            : allowed && report.allowed === true ? ['remove-reserve', 'apply', 'add-reserve'] : ['remove-reserve']);
        if (allowed && stepGraph && !stepGraph(previewGraph, Object.hasOwn(report, 'previewGraph'))) return null;
        const accepted = await showRebuildPreview({ title, ...text, allowed, applyLabel, explicit,
            onCancel: allowed ? onCancel : undefined, progressWaiting: true, previewGraph, stepCurrent }, labels);
        if (removing && !readOnly && !allowed) noteRemovalPreviewRefusal(linkId, text.warning || title);
        if (!allowed || accepted !== true || stepCurrent && !stepCurrent()) return stop(allowed ? labels.cancelled : title);
        if (explicit) {
            const confirmed = await showRebuildPreview({ title: restart ? restartCopy.confirmTitle : removing ? removalCopy.confirmTitle : copy.title,
                ...text, allowed: true, applyLabel: restart ? restartCopy.confirm : removing ? removalCopy.confirm : copy.apply,
                explicit: true, progressWaiting: true, previewGraph, stepCurrent }, labels);
            if (!confirmed) return stop(labels.cancelled);
        }
        if (!removing) lookupApprovedNode = lookupNode;
        return { expectedPreview: previewId, ...(optIn && { acceptClientChanges }), ...(restart && { acceptPortalRestart: restart.consentToken }) };
    }

    const cascade = '/api/cascade';
    const panelToken = value => typeof value === 'string' && /^[A-Za-z0-9_-]{43}(?![\s\S])/.test(value);
    const readbacks = new Set();
    const removalResults = new Map();
    let removingUnreachable = false;
    const onRemoveReadback = listener => readbacks.add(listener);
    const refreshRemovedLink = linkId => Promise.allSettled([...readbacks].map(read => Promise.resolve().then(() => read(linkId))));
    const removalCopy = () => window._networkRebuildPreviewI18n?.removeUnreachable;

    const fixedLabel = (labels, key) => labels && typeof key === 'string' && Object.hasOwn(labels, key) ? labels[key] : '';
    const removalWarning = (copy, key, code) => [copy[key], fixedLabel(copy.reasons, code) || operationErrorText({ code })].filter(Boolean).join(' ');

    function renderRelayWarnings(warnings, copy) {
        if (!Array.isArray(warnings)) return '';
        const lines = [];
        for (const row of warnings) {
            const template = fixedLabel(copy.warnings, row?.kind);
            if (!template || !publicId(row.nodeId)) continue;
            const name = oneLine(row.nodeName) || row.nodeId;
            lines.push(template.replace('{name}', () => name));
        }
        return lines.join('\n\n');
    }

    function section(title, lines, copy) {
        return `${title}\n${lines.length ? lines.map(line => `• ${line}`).join('\n') : copy.none}`;
    }

    // Allow the observed slow Rebuild probes (up to 135 s), with headroom
    // beyond the 120 s explicit Apply/DELETE request deadlines.
    const previewTimeoutMs = 180_000;
    class PreviewTimeout extends Error {}
    let waitingPreviews = 0;

    function previewTimeoutMessage(error) {
        if (!(error instanceof PreviewTimeout)) return;
        const template = window._networkRebuildPreviewI18n?.timeout || 'Preview did not finish within {seconds} seconds';
        return template.replace('{seconds}', String(previewTimeoutMs / 1000));
    }

    function observeRequest(kind, send, acknowledge) {
        const progress = window.C3RebuildProgress;
        const id = progress?.newId?.();
        if (!id) return send({});
        const headers = progress.headers(id);
        return progress.observe(id, kind, () => send(headers), acknowledge);
    }

    async function withModalProgress(dialog, action) {
        if (!dialog?.open) return action();
        const meter = document.getElementById('rebuildOperationProgress');
        const parent = meter?.parentNode;
        if (!parent || parent === dialog) return action();
        const next = meter.nextSibling;
        const inConfirmation = meter.hasAttribute('data-in-confirmation');
        // A fixed element outside a native modal is still behind its top layer.
        dialog.append(meter);
        meter.setAttribute('data-in-confirmation', '');
        try { return await action(); }
        finally {
            parent.insertBefore(meter, next?.parentNode === parent ? next : null);
            if (!inConfirmation) meter.removeAttribute('data-in-confirmation');
        }
    }

    function withPreviewRequest(send, acknowledge) {
        return observeRequest('preview', headers => previewDeadline(send, headers), acknowledge);
    }

    async function previewDeadline(send, headers) {
        const controller = new AbortController();
        // Keep the old timeout cue only when no shared progress is available.
        const waiting = !headers['X-Rebuild-Operation-Id'] && document.getElementById('rebuildPreviewWaiting');
        let timer;
        if (waiting) { waitingPreviews++; waiting.hidden = false; }
        try {
            const deadline = new Promise((_, reject) => {
                timer = setTimeout(() => {
                    reject(new PreviewTimeout());
                    controller.abort();
                }, previewTimeoutMs);
            });
            return await Promise.race([deadline, send(controller.signal, headers)]);
        } finally {
            clearTimeout(timer);
            if (waiting && --waitingPreviews === 0) waiting.hidden = true;
        }
    }

    async function panelJson(path, { method = 'GET', csrf, body, timeout = 30000, signal, operationId, progressHeaders, allowNoContent, allowNotFound } = {}) {
        const url = new URL(path, window.location.origin).href;
        const response = await fetch(url, {
            method, mode: 'same-origin', credentials: 'same-origin', redirect: 'error', cache: 'no-store',
            headers: { Accept: 'application/json', ...(body && { 'Content-Type': 'application/json' }), ...(csrf && { 'x-csrf-token': csrf }),
                ...(operationId && { 'X-Rebuild-Operation-Id': operationId,
                    ...((method === 'DELETE' || window.C3RebuildProgress) && { 'X-Rebuild-Operation-Journal': '1' }) }), ...progressHeaders },
            ...(body && { body: JSON.stringify(body) }),
            signal: timeout === null ? signal
                : signal ? AbortSignal.any([signal, AbortSignal.timeout(timeout)]) : AbortSignal.timeout(timeout),
        });
        if (!response.redirected && response.url === url && allowNoContent && response.status === 204) return { status: 204 };
        if (!response.redirected && response.url === url && allowNotFound && method === 'GET' && response.status === 404) return { status: 404 };
        if (response.redirected || response.url !== url || !/^application\/json(?:\s*;|$)/i.test(response.headers.get('content-type') || '')) {
            throw new Error('Unexpected cascade response');
        }
        return { status: response.status, data: await response.json() };
    }
    const cascadeJson = (path, options) => panelJson(cascade + path, options);
    function publicationDraft(portalId, csrf, body) {
        if (!publicId(portalId) || !panelToken(csrf) || csrf !== window._networkCsrfToken) throw new Error('Invalid publication request');
        return cascadeJson(`/rebuild/portals/${portalId}/publication`, { method: body ? 'PUT' : 'GET', csrf, body });
    }
    function requestPreview(body, csrf, acknowledge = ({ status, data }) => status === 200 && validReportShape(data) && !Object.hasOwn(data, 'error')) {
        return withPreviewRequest((signal, progressHeaders) => cascadeJson('/rebuild/preview', {
            method: 'POST', csrf, body, signal, timeout: null, progressHeaders,
        }), acknowledge);
    }
    const pendingApplyKey = 'c3.rebuild.pendingApply';
    const isOperationId = id => typeof id === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/.test(id);
    // The tab retains only the non-secret lookup ID, not the selector, consent,
    // session token or request. A restored ID can never be used to submit Apply.
    const storageKey = kind => kind === 'delete' ? 'c3.rebuild.pendingDelete'
        : kind === 'reserve-preparation' ? 'c3.rebuild.pendingReservePreparation' : pendingApplyKey;
    function storedApplyId(kind) {
        try {
            const id = window.sessionStorage?.getItem(storageKey(kind));
            if (isOperationId(id)) return id;
        } catch (_) { /* Storage unavailable; only the in-page guard is available. */ }
    }
    const restoredKind = ['reserve-preparation', 'apply', 'delete'].find(kind => storedApplyId(kind));
    const observationOnly = document.getElementById?.('rebuildPreview')?.hasAttribute?.('data-observation-only');
    if (!observationOnly) window.C3RebuildProgress?.bindOrdinaryRecoveryDirectory?.(cascadeJson, async () => {
        const current = window._networkCsrfToken;
        if (panelToken(current)) return current;
        const {status,data} = await cascadeJson('/rebuild/csrf-token',{timeout:5000});
        if (current === window._networkCsrfToken && status === 200 && data?.csrfRequired === true && panelToken(data.csrfToken)) return data.csrfToken;
    });
    const restoredId = observationOnly ? null : storedApplyId(restoredKind);
    let applyAttempt = restoredId ? { id: restoredId, kind: restoredKind, unknown: true } : undefined;
    const applyPending = currentId => !!applyAttempt && (applyAttempt.unknown === true || currentId !== applyAttempt.id);

    function newOperationId() {
        // getRandomValues also works when randomUUID is unavailable on HTTP.
        const crypto = window.crypto;
        if (!crypto?.getRandomValues) return undefined;
        const bytes = crypto.getRandomValues(new Uint8Array(16));
        bytes[6] = (bytes[6] & 15) | 64;
        bytes[8] = (bytes[8] & 63) | 128;
        const hex = [...bytes].map(byte => byte.toString(16).padStart(2, '0')).join('');
        return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
    }
    function beginApply(kind = 'apply') {
        if (applyAttempt) return null;
        const id = newOperationId();
        if (!id) return undefined;
        applyAttempt = { id, kind, csrf: window._networkCsrfToken };
        try { window.sessionStorage?.setItem(storageKey(kind), id); }
        catch (_) { /* The in-page guard remains active. */ }
        return id;
    }
    function finishApply(id) {
        if (!applyAttempt || applyAttempt.id !== id) return;
        const { kind } = applyAttempt;
        applyAttempt = undefined;
        if (kind === 'apply') window.C3RebuildProgress?.clearOrdinaryApplyRecovery?.(id);
        try { if (storedApplyId(kind) === id) window.sessionStorage.removeItem(storageKey(kind)); }
        catch (_) { /* A stale stored ID cannot authorize any write. */ }
    }
    const applyRefused = (status, data, id) => [400, 404, 409, 428, 429].includes(status)
        && data?.operationId === id && data.applyOutcome === 'not-dispatched' && typeof data?.error?.code === 'string'
        && data.error.code !== scopedUnknownCode
        && (data.error.code !== portalRestartRequired || portalRestartRefused(status, data.error))
        && (data.error.code !== mainNotDispatchedCode || confirmedMainRefusal(status, data.error));
    const applySucceeded = (data, id, expectedPreview) => data?.operationId === id && data.executionMode === 'rebuild'
        && data.status === 'succeeded' && data.allowed === true && data.previewId === expectedPreview && !Object.hasOwn(data, 'error');
    const applyRolledBack = (status, data, id) => status === 409 && data?.operationId === id && data.applyOutcome === 'rolled-back'
        && data.error?.code === 'REBUILD_MAIN_CUTOVER_ROLLED_BACK' && data.error.outcome === 'rolled-back';
    function applyReceipt(reply, id, expectedPreview, matchesTarget = () => true) {
        const { status, data } = reply ?? {};
        if (status === 200 && applySucceeded(data, id, expectedPreview) && matchesTarget(data)) return 'succeeded';
        if (applyRolledBack(status, data, id)) return 'rolled-back';
        if (applyRefused(status, data, id) || csrfRejected(status, data)) return 'failed';
    }
    const manualObservation = (data, id) => data?.operationId === id && data.kind === 'apply' &&
        data.recovery === 'resolve' && data.status === 'unknown' && data.applyOutcome === 'unknown' &&
        data.reason === 'ordinary-unconfirmed' && Object.keys(data).length === 6;

    async function readOperationReceipt(attempt, stillCurrent, observeJournal, statusOnly = false) {
        const removing = attempt.kind === 'delete';
        let reply;
        try { reply = await cascadeJson(`/rebuild/operations/${attempt.id}${removing ? '/delete' : ''}`, { timeout: 5000 }); }
        catch (_) { /* Only exact matching receipts can resolve the attempt. */ }
        if (!stillCurrent()) return;
        const data = reply?.data;
        if (attempt.kind === 'reserve-preparation') {
            // A generic successful status has neither the node nor the
            // preview-bound preparation receipt. Keep the attempt fenced.
            return reply?.status === 200 && exactFields(data, ['operationId', 'status']) &&
                data.operationId === attempt.id && data.status === 'not-dispatched' ? data.status : undefined;
        }
        if (!removing && reply?.status === 200 && manualObservation(data, attempt.id)) return 'manual';
        const progress = window.C3RebuildProgress;
        const resolved = !removing && reply?.status === 200 && data?.operationId === attempt.id ? progress?.resolutionStatus(data) : undefined;
        const receipt = resolved ?? (reply?.status === 200 && data?.operationId === attempt.id && (removing
            ? data.kind === 'delete' && ['succeeded', 'not-dispatched'].includes(data.status) && Object.keys(data).length === 3
            : Object.keys(data).length === 2) ? data.status : undefined);
        if (statusOnly) {
            if (reply?.status !== 200 || data?.operationId !== attempt.id ||
                removing && data.kind !== 'delete' || !removing && Object.hasOwn(data, 'kind') && data.kind !== 'apply') return;
            // Unknown/missing/mismatched status does not fall back to the
            // advisory journal. Restore its display only on a terminal receipt.
            const detail = ['succeeded', 'not-dispatched', 'rolled-back'].includes(receipt)
                ? await progress?.restore(attempt.id, attempt.kind, stillCurrent, receipt) : undefined;
            if (!stillCurrent()) return;
            observeJournal?.(data, detail);
            return receipt;
        }
        const detail = await progress?.restore(attempt.id, attempt.kind, stillCurrent, receipt);
        if (!stillCurrent()) return;
        if (!removing) observeJournal?.(reply?.status === 200 ? data : undefined, detail);
        if (removing) return receipt ?? (detail?.operationId === attempt.id && detail.kind === 'delete' &&
            detail.status === 'succeeded' ? 'succeeded' : undefined);
        return progress?.resolvedApplyStatus?.(detail) ?? receipt;
    }

    function showOperationReceipt(attempt, status, labels) {
        if (applyAttempt !== attempt || !['succeeded', 'not-dispatched', 'rolled-back'].includes(status)) return;
        finishApply(attempt.id);
        const removing = attempt.kind === 'delete';
        if (attempt.readback) void Promise.resolve().then(() => attempt.readback(status)).catch(() => {});
        else if (removing) void refreshRemovedLink();
        if (status === 'succeeded') return removing ? labels.deleteConfirmed : labels.applyConfirmed;
        if (status === 'rolled-back') return labels.resolveRolledBack;
        return removing ? labels.refused : labels.applyNotDispatched;
    }

    async function resolveApply(attempt, labels) {
        attempt.manualAvailable = false;
        const csrf = window._networkCsrfToken;
        const stillCurrent = () => applyAttempt === attempt && window._networkCsrfToken === csrf;
        if (!stillCurrent() || !panelToken(csrf) || (attempt.csrf && attempt.csrf !== csrf)) {
            return { message: labels.clientChanges.sessionChanged };
        }
        let reply;
        try {
            reply = await cascadeJson(`/rebuild/operations/${attempt.id}/resolve`, { method: 'POST', csrf, body: {}, timeout: 5000 });
        } catch (_) { /* A lost acknowledgement can only be recovered by a read. */ }
        if (!stillCurrent()) return { message: labels.clientChanges.sessionChanged };
        const progress = window.C3RebuildProgress;
        const accepted = reply?.status === 202 && reply.data?.operationId === attempt.id &&
            reply.data.status === 'running' && Object.keys(reply.data).length === 2;
        const observed = reply?.status !== 200 && await progress.watchResolution(attempt.id, stillCurrent, message => {
            attempt.resolutionMessage = message;
            attempt.renderResolutionProgress?.(message);
        }, accepted);
        if (!stillCurrent()) return { message: labels.clientChanges.sessionChanged };
        const data = observed || reply?.data;
        const profileNames = {main:'MAIN', bridge:'BRIDGE', agent:'cc-agent', peer:'MAIN/BRIDGE (peer)'};
        const profiles = data?.profiles;
        const comparison = data?.reason === 'mismatch' && Array.isArray(profiles) && profiles.length > 0 &&
            profiles.length <= Object.keys(profileNames).length && new Set(profiles).size === profiles.length &&
            profiles.every(name => typeof name === 'string' && Object.hasOwn(profileNames,name));
        const bound = observed || reply?.status === 200 && data?.operationId === attempt.id &&
            Object.keys(data).length === 3 + Number(Object.hasOwn(data, 'reason')) + Number(comparison);
        let status = progress.resolutionStatus(observed);
        if (bound && data.status === 'succeeded' && data.applyOutcome === 'applied') status = 'succeeded';
        if (bound && data.status === 'not-dispatched' && data.applyOutcome === 'not-dispatched') status = 'not-dispatched';
        if (status && !observed) {
            void progress.restore(attempt.id, 'apply', () =>
                (!applyAttempt || applyAttempt === attempt) && window._networkCsrfToken === csrf, status);
        } else if (!status && !(bound && data.status === 'unknown' && data.applyOutcome === 'unknown')) {
            status = await readOperationReceipt(attempt, stillCurrent);
        }
        if (!stillCurrent()) return { message: labels.clientChanges.sessionChanged };
        const title = showOperationReceipt(attempt, status, labels);
        if (title) return { title };
        if ((bound && manualObservation(data, attempt.id)) || status === 'manual') {
            attempt.manualAvailable = true;
            attempt.resolutionMessage = labels.resolveManualWarning;
            return { message: attempt.resolutionMessage, manual: true };
        }
        const reason = bound && data.status === 'unknown' && data.applyOutcome === 'unknown' ? data.reason : undefined;
        const message = (reason === 'mismatch' ? `${labels.resolveMismatch}${comparison ? ` (${profiles.map(name => profileNames[name]).join(', ')})` : ''}`
            : reason === 'evidence-missing' ? labels.resolveEvidenceMissing
                : reason === 'busy' ? labels.resolveBusy : labels.resolveUnconfirmed);
        attempt.resolutionMessage = message;
        return { message };
    }

    async function showApplyUnknown(id, detail, readback, { afterRemoval = false } = {}) {
        const labels = window._networkRebuildPreviewI18n;
        const attempt = applyAttempt;
        if (id && attempt?.id === id) Object.assign(attempt, { detail, readback, afterRemoval, unknown: true });
        if (!attempt?.unknown || !labels) return;
        const removing = attempt.kind === 'delete';
        const preparingReserve = attempt.kind === 'reserve-preparation';
        const ordinaryRecovery = attempt.kind === 'apply' && !observationOnly ? () =>
            window.C3RebuildProgress?.bindOrdinaryApplyRecovery?.(attempt.id, () => applyAttempt === attempt && attempt.unknown,
                cascadeJson, async () => {
                    const current = window._networkCsrfToken;
                    if (attempt.csrf && attempt.csrf !== current) return;
                    if (panelToken(current)) return current;
                    const { status, data } = await cascadeJson('/rebuild/csrf-token', { timeout: 5000 });
                    if (window._networkCsrfToken === current && status === 200 && data?.csrfRequired === true && panelToken(data.csrfToken)) {
                        return data.csrfToken;
                    }
                }, attempt.suppressedRecoveryActions ??= new Set()) : undefined;
        const safety = preparingReserve ? labels.relayReserve.prepareUnconfirmed : removing ? labels.deleteUnknownWarning : labels.applyUnknownWarning;
        const resolution = !removing && !preparingReserve && window.C3RebuildProgress && isOperationId(attempt.id) && labels.resolveApply ? {
            message: attempt.resolutionMessage,
            pending: attempt.resolving,
            manualAvailable: attempt.manualAvailable,
            subscribe: render => {
                attempt.renderResolutionProgress = render;
                return () => { if (attempt.renderResolutionProgress === render) delete attempt.renderResolutionProgress; };
            },
            start: () => attempt.resolving ??= resolveApply(attempt, labels).finally(() => { attempt.resolving = undefined; }),
            dismiss: async current => {
                const csrf = window._networkCsrfToken;
                const stillCurrent = () => current() && applyAttempt === attempt && window._networkCsrfToken === csrf &&
                    (!attempt.csrf || attempt.csrf === csrf);
                if (!stillCurrent() || !attempt.manualAvailable) return;
                const status = await readOperationReceipt(attempt, stillCurrent);
                if (!stillCurrent()) return;
                const title = showOperationReceipt(attempt, status, labels);
                if (title) return { title };
                const stored = storedApplyId('apply');
                if (status === 'manual' && (!stored || stored === attempt.id)) {
                    finishApply(attempt.id);
                    const remaining = storedApplyId('delete');
                    if (remaining) applyAttempt = { id: remaining, kind: 'delete', unknown: true };
                    return { title: labels.resolveManualCleared };
                }
                attempt.manualAvailable = false;
                attempt.resolutionMessage = labels.resolveUnconfirmed;
                return { message: attempt.resolutionMessage };
            },
        } : undefined;
        const unknownWarning = () => {
            const reason = attempt.runtimeJournalDetail || attempt.detail;
            return (attempt.afterRemoval ? [reason, safety] : [safety, reason]).filter(Boolean).join(' ');
        };
        await showRebuildPreview({ title: labels.applyUnknownTitle,
            warning: unknownWarning(),
            details: `${labels.operationId}: ${attempt.id}`, allowed: false, resolution, ordinaryRecovery, lookup: async current => {
                const csrf = window._networkCsrfToken;
                const stillCurrent = () => current() && applyAttempt === attempt && window._networkCsrfToken === csrf;
                if (!stillCurrent() || !panelToken(csrf) || attempt.csrf && attempt.csrf !== csrf)
                    return { message: labels.clientChanges.sessionChanged };
                let diagnostic;
                const runtimeCopy = labels.mainCutover?.runtimeRead;
                const status = await readOperationReceipt(attempt, stillCurrent, (receipt, journal) => {
                    const unknown = runtimeJournalText(runtimeCopy, receipt, attempt.id, false) ||
                        runtimeJournalText(runtimeCopy, journal, attempt.id, false);
                    if (unknown) attempt.runtimeJournalDetail = unknown;
                    diagnostic = runtimeJournalText(runtimeCopy, journal, attempt.id, true);
                }, true);
                if (!stillCurrent()) return;
                if (status === 'not-dispatched' && diagnostic) {
                    const title = showOperationReceipt(attempt, status, labels);
                    return { title, warning: `${runtimeCopy.notDispatched} ${diagnostic}` };
                }
                if (!removing && resolution && status === 'manual') {
                    attempt.manualAvailable = true;
                    attempt.resolutionMessage = labels.resolveManualWarning;
                    return { message: attempt.resolutionMessage, manual: true };
                }
                if (attempt.manualAvailable) {
                    attempt.manualAvailable = false;
                    attempt.resolutionMessage = labels.resolveUnconfirmed;
                    return showOperationReceipt(attempt, status, labels) || { message: attempt.resolutionMessage };
                }
                return showOperationReceipt(attempt, status, labels) ||
                    (attempt.runtimeJournalDetail && { warning: unknownWarning(), message: attempt.resolutionMessage });
            } }, labels);
    }
    const isPreviewId = id => consentToken(id) || signedPreview(id);
    const csrfRejected = (status, data) => status === 403 && data?.error === 'CSRF validation failed' && Object.keys(data).length === 2 &&
        ['CSRF_TOKEN_INVALID', 'CSRF_ORIGIN_INVALID', 'CSRF_AUTH_REQUIRED'].includes(data.code);

    function deleteReceipt(reply, linkId, expectedPreview, operationId) {
        const { status, data } = reply ?? {};
        if (csrfRejected(status, data)) return 'failed';
        if (!isOperationId(operationId) || data?.operationId !== operationId || data.kind !== 'delete') return;
        if (status === 200 && data?.executionMode === 'rebuild' && data.allowed === true && data.deleted === linkId &&
            data.previewId === expectedPreview && data.deleteOutcome === 'applied' && !Object.hasOwn(data, 'error') &&
            !Object.hasOwn(data, 'removalRefusal')) return 'succeeded';
        if (data.deleteOutcome !== 'not-dispatched') return;
        const code = data.error?.code;
        const knownConflict = data.error && !Object.hasOwn(data.error, 'removalRefusal') &&
            ['REBUILD_PREVIEW_CHANGED', 'REBUILD_LINK_CHANGED', 'REBUILD_EXIT_IN_USE', 'REBUILD_CLIENT_CHANGE',
                'REBUILD_CONFLICTING_LINK_LIFECYCLE'].includes(code);
        if (status === 409 && (typedRemovalRefusal(status, data) || knownConflict || deleteRecoveryRefusal(status, data)) || status === 400 && code === 'REBUILD_INVALID_REQUEST' ||
            status === 404 && code === 'REBUILD_LINK_NOT_FOUND' || status === 428 && code === 'REBUILD_PREVIEW_REQUIRED') return 'failed';
    }

    // Only the ordinary coordinator's pre-write stale check attaches a fresh
    // allowed report. The same bare code can occur after dispatch.
    function ordinaryStale(status, data, expected) {
        const { error, preview } = data ?? {};
        return status === 409 && error?.code === 'REBUILD_PREVIEW_CHANGED' && preview?.allowed === true &&
            isPreviewId(preview.previewId) && preview.previewId !== expected && validReportShape(preview) && preview.nodes.length > 0;
    }

    function renderPlan(plan, linkId, copy) {
        if (!plan || Object.hasOwn(plan, 'error') || plan.linkId !== linkId ||
            !['ordinary', 'one-side', 'panel-only'].includes(plan.mode) ||
            ![plan.skipped, plan.changes, plan.dependencies].every(rows => Array.isArray(rows) && rows.length <= 50) ||
            plan.changes.length !== 0) return null;
        const { mode, skipped, dependencies, token } = plan;
        const relayWarning = renderRelayWarnings(plan.warnings, copy);
        if (mode === 'one-side') {
            const { skippedEndpoints, applyNodeId, applyNodeName } = plan;
            if (skipped.length !== 1 || !publicId(skipped[0]) || !publicId(applyNodeId) ||
                skipped[0].toLowerCase() === applyNodeId.toLowerCase() || !Array.isArray(skippedEndpoints) ||
                skippedEndpoints.length !== 1 || skippedEndpoints[0]?.nodeId !== skipped[0]) return null;
            const reachableLabel = oneLine(applyNodeName);
            const names = { offline: oneLine(skippedEndpoints[0].name) || skipped[0], reachable: reachableLabel || applyNodeId };
            const text = template => template.replace(/\{(offline|reachable)\}/g, (_, key) => names[key]);
            return { mode, token, applyNodeId, reachableLabel, skippedNodeId: skipped[0], text, relayWarning, ...panelPlanConsent(plan, copy) };
        }
        const count = mode === 'ordinary' ? 0 : 2;
        if (skipped.length !== count ||
            skipped.some(node => !publicId(node?.nodeId) || !['source', 'target'].includes(node.side)) ||
            new Set(skipped.map(node => node.side)).size !== count || new Set(skipped.map(node => node.nodeId)).size !== count) return null;
        if (mode === 'ordinary') {
            return plan.allowed === false || dependencies.length || Object.hasOwn(plan, 'token') ? null : { mode };
        }
        const consent = panelPlanConsent(plan, copy);
        return { mode, token, relayWarning, ...consent, details: [linkId,
            section(copy.skipped, skipped.map(node => `${copy[node.side]}: ${oneLine(node.name) || node.nodeId}`), copy),
            section(copy.changes, [], copy), consent.details,
        ].join('\n\n') };
    }

    function panelPlanConsent({ allowed, dependencies, token }, copy) {
        const remaining = dependencies.map(row => [fixedLabel(copy.dependencyKinds, row?.kind) || copy.otherDependency,
            publicId(row?.id) ? row.id : ''].filter(Boolean).join(' · '));
        return { allowed: allowed !== false && remaining.length === 0 && typeof token === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(token),
            details: section(copy.dependencies, remaining, copy), blocked: remaining.length > 0 };
    }

    const ordinaryDeleteResult = (linkId, status, operationId) => ({ kind: 'delete', linkId, status,
        ...(operationId && { operationId }) });

    async function removeOrdinary(linkId, csrf, lookupNode, copy, onStepReceipt) {
        copy = { ...copy, title: copy.ordinaryTitle };
        let result = ordinaryDeleteResult(linkId, 'refused');
        // Existing one-step callers have no passage guard. The chain keeps
        // its own window/step identity through the stock Preview and consent.
        const stepCurrent = typeof onStepReceipt?.current === 'function' ? onStepReceipt.current : undefined;
        let manualRecheck = false;
        const stepGraph = typeof onStepReceipt?.matchesGraph === 'function' ? (graph, present) => {
            if (!present) { manualRecheck = true; return true; }
            if (onStepReceipt.matchesGraph(graph)) return true;
            result = ordinaryDeleteResult(linkId, 'graph-changed');
            return false;
        } : undefined;
        try {
            if (stepCurrent && !stepCurrent()) return result;
            const { status, data: report } = await requestPreview({ linkId, remove: true }, csrf);
            if (stepCurrent && !stepCurrent()) return result;
            if (status !== 200 || !report || Object.hasOwn(report, 'error')) {
                const refusal = describeRemovalFailure(status, report, lookupNode);
                await showRefusal(refusal?.message || copy.refused, refusal?.title || copy.title);
                if (refusal?.message) noteRemovalPreviewRefusal(linkId, refusal.message);
                return result;
            }
            const approval = await confirmRemove({ report, lookupNode, linkId, stepCurrent, stepGraph }, reason => {
                if (stepCurrent && reason === window._networkRebuildPreviewI18n?.cancelled) result = ordinaryDeleteResult(linkId, 'cancelled');
            });
            if (!approval) return result;
            if (stepCurrent && !stepCurrent()) return result;
            const { expectedPreview } = approval;
            if (window._networkCsrfToken !== csrf) {
                await showRefusal(copy.sessionChanged);
                return result;
            }
            let key = 'confirmUnknown';
            const operationId = beginApply('delete');
            if (!operationId) {
                if (operationId === null) await showApplyUnknown();
                else await showRefusal(copy.refused, copy.title);
                return result;
            }
            result = ordinaryDeleteResult(linkId, 'unknown', operationId);
            let refusal, notDispatched = false;
            const send = () => {
                if (stepCurrent && (!stepCurrent() || window._networkCsrfToken !== csrf)) {
                    notDispatched = true;
                    finishApply(operationId);
                    return;
                }
                return cascadeJson(`/links/${linkId}`, { method: 'DELETE', csrf, body: approval, timeout: 120000, operationId });
            };
            const classify = ({ value }) => deleteReceipt(value, linkId, expectedPreview, operationId);
            try {
                const progress = window.C3RebuildProgress;
                const { value, recovered } = progress ? await progress.track(operationId, 'delete', send, classify,
                    stepCurrent && { mayNotDispatch: true }) : { value: await send() };
                const acknowledged = classify({ value });
                // Stock progress can recover its display verdict from the journal.
                // A chain can advance only on the original link/Preview/ID-bound DELETE reply.
                if (acknowledged === 'succeeded') result = Object.freeze({ ...ordinaryDeleteResult(linkId, 'succeeded', operationId), expectedPreview,
                    ...(manualRecheck && { manualRecheck }) });
                if (recovered || acknowledged === 'succeeded') key = 'ordinaryDeleted';
                else if (acknowledged === 'failed') {
                    result = ordinaryDeleteResult(linkId, 'refused', operationId);
                    key = ordinaryStale(value?.status, value?.data, expectedPreview) ? 'ordinaryStale' : 'confirmRefused';
                    if (key === 'confirmRefused') refusal = describeRemovalFailure(value.status, value.data, lookupNode);
                }
            } catch (_) { /* A lost reply does not prove that Remove was not dispatched. */ }
            if (notDispatched) return ordinaryDeleteResult(linkId, 'not-dispatched');
            if (key === 'confirmUnknown') {
                const readback = () => refreshRemovedLink(linkId);
                if (stepCurrent && !stepCurrent()) {
                    if (applyAttempt?.id === operationId) Object.assign(applyAttempt, { detail: copy.confirmUnknown, readback, unknown: true });
                    await readback();
                } else await Promise.all([readback(), showApplyUnknown(operationId, copy.confirmUnknown, readback)]);
                return result;
            }
            finishApply(operationId);
            const quiet = stepCurrent && !stepCurrent();
            if (refusal) await Promise.all([refreshRemovedLink(linkId), !quiet && showRefusal(refusal.message, refusal.title)]);
            else await showRemovalResult(linkId, key, copy, { success: result.status === 'succeeded',
                quiet, recheck: !quiet && result.status === 'succeeded' ? onStepReceipt?.(result) : undefined });
        } catch (error) {
            if (stepCurrent && !stepCurrent()) return result;
            const timeout = previewTimeoutMessage(error);
            await showRefusal(timeout || copy.refused, timeout ? window._networkRebuildPreviewI18n?.operationErrorTitle : undefined);
        }
        return result;
    }

    async function showRemovalResult(linkId, key, copy, { code, recheck, success = false, quiet = false } = {}) {
        const warning = removalWarning(copy, key, code);
        const result = { title: copy.title, warning, allowed: false, success };
        if (!['ordinaryStale', 'confirmRefused'].includes(key)) removalResults.set(linkId, result);
        // Only the original checked acknowledgement can transfer the success
        // display back to the same advisory dialog; always retain stock readback.
        if (quiet || recheck === true) return refreshRemovedLink(linkId);
        // Readback cannot certify the mutation or hide the result if it fails.
        const labels = window._networkRebuildPreviewI18n;
        const [, selected] = await Promise.all([refreshRemovedLink(linkId),
            showRebuildPreview({ ...result, details: recheck?.absent || recheck?.target || '',
                followupLabel: recheck?.label }, labels)]);
        if (selected) recheck?.open?.();
    }

    async function applyReachableNode({ applyNodeId: nodeId, reachableLabel, skippedNodeId }, csrf, lookupNode, labels) {
        const changed = 'followupSessionChanged', unconfirmed = 'followupUnconfirmed';
        let operationId;
        const sessionChanged = () => window._networkCsrfToken !== csrf;
        const hasTarget = report => validReportShape(report) && report.nodes.some(node => node.nodeId === nodeId);
        try {
            if (sessionChanged()) return changed;
            const { status, data: report } = await requestPreview({ nodeId }, csrf);
            if (sessionChanged() || csrfRejected(status, report)) return changed;
            if (status === 409 && report?.error?.code === 'REBUILD_COMPONENT_SSH_UNAVAILABLE' &&
                report.error.nodeId === skippedNodeId && labels.removeUnreachable?.followupPeerUnavailable) return 'followupPeerUnavailable';
            if (status !== 200 || !hasTarget(report) || Object.hasOwn(report, 'error')) return unconfirmed;

            const expectedPreview = report.previewId;
            let stop;
            const approved = await confirmReport({ report, removing: false, lookupNode: id => {
                const node = lookupNode(id);
                return id === nodeId && reachableLabel ? { ...node, label: reachableLabel } : node;
            } }, message => { stop = message; });
            if (sessionChanged()) return changed;
            if (approved === null && stop === labels.cancelled) return null;
            if (!isPreviewId(expectedPreview) || approved !== expectedPreview) return unconfirmed;

            operationId = beginApply();
            if (operationId === null) return unconfirmed;
            const send = () => cascadeJson('/topology/deploy', { method: 'POST', csrf, timeout: 120000,
                body: { nodeId, expectedPreview }, operationId });
            const classify = ({ value }) => applyReceipt(value, operationId, expectedPreview, hasTarget);
            const tracked = operationId && await window.C3RebuildProgress?.track(operationId, 'apply', send, classify);
            if (tracked?.recovered) { finishApply(operationId); return 'followupApplied'; }
            if (tracked?.error) throw tracked.error;
            const result = tracked ? tracked.value : await send();
            const { data } = result;
            if (csrfRejected(result.status, data)) { finishApply(operationId); return changed; }
            if (result.status === 200 && data?.executionMode === 'rebuild' && data.status === 'succeeded' &&
                data.allowed === true && data.previewId === expectedPreview && hasTarget(data) && !Object.hasOwn(data, 'error')
                && (!operationId || applySucceeded(data, operationId, expectedPreview))) {
                finishApply(operationId);
                return 'followupApplied';
            }
            if (operationId && applyRefused(result.status, data, operationId)) {
                finishApply(operationId);
                return { denial: data.error.code === 'REBUILD_APPLY_STATUS_FULL' ? labels.applyStatusFull
                    : describeOperationFailure(result.status, data.error)?.message || labels.applyNotDispatched };
            }
        } catch (error) {
            const timeout = previewTimeoutMessage(error);
            if (timeout) return { denial: timeout };
            // An unusable reply cannot authorize another POST.
        }
        return operationId ? { operationId } : sessionChanged() ? changed : unconfirmed;
    }

    async function showOneSideResult(linkId, plan, csrf, lookupNode, labels, copy) {
        const deleted = plan.text(copy.oneSideDeleted);
        const remember = warning => removalResults.set(linkId, { title: copy.title, warning, allowed: false });
        remember(deleted);
        const readback = refreshRemovedLink(linkId);
        try {
            const followup = await showRebuildPreview({ title: copy.title, warning: deleted,
                details: plan.text(copy.followupQuestion), allowed: false, followupLabel: plan.text(copy.followupButton), progressWaiting: true }, labels);
            if (followup !== true) return;
            const result = await applyReachableNode(plan, csrf, lookupNode, labels);
            if (result === null) return;
            if (result?.operationId) {
                const warning = `${copy.followupLinkDeleted} ${plan.text(copy.followupUnconfirmed)}`;
                remember(warning);
                await Promise.all([refreshRemovedLink(linkId),
                    showApplyUnknown(result.operationId, warning, () => refreshRemovedLink(linkId), { afterRemoval: true })]);
                return;
            }
            const message = `${copy.followupLinkDeleted} ${result?.denial || plan.text(copy[result])}`;
            remember(message);
            await Promise.all([result === 'followupApplied' && refreshRemovedLink(linkId), showRefusal(message, copy.title)]);
        } finally {
            await readback;
        }
    }

    // The plan is server-owned: never infer reachability from telemetry, and
    // never reinterpret a refusal as permission to run normal or panel-only Remove.
    async function removeUnreachable({ linkId, ordinaryOnly = false, lookupNode = () => null, onStepReceipt }) {
        const labels = window._networkRebuildPreviewI18n;
        const copy = removalCopy() || (ordinaryOnly ? labels?.ordinaryRemove : null);
        const refused = ordinaryOnly ? ordinaryDeleteResult(linkId, 'refused') : undefined;
        if (!copy || !publicId(linkId) || removingUnreachable || previewDialogPending || document.getElementById('rebuildPreview')?.open) return refused;
        if (applyAttempt) {
            await showApplyUnknown();
            return refused;
        }
        removingUnreachable = true;
        try {
            const csrf = window._networkCsrfToken;
            if (removalResults.has(linkId)) {
                await showRebuildPreview({ ...removalResults.get(linkId), details: '' }, labels);
                return refused;
            }
            if (!panelToken(csrf)) {
                await showRefusal(copy.sessionChanged);
                return refused;
            }
            if (ordinaryOnly) return await removeOrdinary(linkId, csrf, lookupNode, copy, onStepReceipt);
            const path = `/rebuild/links/${linkId}/remove-unreachable`;
            let plan, refusal;
            try {
                const { status, data } = await observeRequest('unreachable-preview', progressHeaders =>
                    cascadeJson(`${path}/preview`, { method: 'POST', csrf, body: {}, progressHeaders }),
                ({ status, data }) => status === 200 && data?.linkId === linkId && !Object.hasOwn(data, 'error'));
                if (status === 200) plan = renderPlan(data, linkId, copy);
                else refusal = data?.error?.code;
            } catch (_) { /* A failed preview never supplies authority. */ }
            if (window._networkCsrfToken !== csrf) return await showRefusal(copy.sessionChanged);
            if (!plan) {
                const warning = removalWarning(copy, 'refused', refusal);
                noteRemovalPreviewRefusal(linkId, warning);
                return await showRefusal(warning, copy.title);
            }
            if (plan.mode === 'ordinary') {
                return await removeOrdinary(linkId, csrf, lookupNode, copy);
            }
            const oneSide = plan.mode === 'one-side';
            const notice = oneSide ? plan.text(copy.oneSideWarning) : copy.panelOnlyWarning;
            const warning = plan.allowed ? [notice, plan.relayWarning].filter(Boolean).join('\n\n') :
                removalWarning(copy, 'refused', plan.blocked ? 'REBUILD_UNREACHABLE_IN_USE' : undefined);
            if (!plan.allowed) noteRemovalPreviewRefusal(linkId, warning);
            const approved = await showRebuildPreview({ title: copy.title, details: plan.details, allowed: plan.allowed,
                warning, applyLabel: copy.confirmPanelOnly, progressWaiting: true }, labels);
            if (!approved) return;
            if (applyAttempt) return await showApplyUnknown();
            if (window._networkCsrfToken !== csrf) return await showRefusal(copy.sessionChanged);
            let key = 'confirmUnknown', code;
            const deleted = ({ status, data }) => status === 200 && data?.deleted === linkId && data.outcome === 'panel-only' &&
                (oneSide ? data.applyNodeId === plan.applyNodeId : !Object.hasOwn(data, 'applyNodeId')) && !Object.hasOwn(data, 'error');
            try {
                const result = await observeRequest('unreachable-confirm', progressHeaders =>
                    cascadeJson(`${path}/confirm`, { method: 'POST', csrf, timeout: 120000, progressHeaders,
                        body: { token: plan.token, ...(!oneSide && { panelOnly: true }) } }), deleted);
                const { status, data } = result;
                code = data?.error?.code;
                if (deleted(result)) key = 'panelOnlyDeleted';
                else if (status === 409 && code === 'REBUILD_UNREACHABLE_APPLY_UNKNOWN') key = 'applyUnknown';
                else if (status === 409 && code === 'REBUILD_UNREACHABLE_SETTLEMENT_UNKNOWN') key = 'settlementUnknown';
                else if (status === 409 && code === 'REBUILD_UNREACHABLE_COMMITTED_CLEANUP_FAILED') key = 'cleanupUnconfirmed';
                else if (status === 409 && ['REBUILD_PREVIEW_CHANGED', 'REBUILD_UNREACHABLE_TOKEN_INVALID',
                    'REBUILD_UNREACHABLE_IN_USE', 'REBUILD_UNREACHABLE_DISABLED', 'REBUILD_DISABLED', 'REBUILD_BUSY'].includes(code)) key = 'confirmRefused';
            } catch (_) { /* A lost or unusable Confirm reply is also uncertain. */ }
            if (oneSide && key === 'panelOnlyDeleted') await showOneSideResult(linkId, plan, csrf, lookupNode, labels, copy);
            else await showRemovalResult(linkId, key, copy, { code: key === 'confirmRefused' ? code : undefined,
                success: key === 'panelOnlyDeleted' });
        } finally {
            removingUnreachable = false;
        }
    }

    function openLinkDelete({ linkId, ordinaryOnly = false, lookupNode = () => null }) {
        const deleteWindow = window.C3DeleteWindow;
        if (typeof deleteWindow?.open !== 'function') return removeUnreachable({ linkId, ordinaryOnly, lookupNode });
        if (!publicId(linkId) || !panelToken(window._networkCsrfToken) || removingUnreachable ||
            previewDialogPending || document.getElementById('rebuildPreview')?.open) return;
        const chainStep = (id, onStepReceipt) => removeUnreachable({ linkId: id, lookupNode, ordinaryOnly: true, onStepReceipt });
        const proceed = () => chainStep(linkId);
        const unreachable = !ordinaryOnly && removalCopy() ? () => removeUnreachable({ linkId, lookupNode }) : undefined;
        return deleteWindow.open({ kind: 'link', id: linkId, proceed, unreachable, chainStep });
    }

    function installRemovalCards() {
        const cards = [...document.querySelectorAll('[data-remove-unreachable-node]')];
        const deleteButtons = document.querySelectorAll('[data-delete-rebuild-node]');
        if (!cards.length && !deleteButtons.length) return;
        const copy = removalCopy();
        const pending = new Map();
        const openFor = nodeId => cards.filter(card => card.isConnected && card.open && card.dataset.removeUnreachableNode === nodeId);
        const broadcast = (nodeId, contents) => openFor(nodeId).forEach(card => {
            card.querySelector('[data-remove-unreachable-list]').replaceChildren(...contents());
        });
        function renderLinks(nodeId, { links, truncated }) {
            const rows = links.map(({ id, name, source, target, active }) => {
                const row = document.createElement('div');
                const label = [oneLine(name), id, source && target && `${source} → ${target}`, active === false && copy.inactive].filter(Boolean);
                row.textContent = label.join(' · ');
                if (source && target && source !== target && (source === nodeId || target === nodeId)) {
                    const btn = document.createElement('button');
                    btn.type = 'button';
                    btn.className = 'btn btn-sm btn-outline';
                    btn.dataset.removeUnreachableLink = id;
                    const action = typeof window.C3DeleteWindow?.open === 'function' ? window._networkRebuildPreviewI18n.remove : copy.title;
                    btn.textContent = oneLine(name) ? `${action}: ${oneLine(name)}` : action;
                    btn.onclick = () => openLinkDelete({ linkId: id });
                    row.append(' ', btn);
                } else row.append(` · ${copy.referenceOnly}`);
                return row;
            });
            if (truncated) rows.push(copy.truncated);
            return rows.length ? rows : [copy.noLinks];
        }

        function refresh(nodeId, afterAction = false) {
            if (!publicId(nodeId) || !openFor(nodeId).length) return;
            const earlier = pending.get(nodeId);
            broadcast(nodeId, () => [copy.loading]);
            if (earlier && !afterAction) return earlier.done;
            earlier?.controller.abort();
            const controller = new AbortController();
            const read = { controller };
            pending.set(nodeId, read);
            read.done = (async () => {
                try {
                    const { status, data } = await panelJson(`/panel/nodes/${nodeId}/incident-links`, { timeout: 10000, signal: controller.signal });
                    if (status !== 200 || data?.nodeId !== nodeId || typeof data.truncated !== 'boolean' ||
                        !Array.isArray(data.links) || data.links.length > 100 || !data.links.every(row => publicId(row?.id) &&
                            [row.source, row.target].every(id => id === null || publicId(id)))) throw new Error('Invalid incident links');
                    if (pending.get(nodeId) !== read) return;
                    broadcast(nodeId, () => renderLinks(nodeId, data));
                    if (afterAction && !data.truncated) {
                        const present = new Set(data.links.map(link => link.id));
                        for (const list of document.querySelectorAll(`[data-node-cascade-links="${nodeId}"]`)) {
                            for (const row of list.querySelectorAll('[data-node-cascade-link]')) {
                                if (!present.has(row.dataset.nodeCascadeLink)) row.remove();
                            }
                            const count = list.querySelector('[data-node-cascade-link-count]');
                            if (count) count.textContent = String(list.querySelectorAll('[data-node-cascade-link]').length);
                        }
                    }
                } catch (_) {
                    if (pending.get(nodeId) === read) broadcast(nodeId, () => [copy.readFailed]);
                } finally {
                    if (pending.get(nodeId) === read) pending.delete(nodeId);
                }
            })();
            return read.done;
        }

        const openIds = () => new Set(cards.filter(card => card.isConnected && card.open).map(card => card.dataset.removeUnreachableNode));
        cards.forEach(card => card.addEventListener('toggle', () => { if (card.open) refresh(card.dataset.removeUnreachableNode); }));
        onRemoveReadback(() => Promise.all([...openIds()].map(id => refresh(id, true))));

        const nodeResults = new Map();
        const canDeleteNode = (button, nodeId) => !button.disabled && publicId(nodeId) && !removingUnreachable &&
            !previewDialogPending && !document.getElementById('rebuildPreview')?.open;
        async function deleteRebuildNode(button) {
            const nodeId = button.dataset.deleteRebuildNode;
            if (!canDeleteNode(button, nodeId)) return;
            if (applyAttempt) return showApplyUnknown();
            const labels = window._networkRebuildPreviewI18n;
            removingUnreachable = true;
            try {
                if (nodeResults.has(nodeId)) return await showRefusal(copy[nodeResults.get(nodeId)], copy.nodeDeleteTitle);
                const csrf = window._networkCsrfToken;
                if (!panelToken(csrf)) return await showRefusal(copy.sessionChanged, copy.nodeDeleteTitle);
                if (!await showRebuildPreview({ title: copy.nodeDeleteTitle, details: nodeId, allowed: true,
                    warning: '', applyLabel: labels.remove }, labels)) return;
                if (applyAttempt) return await showApplyUnknown();
                if (window._networkCsrfToken !== csrf) return await showRefusal(copy.sessionChanged, copy.nodeDeleteTitle);
                const path = `/api/nodes/${nodeId}`;
                let key = 'nodeUnknown', dependencies = [];
                try {
                    const { status, data } = await panelJson(path, { method: 'DELETE', csrf });
                    if (status === 200 && data?.success === true && !Object.hasOwn(data, 'error')) {
                        if (data.warning === 'REBUILD_LOCK_RELEASE_UNCONFIRMED' && data.retryAllowed === false) key = 'nodeDeletedHandback';
                        else if (!Object.hasOwn(data, 'warning')) key = 'nodeDeleted';
                    } else if (status === 409 && data?.code === 'REBUILD_NODE_DEPENDENCIES_IN_USE' && Array.isArray(data.dependencies)) {
                        key = 'nodeBlocked';
                        dependencies = data.dependencies.slice(0, 100).flatMap(row => {
                            const label = fixedLabel(copy.dependencyKinds, row?.kind);
                            return label && publicId(row.id) ? [`${label} · ${row.id}`] : [];
                        });
                        if (data.dependencies.length > 100) dependencies.push(copy.truncated);
                    } else if (status === 409 && ['REBUILD_NODE_DELETE_UNAVAILABLE', 'REBUILD_NODE_HAS_LINKS',
                        'REBUILD_NODE_RETIRE_REQUIRED', 'REBUILD_LOCK_LOST', 'REBUILD_L2TP_NODE_WRITE_BLOCKED',
                        'REBUILD_L2TP_ACCOUNTS_BLOCKED', 'REBUILD_ACCOUNT_EXIT_ASSIGNED', 'REBUILD_BUSY'].includes(data?.code)) key = 'nodeRefused';
                    else if (csrfRejected(status, data)) key = 'sessionChanged';
                } catch (_) { /* No acknowledgement is not a refusal. */ }

                const deleted = key === 'nodeDeleted' || key === 'nodeDeletedHandback';
                const removeRow = () => {
                    for (const match of document.querySelectorAll(`[data-delete-rebuild-node="${nodeId}"]`)) {
                        match.closest('.node-row, .mobile-node-card')?.remove();
                    }
                };
                if (key === 'nodeUnknown' || deleted) nodeResults.set(nodeId, key);
                if (deleted) {
                    removeRow();
                } else {
                    const card = button.closest('.node-row, .mobile-node-card')?.querySelector('[data-remove-unreachable-node]');
                    if (card) card.open = true;
                }
                const readback = ['nodeUnknown', 'nodeDeletedHandback'].includes(key)
                    ? panelJson(`${path}/status`, { timeout: 10000 }).then(({ status, data }) => {
                        // Presence is independent of the originating COMMIT or
                        // release ACK. Readback may update the row, not the verdict.
                        if (status === 404 && data?.error === 'Node not found') removeRow();
                    }).catch(() => {}) : null;
                await Promise.all([refreshRemovedLink(), showRebuildPreview({ title: copy.nodeDeleteTitle,
                    warning: copy[key], details: dependencies.join('\n'), allowed: false }, labels), readback]);
            } finally {
                removingUnreachable = false;
            }
        }
        deleteButtons.forEach(button => button.addEventListener('click', () => {
            const nodeId = button.dataset.deleteRebuildNode;
            if (!canDeleteNode(button, nodeId)) return;
            const proceed = () => deleteRebuildNode(button);
            const deleteWindow = window.C3DeleteWindow;
            if (typeof deleteWindow?.open !== 'function') return proceed();
            if (applyAttempt) return showApplyUnknown();
            if (!panelToken(window._networkCsrfToken)) return showRefusal(copy.sessionChanged, copy.nodeDeleteTitle);
            return deleteWindow.open({ kind: 'node', id: nodeId, proceed,
                chainStep: (linkId, onStepReceipt) => removeUnreachable({ linkId, ordinaryOnly: true, onStepReceipt }) });
        }));
    }

    async function readNodeStatus(nodeId, copy) {
        try {
            const { status, data } = await panelJson(`/api/nodes/${nodeId}/status`, { timeout: 10000 });
            const label = fixedLabel(copy.status, data?.status);
            if (status !== 200 || !label || Object.hasOwn(data, 'error')) return copy.readbackUnavailable;
            const variant = data.status === 'online' ? 'success' : data.status === 'error' ? 'danger' : 'warning';
            for (const row of document.querySelectorAll(`.node-row[data-id="${nodeId}"], .node-row-mobile[data-id="${nodeId}"]`)) {
                row.dataset.status = data.status;
            }
            for (const badge of document.querySelectorAll(`[data-node-status-badge][data-node-id="${nodeId}"]`)) {
                badge.textContent = label;
                badge.className = `badge badge-${variant}`;
            }
            return copy.observed.replace('{status}', () => label);
        } catch (_) { return copy.readbackUnavailable; }
    }

    const pathDialog = () => document.getElementById('rebuildPathGroup');
    const statusAgeMs = 30_000;
    const reserveScopeText = ({ gatewayName, geoGatewayName }, copy) => geoGatewayName
        ? copy.forkScope.replace(/\{(defaultGateway|geoGateway)\}/g, (_, key) => key === 'defaultGateway' ? gatewayName : geoGatewayName)
        : gatewayName;

    function pathStatusText(data, copy, reserve, now = Date.now()) {
        const time = value => typeof value === 'string' && /^\d{4}-\d\d-\d\dT/.test(value) ? Date.parse(value) : NaN;
        const observed = time(data?.observedAt), lastSwitch = time(data?.lastSwitchAt);
        const controller = fixedLabel(copy.controller, data?.controller) || copy.controller.unknown;
        const fresh = data?.controller === 'running' && now - observed >= -5000 && now - observed <= statusAgeMs;
        const paths = Array.isArray(data?.paths) ? data.paths : [];
        const health = ok => ok === true ? copy.ok : ok === false ? copy.failed : copy.noObservation;
        let lines;
        if (reserve) {
            const ids = ['primary', 'reserve'];
            const observations = ids.map(id => paths.find(row => row?.pathId === id));
            const family = observations[0]?.family;
            const valid = fresh && paths.length === ids.length && validFamily(family)
                && observations.every(row => row?.family === family && [true, false, null].includes(row.ok));
            const selected = valid && data.activeFamily === family && observations.find(row => row.pathId === data.activePathId && row.ok === true);
            const active = selected ? `${copy.relayPaths[selected.pathId]} · ${familyName(family)}` : copy.noObservation;
            lines = [reserveScopeText(reserve, copy), copy.activeRelayPath.replace('{path}', () => active),
                ...ids.map((id, i) => `${copy.relayPaths[id]} · ${health(valid ? observations[i].ok : null)}`)];
        } else {
            const path = family => {
                const matches = paths.filter(row => row?.family === family && !Object.hasOwn(row, 'pathId'));
                return health(fresh && matches.length === 1 ? matches[0].ok : null);
            };
            const active = fresh && !paths.some(row => row && Object.hasOwn(row, 'pathId')) && validFamily(data.activeFamily)
                ? familyName(data.activeFamily) : copy.noObservation;
            lines = [copy.active.replace('{family}', () => active), `IPv6 · ${path(6)}`, `IPv4 · ${path(4)}`];
        }
        return [...lines, controller,
            copy.observed.replace('{time}', () => Number.isFinite(observed) ? new Date(observed).toLocaleString() : '—'),
            copy.lastSwitch.replace('{time}', () => Number.isFinite(lastSwitch) ? new Date(lastSwitch).toLocaleString() : '—'),
        ].join('\n');
    }

    function pathStatusControl(linkId, delay, reserve) {
        const copy = pathCopy();
        if (!copy || !publicId(linkId) || !pathDialog() || reserve && !copy.relayPaths) return;
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-sm btn-outline';
        button.textContent = reserve ? copy.relayStatus : validDelay(delay) ? copy.summary.replace('{seconds}', String(delay)) : copy.mode;
        if (reserve) button.dataset.reservePathStatus = linkId;
        button.addEventListener('click', () => openPathStatus(linkId, reserve));
        return button;
    }

    function relayReserveControls(link, lookupLink, lookupNode) {
        const copy = pathCopy();
        const applied = link?.rebuildAppliedRelayReserve;
        const desired = link?.rebuildRelayReserve;
        const marker = applied ?? desired;
        if (!copy?.forkScope || !marker || !publicId(link.linkId) || !publicId(marker.nodeId)) return [];
        const gateway = linkId => {
            if (!publicId(linkId)) return '';
            const exit = lookupLink(linkId);
            if (!publicId(exit?.target) || exit.source !== marker.nodeId) return '';
            return oneLine(lookupNode(exit.target)?.label) || `#${exit.target}`;
        };
        const gatewayName = gateway(marker.outboundLinkId);
        const geoGatewayName = gateway(marker.geoOutboundLinkId);
        if (!gatewayName || Object.hasOwn(marker, 'geoOutboundLinkId') && (!geoGatewayName || marker.geoOutboundLinkId === marker.outboundLinkId)) return [];
        const scope = { gatewayName, geoGatewayName };
        const overview = document.createElement('p');
        overview.dataset.reserveScope = link.linkId;
        overview.textContent = reserveScopeText(scope, copy);
        const status = applied && pathStatusControl(link.linkId, undefined, scope);
        return status ? [overview, status] : [overview];
    }

    function openPathDialog(title) {
        const dialog = pathDialog();
        if (!dialog || dialog.open || previewDialogPending) return;
        document.getElementById('rebuildPathGroupTitle').textContent = title;
        const status = document.getElementById('rebuildPathGroupStatus');
        const form = document.getElementById('rebuildPathGroupForm');
        const close = document.getElementById('rebuildPathGroupClose');
        // Save lives in the dialog footer (form= attribute); it follows the form's visibility.
        const save = document.getElementById('rebuildPathGroupSave');
        if (save && typeof MutationObserver === 'function' && !form._pathSaveSync) {
            form._pathSaveSync = new MutationObserver(() => { save.hidden = form.hidden; });
            form._pathSaveSync.observe(form, { attributes: true, attributeFilter: ['hidden'] });
        }
        form.hidden = true;
        if (save) save.hidden = true;
        close.disabled = false;
        close.onclick = () => dialog.close();
        status.textContent = pathCopy().loading;
        const scope = new AbortController();
        dialog.addEventListener('close', () => scope.abort(), { once: true });
        dialog.showModal();
        return { dialog, status, form, close, scope, current: () => dialog.open && !scope.signal.aborted };
    }

    function openPathStatus(linkId, reserve) {
        const copy = pathCopy();
        const view = openPathDialog(reserve ? copy.relayStatus : copy.liveStatus);
        if (!view) return;
        let timer;
        view.scope.signal.addEventListener('abort', () => clearTimeout(timer), { once: true });
        async function refresh() {
            try {
                const { status, data } = await cascadeJson(`/links/${linkId}/path-status`, { timeout: 10000, signal: view.scope.signal });
                if (view.current()) view.status.textContent = status === 200 ? pathStatusText(data, copy, reserve) : copy.statusUnavailable;
            } catch (_) {
                if (view.current()) view.status.textContent = copy.statusUnavailable;
            } finally {
                if (view.current()) timer = setTimeout(refresh, 15000);
            }
        }
        void refresh();
    }

    function renderCardPathStatus(slot, dual, delay) {
        const control = dual && pathStatusControl(slot.dataset.pathStatusFor, delay);
        slot.replaceChildren(...(control ? [control] : []));
    }

    async function openCardPathEditor(button) {
        const linkId = button.dataset.editRebuildPath;
        const csrf = window._networkCsrfToken;
        const copy = pathCopy();
        if (!copy || !publicId(linkId) || !panelToken(csrf)) return;
        if (applyAttempt) return showApplyUnknown();
        const view = openPathDialog(copy.edit);
        if (!view) return;
        const { dialog, form, status, close, scope } = view;
        const fields = form.elements;
        const sameSession = () => window._networkCsrfToken === csrf;
        const path = `/links/${linkId}`;
        const read = async () => {
            const { status, data } = await cascadeJson(path, { timeout: 10000, signal: scope.signal });
            if (status !== 200 || data?._id !== linkId || !validFamily(data.ipVersion ?? 4)
                || (data.dualStack !== undefined && typeof data.dualStack !== 'boolean')
                || (data.dualStack === true && !validDelay(data.returnDelaySec))) throw new Error('Invalid path draft');
            return { family: data.ipVersion ?? 4, dual: data.dualStack === true, delay: data.returnDelaySec ?? 10,
                editable: data.active === true && !data.lifecycle && !data.rebuildDelete && data.applicationState !== 'deleting' };
        };
        try {
            const baseline = await read();
            if (!view.current()) return;
            if (!baseline.editable || !sameSession()) { status.textContent = copy.editUnavailable; return; }
            fields.ipVersion.value = String(baseline.family);
            fields.dualStack.checked = baseline.dual;
            fields.returnDelaySec.value = String(baseline.delay);
            const sync = () => {
                fields.ipVersion.disabled = fields.dualStack.checked;
                form.querySelector('[data-path-delay-field]').hidden = fields.returnDelaySec.disabled = !fields.dualStack.checked;
            };
            fields.dualStack.onchange = sync;
            sync();
            status.textContent = '';
            form.hidden = false;
            let saving = false;
            dialog.addEventListener('cancel', event => { if (saving) event.preventDefault(); }, { signal: scope.signal });
            form.onsubmit = async event => {
                event.preventDefault();
                if (!view.current() || saving || form.hidden) return;
                if (!sameSession() || applyAttempt || removingUnreachable) { status.textContent = copy.editUnavailable; return; }
                const dual = fields.dualStack.checked, family = Number(fields.ipVersion.value), delay = Number(fields.returnDelaySec.value);
                if (!validFamily(family) || dual && !validDelay(delay)) { status.textContent = copy.badDelay; return; }
                const body = {};
                if (family !== baseline.family) body.ipVersion = family;
                if (dual !== baseline.dual) body.dualStack = dual;
                if (dual && delay !== baseline.delay) body.returnDelaySec = delay;
                if (!Object.keys(body).length) { dialog.close(); return; }
                saving = close.disabled = true;
                form.hidden = true;
                status.textContent = copy.loading;
                try {
                    const reply = await cascadeJson(path, { method: 'PUT', csrf, body, signal: scope.signal });
                    if (!view.current()) return;
                    if (reply.status === 409 || reply.status === 400) {
                        status.textContent = operationErrorText(reply.data?.error) || copy.editUnavailable;
                        return;
                    }
                    if (!sameSession() || reply.status !== 200 || reply.data?.executionMode !== 'rebuild'
                        || reply.data?.desiredSaved !== true || reply.data.linkId !== linkId) throw new Error('Unconfirmed save');
                    const saved = await read();
                    if (!view.current()) return;
                    if (saved.dual !== dual || saved.family !== family || dual && saved.delay !== delay) throw new Error('Draft changed');
                    const slot = button.closest('[data-node-cascade-link]')?.querySelector('[data-path-status-for]');
                    if (slot) renderCardPathStatus(slot, saved.dual, saved.delay);
                    status.textContent = copy.saved;
                } catch (_) { if (view.current()) status.textContent = copy.saveUnconfirmed; }
                finally { saving = close.disabled = false; }
            };
        } catch (_) { if (view.current()) status.textContent = copy.editUnavailable; }
    }

    function installPathCards() {
        if (!pathCopy() || !pathDialog()) return;
        for (const slot of document.querySelectorAll('[data-path-status-for][data-path-delay]')) {
            renderCardPathStatus(slot, true, Number(slot.dataset.pathDelay));
        }
        for (const button of document.querySelectorAll('[data-edit-rebuild-path]')) {
            button.addEventListener('click', () => openCardPathEditor(button));
        }
    }

    function cardLinkLookup(button) {
        const endpoints = [...(button.closest('[data-node-cascade-link]')?.querySelectorAll('[data-cascade-node]') || [])];
        return id => ({ label: endpoints.find(endpoint => endpoint.dataset.cascadeNode === id)?.dataset.nodeName });
    }

    function installLinkRemovalButtons() {
        const buttons = [...document.querySelectorAll('[data-delete-rebuild-link]')];
        if (!buttons.length) return;
        onRemoveReadback(async linkId => {
            const button = buttons.find(control => control.isConnected && control.dataset.deleteRebuildLink === linkId);
            if (!button || !publicId(linkId)) return;
            const { status, data } = await cascadeJson(`/links/${linkId}`, { timeout: 10000 });
            if (status !== 404 || data?.error?.code !== 'CASCADE_LINK_NOT_FOUND') return;
            const list = button.closest('[data-node-cascade-links]');
            button.closest('[data-node-cascade-link]').remove();
            const count = list?.querySelector('[data-node-cascade-link-count]');
            if (count) count.textContent = String(list.querySelectorAll('[data-node-cascade-link]').length);
        });
        for (const button of buttons) button.addEventListener('click', () => {
            if (button.disabled) return;
            const linkId = button.dataset.deleteRebuildLink;
            void openLinkDelete({ linkId, ordinaryOnly: button.hasAttribute('data-ordinary-only'), lookupNode: cardLinkLookup(button) });
        });
    }

    function reserveChains(data) {
        const nullableId = id => id === null || publicId(id);
        const name = value => Boolean(oneLine(value));
        const chains = new Map();
        if (!Array.isArray(data?.chains) || Object.hasOwn(data, 'error')) throw new Error('Invalid reserve list');
        for (const row of data.chains) {
            if (!publicId(row?.linkId) || chains.has(row.linkId) || !publicId(row.gatewayId) || !name(row.gatewayName)
                || !nullableId(row.reserveNodeId) || !nullableId(row.appliedReserveNodeId) || !Array.isArray(row.options)) {
                throw new Error('Invalid reserve chain');
            }
            const hasGeo = Object.hasOwn(row, 'geoGatewayId');
            if (hasGeo !== Object.hasOwn(row, 'geoGatewayName') || hasGeo && (!publicId(row.geoGatewayId)
                || !name(row.geoGatewayName) || row.geoGatewayId.toLowerCase() === row.gatewayId.toLowerCase())) {
                throw new Error('Invalid reserve Geo gateway');
            }
            const options = new Map();
            for (const option of row.options) {
                if (!publicId(option?.nodeId) || options.has(option.nodeId) || !name(option.name)) throw new Error('Invalid reserve option');
                options.set(option.nodeId, option.name);
            }
            chains.set(row.linkId, { ...row, gatewayName: oneLine(row.gatewayName),
                ...(hasGeo && { geoGatewayName: oneLine(row.geoGatewayName) }), options });
        }
        return chains;
    }

    const snapshotRefusals = new Set(['REBUILD_RESERVE_SNAPSHOT_MISSING',
        'REBUILD_APPLIED_SNAPSHOT_PROFILE_MISMATCH', 'REBUILD_APPLIED_SNAPSHOT_ACCOUNT_STATE']);

    // These 409s are pre-effect refusals on the original Save/Preview request.
    // Do not interpret them in the shared Apply or removal error formatters.
    function captureRefusalText(status, error, reserve) {
        if (status !== 409 || !(snapshotRefusals.has(error?.code) || reserve && error?.code === 'REBUILD_RESERVE_IDENTITY_UNPINNED')) return '';
        const { message } = error;
        return typeof message === 'string' && message.length <= 512 && message.trim() &&
            !/[\p{Cc}\p{Bidi_Control}]/u.test(message) ? message : '';
    }

    function describePreviewFailure(status, error, reserve = true) {
        const labels = window._networkRebuildPreviewI18n, copy = labels?.previewGuidance;
        if (status === 409 && copy) {
            if (error?.code === 'REBUILD_NODE_SELECTION_DISABLED')
                return { message: copy.chooseLink, title: labels.operationErrorTitle };
            if (error?.code === 'REBUILD_SHORT_LINK_SCOPE_UNPROVED') {
                const hint = error.previewGuidance;
                const reason = exactFields(hint, ['kind', 'reason']) && hint.kind === 'short-link-scope' &&
                    hint.reason === 'predecessor-profile-mismatch' && copy.shortLinkReasons[hint.reason];
                return { message: reason || copy.shortLinkUnproved, title: labels.operationErrorTitle };
            }
        }
        const message = captureRefusalText(status, error, reserve);
        return message ? { message, title: labels?.operationErrorTitle } : null;
    }

    async function openIncidentLinkPreview({ nodeId, linkId, csrf, lookupNode = () => null, current, installRefusal = false }) {
        const labels = window._networkRebuildPreviewI18n, copy = labels?.previewGuidance;
        if (!copy || !publicId(nodeId) || !publicId(linkId) || !csrf || current && !current() ||
            previewDialogPending || document.getElementById('rebuildPreview')?.open) return false;
        if (!current && csrf !== window._networkCsrfToken) { await showRefusal(labels.clientChanges.sessionChanged); return false; }
        if (applyAttempt) { await showApplyUnknown(); return true; }
        try {
            const intent = installRefusal ? 'l2tp-install-link-observation' : 'incident-link-observation';
            const reply = await previewDeadline(signal => cascadeJson('/rebuild/preview', {
                method: 'POST', csrf, body: { nodeId, linkId, intent }, signal, timeout: null,
            }), {});
            if (current && !current()) return false;
            if ((!current && csrf !== window._networkCsrfToken) || csrfRejected(reply.status, reply.data)) {
                await showRefusal(labels.clientChanges.sessionChanged);
            } else if (reply.status === 200 && validReportShape(reply.data) && !Object.hasOwn(reply.data, 'error') &&
                reply.data.nodes.length > 0 && !Object.hasOwn(reply.data, 'previewId') &&
                (!current || reply.data.nodes.some(node => node.nodeId === nodeId))) {
                await confirmPreview({ report: reply.data, removing: false, lookupNode, readOnly: true });
            } else {
                const failure = describePreviewFailure(reply.status, reply.data?.error);
                const stale = reply.status === 409 && reply.data?.error?.code === 'REBUILD_LINK_CHANGED';
                await showRefusal(failure?.message || (stale ? copy.chooseLink : labels.unavailable), failure?.title);
            }
        } catch (error) {
            if (!current || current()) await showRefusal(previewTimeoutMessage(error) || labels.unavailable);
        }
        return true;
    }

    async function showNodePreviewRefusal(status, error, nodeId, csrf, lookupNode) {
        const labels = window._networkRebuildPreviewI18n, copy = labels?.previewGuidance;
        const hint = error?.previewGuidance;
        if (status !== 409 || error?.code !== 'REBUILD_NODE_SELECTION_DISABLED' || !copy?.openLink ||
            !exactFields(hint, ['kind', 'nodeId', 'linkId']) || hint.kind !== 'incident-link' ||
            !publicId(nodeId) || hint.nodeId !== nodeId.toLowerCase() || !publicId(hint.linkId)) return false;
        const linkId = hint.linkId;
        const chosen = await showRebuildPreview({ title: labels.operationErrorTitle, warning: copy.incidentLink,
            details: '', allowed: false, followupLabel: copy.openLink.replace('{id}', linkId) }, labels);
        if (chosen) await openIncidentLinkPreview({ nodeId, linkId, csrf, lookupNode });
        return true;
    }

    let openChainRelayReserve;
    const chainReserveSaves = new WeakSet();
    const reserveBridgeMissing = 'REBUILD_RELAY_RESERVE_BRIDGE_MISSING';
    function reserveFirstApplyLink(status, data, anchorLinkId, reserveNodeId) {
        const { error } = data ?? {};
        const hint = error?.previewGuidance;
        if (status !== 409 || !exactFields(data, ['error']) || !exactFields(error, ['code', 'message', 'previewGuidance']) ||
            error.code !== 'REBUILD_RELAY_RESERVE_FIRST_APPLY_REQUIRED' ||
            !exactFields(hint, ['kind', 'anchorLinkId', 'reserveNodeId', 'linkId']) || hint.kind !== 'reserve-first-apply' ||
            hint.anchorLinkId !== anchorLinkId || hint.reserveNodeId !== reserveNodeId ||
            !publicId(hint.linkId) || hint.linkId === anchorLinkId) return;
        return hint.linkId;
    }
    function idleRelayPreparation(report, nodeId) {
        const preparation = report?.idleRelayPreparation;
        if (!exactFields(preparation, ['nodeId', 'mainRestart']) || preparation.nodeId !== nodeId || preparation.mainRestart !== true ||
            report.allowed !== true || !validReportShape(report) || Object.hasOwn(report, 'error') || report.nodes.length !== 1 ||
            report.nodes[0].nodeId !== nodeId) return false;
        const profiles = report.nodes[0].profiles;
        return profiles.length === 2 && profiles.every(profile => profile.protectedChanged === false) &&
            profiles.some(profile => profile.profile === 'main' && ['unchanged', 'replace'].includes(profile.change)) &&
            profiles.some(profile => profile.profile === 'bridge' && profile.change === 'create');
    }
    function installRelayReserve(runCardApply) {
        const labels = window._networkRebuildPreviewI18n;
        const copy = labels?.relayReserve;
        if (!copy) return;
        const dialog = document.getElementById('rebuildRelayReserve');
        if (!dialog) return;
        const title = dialog.querySelector('[data-reserve-relay]');
        const status = document.getElementById('rebuildRelayReserveStatus');
        const list = dialog.querySelector('[data-reserve-chains]');
        const template = dialog.querySelector('[data-reserve-row]');
        const close = dialog.querySelector('[data-reserve-close]');
        const preparation = dialog.querySelector('[data-reserve-preparation]');
        const prepareConfirm = preparation?.querySelector('[data-reserve-prepare-confirm]');
        const prepareCancel = preparation?.querySelector('[data-reserve-prepare-cancel]');
        let cancelPreparation;
        const setStatus = message => { status.textContent = message; };
        const path = id => `/rebuild/relay-reserve/${id}`;
        let busy = false;
        let active = false;
        close.onclick = () => { if (!busy) dialog.close(); };
        dialog.addEventListener('cancel', event => {
            if (!busy) return;
            event.preventDefault();
            cancelPreparation?.();
        });
        async function open(opener, intent) {
            const relayId = opener.dataset.relayReserve;
            const csrf = window._networkCsrfToken;
            if (!publicId(relayId) || !panelToken(csrf) || active || busy || previewDialogPending || removingUnreachable) return false;
            if (applyAttempt) { await showApplyUnknown(); return false; }
            active = true;
            const scope = new AbortController();
            const current = () => dialog.open && !scope.signal.aborted;
            const sameSession = () => window._networkCsrfToken === csrf;
            dialog.addEventListener('close', () => {
                cancelPreparation?.();
                active = false;
                scope.abort();
                if (!dialog.open && opener.isConnected) opener.focus();
            }, { once: true });
            const rows = new Map();
            let readable = false;
            list.replaceChildren();
            title.textContent = opener.dataset.nodeName;
            setStatus(copy.loading);
            dialog.showModal();

            async function read() {
                const { status, data } = await cascadeJson(path(relayId), { timeout: 10000, signal: scope.signal });
                if (status !== 200 || !sameSession()) throw new Error('Reserve read refused');
                const chains = reserveChains(data);
                if (!intent) return chains;
                const chain = chains.get(intent.linkId);
                if (!chain || chain.gatewayId !== intent.gatewayId || chain.geoGatewayId !== intent.geoGatewayId ||
                    [chain.reserveNodeId, chain.appliedReserveNodeId].some(id => id !== null && id !== intent.reserveId)
                    || !chain.options.has(intent.reserveId) && chain.appliedReserveNodeId !== intent.reserveId) return new Map();
                return new Map([[intent.linkId, chain]]);
            }

            const canEdit = () => current() && readable && !busy && !applyAttempt && !removingUnreachable && sameSession();
            const choice = row => row.select.value || null;
            function sync(row) {
                const changed = choice(row) !== row.chain.reserveNodeId;
                const pending = row.chain.reserveNodeId !== row.chain.appliedReserveNodeId;
                row.select.disabled = !!intent || busy || !readable;
                row.save.setAttribute('aria-disabled', String(!canEdit() || !changed || !!intent && chainReserveSaves.has(intent)));
                row.preview.setAttribute('aria-disabled', String(!canEdit() || changed || !pending));
            }
            async function duringAction(action) {
                const focused = document.activeElement;
                busy = true;
                close.setAttribute('aria-disabled', 'true');
                rows.forEach(sync);
                try { await action(); }
                finally {
                    busy = false;
                    close.removeAttribute('aria-disabled');
                    if (current()) {
                        rows.forEach(sync);
                        if (document.activeElement === document.body || document.activeElement === dialog) {
                            (focused?.isConnected && !focused.disabled ? focused : close).focus();
                        }
                    }
                }
            }
            function render(chains, updatedId) {
                const counts = new Map();
                for (const { gatewayName } of chains.values()) counts.set(gatewayName, (counts.get(gatewayName) ?? 0) + 1);
                for (const [id, row] of rows) if (!chains.has(id)) { row.form.remove(); rows.delete(id); }
                readable = true;
                for (const [id, chain] of chains) {
                    let row = rows.get(id);
                    if (!row) {
                        const form = template.content.firstElementChild.cloneNode(true);
                        form.dataset.reserveChain = id;
                        const control = { form, select: form.elements.nodeId, save: form.querySelector('[data-reserve-save]'),
                            preview: form.querySelector('[data-reserve-preview]') };
                        form.onsubmit = event => { event.preventDefault(); void save(control); };
                        control.preview.onclick = () => preview(control);
                        control.select.onchange = () => sync(control);
                        row = control;
                        rows.set(id, row);
                        list.append(form);
                    }
                    const retained = row.chain && id !== updatedId && choice(row) !== row.chain.reserveNodeId ? choice(row) : undefined;
                    row.chain = chain;
                    row.form.querySelector('[data-reserve-gateway]').textContent = reserveScopeText(chain, pathCopy());
                    const anchor = row.form.querySelector('[data-reserve-anchor]');
                    anchor.hidden = counts.get(chain.gatewayName) === 1;
                    anchor.textContent = copy.anchor.replace('{id}', () => id);
                    const options = new Map(chain.options);
                    if (chain.reserveNodeId && !options.has(chain.reserveNodeId)) options.set(chain.reserveNodeId, chain.reserveNodeId);
                    if (intent && !options.has(intent.reserveId)) options.set(intent.reserveId, intent.reserveName || intent.reserveId);
                    row.select.replaceChildren(new Option(copy.none, ''), ...[...options].map(([id, label]) => new Option(label, id)));
                    row.select.value = intent?.reserveId ?? ((retained === null || chain.options.has(retained) ? retained : chain.reserveNodeId) || '');
                    const applied = chain.appliedReserveNodeId;
                    const label = applied ? chain.options.get(applied) || applied : copy.none;
                    row.form.querySelector('[data-reserve-state]').textContent = [copy.appliedChoice.replace('{name}', () => label),
                        chain.reserveNodeId !== applied ? copy.pending : ''].filter(Boolean).join(' ');
                    const live = row.form.querySelector('[data-reserve-live]');
                    const control = live && applied && pathStatusControl(id, undefined, chain);
                    live?.replaceChildren(...(control ? [control] : []));
                    sync(row);
                }
            }

            function askPreparation(row, nodeId, report) {
                if (!preparation || !prepareConfirm || !prepareCancel) return false;
                const lookup = () => ({ label: row.chain.options.get(nodeId), role: 'relay' });
                preparation.querySelector('[data-reserve-prepare-summary]').textContent =
                    rebuildPreviewText(report.nodes, false, lookup, labels, true, new Map(), new Map()).details;
                preparation.querySelector('[data-reserve-prepare-warning]').textContent = copy.prepareWarning;
                preparation.hidden = false;
                const stopWaiting = window.C3RebuildProgress?.waiting?.(dialog);
                return new Promise(resolve => {
                    const answer = value => {
                        cancelPreparation = prepareCancel.onclick = prepareConfirm.onclick = null;
                        preparation.hidden = true;
                        if (typeof stopWaiting === 'function') stopWaiting();
                        resolve(value);
                    };
                    cancelPreparation = prepareCancel.onclick = () => answer(false);
                    prepareConfirm.onclick = () => answer(true);
                    prepareCancel.focus();
                });
            }

            async function offerFirstApply(row, nodeId, ownLinkId, sameChoice) {
                // A saved Add joins both chains; the own-link planner refuses
                // that Preview until the operator clears the unapplied draft.
                if (row.chain.reserveNodeId === nodeId) {
                    setStatus(copy.firstApplyDraft);
                    return showRefusal(copy.firstApplyDraft, labels.operationErrorTitle);
                }
                setStatus(copy.firstApplyRequired);
                const selected = await showRebuildPreview({ title: labels.operationErrorTitle, warning: copy.firstApplyRequired,
                    details: '', allowed: false, followupLabel: copy.openOwnLinkPreview }, labels);
                if (!selected) return;
                if (!sameSession()) return setStatus(labels.clientChanges.sessionChanged);
                if (!sameChoice()) return;
                // Use the ordinary link Preview/confirmation. No Save, deploy
                // or unlock is sent by the advisory action itself.
                await runCardApply(row.preview, { linkId: ownLinkId, ownLinkNodeId: nodeId, dialog, setStatus,
                    lookupNode: id => ({ label: id === nodeId ? row.chain.options.get(nodeId) : undefined }),
                    refresh: (message = labels.clientChanges.applied) => { void refreshRemovedLink(ownLinkId); setStatus(message); } });
            }

            async function prepareSelected(row, nodeId) {
                const { linkId } = row.chain;
                const sameChoice = () => current() && sameSession() && !removingUnreachable && !previewDialogPending &&
                    row.chain.linkId === linkId && row.chain.reserveNodeId === null && choice(row) === nodeId;
                const refused = ({ status, data }) => describePreviewFailure(status, data?.error)?.message ||
                    describeOperationFailure(status, data?.error)?.message || copy.prepareRefused;
                const ready = ({ status, data }) => status === 200 && exactFields(data, ['allowed', 'reserveNodeId']) &&
                    data.allowed === true && data.reserveNodeId === nodeId;
                const proposal = await withModalProgress(dialog, () => requestPreview({
                    intent: 'reserve-add-observation', linkId, reserveNodeId: nodeId,
                }, csrf, ready));
                if (!sameChoice() || csrfRejected(proposal.status, proposal.data)) return setStatus(labels.clientChanges.sessionChanged);
                if (ready(proposal)) return 'ready';
                const ownLinkId = reserveFirstApplyLink(proposal.status, proposal.data, linkId, nodeId);
                if (ownLinkId) return await offerFirstApply(row, nodeId, ownLinkId, sameChoice);
                if (proposal.status !== 409 || proposal.data?.error?.code !== reserveBridgeMissing) return setStatus(refused(proposal));

                const selected = await withModalProgress(dialog, () => requestPreview({ nodeId }, csrf));
                if (!sameChoice() || csrfRejected(selected.status, selected.data)) return setStatus(labels.clientChanges.sessionChanged);
                const report = selected.data;
                if (selected.status !== 200 || !idleRelayPreparation(report, nodeId) || !isPreviewId(report.previewId) || report.previewId.length !== 128) {
                    return setStatus(operationErrorText(proposal.data.error) || copy.prepareRefused);
                }
                setStatus(copy.prepareRequired);
                if (!await askPreparation(row, nodeId, report)) return setStatus(copy.prepareCancelled);
                if (!sameChoice()) return setStatus(labels.clientChanges.sessionChanged);
                const operationId = beginApply('reserve-preparation');
                if (!operationId) return setStatus(copy.prepareUnconfirmed);
                const confirmed = ({ status, data }) => status === 200 && applySucceeded(data, operationId, report.previewId) && idleRelayPreparation(data, nodeId);
                setStatus(copy.preparing);
                let result;
                try {
                    const send = () => cascadeJson('/topology/deploy', { method: 'POST', csrf,
                        body: { nodeId, expectedPreview: report.previewId }, operationId, timeout: 120000 });
                    result = await withModalProgress(dialog, () => window.C3RebuildProgress?.observe(operationId, 'apply', send, confirmed) ?? send());
                } catch (_) { return setStatus(copy.prepareUnconfirmed); }
                if (csrfRejected(result.status, result.data) || applyRefused(result.status, result.data, operationId)) {
                    finishApply(operationId);
                    return setStatus(csrfRejected(result.status, result.data) ? labels.clientChanges.sessionChanged : refused(result));
                }
                // A generic status/journal entry, even succeeded, cannot
                // supply the original node-and-preview-bound preparation proof.
                if (!confirmed(result)) return setStatus(copy.prepareUnconfirmed);
                finishApply(operationId);
                setStatus(copy.prepared);
                let updated;
                try { updated = (await read()).get(linkId); }
                catch (_) { return setStatus(copy.preparedRefreshRequired); }
                if (!sameChoice() || !updated || updated.reserveNodeId !== null || updated.appliedReserveNodeId !== null ||
                    updated.gatewayId !== row.chain.gatewayId || updated.geoGatewayId !== row.chain.geoGatewayId || !updated.options.has(nodeId)) {
                    return setStatus(copy.preparedRefreshRequired);
                }
                return 'prepared';
            }

            async function save(row) {
                const { linkId, options, reserveNodeId } = row.chain;
                const nodeId = choice(row);
                if (!canEdit() || nodeId === reserveNodeId || nodeId !== null && !options.has(nodeId)) return;
                if (intent && (chainReserveSaves.has(intent) || nodeId !== intent.reserveId)) return;
                await duringAction(async () => {
                    setStatus(copy.loading);
                    let preparation;
                    if (nodeId !== null && reserveNodeId === null && row.chain.appliedReserveNodeId === null) {
                        try { preparation = await prepareSelected(row, nodeId); }
                        catch (error) { return setStatus(previewTimeoutMessage(error) || copy.prepareRefused); }
                        if (!preparation) return;
                    }
                    if (!current() || !sameSession() || applyAttempt || removingUnreachable || choice(row) !== nodeId) return;
                    if (intent) chainReserveSaves.add(intent);
                    let acknowledged = false;
                    let refused, prerequisite;
                    const savedReply = ({ status, data }) => status === 204 ||
                        status === 200 && !!data && !Object.hasOwn(data, 'error') && data.success !== false;
                    try {
                        const result = await withModalProgress(dialog, () => observeRequest('reserve-draft', progressHeaders =>
                            cascadeJson(path(linkId), { method: 'PUT', csrf, body: { nodeId },
                                allowNoContent: true, timeout: previewTimeoutMs, progressHeaders }), savedReply));
                        const { status, data } = result;
                        if (csrfRejected(status, data)) return setStatus(labels.clientChanges.sessionChanged);
                        prerequisite = captureRefusalText(status, data?.error, true);
                        // Only the typed pre-save refusal lets the handoff accept a later explicit Save.
                        if (prerequisite && intent) chainReserveSaves.delete(intent);
                        if ([400, 404, 422, 429].includes(status)) return setStatus(operationErrorText(data?.error) || copy.saveRefused);
                        if (status === 409 && !prerequisite) refused = operationErrorText(data?.error) || copy.saveRefused;
                        acknowledged = savedReply(result);
                    } catch (_) { /* An interrupted response is reconciled by a read. */ }
                    try {
                        const chains = await read();
                        if (!current()) return;
                        const saved = chains.get(linkId)?.reserveNodeId === nodeId;
                        render(chains, saved && !prerequisite ? linkId : undefined);
                        setStatus(prerequisite || (saved ? copy.saved : refused || copy.saveUnconfirmed));
                        if (preparation === 'prepared' && acknowledged && saved && !prerequisite) {
                            return await reservePreview(rows.get(linkId), nodeId);
                        }
                        if (intent && !prerequisite && !acknowledged && !saved) readable = false;
                    } catch (_) {
                        if (!current()) return;
                        readable = false;
                        setStatus(prerequisite || (acknowledged ? copy.refreshUnavailable : copy.saveUnconfirmed));
                    }
                    if (!prerequisite) void refreshRemovedLink(linkId);
                });
            }

            async function preview(row) {
                const { reserveNodeId, appliedReserveNodeId } = row.chain;
                if (!canEdit() || choice(row) !== reserveNodeId || appliedReserveNodeId === reserveNodeId) return;
                await duringAction(() => reservePreview(row));
            }
            async function reservePreview(row, expectedAddNodeId) {
                const { linkId, geoGatewayId, reserveNodeId, appliedReserveNodeId } = row.chain;
                const advisoryReserveId = appliedReserveNodeId === null ? reserveNodeId : null;
                const ownLinkId = await runCardApply(row.preview, {
                    linkId, setStatus, dialog, expectedAddNodeId, advisoryReserveId, requireReserveRestart: Boolean(geoGatewayId),
                    lookupNode: id => ({ label: id === relayId ? opener.dataset.nodeName : id === row.chain.gatewayId ? row.chain.gatewayName
                        : id === geoGatewayId ? row.chain.geoGatewayName : row.chain.options.get(id) }),
                    refresh: async (message = row.form.dataset.applied) => {
                        void refreshRemovedLink(linkId);
                        try {
                            const chains = await read();
                            if (!current()) return;
                            render(chains, linkId);
                            setStatus(message);
                        } catch (_) { if (current()) { readable = false; setStatus(`${message} ${copy.refreshUnavailable}`); } }
                    },
                });
                if (publicId(ownLinkId)) await offerFirstApply(row, advisoryReserveId, ownLinkId, () => current() && sameSession() &&
                    !removingUnreachable && !previewDialogPending && row.chain.linkId === linkId &&
                    row.chain.appliedReserveNodeId === null && row.chain.reserveNodeId === advisoryReserveId && choice(row) === advisoryReserveId);
            }

            try {
                const chains = await read();
                if (!current()) return;
                render(chains);
                const retained = intent && chains.get(intent.linkId);
                setStatus(!chains.size ? intent?.unavailable || copy.noChains
                    : retained && chainReserveSaves.has(intent) && retained.reserveNodeId !== intent.reserveId ? copy.saveUnconfirmed
                    : '');
            } catch (_) { if (current()) setStatus(copy.unavailable); }
            return true;
        }
        for (const opener of document.querySelectorAll('[data-relay-reserve]')) opener.addEventListener('click', () => open(opener));
        openChainRelayReserve = (intent, opener) => {
            if (![intent?.relayId, intent?.linkId, intent?.gatewayId, intent?.reserveId].every(publicId)) return false;
            if (Object.hasOwn(intent, 'geoGatewayId') && (!publicId(intent.geoGatewayId) ||
                [intent.gatewayId, intent.relayId, intent.reserveId].some(id => id.toLowerCase() === intent.geoGatewayId.toLowerCase()))) return false;
            return open({ dataset: { relayReserve: intent.relayId, nodeName: intent.nodeName || intent.relayId },
                isConnected: opener?.isConnected, focus: () => opener?.focus() }, intent);
        };
    }

    function installCardApplyButtons(copy) {
        const buttons = [...document.querySelectorAll('[data-apply-node-settings]'), ...document.querySelectorAll('[data-deploy-rebuild-link]')];
        let busy = false;
        const run = async (button, reserve) => {
            const { applyNodeSettings: nodeId, deployRebuildLink } = button.dataset;
            const linkId = reserve?.linkId ?? deployRebuildLink;
            if (!publicId(linkId ?? nodeId) || busy || removingUnreachable || previewDialogPending) return;
            if (applyAttempt) return showApplyUnknown();
            const labels = window._networkRebuildPreviewI18n;
            const selector = linkId ? { linkId } : { nodeId };
            const lookupNode = reserve?.lookupNode ?? (linkId ? cardLinkLookup(button)
                : id => ({ label: buttons.find(control => control.dataset.applyNodeSettings === id)?.dataset.nodeName }));
            const unavailable = linkId ? labels.unavailable : copy.unavailable;
            const csrf = window._networkCsrfToken;
            const sameSession = () => window._networkCsrfToken === csrf;
            const setStatus = reserve?.setStatus ?? (message => {
                if (linkId) {
                    const status = button.closest('.cascade-link-actions')?.querySelector('[data-link-deploy-status]');
                    if (status) status.textContent = message;
                    return;
                }
                for (const control of buttons) {
                    if (control.dataset.applyNodeSettings !== nodeId) continue;
                    const status = control.closest('[data-node-settings-action]')?.querySelector('[data-node-settings-status]');
                    if (status) status.textContent = message;
                }
            });
            // Link authority is the Preview bound to the link selector, not membership in the returned node roster.
            const matchesTarget = report => validReportShape(report) && !Object.hasOwn(report, 'error') &&
                (linkId ? report.nodes.length > 0 || report.noChanges === true : report.nodes.some(node => node.nodeId === nodeId));
            let sent = false, operationId;
            const refresh = reserve?.refresh ?? (async () => {
                if (linkId) return setStatus(button.closest('.cascade-link-actions')?.dataset.linkApplyResult || '');
                const observed = sameSession() ? await readNodeStatus(nodeId, copy) : copy.readbackUnavailable;
                setStatus(`${copy.applied} ${observed}`);
            });
            const refreshRollback = async () => {
                if (reserve) return refresh(labels.resolveRolledBack);
                const observed = !linkId && sameSession() ? await readNodeStatus(nodeId, copy) : '';
                setStatus([labels.resolveRolledBack, observed].filter(Boolean).join(' '));
            };
            const unknown = async detail => {
                setStatus(window._networkRebuildPreviewI18n.applyUnknownTitle || copy.unconfirmed);
                if (operationId) await showApplyUnknown(operationId, detail, async status => {
                    const labels = window._networkRebuildPreviewI18n;
                    if (status === 'succeeded') return refresh();
                    if (status === 'rolled-back') return refreshRollback();
                    setStatus(labels.applyNotDispatched);
                });
            };
            busy = true;
            buttons.forEach(control => { control.disabled = true; });
            setStatus('');
            try {
                if (!panelToken(csrf)) return setStatus(copy.sessionChanged);
                const expectedAdd = reserve?.expectedAddNodeId;
                const previewSelector = expectedAdd ? { intent: 'reserve-add-preview', linkId, reserveNodeId: expectedAdd } :
                    reserve?.ownLinkNodeId ? { intent: 'reserve-first-apply-preview', linkId, nodeId: reserve.ownLinkNodeId } : selector;
                const { status, data: report } = await withModalProgress(reserve?.dialog, () => requestPreview(previewSelector, csrf));
                if (!sameSession() || csrfRejected(status, report)) return setStatus(copy.sessionChanged);
                const ownLinkId = reserve?.advisoryReserveId && reserveFirstApplyLink(status, report, linkId, reserve.advisoryReserveId);
                if (ownLinkId) return ownLinkId;
                if (expectedAdd && status === 200 && report?.reserveAddNodeId !== expectedAdd) {
                    return await showRefusal(labels.relayReserve.preparedRefreshRequired, labels.operationErrorTitle);
                }
                if (status !== 200 || !matchesTarget(report) || !isPreviewId(report.previewId) || (!linkId && report.previewId.length !== 128)) {
                    const prerequisite = captureRefusalText(status, report?.error, Boolean(reserve));
                    if (prerequisite) return await showRefusal(prerequisite, labels.operationErrorTitle);
                    if (!linkId && await showNodePreviewRefusal(status, report?.error, nodeId, csrf, lookupNode)) return;
                    const failure = describePreviewFailure(status, report?.error, Boolean(reserve)) ||
                        describeOperationFailure(status, report?.error, lookupNode);
                    const publicationError = publicationCodes.has(report?.error?.code) && operationErrorText(report.error);
                    await showRefusal(failure?.message || publicationError || unavailable, failure?.title || (linkId ? undefined : copy.title));
                    return;
                }
                const approval = await confirmDeploy({ report, removing: false, lookupNode, linkId, requireReserveRestart: reserve?.requireReserveRestart });
                if (!approval) return;
                if (!sameSession()) return setStatus(copy.sessionChanged);
                if (removingUnreachable) return;
                operationId = beginApply();
                if (operationId === null) return await showApplyUnknown();
                sent = true;
                const send = () => cascadeJson('/topology/deploy', { method: 'POST', csrf,
                    body: { ...selector, ...approval }, operationId, timeout: 120000 });
                const classify = ({ value }) => applyReceipt(value, operationId, approval.expectedPreview, matchesTarget);
                const tracked = operationId && await window.C3RebuildProgress?.track(operationId, 'apply', send, classify);
                if (tracked?.recovered) { finishApply(operationId); await refresh(); return; }
                if (tracked?.error) throw tracked.error;
                const { status: appliedStatus, data } = tracked ? tracked.value : await send();
                if (csrfRejected(appliedStatus, data)) { finishApply(operationId); return setStatus(copy.sessionChanged); }
                if (operationId && applyRolledBack(appliedStatus, data, operationId)) {
                    finishApply(operationId);
                    return await refreshRollback();
                }
                const refused = operationId && applyRefused(appliedStatus, data, operationId);
                if (refused || !operationId && (ordinaryStale(appliedStatus, data, approval.expectedPreview) ||
                    approval.acceptPortalRestart && portalRestartRefused(appliedStatus, data?.error))) {
                    finishApply(operationId);
                    if (data?.error?.code === 'REBUILD_PREVIEW_CHANGED') return setStatus(copy.previewChanged);
                    const failure = describeOperationFailure(appliedStatus, data?.error);
                    return setStatus(failure?.message || (data.error.code === 'REBUILD_APPLY_STATUS_FULL'
                        ? labels.applyStatusFull : labels.applyNotDispatched));
                }
                if (appliedStatus !== 200 || data?.executionMode !== 'rebuild' || data.status !== 'succeeded' ||
                    data.allowed !== true || data.previewId !== approval.expectedPreview || !matchesTarget(data) ||
                    operationId && !applySucceeded(data, operationId, approval.expectedPreview)) {
                    // A stale-preview code can also arrive after possible dispatch.
                    // Attribute the reason only to this attempt, without certifying no write or offering a new preview.
                    let detail;
                    if (appliedStatus === 409 && operationId && data?.operationId === operationId && data.applyOutcome === 'unknown') {
                        detail = data.error?.code === 'REBUILD_PREVIEW_CHANGED' ? copy.previewChangedReason
                            : data.error?.code === portalRestartRequired ? undefined : describeOperationFailure(appliedStatus, data.error)?.message;
                    }
                    return await unknown(detail);
                }
                finishApply(operationId);
                if (!linkId) setStatus(copy.applied);
                await refresh();
            } catch (error) {
                if (sent) await unknown();
                else {
                    const timeout = previewTimeoutMessage(error);
                    if (timeout) await showRefusal(timeout, labels.operationErrorTitle);
                    else setStatus(unavailable);
                }
            } finally {
                busy = false;
                buttons.forEach(control => { control.disabled = false; });
            }
        };
        for (const button of buttons) button.addEventListener('click', () => run(button));
        return run;
    }

    window.C3RebuildPreview = Object.freeze({ confirmReport, confirmDeploy, confirmRemove, showRefusal, describeRemovalFailure, describeApplyFailure, describeOperationFailure, operationErrorText,
        showRetireGraph,
        allPortalRelayReserve: true,
        openChainRelayReserve: (...args) => openChainRelayReserve?.(...args) ?? false,
        publicationDraft, publicationSettings, publicationRouteId,
        observeRequest, withPreviewRequest, previewTimeoutMessage, describePreviewFailure, openIncidentLinkPreview,
        beginApply, finishApply, applyRefused, applySucceeded, applyReceipt, deleteReceipt, showApplyUnknown, applyPending,
        defaultExitHint, adjustedPriorityText, pathStatusControl, relayReserveControls,
        removeUnreachable, onRemoveReadback, isRemovingUnreachable: () => removingUnreachable });
    if (!observationOnly && typeof document.querySelectorAll === 'function') {
        const copy = window._networkRebuildPreviewI18n?.clientChanges;
        if (copy) installRelayReserve(installCardApplyButtons(copy));
        if (removalCopy()) installRemovalCards();
        installLinkRemovalButtons();
        installPathCards();
    }
    if (restoredId) void showApplyUnknown();
})();
