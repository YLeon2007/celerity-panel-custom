import { isObjectId } from '../core/api.js';
import { buildChainDraft, canReserve, chainListener, chainPairs, suggestChainPorts, newBatchId } from '../core/chain-draft.js';
import { DEFAULT_PRIORITY, TRANSPORTS, KCP_HEADERS, KCP_NUMBERS, allowsReality, allowsVmess, inRange } from '../core/edit-fields.js';
import { t } from '../core/i18n.js';
import { h } from './dom.js';
import { nodeTitle } from './format.js';

const text = (key, values) => t(`map.chainBuilder.${key}`, values);
const stock = key => t(`map.create.${key}`);
const option = (value, label) => h('option', { value }, label);
const select = (name, opts) => h('select.nm-input', { name }, opts.map(([value, label]) => option(value, label)));
const input = (name, type, attrs) => h('input.nm-input', { name, type, ...attrs });
const number = (name, value, min, max) => input(name, 'number', { value, min, max, step: 1 });
const button = (label, attrs = {}) => h('button.nm-btn', { type: 'button', ...attrs }, label);
const field = (label, control) => h('label.nm-field', null, h('span', null, label), control);
const PORT_CHECK_CANDIDATES = 12;
const PORT_CHECK_TIMEOUT_MS = 12000;
const IPV6_CHECK_TIMEOUT_MS = 26000;

async function fetchObservation(path, body, token, signal) {
    if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{43}(?![\s\S])/.test(token) || token !== window._networkCsrfToken) return null;
    const url = new URL(path, window.location.origin).href;
    const res = await fetch(url, {
        method: 'POST', mode: 'same-origin', credentials: 'same-origin', redirect: 'error', cache: 'no-store', signal,
        headers: { Accept: 'application/json', 'Content-Type': 'application/json', 'x-csrf-token': token }, body: JSON.stringify(body),
    });
    if (!res.ok || res.status !== 200 || res.redirected || res.url !== url
        || !/^application\/json(?:\s*;|$)/i.test(res.headers.get('content-type') || '')) return null;
    return res.json();
}

async function fetchPortCheck(body, token, signal) {
    const receipt = await fetchObservation('/api/cascade/rebuild/chain-ports/check', body, token, signal);
    if (receipt?.listenerId !== chainListener(body.sourceId, body.targetId, body.mode)
        || receipt.protocol !== (body.tunnelTransport === 'kcp' ? 'udp' : 'tcp') || receipt.tunnelPort !== body.tunnelPort
        || !['free', 'occupied'].includes(receipt.state)
        || (receipt.suggestedPort !== null && (receipt.state !== 'occupied' || !body.candidates.includes(receipt.suggestedPort)))) return null;
    return receipt;
}

function connectionControls(port, keepPort) {
    const mode = select('mode', ['reverse', 'forward'].map(value => [value, stock(value)]));
    const protocol = select('tunnelProtocol', [['vless', 'VLESS'], ['vmess', 'VMess']]);
    const transport = select('tunnelTransport', TRANSPORTS);
    const security = select('tunnelSecurity', [['reality', 'REALITY'], ['tls', 'TLS'], ['none', stock('securityNone')]]);
    const tls = input('tlsServerName', 'text', { maxlength: 253, autocomplete: 'off', spellcheck: 'false' });
    const tlsField = field(stock('tlsServerName'), tls);
    const realityHint = h('p.hint', { 'data-chain-reality-hint': '' }, text('realityDefaults'));
    const manualInput = (name, type = 'text') => input(name, type, { autocomplete: 'off', spellcheck: 'false' });
    const fingerprints = ['chrome', 'firefox', 'safari', 'ios', 'android', 'edge', '360', 'qq', 'random', 'randomized'];
    const reality = {
        realitySni: manualInput('realitySni'), realityDest: manualInput('realityDest'),
        realityFingerprint: select('realityFingerprint', [['', text('realityDefault')], ...fingerprints.map(value => [value, value])]),
        realityPrivateKey: manualInput('realityPrivateKey', 'password'), realityPublicKey: manualInput('realityPublicKey'),
    };
    const realityFields = h('fieldset', null, h('legend', null, text('realityManual')),
        Object.entries(reality).map(([key, control]) => field(text(key), control)));
    const family = select('ipVersion', [['4', 'IPv4'], ['6', 'IPv6']]);
    const priority = number('priority', DEFAULT_PRIORITY);
    const dual = h('input', { type: 'checkbox', name: 'dualStack' });
    const delay = number('returnDelaySec', 10, 3, 300);
    const delayField = field(t('pathGroup.delay'), delay);
    const headers = [stock('kcpHeaderNone'), stock('kcpHeaderWechat'), 'DTLS 1.2', 'SRTP', 'WireGuard'];
    const header = select('kcpHeader', KCP_HEADERS.map((value, i) => [value, headers[i]]));
    const kcp = Object.fromEntries(Object.entries(KCP_NUMBERS).map(([name, [min, max, value]]) => [name, number(name, value, min, max)]));
    const kcpFields = h('fieldset', null, h('legend', null, 'mKCP (UDP)'), field(stock('kcpHeader'), header),
        Object.entries(kcp).map(([name, control]) => field(stock(name), control)));
    const settings = h('details.nm-adv', null, h('summary', null, text('settings')),
        field(stock('port'), port), keepPort, field(stock('how'), mode), field(stock('protocol'), protocol), field(stock('transport'), transport),
        field(stock('security'), security), tlsField, field(t('ipVersion'), family),
        h('label', null, dual, ' ', t('pathGroup.mode')), delayField, field(text('priority'), priority), kcpFields, realityFields);
    function sync() {
        // Match Add Link's fallbacks without changing settings in other hops.
        security.options[0].disabled = !allowsReality(transport.value);
        if (security.options[0].disabled && security.value === 'reality') security.value = 'none';
        protocol.options[1].disabled = !allowsVmess(mode.value, security.value);
        if (protocol.options[1].disabled && protocol.value === 'vmess') protocol.value = 'vless';
        tlsField.hidden = tls.disabled = security.value !== 'tls';
        realityHint.hidden = realityFields.hidden = realityFields.disabled = security.value !== 'reality';
        family.disabled = dual.checked;
        delayField.hidden = delay.disabled = !dual.checked;
        kcpFields.hidden = kcpFields.disabled = transport.value !== 'kcp';
    }
    sync();
    return { settings, sync, mode, transport, realityHint,
        family: () => ({ ipVersion: Number(family.value), dualStack: dual.checked }),
        readReality: () => security.value === 'reality'
            ? Object.fromEntries(Object.entries(reality).map(([key, control]) => [key, control.value])) : {},
        collect: () => ({ mode: mode.value, tunnelProtocol: protocol.value,
        tunnelTransport: transport.value, tunnelSecurity: security.value, tlsServerName: tls.value, ipVersion: Number(family.value),
        priority: priority.valueAsNumber, dualStack: dual.checked, returnDelaySec: delay.valueAsNumber, kcpHeader: header.value,
        ...Object.fromEntries(Object.entries(kcp).map(([name, control]) => [name, control.valueAsNumber])) }) };
}

export function openChainBuilder({ root, store, actions, reserveEnabled, opener }) {
    const portCheckToken = window._networkCsrfToken;
    const nodes = [...store.index.nodes.values()].filter(node => node.type === 'xray' && node.active !== false && isObjectId(node.id))
        .sort((a, b) => nodeTitle(a).localeCompare(nodeTitle(b)) || a.id.localeCompare(b.id));
    const names = new Map(nodes.map(node => [node.id, nodeTitle(node) || node.id]));
    const byRole = role => nodes.filter(node => node.cascadeRole === role).map(({ id }) => [id, names.get(id)]);
    const portal = select('portalId', [['', text('choosePortal')], ...byRole('portal')]);
    const relays = [], gateways = [];
    const byPair = new Map(), geo = new Map();
    let hops = [];
    const relayChoices = byRole('relay'), gatewayChoices = byRole('bridge');
    const reserve = select('reserveRelayId', []);
    const reserveNote = h('p.hint', { id: 'nm-chain-reserve-hint' });
    reserve.setAttribute('aria-describedby', reserveNote.id);
    const clearReserve = button(text('clearReserve'), { 'data-chain-clear-reserve': '' });
    let reserveRelayId = '', reserveGatewayCount = 0;
    let pending = false, consumed = false;
    const rows = h('div', { 'data-chain-rows': '' });
    const alert = h('p.nm-alert.warn', { role: 'status', hidden: true });
    const close = button(t('map.close'));
    const submit = button(text('submit'), { type: 'submit', class: 'primary' });
    const followup = button(text('reserveContinue'), { hidden: true });
    const fields = h('fieldset.nm-chain-fields');
    const form = h('form', { novalidate: true }, h('div.nm-chain-scroll', null,
        h('p', null, text('intro')), fields), h('div.nm-chain-foot', null, alert, submit, followup, close));
    const dialog = h('dialog.nm-chain-builder', { 'aria-labelledby': 'nm-chain-builder-title' },
        h('h2', { id: 'nm-chain-builder-title' }, text('title')), form);

    const setStatus = (message = '') => { alert.textContent = message; alert.hidden = !message; };
    const linkRows = () => hops.map(hop => hop.collect());
    const eligibleReserve = () => reserveEnabled && canReserve(relays, gateways, linkRows());
    const reserveChoices = () => relayChoices.filter(([id]) => !relays.includes(id));
    const reserveModeChanged = () => reserveRelayId && reserveGatewayCount !== gateways.length;
    const reserveError = () => reserveModeChanged() ? 'reserveModeChanged'
        : gateways.length > 1 ? 'forkReserveUnsupported' : 'reserveUnsupported';
    const current = () => dialog.open;
    const ready = () => portal.value && gateways.length;

    function ordered(title, role, list, choices) {
        const picker = select(role, []);
        const add = button(text('add'), { 'aria-label': text('addRole', { role: title }) });
        const orderedList = h('ol.nm-chain-order');
        function sync() {
            const available = choices.filter(([id]) => !list.includes(id) && id !== reserveRelayId);
            picker.replaceChildren(option('', text('chooseNode')), ...available.map(([id, name]) => option(id, name)));
            picker.disabled = !available.length;
            add.disabled = !picker.value;
            orderedList.replaceChildren(...list.map((id, i) => {
                const name = names.get(id);
                const changeOrder = delta => {
                    const index = list.indexOf(id);
                    if (index + delta < 0 || index + delta >= list.length) return;
                    [list[index], list[index + delta]] = [list[index + delta], list[index]];
                    updateTopology();
                    orderedList.children[index + delta]?.querySelector('button:not([disabled])')?.focus();
                };
                return h('li', null, h('span', null, name, role === 'gateways' && i === 0 ? ` — ${text('defaultExit')}` : ''),
                    h('div.nm-chain-row-actions', null,
                        button('↑', { disabled: i === 0, 'aria-label': text('up', { name }), on: { click: () => changeOrder(-1) } }),
                        button('↓', { disabled: i === list.length - 1, 'aria-label': text('down', { name }), on: { click: () => changeOrder(1) } }),
                        button(text('remove'), { 'aria-label': text('removeNode', { name }), on: { click: () => {
                            list.splice(list.indexOf(id), 1);
                            if (role === 'gateways') geo.delete(id);
                            updateTopology(); picker.focus();
                        } } })));
            }));
        }
        picker.addEventListener('change', () => { add.disabled = !picker.value; });
        add.addEventListener('click', () => {
            if (!picker.value) return;
            list.push(picker.value);
            updateTopology(); picker.focus();
        });
        return { sync, node: h('section', null, h('div.nm-chain-row-actions', null, field(title, picker), add), orderedList) };
    }
    const relayControl = ordered(text('relays'), 'relays', relays, relayChoices);
    const gatewayControl = ordered(text('gateways'), 'gateways', gateways, gatewayChoices);
    fields.append(field(text('portal'), portal), relayControl.node, gatewayControl.node, rows,
        h('section', null, field(text('reserve'), reserve), reserveNote, clearReserve));

    function clearIssues() {
        setStatus();
        for (const hop of hops) hop.showIssues([]);
    }
    function syncReserve() {
        const eligible = eligibleReserve();
        const choices = reserveChoices();
        reserve.replaceChildren(option('', text('noReserve')), ...choices.map(([id, name]) => option(id, name)));
        reserve.value = reserveRelayId;
        reserve.disabled = !eligible || !choices.length || Boolean(reserveModeChanged());
        clearReserve.hidden = !reserveRelayId;
        reserveNote.textContent = text(!reserveEnabled ? 'reserveOff' : !eligible || reserveModeChanged() ? reserveError()
            : !choices.length ? 'reserveUnavailable' : gateways.length === 2 ? 'forkReserveHint' : 'reserveHint');
    }
    function createHop(a, b) {
        const port = number('tunnelPort', '', 1, 65535);
        const keepPort = button(text('keepPort'));
        const connection = connectionControls(port, keepPort);
        const legend = h('legend');
        const portSummary = h('p', { 'data-chain-port-summary': '' });
        const listenerHint = h('p.hint', { 'data-chain-listener': '' });
        const portHint = h('p.hint', { 'data-chain-port-hint': '' });
        const liveHint = h('p.hint', { 'data-chain-port-live': '', role: 'status', hidden: true });
        const checkPort = button(text('portCheckAction'), { 'data-chain-port-check': '' });
        const usePort = button('', { 'data-chain-port-use': '', hidden: true });
        const familyHint = h('p.hint', { 'data-chain-family-hint': '' });
        const checkIpv6 = button(text('ipv6CheckAction'), { 'data-chain-ipv6-check': '', hidden: true });
        const ipv6Hint = h('p.hint', { 'data-chain-ipv6-live': '', role: 'status', hidden: true });
        const geoFields = h('div');
        const warning = h('p.nm-alert.warn', { hidden: true });
        const node = h('fieldset.nm-chain-hop', null, legend, portSummary, listenerHint, portHint,
            h('div.nm-chain-row-actions', null, checkPort, usePort), liveHint, familyHint, checkIpv6, ipv6Hint,
            connection.realityHint, connection.settings, geoFields, warning);
        const listener = () => chainListener(a, b, connection.mode.value);
        const portState = () => ({ listener: listener(), transport: connection.transport.value, pinned, port: port.valueAsNumber });
        let ticket, offer, localHint;
        let ipv6Attempt;
        function showIpv6(key) {
            ipv6Hint.hidden = !key;
            ipv6Hint.textContent = key ? text(key) : '';
        }
        function resetIpv6Check() {
            if (ipv6Attempt) {
                clearTimeout(ipv6Attempt.timer);
                ipv6Attempt.controller.abort();
                ipv6Attempt = undefined;
            }
            checkIpv6.disabled = false;
            showIpv6();
        }
        checkIpv6.addEventListener('click', async () => {
            if (checkIpv6.hidden || ipv6Attempt || !current() || pending || consumed) return;
            const selection = { sourceId: a, targetId: b, mode: connection.mode.value };
            const attempt = { controller: new AbortController() };
            ipv6Attempt = attempt;
            checkIpv6.disabled = true;
            showIpv6('ipv6CheckPending');
            const finish = receipt => {
                if (ipv6Attempt !== attempt) return;
                resetIpv6Check();
                if (!current() || pending || consumed || checkIpv6.hidden || !hops.some(hop => hop.node === node)
                    || selection.mode !== connection.mode.value) return;
                const reachable = window._networkCsrfToken === portCheckToken && receipt?.state === 'address-reachable'
                    && receipt.sourceId === a && receipt.targetId === b && receipt.mode === selection.mode;
                showIpv6(reachable ? 'ipv6CheckReachable' : 'ipv6CheckUnknown');
            };
            attempt.timer = setTimeout(() => finish(null), IPV6_CHECK_TIMEOUT_MS);
            let receipt;
            try { receipt = await fetchObservation('/api/cascade/rebuild/chain-ipv6/check', selection, portCheckToken, attempt.controller.signal); }
            catch { /* No retries. */ }
            finish(receipt);
        });
        function showLive(key, values) {
            liveHint.hidden = !key;
            liveHint.textContent = key ? text(key, values) : '';
            portHint.hidden = Boolean(key) && localHint === 'portHintLocal';
        }
        function resetPortCheck() {
            if (ticket) {
                clearTimeout(ticket.timer);
                ticket.controller.abort();
                ticket = undefined;
            }
            offer = undefined;
            usePort.hidden = true;
            checkPort.disabled = !inRange(port.valueAsNumber, 1, 65535);
            showLive();
        }
        function sameSelection(input) {
            return current() && !pending && !consumed && hops.some(hop => hop.node === node) &&
                input.tunnelPort === port.valueAsNumber && input.mode === connection.mode.value &&
                input.tunnelTransport === connection.transport.value;
        }
        function candidatePorts() {
            // Reuse the stock panel reservations, including the current values
            // of other rows in this unsaved draft. These are not live evidence.
            const fixed = hops.map(hop => ({ ...hop.portState(), pinned: true }));
            const candidates = Array(PORT_CHECK_CANDIDATES).fill({ ...portState(), pinned: false });
            return suggestChainPorts(store.index, [...fixed, ...candidates]).slice(fixed.length)
                .map(choice => choice.port).filter(value => value != null);
        }
        checkPort.addEventListener('click', async () => {
            if (checkPort.disabled || ticket || !current() || pending || consumed) return;
            resetPortCheck();
            const input = { sourceId: a, targetId: b, mode: connection.mode.value, tunnelTransport: connection.transport.value,
                tunnelPort: port.valueAsNumber, candidates: candidatePorts() };
            const attempt = { controller: new AbortController() };
            ticket = attempt;
            checkPort.disabled = true;
            showLive('portCheckPending');
            const finish = receipt => {
                if (ticket !== attempt) return;
                resetPortCheck();
                if (!sameSelection(input)) return;
                if (!receipt || window._networkCsrfToken !== portCheckToken) { showLive('portCheckUnknown'); return; }
                showLive(receipt.state === 'free' ? 'portCheckFree' : 'portCheckOccupied', { port: input.tunnelPort });
                if (receipt.suggestedPort !== null && candidatePorts().includes(receipt.suggestedPort)) {
                    offer = { input, port: receipt.suggestedPort };
                    usePort.textContent = text('portCheckUse', { port: offer.port });
                    usePort.hidden = false;
                }
            };
            attempt.timer = setTimeout(() => finish(null), PORT_CHECK_TIMEOUT_MS);
            let receipt;
            try { receipt = await fetchPortCheck(input, portCheckToken, attempt.controller.signal); }
            catch { /* Unavailable, not free. Do not retry. */ }
            finish(receipt);
        });
        usePort.addEventListener('click', () => {
            if (!offer || !sameSelection(offer.input) || window._networkCsrfToken !== portCheckToken || !candidatePorts().includes(offer.port)) {
                resetPortCheck(); return;
            }
            const chosen = offer.port;
            port.value = String(chosen);
            editPort();
            showLive('portCheckFree', { port: chosen });
        });
        function updateFamilyHint() {
            const cards = store.index.nodes, card = cards.get(listener());
            const kcp = connection.transport.value === 'kcp';
            const families = [];
            if (card?.hasIpv4 === true) families.push('IPv4');
            if (!kcp && card?.hasIpv6 === true) families.push('IPv6');
            if (!kcp && !reserveRelayId && [a, b].every(id => cards.get(id)?.hasIpv4 === true && cards.get(id)?.hasIpv6 === true)) {
                families.push(text('familyDual'));
            }
            const { dualStack, ipVersion } = connection.family();
            checkIpv6.hidden = kcp || (!dualStack && ipVersion !== 6);
            const selected = dualStack ? text('familyDual') : `IPv${ipVersion}`;
            familyHint.textContent = [text('familySelected', { family: selected }),
                families.length ? text('familyHint', { families: families.join(', ') }) : text('familyHintNone')].join(' ');
        }
        let pinned = false;
        const pin = () => { pinned = true; };
        const editPort = () => { pin(); syncPorts(); clearIssues(); };
        port.addEventListener('input', editPort);
        keepPort.addEventListener('click', editPort);
        const invalidateIpv6 = event => {
            if (['mode', 'ipVersion', 'dualStack', 'tunnelTransport'].includes(event.target.name)) resetIpv6Check();
        };
        connection.settings.addEventListener('change', event => {
            invalidateIpv6(event);
            connection.sync();
            syncPorts();
            syncReserve(); clearIssues();
        });
        connection.settings.addEventListener('input', event => { invalidateIpv6(event); clearIssues(); resetPortChecks(); });
        function arrange(index) {
            const extra = index > relays.length;
            const data = gateways.includes(b) && geo.get(b);
            const isDefault = index === relays.length;
            legend.textContent = `${names.get(a)} → ${names.get(b)}`
                + (isDefault ? ` · ${text('defaultExit')}` : extra ? ` · ${text('geoExit')}` : '');
            geoFields.replaceChildren();
            if (extra || isDefault && data && (data.domains || data.geoip)) {
                const values = data || { domains: '', geoip: '' };
                const controls = Object.entries(values).map(([key, value]) => {
                    const control = input(key, 'text', { value, autocomplete: 'off' });
                    control.addEventListener('input', () => {
                        values[key] = control.value;
                        geo.set(b, values);
                        syncReserve(); clearIssues();
                    });
                    return field(text(key), control);
                });
                if (!extra) geoFields.append(h('p.hint', null, text('clearDefaultGeo')));
                geoFields.append(...controls);
            }
        }
        return { node, arrange, pin, readReality: connection.readReality, portState, resetPortCheck, resetIpv6Check,
            showPort(proposal) {
                if (!pinned) port.value = proposal.port == null ? '' : String(proposal.port);
                const valid = inRange(port.valueAsNumber, 1, 65535);
                keepPort.disabled = pinned || !valid;
                portSummary.textContent = valid ? text(pinned ? 'chosenPort' : 'proposedPort', { port: port.value }) : '';
                listenerHint.textContent = `${t('map.listensOn', { name: names.get(listener()) })} · ${TRANSPORTS.find(([key]) => key === connection.transport.value)?.[1]}`;
                localHint = proposal.conflict ? 'portHintConflict'
                    : !valid ? pinned ? 'portHintEnter' : 'portHintExhausted' : 'portHintLocal';
                portHint.textContent = text(localHint);
                updateFamilyHint();
            },
            collect: () => ({ ...connection.collect(), ...geo.get(b), tunnelPort: port.valueAsNumber }),
            showIssues(keys) {
                warning.textContent = keys.map(key => text(key)).join(' ');
                warning.hidden = !keys.length;
                if (keys.some(key => ['badSettings', 'badTlsName', 'badKcp', 'kcpOnlyV4', 'ipv6Required', 'realityKeyPair'].includes(key))) {
                    connection.settings.open = true;
                }
            } };
    }
    function resetPortChecks() { hops.forEach(hop => hop.resetPortCheck()); }
    function resetIpv6Checks() { hops.forEach(hop => hop.resetIpv6Check()); }
    function syncPorts() {
        const proposals = suggestChainPorts(store.index, hops.map(hop => hop.portState()));
        hops.forEach((hop, i) => hop.showPort(proposals[i]));
        resetPortChecks();
    }
    function syncRows() {
        resetIpv6Checks();
        resetPortChecks();
        const pairs = ready() ? chainPairs(portal.value, relays, gateways) : [];
        hops = pairs.map(([a, b], index) => {
            const key = `${a}:${b}`;
            if (!byPair.has(key)) byPair.set(key, createHop(a, b));
            const hop = byPair.get(key);
            hop.arrange(index);
            return hop;
        });
        rows.replaceChildren(...hops.map(hop => hop.node));
        syncPorts();
    }
    function updateTopology() {
        relayControl.sync(); gatewayControl.sync(); syncRows(); syncReserve();
        submit.disabled = !ready();
        clearIssues();
    }
    portal.addEventListener('change', updateTopology);
    reserve.addEventListener('change', () => {
        if (reserve.disabled) return;
        reserveRelayId = reserve.value;
        reserveGatewayCount = gateways.length;
        updateTopology();
    });
    clearReserve.addEventListener('click', () => { reserveRelayId = ''; updateTopology(); reserve.focus(); });
    close.addEventListener('click', () => { if (!pending && current()) dialog.close(); });
    dialog.addEventListener('cancel', event => { if (pending) event.preventDefault(); });
    dialog.addEventListener('close', () => { resetPortChecks(); resetIpv6Checks(); dialog.remove(); if (opener.isConnected) opener.focus(); }, { once: true });
    form.addEventListener('submit', async event => {
        event.preventDefault();
        if (!current() || pending || consumed) return;
        let body;
        try {
            if (reserveRelayId && (reserveModeChanged() || !eligibleReserve() || !reserveChoices().some(([id]) => id === reserveRelayId))) {
                setStatus(text(reserveError())); return;
            }
            const batchId = newBatchId();
            if (!batchId) { setStatus(text('notSaved')); return; }
            body = buildChainDraft({ batchId, portalId: portal.value, relayIds: [...relays], gatewayIds: [...gateways], reserveRelayId,
                rows: hops.map(hop => ({ ...hop.collect(), ...hop.readReality() })), index: store.index });
        } catch (err) {
            const issues = err.issues ?? [];
            hops.forEach((hop, i) => hop.showIssues(issues.filter(issue => issue.index === i).map(issue => issue.key)));
            setStatus(text(issues.length > 1 ? 'checkLinks' : err.key || 'badSettings')); return;
        }
        // Save used the displayed values. Even a known refusal must not
        // silently replace them on a later change to this ordered pair.
        hops.forEach(hop => hop.pin());
        resetIpv6Checks();
        syncPorts();
        pending = fields.disabled = submit.disabled = close.disabled = true;
        setStatus(text('working'));
        let result;
        try { result = await actions.createChainAndDeploy(body); }
        catch (_) { result = { status: 'saveUnknown' }; }
        pending = close.disabled = false;
        consumed = !['busy', 'notSaved', 'inputRefused'].includes(result.status);
        fields.disabled = submit.disabled = consumed;
        setStatus([text(result.reason || result.status, { id: result.batchId || body.batchId }), result.detail,
            result.openReserve && text('reserveSelected', { name: names.get(reserveRelayId) })].filter(Boolean).join(' '));
        if (consumed) submit.hidden = true;
        if (result.openReserve) {
            followup.hidden = false;
            followup.onclick = async () => {
                if (!current() || followup.disabled) return;
                followup.disabled = true;
                try {
                    const opened = await result.openReserve(followup, text('reserveIneligible', { name: names.get(reserveRelayId) }));
                    if (!opened) {
                        setStatus(`${text('applied')} ${text('reserveIneligible', { name: names.get(reserveRelayId) })}`);
                    }
                } catch (_) { setStatus(text('reserveIneligible', { name: names.get(reserveRelayId) })); }
                finally { followup.disabled = false; }
            };
        }
    });
    root.append(dialog);
    updateTopology();
    dialog.showModal();
}
