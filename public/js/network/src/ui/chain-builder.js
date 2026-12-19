import { isObjectId } from '../core/api.js';
import { buildChainDraft, canReserve, chainListener, chainPairs, chainSocket, knownChainSockets, newBatchId } from '../core/chain-draft.js';
import { DEFAULT_PORT, DEFAULT_PRIORITY, TRANSPORTS, KCP_HEADERS, KCP_NUMBERS, allowsReality, allowsVmess, inRange } from '../core/edit-fields.js';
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

function connectionControls() {
    const mode = select('mode', ['reverse', 'forward'].map(value => [value, stock(value)]));
    const protocol = select('tunnelProtocol', [['vless', 'VLESS'], ['vmess', 'VMess']]);
    const transport = select('tunnelTransport', TRANSPORTS);
    const security = select('tunnelSecurity', [['reality', 'REALITY'], ['tls', 'TLS'], ['none', stock('securityNone')]]);
    const tls = input('tlsServerName', 'text', { maxlength: 253, autocomplete: 'off', spellcheck: 'false' });
    const tlsField = field(stock('tlsServerName'), tls);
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
        field(stock('how'), mode), field(stock('protocol'), protocol), field(stock('transport'), transport),
        field(stock('security'), security), tlsField, field(t('ipVersion'), family),
        h('label', null, dual, ' ', t('pathGroup.mode')), delayField, field(text('priority'), priority), kcpFields);
    function sync() {
        // Match Add Link's fallbacks without changing settings in other hops.
        security.options[0].disabled = !allowsReality(transport.value);
        if (security.options[0].disabled && security.value === 'reality') security.value = 'none';
        protocol.options[1].disabled = !allowsVmess(mode.value, security.value);
        if (protocol.options[1].disabled && protocol.value === 'vmess') protocol.value = 'vless';
        tlsField.hidden = tls.disabled = security.value !== 'tls';
        family.disabled = dual.checked;
        delayField.hidden = delay.disabled = !dual.checked;
        kcpFields.hidden = kcpFields.disabled = transport.value !== 'kcp';
    }
    sync();
    return { settings, sync, mode, transport, collect: () => ({ mode: mode.value, tunnelProtocol: protocol.value,
        tunnelTransport: transport.value, tunnelSecurity: security.value, tlsServerName: tls.value, ipVersion: Number(family.value),
        priority: priority.valueAsNumber, dualStack: dual.checked, returnDelaySec: delay.valueAsNumber, kcpHeader: header.value,
        ...Object.fromEntries(Object.entries(kcp).map(([name, control]) => [name, control.valueAsNumber])) }) };
}

export function openChainBuilder({ root, store, actions, reserveEnabled, opener }) {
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
        const connection = connectionControls();
        const port = number('tunnelPort', DEFAULT_PORT, 1, 65535);
        const legend = h('legend');
        const listenerHint = h('p.hint');
        const geoFields = h('div');
        const warning = h('p.nm-alert.warn', { hidden: true });
        const node = h('fieldset.nm-chain-hop', null, legend, field(stock('port'), port), listenerHint, connection.settings, geoFields, warning);
        const listener = () => chainListener(a, b, connection.mode.value);
        const socket = value => chainSocket(listener(), connection.transport.value, value);
        let manualPort = false;
        port.addEventListener('input', () => { manualPort = true; syncPorts(); clearIssues(); });
        connection.settings.addEventListener('change', event => {
            connection.sync();
            if (event.target === connection.mode || event.target === connection.transport) syncPorts();
            syncReserve(); clearIssues();
        });
        connection.settings.addEventListener('input', clearIssues);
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
        return { node, port, socket, arrange, get manualPort() { return manualPort; },
            updateHint: () => { listenerHint.textContent = t('map.listensOn', { name: names.get(listener()) }); },
            collect: () => ({ ...connection.collect(), ...geo.get(b), tunnelPort: port.valueAsNumber }),
            showIssues(keys) {
                warning.textContent = keys.map(key => text(key)).join(' ');
                warning.hidden = !keys.length;
                if (keys.some(key => ['badSettings', 'badTlsName', 'badKcp', 'kcpOnlyV4', 'ipv6Required'].includes(key))) {
                    connection.settings.open = true;
                }
            } };
    }
    function syncPorts() {
        const used = knownChainSockets(store.index);
        for (const hop of hops) {
            if (hop.manualPort && inRange(hop.port.valueAsNumber, 1, 65535)) used.add(hop.socket(hop.port.valueAsNumber));
        }
        for (const hop of hops) {
            hop.updateHint();
            if (hop.manualPort) continue;
            let suggested = DEFAULT_PORT;
            while (used.has(hop.socket(suggested)) && suggested < 65535) suggested++;
            hop.port.value = String(suggested);
            used.add(hop.socket(suggested));
        }
    }
    function syncRows() {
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
    dialog.addEventListener('close', () => { dialog.remove(); if (opener.isConnected) opener.focus(); }, { once: true });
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
                rows: linkRows(), index: store.index });
        } catch (err) {
            const issues = err.issues ?? [];
            hops.forEach((hop, i) => hop.showIssues(issues.filter(issue => issue.index === i).map(issue => issue.key)));
            setStatus(text(issues.length > 1 ? 'checkLinks' : err.key || 'badSettings')); return;
        }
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
