'use strict';

// The drawer formats local time; pin only this test process to UTC.
process.env.TZ = 'UTC';

const test = require('node:test');
const assert = require('node:assert/strict');
const state = require('../public/js/network-link-state');
const now = Date.parse('2026-12-04T15:04:30Z');
const at = new Date(now - 10_000).toISOString();
const forward = { status: 'online', mode: 'forward', lastHealthCheck: at, latencyMs: 23, tunnelTransport: 'tcp', tunnelPort: 443 };
const reverse = { ...forward, mode: 'reverse', observationExpiresAt: now + 80_000 };
const endpoints = [{ label: 'P', ip: '192.0.2.1' }, { label: 'B', ip: '2001:db8::2' }];
const ru = require('../src/locales/ru.json').network.linkState;
const describe = (link, options) => state.describe(link, ru, ...endpoints, { now, ...options });

test('drawer prioritizes lifecycle and application errors, and does not leak diagnostics', () => {
    const problem = { ...forward, status: 'error', hasUnappliedChanges: true, lastError: '<private credential>' };
    assert.equal(describe({ ...problem, applicationState: 'deleting' }).text, 'Удаляется');
    assert.equal(describe({ ...problem, applicationState: 'applying' }).text, 'Применяется');
    assert.equal(describe(problem, { sshNode: { label: 'B' } }).text, 'Ошибка применения: не удалось подтвердить применение конфигурации');
    assert.equal(describe(forward, { sshNode: { label: 'B' } }).text, 'Сервер B недоступен для панели');
    assert.equal(describe({ ...forward, status: 'pending', rebuildApplied: false, hasUnappliedChanges: true }).text, 'Черновик — связь не применена');
    assert.equal(describe({ ...forward, status: 'pending', hasUnappliedChanges: true }).text, 'Есть неприменённые изменения');
});

test('tunnel failures name the dialer and listener, not SSH', () => {
    const down = { ...forward, status: 'offline', lastError: 'Bridge unreachable on tunnel port' };
    assert.deepEqual(describe(down), { text: 'P не подключается к шлюзу B', hint: 'Проверьте исходящий доступ с P к [2001:db8::2]:443.', until: null });
    const cut = { ...reverse, status: 'deployed', observationExpiresAt: undefined, lastObservationAt: at, disconnectExpiresAt: now + 80_000 };
    assert.deepEqual(describe(cut), { text: 'Шлюз B не подключается к P', hint: 'Проверьте исходящий доступ с B к 192.0.2.1:443.', until: now + 80_000 });
    assert.match(describe(cut, { now: now + 80_000 }).text, /Нет свежих данных.*15:04/);
    assert.match(describe({ ...cut, disconnectExpiresAt: undefined }).text, /Нет свежих данных/);
});

test('forward uses projected online/offline and RTT without a timestamp gate (v1.6.50)', () => {
    for (const classic of [false, true]) {
        for (const lastHealthCheck of [undefined, null, now + 1, now - 120_000, now - 86_400_000]) {
            const link = { ...forward, lastHealthCheck, observationExpiresAt: now - 1, disconnectExpiresAt: now - 1 };
            assert.equal(state.runtimeDeadline(link, now, classic), null);
            assert.equal(state.latency(link, now, classic), 23);
            assert.match(describe(link, { classic }).text, /^✅ Работает · 23 мс(?: · проверено \d{2}:\d{2})?$/);
            const down = { ...link, status: 'offline' };
            assert.equal(state.latency(down, now, classic), null);
            assert.equal(describe(down, { classic }).text, 'P не подключается к шлюзу B');
        }
    }
});

test('only valid numeric RTT renders, with zero a valid sample and no fallback to old ping', () => {
    assert.equal(state.latency(forward, now), 23);
    assert.equal(state.latency(reverse, now), 23);
    assert.match(describe(forward).text, /✅ Работает · 23 мс · проверено 15:04/);
    for (const value of [undefined, null, '23', NaN, Infinity, -1]) {
        const link = { ...forward, latencyMs: value };
        assert.equal(state.latency(link, now), null);
        assert.match(describe(link).text, /^✅ Работает · проверено 15:04$/);
    }
    assert.equal(state.latency({ ...forward, latencyMs: 0 }, now), 0);
    for (const changes of [{ status: 'deployed' }, { hasUnappliedChanges: true }, { applicationState: 'applying' }, { tunnelTransport: 'kcp' }]) {
        assert.equal(state.latency({ ...forward, ...changes }, now), null);
    }
    assert.equal(state.latency(reverse, reverse.observationExpiresAt), null);
    assert.match(describe(reverse, { now: reverse.observationExpiresAt }).text, /Нет свежих данных.*15:04/);
    assert.equal(describe({ ...forward, status: 'deployed', tunnelTransport: 'kcp', tunnelVerification: 'mkcp_runtime_unsupported' }).text,
        'mKCP применена, автоматическая проверка недоступна');
});

test('Apply pause keeps its exact lease, without changing reverse evidence or classic display', () => {
    const applying = { ...reverse, applicationState: 'applying', observationExpiresAt: now - 1,
        healthPause: { status: 'online', checkedAt: now - 100_000, latencyMs: 12, until: now + 75_000 } };
    const { until } = applying.healthPause;
    assert.equal(state.runtimeDeadline(applying, now), null);
    assert.equal(state.latency(applying, now), null);
    assert.match(describe(applying, { now: until - 1 }).text, /^Применяется · ✅ Работает · 12 мс/);
    assert.equal(describe(applying, { now: until - 1 }).until, until);
    assert.equal(describe(applying, { now: until }).text, 'Применяется');
    assert.equal(describe(applying, { now: now - 1 }).text, 'Применяется');
    assert.equal(describe(applying, { classic: true }).text, 'Применяется');
    assert.equal(describe({ ...applying, applicationState: 'deleting' }).text, 'Удаляется');
    assert.equal(state.runtimeDeadline(reverse, now, true), now + 110_000);
});

test('SSH drawer only accepts the 1.6.49 classified preview response', () => {
    const nodeId = 'b'.repeat(24);
    assert.equal(state.sshRefusalNode(409, { code: 'REBUILD_COMPONENT_SSH_UNAVAILABLE', nodeId }), nodeId);
    assert.equal(state.sshRefusalNode(409, { code: 'REBUILD_XRAY_VERSION_UNKNOWN', sshFailure: { nodeId } }), nodeId);
    for (const code of ['REBUILD_TRANSPORT_UNREACHABLE', 'REBUILD_L2TP_SSH_CONNECT_FAILED', 'ETIMEDOUT', 'INVALID_KCP_LINK_SETTINGS']) {
        assert.equal(state.sshRefusalNode(409, { code, nodeId }), undefined);
    }
    assert.equal(state.sshRefusalNode(500, { code: 'REBUILD_COMPONENT_SSH_UNAVAILABLE', nodeId }), undefined);
});

test('all locales have the same keys and placeholders and interpolate real status values', () => {
    const placeholders = value => (value.match(/\{\w+\}/g) || []).sort();
    for (const locale of ['en', 'ru', 'zh-CN']) {
        const labels = require(`../src/locales/${locale}.json`).network.linkState;
        assert.deepEqual(Object.keys(labels).sort(), Object.keys(ru).sort());
        for (const key of Object.keys(ru)) assert.deepEqual(placeholders(labels[key]), placeholders(ru[key]), `${locale}.${key}`);
        const value = state.describe(forward, labels, ...endpoints, { now }).text;
        assert.match(value, /23/);
        assert.match(value, /15:04/);
        assert.doesNotMatch(value, /\{\w+\}/);
    }
});
