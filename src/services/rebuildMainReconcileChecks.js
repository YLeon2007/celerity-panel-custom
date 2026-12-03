'use strict';

const reconcileReason = 'REBUILD_AGENT_RECONCILE_UNPROVED';
// Closed vocabulary shared by the panel's wire consumer and HTTP projection.
const ids = new Set([
    'unit-changed', 'xray-changed', 'unit-error', 'xray-error', 'journal-timeout', 'journal-error',
    'lines-limit', 'terminal-count', 'deadline', 'denied:0', 'denied:1', 'denied:2', 'denied:3', 'denied:4', 'denied:5',
]);
const projectReconcileCheck = value => ids.has(value) ? value : undefined;

module.exports = { reconcileReason, projectReconcileCheck };