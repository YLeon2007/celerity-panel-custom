'use strict';

const DEFAULT_PRIORITY = 100; // Also the default for legacy lean CascadeLink rows.
const DEFAULT_EXIT_AMBIGUOUS = 'REBUILD_DEFAULT_EXIT_AMBIGUOUS';
const refusals = new WeakMap();

function priorityConflict(priority, links) {
    const linkNames = links.map(link => {
        const name = typeof link.name === 'string' ? link.name.replace(/[\p{Cc}\p{Cf}<>]/gu, '').trim().slice(0, 120) : '';
        return name || String(link._id ?? link.id);
    });
    return { priority, linkNames };
}

function defaultExitError(conflict = {}) {
    const error = Object.assign(new Error(DEFAULT_EXIT_AMBIGUOUS), { code: DEFAULT_EXIT_AMBIGUOUS });
    refusals.set(error, conflict);
    return error;
}

const isDefaultExitRefusal = error => refusals.has(error);

function formatDefaultExitRefusal(error, translate) {
    const conflict = refusals.get(error);
    if (!conflict) return;
    const { priority, linkNames } = conflict;
    const message = priority === undefined ? translate('network.rebuildDefaultExitBlocked')
        : translate('network.rebuildDefaultExitConflict').replace(/\{(priority|links)\}/g,
            (_, key) => key === 'priority' ? priority : linkNames.join(', '));
    return { code: DEFAULT_EXIT_AMBIGUOUS, ...conflict, message };
}

module.exports = { DEFAULT_PRIORITY, priorityConflict, defaultExitError, isDefaultExitRefusal, formatDefaultExitRefusal };