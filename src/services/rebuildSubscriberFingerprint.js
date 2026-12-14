'use strict';

const {isDeepStrictEqual: equal} = require('node:util');
const {isRestrictedVersion} = require('./rebuildRealityFingerprint');
const {appliedExtraRows} = require('./rebuildExtraInboundPublication');

const draftField = 'rebuildSubscriberFingerprintDraft';
const publishedField = 'rebuildSubscriberFingerprintPublished';
const defaultPool = Object.freeze(['chrome', 'firefox', 'safari']);
const fingerprints = [...defaultPool, 'ios', 'android', 'edge', '360', 'qq', 'random', 'randomized'];
const fields = ['fingerprint', 'fingerprintPool'];
const mainTag = xray => xray?.inboundTag || 'vless-in';
const extras = xray => Array.isArray(xray?.extraInbounds) ? xray.extraInbounds : [];
const isPortal = card => card?.type === 'xray' && card.cascadeRole === 'portal' && !card.useCustomConfig;
const isReality = inbound => (inbound?.security ?? 'reality') === 'reality';
const versionOf = value => typeof value === 'string' && /^\d{1,4}\.\d{1,4}\.\d{1,4}(?![\s\S])/.test(value) ? value : null;
const fingerprintValues = inbound => Array.isArray(inbound?.fingerprintPool) && inbound.fingerprintPool.length
    ? inbound.fingerprintPool : [inbound?.fingerprint || 'chrome'];
const knownChoice = values => values.length > 0 && values.every(value => fingerprints.includes(value));
const fingerprintAllowed = (values, version) => knownChoice(values) && (versionOf(version) && !isRestrictedVersion(version)
    || values.every(value => defaultPool.includes(value)));
const presentation = inbound => Array.isArray(inbound?.fingerprintPool) && inbound.fingerprintPool.length
    ? [...new Set(inbound.fingerprintPool)].sort() : fingerprintValues(inbound)[0];
const reportValue = inbound => {
    const value = presentation(inbound);
    const safe = entry => fingerprints.includes(entry) ? entry : 'unknown';
    return Array.isArray(value) ? [...new Set(value.map(safe))] : safe(value);
};
const sameChoice = (left, right) => equal(presentation(left), presentation(right));
const invalid = () => Object.assign(new Error('Invalid subscriber fingerprint'), {code: 'SUBSCRIBER_FINGERPRINT_INVALID'});
const copyChoice = (target, source) => {
    for (const field of fields) {
        if (source?.[field] === undefined) delete target[field];
        else target[field] = source[field];
    }
};
const submitted = patch => fields.some(field => Object.hasOwn(patch ?? {}, field));
const sameExtra = (left, right) => left.id === right.id || (left.inboundTag && left.inboundTag === right.inboundTag) || left.port === right.port;
const draftFor = (drafts, id, tag) => Array.isArray(drafts) ? drafts.find(row => row?.id === id && row.tag === tag)?.choice : undefined;

function normalizeChoice(candidate) {
    if ((candidate.fingerprintPool !== undefined && !Array.isArray(candidate.fingerprintPool)) ||
        !knownChoice(fingerprintValues(candidate))) throw invalid();
    const pool = candidate.fingerprintPool;
    return Array.isArray(pool) && pool.length
        ? {fingerprint: 'chrome', fingerprintPool: [...new Set(pool)]}
        : {fingerprint: candidate.fingerprint || 'chrome', fingerprintPool: []};
}

// Apply creation defaults and retain the old publication when editing a card.
// `patch` contains only explicitly supplied choices for existing inbounds.
function stageSubscriberFingerprints({previous, profile, next, patch, version}) {
    const oldPortal = isPortal(previous), nextPortal = isPortal(profile);
    const prior = previous?.[draftField];
    if (!oldPortal && !nextPortal && !prior) return undefined;
    const applied = oldPortal ? appliedExtraRows(previous) : [];
    const drafts = [];
    function stage(target, input, old, published, id, tag, previousTag) {
        const sameOwner = previous?.ip === profile.ip && oldPortal && nextPortal;
        const existing = old || published;
        const pending = sameOwner && draftFor(prior, id, previousTag);
        if (!nextPortal || !isReality(target)) {
            if (oldPortal && existing && isReality(published ?? old)) copyChoice(target, old ?? published);
            return;
        }
        if (!existing) {
            if (!submitted(input)) {
                target.fingerprintPool = [...defaultPool];
                return;
            }
            const choice = normalizeChoice({...input, fingerprint: input.fingerprint || 'random'});
            if (fingerprintAllowed(fingerprintValues(choice), version)) copyChoice(target, choice);
            else {
                target.fingerprintPool = [...defaultPool];
                drafts.push({id, tag, choice});
            }
            return;
        }
        const baseline = published ?? old;
        // Always preserve the exact old fields, including missing legacy pools.
        copyChoice(target, old ?? baseline);
        let choice = pending;
        if (submitted(input)) {
            const candidate = {...(pending || baseline), ...input};
            choice = sameChoice(baseline, candidate) ? undefined : normalizeChoice(candidate);
        }
        if (choice) drafts.push({id, tag, choice});
    }
    stage(next, patch, previous?.xray, undefined, null, mainTag(next), mainTag(previous?.xray));
    for (const inbound of extras(next)) {
        const old = extras(previous?.xray).find(row => sameExtra(row, inbound));
        const tag = inbound.inboundTag;
        const published = applied.find(row => row.tag === (old?.inboundTag ?? tag) || row.client.port === inbound.port)?.client;
        const input = extras(patch).find(row => row.id === inbound.id);
        stage(inbound, input, old, published, inbound.id, tag, old?.inboundTag ?? tag);
    }
    if (drafts.length) return drafts;
    return prior === undefined ? undefined : null;
}

function subscriberFingerprintFormView(card) {
    if (!isPortal(card)) return;
    const rows = appliedExtraRows(card);
    const drafts = card[draftField];
    const view = (inbound, id, tag, published) => {
        if (!isReality(inbound)) return;
        const draft = draftFor(drafts, id, tag);
        const choice = draft || published || inbound;
        return { ...Object.fromEntries(fields.map(field => [field, choice?.[field]])), pending: !!draft,
            warnsRandom: fingerprintValues(choice).includes('random') ||
                !!draft && fingerprintValues(published || inbound).includes('random') };
    };
    return {version: versionOf(card.xrayVersion), main: view(card.xray, null, mainTag(card.xray)),
        extras: extras(card.xray).map(row => view(row, row.id, row.inboundTag, rows.find(r => r.tag === row.inboundTag)?.client))};
}

// Select only same-tag observed inbounds. A new extra is published by the
// existing membership writer; its staged alternative gets a later Preview.
function planSubscriberFingerprints(card, observed, candidate, observedVersion) {
    if (!isPortal(card) || card.active !== true) return;
    const version = versionOf(observedVersion) ?? versionOf(card.xrayVersion);
    const rows = appliedExtraRows(card);
    const changes = [], warnings = [], applied = [], edited = [];
    const target = (profile, tag) => {
        const matches = profile?.inbounds?.filter(row => row.tag === tag && row.protocol === 'vless');
        return matches?.length === 1 ? matches[0] : undefined;
    };
    function consider(inbound, id, tag, published) {
        if (!isReality(inbound)) return;
        const before = target(observed, tag), after = target(candidate, tag);
        if (after?.streamSettings?.security !== 'reality') return;
        const draft = draftFor(card[draftField], id, tag);
        const baseline = published ?? inbound;
        if (fingerprintValues(baseline).includes('random') || draft && fingerprintValues(draft).includes('random'))
            warnings.push({tag, port: after.port});
        if (before?.streamSettings?.security !== 'reality') return;
        if (!draft || sameChoice(baseline, draft)) return;
        changes.push({tag, port: after.port, before: reportValue(baseline), after: reportValue(draft)});
        applied.push({id, tag, choice: draft});
        if (published) edited.push(tag);
    }
    consider(card.xray, null, mainTag(card.xray));
    for (const row of extras(card.xray)) consider(row, row.id, row.inboundTag, rows.find(r => r.tag === row.inboundTag)?.client);
    const blocked = applied.some(({choice}) => !fingerprintAllowed(fingerprintValues(choice), version));
    return {version, changes, warnings, applied, edited, blocked};
}

function subscriberFingerprintUpdate(card, plan) {
    const set = {}, unset = {};
    const pending = card[draftField].filter(row => !plan.applied.some(edit => edit.id === row.id && edit.tag === row.tag));
    if (pending.length) set[draftField] = pending;
    else unset[draftField] = '';
    for (const edit of plan.applied.filter(row => row.id === null)) {
        set[publishedField] = true;
        for (const field of fields) set[`xray.${field}`] = edit.choice[field];
    }
    extras(card.xray).forEach((row, index) => {
        const edit = plan.applied.find(change => change.id === row.id && change.tag === row.inboundTag);
        if (!edit) return;
        for (const field of fields) set[`xray.extraInbounds.${index}.${field}`] = edit.choice[field];
    });
    return {$set: set, ...Object.keys(unset).length && {$unset: unset}};
}

module.exports = {draftField, publishedField, isPortal, fingerprintValues, fingerprintAllowed, stageSubscriberFingerprints,
    subscriberFingerprintFormView, planSubscriberFingerprints, subscriberFingerprintUpdate};
