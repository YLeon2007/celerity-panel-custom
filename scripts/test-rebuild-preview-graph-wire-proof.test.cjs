'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { assertBrokenPreviewStyleReads, assertNoEscapedBrokenPreviewStyleReads } = require('./rebuild-preview-graph-wire-proof.cjs');

const context = '3fc62a89-6934-4f4c-8eaf-cc9f8c6356cf';
const navigation = '637a997d-5c60-4f3a-b89b-3b815ea3a670';
const pageUrl = 'http://127.0.0.1:40619/panel/nodes?lang=en&map=modern';
const stylesheetUrl = 'http://127.0.0.1:40619/css/network-map.css?v=ea2d673928648a78&fixture=broken';
const header = (name, value) => ({ name, value: { type: 'string', value } });

function historical() {
    // Field projection of final-db9ede72-bonly-ab/firefox-wire-diagnostics/runs/wire-06-B/server-wire.json:
    // BiDi records 386, 391, 404, 405, 407, 411 (zero-based); server orders 182 and 183.
    // The new join headers (not present in the archive) are simulated from those server orders.
    const lifecycle = (event, timestamp) => ({ method: `browsingContext.${event}`,
        params: { context, navigation, url: pageUrl, timestamp } });
    const pair = (requestNumber, id, startTime, endTime) => {
        const request = { request: `${requestNumber}-335100f9-29bf-44d5-8271-9e1c13c1dcf8`, url: stylesheetUrl,
            method: 'GET', destination: 'style', initiatorType: 'link', headers: [header('Referer', pageUrl)] };
        const params = { context, navigation: null, isBlocked: false, redirectCount: 0, request };
        return [{ method: 'network.beforeRequestSent', params: { ...structuredClone(params), timestamp: startTime } },
            { method: 'network.responseCompleted', params: { ...params, timestamp: endTime,
                response: { url: stylesheetUrl, status: 404, fromCache: false, headers: [header('X-Preview-Style-Read', id)] } } }];
    };
    return { context, navigation, pageUrl, stylesheetUrl,
        reads: ['182', '183'].map(id => ({ id, url: stylesheetUrl, referer: pageUrl,
            method: 'GET', destination: 'style', status: 404 })),
        events: [lifecycle('navigationStarted', 1798303713812),
            ...pair(199, '182', 1798303713856, 1798303713904), ...pair(206, '183', 1798303713909, 1798303713912),
            lifecycle('domContentLoaded', 1798303713928)] };
}

test('accepts the projected wire-06-B same-document 404 retry', () => {
    assert.doesNotThrow(() => assertBrokenPreviewStyleReads(historical()));
});

test('accepts the ordinary single failed stylesheet request', () => {
    const input = historical();
    input.reads.pop();
    input.events.splice(3, 2);
    assert.doesNotThrow(() => assertBrokenPreviewStyleReads(input));
});

test('keys the retry to initiation, not when its 404 finishes', () => {
    const input = historical();
    const [response] = input.events.splice(4, 1);
    response.params.timestamp = 1798303713932;
    input.events.push(response);
    assert.doesNotThrow(() => assertBrokenPreviewStyleReads(input));
});

for (const [name, change] of Object.entries({
    'a different full URL with the same fixture flag': x => {
        x.reads[1].url += '&extra=1';
        x.events[3].params.request.url = x.events[4].params.request.url = x.events[4].params.response.url = x.reads[1].url;
    },
    'a different version on the one-request path': x => {
        x.reads.pop();
        x.events.splice(3, 2);
        x.reads[0].url = x.reads[0].url.replace('ea2d673928648a78', '0000000000000000');
        x.events[1].params.request.url = x.events[2].params.request.url = x.events[2].params.response.url = x.reads[0].url;
    },
    'a non-broken fixture even if it returned 404': x => {
        x.stylesheetUrl = x.stylesheetUrl.replace('fixture=broken', 'fixture=fixed');
        for (const r of x.reads) r.url = x.stylesheetUrl;
        for (const e of x.events.filter(e => e.params.request)) {
            e.params.request.url = x.stylesheetUrl;
            if (e.params.response) e.params.response.url = x.stylesheetUrl;
        }
    },
    'a different navigation in the same context': x => {
        x.events[3].params.navigation = x.events[4].params.navigation = 'other-navigation';
    },
    'a null-navigation request from a different document': x => {
        const other = pageUrl + '&other-document=1';
        x.reads[1].referer = other;
        x.events[3].params.request.headers = x.events[4].params.request.headers = [header('Referer', other)];
    },
    'another navigation start in the target context': x => {
        const replacement = structuredClone(x.events[0]);
        replacement.params.navigation = 'other-navigation';
        x.events.splice(3, 0, replacement);
    },
    'a different browsing context': x => {
        x.events[3].params.context = x.events[4].params.context = 'other-context';
    },
    'a different browser response status': x => { x.events[4].params.response.status = 200; },
    'a different server response status': x => { x.reads[1].status = 500; },
    'an unfinished server response': x => { x.reads[1].status = null; },
    'a cached 404': x => { x.events[4].params.response.fromCache = true; },
    'a missing request-to-response identity': x => { x.events[4].params.request.request = 'unmatched'; },
    'a duplicated response join header': x => { x.events[4].params.response.headers[0].value.value = '182'; },
    'a missing server response join header': x => { x.events[4].params.response.headers = []; },
    'a browser-only read of a different map stylesheet URL': x => {
        const event = structuredClone(x.events[3]);
        event.params.request.url += '&extra=1';
        event.params.request.request = 'browser-only';
        x.events.splice(5, 0, event);
    },
    'a request that starts after DOMContentLoaded': x => {
        const [dcl] = x.events.splice(5, 1);
        [dcl.params.timestamp, x.events[3].params.timestamp] = [x.events[3].params.timestamp, dcl.params.timestamp];
        x.events.splice(3, 0, dcl);
    },
    'a request timestamped at DOMContentLoaded despite earlier delivery': x => {
        x.events[3].params.timestamp = x.events[5].params.timestamp;
    },
    'another navigation’s DOMContentLoaded event': x => { x.events[5].params.navigation = 'other-navigation'; },
    'two overlapping requests rather than a retry of a completed 404': x => {
        [x.events[2], x.events[3]] = [x.events[3], x.events[2]];
        x.events[2].params.timestamp = 1798303713902;
    },
    'a third failed stylesheet request': x => {
        const [start, response] = structuredClone(x.events.slice(3, 5));
        start.params.request.request = response.params.request.request = 'third-request';
        start.params.timestamp = 1798303713914;
        response.params.timestamp = 1798303713918;
        response.params.response.headers = [header('X-Preview-Style-Read', '184')];
        x.events.splice(5, 0, start, response);
        x.reads.push({ ...x.reads[1], id: '184' });
    },
    'no styles at all': x => { x.reads.length = 0; x.events.splice(1, 4); },
})) {
    test(`rejects ${name}`, () => {
        const input = historical();
        change(input);
        assert.throws(() => assertBrokenPreviewStyleReads(input), /Preview stylesheet/);
    });
}

test('after the proof window, permits the ordinary stylesheet on the next Retire page only', () => {
    const { pageUrl, stylesheetUrl, reads, events } = historical();
    const retirePage = pageUrl + '&retire=1';
    const ordinary = { ...reads[0], url: stylesheetUrl.replace('&fixture=broken', ''), referer: retirePage };
    const request = structuredClone(events[1]);
    request.params.request.url = ordinary.url;
    request.params.request.headers = [header('Referer', retirePage)];
    const check = (lateReads, lateEvents) => assertNoEscapedBrokenPreviewStyleReads({
        reads: lateReads, events: lateEvents, pageUrl,
    });
    assert.doesNotThrow(() => check([ordinary], [request]));
    assert.throws(() => check([{ ...ordinary, referer: pageUrl }], []), /proof window/);
    assert.throws(() => check([reads[0]], []), /proof window/);
    assert.throws(() => check([], [events[3]]), /proof window/);
    request.params.request.headers = [header('Referer', pageUrl)];
    assert.throws(() => check([], [request]), /proof window/);
});
