'use strict';

const assert = require('node:assert/strict');
const STYLE_READ_HEADER = 'X-Preview-Style-Read';
const isMapStyle = url => URL.canParse(url) && new URL(url).pathname === '/css/network-map.css';

function stringHeader(headers, name) {
    const matches = headers?.filter(h => h.name.toLowerCase() === name.toLowerCase());
    return matches?.length === 1 && matches[0].value.type === 'string' ? matches[0].value.value : undefined;
}

function assertBrokenPreviewStyleReads({ reads, events, stylesheetUrl, pageUrl, context, navigation }) {
    const check = (condition, detail) => assert.ok(condition, `Preview stylesheet: ${detail}`);
    const origin = new URL(pageUrl).origin;
    check(stylesheetUrl.startsWith(origin) && /^\/css\/network-map\.css\?v=[a-f0-9]{16}&fixture=broken$/.test(
        stylesheetUrl.slice(origin.length)), 'expected the exact versioned fixture=broken URL');
    check(reads.length === 1 || reads.length === 2, `expected one failed read or one retry, got ${reads.length}`);

    const wire = events.map(({ method, params }, index) => ({ method, params, index }));
    const lifecycle = method => wire.filter(e => e.method === `browsingContext.${method}` && e.params.context === context);
    const starts = lifecycle('navigationStarted'), dcls = lifecycle('domContentLoaded');
    check(context && navigation && starts.length === 1 && dcls.length === 1, 'expected one navigation and one DOMContentLoaded');
    const [start, dcl] = [starts[0], dcls[0]];
    check([start, dcl].every(e => e.params.navigation === navigation && e.params.url === pageUrl &&
        Number.isFinite(e.params.timestamp)) && start.index < dcl.index && start.params.timestamp < dcl.params.timestamp,
    'navigation and DOMContentLoaded must bind the same fixture document');

    // Include alternate map CSS URLs even if the browser never reached our server.
    const onStylesheet = method => wire.filter(e => e.method === `network.${method}` && isMapStyle(e.params.request.url));
    const requests = onStylesheet('beforeRequestSent'), responses = onStylesheet('responseCompleted');
    check(requests.length === reads.length && responses.length === reads.length, 'server and BiDi stylesheet counts differ');

    const byId = new Map(reads.map(read => [read.id, read]));
    check(byId.size === reads.length, 'duplicate server read identity');
    const requestIds = new Set();
    const matchedResponses = [];
    // Firefox reports null navigation on stylesheet subresources. The broken fixture
    // page is navigated to only once at its own URL: exact Referer + context bind it
    // to this document, without guessing from a repeated /panel/nodes URL or time.
    const sameDocument = p => p.context === context && (p.navigation === null || p.navigation === navigation) &&
        p.redirectCount === 0 && p.isBlocked === false && p.request.method === 'GET' && p.request.destination === 'style' &&
        stringHeader(p.request.headers, 'Referer') === pageUrl;
    for (const req of requests) {
        const { params } = req;
        const id = params.request.request;
        check(typeof id === 'string' && id !== '' && !requestIds.has(id) && params.request.url === stylesheetUrl && sameDocument(params),
            'request was not a distinct stylesheet read of this document');
        requestIds.add(id);
        // Use protocol order and strict browser-provided event timestamps; never
        // compare browser and Node clocks or assign a tolerance around DCL.
        check(start.index < req.index && req.index < dcl.index && Number.isFinite(params.timestamp) &&
            start.params.timestamp <= params.timestamp && params.timestamp < dcl.params.timestamp,
        'request did not start before this navigation’s DOMContentLoaded');
        const matching = responses.filter(r => r.params.request.request === id);
        check(matching.length === 1, 'request lacks a unique completed response');
        const [res] = matching;
        const { response } = res.params;
        check(req.index < res.index && sameDocument(res.params) && res.params.navigation === params.navigation &&
            res.params.request.url === stylesheetUrl && response?.url === stylesheetUrl && response.status === 404 && response.fromCache === false,
        'response was not an actual 404 on the same URL and navigation');
        const readId = stringHeader(response.headers, STYLE_READ_HEADER);
        const read = byId.get(readId);
        check(read?.url === stylesheetUrl && read.referer === pageUrl && read.method === 'GET' &&
            read.destination === 'style' && read.status === 404, 'response did not join to one completed 404 at the fixture server');
        byId.delete(readId);
        matchedResponses.push(res);
    }
    if (requests.length === 2) {
        check(matchedResponses[0].index < requests[1].index &&
            matchedResponses[0].params.timestamp <= requests[1].params.timestamp,
        'extra request was not a retry after the first 404');
    }
}

function assertNoEscapedBrokenPreviewStyleReads({ reads, events, pageUrl }) {
    const escaped = (url, referer) => isMapStyle(url) &&
        (referer === pageUrl || new URL(url).searchParams.getAll('fixture').includes('broken'));
    assert.ok(!reads.some(read => escaped(read.url, read.referer)) && !events.some(({ method, params }) =>
        (method === 'network.beforeRequestSent' || method === 'network.responseCompleted') &&
        escaped(params.request.url, stringHeader(params.request.headers, 'Referer'))),
    'Preview stylesheet: no requests may escape the broken document’s proof window');
}

module.exports = { assertBrokenPreviewStyleReads, assertNoEscapedBrokenPreviewStyleReads, STYLE_READ_HEADER };
