'use strict';

const { setTimeout: sleep } = require('node:timers/promises');

function sampleEdge(linkId, point) {
    const host = document.getElementById('cy');
    const cy = host?._cyreg?.cy;
    const edges = cy?.edges().filter(edge => edge.data('linkId') === linkId);
    if (edges?.length !== 1 || cy.animated() || cy.nodes().some(node => node.animated())) return null;
    const edge = edges[0];
    const box = host.getBoundingClientRect();
    const mid = edge.renderedMidpoint();
    if (!mid || !Number.isFinite(mid.x) || !Number.isFinite(mid.y) || !box.width || !box.height) return null;
    const at = [Math.round(box.left + mid.x), Math.round(box.top + mid.y)];
    const pan = cy.pan(), zoom = cy.zoom();
    const geometry = [edge.id(), scrollX, scrollY, box.left, box.top, box.width, box.height,
        cy.width(), cy.height(), pan.x, pan.y, zoom, mid.x, mid.y,
        edge.renderedSourceEndpoint(), edge.renderedTargetEndpoint()];
    if (!point) return { at, geometry };
    if (!host.contains(document.elementFromPoint(...point))) return null;
    const renderer = cy.renderer();
    // Match Cytoscape's mouse hit-test. A null cache is normal after scroll:
    // derive its next projection without populating it ahead of the native input.
    const css = getComputedStyle(host);
    const left = parseFloat(css.borderLeftWidth), right = parseFloat(css.borderRightWidth);
    const scale = box.width / (host.clientWidth + left + right);
    const [x, y, , , factor] = renderer.containerBB ?? [
        box.left + left + parseFloat(css.paddingLeft),
        box.top + parseFloat(css.borderTopWidth) + parseFloat(css.paddingTop), 0, 0, scale,
    ];
    const hit = renderer.findNearestElements(((point[0] - x) / factor - pan.x) / zoom,
        ((point[1] - y) / factor - pan.y) / zoom, true, false)[0];
    return hit?.isEdge() && hit.id() === edge.id() && hit.data('linkId') === linkId ? { at, geometry } : null;
}

async function clickClassicEdge(browser, linkId) {
    const sample = point => browser.evaluate(`(${sampleEdge.toString()})(${JSON.stringify(linkId)},${JSON.stringify(point)})`);
    const stableKey = sample => sample ? JSON.stringify(sample.geometry) : null;
    const actions = seq => browser.send('input.performActions', { context: browser.context,
        actions: [{ type: 'pointer', id: 'mouse', parameters: { pointerType: 'mouse' }, actions: seq }] });
    await browser.evaluate("document.getElementById('cy').scrollIntoView({block:'center'})");
    // Smooth scrolling can pause between frames. Allow its initial motion, then
    // require stable geometry and separately verify the fixed native hit point.
    await sleep(900);
    let picked, stable = 0, previous;
    for (let i = 0; i < 60 && stable < 6; i++) {
        picked = await sample(null);
        const key = stableKey(picked);
        stable = key ? (key === previous ? stable + 1 : 1) : 0;
        previous = key;
        if (stable < 6) await sleep(65);
    }
    if (stable < 6) throw Error('Classic edge geometry did not settle: ' + linkId);
    const [x, y] = picked.at;
    await actions([{ type: 'pointerMove', x, y, duration: 30, origin: 'viewport' }]);
    let hits = 0;
    for (let i = 0; i < 40 && hits < 4; i++) {
        await sleep(55);
        hits = stableKey(await sample([x, y])) === previous ? hits + 1 : 0;
    }
    if (hits < 4) throw Error('Classic edge hit did not settle at the fixed pointer: ' + linkId);
    // The pointer stays put. Never retry an issued button action.
    await actions([{ type: 'pointerDown', button: 0 }, { type: 'pointerUp', button: 0 }]);
}

module.exports = { clickClassicEdge };
