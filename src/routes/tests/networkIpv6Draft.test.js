'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const ejs = require('ejs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { readFileSync } = require('node:fs');

const id = '3'.repeat(24);

test('map edits round-trip a numeric IPv6 family and omit an unchanged or absent family', async () => {
    const { editPatch, projectEditFields, editValues } = await import('../../../public/js/network/src/core/edit-fields.js');
    const old = projectEditFields({ _id: id, name: 'Draft' });
    assert.equal(editValues(old).ipVersion, 4);
    assert.deepEqual(editPatch(old, { name: 'Rename', ipVersion: 4 }), { name: 'Rename' });
    assert.deepEqual(editPatch(old, { ipVersion: 6 }), { ipVersion: 6 });
    const v6 = projectEditFields({ _id: id, name: 'Draft', ipVersion: 6 });
    assert.equal(editValues(v6).ipVersion, 6);
    assert.deepEqual(editPatch(v6, { name: 'Rename', ipVersion: 6 }), { name: 'Rename' });
    assert.deepEqual(editPatch(v6, { ipVersion: 4 }), { ipVersion: 4 });
    assert.throws(() => projectEditFields({ name: 'Draft', ipVersion: 5 }));
    assert.throws(() => editPatch(v6, { tunnelTransport: 'kcp' }), { key: 'ipVersionKcpOnlyV4' });
});

test('the rendered fallback map exposes the family control only in Rebuild', async () => {
    const file = path.resolve(__dirname, '../../../views/network.ejs');
    const render = c3Rebuild => ejs.renderFile(file, { c3Rebuild, csrfToken: '', t: key => key, nodesCount: 0, linksCount: 0 });
    const selector = /<select[^>]+name="ipVersion"[\s\S]+?<option value="4">IPv4<\/option>[\s\S]+?<option value="6">IPv6<\/option>/;
    const rebuild = await render(true);
    assert.ok(selector.test(rebuild), 'Rebuild has an IPv4/IPv6 select');
    const bytes = readFileSync(path.resolve(__dirname, '../../../public/js/network.js'));
    assert.ok(rebuild.includes(`/js/network.js?v=${createHash('sha256').update(bytes).digest('hex').slice(0, 16)}`));
    assert.ok(!/name="ipVersion"/.test(await render(false)), 'Classic has no family field');
});

test('map form blocks the wrong listener and mKCP before submitting IPv6', async () => {
    class Element {
        constructor(tag) {
            this.tag = tag;
            this.children = [];
            this.handlers = {};
            this.dataset = {};
            this.style = {};
            this.classList = { toggle() {} };
            this.isConnected = true;
            this.textContent = '';
        }
        setAttribute(k, v) {
            if (k === 'data-mode') this.dataset.mode = v;
            else this[k] = v;
        }
        get value() { return this._value ?? (this.tag === 'select' ? this.children[0]?.value ?? '' : ''); }
        set value(value) { this._value = String(value); }
        get valueAsNumber() { return Number(this.value); }
        appendChild(el) { el.parentNode = this; this.children.push(el); }
        append(...els) { els.forEach(el => this.appendChild(el)); }
        replaceChildren(...els) { this.children = []; this.append(...els.filter(el => el instanceof Element)); }
        addEventListener(name, fn) { this.handlers[name] = fn; }
        remove() { this.isConnected = false; }
        *walk() { yield this; for (const el of this.children) yield* el.walk(); }
    }
    const { renderCreateForm } = await import('../../../public/js/network/src/ui/create-form.js');
    const source = '1'.repeat(24), target = '2'.repeat(24);
    const store = { on: () => () => {}, index: { links: new Map(), nodes: new Map([
        [source, { id: source, label: 'Portal', type: 'xray', cascadeRole: 'portal', hasIpv6: false }],
        [target, { id: target, label: 'Bridge', type: 'xray', cascadeRole: 'bridge', hasIpv6: true }],
    ]) } };
    const previous = { Node: global.Node, document: global.document, window: global.window };
    const make = tag => new Element(tag);
    Object.assign(global, { Node: Element, document: { createElement: make, createTextNode: text => Object.assign(make('#text'), { textContent: text }),
        getElementById: () => null }, window: {} });
    try {
        const body = make('div');
        const calls = [];
        const dispose = renderCreateForm(body, { source, target, store, actions: { createAndDeploy: async data => {
            calls.push(data);
            return { status: 'saved', linkId: id };
        } } });
        const find = predicate => [...body.walk()].find(predicate);
        const form = find(el => el.tag === 'form');
        const family = find(el => el.name === 'ipVersion');
        const transport = find(el => el.name === 'tunnelTransport');
        const change = el => form.handlers.change({ target: el });
        const submit = () => form.handlers.submit({ preventDefault() {} });
        const shown = key => Boolean(find(el => el.textContent === key && !el.hidden));
        assert.equal(family.value, '4');
        family.value = '6';
        change(family);
        await submit();
        assert.ok(shown('ipVersionNoPortalIpv6'));
        assert.equal(calls.length, 0);
        find(el => el.dataset.mode === 'forward').handlers.click();
        assert.ok(!shown('ipVersionNoPortalIpv6'));
        transport.value = 'kcp';
        change(transport);
        await submit();
        assert.ok(shown('ipVersionKcpOnlyV4'));
        assert.equal(calls.length, 0);
        assert.equal(family.value, '6');
        transport.value = 'tcp';
        change(transport);
        await submit();
        assert.equal(calls.length, 1);
        assert.deepEqual([calls[0].mode, calls[0].ipVersion, calls[0].autoApply], ['forward', 6, undefined]);
        dispose();
    } finally {
        for (const [key, value] of Object.entries(previous)) {
            if (value === undefined) delete global[key];
            else global[key] = value;
        }
    }
});
