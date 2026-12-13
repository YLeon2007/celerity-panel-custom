'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const transport = require('../src/utils/cascadeTransport');
const Link = require('../src/models/cascadeLinkModel');
const Node = require('../src/models/hyNodeModel');
const ipv6 = '2001:db8:55:18::';
const peer = { ip: '192.0.2.3', ipv6 };

test('link family is opt-in and cast without coercing other JSON types', () => {
    assert.equal(transport.cascadeDialAddress({}, peer),peer.ip);
    assert.deepEqual(transport.sanitizeIpVersionInput({}),{fields:{},error:null});
    for (const raw of [6, '6', 4, '4']) {
        assert.equal(transport.sanitizeIpVersionInput({ipVersion:raw}).fields.ipVersion, Number(raw));
        assert.equal(new Link({ipVersion: raw}).ipVersion, Number(raw));
    }
    for (const raw of [5, true, null, [], [6], '06', '', '6 ', '6e0', {}]) {
        assert.ok(transport.sanitizeIpVersionInput({ipVersion:raw}).error);
        assert.ok(new Link({ipVersion:raw}).validateSync(['ipVersion'])?.errors.ipVersion);
    }
    assert.equal(new Link().toObject().ipVersion,undefined);
});

test('the receiving address follows the actual tunnel direction and never falls back', () => {
    assert.equal(transport.cascadeListenRole('forward'),'bridge');
    assert.equal(transport.cascadeListenRole('reverse'),'portal');
    assert.equal(transport.cascadeDialAddress({ipVersion:6},peer),ipv6);
    for (const address of [null, '', '::1', '192.0.2.3']) {
        assert.throws(()=>transport.cascadeDialAddress({ipVersion:6},{...peer,ipv6:address}),{code:'REBUILD_IPV6_ADDRESS_REQUIRED'});
    }
    assert.throws(()=>transport.cascadeDialAddress({ipVersion:6,tunnelTransport:'kcp'},peer),{code:'REBUILD_IPV6_TRANSPORT_UNSUPPORTED'});
    assert.throws(()=>transport.cascadeDialAddress({ipVersion:5},peer),{code:'REBUILD_INVALID_REQUEST'});
    assert.throws(()=>transport.assertClassicTunnelTransport({ipVersion:6}),{code:'CLASSIC_IPV6_REBUILD_ONLY'});
});

test('Linux stable address discovery preserves host bits and handles trailing ::', () => {
    const {parseGlobalIpv6Addrs,normalizeIpv6Input,isGlobalIpv6} = require('../src/utils/netAddress');
    const rows=['2001:db8::17/32','2001:db8:55:18::/47','2001:0DB8:55:0018::/64','2001:db8::29/64',
        '2001:db8::25/128 temporary','2001:db8::28/64 deprecated','2001:db8::27/64 tentative',
        '2001:db8::26/64 dadfailed','2001:db8::71/129','2001:db8::aa/47;bad','fe80::2/64'];
    assert.deepEqual(parseGlobalIpv6Addrs(rows.map(x=>`2: eth0 inet6 ${x} scope global`).join('\n')),['2001:db8::17',ipv6,'2001:db8::29']);
    for (const raw of ['localhost', '::', '::1','::ffff:192.0.2.3','fd00::1','fe80::1','ff02::1','2001:db8::1%en0','2001:db8::1/64', [ipv6]]) {
        assert.equal(isGlobalIpv6(raw),false);
        assert.ok(normalizeIpv6Input(raw).error);
        assert.ok(new Node({ipv6:raw}).validateSync(['ipv6'])?.errors.ipv6);
    }
    assert.deepEqual(normalizeIpv6Input(' 2001:0DB8:0055:0018:: '),{value:ipv6,error:null});
    assert.equal(new Node({ipv6:'2001:0DB8:55:18::'}).ipv6,ipv6);
});
