'use strict';
// Offline fixture: stock composer, synthetic cards/links/installed R1.
// The caller consumes the private pipe; never retain full config bytes.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { composeRebuildProfiles } = require('../../src/modules/relay-l2tp/services/rebuildTopologyComposer');

function compose(cards, wires, {installed = true, users = [], domain = 'panel.fixture.invalid'} = {}) {
    const roles = ['P','R1','R2','A','B'];
    const nodes = roles.map((name, i) => ({_id:cards[name], name, type:'xray', active:true,
        cascadeRole:i===0?'portal':i<3?'relay':'bridge', ip:`10.77.57.${i+2}`, port:443,
        xray:{transport:'tcp',security:'none',inboundTag:'vless-in',apiPort:61000}}));
    const links = wires.map(([a,b,port,short]) => ({_id:short.padStart(24,'0'), name:`${a}-${b}`,
        portalNode:cards[a],bridgeNode:cards[b],tunnelPort:port,mode:'reverse',active:true,
        autoDeploy:false,ipVersion:4,tunnelProtocol:'vless',tunnelTransport:'tcp',tunnelSecurity:'none',
        tunnelEncryption:'none',priority:b==='A'?100:b==='B'&&a==='R1'?200:50,
        tunnelUuid:`12345678-1234-4123-8123-${short.padStart(12,'0')}`,
        ...(b==='A'?{geoRouting:{enabled:true,domains:['full:geo.example.invalid'],geoip:[]}}:{})}));
    assert.equal(new Set(links.map(l=>l._id)).size,links.length);
    const followRelayStates = installed ? [{node:cards.R1,status:'installed',desiredState:'installed',
        routingMode:'follow-relay',routingVersion:1,tproxyPort:30300,secretRevision:1}] : [];
    const rows = composeRebuildProfiles({nodes, links, affectedNodeIds:nodes.map(n=>n._id),
        usersByNode:{[cards.P]:users}, followRelayStates, controlPlaneAddresses:[domain,...nodes.map(n=>n.ip)]});
    return Object.fromEntries(roles.map(role=>[role,Object.fromEntries(['main','bridge'].map(slot=>
        [slot,rows.find(row=>row.nodeId===cards[role]&&row.profile===slot).config]))]));
}

if (require.main===module) {
    const {profileBytes} = require('../../src/services/rebuildTransport');
    const batches = JSON.parse(fs.readFileSync(0,'utf8'));
    const images = batches.map(({cards,wires}) => {
        const rows = compose(cards,wires);
        return Object.fromEntries(Object.entries(rows).map(([role,{main,bridge}]) =>
            [role,{main:profileBytes(main),bridge:profileBytes(bridge)}]));
    });
    process.stdout.write(JSON.stringify(images));
}
module.exports = {compose};
