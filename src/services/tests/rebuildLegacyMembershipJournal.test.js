'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const { legacyOwnerMatches, legacyJournal } = require('../rebuildLegacyMembershipJournal');

const at = millis => new Date(1760000000000 + millis);
const phase = step => ({ step, nodeName:null, index:1, count:1 });
const ts = value => ({ compare: other => value - other.value, value });
function history() {
    const events = [
        ['snapshot','started',0], ['snapshot','succeeded',8], ['servers','started',8], ['servers','succeeded',125],
        ['prepare','started',125], ['prepare','succeeded',490], ['publish','started',490], ['publish','unknown',550],
    ].map(([step,result,time]) => ({...phase(step),at:at(time),result,...(result==='unknown' && {error:'unconfirmed'})}));
    const row = {_id:randomUUID(),binding:'a'.repeat(64),kind:'apply',status:'unknown',error:'unconfirmed',
        revision:7,completed:0,total:0,current:phase('publish'),events,finishedAt:at(550),updatedAt:at(550),expiresAt:at(10000)};
    const owner = {_id:'apply',token:randomUUID(),heartbeat:at(520),allowStaleUnlock:false};
    const entries = [
        {op:'i',o:{...owner,heartbeat:at(2)},ts:ts(1)},
        {op:'u',o2:{_id:'apply'},o:{$v:2,diff:{u:{heartbeat:at(520)}}},ts:ts(2)},
    ];
    return {row,owner,entries};
}

test('legacy membership requires the continuous original Apply owner', () => {
    const {row,owner,entries}=history();
    assert.equal(legacyJournal(row,at(600)),true);
    assert.equal(legacyOwnerMatches(row,owner,entries,ts(3)),true);
    assert.equal(legacyOwnerMatches(row,owner,entries,ts(1)),false);
    assert.equal(legacyOwnerMatches(row,owner,[{...entries[0],o:{...entries[0].o,token:randomUUID()}},entries[1]],ts(3)),false);
    assert.equal(legacyOwnerMatches(row,owner,[...entries,{op:'d',o:{_id:'apply'},ts:ts(3)}],ts(3)),false);
    assert.equal(legacyOwnerMatches(row,owner,[{...entries[0],o:{...entries[0].o,heartbeat:at(9)}},entries[1]],ts(3)),false);
    assert.equal(legacyJournal({...row,total:5},at(600)),false);
    assert.equal(legacyJournal({...row,current:phase('prepare')},at(600)),false);
});
