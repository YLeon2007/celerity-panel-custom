'use strict';
const test=require('node:test'), assert=require('node:assert/strict');
const {autoLinkName}=require('../rebuildDraftLink');

test('autoLinkName joins trimmed endpoint names and caps at 100 chars',()=>{
    assert.equal(autoLinkName({name:' Портал США '},{name:'rl02'}),'Портал США - rl02');
    assert.equal(autoLinkName({name:'a'.repeat(80)},{name:'b'.repeat(80)}).length,100);
});
