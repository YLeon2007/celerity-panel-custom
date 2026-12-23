'use strict';
const assert = require('node:assert/strict');
const { once } = require('node:events');
const { createServer } = require('node:http');
const { networkInterfaces } = require('node:os');
const { test } = require('node:test');
const { Firefox } = require('../browser-assets-wave8/firefox-bidi.cjs');

const html = `<!doctype html><meta charset="utf-8"><style>
body { margin: 0; }
button { position: absolute; top: 160.75px; left: 180.75px; width: 90px; height: 36px; }
#intended { z-index: 1; }
#intended.moved { left: 310.75px; }
</style><button id="neighbor">Neighbor</button><button id="intended"><span>Intended</span></button>
<script>
const intended = document.querySelector('#intended');
const neighbor = document.querySelector('#neighbor');
const rectOf = Element.prototype.getBoundingClientRect;
const hitAt = Document.prototype.elementFromPoint;
window.trace = [];
const record = (kind, extra) => trace.push({kind, ...extra});
intended.getBoundingClientRect = function () {
  const {x,y,width,height} = rectOf.call(this);
  record('measure', {x,y,width,height});
  return rectOf.call(this);
};
document.elementFromPoint = function (x,y) {
  const hit = hitAt.call(this,x,y);
  record('hit-test', {x,y,button: hit?.closest('button')?.id ?? null});
  return hit;
};
intended.addEventListener('pointermove', e => {
  if (!e.isTrusted || intended.classList.contains('moved')) return;
  const oldX = rectOf.call(intended).x;
  intended.classList.add('moved');
  record('moved', {oldX, newX: rectOf.call(intended).x});
});
for (const btn of [intended,neighbor]) {
  for (const kind of ['pointerdown','pointerup','click']) {
    btn.addEventListener(kind, e => record(kind, {button:btn.id,trusted:e.isTrusted,x:e.clientX,y:e.clientY}));
  }
}
</script>`;

test('native click reacquires a moving button instead of pressing its neighbor', { timeout: 30_000 }, async t => {
  assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
  const server = createServer((req,res) => {
    if (req.method !== 'GET' || req.url !== '/') { res.writeHead(404).end(); return; }
    res.writeHead(200, {'Content-Type':'text/html; charset=utf-8'}).end(html);
  });
  const browser = new Firefox();
  try {
    server.listen(0, '127.0.0.1');
    await once(server,'listening');
    await browser.start(process.env.TMPDIR);
    await browser.navigate(`http://127.0.0.1:${server.address().port}/`);
    await browser.click('#intended');
    const trace = await browser.evaluate('window.trace');
    t.diagnostic(JSON.stringify(trace));
    const move = trace.findIndex(e=>e.kind==='moved');
    const down = trace.findIndex(e=>e.kind==='pointerdown');
    assert.ok(move>=0 && down>move, 'the trusted pointer must move the button before pressing');
    const delivered = trace.filter(e=>['pointerdown','pointerup','click'].includes(e.kind));
    assert.deepEqual(delivered.map(({kind,button,trusted})=>[kind,button,trusted]), [
      ['pointerdown','intended',true], ['pointerup','intended',true], ['click','intended',true],
    ], 'stale coordinates deliver the native press to Neighbor');
    const samples = trace.slice(0,move).filter(e=>e.kind==='measure');
    const resamples = trace.slice(move+1,down).filter(e=>e.kind==='measure');
    for (const [rects,stableX] of [[samples,trace[move].oldX],[resamples,trace[move].newX]]) {
      assert.ok(rects.length>=3, 'require several consecutive geometry samples');
      assert.ok(rects.slice(-3).every(r=>r.x===stableX && r.y===rects.at(-1).y &&
        r.width===rects.at(-1).width && r.height===rects.at(-1).height));
    }
    const lastHit = trace.slice(move+1,down).filter(e=>e.kind==='hit-test').at(-1);
    assert.deepEqual(lastHit,{kind:'hit-test',x:trace[down].x,y:trace[down].y,button:'intended'},
      'verify the native rounded viewport point before pressing');
  } finally {
    await browser.close();
    await new Promise(done=>server.close(done));
  }
});
