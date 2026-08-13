import test from 'node:test'
import assert from 'node:assert/strict'
import {entropy,example,inspect} from '../public/engine.mjs'

test('example is deterministic and read-only',()=>{
 const buffer=example(), original=buffer.slice(0), report=inspect(buffer)
 assert.deepEqual(report,inspect(example()))
 assert.deepEqual(buffer,original)
 assert.equal(report.score,25)
 assert.equal(report.level,'Review')
 assert.deepEqual(report.sections.map(s=>s.name),['.meta','.data','.rsrc'])
 assert.equal(report.findings.reduce((n,f)=>n+f.points,0),report.score)
})
test('entropy has known bounds',()=>{
 assert.equal(entropy(new Uint8Array(400)),0)
 assert.equal(entropy(Uint8Array.from({length:256},(_,i)=>i)),8)
})
test('all truncated examples fail cleanly',()=>{
 const input=example()
 for(let n=0;n<input.byteLength;n++){
  assert.throws(()=>inspect(input.slice(0,n)),e=>e.constructor===Error)
 }
})
test('rejects invalid signatures and offsets',()=>{
 for(const i of [0,60,128,152]){
  const b=example()
  new DataView(b).setUint32(i,0xffffffff,true)
  assert.throws(()=>inspect(b),/DOS|PE|optional/)
 }
})
test('does not count overlapping raw ranges twice',()=>{
 const b=example()
 new DataView(b).setUint32(452,512,true)
 assert.throws(()=>inspect(b),/Overlapping/)
})
test('identifies PE32 DLL metadata',()=>{
 const b=example(),v=new DataView(b)
 v.setUint16(132,332,true)
 v.setUint16(152,267,true)
 v.setUint16(150,8192,true)
 const r=inspect(b)
 assert.equal(r.type,'DLL')
 assert.equal(r.format,'PE32')
 assert.equal(r.architecture,'x86')
})
