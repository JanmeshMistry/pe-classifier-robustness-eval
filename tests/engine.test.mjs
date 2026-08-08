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
