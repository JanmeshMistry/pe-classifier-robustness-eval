import {inspect,example,LIMIT} from './engine.mjs'
self.onmessage = async ({data:file})=>{
  try {
    if(file && file.size>LIMIT) throw Error('File exceeds 64 MiB.')
    const buffer=file?await file.arrayBuffer():example()
    const report=inspect(buffer)
    const hash=await crypto.subtle.digest('SHA-256',buffer)
    report.sha256=Array.from(new Uint8Array(hash),x=>x.toString(16).padStart(2,'0')).join('')
    self.postMessage(report)
  } catch(e){ self.postMessage({error:e.message}) }
}
