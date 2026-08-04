export const LIMIT = 64 * 1024 * 1024
export const rules = [
  ['Writable executable section', 35, 'A section permits both writing and execution. Some legitimate runtimes also require this.'],
  ['High section entropy', 20, 'At least one section of 1 KiB or more exceeds 7.3 bits/byte. Compressed resources can trigger this.'],
  ['Unmapped entry point', 20, 'A nonzero entry point falls outside the declared executable sections.'],
  ['ASLR flag absent', 10, 'The optional header does not declare dynamic base support.'],
  ['DEP flag absent', 10, 'The image does not declare NX compatibility.'],
  ['No executable section', 5, 'No section declares execute permission. Resource-only libraries can be valid.']
]
export function entropy(bytes) {
  const counts = new Uint32Array(256)
  for (const b of bytes) counts[b]++
  let h = 0
  for (const n of counts) if (n) h -= n / bytes.length * Math.log2(n / bytes.length)
  return +h.toFixed(4)
}
export function inspect(buffer) {
  const data = new DataView(buffer), size = buffer.byteLength
  function require(ok, reason) { if (!ok) throw Error(reason) }
  const u16 = i => data.getUint16(i,true), u32 = i => data.getUint32(i,true)
  require(size <= LIMIT, 'File exceeds 64 MiB.')
  require(size >= 64 && u16(0) === 0x5a4d, 'Missing or incomplete DOS header.')
  const pe = u32(60)
  require(pe >= 64 && pe+24 <= size && u32(pe) === 0x4550, 'Invalid PE signature or offset.')
  const count = u16(pe+6), opt = pe+24, len = u16(pe+20), table = opt+len
  require(count > 0 && count <= 96 && table+40*count <= size && len >= 96, 'Invalid or incomplete section table.')
  const magic = u16(opt), wide = magic === 523
  require((magic === 267 || wide) && len >= (wide?112:96), 'Unsupported optional header.')
  const entry = u32(opt+16), flags = u16(opt+70), sections = []
  const ranges = []
  for(let i=0; i<count; i++){
    const p=table+i*40, raw=u32(p+20), bytes=u32(p+16), attr=u32(p+36)
    const name = new TextDecoder().decode(new Uint8Array(buffer,p,8)).split('\0')[0] || 'Unnamed'
    if(bytes){
      require(raw >= table+40*count && raw+bytes <= size,'Section extends outside the available file data.')
      require(!ranges.some(([a,b])=>raw<b && raw+bytes>a),'Overlapping raw sections are unsupported.')
      ranges.push([raw,raw+bytes])
    }
    sections.push({name, bytes, address:u32(p+12), span:Math.max(bytes,u32(p+8)),
      permissions: [0x40000000,0x80000000,0x20000000].map((m,j)=>attr&m?'RWX'[j]:'-').join(''),
      entropy:bytes?entropy(new Uint8Array(buffer,raw,bytes)):0})
  }
  const executable = sections.filter(s=>s.permissions.includes('X'))
  const hits = [
    executable.some(s=>s.permissions.includes('W')),
    sections.some(s=>s.bytes>=1024 && s.entropy>7.3),
    entry!==0 && !executable.some(s=>entry>=s.address && entry<s.address+s.span),
    !(flags&64), !(flags&256), !executable.length
  ]
  const score = rules.reduce((sum,r,i)=>sum+(hits[i]?r[1]:0),0)
  return {size,format:wide?'PE32+':'PE32', type:u16(pe+22)&8192?'DLL':'Image',
    architecture:({332:'x86',34404:'x64',43620:'ARM64',452:'ARM'})[u16(pe+4)] || 'Other',
    entry,sections,score,level: score>=50?'High':score>=20?'Review':'Low',
    findings:rules.filter((_,i)=>hits[i]).map(([title,points,reason])=>({title,points,reason}))}
}
