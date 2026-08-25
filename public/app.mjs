import {rules} from './engine.mjs'
const $ = id => document.getElementById(id)
const paths={
 upload:'M12 16V3m-6 6 6-6 6 6M3 15v5h18v-5',
 folder:'M2 6V4h8l2 3h10v13H2zM2 10h20',
 lock:'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3m-4 5v2',
 play:'M7 4v16l13-8z',down:'M12 3v13m-6-6 6 6 6-6M3 17v4h18v-4',
 file:'M5 2h9l5 5v15H5zM14 2v6h5M9 12h6m-6 4h4',
 next:'M9 5l7 7-7 7',tray:'M3 14l4-10h10l4 10v6H3zM3 14h5l2 3h4l2-3h5'
}
const icon=k=>'<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="'+paths[k]+'"/></svg>'
document.querySelectorAll('[data-icon]').forEach(el=>el.innerHTML=icon(el.dataset.icon))
const esc=x=>String(x).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;')
const bytes=n=>n>=1048576?(n/1048576).toFixed(2)+' MiB':n>=1024?(n/1024).toFixed(1)+' KiB':n+' B'
const rule=([title,points,reason])=>'<div class="rule"><b>+'+points+'</b><div><strong>'+esc(title)+'</strong><p>'+esc(reason)+'</p></div></div>'
$('guide').innerHTML=rules.map(rule).join('')
let results=[], history=[], busy=false
const key='pe-sentinel-v1'
try{
 history=JSON.parse(localStorage.getItem(key)||'[]')
 $('remember').checked=localStorage.getItem(key+'-enabled')==='yes'
}catch{history=[]}
function persist(){
 try{
  localStorage.setItem(key,JSON.stringify(history))
  localStorage.setItem(key+'-enabled',$('remember').checked?'yes':'no')
 }catch{alert('Browser storage unavailable. Changes are limited to this tab.')}
}
$('remember').onchange=persist
$('erase').onclick=()=>{
 if(confirm('Delete all saved reports from this browser?')){history=[];persist();render()}
}
function route(){
 const page=['history','rules'].includes(location.hash.slice(1))?location.hash.slice(1):'scan'
 document.querySelectorAll('main>section').forEach(x=>x.hidden=x.id!==page)
 document.querySelectorAll('nav a').forEach(a=>a.toggleAttribute('aria-current',a.hash==='#'+page))
 window.scrollTo(0,0)
}
window.onhashchange=route
route()
function list(id,records){
 const target=$(id)
 target.className='panel'
 target.innerHTML=records.length?'':'<div class="empty">'+icon('tray')+'<strong>'+(id==='saved'?'No saved scans':'No files scanned yet')+'</strong><p>'+(id==='saved'?'Turn on history to keep future reports.':'Choose a file or try the example to see a report here.')+'</p></div>'
 for(const r of records){
  const btn=document.createElement('button')
  const level=r.error?'Invalid':r.level
  btn.className='item'
  btn.innerHTML='<span class="filename">'+icon('file')+'<span>'+esc(r.name)+'<em>'+esc(r.error||[r.format,r.architecture,bytes(r.size)].join(' · '))+'</em></span></span><span class="meta">'+new Date(r.time).toLocaleDateString()+'</span><strong>'+(r.error?'—':esc(r.score)+' / 100')+'</strong><b class="'+esc(level)+'">'+esc(level)+'</b>'+icon('next')
  btn.onclick=()=>detail(r)
  target.append(btn)
 }
}
function render(){
 $('count').textContent=results.length
 $('actions').hidden=!results.length || busy
 $('erase').disabled=!history.length
 list('results',results)
 list('saved',history)
}
function detail(r){
 const d=$('detail')
 d.innerHTML='<div class="row"><h2>'+esc(r.name)+'</h2><button data-close>Close ×</button></div>'
 if(r.error)d.innerHTML+='<p>'+esc(r.error)+'</p>'
 else{
  d.innerHTML+='<div class="row"><b class="'+esc(r.level)+'">'+esc(r.level)+' · '+esc(r.score)+' / 100</b><span>'+esc([r.format,r.architecture,r.type,bytes(r.size)].join(' · '))+'</span></div>'+
  '<p>Review priority only. A low score does not establish safety.</p><strong>SHA-256</strong><code>'+esc(r.sha256)+'</code><h3>Why this score?</h3>'+
  (r.findings.length?'<div class="panel">'+r.findings.map(f=>rule([f.title,f.points,f.reason])).join('')+'</div>':'<p>No scoring rules matched.</p>')+
  '<h3>Section entropy</h3><table><thead><tr><th>NAME</th><th>SIZE</th><th>FLAGS</th><th>BITS / BYTE</th></tr></thead><tbody>'+
  r.sections.map(s=>'<tr><td>'+esc(s.name)+'</td><td>'+bytes(s.bytes)+'</td><td>'+esc(s.permissions)+'</td><td>'+esc(s.entropy)+'<meter min="0" max="8" value="'+esc(s.entropy)+'"></meter></td></tr>').join('')+
  '</tbody></table><p>R = read · W = write · X = execute. High entropy can indicate compressed data.</p>'
 }
 d.innerHTML+='<div class="actions"><button class="outline" id="single">Save JSON</button><button class="outline" id="print">Print / Save PDF</button></div>'
 $('single').onclick=()=>save([r],'json')
 $('print').onclick=()=>window.print()
 d.showModal()
}
document.addEventListener('click',e=>{if(e.target.matches('[data-close]'))e.target.closest('dialog').close()})
function save(rows,format){
 const keys=['name','time','size','sha256','architecture','format','level','score','error']
 const quote=v=>'"'+String(v??'').replace(/^[\s]*[=+@-]/,"'$&").replaceAll('"','""')+'"'
 const csv=format==='csv'
 const body=csv?[keys.join(','),...rows.map(r=>keys.map(k=>quote(r[k])).join(','))].join('\r\n'):JSON.stringify({ruleset:'1.0',reports:rows},null,2)
 const a=document.createElement('a')
 a.href=URL.createObjectURL(new Blob([body],{type:csv?'text/csv':'application/json'}))
 a.download='pe-sentinel.'+format
 a.click()
 setTimeout(()=>URL.revokeObjectURL(a.href),30000)
 $('formats').close()
}
$('export').onclick=()=>$('formats').showModal()
for(const id of ['json','csv'])$(id).onclick=()=>save(results,id)
$('reset').onclick=()=>{results=[];$('message').textContent='';render()}
function analyze(file){
 return new Promise((resolve,reject)=>{
  const worker=new Worker('./worker.mjs',{type:'module'})
  const done=value=>{clearTimeout(timer);worker.terminate();resolve(value)}
  const timer=setTimeout(()=>done({error:'Analysis timed out.'}),30000)
  worker.onmessage=e=>done(e.data)
  worker.onerror=()=>done({error:'Analysis worker unavailable. Use HTTPS or localhost.'})
  worker.postMessage(file)
 })
}
async function scan(files){
 if(busy||!files.length)return
 if(files.length>20){$('message').textContent='Choose up to 20 files at a time.';return}
 busy=true
 results=[]
 $('browse').disabled=$('demo').disabled=true
 render()
 for(const file of files){
  const name=file?file.name:'Example · synthetic PE'
  $('message').textContent='Inspecting '+(results.length+1)+' of '+files.length+'…'
  const report=await analyze(file).catch(e=>({error:e.message}))
  const row={name,time:new Date().toISOString(),...report}
  results.push(row)
  if($('remember').checked){history=[row,...history].slice(0,30);persist()}
  render()
 }
 busy=false
 $('browse').disabled=$('demo').disabled=false
 $('message').textContent=''
 render()
 if(results.length===1)detail(results[0])
 else $('results').scrollIntoView({block:'nearest'})
}
$('demo').onclick=()=>scan([null])
$('browse').onclick=()=>$('files').click()
$('files').onchange=e=>{scan([...e.target.files]);e.target.value=''}
window.ondragover=e=>e.preventDefault()
window.ondrop=e=>e.preventDefault()
$('drop').ondragover=e=>{e.preventDefault();$('drop').classList.add('drag')}
$('drop').ondragleave=()=>$('drop').classList.remove('drag')
$('drop').ondrop=e=>{e.preventDefault();$('drop').classList.remove('drag');scan([...e.dataTransfer.files])}
render()
