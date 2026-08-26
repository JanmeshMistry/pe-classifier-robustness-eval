import {createServer} from 'node:http'
import {readFileSync} from 'node:fs'
const config=JSON.parse(readFileSync('vercel.json'))
const headers=Object.fromEntries(config.headers[0].headers.map(x=>[x.key,x.value]))
const mime={html:'text/html',svg:'image/svg+xml',css:'text/css',mjs:'text/javascript'}
createServer((req,res)=>{
 const path=req.url==='/'?'/index.html':req.url
 if(/^\/[\w-]+\.(html|css|mjs|svg)$/.test(path)){
   try{
     const data=readFileSync('public'+path)
     res.writeHead(200,{...headers,'Content-Type':mime[path.split('.')[1]]+'; charset=utf-8'})
     return res.end(data)
   }catch{}
 }
 res.writeHead(404).end()
}).listen(Number(process.env.PORT || 4173),'127.0.0.1',()=>console.log('http://127.0.0.1:'+(process.env.PORT || 4173)))

