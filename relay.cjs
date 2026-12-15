'use strict'
const http = require('node:http')
const {randomBytes,createHmac,timingSafeEqual} = require('node:crypto')
const {WebSocketServer} = require('ws')
const secret = process.env.ROOM_SECRET
if (!secret || secret.length < 48) throw Error('ROOM_SECRET required')
const rooms=new Map()
const server = http.createServer((req,res)=>{
 res.writeHead(req.url==='/'||req.url==='/health'?200:404,{'content-type':'text/plain','Cache-Control':'no-store','X-Robots-Tag':'noindex'})
 res.end('Megane Battle relay v1')
})
const wss=new WebSocketServer({noServer:true,perMessageDeflate:false,maxPayload:16384})
server.on('upgrade',(req,socket,head)=>{
 if(req.url!=='/play'||req.headers.origin!=='https://mattya189.github.io'||wss.clients.size>=80)return socket.destroy()
 wss.handleUpgrade(req,socket,head,client=>wss.emit('connection',client))
})
wss.on('connection',s=>{
 const hello=randomBytes(24).toString('hex')
 const send=v=>s.readyState===1&&s.send(JSON.stringify(v))
 let room=null,role,other,count=0,size=0,t0=Date.now(),expires=t0+13000
 s.alive=true
 s.on('pong',()=>s.alive=true)
 s.on('error',()=>s.terminate())
 s.on('close',()=>{
   if(!room||room[role]!==s)return
   rooms.delete(room.id);room[role]=null
   if(room[other])room[other].close(1000,'left')
 })
 s.on('message',(data,binary)=>{
  if(Date.now()-t0>1000){t0=Date.now();count=0;size=0}
  size+=data.length
  if(++count>90||size>128000)return s.close(1008,'limit')
  if(!room){
    if(binary||data.length>480)return s.close(1008)
    let msg
    try{msg=JSON.parse(data.toString())}catch{return s.close(1008)}
    if(msg?.probe===1){send({probe:2});return s.close(1000)}
    if(!msg||!['a','b'].includes(msg.role)||!/^([a-f0-9]{48})$/.test(msg.id)||!/^([a-f0-9]{64})$/.test(msg.mac))return s.close(1008)
    let expected=createHmac('sha256',secret).update(hello+':'+msg.role+':'+msg.id).digest()
    if(!timingSafeEqual(expected,Buffer.from(msg.mac,'hex')))return s.close(1008,'auth')
    role=msg.role;other=role==='a'?'b':'a'
    if(role==='a'){
     if(rooms.has(msg.id))return s.close(1008,'taken')
     room={id:msg.id,a:s,b:null};rooms.set(msg.id,room)
     expires=Date.now()+300000;send({waiting:true})
    }else{
     let r=rooms.get(msg.id)
     if(!r||r.b||r.a?.readyState!==1)return s.close(1008,'missing')
     room=r;r.b=s
     for(let c of [r.a,r.b]){c.paired=true;c.send('{"paired":true}')}
    }
    return
  }
  if(!binary||!s.paired||data.length<29)return s.close(1008)
  const dst=room[other]
  if(dst?.readyState===1){
   if(dst.bufferedAmount>350000)return s.close(1013,'slow')
   dst.send(data,{binary:true})
  }
 })
 s.check=()=>{if(!s.alive||(!s.paired&&Date.now()>=expires))return s.terminate();s.alive=false;s.ping()}
 send({hello})
})
setInterval(()=>{for(const s of wss.clients)s.check()},12000).unref()
server.listen(Number(process.env.PORT)||10000,'0.0.0.0')
