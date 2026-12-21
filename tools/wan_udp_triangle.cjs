// Node 24, no dependencies. Test-only UDP transport, no DH runtime.
// node tools/wan_udp_triangle.cjs <local-IPv4> direct|hub|via
// Use direct on all three peers, or hub on one and via on the other two.
// Send the two remote READY values (without the label) on one stdin line
// through a trusted channel. Put the hub FIRST for each via participant.
// This contacts stun.cloudflare.com:3478. Keep all endpoints and pins private.
// Each RESULT column is received/acknowledged/local ACK sends, in input order.
// Require all three exits 0. Hub success alone covers its own direct legs.
// Synthetic payloads are signed, not encrypted. Never use application data.
const [bind, role] = process.argv.slice(2)
if (require('node:net').isIP(bind)!==4 || bind==='0.0.0.0' || process.argv.length!==4) process.exit(2)
const c = require(`node:crypto`)
const s = require(`node:dgram`).createSocket(`udp4`)
const {publicKey, privateKey} = c.generateKeyPairSync(`ed25519`)
const pub = publicKey.export({format:`der`, type:`spki`}).toString(`hex`)
const msg = c.randomBytes(800)
const hash = data => c.createHash(`sha256`).update(data).digest()
const digest = hash(msg)
const tid = c.randomBytes(12)
const stun = Buffer.concat([Buffer.from(`000100002112a442`,`hex`),tid])
const peers = []
let server, ready = false, started = 0, finished = 0
function packet(type, data) {
  const b = Buffer.concat([Buffer.from([68,72,1,type]),data])
  return Buffer.concat([b,c.sign(null,b,privateKey)])
}
const offer = packet(1,msg)
const viaData = c.randomBytes(800)
const viaDigest = hash(viaData)
const routed = packet(3,viaData)
const mode=role
if(![`via`,`hub`,`direct`].includes(mode)) process.exit(2)
let forwarded=0
function done() {
  console.log(`FORWARDED`,forwarded)
  console.log(`RESULT`,peers.map(p=>[!!p.data,p.ack,p.sent].join(`/`)).join(` `))
  process.exit(peers.length===2 && peers.every(p=>p.data && p.ack && p.sent) ? 0 : 1)
}
setTimeout(done, 100000)
s.on(`message`,(b,r)=>{
  if(r.address===server && r.port===3478){
    if(ready || b.length<20 || b.readUInt16BE()!==257 || !b.subarray(4,20).equals(stun.subarray(4))) return
    for(let i=20;i+4<=b.length;){
      const size=b.readUInt16BE(i+2)
      if(b.readUInt16BE(i)===32 && size===8 && i+12<=b.length && b[i+5]===1){
        const ip=Array.from(b.subarray(i+8,i+12),(v,j)=>v^stun[4+j]).join(`.`)
        console.log(`LOCAL`,s.address().port)
        console.log(`READY`,[ip,b.readUInt16BE(i+6)^0x2112,pub].join(`:`))
        ready=true
        return
      }
      i+=4+Math.ceil(size/4)*4
    }
    return
  }
  let p=peers.find(x=>r.address===x.ip && r.port===x.port)
  if(!p || (b.length!==868 && b.length!==100) || b.readUIntBE(0,3)!==0x444801) return
  const routedFrame=b[3]===3 || b[3]===4
  if(mode===`via`){
    if(p!==peers[0]) return
    if(routedFrame) p=peers[1]
  }
  if(!c.verify(null,b.subarray(0,-64),p.key,b.subarray(-64))) return
  const body=b.subarray(4,-64)
  if(routedFrame && mode===`hub`){
    // Only relay fixed signed diagnostic frames between the two known senders.
    if(!p.data || forwarded>=512 || b.length!==(b[3]===3 ? 868 : 100)) return
    const to=peers.find(other=>other!==p)
    forwarded++
    return s.send(b,to.port,to.ip)
  }
  if(routedFrame && mode!==`via`) return
  if((b[3]===1 || b[3]===3) && body.length===800){
    const d=hash(body)
    if(p.data && !p.data.equals(d)) process.exit(2)
    p.data=d
  }
  if((b[3]===2 || b[3]===4) && body.equals(routedFrame?viaDigest:digest)) p.ack=true
})
require(`node:readline`).createInterface({input:process.stdin}).once(`line`,line=>{
  const pairs=line.trim().split(/\s+/)
  if(!ready || pairs.length!==2) return done()
  for(const entry of pairs){
    const [ip,port,pin]=entry.split(`:`)
    if(require(`node:net`).isIP(ip)!==4 || !/^\d+$/.test(port) || +port<1024 || +port>65535 ||
      !/^[a-f0-9]{88}$/.test(pin) || pub===pin || peers.some(p=>p.pin===pin || p.ip===ip && p.port===+port)) process.exit(2)
    const key=c.createPublicKey({format:`der`,type:`spki`,key:Buffer.from(pin,`hex`)})
    if(key.asymmetricKeyType!==`ed25519`) process.exit(2)
    peers.push({ip,port:+port,pin,key,data:null,ack:false,sent:0})
  }
  console.log(`START`)
  started=Date.now()
})
setInterval(()=>{
  if(!started) return
  for(const p of peers){
    const via=mode===`via` && p===peers[1]
    const target=via?peers[0]:p
    s.send(via?routed:offer,target.port,target.ip)
    if(p.data) s.send(packet(via?4:2,p.data),target.port,target.ip,e=>{if(!e)p.sent++})
  }
  if(peers.every(p=>p.data && p.ack && p.sent) && !finished) finished=Date.now()
  if(Date.now()-started>30000 || finished && Date.now()-finished>(mode===`hub`?10000:3000)) done()
},250)
s.bind(0,bind,()=>{
  require(`node:dns`).lookup(`stun.cloudflare.com`,4,(e,ip)=>{
    if(e) throw e
    server=ip
    const probe=()=>{if(!started)s.send(stun,3478,ip)}
    probe()
    setInterval(probe,4000)
  })
})
