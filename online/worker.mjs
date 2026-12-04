// QuantumWatch online: disabled by default; isolated from static website.
const DAY=86400000, HOUR=3600000, LIMIT=100, PER_IP=3, CONCURRENT=3, INGRESS_LIMIT=500, INGRESS_PER_IP=10;
const json=(data,status=200,extra={})=>new Response(JSON.stringify(data),{status,headers:{"Content-Type":"application/json","Cache-Control":"no-store","X-Content-Type-Options":"nosniff",...extra}});
const unavailable=(code="unavailable")=>json({status:code,message:"Live assessment is temporarily unavailable. Use QuantumWatch Desktop."},503,{"Retry-After":"60"});
export function normalizeHost(raw){
  if(typeof raw!=="string"||raw.length>254||raw!==raw.trim())return null;
  const h=raw.toLowerCase().replace(/\.$/,"");
  if(h.length>253||!h.includes(".")||h.split(".").some(x=>!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x))||!/[a-z]/.test(h.split(".").at(-1)))return null;
  return h;
}
export function parseRadar(data,host){
  const r=data?.result;
  if(data?.success!==true||!r||![host,host+":443"].includes(r.host)||typeof r.pq!=="boolean"||typeof r.kexName!=="string"||!r.kexName.trim()||r.kexName.length>80||!Number.isInteger(r.kex)||r.kex<1||r.kex>65535)return null;
  if(r.pq!==(r.kexName.toUpperCase()==="X25519MLKEM768"))return null;
  // Radar's changelog documents omission of the bugs section on healthy hosts.
  // Absence is not an independent verification that every bug test passed.
  let bugs=null;
  if(r.bugs!==undefined){
    if(!r.bugs||typeof r.bugs!=="object"||Array.isArray(r.bugs))return null;
    bugs={};
    for(const k of ["hrrFailure","splitClientHello","unknownKeyshare"]){
      if(r.bugs[k]!==undefined&&typeof r.bugs[k]!=="boolean")return null;
      bugs[k]=r.bugs[k]??null;
    }
  }
  return {status:"observed",source:"Cloudflare Radar",host,pq:r.pq,kex:r.kex,kexName:r.kexName,bugs,observedAt:new Date().toISOString(),scope:"Key exchange only. Certificate authentication, origin TLS and application cryptography not assessed."};
}
async function limitedJson(response,max=16384){
  if(!response.ok||!response.body)throw Error("upstream");
  const reader=response.body.getReader();let size=0,parts=[];
  try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>max)throw Error("size");parts.push(value);}}
  finally{await reader.cancel().catch(()=>{});}
  const bytes=new Uint8Array(size);let offset=0;for(const p of parts){bytes.set(p,offset);offset+=p.length;}
  return JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes));
}
async function hmac(secret,value){
  const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
  const bytes=await crypto.subtle.sign("HMAC",key,new TextEncoder().encode(value));
  return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,"0")).join("");
}
export default {async fetch(req,env){
  let stage="configuration";
  try{
    if(env.ENABLED!=="true"||!env.RADAR_TOKEN||!env.TURNSTILE_SECRET||!/^[a-f0-9]{64}$/i.test(env.IP_HASH_SECRET||"")||!env.GATE)return unavailable("configuration_unavailable");
    const url=new URL(req.url);
    if(url.pathname!=="/api/quantumwatch/assess"||req.method!=="POST")return json({status:"not_found"},404);
    if(req.headers.get("Origin")!==env.ALLOWED_ORIGIN)return json({status:"forbidden"},403);
    const headers={"Access-Control-Allow-Origin":env.ALLOWED_ORIGIN,"Vary":"Origin"};
    const reply=(data,status=200)=>json(data,status,headers);
    if(!req.headers.get("Content-Type")?.startsWith("application/json"))return reply({status:"invalid_request"},415);
    stage="request";
    const input=await limitedJson(new Response(req.body),4096);
    const host=normalizeHost(input.host);
    if(!host||input.authorized!==true||typeof input.token!=="string"||input.token.length>2048||!input.token)return reply({status:"invalid_request"},400);
    // Initial controlled pilot: only explicitly authorized domains. Never resolve/fetch arbitrary user URLs.
    if(!env.ALLOWED_HOSTS.split(",").map(x=>x.trim()).includes(host))return reply({status:"pilot_only",message:"Online pilot is limited to approved domains. Use Desktop for your own domain."},403);
    const ip=req.headers.get("CF-Connecting-IP");if(!ip)return reply({status:"unavailable"},503);
    stage="admission";
    const visitor=await hmac(env.IP_HASH_SECRET,Math.floor(Date.now()/HOUR)+":"+ip);
    const gate=env.GATE.get(env.GATE.idFromName("global-v1"));
    const admission=await gate.fetch("https://gate.internal/admit",{method:"POST",body:JSON.stringify({visitor})});
    if(!admission.ok)return reply({status:admission.status===429?"admission_limit":"unavailable"},admission.status===429?429:503);
    stage="verification";
    // Explicit JSON encoding follows Siteverify's documented request contract.
    // Never follow redirects carrying credentials; no retries.
    const controller=new AbortController();
    const timer=setTimeout(()=>controller.abort(),8000);
    let verify;
    try{
      let response;
      try{
        response=await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify",{
          method:"POST",headers:{"Content-Type":"application/json","Accept":"application/json"},
          body:JSON.stringify({secret:env.TURNSTILE_SECRET,response:input.token,remoteip:ip}),
          signal:controller.signal,redirect:"manual"
        });
      }catch{return unavailable(controller.signal.aborted?"verification_timeout":"verification_transport_unavailable");}
      if(!response.ok){await response.body?.cancel().catch(()=>{});return unavailable("verification_http_unavailable");}
      try{verify=await limitedJson(response);}catch{return unavailable(controller.signal.aborted?"verification_timeout":"verification_response_unavailable");}
    }finally{clearTimeout(timer);}
    if(!verify||typeof verify.success!=="boolean")return unavailable("verification_response_unavailable");
    if(!verify.success){
      const codes=Array.isArray(verify["error-codes"])?verify["error-codes"]:[];
      if(codes.includes("invalid-input-secret")||codes.includes("missing-input-secret"))return unavailable("verification_secret_unavailable");
      if(codes.includes("internal-error"))return unavailable("verification_provider_unavailable");
      if(codes.includes("bad-request"))return unavailable("verification_request_unavailable");
      return reply({status:"challenge_failed"},403);
    }
    if(verify.hostname!==new URL(env.ALLOWED_ORIGIN).hostname||verify.action!==env.TURNSTILE_ACTION)return reply({status:"challenge_failed"},403);
    stage="assessment";
    const result=await gate.fetch("https://gate.internal/reserve",{method:"POST",body:JSON.stringify({host,visitor})});
    return new Response(result.body,{status:result.status,headers:{"Content-Type":"application/json","Cache-Control":"no-store","X-Content-Type-Options":"nosniff",...headers}});
  }catch{return unavailable(stage+"_unavailable");}
}};
export class AssessmentGate{
  constructor(ctx,env){
    this.ctx=ctx;this.env=env;this.sql=ctx.storage.sql;
    this.sql.exec("CREATE TABLE IF NOT EXISTS limits (key TEXT PRIMARY KEY, n INTEGER NOT NULL, expires INTEGER NOT NULL)");
    this.sql.exec("CREATE TABLE IF NOT EXISTS cache (host TEXT PRIMARY KEY, data TEXT NOT NULL, expires INTEGER NOT NULL)");
    this.sql.exec("CREATE TABLE IF NOT EXISTS leases (id TEXT PRIMARY KEY, host TEXT NOT NULL UNIQUE, expires INTEGER NOT NULL)");
  }
  async fetch(req){
    if(req.method!=="POST")return json({status:"not_found"},404);
    const path=new URL(req.url).pathname;
    const {host,visitor}=await req.json(),now=Date.now(),id=crypto.randomUUID();
    if(typeof visitor!=="string"||!/^[a-f0-9]{64}$/.test(visitor))return json({status:"invalid_request"},400);
    if(path==="/admit"){
      const admitted=this.ctx.storage.transactionSync(()=>{
        this.sql.exec("DELETE FROM limits WHERE expires<=?",now);
        const day="ingress-day:"+Math.floor(now/DAY),ip="ingress-ip:"+visitor;
        const count=k=>this.sql.exec("SELECT n FROM limits WHERE key=?",k).toArray()[0]?.n||0;
        if(count(day)>=INGRESS_LIMIT||count(ip)>=INGRESS_PER_IP)return false;
        const add=(k,expiry)=>this.sql.exec("INSERT INTO limits VALUES (?,1,?) ON CONFLICT(key) DO UPDATE SET n=n+1",k,expiry);
        add(day,(Math.floor(now/DAY)+1)*DAY);add(ip,(Math.floor(now/HOUR)+1)*HOUR);return true;
      });
      return json({status:admitted?"admitted":"admission_limit"},admitted?200:429);
    }
    if(path!=="/reserve"||!normalizeHost(host)||!this.env.ALLOWED_HOSTS.split(",").map(x=>x.trim()).includes(host))return json({status:"invalid_request"},400);
    // One globally named Durable Object; synchronous SQLite transaction before any network await.
    const reservation=this.ctx.storage.transactionSync(()=>{
      this.sql.exec("DELETE FROM limits WHERE expires<=?",now);
      this.sql.exec("DELETE FROM cache WHERE expires<=?",now);
      this.sql.exec("DELETE FROM leases WHERE expires<=?",now);
      const count=k=>this.sql.exec("SELECT n FROM limits WHERE key=?",k).toArray()[0]?.n||0;
      const add=(k,expiry)=>this.sql.exec("INSERT INTO limits VALUES (?,1,?) ON CONFLICT(key) DO UPDATE SET n=n+1",k,expiry);
      const vk="ip:"+visitor;
      if(count(vk)>=PER_IP)return {status:"visitor_limit",code:429};
      add(vk,(Math.floor(now/HOUR)+1)*HOUR);
      const cached=this.sql.exec("SELECT data FROM cache WHERE host=?",host).toArray()[0];
      if(cached)return {cached:JSON.parse(cached.data)};
      if(count("breaker"))return {status:"temporarily_unavailable",code:503};
      const dk="day:"+Math.floor(now/DAY);
      if(count(dk)>=LIMIT)return {status:"daily_limit",code:429};
      if(this.sql.exec("SELECT count(*) AS n FROM leases").one().n>=CONCURRENT||this.sql.exec("SELECT id FROM leases WHERE host=?",host).toArray().length)return {status:"busy",code:429};
      add(dk,(Math.floor(now/DAY)+1)*DAY);
      this.sql.exec("INSERT INTO leases VALUES (?,?,?)",id,host,now+30000);
      return {reserved:true};
    });
    if(reservation.cached)return json({...reservation.cached,cached:true});
    if(!reservation.reserved)return json({status:reservation.status},reservation.code);
    try{
      const url=new URL("https://api.cloudflare.com/client/v4/radar/post_quantum/tls/support");
      url.searchParams.set("host",host);
      const upstream=await fetch(url,{headers:{Authorization:"Bearer "+this.env.RADAR_TOKEN},signal:AbortSignal.timeout(8000),redirect:"error"});
      if(!upstream.ok){this.sql.exec("INSERT OR REPLACE INTO limits VALUES ('breaker',1,?)",Date.now()+60000);await upstream.body?.cancel();return unavailable(upstream.status===401||upstream.status===403?"provider_auth_unavailable":upstream.status===429?"provider_capacity_unavailable":"provider_http_unavailable");}
      const data=await limitedJson(upstream);
      const result=parseRadar(data,host);if(!result){this.sql.exec("INSERT OR REPLACE INTO limits VALUES ('breaker',1,?)",Date.now()+60000);return unavailable("provider_evidence_unavailable");}
      this.sql.exec("INSERT OR REPLACE INTO cache VALUES (?,?,?)",host,JSON.stringify(result),Date.now()+DAY);
      return json({...result,cached:false});
    }catch{
      this.sql.exec("INSERT OR REPLACE INTO limits VALUES ('breaker',1,?)",Date.now()+60000);
      return unavailable("provider_transport_unavailable");
    }finally{this.sql.exec("DELETE FROM leases WHERE id=?",id);}
  }
}
