import test from "node:test";
import assert from "node:assert/strict";
import worker,{normalizeHost,parseRadar} from "./worker.mjs";
test("hostname validation",()=>{
 assert.equal(normalizeHost("AgenticIdaho.COM."),"agenticidaho.com");
 for(const h of ["https://example.com","127.0.0.1","127.1","0x7f.0.0.1","example.com:443","a..com","example.com..","x.com/path"," x.com","localhost","[::1]"])assert.equal(normalizeHost(h),null,h);
});
const good={success:true,result:{host:"agenticidaho.com",pq:true,kex:4588,kexName:"X25519MLKEM768",bugs:{hrrFailure:false,splitClientHello:false,unknownKeyshare:false}}};
test("Radar evidence validates source and exact host",()=>{
 assert.equal(parseRadar(good,"agenticidaho.com").pq,true);
 assert.equal(parseRadar(good,"other.com"),null);
 assert.equal(parseRadar({...good,success:false},"agenticidaho.com"),null);
 for(const patch of [{pq:"true"},{pq:false},{kex:0},{bugs:{hrrFailure:"false"}},{kexName:""}])assert.equal(parseRadar({...good,result:{...good.result,...patch}},"agenticidaho.com"),null);
});
test("default off and missing credentials fail closed",async()=>{
 assert.equal((await worker.fetch(new Request("https://example.com/assess"),{})).status,503);
 assert.equal((await worker.fetch(new Request("https://example.com/assess"),{ENABLED:"true"})).status,503);
});

test("Radar optional bug evidence remains unknown when omitted",()=>{const {bugs,...result}=good.result;assert.equal(parseRadar({success:true,result},"agenticidaho.com").bugs,null);assert.deepEqual(parseRadar({success:true,result:{...result,bugs:{splitClientHello:true}}},"agenticidaho.com").bugs,{hrrFailure:null,splitClientHello:true,unknownKeyshare:null});assert.equal(parseRadar({success:true,result:{...result,bugs:null}},"agenticidaho.com"),null);});

test("restricted HTTP boundary rejects disallowed domains and unverified requests without assessment",async()=>{
 const original=globalThis.fetch;
 let admit=0,reserve=0,verification=0;
 const env={ENABLED:"true",RADAR_TOKEN:"mock",TURNSTILE_SECRET:"mock",IP_HASH_SECRET:"a".repeat(64),ALLOWED_HOSTS:"agenticidaho.com",ALLOWED_ORIGIN:"https://agenticidaho.com",TURNSTILE_ACTION:"quantumwatch",GATE:{idFromName:()=>1,get:()=>({fetch:async url=>{if(url.endsWith("/admit")){admit++;return new Response("{}",{status:200});}reserve++;return new Response(JSON.stringify({status:"observed",source:"mock only"}));}})}};
 const req=(host,origin="https://agenticidaho.com")=>new Request("https://agenticidaho.com/api/quantumwatch/assess",{method:"POST",headers:{"Content-Type":"application/json","Origin":origin,"CF-Connecting-IP":"192.0.2.1"},body:JSON.stringify({host,authorized:true,token:"mock"})});
 globalThis.fetch=async(url,opts)=>{verification++;assert.equal(url,"https://challenges.cloudflare.com/turnstile/v0/siteverify");assert.equal(opts.headers["Content-Type"],"application/json");assert.equal(opts.redirect,"manual");assert.deepEqual(JSON.parse(opts.body),{secret:"mock",response:"mock",remoteip:"192.0.2.1"});return new Response(JSON.stringify({success:false}));};
 try{
 assert.equal((await worker.fetch(req("other.example.com"),env)).status,403);
 assert.equal((await worker.fetch(req("agenticidaho.com","https://other.example.com"),env)).status,403);
 assert.equal(admit,0);assert.equal(verification,0);assert.equal(reserve,0);
 const rejected=await worker.fetch(req("agenticidaho.com"),env);assert.equal(rejected.status,403);assert.equal((await rejected.json()).status,"challenge_failed");assert.equal(admit,1);assert.equal(verification,1);assert.equal(reserve,0);
 for(const [simulate,expected] of [
 [async()=>{throw Error("network");},"verification_transport_unavailable"],
 [async()=>new Response("unavailable",{status:503}),"verification_http_unavailable"],
 [async()=>new Response("redirect",{status:302}),"verification_http_unavailable"],
 [async()=>new Response("not json"),"verification_response_unavailable"],
 [async()=>new Response(JSON.stringify({success:false,"error-codes":["invalid-input-secret"]})),"verification_secret_unavailable"],
 [async()=>new Response(JSON.stringify({success:false,"error-codes":["internal-error"]})),"verification_provider_unavailable"],
 [async()=>new Response(JSON.stringify({success:false,"error-codes":["bad-request"]})),"verification_request_unavailable"]
 ]){globalThis.fetch=simulate;const failure=await worker.fetch(req("agenticidaho.com"),env);assert.equal(failure.status,503);assert.equal((await failure.json()).status,expected);assert.equal(reserve,0);}
 globalThis.fetch=async()=>new Response(JSON.stringify({success:true,hostname:"wrong.example.com",action:"quantumwatch"}));
 assert.equal((await worker.fetch(req("agenticidaho.com"),env)).status,403);assert.equal(reserve,0);
 globalThis.fetch=async()=>new Response(JSON.stringify({success:true,hostname:"agenticidaho.com",action:"quantumwatch"}));
 const accepted=await worker.fetch(req("agenticidaho.com"),env);assert.equal(accepted.status,200);assert.equal(reserve,1);
 }finally{globalThis.fetch=original;}
});
