import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {AssessmentGate} from './worker.mjs';

function fixture(hosts=['agenticidaho.com']){
 const db=new DatabaseSync(':memory:');
 const sql={exec(query,...args){
   const stmt=db.prepare(query);
   const rows=stmt.columns().length?stmt.all(...args):(stmt.run(...args),[]);
   return {toArray:()=>rows,one:()=>{assert.equal(rows.length,1);return rows[0];}};
 }};
 const ctx={storage:{sql,transactionSync(fn){db.exec('BEGIN IMMEDIATE');try{const result=fn();db.exec('COMMIT');return result;}catch(e){db.exec('ROLLBACK');throw e;}}}};
 const gate=new AssessmentGate(ctx,{ALLOWED_HOSTS:hosts.join(','),RADAR_TOKEN:'test-only'});
 const call=(path,n,host=hosts[0])=>gate.fetch(new Request('https://gate.internal/'+path,{method:'POST',body:JSON.stringify({host,visitor:n.toString(16).padStart(64,'0')})}));
 return {db,call};
}
const evidence=host=>new Response(JSON.stringify({success:true,result:{host,pq:true,kex:4588,kexName:'X25519MLKEM768',bugs:{hrrFailure:false,splitClientHello:false,unknownKeyshare:false}}}));
test('parallel admission caps at 500 worldwide and 10 per visitor',async()=>{
 const {db,call}=fixture();
 try{
 const same=await Promise.all(Array.from({length:20},()=>call('admit',1)));
 assert.equal(same.filter(r=>r.status===200).length,10);
 const many=await Promise.all(Array.from({length:600},(_,i)=>call('admit',i+2)));
 assert.equal(many.filter(r=>r.status===200).length,490);
 }finally{db.close();}
});
test('parallel distinct hosts cap active upstream work at three; cache prevents repeat',async()=>{
 const hosts=Array.from({length:20},(_,i)=>'test'+i+'.example.com');
 const {db,call}=fixture(hosts);const original=globalThis.fetch;let active=0,peak=0,total=0;
 globalThis.fetch=async url=>{total++;active++;peak=Math.max(peak,active);await new Promise(r=>setTimeout(r,30));active--;return evidence(new URL(url).searchParams.get('host'));};
 try{
 const responses=await Promise.all(hosts.map((h,i)=>call('reserve',i+1,h)));
 assert.equal(responses.filter(r=>r.status===200).length,3);assert.equal(peak,3);assert.equal(total,3);
 const cached=await call('reserve',99,hosts[0]);assert.equal((await cached.json()).cached,true);assert.equal(total,3);
 }finally{globalThis.fetch=original;db.close();}
});
test('same host burst starts one upstream call; per visitor limit includes cache',async()=>{
 const {db,call}=fixture();const original=globalThis.fetch;let total=0;
 globalThis.fetch=async url=>{total++;await new Promise(r=>setTimeout(r,30));return evidence(new URL(url).searchParams.get('host'));};
 try{
 const responses=await Promise.all(Array.from({length:40},(_,i)=>call('reserve',i+1)));
 assert.equal(responses.filter(r=>r.status===200).length,1);assert.equal(total,1);
 for(let i=0;i<3;i++)assert.equal((await call('reserve',999)).status,200);
 assert.equal((await call('reserve',999)).status,429);
 }finally{globalThis.fetch=original;db.close();}
});
test('daily upstream budget is not exceeded across distinct hosts',async()=>{
 const hosts=Array.from({length:110},(_,i)=>'test'+i+'.example.com');
 const {db,call}=fixture(hosts);const original=globalThis.fetch;let total=0;
 globalThis.fetch=async url=>{total++;return evidence(new URL(url).searchParams.get('host'));};
 try{for(let i=0;i<hosts.length;i++){const response=await call('reserve',i+1,hosts[i]);assert.equal(response.status,i<100?200:429);}assert.equal(total,100);}
 finally{globalThis.fetch=original;db.close();}
});
test('upstream failure opens breaker; invalid target never reaches upstream',async()=>{
 const {db,call}=fixture();const original=globalThis.fetch;let total=0;
 globalThis.fetch=async()=>{total++;return new Response('unavailable',{status:503});};
 try{assert.equal((await call('reserve',1,'other.example.com')).status,400);assert.equal(total,0);assert.equal((await call('reserve',1)).status,503);assert.equal((await call('reserve',2)).status,503);assert.equal(total,1);}
 finally{globalThis.fetch=original;db.close();}
});
