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
