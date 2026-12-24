import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes, createHash, createCipheriv, createDecipheriv } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { createRelay } from '../server.mjs';
const digest=s=>createHash('sha256').update(s).digest();
const idFor=code=>digest('拾件:索引:'+code).toString('hex');
const token=()=>randomBytes(32).toString('hex');
function pack(text,binary){
  const code=randomBytes(12).toString('hex'),id=idFor(code);
  const meta=Buffer.from(JSON.stringify({v:1,text,files:binary?[{name:'任意格式.bin',size:binary.length}]:[]}));
  const length=Buffer.alloc(4);length.writeUInt32BE(meta.length);
  const nonce=randomBytes(12),cipher=createCipheriv('aes-256-gcm',digest('拾件:加密:'+code),nonce);
  const encrypted=Buffer.concat([nonce,cipher.update(Buffer.concat([length,meta,binary||Buffer.alloc(0)])),cipher.final(),cipher.getAuthTag()]);
  return {code,id,encrypted,text,binary};
}
function unpack(p,bytes){
  const a=Buffer.from(bytes),dec=createDecipheriv('aes-256-gcm',digest('拾件:加密:'+p.code),a.subarray(0,12));
  dec.setAuthTag(a.subarray(-16));const data=Buffer.concat([dec.update(a.subarray(12,-16)),dec.final()]);
  const n=data.readUInt32BE(0);
  assert.equal(JSON.parse(data.subarray(4,4+n)).text,p.text);
  assert.deepEqual(data.subarray(4+n),p.binary||Buffer.alloc(0));
}
test('真实 HTTP 文件与文本、竞争领取、销毁、持久统计和清理',async t=>{
 const dir=mkdtempSync(join(tmpdir(),'shijian-test-'));let now=Date.now(),app,base;
 const open=async()=>{
   app=createRelay({dataDir:dir,clock:()=>now,cleanupMs:50,dailyLimit:10});
   await new Promise((res,rej)=>{app.server.once('error',rej);app.server.listen(0,'127.0.0.1',res)});
   base='http://127.0.0.1:'+app.server.address().port;
 };
 const db=fn=>{const d=new DatabaseSync(join(dir,'relay.sqlite'));try{return fn(d)}finally{d.close()}};
 const list=()=>readdirSync(join(dir,'objects'));
 const req=(url,init={})=>fetch(base+url,init);
 const stats=async()=>{const r=await req('/api/stats');assert.equal(r.status,200);return (await r.json()).transfers};
 const upload=(p)=>req('/api/deposit',{method:'POST',headers:{'X-Parcel-ID':p.id,'X-TTL':'3600','Content-Type':'application/octet-stream'},body:p.encrypted});
 const post=(path,j,headers={})=>req(path,{method:'POST',headers:{'Content-Type':'application/json',...headers},body:JSON.stringify(j)});
 await open();
 try{
   let html=await (await req('/')).text();assert.match(html,/已传递信息/);new Function(html.match(/<script>([\s\S]*?)<\/script>/)[1]);
   assert.equal(await stats(),0);
   const first=pack('中文文本 + 二进制 / E2E',randomBytes(20_000_000)),a=token(),b=token();
   assert.equal((await upload(first)).status,201);assert.equal(await stats(),0);assert.equal(list().length,1);
   assert.deepEqual(readFileSync(join(dir,'objects',first.id+'.bin')),first.encrypted);
   let responses=await Promise.all([post('/api/receive',{id:first.id,claim:a}),post('/api/receive',{id:first.id,claim:b})]);
   assert.deepEqual(responses.map(x=>x.status).sort((x,y)=>x-y),[200,404]);
   let winner=responses[0].status===200?a:b,loser=winner===a?b:a;
   let returned=await responses.find(x=>x.status===200).arrayBuffer();unpack(first,returned);
   assert.equal((await post('/api/finish',{id:first.id,claim:loser})).status,404);
   assert.equal(await stats(),0);
   let finishes=await Promise.all([post('/api/finish',{id:first.id,claim:winner}),post('/api/finish',{id:first.id,claim:winner})]);
   assert.deepEqual(finishes.map(r=>r.status),[200,200]);
   assert.equal(list().length,0);assert.equal(db(d=>d.prepare('SELECT COUNT(*) AS n FROM parcels').get().n),0);assert.equal(await stats(),1);
   assert.equal((await post('/api/receive',{id:first.id,claim:winner})).status,404);
   assert.equal((await post('/api/finish',{id:first.id,claim:winner})).status,200);assert.equal(await stats(),1);
   const second=pack('重启后仍可以领取');
   assert.equal((await upload(second)).status,201);
   await app.close();await open();assert.equal(await stats(),1);
   let c=token(),r=await post('/api/receive',{id:second.id,claim:c});assert.equal(r.status,200);unpack(second,await r.arrayBuffer());
   assert.equal((await post('/api/finish',{id:second.id,claim:c})).status,200);assert.equal(await stats(),2);
   const expired=pack('超时自动销毁');assert.equal((await upload(expired)).status,201);now+=3_600_001;
   assert.equal((await post('/api/receive',{id:expired.id,claim:token()})).status,404);
   for(let i=0;list().length&&i<20;i++)await new Promise(r=>setTimeout(r,30));
   assert.equal(list().length,0);assert.equal(db(d=>d.prepare('SELECT COUNT(*) AS n FROM parcels').get().n),0);assert.equal(await stats(),2);
   assert.equal((await post('/api/receive',{id:'../../etc/passwd',claim:token()})).status,404);
   assert.equal((await post('/api/receive',{id:expired.id,claim:token()},{Origin:'https://other.example'})).status,403);
   let bad=await req('/api/receive',{method:'POST',body:'not json'});assert.equal(bad.status,400);
   assert.equal((await req('/api/deposit',{method:'POST',headers:{'X-Parcel-ID':'bad','X-TTL':'3600'},body:Buffer.alloc(70)})).status,413);
   await app.close();await open();assert.equal(await stats(),2);assert.equal(list().length,0);
 }finally{await app?.close().catch(()=>{});rmSync(dir,{recursive:true,force:true});}
});
