import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,createCipheriv,createDecipheriv} from 'node:crypto';
import {mkdtempSync,rmSync,readFileSync,readdirSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {createRelay} from '../server.mjs';
const token=()=>randomBytes(32).toString('hex');
test('多用户同码竞争、短码密码、上传授权、旧接口不可绕过、销毁与持久计数',async()=>{
  const dir=mkdtempSync(join(tmpdir(),'short-relay-'));let app,base;const codes=['T-ABCDE','T-ABCDE','T-FGHJK','I-MNPQR'];
  async function start(){app=createRelay({dataDir:dir,generateShortCode:()=>codes.shift(),dailyLimit:10});await new Promise(r=>app.server.listen(0,'127.0.0.1',r));base='http://127.0.0.1:'+app.server.address().port}
  const post=(url,obj)=>fetch(base+url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(obj)});
  const pair=(password='',prefix='T')=>{const key=token(),nonce=randomBytes(12),c=createCipheriv('aes-256-gcm',Buffer.from(key,'hex'),nonce),data=Buffer.from('拾件新版实际文件字节与文本');return {key,password,prefix,data,body:Buffer.concat([nonce,c.update(data),c.final(),c.getAuthTag()])}};
  const prep=async p=>{const r=await post('/api/short/prepare',{prefix:p.prefix,key:p.key,password:p.password,ttl:3600,size:p.body.length});assert.equal(r.status,201);return r.json()};
  const upload=(p,q,t=q.uploadToken)=>fetch(base+'/api/deposit',{method:'POST',headers:{'X-Parcel-ID':q.id,'X-TTL':'3600','X-Upload-Token':t},body:p.body});
  const open=(q,claim,pw='')=>post('/api/short/open',{code:q.code,claim,password:pw});
  const stats=async()=> (await(await fetch(base+'/api/stats')).json()).transfers;
  const get=(q,claim)=>post('/api/receive',{id:q.id,claim});
  const finish=(q,claim)=>post('/api/finish',{id:q.id,claim});
  try{
   await start();const a=pair('测试口令'),b=pair();
   const [pa,pb]=await Promise.all([prep(a),prep(b)]);assert.notEqual(pa.code,pb.code);assert.notEqual(pa.id,pb.id);
   assert.equal((await upload(a,pa,token())).status,404);
   assert.equal((await upload(a,pa)).status,201);assert.equal((await upload(b,pb)).status,201);
   assert.equal(await stats(),0);
   await app.close();await start();
   const claim=token();assert.equal((await get(pa,claim)).status,404);
   assert.equal((await open(pa,claim,'错误')).status,401);assert.equal((await open(pa,claim)).status,401);
   let r=await open(pa,claim,a.password);assert.equal(r.status,200);let j=await r.json();assert.equal(j.key,a.key);
   assert.equal((await open(pa,token(),a.password)).status,404);
   r=await get(pa,claim);assert.equal(r.status,200);const bytes=Buffer.from(await r.arrayBuffer());const d=createDecipheriv('aes-256-gcm',Buffer.from(j.key,'hex'),bytes.subarray(0,12));d.setAuthTag(bytes.subarray(-16));assert.deepEqual(Buffer.concat([d.update(bytes.subarray(12,-16)),d.final()]),a.data);
   assert.equal((await finish(pa,claim)).status,200);assert.equal((await finish(pa,claim)).status,200);assert.equal(await stats(),1);assert.equal((await open(pa,claim,a.password)).status,404);
   const c=token();r=await open(pb,c);assert.equal(r.status,200);assert.equal((await r.json()).key,b.key);r=await get(pb,c);assert.equal(r.status,200);assert.deepEqual(Buffer.from(await r.arrayBuffer()),b.body);assert.equal((await finish(pb,c)).status,200);
   assert.equal(await stats(),2);const db=new DatabaseSync(join(dir,'relay.sqlite'));assert.equal(db.prepare('select count(*) n from parcels').get().n,0);assert.equal(db.prepare('select count(*) n from short_parcels').get().n,0);db.close();assert.equal(readdirSync(join(dir,'objects')).length,0);
   const html=await(await fetch(base+'/')).text();assert.match(html,/短码 \+ 保护密码/);const script=html.match(/<script>([\s\S]*?)<\/script>/)[1];new Function(script);
   const pure=script.slice(0,script.indexOf('function modeChange'));const api=new Function(pure+';return {normalize,validCode,prefixFor,displayCode};')();
   assert.equal(api.normalize('t 7k4m2'),'T-7K4M2');assert.equal(api.validCode('T-7K4M2'),true);
   assert.equal(api.validCode('T-0K4M2'),false);assert.equal(api.prefixFor('测试',[]),'T');assert.equal(api.prefixFor('',[{name:'photo.jpg',type:''}]),'I');assert.equal(api.prefixFor('',[{name:'a.pdf',type:''}]),'D');assert.equal(api.prefixFor('文字',[{name:'a.pdf',type:''}]),'M');
  }finally{await app?.close().catch(()=>{});rmSync(dir,{recursive:true,force:true})}
});
