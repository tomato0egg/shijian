import http from 'node:http';
import { randomBytes, createHmac, createCipheriv, createDecipheriv, timingSafeEqual } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { createReadStream, createWriteStream, readFileSync, mkdirSync, readdirSync, unlinkSync, renameSync, statSync, writeFileSync, existsSync } from 'node:fs';
import { pipeline } from 'node:stream/promises';
import { Transform } from 'node:stream';
import { resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root=fileURLToPath(new URL('.',import.meta.url));
const MB=1_000_000, MAX=100*MB+65536, ID=/^[a-f0-9]{64}$/;
const headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY','X-Robots-Tag':'noindex, nofollow'};
const html=readFileSync(join(root,'public','index.html'));
const schema=readFileSync(join(root,'schema.sql'),'utf8');
const ALPHABET='23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
const SHORT=/^[TIDVAZMF]-[2-9A-HJ-NP-Z]{5}$/;
const randomCode=prefix=>prefix+'-'+Array.from(randomBytes(5),v=>ALPHABET[v&31]).join('');
const safeError=new Error('请求格式错误。');
const valid=(x)=>typeof x==='string'&&ID.test(x);
function int(v,def,min,max){if(v===undefined||v==='')return def;const n=Number(v);if(!Number.isSafeInteger(n)||n<min||n>max)throw new Error('配置数值不合法：'+v);return n;}
function json(res,status,data){if(res.destroyed||res.headersSent)return;const b=Buffer.from(JSON.stringify(data));res.writeHead(status,{...headers,'Content-Type':'application/json; charset=utf-8','Content-Length':b.length});res.end(b);}
function fail(res,status,error){json(res,status,{error});}
const unavailable=res=>fail(res,404,'取件码无效、已领取或已过期。');
function unlink(path){try{unlinkSync(path)}catch(e){if(e.code!=='ENOENT')throw e}}
async function readJSON(req){
  const declared=Number(req.headers['content-length']??0);
  if(declared>4096){req.resume();throw safeError;}
  const parts=[];let n=0;
  for await(const chunk of req){n+=chunk.length;if(n>4096){req.destroy();throw safeError;}parts.push(chunk);}
  try{const j=JSON.parse(Buffer.concat(parts).toString('utf8'));if(!j||typeof j!=='object'||Array.isArray(j))throw safeError;return j;}catch{throw safeError;}
}
export function createRelay({dataDir=process.env.DATA_DIR||join(root,'data'),publicOrigin=process.env.PUBLIC_ORIGIN||'',capacityMB=int(process.env.CAPACITY_MB,500,100,50000),dailyLimit=int(process.env.DAILY_LIMIT,60,1,10000),cleanupMs=60_000,clock=Date.now,generateShortCode=randomCode}={}){
  let origin='';if(publicOrigin){const u=new URL(publicOrigin);if(!['https:','http:'].includes(u.protocol)||u.username||u.password||u.pathname!=='/'||u.search||u.hash)throw new Error('PUBLIC_ORIGIN 必须是网站根地址');origin=u.origin;}
  const data=resolve(dataDir),objects=join(data,'objects');mkdirSync(objects,{recursive:true,mode:0o700});
  const db=new DatabaseSync(join(data,'relay.sqlite'));
  db.exec('PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA secure_delete=ON; PRAGMA foreign_keys=ON;');db.exec(schema);
  const masterPath=join(data,'short-master.key');
  if(!existsSync(masterPath)){
    if(db.prepare('SELECT 1 FROM short_parcels LIMIT 1').get())throw new Error('短码密钥缺失，拒绝启动以保护现有包裹');
    try{writeFileSync(masterPath,randomBytes(32),{flag:'wx',mode:0o600})}catch(e){if(e.code!=='EEXIST')throw e;}
  }
  const master=readFileSync(masterPath);if(master.length!==32)throw new Error('短码密钥损坏');
  const mac=(kind,value)=>createHmac('sha256',master).update(kind+'\0'+value).digest('hex');
  const eq=(a,b)=>typeof a==='string'&&typeof b==='string'&&a.length===64&&b.length===64&&timingSafeEqual(Buffer.from(a,'hex'),Buffer.from(b,'hex'));
  const wrap=(key,id)=>{const nonce=randomBytes(12),c=createCipheriv('aes-256-gcm',master,nonce);c.setAAD(Buffer.from(id));return Buffer.concat([nonce,c.update(Buffer.from(key,'hex')),c.final(),c.getAuthTag()]).toString('hex')};
  const unwrap=(value,id)=>{const b=Buffer.from(value,'hex'),d=createDecipheriv('aes-256-gcm',master,b.subarray(0,12));d.setAAD(Buffer.from(id));d.setAuthTag(b.subarray(-16));return Buffer.concat([d.update(b.subarray(12,-16)),d.final()]).toString('hex')};
  let attemptsWindow=0,attempts=0;const badAttempts=new Map();
  function allowShort(id){const now=clock();if(now-attemptsWindow>=60000||now<attemptsWindow||!attemptsWindow){attemptsWindow=now;attempts=0;badAttempts.clear()}if(++attempts>30)return false;return (badAttempts.get(id)||0)<6;}
  function markBad(id){if(badAttempts.size<30||badAttempts.has(id))badAttempts.set(id,(badAttempts.get(id)||0)+1);}

  const dbPath=id=>join(objects,id+'.bin'),partPath=id=>join(objects,id+'.part');
  const activeUploads=new Set(),activeDownloads=new Map();
  function txn(fn){db.exec('BEGIN IMMEDIATE');try{const r=fn();db.exec('COMMIT');return r}catch(e){db.exec('ROLLBACK');throw e}}
  function remove(id){
    if(!valid(id))throw new Error('bad id');
    // Keep metadata until files are actually removed. On crash, the deleting
    // state is retried at startup. Counter and row deletion are one transaction.
    unlink(dbPath(id));unlink(partPath(id));
    txn(()=>{
      db.prepare("INSERT INTO counters(key,n) SELECT 'transfers',1 FROM parcels WHERE id=? AND state='deleting' ON CONFLICT(key) DO UPDATE SET n=n+1").run(id);
      db.prepare('DELETE FROM parcels WHERE id=?').run(id);
    });
  }
  function cleanup(){
    const now=clock();let removed=0,errors=0;
    const candidates=db.prepare("SELECT id FROM parcels WHERE state='deleting' OR expires<=? OR (state='claiming' AND claim_until<=?) OR (state='uploading' AND created<=?)").all(now,now,now-1800000);
    for(const {id} of candidates){if(activeUploads.has(id)||activeDownloads.has(id))continue;try{remove(id);removed++;}catch{errors++;}}
    db.prepare("DELETE FROM counters WHERE key LIKE 'day:%' AND key<?").run('day:'+new Date(now-2*86400000).toISOString().slice(0,10));
    if(errors)console.warn('清理待重试数量：',errors);
    return {removed,errors};
  }
  // This architecture is deliberately single-process. Restore after an interrupted
  // upload/finalization, without reading user content or logging parcel identifiers.
  for(const {id} of db.prepare("SELECT id FROM parcels WHERE state='uploading' OR state='deleting'").all()){try{remove(id)}catch{console.warn('启动清理有待重试的记录')}}
  for(const file of readdirSync(objects)){const m=/^([a-f0-9]{64})\.(bin|part)$/.exec(file);if(m&&!db.prepare('SELECT 1 FROM parcels WHERE id=?').get(m[1])){try{unlink(join(objects,file))}catch{console.warn('启动清理有待重试的文件')}}}
  cleanup();
  const timer=setInterval(()=>{try{cleanup()}catch{console.warn('定时清理未完成，下次自动重试')}},cleanupMs);timer.unref();
  async function prepareShort(req,res){
    const {prefix,key,password='',size,ttl}=await readJSON(req);
    if(!/^[TIDVAZMF]$/.test(prefix)||!valid(key)||typeof password!=='string'||password.length>128||![3600,86400,259200].includes(ttl)||!Number.isSafeInteger(size)||size<32||size>MAX)return fail(res,400,'短码参数无效。');
    cleanup();const now=clock(),day='day:'+new Date(now).toISOString().slice(0,10);
    const out=txn(()=>{
      if((db.prepare('SELECT n FROM counters WHERE key=?').get(day)?.n||0)>=dailyLimit)return {status:429};
      const {total,n}=db.prepare('SELECT COALESCE(SUM(size),0) total,COUNT(*) n FROM parcels').get();
      if(total+size>capacityMB*MB||n>=200)return {status:503};
      for(let i=0;i<64;i++){
        const code=generateShortCode(prefix);if(!SHORT.test(code)||code[0]!==prefix)throw new Error('bad short generator');
        const id=mac('lookup',code);if(db.prepare('SELECT 1 FROM parcels WHERE id=?').get(id))continue;
        const uploadToken=randomBytes(32).toString('hex'),expires=now+ttl*1000;
        db.prepare("INSERT INTO parcels(id,size,expires,state,created) VALUES(?,?,?,'uploading',?)").run(id,size,expires,now);
        db.prepare('INSERT INTO short_parcels(id,wrapped_key,password_mac,upload_mac) VALUES(?,?,?,?)').run(id,wrap(key,id),password?mac('password:'+id,password):null,mac('upload:'+id,uploadToken));
        db.prepare('INSERT INTO counters(key,n) VALUES(?,1) ON CONFLICT(key) DO UPDATE SET n=n+1').run(day);
        return {status:201,code,id,uploadToken,expires};
      }
      return {status:503};
    });
    if(out.status!==201)return fail(res,out.status,'当前短码或容量暂不可用，请稍后重试。');
    json(res,201,{code:out.code,id:out.id,uploadToken:out.uploadToken,expires:out.expires});
  }
  async function openShort(req,res){
    const {code,claim,password=''}=await readJSON(req);
    if(typeof code!=='string'||!SHORT.test(code)||!valid(claim)||typeof password!=='string'||password.length>128)return unavailable(res);
    const id=mac('lookup',code);
    if(!allowShort(id))return fail(res,429,'尝试次数过多，请一分钟后再试。');
    const row=db.prepare('SELECT s.wrapped_key,s.password_mac,p.state,p.claim,p.claim_until,p.expires FROM short_parcels s JOIN parcels p ON p.id=s.id WHERE s.id=?').get(id);
    const now=clock();
    if(!row||row.expires<=now||!(row.state==='ready'||(row.state==='claiming'&&row.claim===claim&&row.claim_until>now))){markBad(id);return unavailable(res);}
    if(row.password_mac&&!eq(row.password_mac,mac('password:'+id,password))){markBad(id);return fail(res,401,'取件码或保护密码不正确。');}
    const key=unwrap(row.wrapped_key,id);
    const lock=db.prepare("UPDATE parcels SET state='claiming',claim=?,claim_until=CASE WHEN state='ready' THEN MIN(expires,?) ELSE claim_until END WHERE id=? AND expires>? AND (state='ready' OR (state='claiming' AND claim=? AND claim_until>?))").run(claim,now+600000,id,now,claim,now);
    if(lock.changes!==1)return unavailable(res);
    json(res,200,{id,key});
  }
  async function upload(req,res){
    const id=req.headers['x-parcel-id'],ttl=Number(req.headers['x-ttl']),size=Number(req.headers['content-length']);
    if(!valid(id)||![3600,86400,259200].includes(ttl)||!Number.isSafeInteger(size)||size<32||size>MAX){req.resume();return fail(res,413,'文件或参数不符合限制（单包最多100MB）。')}
    if(activeUploads.size>=4){req.resume();return fail(res,429,'当前有较多投递，请稍后重试。')}
    cleanup();const now=clock(),day='day:'+new Date(now).toISOString().slice(0,10);
    let outcome;
    const prepared=db.prepare('SELECT s.upload_mac,p.state,p.size,p.expires FROM short_parcels s JOIN parcels p ON p.id=s.id WHERE s.id=?').get(id);
    if(prepared){
      const token=req.headers['x-upload-token'];
      if(!valid(token)||!eq(prepared.upload_mac,mac('upload:'+id,token))||prepared.state!=='uploading'||prepared.size!==size||prepared.expires<=now||activeUploads.has(id)){req.resume();return unavailable(res);}
      outcome=201;
    }else if(req.headers['x-upload-token']){req.resume();return unavailable(res);}
    else try{outcome=txn(()=>{
      if(db.prepare('SELECT 1 FROM parcels WHERE id=?').get(id))return 409;
      const daily=db.prepare('SELECT n FROM counters WHERE key=?').get(day)?.n||0;
      if(daily>=dailyLimit)return 429;
      const {total,n}=db.prepare('SELECT COALESCE(SUM(size),0) total,COUNT(*) n FROM parcels').get();
      if(total+size>capacityMB*MB||n>=200)return 503;
      db.prepare("INSERT INTO parcels(id,size,expires,state,created) VALUES(?,?,?,'uploading',?)").run(id,size,now+ttl*1000,now);
      db.prepare('INSERT INTO counters(key,n) VALUES(?,1) ON CONFLICT(key) DO UPDATE SET n=n+1').run(day);return 201;
    })}catch{req.resume();return fail(res,503,'暂时无法保存包裹。')}
    if(outcome!==201){req.resume();return fail(res,outcome,outcome===409?'取件码冲突，请重新存件。':outcome===429?'本站今日投递额度已满。':'中转站容量已满，稍后再试。')}
    activeUploads.add(id);
    try{
      let written=0;
      const meter=new Transform({transform(chunk,_enc,cb){written+=chunk.length;if(written>size||written>MAX)cb(new Error('size limit'));else cb(null,chunk);}});
      await pipeline(req,meter,createWriteStream(partPath(id),{flags:'wx',mode:0o600}));
      if(written!==size||clock()>=(prepared?.expires??now+ttl*1000))throw new Error('size/expiry');
      renameSync(partPath(id),dbPath(id));
      const changed=db.prepare("UPDATE parcels SET state='ready' WHERE id=? AND state='uploading'").run(id).changes;
      if(changed!==1)throw new Error('state');
      json(res,201,{ok:true,expires:prepared?.expires??now+ttl*1000});
    }catch{try{remove(id)}catch{console.warn('上传失败后的清理待重试')}fail(res,500,'投递失败，请重新存件。')}
    finally{activeUploads.delete(id);}
  }
  async function receive(req,res){
    const {id,claim}=await readJSON(req);if(!valid(id)||!valid(claim))return unavailable(res);
    const now=clock();
    const short=db.prepare('SELECT p.state,p.claim FROM short_parcels s JOIN parcels p ON p.id=s.id WHERE s.id=?').get(id);
    if(short&&(short.state!=='claiming'||short.claim!==claim))return unavailable(res);
    const row=db.prepare("UPDATE parcels SET state='claiming',claim=?,claim_until=CASE WHEN state='ready' THEN MIN(expires,?) ELSE claim_until END WHERE id=? AND expires>? AND (state='ready' OR (state='claiming' AND claim=? AND claim_until>?)) RETURNING size,claim_until").get(claim,now+600000,id,now,claim,now);
    if(!row)return unavailable(res);
    let fileSize;try{fileSize=statSync(dbPath(id)).size}catch{return unavailable(res)}
    if(fileSize!==row.size)return fail(res,503,'包裹不完整。');
    activeDownloads.set(id,(activeDownloads.get(id)||0)+1);
    res.writeHead(200,{...headers,'Content-Type':'application/octet-stream','Content-Length':row.size,'X-Claim-Until':row.claim_until});
    try{await pipeline(createReadStream(dbPath(id)),res)}catch{}finally{const count=activeDownloads.get(id)-1;if(count===0)activeDownloads.delete(id);else activeDownloads.set(id,count);}
  }
  async function finish(req,res){
    const {id,claim}=await readJSON(req);if(!valid(id)||!valid(claim))return unavailable(res);
    const row=db.prepare('SELECT state,claim,expires,claim_until FROM parcels WHERE id=?').get(id);
    // Idempotent acknowledgement for a lost response after successful removal.
    if(!row)return json(res,200,{ok:true});
    if(row.claim!==claim||!['claiming','deleting'].includes(row.state))return unavailable(res);
    if(row.state==='claiming'&&(row.expires<=clock()||row.claim_until<=clock()))return unavailable(res);
    // A successful full download can be followed immediately by finish before
    // the server's stream finally handler runs. Allow a short completion window.
    for(let i=0;activeDownloads.has(id)&&i<20;i++)await new Promise(r=>setTimeout(r,10));
    if(activeDownloads.has(id))return fail(res,409,'仍在传输，请稍候重试。');
    const fresh=db.prepare('SELECT state,claim,expires,claim_until FROM parcels WHERE id=?').get(id);
    if(!fresh)return json(res,200,{ok:true});
    if(fresh.claim!==claim||!['claiming','deleting'].includes(fresh.state))return unavailable(res);
    if(fresh.state==='claiming'&&(fresh.expires<=clock()||fresh.claim_until<=clock()))return unavailable(res);
    db.prepare("UPDATE parcels SET state='deleting' WHERE id=? AND claim=?").run(id,claim);
    remove(id);json(res,200,{ok:true});
  }
  const server=http.createServer(async(req,res)=>{
    try{
      // PUBLIC_ORIGIN is the externally visible HTTPS origin when using a proxy.
      const method=req.method,path=new URL(req.url,'http://localhost').pathname;
      if(method==='GET'&&path==='/'){
        res.writeHead(200,{...headers,'Content-Type':'text/html; charset=utf-8','Content-Length':html.length,'Content-Security-Policy':"default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"});return res.end(html);
      }
      if(method==='GET'&&path==='/api/health')return json(res,200,{ok:true});
      if(method==='GET'&&path==='/api/stats')return json(res,200,{transfers:db.prepare("SELECT n FROM counters WHERE key='transfers'").get()?.n||0});
      if(method!=='POST'){req.resume();return fail(res,404,'Not found');}
      const expected=origin||'http://'+req.headers.host;
      if(req.headers.origin&&req.headers.origin!==expected){req.resume();return fail(res,403,'不允许跨站请求。')}
      if(path==='/api/short/prepare')return await prepareShort(req,res);
      if(path==='/api/short/open')return await openShort(req,res);
      if(path==='/api/deposit')return await upload(req,res);
      if(path==='/api/receive')return await receive(req,res);
      if(path==='/api/finish')return await finish(req,res);
      req.resume();return fail(res,404,'Not found');
    }catch(e){if(e===safeError)fail(res,400,e.message);else{console.warn('请求处理失败（不记录内容或取件码）');fail(res,503,'服务暂时不可用，请稍后重试。')}}
  });
  server.requestTimeout=15*60_000;server.headersTimeout=30_000;server.keepAliveTimeout=5_000;server.maxConnections=128;
  async function close(){clearInterval(timer);await new Promise((resolve,reject)=>server.close(e=>e?reject(e):resolve()));db.close();}
  return {server,close,cleanup};
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  const app=createRelay();const host=process.env.HOST||'127.0.0.1',port=int(process.env.PORT,3000,1,65535);
  app.server.listen(port,host,()=>console.log('拾件已启动：http://'+host+':'+port));
  for(const sig of ['SIGINT','SIGTERM'])process.once(sig,()=>{app.close().then(()=>process.exit(0)).catch(()=>process.exit(1));setTimeout(()=>process.exit(1),30000).unref();});
}
