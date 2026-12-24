import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createRelay} from '../server.mjs';
import vm from 'node:vm';
test('网页原始脚本实际调用 HTTP：短码、保护密码、旧长码和链接',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'relay-ui-'));const app=createRelay({dataDir:dir});await new Promise(r=>app.server.listen(0,'127.0.0.1',r));const base='http://127.0.0.1:'+app.server.address().port;
 const script=readFileSync(new URL('../public/index.html',import.meta.url),'utf8').match(/<script>([\s\S]*?)<\/script>/)[1];
 const elements=new Map(),storage=new Map();let clipboard='';
 function el(){return {value:'',textContent:'',hidden:false,disabled:false,children:[],classList:{add(){},remove(){},toggle(){}},addEventListener(){},focus(){},replaceChildren(){this.children=[]},append(...args){this.children.push(...args)}}}
 const $=id=>{if(!elements.has(id))elements.set(id,el());return elements.get(id)};
 $('pickupMode').value='short';$('ttl').value='3600';$('receiveResult').hidden=true;
 const ctx={document:{getElementById:$,createElement:el,addEventListener(){},body:el()},crypto,TextEncoder,TextDecoder,Uint8Array,DataView,Blob,URL,location:{origin:base,hash:'',pathname:'/'},navigator:{clipboard:{writeText:async t=>{clipboard=t}}},history:{replaceState(){}},sessionStorage:{getItem:k=>storage.get(k),setItem:(k,v)=>storage.set(k,v),removeItem:k=>storage.delete(k)},fetch:(u,o)=>fetch(base+u,o),setInterval(){},setTimeout,console};
 vm.createContext(ctx);vm.runInContext(script,ctx);
 try{
  for(const [mode,pw,text] of [['short','','短码测试'],['protected','私密口令','保护密码测试'],['long','','长码旧格式']]){
   $('pickupMode').value=mode;$('pickupMode').onchange();$('protection').value=pw;$('content').value=text;
   await $('send').onclick();assert.equal($('sendStatus').textContent,'已投递。');
   const code=$('code').textContent;assert.match(code,mode==='long'?/^[a-f0-9]{4}(?:-[a-f0-9]{4}){5}$/:/^T-[2-9A-HJ-NP-Z]{5}$/);
   await $('copyLink').onclick();assert.equal(clipboard,base+'/#'+code);
   $('pickup').value=code.toLowerCase().replaceAll('-','');$('receivePassword').value=mode==='protected'?'错':'';
   if(pw){await $('retrieve').onclick();assert.match($('receiveStatus').textContent,/保护密码不正确/);$('receivePassword').value=pw;}
   await $('retrieve').onclick();assert.equal($('receivedText').textContent,text);assert.match($('receiveStatus').textContent,/领取完成/);
   $('pickup').value=code;await $('retrieve').onclick();assert.match($('receiveStatus').textContent,/无效、已领取或已过期/);
  }
  assert.equal((await(await fetch(base+'/api/stats')).json()).transfers,3);
 }finally{await app.close();rmSync(dir,{recursive:true,force:true})}
});
