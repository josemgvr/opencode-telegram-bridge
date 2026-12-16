import { test } from 'node:test'
import assert from 'node:assert/strict'
import { enforcePermission, type PermissionEvaluation } from '../plugins/away-mode/permission-guard.ts'
import { mkdtempSync, mkdirSync, symlinkSync, rmSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { setup, signWire, verifyWire, type Context } from '../plugins/away-mode/runtime.ts'
const directory=process.cwd(),root='ses_root',child='ses_child',key=Buffer.from('a'.repeat(64),'hex')
test('firma de respuesta vinculada al contenido, nonce, dirección y tiempo',()=>{
 const nonce='1'.repeat(32),ts='100',data=Buffer.from('{"mode":"normal"}'),sig=signWire(key,'response',nonce,ts,data)
 assert.equal(verifyWire(key,nonce,ts,data,sig),true)
 assert.equal(verifyWire(key,nonce,ts,Buffer.from('{}'),sig),false)
 assert.equal(verifyWire(key,'2'.repeat(32),ts,data,sig),false)
 assert.equal(verifyWire(key,nonce,'101',data,sig),false)
 assert.equal(verifyWire(key,nonce,ts,data,signWire(key,'request',nonce,ts,data)),false)
 assert.equal(verifyWire(key,nonce,ts,data,null),false)
})
test('firma interoperable con Python',()=>{
 const nonce='1'.repeat(32),ts='100',data=Buffer.from('{"mode":"normal"}')
 assert.equal(signWire(key,'response',nonce,ts,data),'23dc33b411d9613183ca0b2c4c9e2d9d48ee1fec7e90ff214356d36e3e787395')
})
function fixture(){
 const tools=new Map<string,any>(),queue:any[]=[],sent:any[]=[],nativeReplies:any[]=[],checks:any[]=[],jobs:any[]=[],generated:any[]=[],admitted:any[]=[];let permissionHook:((e:PermissionEvaluation)=>void)|undefined;let protocol=23,chatAllowed=false,activationMode="away",mode='normal',activeEpoch='epoch1',activationApproved=false,questionApproved=false,corrupt=false,wrongProject=false,httpCode=200,activationId='',closed=false
 const originalFetch=globalThis.fetch;process.env.SDD_REMOTE_CHANNEL_KEY=key.toString('hex')
 globalThis.fetch=async(_url,init)=>{
  const headers=new Headers(init?.headers),nonce=headers.get('X-SDD-Nonce')!,ts=headers.get('X-SDD-Time')!,body=Buffer.from(String(init?.body))
  assert.equal(headers.get('X-SDD-Signature'),signWire(key,'request',nonce,ts,body));assert.equal(headers.has('Authorization'),false)
  const d=JSON.parse(body.toString());sent.push(d);let out:any={}
  if(httpCode!==200)return new Response('',{status:httpCode})
  if(d.op==='diagnose')out={protocol,project_match:!wrongProject}
  else if(d.op==='activation_request'){activationId=d.id;activationMode=d.mode;out={state:'pending'}}
  else if(d.op==='activation_poll'){if(activationApproved&&d.id===activationId){mode=activationMode;out={state:'active',mode,epoch:activeEpoch,summaries:true,chat:chatAllowed,budgets:{}}}else out={state:'rejected'}}
  else if(d.op==='status'||d.op==='heartbeat')out={mode,epoch:activeEpoch}
  else if(d.op==='disable'){mode='normal';out={mode}}
  else if(d.op==='publish')out={state:d.choices?'pending':'notice'}
  else if(d.op==='ask')out={state:'pending'}
  else if(d.op==='poll')out=questionApproved?{state:'claimed',decision:sent.some(x=>x.op==='ask')?'answer':'yes',kind:'scope_change',answer:'Tabla'}:{state:'missing'}
  else if(d.op==='ack')out={state:'applied'}
  else if(d.op==='chat_claim')out=jobs.shift()??{state:'empty'}
  else if(d.op==='chat_check')out={state:mode==='normal'?'missing':'valid'}
  else if(d.op==='chat_finish')out={state:'recorded'}
  else if(d.op==='activation_cancel'||d.op==='cancel')out={state:'expired'}
  const b=Buffer.from(JSON.stringify(out));return new Response(b,{status:200,headers:{'X-SDD-Signature':corrupt?'0'.repeat(64):signWire(key,'response',nonce,ts,b)}})
 }
 const ctx:Context={location:{directory},session:{async get({sessionID}){return {id:sessionID,agent:sessionID===root?'orchestrator':'tester',parentID:sessionID===root?undefined:root,location:{directory}}}},permission:{async hook(name,cb){assert.equal(name,"evaluate");permissionHook=cb;return {dispose(){permissionHook=undefined}}},async assert(i){checks.push(i)}},tool:{async transform(f){f({add(t){tools.set(t.name,t)}})}},event:{async *subscribe({signal}){while(!signal.aborted&&!closed){if(queue.length)yield queue.shift();else await new Promise(r=>setTimeout(r,10))}}}}
 ;(ctx.session as any).prompt=async(input:any)=>{admitted.push(input);return {id:'inbox_demo',sessionID:root,type:'user',delivery:'queue'}}
 // Spy intentionally present even though the plugin interface no longer exposes this capability.
 ;(ctx.permission as any).reply=async(i:any)=>nativeReplies.push(i)
 const signal=new AbortController().signal
 return {ctx,legacyProtocol:()=>protocol=22,evaluate:(e:PermissionEvaluation)=>{assert.ok(permissionHook);permissionHook(e);return e.effect},tools,queue,sent,nativeReplies,checks,jobs,generated,admitted,enableChat:()=>chatAllowed=true,approveActivation:()=>activationApproved=true,approveQuestion:()=>questionApproved=true,corrupt:()=>corrupt=true,wrongProject:()=>wrongProject=true,httpError:(v:number)=>httpCode=v,revoke:()=>{mode='normal';activeEpoch='new_epoch'},call:(name:string,input:any,agent='orchestrator',sessionID=root)=>tools.get(name).execute(input,{sessionID,agent,signal}),restore:()=>{closed=true;globalThis.fetch=originalFetch;delete process.env.SDD_REMOTE_CHANNEL_KEY}}
}
test('sin aprobación humana no se activa; solo Orchestrator raíz',async()=>{
 const f=fixture();let stop:(()=>void)|undefined
 try{stop=await setup(f.ctx);assert.equal(process.env.SDD_REMOTE_CHANNEL_KEY,undefined);assert.match((await f.call('remote_mode',{mode:'away'},'tester',child)).content,/No autorizado/);assert.equal(f.sent.length,0);assert.match((await f.call('remote_mode',{mode:'away'})).content,/sin confirmación/);assert.match((await f.call('remote_status',{})).content,/normal/);assert.ok(f.sent.some(x=>x.op==='activation_request'));assert.ok(!f.sent.some(x=>x.op==='activate'))}finally{stop?.();f.restore()}
})
test('respuesta falsa de servidor no activa',async()=>{
 const f=fixture();let stop:(()=>void)|undefined
 try{f.approveActivation();f.corrupt();stop=await setup(f.ctx);assert.match((await f.call('remote_mode',{mode:'away'})).content,/no disponible/);assert.match((await f.call('remote_status',{})).content,/SIGNATURE/)}finally{stop?.();f.restore()}
})
test('activación, consulta humana, aviso de permiso sin reply nativo y revocación',async()=>{
 const f=fixture();let stop:(()=>void)|undefined
 try{f.approveActivation();f.approveQuestion();stop=await setup(f.ctx);assert.match((await f.call('remote_mode',{mode:'away'})).content,/activo por confirmación humana/);assert.match((await f.call('remote_question',{kind:'scope_change',summary:'¿Mantener la opción A?'})).content,/SÍ/);f.queue.push({type:'permission.asked',id:'evt_1',data:{sessionID:child,id:'per_one',command:'secret'}});for(let i=0;i<100&&!f.sent.some(x=>x.kind==='permission_request');i++)await new Promise(r=>setTimeout(r,10));const p=f.sent.find(x=>x.kind==='permission_request');assert.ok(p);assert.equal(p.choices,false);assert.equal(p.text,'');assert.equal(p.agent,'tester');assert.ok(!JSON.stringify(p).includes('secret'));assert.equal(f.nativeReplies.length,0);f.revoke();assert.match((await f.call('remote_status',{})).content,/normal/)}finally{stop?.();f.restore()}
})

test('diagnóstico normal autenticado no solicita activación',async()=>{const f=fixture();let stop:(()=>void)|undefined;try{stop=await setup(f.ctx);assert.match((await f.call('remote_status',{})).content,/autenticado.*modo normal/);assert.deepEqual(f.sent.map(x=>x.op),['diagnose','status']);assert.equal(f.nativeReplies.length,0)}finally{stop?.();f.restore()}})
test('diagnóstico distingue proyecto y HTTP sin activar',async()=>{const f=fixture();let stop:(()=>void)|undefined;try{stop=await setup(f.ctx);f.wrongProject();assert.match((await f.call('remote_status',{})).content,/PROJECT/);assert.match((await f.call('remote_mode',{mode:'notify'})).content,/PROJECT/);assert.ok(f.sent.every(x=>x.op==='diagnose'));f.httpError(403);assert.match((await f.call('remote_status',{})).content,/HTTP_403/);f.httpError(400);assert.match((await f.call('remote_status',{})).content,/HTTP_400/)}finally{stop?.();f.restore()}})

test('guard activo incluso sin modo remoto: shell automático pasa a ask',async()=>{
 const f=fixture();let stop:(()=>void)|undefined
 try{stop=await setup(f.ctx);assert.equal(f.evaluate({action:'shell',resources:['npm run build'],effect:'allow'}),'ask');assert.equal(f.evaluate({action:'shell',resources:['python run.py'],effect:'deny'}),'deny');assert.equal(f.evaluate({action:'edit',resources:['TeLeGrAm-BrIdGe/remote.py'],effect:'allow'}),'deny');assert.equal(f.sent.length,0)}finally{stop?.();f.restore()}
})
test('sin hook de permisos no se inicia el plugin',async()=>{
 const f=fixture();try{(f.ctx.permission as any).hook=undefined;await assert.rejects(setup(f.ctx),/permission.hook/);assert.equal(f.sent.length,0)}finally{f.restore()}
})
test('guard protege puente, scripts y configs; respeta edición de código normal',()=>{
 const dir=mkdtempSync(path.join(os.tmpdir(),'sdd23-'))
 try{
  const check=(action:string,...resources:string[])=>{const e:PermissionEvaluation={action,resources,effect:'allow'};enforcePermission(e,dir);return e.effect}
  for(const target of ['telegram-bridge/remote.py','nested/TELEGRAM-BRIDGE/security.py','TeLeGrAm-BrIdGe\\start.ps1','.opencode/agents/implementer.md','frontend/package.json','frontend/VITE.CONFIG.TS','sample/pyproject.toml','scripts/build.py','nested/start.CMD','src/foo.ps1','../outside.py','src/file.py:stream','src/file.py.'])assert.equal(check('edit',target),'deny',target)
  assert.equal(check('read','telegram-bridge/remote.py'),'deny');assert.equal(check('edit','src/normal.py'),'allow');assert.equal(check('edit','src/normal.py','frontend/package.json'),'deny');assert.equal(check('read','frontend/package.json'),'allow');assert.equal(check('edit'),'deny')
 }finally{rmSync(dir,{recursive:true,force:true})}
})
test('guard resuelve alias y padres existentes, incluso para nuevos archivos',()=>{
 const dir=mkdtempSync(path.join(os.tmpdir(),'sdd23-link-')),outside=mkdtempSync(path.join(os.tmpdir(),'sdd23-out-'))
 try{
  mkdirSync(path.join(dir,'telegram-bridge'));writeFileSync(path.join(dir,'telegram-bridge','remote.py'),'fixture')
  symlinkSync(path.join(dir,'telegram-bridge'),path.join(dir,'alias'),'junction');symlinkSync(outside,path.join(dir,'out'),'junction')
  for(const resource of ['alias/remote.py','alias/new/other.py','out/new.py']){const e:PermissionEvaluation={action:'edit',resources:[resource],effect:'allow'};enforcePermission(e,dir);assert.equal(e.effect,'deny',resource)}
 }finally{rmSync(dir,{recursive:true,force:true});rmSync(outside,{recursive:true,force:true})}
})

test('una versión anterior del puente no activa el modo remoto',async()=>{
 const f=fixture();let stop:(()=>void)|undefined
 try{f.legacyProtocol();f.approveActivation();stop=await setup(f.ctx);assert.match((await f.call('remote_status',{})).content,/PROTOCOL/);assert.match((await f.call('remote_mode',{mode:'away'})).content,/PROTOCOL/);assert.ok(f.sent.every(x=>x.op==='diagnose'));assert.equal(f.admitted.length,0)}finally{stop?.();f.restore()}
})

test('consulta con opciones y recomendación devuelve respuesta ligada a la consulta',async()=>{
 const f=fixture();let stop:(()=>void)|undefined
 try{f.approveActivation();f.approveQuestion();stop=await setup(f.ctx);await f.call('remote_mode',{mode:'away'});const r=await f.call('remote_question',{kind:'scope_change',format:'options',summary:'¿Qué formato de informe elegimos?',options:['Texto','Tabla'],recommendation:'Tabla',reason:'Facilita comparar valores.'});assert.match(r.content,/Tabla/);assert.match(r.content,/No amplía permisos nativos/);const q=f.sent.find(x=>x.op==='ask');assert.equal(q.recommendation,'Tabla');assert.deepEqual(q.options,['Texto','Tabla']);assert.ok(f.sent.some(x=>x.op==='ack'&&x.id===q.id));assert.equal(f.nativeReplies.length,0)}finally{stop?.();f.restore()}
})
