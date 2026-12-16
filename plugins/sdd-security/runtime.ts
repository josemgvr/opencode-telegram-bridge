import { readFileSync, realpathSync } from 'node:fs'
import path from 'node:path'
import { Workspace, asRole, fail, type Role } from './workspace-guard.ts'
import { checkPath, mkdirSafe, verifySearchTree } from './filesystem-guard.ts'
import { checkCommand } from './shell-guard.ts'
import { scrubEnv } from './environment-guard.ts'
import { checkNetwork } from './network-guard.ts'
import { limits, timeout } from './resource-guard.ts'
import { createAudit } from './security-audit.ts'
import { search } from './search.ts'

type Obj=Record<string,unknown>
const obj=(x:unknown):Obj=>x&&typeof x==='object'&&!Array.isArray(x)?x as Obj:{}
const str=(x:unknown)=>typeof x==='string'?x:undefined
const sidOf=(e:Obj)=>str(e.sessionID)??str(obj(e.context).sessionID)
type Registration={dispose?:()=>void|Promise<void>}
type Domain={hook:(name:string,callback:(event:any)=>void|Promise<void>)=>Promise<Registration|void>}
type ToolCtx={sessionID:string;agent?:string;signal:AbortSignal;messageID?:string;id?:string}
type Tool={name:string;description:string;input:Obj;options:Obj;execute:(i:unknown,c:ToolCtx)=>Promise<{content:string}>}
export interface SecurityContext {
  location:{directory:string}
  session:{get(i:{sessionID:string}):Promise<unknown>}
  permission:Domain & {assert(i:{sessionID:string;agent?:string;action:string;resources:string[];save:string[];source?:{type:'tool';messageID:string;id:string}}):Promise<unknown>}
  tool:Domain & {transform(cb:(editor:{add(t:Tool):void})=>void):Promise<Registration|void>}
  shell:Domain
}
const remote=new Set(['remote_mode','remote_status','remote_question','remote_notify','remote_report'])
const docTools=new Set(['read','glob','grep','edit','write','sdd_search','sdd_mkdir','sdd_security_status'])
const controlTools=new Set(['subagent','skill','question','websearch','webfetch','shell'])
const knownPermission=new Set(['read','edit','glob','grep','shell','sdd_search','sdd_mkdir','sdd_security_status','subagent','skill','question','websearch','webfetch'])
function inputPath(i:Obj,required=true){const v=i.path??i.filePath;if(i.path!==undefined&&i.filePath!==undefined&&i.path!==i.filePath)fail('path_ambiguous');if(v===undefined&&required)fail('path_required');return v}
function pattern(v:unknown){if(typeof v!=='string'||!v||v.length>300||/[\\\x00-\x1f]/.test(v)||v.startsWith('/')||v.startsWith('~')||v.split('/').includes('..'))fail('search_pattern');return v}
const toolID=(e:Obj)=>str(e.id)??str(e.callID)??str(e.toolCallID)??str(obj(e.context).callID)
function readSettings(root:string){const p=path.join(root,'.opencode/plugins/sdd-security/security.config.json');const s=JSON.parse(readFileSync(p,'utf8'));if(typeof s.allowProjectChecks!=='boolean'||Object.keys(s).some(k=>k!=='allowProjectChecks'))fail('config_invalid');return s.allowProjectChecks as boolean}
export async function setup(ctx:SecurityContext, options?:{allowProjectChecks?:boolean;auditBase?:string}){
  const ws=new Workspace(ctx.location.directory)
  const allow=options?.allowProjectChecks??readSettings(ws.root)
  if(typeof ctx.permission?.hook!=='function'||typeof ctx.permission?.assert!=='function'||typeof ctx.tool?.hook!=='function'||typeof ctx.tool?.transform!=='function'||typeof ctx.shell?.hook!=='function'||typeof ctx.session?.get!=='function')fail('sdk_hooks_unavailable')
  const audit=createAudit(ws.root,options?.auditBase),registrations:(Registration|void)[]=[]
  let ready=false,closed=false
  let pending:{sid:string;id:string;command:string;cwd:string;role:Role;checked:boolean;started:boolean}|undefined
  async function identity(e:Obj):Promise<{role:Role;sid:string}>{
    const sid=sidOf(e);if(!sid||! /^[A-Za-z0-9_-]{1,160}$/.test(sid))fail('session_unknown')
    const s=obj(await ctx.session.get({sessionID:sid}));const location=obj(s.location).directory
    if(s.id!==sid||typeof location!=='string'||realpathSync(location)!==ws.root)fail('session_external')
    const role=asRole(s.agent);const reported=e.agent??obj(e.context).agent
    if(reported!==undefined&&reported!==role)fail('role_mismatch')
    return {role,sid}
  }
  function active(){if(!ready||closed)fail('guard_not_ready');ws.assertRoot()}
  function checkControl(name:string,role:Role,resources:unknown[]){
    if(remote.has(name)){if(role!=='orchestrator')fail('remote_role');return}
    if(name==='question'||name==='sdd_security_status'){if(role!=='orchestrator')fail('control_role');return}
    if(name==='subagent'){
      if(resources.length!==1||!((role==='orchestrator'&&['planner','implementer','reviewer','tester','docs-researcher','security-reviewer'].includes(String(resources[0])))||(role==='reviewer'&&resources[0]==='docs-researcher')))fail('delegation_role');return
    }
    if(name==='skill')return // exact skill permissions remain native
    if(name==='websearch'||name==='webfetch'){for(const r of resources)checkNetwork(name,r,role);return}
  }
  try{
    registrations.push(await ctx.permission.hook('evaluate',async e=>{
      if(e.effect==='deny')return
      let who:{role:Role;sid:string}|undefined
      try{
        active();who=await identity(e);const {role}=who;const a=String(e.action),rr=e.resources
        if(!Array.isArray(rr)||!rr.length)fail('permission_resources')
        if(!knownPermission.has(a)&&!remote.has(a))fail('permission_unknown')
        if(a==='read'||a==='edit'||a==='sdd_mkdir'||a==='sdd_search')for(const r of rr)checkPath(ws,r,role,a==='sdd_mkdir'?'mkdir':a==='edit'?'edit':'read')
        else if(a==='shell'){
          if(rr.length!==1||!pending||pending.sid!==who.sid||pending.role!==role||rr[0]!==pending.command)fail('shell_no_admission')
          checkCommand(ws,rr[0],pending.cwd,role,allow);pending.checked=true;e.effect='ask';e.message='SDD Security: ejecución de código del proyecto; confirmación local puntual. No permitir siempre.'
        }else if(a==='glob'||a==='grep'){if(role==='docs-researcher')fail('research_search_tool');for(const r of rr)pattern(r)}
        else checkControl(a,role,rr)
      }catch(err){const error=audit.blocked(err,String(e.action),who?.role,who?.sid??sidOf(e));e.effect='deny';e.message=error.message}
    }))
    registrations.push(await ctx.tool.hook('execute.before',async e=>{
      let who:{role:Role;sid:string}|undefined
      try{
        active();who=await identity(e);const {role,sid}=who,name=String(e.tool),i=obj(e.input)
        if(!docTools.has(name)&&!controlTools.has(name)&&!remote.has(name))fail('tool_unknown')
        if(name==='read')checkPath(ws,inputPath(i),role,'read')
        else if(name==='write'||name==='edit')checkPath(ws,inputPath(i),role,'edit')
        else if(name==='sdd_mkdir')checkPath(ws,inputPath(i),role,'mkdir')
        else if(name==='sdd_search')checkPath(ws,inputPath(i,false)??(role==='docs-researcher'?'specs':'.'),role,'read')
        else if(name==='glob'||name==='grep'){
          if(role==='docs-researcher')fail('research_search_tool')
          pattern(i.pattern);if(i.include!==undefined)pattern(i.include)
          verifySearchTree(ws,inputPath(i,false)??'.',role)
          if(i.limit===undefined||typeof i.limit==='number'&&i.limit>limits.maxResults)e.input={...i,limit:limits.maxResults}
        }else if(name==='shell'){
          if(i.background!==undefined&&i.background!==false)fail('shell_background')
          if(i.cwd!==undefined&&i.workdir!==undefined&&i.cwd!==i.workdir)fail('shell_cwd')
          if(pending)fail('shell_parallel_limit')
          const checked=checkCommand(ws,i.command,i.workdir??i.cwd??'.',role,allow);const id=toolID(e)
          if(!id)fail('shell_call_unknown')
          const duration=timeout(i.timeout);e.input={...i,workdir:checked.cwd,timeout:duration,background:false};delete e.input.cwd
          pending={sid,id,command:checked.command,cwd:checked.cwd,role,checked:false,started:false}
        }else if(name==='websearch'||name==='webfetch')checkNetwork(name,name==='websearch'?i.query:i.url,role)
        else if(name==='subagent'){
          const agent=i.agent??i.agentID??i.subagent_type;if(agent!==undefined)checkControl(name,role,[agent]);else if(role!=='orchestrator'&&role!=='reviewer')fail('delegation_role')
        }else if(name!=='skill')checkControl(name,role,['*'])
      }catch(err){throw audit.blocked(err,String(e.tool),who?.role,who?.sid??sidOf(e))}
    }))
    registrations.push(await ctx.shell.hook('create.before',e=>{
      try{
        active();if(!allow||!pending||!pending.checked||pending.started||e.command!==pending.command||typeof e.cwd!=='string'||realpathSync(e.cwd)!==pending.cwd)fail('shell_no_admission')
        checkCommand(ws,e.command,e.cwd,pending.role,allow);e.timeout=timeout(e.timeout)
        if(!e.env||typeof e.env!=='object')fail('shell_env_unknown')
        scrubEnv(e.env);e.shell='/bin/sh';pending.started=true
      }catch(err){throw audit.blocked(err,'shell',pending?.role,pending?.sid)}
    }))
    registrations.push(await ctx.tool.hook('execute.after',e=>{
      if(e.tool==='shell'&&pending&&sidOf(e)===pending.sid&&toolID(e)===pending.id)pending=undefined
    }))
    const assert=async(c:ToolCtx,action:string,resources:string[])=>ctx.permission.assert({sessionID:c.sessionID,agent:c.agent,action,resources,save:[],source:c.messageID&&c.id?{type:'tool',messageID:c.messageID,id:c.id}:undefined})
    const guarded=(name:string,description:string,input:Obj,run:(i:Obj,c:ToolCtx,role:Role)=>Promise<string>):Tool=>({name,description,input,options:{codemode:false},execute:async(i,c)=>{
      let who:{role:Role;sid:string}|undefined
      try{active();who=await identity(c as unknown as Obj);if(c.signal?.aborted)fail('cancelled');return {content:await run(obj(i),c,who.role)}}catch(err){throw audit.blocked(err,name,who?.role,c.sessionID)}
    }})
    const schema=(properties:Obj,required:string[])=>({type:'object',properties,required,additionalProperties:false})
    registrations.push(await ctx.tool.transform(editor=>{
      editor.add(guarded('sdd_mkdir','Crea una carpeta vacía dentro del proyecto, según rol, sin shell.',schema({path:{type:'string'}},['path']),async(i,c,role)=>{
        const t=checkPath(ws,i.path,role,'mkdir');await assert(c,'sdd_mkdir',[t.relative]);if(c.signal?.aborted)fail('cancelled');const result=mkdirSafe(ws,i.path,role);return `Directorio disponible: ${result.relative}`
      }))
      editor.add(guarded('sdd_search','Busca archivos o texto literal dentro del proyecto, omitiendo recursos protegidos. path: directorio, suffix: extensión opcional, query: texto literal opcional.',schema({path:{type:'string'},suffix:{type:'string'},query:{type:'string'}},[]),async(i,c,role)=>{
        const t=checkPath(ws,i.path??(role==='docs-researcher'?'specs':'.'),role,'read');await assert(c,'sdd_search',[t.relative||'.']);const result=await search(ws,role,i,async r=>{try{await assert(c,'read',[r]);return true}catch{return false}},c.signal);return JSON.stringify(result)
      }))
      editor.add(guarded('sdd_security_status','Estado del guard de seguridad; no modifica configuración ni ejecuta comandos.',schema({},[]),async(_,c,role)=>{
        if(role!=='orchestrator')fail('control_role');await assert(c,'sdd_security_status',['*']);return `SDD Security [OK] — hooks registrados; workspace validado; shell=${allow?'controles expresamente habilitados, no aislados':'bloqueado'}; bloqueos observados=${audit.count()}; sandbox=no.`
      }))
    }))
    ready=true;console.info('[sdd-security] Hooks registrados; shell '+(allow?'controles locales, sin aislamiento':'bloqueado')+'.')
  }catch(err){closed=true;for(const r of registrations.reverse()){try{await r?.dispose?.()}catch{}}audit.close();throw err}
  return async()=>{closed=true;ready=false;pending=undefined;for(const r of registrations.reverse()){try{await r?.dispose?.()}catch{}}audit.close()}
}
