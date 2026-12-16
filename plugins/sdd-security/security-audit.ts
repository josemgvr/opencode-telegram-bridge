import { createJournal } from '../sdd-hooks/core.ts'
import { GuardError, type Role } from './workspace-guard.ts'
// Same schema/location as Analytics. No raw paths, commands, query, credentials or message text.
export type Block={directory:string;sessionID?:string;role?:Role;code:string;action:string}
const subscribers=new Set<(e:Block)=>void>()
export function subscribeBlocks(fn:(e:Block)=>void){subscribers.add(fn);return ()=>{subscribers.delete(fn)}}
const knownActions=new Set(['read','edit','write','patch','glob','grep','shell','sdd_search','sdd_mkdir','webfetch','websearch','external_directory','execute','subagent','skill','question'])
export function createAudit(directory:string,base?:string){
  const journal=createJournal(directory,base);let n=0
  journal.log('plugin.started',{component:'sdd-security'})
  const blocked=(error:unknown,action:string,role?:Role,sessionID?:unknown)=>{
    const code=error instanceof GuardError?error.code:'guard_unverified'
    const sid=typeof sessionID==='string'&&/^[A-Za-z0-9_-]{1,160}$/.test(sessionID)?sessionID:undefined
    const safeAction=knownActions.has(action)?action:'other';n++
    journal.log('security.audit',{code,action:safeAction,agent:role,session:sid,effect:'deny',mode:'enforce',component:'sdd-security'})
    for(const fn of subscribers){try{fn({directory,sessionID:sid,role,code,action:safeAction})}catch{/* telemetry never grants access */}}
    return new GuardError(code)
  }
  return {blocked,count:()=>n,close:()=>{journal.log('plugin.stopped',{component:'sdd-security'});journal.close()}}
}
