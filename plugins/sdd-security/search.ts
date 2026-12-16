import path from 'node:path'
import { opendirSync, openSync, fstatSync, readSync, closeSync, constants } from 'node:fs'
import { Workspace, type Role, fail, GuardError } from './workspace-guard.ts'
import { checkTarget } from './filesystem-guard.ts'
import { limits } from './resource-guard.ts'
// Literal search only, with bounded traversal. Native read checks also apply to
// each directory/file so a custom project policy cannot silently be bypassed.
export async function search(ws:Workspace,role:Role,input:Record<string,unknown>,canRead:(relative:string)=>Promise<boolean>,signal?:AbortSignal){
  const mounts=ws.mounts(),base=checkTarget(ws.resolve(input.path??(role==='docs-researcher'?'specs':'.'),false,mounts),role,'read')
  if(!base.directory)fail('search_directory_required')
  const query=input.query??'',suffix=input.suffix??''
  if(typeof query!=='string'||query.length>200||/[\x00-\x1f]/.test(query)||typeof suffix!=='string'||suffix.length>32||!/^[A-Za-z0-9._-]*$/.test(suffix))fail('search_input')
  const stack=[base.absolute],results:string[]=[];let visited=0,bytes=0,checks=0,partial=false;const deadline=Date.now()+limits.maxSearchMs
  const stopped=()=>Date.now()>deadline||results.length>=limits.maxResults||checks>=300
  const allowed=async(r:string)=>{checks++;return canRead(r||'.')}
  if(!await allowed(base.relative))fail('search_permission')
  outer:while(stack.length){const dir=stack.pop()!;let handle
    try{handle=opendirSync(dir)}catch{partial=true;continue}
    try{for(;;){if(signal?.aborted)fail('search_cancelled');if(stopped()||visited>=limits.maxSearchEntries){partial=true;break outer}
      const e=handle.readSync();if(!e)break;visited++
      let t;try{t=checkTarget(ws.resolve(path.join(dir,e.name),false,mounts),role,'read')}catch(err){if(!(err instanceof GuardError))throw err;continue}
      if(!t.directory&&suffix&&!t.relative.endsWith(suffix))continue
      if(!await allowed(t.relative))continue
      if(signal?.aborted)fail('search_cancelled');if(stopped()){partial=true;break outer}
      // Repeat after the async permission check. No path validation can fully eliminate
      // a concurrent rename by another process without an OS boundary.
      try{t=checkTarget(ws.resolve(t.relative,false,mounts),role,'read')}catch{continue}
      if(t.directory){stack.push(t.absolute);continue}
      if(!query){results.push(t.relative);continue}
      let fd:number|undefined
      try{fd=openSync(t.absolute,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);const s=fstatSync(fd);if(!s.isFile()||s.nlink!==1||s.dev!==ws.dev||s.size>limits.maxFileBytes){partial=true;continue}
        const cap=Math.min(s.size,limits.maxSearchBytes-bytes);if(cap<s.size){partial=true;break outer}
        const b=Buffer.alloc(cap);const n=readSync(fd,b,0,cap,0);bytes+=n;if(n!==s.size||b.includes(0))continue
        const lines=b.toString('utf8').split('\n');for(let i=0;i<lines.length;i++){if(stopped()){partial=true;break outer}if(lines[i].includes(query))results.push(`${t.relative}:${i+1}: ${lines[i].slice(0,240)}`)}
      }catch{partial=true}finally{if(fd!==undefined)closeSync(fd)}
    }}finally{handle.closeSync()}
  }
  return {results,partial,visited}
}
