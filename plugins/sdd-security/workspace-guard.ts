import path from 'node:path'
import { lstatSync, realpathSync, readFileSync } from 'node:fs'

export class GuardError extends Error {
  readonly code:string
  constructor(code: string) { super(`SDD Security: ${code}. Operación bloqueada.`);this.code=code }
}
export function fail(code: string): never { throw new GuardError(code) }
export const roles = ['orchestrator','planner','implementer','reviewer','tester','docs-researcher','security-reviewer'] as const
export type Role = typeof roles[number]
export const asRole = (v: unknown): Role => roles.find(x=>x===v) ?? fail('role_unknown')
export const within = (base:string, target:string) => {const r=path.relative(base,target);return r===''||(!path.isAbsolute(r)&&r!=='..'&&!r.startsWith('../'))}
export type Target = {absolute:string;relative:string;exists:boolean;directory:boolean}
// All symlinks are refused, including internal ones. Device checks and mountinfo also
// reject ordinary mounts and same-device bind mounts. Not atomic against another process.
export class Workspace {
  readonly root:string; readonly dev:number; readonly ino:number
  constructor(directory:string) {
    this.root=realpathSync(directory);const s=lstatSync(this.root)
    if(!s.isDirectory()||this.root==='/'||process.platform!=='linux')fail('workspace_invalid')
    this.dev=s.dev;this.ino=s.ino
  }
  assertRoot(){const s=lstatSync(this.root);if(s.isSymbolicLink()||!s.isDirectory()||s.dev!==this.dev||s.ino!==this.ino||realpathSync(this.root)!==this.root)fail('workspace_changed')}
  mounts():Set<string>{
    const result=new Set<string>()
    try{for(const line of readFileSync('/proc/self/mountinfo','utf8').split('\n')){
      if(!line)continue;const fields=line.split(' ');if(fields.length<10)fail('mountinfo_invalid')
      const p=fields[4].replace(/\\([0-7]{3})/g,(_,n:string)=>String.fromCharCode(parseInt(n,8)))
      if(p!==this.root&&within(this.root,p))result.add(p)
    }}catch{fail('mountinfo_unavailable')}
    return result
  }
  resolve(raw:unknown, missing=false, mounts=this.mounts()):Target {
    this.assertRoot()
    if(typeof raw!=='string'||!raw||raw.length>2048||/[\x00-\x1f\x7f\\:*?\[\]{}~]/.test(raw)||raw.startsWith('//')||raw.split('/').includes('..'))fail('path_ambiguous')
    const absolute=path.resolve(this.root,raw)
    if(!within(this.root,absolute))fail('path_external')
    const relative=path.relative(this.root,absolute);let current=this.root;let exists=true;let directory=true
    const parts=relative?relative.split('/'):[]
    for(let i=0;i<parts.length;i++){
      current=path.join(current,parts[i]);if(mounts.has(current))fail('path_mount')
      if(!exists)continue
      try{const s=lstatSync(current);if(s.isSymbolicLink())fail('path_symlink');if(s.dev!==this.dev)fail('path_mount');if(!s.isDirectory()&&!s.isFile())fail('path_special');if(s.isFile()&&s.nlink!==1)fail('path_hardlink');directory=s.isDirectory();if(i<parts.length-1&&!directory)fail('path_not_directory')}
      catch(e){if((e as NodeJS.ErrnoException).code==='ENOENT'&&missing){exists=false;directory=false}else if(e instanceof GuardError)throw e;else fail('path_unavailable')}
    }
    return {absolute,relative,exists,directory}
  }
}
