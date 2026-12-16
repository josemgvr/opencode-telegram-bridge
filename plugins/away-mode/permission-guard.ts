import path from 'node:path'
import { realpathSync, lstatSync } from 'node:fs'

export type PermissionEvaluation = { readonly action:string; readonly resources:readonly string[]; effect:'allow'|'ask'|'deny'; message?:string }
const protectedDirs = new Set(["telegram-bridge", ".opencode", ".git", ".github", "scripts", ".cargo", "node_modules", ".venv"])
const protectedFiles = new Set(["cargo.toml", "cargo.lock", "build.rs", "package.json", "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "pnpm-workspace.yaml", "yarn.lock", "bun.lock", "bun.lockb", ".npmrc", ".yarnrc", ".yarnrc.yml", "pyproject.toml", "setup.py", "setup.cfg", "tox.ini", "pytest.ini", "conftest.py", "makefile", "gnumakefile", "dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml", "opencode.json", "opencode.jsonc", "agents.md"])
const protectedGlobs = ["vite.config.*", "webpack.config.*", "rollup.config.*", "eslint.config.*", "playwright.config.*", "vitest.config.*", "jest.config.*", "tsconfig*.json", "*.ps1", "*.psm1", "*.psd1", "*.bat", "*.cmd", "*.sh", "*.exe", "*.dll", "*.com", "*.msi", "*.lnk", "*.vbs", "*.wsf", "*.reg", "*.pth"]
const wildcards=protectedGlobs.map(p=>new RegExp('^'+p.split('*').map(x=>x.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')).join('.*')+'$','i'))
const slash=(s:string)=>s.replace(/\\/g,'/')
const fold=(s:string)=>slash(s).toLowerCase()
// Resolve existing ancestors too: a new file under a symlink/junction is not lexical-only.
// A dangling link, unexpected filesystem error, or ambiguous resource fails closed for edits.
function canonical(p:string):string {
  const pending:string[]=[];let current=p
  for(;;){
    try{return path.join(realpathSync.native(current),...pending.reverse())}
    catch(e){
      if((e as NodeJS.ErrnoException).code!=='ENOENT')throw e
      try{lstatSync(current);throw new Error('Unresolved existing path')}
      catch(inner){if((inner as NodeJS.ErrnoException).code!=='ENOENT')throw inner}
      const parent=path.dirname(current);if(parent===current)throw e
      pending.push(path.basename(current));current=parent
    }
  }
}
function segments(s:string){return fold(s).split('/').filter(Boolean)}
function isBridge(s:string){return segments(s).some(p=>p==='telegram-bridge'||p==='sddremotehardened')}
function isProtected(s:string){return segments(s).some(p=>protectedDirs.has(p)||protectedFiles.has(p)||wildcards.some(r=>r.test(p)))}
function inside(child:string,parent:string){const key=process.platform==='win32'?fold:slash;const c=key(child),p=key(parent).replace(/\/$/,'');return c===p||c.startsWith(p+'/')}
export function enforcePermission(event:PermissionEvaluation,directory:string){
  if(event.effect==='deny')return
  if(event.action==='shell'){
    // No auto execution of project-controlled code, even when a rule/saved grant allowed it.
    event.effect='ask';event.message='SDD V2.3: shell requiere confirmación local puntual; no autorizar siempre.';return
  }
  if(event.action!=='edit'&&event.action!=='read')return
  const deny=()=>{event.effect='deny';event.message='SDD V2.3: recurso protegido o ruta de edición no verificable.'}
  if(!Array.isArray(event.resources)||!event.resources.length){if(event.action==='edit')deny();return}
  for(const raw of event.resources){
    if(typeof raw!=='string'||!raw||/[\x00-\x1f*?]/.test(raw)){if(event.action==='edit')deny();continue}
    const normalized=slash(raw)
    // Reject alternate data streams, Win32 device paths, ambiguous trailing dots/spaces.
    if(event.action==='edit'&&(/^(?:\/\/|\\\\)/.test(normalized)||normalized.replace(/^[a-zA-Z]:/,'').includes(':')||normalized.split('/').some(s=>s==='..'||s!=='.'&&/[. ]$/.test(s))||/^[a-zA-Z]:(?!\/)/.test(normalized))){deny();return}
    if(isBridge(normalized)||event.action==='edit'&&isProtected(normalized)){deny();return}
    try{
      const root=canonical(path.resolve(directory));const target=canonical(path.resolve(directory,normalized));
      if(isBridge(target)||event.action==='edit'&&(!inside(target,root)||path.relative(root,target)===''||isProtected(path.relative(root,target)))){deny();return}
    }catch{if(event.action==='edit'){deny();return}}
  }
}
