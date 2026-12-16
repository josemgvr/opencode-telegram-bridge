import path from 'node:path'
import { mkdirSync, readdirSync } from 'node:fs'
import { Workspace, type Role, type Target, fail } from './workspace-guard.ts'
const sensitiveDirs=new Set(['telegram-bridge','sddremotehardened','.opencode-sdd-remote','.opencode-sdd','.opencode','.git','.ssh','.gnupg','.aws','.azure','.config','.local','.cache','.kube','.docker','.sdd-runtime','.cargo','vault','data','node_modules','.venv','__pycache__'])
const writeDirs=new Set(['.github','scripts'])
const writeFiles=new Set(['cargo.toml','cargo.lock','build.rs','package.json','package-lock.json','npm-shrinkwrap.json','pnpm-lock.yaml','pnpm-workspace.yaml','yarn.lock','bun.lock','bun.lockb','.npmrc','.yarnrc','.yarnrc.yml','pyproject.toml','setup.py','setup.cfg','tox.ini','pytest.ini','conftest.py','makefile','gnumakefile','dockerfile','docker-compose.yml','docker-compose.yaml','compose.yml','compose.yaml','opencode.json','opencode.jsonc','agents.md'])
const privateFile=/^(?:.*\.env(?:\.|$)|\.netrc$|\.npmrc$|\.pypirc$|credentials(?:\.|$)|id_(?:rsa|ed25519|ecdsa)(?:\.|$)|.*\.(?:pem|key|p12|pfx|kdbx)$)/i
const writeFile=/(?:^(?:vite|webpack|rollup|eslint|playwright|vitest|jest)\.config\.|^tsconfig.*\.json$|\.(?:ps1|psm1|psd1|bat|cmd|sh|exe|dll|com|msi|lnk|vbs|wsf|reg|pth|so|service|socket|timer)$)/i
export function specScope(relative:string){return relative==='specs'||relative.startsWith('specs/')}
export function privatePath(relative:string){const p=relative.toLowerCase().split('/');return p.some(x=>sensitiveDirs.has(x)||x.includes('sddremotehardened')||x.includes('.opencode-sdd-remote')||['opencode.json','opencode.jsonc'].includes(x)||privateFile.test(x))}
export function protectedWrite(relative:string){const p=relative.toLowerCase().split('/');return privatePath(relative)||p.some(x=>writeDirs.has(x)||writeFiles.has(x)||writeFile.test(x))}
const testLike=(r:string)=>r.split('/').some(x=>['tests','test','__tests__'].includes(x.toLowerCase()))||/(?:^|\/)(?:test_.*\.py|.*_test\.py|.*\.(?:test|spec)\.[^/]+)$/.test(r)
export function checkTarget(t:Target,role:Role,operation:'read'|'edit'|'mkdir'){
  const r=t.relative
  if(privatePath(r))fail('path_private')
  if(role==='docs-researcher'&&!specScope(r))fail('role_read_scope')
  if(operation==='read')return t
  if(!r||protectedWrite(r))fail('path_protected')
  if(r.startsWith('specs/memory.md/')||r==='specs/memory.md'&&(role!=='planner'||operation!=='edit'))fail('role_edit_scope')
  if(operation==='edit'&&t.exists&&t.directory)fail('path_not_file')
  if(operation==='mkdir'&&t.exists&&!t.directory)fail('path_not_directory')
  if(specScope(r)){
    if(role!=='planner'&&role!=='implementer')fail('role_spec_readonly')
    // Documentation only: no executable code or test/config exceptions under specs.
    if(operation==='edit'&&!/\.(?:md|txt|json|ya?ml|toml|rst|adoc|csv)$/i.test(r))fail('spec_document_only')
    return t
  }
  if(role==='planner')fail('role_edit_scope')
  if(role==='tester'&&!testLike(r))fail('role_edit_scope')
  if(role==='implementer'&&(testLike(r)||/(?:^|\/)(?:spec|plan|tasks|decisions)\.md$/i.test(r)))fail('role_edit_scope')
  if(role!=='implementer'&&role!=='tester')fail('role_readonly')
  return t
}
export function checkPath(ws:Workspace,raw:unknown,role:Role,operation:'read'|'edit'|'mkdir'){return checkTarget(ws.resolve(raw,operation!=='read'),role,operation)}
export function mkdirSafe(ws:Workspace,raw:unknown,role:Role){
  const target=checkPath(ws,raw,role,'mkdir');let current=ws.root
  for(const name of target.relative.split('/')){
    current=path.join(current,name)
    const t=ws.resolve(current,true)
    if(!t.exists){checkTarget(t,role,'mkdir');mkdirSync(current,{mode:0o755})}
    const verified=ws.resolve(current);if(!verified.directory)fail('path_not_directory')
  }
  return checkPath(ws,target.relative,role,'mkdir')
}
// Native recursive searches are allowed only after a bounded preflight proves every
// descendant is readable. For broad searches use sdd_search, which skips forbidden paths.
export function verifySearchTree(ws:Workspace,raw:unknown,role:Role){
  const mounts=ws.mounts(),base=checkTarget(ws.resolve(raw,false,mounts),role,'read')
  if(!base.directory)fail('search_directory_required')
  const stack=[base.absolute];let count=0;const end=Date.now()+1500
  while(stack.length){const dir=stack.pop()!;for(const e of readdirSync(dir,{withFileTypes:true})){
    if(++count>3000||Date.now()>end)fail('search_scope_too_large')
    const t=checkTarget(ws.resolve(path.join(dir,e.name),false,mounts),role,'read');if(t.directory)stack.push(t.absolute)
  }}
  return base
}
