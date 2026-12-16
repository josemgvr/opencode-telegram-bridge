import { Workspace, type Role, fail } from './workspace-guard.ts'
import { checkPath } from './filesystem-guard.ts'
export const fixedChecks=['npm run lint','npm run build','npm test','npm run test:e2e','python3 -B -m pytest -q -p no:cacheprovider','git diff --no-ext-diff --no-textconv','git diff --no-ext-diff --no-textconv --cached','git status --short']
const git=new Set(fixedChecks.filter(c=>c.startsWith('git ')))
export function checkCommand(ws:Workspace,command:unknown,cwd:unknown,role:Role,allow:boolean){
  if(!allow)fail('shell_disabled_strict')
  if(typeof command!=='string'||command.length>512||!fixedChecks.includes(command))fail('shell_not_allowlisted')
  const target=checkPath(ws,cwd??'.',role,'read');if(!target.directory)fail('shell_cwd')
  if(git.has(command)){if(role!=='reviewer'&&role!=='implementer'&&role!=='tester')fail('shell_role')}
  else if(role!=='implementer'&&role!=='tester')fail('shell_role')
  return {command,cwd:target.absolute}
}
