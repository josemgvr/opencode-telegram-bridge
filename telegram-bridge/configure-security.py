#!/usr/bin/env python3
"""Local operator only. Install or verify a narrow OpenCode V2 project policy.
No API requests, no commands, no modification of global settings.
"""
import argparse
import datetime
import json
import os
from pathlib import Path
import re
import stat
import tempfile

CHECKS = ('npm run lint','npm run build','npm test','npm run test:e2e',
          'python3 -B -m pytest -q -p no:cacheprovider','git diff --no-ext-diff --no-textconv',
          'git diff --no-ext-diff --no-textconv --cached','git status --short')
PLUGIN = '.opencode/plugins/sdd-security'


def parse_jsonc(text):
    # Strip comments and trailing commas outside strings; refuse duplicate keys.
    out=[]; i=0; quoted=False
    while i<len(text):
        c=text[i]
        if quoted:
            out.append(c); i+=1
            if c=='\\' and i<len(text):out.append(text[i]);i+=1
            elif c=='"':quoted=False
        elif c=='"':quoted=True;out.append(c);i+=1
        elif text[i:i+2]=='//':
            end=text.find('\n',i+2);i=len(text) if end<0 else end
        elif text[i:i+2]=='/*':
            end=text.find('*/',i+2)
            if end<0:raise ValueError('Comentario JSONC incompleto')
            out.append(' ');i=end+2
        else:out.append(c);i+=1
    cleaned=''.join(out)
    # Keep strings intact when dropping trailing commas.
    cleaned=re.sub(r'"(?:\\.|[^"\\])*"|,(?=\s*[}\]])',lambda m:m.group(0) if m.group(0).startswith('"') else '',cleaned)
    def pairs(items):
        d={}
        for k,v in items:
            if k in d:raise ValueError('Clave JSON duplicada')
            d[k]=v
        return d
    value=json.loads(cleaned,object_pairs_hook=pairs)
    if not isinstance(value,dict):raise ValueError('Configuración no es un objeto')
    return value


def policy(allow=False):
    def tool(resource,effect='deny'):return {'action':'tool.use','resource':resource,'effect':effect}
    rules=[tool('*')]
    # No Code Mode (includes fetch), raw recursive searches, session/worktree operations,
    # MCP, arbitrary shell or other tools. Only explicitly named actions are reachable.
    for a in ('read','edit','skill','question','subagent','websearch','sdd_search','sdd_mkdir','sdd_security_status',
              'remote_mode','remote_status','remote_question','remote_notify','remote_report'):
        rules.append(tool(a+':*','allow'))
    rules.append(tool('webfetch:https://*','allow'))
    if allow:
        for cmd in CHECKS:rules.append(tool('shell:'+cmd,'allow'))
    # Redundant hard denies for native file tools, even if a hook is unavailable.
    for a in ('read','edit'):
        for d in ('telegram-bridge','SDDRemoteHardened','.opencode-sdd-remote','.opencode-sdd','.opencode','.git','.ssh','.gnupg','.aws','.azure','.config','.local','.cache','.kube','.docker','.sdd-runtime','.cargo','vault','data','node_modules','.venv','__pycache__'):
            for pat in (d,d+'/*','*/'+d,'*/'+d+'/*'):rules.append(tool(a+':'+pat))
        for pat in ('*.env','*.env.*','*.pem','*.key','*.p12','*.pfx','*.kdbx','*.netrc','*.npmrc','*.pypirc','*id_rsa*','*id_ed25519*','*id_ecdsa*','*credentials.json','*opencode.json','*opencode.jsonc'):
            rules.append(tool(a+':'+pat))
        # Original agent rules permit sanitized example files; keep native policy stricter for
        # all protected directories (do not create a broad allow exception here).
    for d in ('.github','scripts'):
        for pat in (d,d+'/*','*/'+d,'*/'+d+'/*'):rules.append(tool('edit:'+pat))
    for name in ('Cargo.toml','Cargo.lock','build.rs','package.json','package-lock.json','npm-shrinkwrap.json','pnpm-lock.yaml','pnpm-workspace.yaml','yarn.lock','bun.lock','bun.lockb','pyproject.toml','setup.py','setup.cfg','tox.ini','pytest.ini','conftest.py','Makefile','GNUmakefile','Dockerfile','docker-compose.yml','docker-compose.yaml','compose.yml','compose.yaml','AGENTS.md','vite.config.*','webpack.config.*','rollup.config.*','eslint.config.*','playwright.config.*','vitest.config.*','jest.config.*','tsconfig*.json','*.ps1','*.psm1','*.psd1','*.bat','*.cmd','*.sh','*.exe','*.dll','*.com','*.msi','*.lnk','*.vbs','*.wsf','*.reg','*.pth','*.so','*.service','*.socket','*.timer'):
        rules.append(tool('edit:'+name));rules.append(tool('edit:*/'+name))
    rules.extend([tool('external_directory:*'),tool('execute:*'),tool('glob:*'),tool('grep:*'),{'action':'mcp.use','resource':'*','effect':'deny'}])
    if not allow:rules.append(tool('shell:*'))
    return rules


def regular(p):
    s=p.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1:raise ValueError('Configuración no es un archivo regular sin enlaces')
    return p


def locate(root):
    candidates=[root/'opencode.json',root/'opencode.jsonc',root/'.opencode/opencode.json',root/'.opencode/opencode.jsonc']
    existing=[p for p in candidates if p.exists() or p.is_symlink()]
    if len(existing)>1:raise ValueError('Hay varias configuraciones locales; unifica manualmente antes de instalar')
    return regular(existing[0]) if existing else root/'opencode.jsonc'


def settings(root):return root/PLUGIN/'security.config.json'


def extract_extra(current):
    rules=current.get('policies',[])
    if not isinstance(rules,list):raise ValueError('policies no es una lista')
    # An already installed profile is a prefix; recover original appended policies.
    for allow in (False,True):
        prefix=policy(allow)
        if rules[:len(prefix)]==prefix:
            rules=rules[len(prefix):];break
    if any(not isinstance(r,dict) for r in rules):raise ValueError('Políticas existentes no reconocidas')
    # Don't silently override prior exceptions/allowlists. A deny-only existing tool policy
    # is safe to append after the new prefix; existing allow policies require manual review.
    if any(r.get('action') in ('tool.use','mcp.use') and r.get('effect')!='deny' for r in rules):
        raise ValueError('Hay políticas tool.use/mcp.use allow previas; revisión manual requerida')
    if isinstance(current.get('experimental'),dict) and current['experimental'].get('policies'):
        raise ValueError('Hay experimental.policies previas; revisión manual requerida')
    return rules


def validate_local_config(current):
    # A configured reference or custom plugin can read paths/execute code outside the hooks.
    if current.get('references'):raise ValueError('Hay references configuradas: retíralas o revisa manualmente')
    if current.get('plugins'):raise ValueError('Hay plugins externos configurados: revisión local necesaria')
    if current.get('instructions'):raise ValueError('Hay instructions adicionales: revisión local necesaria')


def apply(root,current,allow):
    validate_local_config(current)
    extra=extract_extra(current)
    result=dict(current)
    result.setdefault('$schema','https://opencode.ai/config.json')
    result['default_agent']='orchestrator'
    result['formatter']=False
    result['snapshots']=False
    # Keep the native deny-by-default policy as a second line of defense.
    result['policies']=policy(allow)+extra
    exp=dict(result.get('experimental') or {})
    exp['subagent_depth']=2
    result['experimental']=exp
    return result


def atomic(p, data):
    fd,temp=tempfile.mkstemp(prefix='.sdd-security-',dir=p.parent)
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,'w',encoding='utf-8') as f:f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(temp,p)
    finally:
        if os.path.exists(temp):os.unlink(temp)


def backup(root,p):
    base=Path.home()/'.sdd-security-backups';base.mkdir(mode=0o700,exist_ok=True)
    s=base.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.getuid() or s.st_mode&0o077:raise ValueError('Directorio de respaldo no privado')
    stamp=datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f')
    dst=base/f'{root.name}-{stamp}-{p.name}'
    with dst.open('xb') as f:os.fchmod(f.fileno(),0o600);f.write(p.read_bytes())


def check(root):
    p=locate(root)
    if not p.exists():raise ValueError('Falta configuración: ejecuta configure-security.py')
    s=json.loads(regular(settings(root)).read_text());allow=s.get('allowProjectChecks')
    if type(allow) is not bool or set(s)!={'allowProjectChecks'}:raise ValueError('Configuración del guard inválida')
    current=parse_jsonc(p.read_text());expected=apply(root,current,allow)
    if current!=expected:raise ValueError('Política no instalada o incoherente; reconfigura localmente')
    for name in ('index.ts','runtime.ts','workspace-guard.ts','filesystem-guard.ts','shell-guard.ts','environment-guard.ts','network-guard.ts','resource-guard.ts','security-audit.ts','search.ts'):
        regular(root/PLUGIN/name)
    return allow


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--project',required=True,type=Path);ap.add_argument('--check',action='store_true');ap.add_argument('--allow-project-checks',action='store_true',help='Opt-in local: permite código mutable sin sandbox. No es el perfil recomendado.')
    args=ap.parse_args()
    try:
        if not __import__('sys').platform.startswith('linux'):raise ValueError('Esta edición pública del perfil estricto requiere Linux')
        if os.getuid()==0:raise ValueError('No ejecutar como root')
        root=args.project.resolve(strict=True)
        if not (root/PLUGIN/'index.ts').is_file():raise ValueError('No se encuentra el plugin en el proyecto')
        if args.check:
            allow=check(root);print('SDD Security: archivos y política local verificados; perfil '+('comprobaciones sin aislamiento' if allow else 'estricto')+'. Falta verificar carga en OpenCode.');return
        if args.allow_project_checks:
            print('AVISO: pytest/npm/git pueden ejecutar código mutable con los permisos de tu usuario, acceder fuera del proyecto y a la red. No hay sandbox.')
            if not os.isatty(0) or input('Escribe ACEPTO RIESGO para continuar: ')!='ACEPTO RIESGO':raise ValueError('No confirmado')
        p=locate(root);current=parse_jsonc(p.read_text()) if p.exists() else {}
        new=apply(root,current,args.allow_project_checks)
        if p.exists():backup(root,p)
        sp=regular(settings(root));atomic(sp,json.dumps({'allowProjectChecks':args.allow_project_checks},indent=2)+'\n')
        atomic(p,json.dumps(new,ensure_ascii=False,indent=2)+'\n')
        check(root);print('SDD Security: política instalada. El proveedor existente se conserva. Configuración anterior respaldada si existía. No se muestran secretos.')
    except (ValueError,OSError,TypeError) as e:
        print('SDD Security: configuración no completada. '+(str(e) if isinstance(e,ValueError) and not isinstance(e,json.JSONDecodeError) else 'Comprueba permisos y JSONC. No se muestran secretos.'));raise SystemExit(1)

if __name__=='__main__':main()
