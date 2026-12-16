#!/usr/bin/env python3
"""SDD Remote Hardened v2.3.1. Python 3.10+, Windows DPAPI / Linux AES-GCM (cryptography)."""
import argparse, contextlib, getpass, hashlib, hmac, json, os, re, secrets, sqlite3, sys, threading, time, subprocess, warnings, socket, stat
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler
from urllib.error import HTTPError
from battery import monitor_battery
from security import dpapi, enrollment, match_totp, sign, ReplayGuard, safe_question, SENSITIVE, HEX32, linux_crypto, linux_encrypt, linux_decrypt

HERE=Path(__file__).resolve().parent
LINUX=sys.platform.startswith('linux')
if LINUX:
    import pwd
    HOME=Path(pwd.getpwuid(os.getuid()).pw_dir)/'SDDRemoteHardened'
else:
    HOME=Path(os.environ.get('LOCALAPPDATA',str(Path.home())))/'SDDRemoteHardened'
PORT=8765
CATEGORIES={'permission_request':'Autorización requerida en OpenCode (solo aviso)','scope_change':'Cambio de alcance o requisito','security_issue':'Aviso de seguridad','unresolved_blocker':'Bloqueo','task_completed':'Tarea aceptada (declarada por Orchestrator)','critical_error':'Error crítico','budget_limit':'Límite observado','periodic_progress':'Progreso','status':'Estado'}
ROLES={'orchestrator','planner','reviewer','implementer','tester','security-reviewer','docs-researcher'}
FAILURES={
    'retired':'El proveedor retiró el modelo seleccionado.',
    'unavailable':'El modelo no está disponible.',
    'quota':'Se agotó la cuota del proveedor.',
    'timeout':'El proveedor tardó demasiado en responder.',
    'rate':'El proveedor está limitando las solicitudes.',
    'auth':'El proveedor rechazó las credenciales o el acceso.',
    'context':'La conversación excede la capacidad del modelo.',
    'network':'No se pudo conectar con el proveedor.',
    'server':'El servicio del proveedor falló.',
    'unknown':'La ejecución falló. Revisa el detalle en OpenCode.',
}
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*a,**kw): return None

class PairingError(RuntimeError):
    """Fixed, user-facing diagnostics that never include Telegram URLs or tokens."""

class Telegram:
    def __init__(self, token, user):
        if not re.fullmatch(r'\d+:[A-Za-z0-9_-]+',token): raise ValueError('Token inválido')
        self.token=token; self.user=user; self.opener=build_opener(ProxyHandler({}),NoRedirect())
    def call(self, method, data=None):
        try:
            r=Request(f'https://api.telegram.org/bot{self.token}/{method}',json.dumps(data or {}).encode(),{'Content-Type':'application/json'})
            with self.opener.open(r,timeout=40) as f: result=json.loads(f.read(4_000_000))
            if not result.get('ok'): raise RuntimeError()
            return result['result']
        except HTTPError as err:
            with contextlib.closing(err):
                if method=='getUpdates' and err.code==409:
                    raise PairingError('Telegram devolvió un conflicto (409). Detén otras instancias que estén usando este bot y comprueba que no tenga webhook.') from None
            raise RuntimeError('Telegram no disponible o petición rechazada') from None
        except Exception: raise RuntimeError('Telegram no disponible o petición rechazada') from None
    def send(self,text,buttons=None,*,force_reply=False):
        d={'chat_id':self.user,'text':text[:3900],'protect_content':True}
        if buttons: d['reply_markup']={'inline_keyboard':buttons}
        if force_reply: d['reply_markup']={'force_reply':True,'input_field_placeholder':'Escribe tu respuesta' if force_reply=='answer' else 'Código de 6 dígitos'}
        return self.call('sendMessage',d)
    def document(self, data):
        if len(data)>5*1024*1024: raise ValueError('Informe supera 5 MiB')
        boundary='SDD'+secrets.token_hex(16)
        def field(name,value): return f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        body=field('chat_id',self.user)+field('protect_content','true')+field('caption','Informe SDD Analytics solicitado; contiene datos del proyecto.')
        body+=f'--{boundary}\r\nContent-Disposition: form-data; name="document"; filename="dashboard.html"\r\nContent-Type: text/html\r\n\r\n'.encode()+data+f'\r\n--{boundary}--\r\n'.encode()
        try:
            req=Request(f'https://api.telegram.org/bot{self.token}/sendDocument',body,{'Content-Type':f'multipart/form-data; boundary={boundary}'})
            with self.opener.open(req,timeout=60) as f: result=json.loads(f.read(4_000_000))
            if not result.get('ok'): raise RuntimeError()
        except Exception: raise RuntimeError('No se pudo enviar el documento') from None


def atomic(p,data):
    tmp=p.with_name(p.name+'.'+secrets.token_hex(8)+'.tmp')
    fd=os.open(tmp,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    try:
        with os.fdopen(fd,'wb') as f: f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(tmp,p)
        if LINUX:
            parent_fd=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(parent_fd)
            finally:os.close(parent_fd)
    finally:tmp.unlink(missing_ok=True)

def check_linux_state(create=False):
    """Private state directory; reject links, unexpected owners and effective broad grants.
    Same-UID processes and root are outside this isolation boundary.
    """
    uid=os.getuid()
    # Reject symlinks in the path (including HOME) and untrusted writable ancestors.
    for parent in reversed(HOME.parents):
        st=parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0,uid) or st.st_mode & 0o022:
            raise RuntimeError('Ancestro de estado no confiable')
    if create:
        HOME.mkdir(mode=0o700)
        # A setgid home or inherited default ACL must not weaken new state.
        fd=os.open(HOME,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            if os.fstat(fd).st_uid!=uid:raise RuntimeError('Propietario de estado inesperado')
            if 'system.posix_acl_default' in os.listxattr(fd):
                os.removexattr(fd,'system.posix_acl_default')
            os.fchmod(fd,0o700)
        finally:os.close(fd)
    st=HOME.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=uid or stat.S_IMODE(st.st_mode)!=0o700:
        raise RuntimeError('Estado Linux: se requiere directorio propio 0700 sin enlaces')
    if 'system.posix_acl_default' in os.listxattr(HOME,follow_symlinks=False):
        raise RuntimeError('Estado Linux: ACL predeterminada no permitida')
    for entry in HOME.iterdir():
        st=entry.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=uid or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=0o600:
            raise RuntimeError('Estado Linux: se requieren archivos propios 0600 sin enlaces')

def protect_state(create=False):
    if LINUX:return check_linux_state(create)
    if os.name!='nt':raise RuntimeError('Producción disponible únicamente en Windows y Linux')
    import ctypes
    buf=ctypes.create_unicode_buffer(32768)
    n=ctypes.windll.kernel32.GetSystemDirectoryW(buf,len(buf))
    if not 0<n<len(buf):raise RuntimeError('Directorio del sistema no disponible')
    exe=Path(buf.value)/'WindowsPowerShell'/'v1.0'/'powershell.exe'
    args=[str(exe),'-NoProfile','-NonInteractive','-File',str(HERE/'protect-state.ps1'),'-StatePath',str(HOME)]
    if create:args+=['-Create']
    subprocess.run(args,check=True,timeout=30,stdin=subprocess.DEVNULL)

@contextlib.contextmanager
def exclusive():
    if LINUX:
        import fcntl
        fd=os.open(HOME/'instance.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        try:
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=0o600:
                raise RuntimeError('Archivo de bloqueo inseguro')
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except OSError:raise RuntimeError('Hay otro puente o asistente activo') from None
            try:yield
            finally:fcntl.flock(fd,fcntl.LOCK_UN)
        finally:os.close(fd)
        return
    import msvcrt
    with open(HOME/'instance.lock','a+b') as f:
        if f.tell()==0:f.write(b'0');f.flush()
        f.seek(0)
        try:msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
        except OSError:raise RuntimeError('Hay otro puente o asistente activo') from None
        try:yield
        finally:f.seek(0);msvcrt.locking(f.fileno(),msvcrt.LK_UNLCK,1)

def project_id(path):
    p=str(Path(path).resolve());return hashlib.sha256((p.lower() if os.name=='nt' else p).encode()).hexdigest()[:24]

def load():
    cfg=json.loads((HOME/'config.json').read_text(encoding='utf8'))
    if cfg.get('schema_version')!=2 or any(type(cfg.get(k)) is not int or cfg[k]<=0 for k in ('user_id','bot_id')):raise ValueError('Configuración inválida')
    if cfg.get('notifications')!={k:True for k in CATEGORIES if k!='status'}:raise ValueError('Configuración de avisos inválida')
    if cfg.get('progress_minutes')!=30 or cfg.get('authorization_minutes')!=30:raise ValueError('Intervalo inválido')
    b=cfg.get('budgets',{})
    for k in ('max_minutes','max_tokens'):
        if b.get(k) is not None and (type(b[k]) is not int or b[k]<=0):raise ValueError('Presupuesto inválido')
    return cfg

def hidden(prompt):
    if not sys.stdin.isatty():raise ValueError('Usa consola interactiva')
    with warnings.catch_warnings():
        warnings.simplefilter('error',getpass.GetPassWarning)
        try:return getpass.getpass(prompt).strip()
        except getpass.GetPassWarning:raise ValueError('Entrada oculta no disponible') from None

def linked_bot(cfg):
    tg=Telegram(hidden('Token de BotFather (no se guarda): '),cfg['user_id'])
    if tg.call('getMe').get('id')!=cfg['bot_id']:raise ValueError('Bot diferente del vinculado')
    if tg.call('getWebhookInfo').get('url'):raise ValueError('Usa un bot exclusivo sin webhook')
    return tg

def valid_sender(sender,chat,user):
    return type(user) is int and user>0 and type(sender.get('id')) is int and type(chat.get('id')) is int and sender['id']==chat['id']==user and chat.get('type')=='private' and sender.get('is_bot') is not True

def valid_id(v):return isinstance(v,str) and re.fullmatch(r'[A-Za-z0-9_-]{1,160}',v) is not None

def safe_chat(text):
    # Conservative filter, not comprehensive DLP. Never route OTP-looking text to a model.
    return isinstance(text,str) and 1<=len(text)<=500 and len(text.encode('utf8'))<=1000 and safe_question(text) and not re.search(r'(?<![0-9])[0-9]{6}(?![0-9])|\b[0-9]{3}[\s-]+[0-9]{3}\b|(?i:/otp|/pair)|(?:^|\s)[!/]\S|[A-Z2-7]{32}|@|[\\/]',text)

def safe_consultation(text,limit=1500):
    if not isinstance(text,str) or not text.strip() or len(text)>limit:return False
    flat=text.replace('\n',' ')
    return not SENSITIVE.search(flat) and not re.search(
        r'(?i)[\\/@]|(?:^|\s)!\S|\b(?:totp|otp|contraseña|clave|password|credencial|secret|token)\b|'
        r'(?<!\d)\d{3}[\s-]*\d{3}(?!\d)|\b[A-Z2-7]{32}\b',flat)

def consultation_card(rid,r):
    text=f'Consulta #{rid[:12]} · '+{'clarification':'Aclaración','scope_change':'Alcance','unresolved_blocker':'Bloqueo'}[r['kind']]
    text+='\n\n'+r['text']
    buttons=[]
    for i,option in enumerate(r['options']):
        text+=f'\n{i+1}. {option}'
        if option!=r['recommendation']:
            buttons.append([{'text':f'{i+1}. '+option[:48]+('…' if len(option)>48 else ''),'callback_data':f'{i}:{rid}'}])
    text+=f'\n\nRespuesta recomendada: {r["recommendation"]}\nPor qué: {r["reason"]}'
    text+='\n\nSolo informativa, sin autorización.' if r['kind']=='clarification' else '\n\nLa respuesta requiere un TOTP nuevo.'
    buttons.insert(0,[{'text':'Usar recomendada','callback_data':'r:'+rid}])
    buttons.append([{'text':'Editar o responder','callback_data':'e:'+rid},{'text':'Rechazar','callback_data':'n:'+rid}])
    return text,buttons

def parse_otp(text):
    """Six ASCII digits, optionally grouped as 123 456 by the authenticator."""
    if not isinstance(text,str):return None
    m=re.fullmatch(r'([0-9]{3})[ \t\u00a0\u202f-]{0,8}([0-9]{3})',text.strip())
    return m[1]+m[2] if m else None

def init_db(db):
    db.execute('CREATE TABLE IF NOT EXISTS auth (id INTEGER PRIMARY KEY CHECK(id=1), last_step INTEGER NOT NULL, failures INTEGER NOT NULL, locked_until REAL NOT NULL)')
    db.execute('INSERT OR IGNORE INTO auth VALUES (1,-1,0,0)')
    db.execute('CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, event TEXT NOT NULL, ref TEXT)')
    db.commit()

def seed_path():
    return HOME/('totp.linux.aead' if LINUX else 'totp.dpapi')

def unlock_seed():
    blob=seed_path().read_bytes()
    if not LINUX:return dpapi(blob,True)
    try:return linux_decrypt(blob,hidden('Frase de desbloqueo TOTP de Linux: '))
    except ValueError:
        print('No se pudo desbloquear TOTP: frase incorrecta o archivo inválido.',file=sys.stderr)
        raise

def enroll():
    phrase=None
    if LINUX:
        print('La frase se escribe en esta terminal: no aparecerá en pantalla mientras la tecleas.')
        for _ in range(3):
            try:
                phrase=hidden('Crea una frase de desbloqueo (mínimo 16 caracteres; no es el TOTP): ')
                encoded_phrase=phrase.encode('utf8')
                if len(phrase)<16 or len(encoded_phrase)>1024:
                    print('Usa al menos 16 caracteres y no más de 1024 bytes. Inténtalo de nuevo.',file=sys.stderr)
                    continue
                confirmation=hidden('Repite la frase de desbloqueo: ').encode('utf8')
            except (EOFError,ValueError):
                raise PairingError('No se pudo leer la frase de forma oculta. Repite el alta desde una terminal interactiva.') from None
            if hmac.compare_digest(encoded_phrase,confirmation):
                break
            print('Las frases no coinciden. Vuelve a escribirlas.',file=sys.stderr)
        else:
            raise PairingError('No se pudo confirmar la frase de desbloqueo tras tres intentos.')
    secret,encoded=enrollment()
    print('En tu autenticador: nueva cuenta manual, tipo temporal (TOTP), SHA1, 6 dígitos, 30 s. Nombre SDD Remote.')
    print('Clave de alta (NO copiar en Telegram, no guardar capturas): '+encoded,flush=True)
    step=None
    for _ in range(3):
        step=match_totp(secret,parse_otp(hidden('Código actual del autenticador: ')),time.time())
        if step is not None:break
    if step is None:raise PairingError('No se confirmó el TOTP. Comprueba que el autenticador usa la clave de esta alta y que la hora del móvil es correcta.')
    # Commit the enrollment counter before replacing the key. If interrupted, the old
    # key may be temporarily blocked, never replayable due to a decreased counter.
    protected=linux_encrypt(secret,phrase) if LINUX else dpapi(secret)
    with contextlib.closing(sqlite3.connect(HOME/'security.sqlite3')) as db:
        init_db(db);db.execute('UPDATE auth SET last_step=MAX(last_step,?) WHERE id=1',(step,));db.commit()
        atomic(seed_path(),protected)
        db.execute('UPDATE auth SET failures=0,locked_until=0 WHERE id=1');db.commit()
    print('TOTP vinculado. Cierra la consola para no dejar visible la clave de alta.')

def setup():
    if (HOME/'config.json').exists():raise ValueError('Ya existe configuración v2')
    token=hidden('Token de BotFather (no se guarda): ');tg=Telegram(token,0);me=tg.call('getMe')
    if tg.call('getWebhookInfo').get('url'):raise ValueError('El bot tiene webhook')
    code=secrets.token_hex(8);print('Desde tu chat privado envía /pair '+code,flush=True)
    end=time.monotonic()+120;offset=0;user=None
    while time.monotonic()<end and user is None:
        try:
            updates=tg.call('getUpdates',{'offset':offset,'timeout':5,'allowed_updates':['message','callback_query']})
        except PairingError:
            raise
        except RuntimeError:
            raise PairingError('No se pudieron consultar los mensajes de Telegram durante la vinculación. Comprueba la conexión e inténtalo de nuevo.') from None
        for u in updates:
            offset=max(offset,u['update_id']+1);m=u.get('message',{});candidate=m.get('from',{}).get('id')
            if time.monotonic()<end and valid_sender(m.get('from',{}),m.get('chat',{}),candidate) and m.get('text')=='/pair '+code and abs(time.time()-m.get('date',0))<=120:
                print(f'Bot @{me.get("username")} · chat {candidate} · nombre {m.get("from",{}).get("first_name", "")!r}')
                if input('¿Confirmas que es tu chat privado? [s/N]: ').strip().lower()!='s':raise PairingError('Vinculación cancelada. Escribe s en la terminal para confirmar tu chat.')
                user=candidate;break
    if user is None:raise PairingError('Vinculación caducada: vuelve a ejecutar setup y envía el nuevo /pair al bot por chat privado antes de 2 minutos.')
    enroll()
    cfg=json.loads((HERE/'away.config.example.json').read_text(encoding='utf8'));cfg.update(user_id=user,bot_id=me['id'])
    atomic(HOME/'config.json',json.dumps(cfg,ensure_ascii=False,indent=2).encode());tg.user=user;tg.send('SDD Remote Hardened vinculado. Modo normal. No se conceden permisos nativos desde Telegram.')

class Store:
    """Volatile pending requests; persistent TOTP anti-replay, lockouts and metadata audit."""
    def __init__(self,file,cfg,project,secret,*,allow_away=False,allow_questions=False,max_hours=8,report=None,revoke_file=None,allow_chat=False,allow_session_context=False,allow_orchestrator_requests=False,notify_without_totp=False):
        self.lock=threading.RLock();self.db=sqlite3.connect(file,check_same_thread=False,timeout=5);init_db(self.db)
        self.cfg=cfg;self.project=project;self.secret=secret;self.allow_away=allow_away;self.allow_questions=allow_questions;self.max_seconds=max_hours*3600;self.report=report;self.revoke_file=revoke_file
        self.owner=None;self.root=None;self.mode='normal';self.epoch=secrets.token_hex(16);self.requests={};self.challenges={};self.used_ids=set();self.status={};self.heartbeat=0;self.deadline=0;self.last_progress=time.monotonic();self.boot=time.time();self.last_activation=-1e9;self.notice_times=[];self.system_notice=None;self.locked_mono=0;self.last_unauthorized=-1e9
        self.revoke_seen=revoke_file.read_bytes() if revoke_file and revoke_file.exists() else None
        self.allow_chat=allow_chat;self.notify_without_totp=notify_without_totp
        self.allow_session_context=allow_session_context
        self.allow_orchestrator_requests=allow_orchestrator_requests
        self.chat={};self.chat_times=[];self.chat_count=0;self.chat_seen=set();self.chat_results=[];self.history=[];self.expiry_warned=False;self.last_category=None
        self.stopped=False;self.recent_notices={}
        self.audit('start')
    def audit(self,event,ref=None):
        self.db.execute('INSERT INTO audit(ts,event,ref) VALUES(?,?,?)',(int(time.time()),event,ref if isinstance(ref,str) and HEX32.fullmatch(ref) else None));self.db.execute('DELETE FROM audit WHERE seq <= (SELECT MAX(seq)-10000 FROM audit)');self.db.commit()
    def audit_unauthorized(self):
        with self.lock:
            now=time.monotonic()
            if now-self.last_unauthorized>=10:self.audit('unauthorized_telegram');self.last_unauthorized=now
    def disable(self,reason='revoked'):
        self.stopped=False;self.recent_notices.clear()
        self.requests.clear();self.challenges.clear();self.chat.clear();self.chat_results.clear();self.history.clear();self.chat_count=0;self.expiry_warned=False;self.last_category=None;self.owner=self.root=None;self.mode='normal';self.status={};self.epoch=secrets.token_hex(16);self.audit(reason)
    def expire(self):
        now=time.monotonic()
        if self.revoke_file:
            try:v=self.revoke_file.read_bytes() if self.revoke_file.exists() else None
            except OSError:v=b'error'
            if v!=self.revoke_seen:self.revoke_seen=v;self.disable();self.system_notice='Revocación local: modo normal. Permisos nativos sin resolver.'
        if self.mode!='normal' and (now-self.heartbeat>45 or now>=self.deadline):
            self.disable('session_expired');self.system_notice='Modo remoto desactivado por caducidad o pérdida de señal. No confirma el cese de procesos.'
        for ref,item in list(self.chat.items()):
            if item['expires']<=now:
                self.chat.pop(ref,None)
                if self.mode!='normal' and self.allow_chat and item['kind']=='read':self.chat_results.append('Consulta IA caducada sin respuesta confirmada.')
        for rid,r in list(self.requests.items()):
            if r['expires']<=now:
                self.requests.pop(rid,None)
                if r['kind']=='stop' and r.get('decision')=='yes':
                    self.system_notice='Parada sin confirmar. Comprueba OpenCode localmente.'
                if r['kind']=='orchestrator_request' and self.requests_enabled():
                    if r['state']=='waiting':self.chat_results.append(f'Petición #{rid[:12]}: sin respuesta final confirmada. Consulta OpenCode.')
                    elif r['state']=='claimed':self.chat_results.append('Entrega de la petición no confirmada. Revisa OpenCode antes de reenviarla.')
                    elif r.get('decision')=='yes':self.chat_results.append('La petición aprobada caducó sin enviarse a OpenCode.')
        for cid,c in list(self.challenges.items()):
            if c['expires']<=now or c['rid'] not in self.requests:self.challenges.pop(cid,None)
    def status_for(self,owner,root):
        return {'mode':self.mode if (owner,root)==(self.owner,self.root) else 'normal','epoch':self.epoch,'summaries':self.allow_questions,'chat':self.allow_chat,'chat_actions':False,'orchestrator_requests':(owner,root)==(self.owner,self.root) and self.requests_enabled(),'budgets':self.cfg['budgets']}
    def new(self,rid,owner,root,kind,text,choices,seconds=1800,**extra):
        if not isinstance(rid,str) or not HEX32.fullmatch(rid) or rid in self.used_ids or len(self.requests)>=128 or len(self.used_ids)>=10000:raise ValueError('Cola o referencia inválida')
        self.used_ids.add(rid)
        self.requests[rid]={'owner':owner,'root':root,'kind':kind,'text':text,'state':'pending' if choices else 'notice','expires':time.monotonic()+seconds,'sent':False,**extra}
    def rpc(self,d):
        with self.lock:
            self.expire();op=d.get('op');owner=d.get('owner');root=d.get('root');rid=d.get('id','')
            if not valid_id(owner) or not valid_id(root):raise ValueError('Ámbito inválido')
            # This operation is reachable only after HMAC verification by the HTTP handler.
            # Return no path, key, identifier or session details. No activation or authorization.
            if op=='diagnose':return {'protocol':23,'project_match':d.get('project')==self.project}
            if d.get('project')!=self.project:raise ValueError('Ámbito inválido')
            if op=='activation_request':
                mode=d.get('mode');now=time.monotonic()
                if self.mode!='normal' or mode not in ('notify','away') or mode=='away' and not self.allow_away or now-self.last_activation<15 or any(r['kind']=='activation' for r in self.requests.values()):return {'state':'disabled'}
                self.new(rid,owner,root,'activation',f'Activar {mode} para el proyecto {self.project} (máximo {self.max_seconds/3600:g} h).',True,120,mode=mode)
                self.last_activation=now;self.audit('activation_requested',rid)
                if mode=='notify' and self.notify_without_totp:
                    self.requests[rid].update(state='decided',decision='yes');self.audit('notify_local_opt_in',rid)
                return {'state':'pending'}
            if op=='activation_poll':
                r=self.requests.get(rid)
                if not r or r['kind']!='activation' or (r['owner'],r['root'])!=(owner,root):return {'state':'missing'}
                if r['state']=='decided':
                    self.requests.pop(rid);
                    if r.get('decision')!='yes' or self.mode!='normal':return {'state':'rejected'}
                    self.owner,self.root,self.mode=owner,root,r['mode'];self.epoch=secrets.token_hex(16);self.heartbeat=self.last_progress=time.monotonic();self.deadline=self.heartbeat+self.max_seconds;self.audit('activated',rid)
                    return {'state':'active',**self.status_for(owner,root)}
                return {'state':r['state']}
            if op=='activation_cancel':
                r=self.requests.get(rid)
                if r and r['kind']=='activation' and (r['owner'],r['root'])==(owner,root):self.requests.pop(rid,None)
                return {'state':'expired'}
            if op=='status':
                status=self.status_for(owner,root)
                if status['mode']!='normal':
                    status['chat_pending']=any(item['state']=='queued' for item in self.chat.values())
                    status['request_pending']=any(r['kind']=='orchestrator_request' and r['state']=='decided' and r.get('decision')=='yes' for r in self.requests.values())
                if status['mode']=='away' and self.stopped:
                    status['stopped']=True
                    status['stop_id']=next((k for k,v in self.requests.items() if v['kind']=='stop' and v['state']=='decided' and v.get('decision')=='yes'),None)
                return status
            if (owner,root)!=(self.owner,self.root) or self.mode=='normal':return {'mode':'normal','epoch':self.epoch}
            if op=='disable':self.disable();return {'mode':'normal'}
            if op=='heartbeat':
                self.heartbeat=time.monotonic();self.status={k:d[k] for k in ('active','tokens','steps','minutes') if type(d.get(k)) in (int,float) and 0<=d[k]<=10**12}
                roles=d.get('active_agents')
                if isinstance(roles,dict):self.status['active_agents']={k:v for k,v in roles.items() if k in ROLES and type(v) is int and 0<=v<=1000}
                return self.status_for(owner,root)
            if op=='chat_claim':
                if not self.allow_chat:return {'state':'empty'}
                for ref,item in self.chat.items():
                    if item['kind']=='read' and item['state']=='queued':
                        item['state']='claimed';self.audit('chat_claimed',ref)
                        return {'state':'claimed','id':ref,'kind':item['kind'],'text':item['text'],'history':self.history[-2:],'session_context':self.allow_session_context}
                return {'state':'empty'}
            if op=='chat_check':
                item=self.chat.get(rid)
                return {'state':'valid' if item and item['kind']=='read' and item['state']=='claimed' and self.allow_chat else 'missing'}
            if op=='chat_finish':
                item=self.chat.get(rid)
                if not self.allow_chat or not item or item['kind']!='read' or item['state']!='claimed':return {'state':'missing'}
                self.chat.pop(rid);answer=d.get('answer','');ok=d.get('ok') is True;reason=d.get('reason')
                if item['kind']=='read':
                    if not ok:
                        answer={
                            'OLLAMA_MODEL_MISSING':'[OLLAMA_MODEL_MISSING] Ollama no encontró el modelo local lfm3:1.7b-q4_K_M.',
                            'GENERATION_FAILED':'[GENERATION_FAILED] No se pudo consultar LFM3. Comprueba que Ollama está activo en este equipo.',
                            'GENERATION_TIMEOUT':'[GENERATION_TIMEOUT] LFM3 no respondió a tiempo.',
                        }.get(reason if isinstance(reason,str) else '', 'No se pudo obtener una respuesta segura. Consulta OpenCode localmente.')
                    elif not isinstance(answer,str) or not safe_chat(answer):answer='[FILTERED] Respuesta no transmitida por el filtro de privacidad.';ok=False
                    else:self.history=(self.history+[{'question':item['text'],'answer':answer}])[-4:]
                    self.chat_results.append(answer)
                self.audit('chat_finished' if ok else 'chat_unconfirmed',rid);return {'state':'recorded'}
            if op=='ask':
                kind=d.get('kind');fmt=d.get('format');text=d.get('text')
                recommendation=d.get('recommendation');reason=d.get('reason');options=d.get('options',[])
                if (self.stopped or self.mode!='away' or not self.allow_questions
                    or kind not in ('scope_change','unresolved_blocker','clarification')
                    or fmt not in ('open','options') or not safe_consultation(text)
                    or not safe_consultation(recommendation,500) or not safe_consultation(reason,250)
                    or not isinstance(options,list) or not all(safe_consultation(o,100) and '\n' not in o for o in options)
                    or (fmt=='open' and options)
                    or (fmt=='options' and not (2<=len(options)<=4 and len(set(options))==len(options) and recommendation in options))):
                    return {'state':'disabled'}
                now=time.monotonic();self.notice_times=[t for t in self.notice_times if now-t<60]
                if len(self.notice_times)>=20:return {'state':'disabled'}
                self.notice_times.append(now)
                self.new(rid,owner,root,kind,text,True,format=fmt,recommendation=recommendation,
                         reason=reason,options=options,reply_ids=[])
                return {'state':'pending'}
            if op=='publish':
                kind=d.get('kind');text=d.get('text','');choices=d.get('choices',False)
                if kind not in CATEGORIES and kind!='model_switch' or not isinstance(text,str) or len(text)>2000 or type(choices) is not bool:raise ValueError('Evento inválido')
                if not self.cfg['notifications'].get(kind,kind in ('status','model_switch')):return {'state':'disabled'}
                now=time.monotonic();self.notice_times=[t for t in self.notice_times if now-t<60]
                if len(self.notice_times)>=20:return {'state':'disabled'}
                if kind in ('critical_error','model_switch'):
                    role=d.get('agent')
                    if role not in ROLES:role='OpenCode'
                    if kind=='model_switch':
                        if role not in ROLES:return {'state':'disabled'}
                        text=f'{role}: cambio de modelo notificado por una extensión local.'
                    else:
                        text=f'{role}: '+FAILURES.get(d.get('cause'),FAILURES['unknown'])
                    choices=False
                    if now-self.recent_notices.get(text,-1e9)<120:return {'state':'duplicate'}
                    self.recent_notices[text]=now
                elif kind=='permission_request':
                    role=d.get('agent');text='Solicitud nativa pendiente. Resolver en OpenCode localmente.'+(f' Agente: {role}.' if role in ROLES else '');choices=False
                elif choices:
                    if self.stopped or self.mode!='away' or kind not in ('scope_change','unresolved_blocker') or not self.allow_questions or not safe_question(text):return {'state':'disabled'}
                elif kind=='budget_limit' and d.get('budgetKind') in ('max_minutes','max_tokens') and type(d.get('observed')) in (int,float) and 0<=d['observed']<=10**12 and self.cfg['budgets'].get(d['budgetKind']) is not None and d['observed']>=self.cfg['budgets'][d['budgetKind']]:
                    label='Minutos' if d['budgetKind']=='max_minutes' else 'Tokens explícitos';text=f'{label}: {d["observed"]} / {self.cfg["budgets"][d["budgetKind"]]}. Aviso, no parada automática.'
                else:
                    # No free-text notifications. Metrics come exclusively from bounded numeric fields.
                    text='Consulta el contexto local de OpenCode.' if kind!='status' else self.summary()
                self.notice_times.append(now)
                self.new(rid,owner,root,kind,text,choices)
                if kind!='status':self.last_category=kind
                return {'state':'pending' if choices else 'notice'}
            if op=='request_take':
                if not self.requests_enabled():return {'state':'disabled'}
                for ref,request in self.requests.items():
                    if request['kind']=='orchestrator_request' and request['state']=='decided' and request.get('decision')=='yes':
                        request['state']='claimed';self.audit('orchestrator_request_claimed',ref)
                        return {'state':'claimed','id':ref,'text':request['text']}
                return {'state':'empty'}
            r=self.requests.get(rid)
            if not r or (r['owner'],r['root'])!=(owner,root):return {'state':'missing'}
            if r['kind']=='stop':
                if self.mode!='away' or not self.stopped or r.get('decision')!='yes':return {'state':'missing'}
                if op=='stop_take' and r['state']=='decided':
                    r['state']='claimed';self.audit('stop_claimed',rid);return {'state':'claimed'}
                if op=='stop_finish' and r['state']=='claimed':
                    count,pending=d.get('count'),d.get('pending')
                    if not all(type(n) is int and 0<=n<=10000 for n in (count,pending)):return {'state':'invalid'}
                    self.requests.pop(rid);self.audit('stop_unconfirmed' if pending else 'stop_finished',rid)
                    self.system_notice=(f'Parada: {count} interrupciones confirmadas. '
                        +(f'Sin confirmar: {pending}. Revisa OpenCode.' if pending else 'Sin ejecuciones activas detectadas.')
                        +(f' Peticiones retiradas del puente: {r["withdrawn"]}.' if r['withdrawn'] else '')
                        +' Peticiones bloqueadas. Para reactivar usa /away_off y vuelve a activar Away desde OpenCode.')
                    return {'state':'recorded'}
                return {'state':'missing'}
            if r['kind']=='orchestrator_request':
                if not self.requests_enabled():return {'state':'missing'}
                if op=='request_result' and r['state']=='waiting':
                    answer=d.get('answer')
                    result=d.get('result')
                    if result=='answer' and safe_chat(answer) and not re.search(r'(?i)\b(?:clave|password|contraseña|secret|credencial|otp|totp|token)\b',answer):
                        text=answer+(' … (respuesta recortada)' if d.get('shortened') is True else '')
                    else:
                        text={'failed':'La ejecución falló.','cancelled':'Petición interrumpida o cancelada.',
                              'ambiguous':'No se pudo aislar la respuesta de esta petición. Consulta OpenCode.'}.get(result,'Respuesta reservada por privacidad. Consulta OpenCode.')
                    self.requests.pop(rid);self.audit('orchestrator_result',rid)
                    self.chat_results.append(f'Orquestador · #{rid[:12]}\n{text}')
                    return {'state':'recorded'}
                if r['state']!='claimed':return {'state':'missing'}
                if op=='request_check':return {'state':'valid'}
                if op=='request_finish':
                    ok=d.get('ok') is True
                    if ok:r.update(state='waiting',text='',expires=min(self.deadline,time.monotonic()+3600))
                    else:self.requests.pop(rid)
                    self.audit('orchestrator_request_delivered' if ok else 'orchestrator_request_unconfirmed',rid)
                    self.chat_results.append(
                        f'Petición #{rid[:12]} encolada en OpenCode.'
                        if ok else 'Entrega de la petición no confirmada. Revisa la conversación de OpenCode antes de reenviarla.'
                    )
                    return {'state':'recorded'}
                return {'state':'missing'}
            if r['kind'] in ('activation','report','chat_action'):return {'state':'missing'}
            if op=='cancel':self.requests.pop(rid,None);return {'state':'expired'}
            if op=='poll' and r['state']=='decided' and self.mode=='away':
                r['state']='claimed';self.audit('claimed',rid)
                if r.get('format') and r['decision']=='yes':
                    return {'state':'claimed','decision':'answer','answer':r['answer'],'kind':r['kind']}
                return {'state':'claimed','decision':r['decision']}
            if op=='ack' and r['state']=='claimed':
                self.requests.pop(rid,None);self.audit('applied' if d.get('ok') is True else 'unconfirmed',rid);return {'state':'applied' if d.get('ok') is True else 'unconfirmed'}
            if op in ('poll','ack'):return {'state':r['state']}
            raise ValueError('Operación inválida')
    def consultation(self,rid,mid):
        r=self.requests.get(rid)
        if (self.mode=='away' and self.allow_questions and not self.stopped and r and r.get('format')
            and r['state']=='pending' and r['sent'] and type(mid) is int and mid in r['reply_ids']):
            return r
    def reply_to_consultation(self,mid):
        with self.lock:
            self.expire()
            return next((rid for rid in self.requests if self.consultation(rid,mid)),None)
    def select_answer(self,rid,mid,choice=None,text=None):
        with self.lock:
            self.expire();r=self.consultation(rid,mid)
            if not r:return 'expired',None
            if choice=='r':text=r['recommendation']
            elif choice=='e':text=None
            elif choice is not None:
                if choice not in ('0','1','2','3') or int(choice)>=len(r['options']):return 'expired',None
                text=r['options'][int(choice)]
            if choice!='e' and not safe_consultation(text):return 'unsafe',None
            # Never reuse a ForceReply challenge after changing the selected answer.
            for cid,c in list(self.challenges.items()):
                if c['rid']==rid:self.challenges.pop(cid)
            if choice=='e':
                r.pop('answer',None)
                return 'edit',r['recommendation']
            r['answer']=text
            if r['kind']=='clarification':
                r.update(state='decided',decision='yes');self.audit('clarification_received',rid)
                return 'received',None
            return 'totp',self.challenge(rid)
    def reject(self,rid,mid=None):
        with self.lock:
            self.expire();r=self.requests.get(rid)
            if not r or r['state']!='pending' or not r['sent']:return False
            if r.get('format') and not self.consultation(rid,mid):return False
            r['state']='decided';r['decision']='no';self.audit('rejected',rid)
            return True
    def challenge(self,rid):
        with self.lock:
            self.expire();r=self.requests.get(rid)
            if not self.can_confirm(r):return None
            for cid,c in self.challenges.items():
                if c['rid']==rid:return cid
            if len(self.challenges)>=16:return None
            cid=secrets.token_hex(16);self.challenges[cid]={'rid':rid,'expires':min(r['expires'],time.monotonic()+120),'message_id':None};self.audit('challenge',rid);return cid
    def verify_otp(self,cid,code):
        with self.lock:
            self.expire();c=self.challenges.get(cid);r=self.requests.get(c['rid']) if c else None
            if not self.can_confirm(r):return 'invalid'
            rid=c['rid'];now=time.time();mono=time.monotonic()
            try:
                self.db.execute('BEGIN IMMEDIATE');last,fail,until=self.db.execute('SELECT last_step,failures,locked_until FROM auth WHERE id=1').fetchone()
                if now<until or mono<self.locked_mono:self.db.rollback();return 'locked'
                if until>0:fail=0
                step=match_totp(self.secret,code,now,last)
                if step is None:
                    # A valid but already consumed counter remains rejected. Distinguish it
                    # from a wrong code for recovery; do not lower the attempt/lockout policy.
                    reused=match_totp(self.secret,code,now) is not None
                    fail+=1;until=now+900 if fail>=3 else 0
                    self.db.execute('UPDATE auth SET failures=?,locked_until=? WHERE id=1',(fail,until));self.db.commit()
                    if fail>=3:self.locked_mono=mono+900;self.challenges.clear()
                    self.audit('otp_reused' if reused else 'otp_failed',rid);return 'locked' if fail>=3 else 'reused' if reused else 'invalid'
                self.db.execute('UPDATE auth SET last_step=?,failures=0,locked_until=0 WHERE id=1',(step,));self.db.commit()
            except Exception:self.db.rollback();raise
            # Consume before any authorization; crash or race fails closed.
            self.challenges.pop(cid,None);self.expire()
            if self.requests.get(rid) is not r or r['state']!='pending':return 'invalid'
            r['state']='decided';r['decision']='yes';self.audit('otp_verified',rid)
            if r['kind']=='stop':
                self.stopped=True
                r['withdrawn']=0
                self.challenges.clear()
                for key,item in list(self.requests.items()):
                    if key!=rid and item['state']!='notice':
                        if item['kind']=='orchestrator_request':
                            r['withdrawn']+=1
                        self.requests.pop(key)
                r['expires']=time.monotonic()+60
                self.audit('stop_authorized',rid)
                return 'stopping'
            if r['kind']=='orchestrator_request':
                r['expires']=min(self.deadline,time.monotonic()+1800)
                return 'queued'
            if r['kind']=='report':
                self.requests.pop(rid,None)
                return 'report'
            return 'approved'
    def requests_enabled(self):
        return not self.stopped and self.mode=='away' and self.allow_chat and self.allow_orchestrator_requests
    def can_confirm(self,r):
        if not r or r['state']!='pending' or not r['sent']:return False
        if r.get('format') and (not self.allow_questions or self.stopped or not r.get('answer')):return False
        return {
            'activation':self.mode=='normal',
            'scope_change':self.mode=='away',
            'unresolved_blocker':self.mode=='away',
            'report':self.mode!='normal',
            'orchestrator_request':self.requests_enabled(),
            'stop':self.mode=='away' and self.allow_away,
        }.get(r['kind'],False)
    def challenge_display(self,cid):
        with self.lock:
            self.expire();c=self.challenges.get(cid);r=self.requests.get(c['rid']) if c else None
            if not r or r['state']!='pending':return None
            remaining=max(0,int(c['expires']-time.monotonic()))
            display=r['text']
            if r.get('format'):display+='\n\nRespuesta que vas a confirmar:\n'+r['answer']
            return display+'\nReferencia: '+c['rid'][:12]+f'\nTiempo restante aproximado: {remaining} s.'
    @staticmethod
    def prompt_ids(c):
        # Older prompt IDs remain bound to the SAME challenge only; retrying the
        # confirmation button must not silently invalidate a reply to its first prompt.
        return set(c.get('previous_message_ids',())) | ({c['message_id']} if c.get('message_id') is not None else set())
    def bind_challenge(self,cid,message_id):
        with self.lock:
            self.expire();c=self.challenges.get(cid)
            if not c or type(message_id) is not int or message_id<=0:return False
            r=self.requests.get(c['rid'])
            if not r or r['state']!='pending':return False
            if any(message_id in self.prompt_ids(other) for other_id,other in self.challenges.items() if other_id!=cid):return False
            previous=list(c.get('previous_message_ids',()))
            old=c.get('message_id')
            if old is not None and old!=message_id and old not in previous:previous.append(old)
            c['previous_message_ids']=[mid for mid in previous if mid!=message_id][-3:]
            c['message_id']=message_id
            return True
    def reply_challenge(self,message):
        # Reply to an exact ForceReply prompt, never authorize from a global latest request.
        with self.lock:
            self.expire();reply=message.get('reply_to_message')
            if not isinstance(reply,dict) or type(reply.get('message_id')) is not int:return None
            matches=[cid for cid,c in self.challenges.items() if reply['message_id'] in self.prompt_ids(c)]
            return matches[0] if len(matches)==1 else None
    def single_pending_challenge(self):
        # Used only to resend a prompt, NEVER to approve the unbound code.
        with self.lock:
            self.expire()
            ids=[cid for cid,c in self.challenges.items() if self.requests.get(c['rid'],{}).get('state')=='pending']
            return ids[0] if len(ids)==1 else None
    def request_stop(self):
        with self.lock:
            self.expire()
            if self.mode!='away' or not self.allow_away:return False
            if any(r['kind']=='stop' and r.get('decision')!='no' for r in self.requests.values()):return False
            if len(self.requests)>=128 or len(self.used_ids)>=10000:return False
            self.new(secrets.token_hex(16),self.owner,self.root,'stop',
                     'Interrumpir el orquestador y sus subagentes de este proyecto. Bloquea nuevas peticiones. No revierte archivos ni borra la cola de OpenCode.',True,120)
            return True
    def request_chat(self,text,message_id,action=False):
        with self.lock:
            self.expire()
            if action:return 'action_disabled'
            if self.mode=='normal' or not self.allow_chat:return 'disabled'
            if not safe_chat(text):return 'unsafe'
            if type(message_id) is not int or message_id<=0:return 'unsafe'
            if message_id in self.chat_seen:return 'duplicate'
            now=time.monotonic();self.chat_times=[x for x in self.chat_times if now-x<300]
            if len(self.chat_seen)>=10000 or len(self.chat_times)>=8 or self.chat_count>=30 or len(self.chat)>=5:return 'limit'
            self.chat_seen.add(message_id);self.chat_times.append(now);self.chat_count+=1;rid=secrets.token_hex(16)
            greeting=text.casefold().strip(' ¡!¿?.,')
            if greeting in ('hola','buenas','buenos días','buenas tardes','buenas noches','gracias','muchas gracias'):
                self.chat_results.append('¡De nada!' if 'gracias' in greeting else '¡Hola! ¿En qué te puedo ayudar?')
                return 'greeting'
            self.chat[rid]={'kind':'read','text':text,'state':'queued','expires':min(self.deadline,now+120)}
            self.audit('chat_read_requested',rid);return 'pending'
    def request_orchestrator(self,text,message_id):
        with self.lock:
            self.expire()
            if not self.requests_enabled():return 'disabled'
            if not safe_chat(text) or type(message_id) is not int or message_id<=0:return 'unsafe'
            if message_id in self.chat_seen:return 'duplicate'
            if len(self.chat_seen)>=10000 or len(self.requests)>=128 or len(self.used_ids)>=10000:return 'limit'
            if any(r['kind']=='orchestrator_request' and r['state']!='waiting' and (r['state']!='decided' or r.get('decision')=='yes') for r in self.requests.values()):return 'limit'
            rid=secrets.token_hex(16)
            self.new(rid,self.owner,self.root,'orchestrator_request',text,True,120)
            self.chat_seen.add(message_id)
            self.audit('orchestrator_request_requested',rid)
            return 'pending'
    def disable_chat(self):
        with self.lock:
            self.allow_chat=False;self.chat.clear();self.history.clear();self.chat_results.clear()
            for rid,r in list(self.requests.items()):
                if r['kind']=='orchestrator_request':self.requests.pop(rid)
            self.expire()
    def request_report(self):
        with self.lock:
            self.expire()
            if self.mode=='normal' or self.report is None or any(r['kind']=='report' for r in self.requests.values()):return None
            rid=secrets.token_hex(16);self.new(rid,self.owner,self.root,'report','Enviar la copia HTML que seleccionaste localmente al iniciar el puente.',True,120);return rid
    def summary(self):
        with self.lock:
            self.expire();s=self.status;count=sum(r['state']=='pending' for r in self.requests.values());remaining=max(0,int((self.deadline-time.monotonic())/60)) if self.mode!='normal' else 0
            latch='Parada solicitada: peticiones bloqueadas.\n' if self.stopped else ''
            return latch+f'Modo: {self.mode}\nProyecto: {self.project}\nSesiones activas observadas: {s.get("active","N/D")}\nTokens explícitos: {s.get("tokens","N/D")}\nPasos: {s.get("steps","N/D")}\nMinutos de actividad: {s.get("minutes","N/D")}\nMinutos máximos restantes: {remaining}\nSolicitudes remotas pendientes: {count}\nChat informativo: {"sí" if self.mode!="normal" and self.allow_chat else "no"}\nPeticiones con /request y TOTP: {"sí" if self.requests_enabled() else "no"}\nConsultas y entregas IA pendientes: {len(self.chat)}\nDatos parciales; no acreditan aceptación SDD.'
    def flush(self,tg):
        with self.lock:
            self.expire();rows=[(rid,r.copy()) for rid,r in self.requests.items() if not r['sent'] and r['state'] in ('pending','notice')][:10];notice=self.system_notice
        if notice:
            tg.send(notice)
            with self.lock:
                if self.system_notice==notice:self.system_notice=None
        for rid,r in rows:
            with self.lock:
                self.expire();live=self.requests.get(rid)
                if not live or live['state']!=r['state'] or live['sent']:continue
            buttons=[[{'text':'Continuar con TOTP','callback_data':'y:'+rid},{'text':'Rechazar','callback_data':'n:'+rid}]] if r['state']=='pending' else None
            label={'activation':'Activación humana requerida','report':'Envío de informe solicitado','orchestrator_request':'Petición para Orchestrator','stop':'Parada de emergencia','model_switch':'Cambio de modelo'}.get(r['kind'],CATEGORIES.get(r['kind'],'Aviso'))
            if r.get('format'):body,buttons=consultation_card(rid,r)
            else:body=label+'\n'+r['text']+('\nRef: '+rid[:12] if buttons else '')
            sent=tg.send(body,buttons)
            with self.lock:
                live=self.requests.get(rid)
                if live:
                    if r['state']=='notice':self.requests.pop(rid,None)
                    else:
                        if r.get('format'):
                            mid=sent.get('message_id') if isinstance(sent,dict) else None
                            if type(mid) is not int or mid<=0:continue
                            live['reply_ids']=[mid]
                        live['sent']=True
        with self.lock:
            self.expire();results=self.chat_results[:];result_epoch=self.epoch;warn=self.mode!='normal' and not self.expiry_warned and self.deadline-time.monotonic()<=300
            if warn:self.expiry_warned=True
        for text in results:
            with self.lock:
                self.expire()
                if self.mode=='normal' or self.epoch!=result_epoch or not self.allow_chat:break
            tg.send(text)
            with self.lock:
                if self.epoch==result_epoch and self.chat_results and self.chat_results[0]==text:self.chat_results.pop(0)
        if warn:tg.send('El modo remoto caducará en un máximo de cinco minutos. No cancela procesos. Renueva localmente si procede.')
        with self.lock:
            self.expire();due=self.mode!='normal' and self.status.get('active',0)>0 and time.monotonic()-self.last_progress>=1800
        if due:
            tg.send('Informe periódico\n'+self.summary())
            with self.lock:self.last_progress=time.monotonic()

def send_otp_prompt(tg,store,cid):
    display=store.challenge_display(cid)
    if display is None:return False
    result=tg.send('Confirmación de:\n'+display+'\n\nResponde A ESTE mensaje (usa Responder si hace falta) con los seis dígitos NUEVOS del Authenticator. No reutilices uno ya usado (por ejemplo, en Notify). No envíes la clave de alta.',force_reply=True)
    return isinstance(result,dict) and store.bind_challenge(cid,result.get('message_id'))

def answer_consultation(tg,store,rid,mid,**selection):
    result,value=store.select_answer(rid,mid,**selection)
    if result=='edit':
        sent=tg.send(f'Consulta #{rid[:12]} · Responde a este mensaje con tu texto definitivo (hasta 1500 caracteres).\n\nSugerencia para copiar y editar:\n{value}',force_reply='answer')
        new_id=sent.get('message_id') if isinstance(sent,dict) else None
        with store.lock:
            store.expire();r=store.consultation(rid,mid)
            if r and type(new_id) is int and new_id>0:
                r['reply_ids']=[r['reply_ids'][0],new_id]
    elif result=='received':tg.send(f'Respuesta recibida para la consulta #{rid[:12]}.')
    elif result=='totp':
        if not value or not send_otp_prompt(tg,store,value):tg.send('No se pudo iniciar la confirmación. Vuelve a seleccionar tu respuesta.')
    elif result=='unsafe':tg.send('Respuesta no admitida. Responde a la consulta con hasta 1500 caracteres, sin rutas, comandos, código ni datos privados.')
    else:tg.send('Consulta no vigente o mensaje incorrecto.')

def handle_update(u,tg,store):
    c=u.get('callback_query');m=u.get('message')
    if c:
        if not valid_sender(c.get('from',{}),c.get('message',{}).get('chat',{}),tg.user):
            store.audit_unauthorized()
            return
        raw=c.get('data','');match=re.fullmatch(r'([ynre0-3]):([a-f0-9]{32})',raw) if isinstance(raw,str) else None
        if not match:return
        mid=c['message'].get('message_id')
        if match[1] not in ('y','n'):
            tg.call('answerCallbackQuery',{'callback_query_id':c['id']})
            answer_consultation(tg,store,match[2],mid,choice=match[1])
            return
        if match[1]=='n':
            ok=store.reject(match[2],mid);tg.call('answerCallbackQuery',{'callback_query_id':c['id'],'text':'Rechazado' if ok else 'Solicitud no vigente'});return
        cid=store.challenge(match[2]);tg.call('answerCallbackQuery',{'callback_query_id':c['id'],'text':'Verificación necesaria' if cid else 'Solicitud no vigente'})
        if cid:
            # Only the exact ForceReply prompt can authorize; no legacy /otp parser.
            if not send_otp_prompt(tg,store,cid):tg.send('No se pudo vincular el mensaje o caducó la solicitud. Pulsa de nuevo el botón de confirmación; si ha caducado, solicita el modo otra vez desde OpenCode.')
        return
    if not m:return
    if not valid_sender(m.get('from',{}),m.get('chat',{}),tg.user):
        store.audit_unauthorized()
        return
    if type(m.get('date')) is not int or m['date']<int(store.boot)-1 or abs(time.time()-m['date'])>120:return
    command=m.get('text','')
    if not isinstance(command,str):return
    command=command.strip()
    legacy=command.lower().startswith('/otp')
    code=parse_otp(command)
    cid=store.reply_challenge(m)
    # Revocation and other explicit bot commands must still work when Telegram's
    # reply composer is open. Never send text from an OTP reply to the model.
    if legacy or code is not None or re.fullmatch(r'[0-9]{3}[\s-]*[0-9]{3}',command) or (cid and not command.startswith('/')):
        result=store.verify_otp(cid,code) if not legacy and cid and code is not None else 'unbound' if code is not None and not cid and not legacy else 'format' if not legacy else 'legacy'
        # Best effort deletion; Telegram bots are not end-to-end encrypted.
        try:tg.call('deleteMessage',{'chat_id':tg.user,'message_id':m['message_id']})
        except Exception:pass
        if result=='report':
            with store.lock:
                store.expire();data=store.report if store.mode!='normal' else None;store.report=None
            if data is not None:
                try:tg.document(data);tg.send('Copia local del informe enviada. No se ha ejecutado ningún script remoto.')
                except Exception:tg.send('Envío no confirmado. La autorización se ha consumido.')
            else:tg.send('Informe no disponible o modo revocado.')
        elif result=='stopping':tg.send('Peticiones bloqueadas. Solicitando la interrupción en OpenCode…')
        elif result=='queued':tg.send('TOTP verificado. Enviaré la petición cuando el orquestador esté libre (máximo 30 minutos).')
        elif result=='approved':tg.send('TOTP verificado. Respuesta puntual registrada; no equivale a ejecución ni aceptación SDD.')
        elif result=='legacy':tg.send('Formato antiguo deshabilitado. Responde al mensaje de confirmación con solo seis dígitos.')
        elif result=='unbound':
            tg.send('El código NO se ha usado: falta una respuesta vinculada al mensaje TOTP o la solicitud ya no está vigente. Usa Responder en el mensaje de confirmación, no en el aviso inicial.')
            # If exactly one request has a live challenge and the code was sent as
            # a standalone message, offer a new ForceReply. No code is retained,
            # validated or applied, and the original deadline remains unchanged.
            pending=store.single_pending_challenge() if 'reply_to_message' not in m else None
            if pending and send_otp_prompt(tg,store,pending):pass
            elif not pending:tg.send('Si no tienes un mensaje TOTP vigente, pulsa Continuar con TOTP o solicita /away o /notify de nuevo en OpenCode.')
            else:tg.send('La solicitud ha caducado. Solicita el modo otra vez en OpenCode.')
        elif result=='format':tg.send('Formato no válido: responde con seis dígitos del Authenticator, sin texto ni comandos.')
        elif result=='reused':tg.send('Código ya utilizado o anterior a uno utilizado. Espera al siguiente código del Authenticator y responde al mismo mensaje. No se ha autorizado nada; los intentos fallidos cuentan para el bloqueo.')
        elif result=='locked':tg.send('Verificación bloqueada temporalmente (15 min). No insistas. Tras el bloqueo, solicita una nueva activación en OpenCode.')
        else:tg.send('Código incorrecto, fuera de su intervalo o solicitud caducada. Comprueba la hora automática del servidor y del móvil, la cuenta SDD Remote del Authenticator y usa un código nuevo. Si caducó la solicitud, solicita el modo otra vez en OpenCode.')
        return
    if 'reply_to_message' in m and not command.startswith('/'):
        reply=m['reply_to_message']
        mid=reply.get('message_id') if isinstance(reply,dict) else None
        rid=store.reply_to_consultation(mid)
        if rid:answer_consultation(tg,store,rid,mid,text=command)
        else:tg.send('No hay una consulta activa para ese mensaje. Para hablar con el chat, envía un mensaje nuevo.')
        return
    if command in ('/status','/progress','/metrics','/pending','/agents','/report'):tg.send(store.summary())
    elif command=='/report_file':
        if not store.request_report():tg.send('No hay copia HTML autorizada localmente, ya hay una solicitud o el modo está desactivado.')
    elif command in ('/away_off','/revoke_all'):
        with store.lock:store.disable()
        tg.send('Modo normal. Solicitudes invalidadas. No se cancelan procesos ni permisos nativos.')
    elif command=='/chat_off':
        store.disable_chat()
        tg.send('Conversación remota desactivada hasta reiniciar el puente. No cancela trabajo ya iniciado en OpenCode.')
    elif command=='/stop':
        if not store.request_stop():tg.send('Parada no disponible. Requiere Away activo y que no haya otra parada pendiente.')
    elif command in ('/start','/help'):tg.send('/status /progress /metrics /report /report_file /pending /away_off /revoke_all /chat_off\nTexto normal: chat informativo. /request petición: envía tu texto al orquestador y recibe su respuesta filtrada. /stop: interrumpe el árbol de agentes vinculado y bloquea peticiones. Ambos requieren Away y TOTP. No aprueban herramientas.')
    elif command=='/request' or command.startswith('/request '):
        result=store.request_orchestrator(command[len('/request'):].strip(),m.get('message_id'))
        if result!='duplicate':
            tg.send({
                'pending':'Petición recibida. Confirma su texto y responde con un TOTP nuevo en el mensaje de confirmación.',
                'disabled':'Peticiones no habilitadas. Requieren modo Away y habilitación local.',
                'unsafe':'Usa /request seguido de una petición breve. No envíes comandos, rutas, claves ni códigos.',
                'limit':'Ya hay una petición pendiente o se alcanzó el límite. Espera o usa OpenCode localmente.',
            }[result])
    elif command=='/do' or command.startswith('/do '):tg.send('Instrucciones remotas deshabilitadas en V2.3: no se encola nada. Usa OpenCode localmente.')
    elif not command.startswith('/'):
        result=store.request_chat(command,m.get('message_id'))
        if result=='pending':
            tg.call('sendChatAction',{'chat_id':tg.user,'action':'typing'})
        elif result not in ('duplicate','greeting'):tg.send({'disabled':'Conversación o acción no habilitada en este modo.','unsafe':'Texto no admitido. No envíes claves, códigos, archivos ni comandos.','limit':'Límite de conversación alcanzado. Inténtalo más tarde o utiliza OpenCode localmente.'}.get(result,'No admitido.'))

class LocalServer(HTTPServer):
    allow_reuse_address=False
    def server_bind(self):
        if os.name=='nt':self.socket.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        super().server_bind()
    def get_request(self):
        sock,addr=super().get_request();sock.settimeout(3);return sock,addr

def make_server(store,key,port=PORT):
    guard=ReplayGuard();last_rejection={}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*a):pass
        def reject(self,status,code):
            now=time.monotonic()
            if now-last_rejection.get(code,float('-inf'))>=5:
                last_rejection[code]=now
                print('[sdd-remote] RPC rechazado: '+code,flush=True)
            self.send_error(status)
        def do_POST(self):
            try:
                if self.path!='/rpc' or self.headers.get('Host')!=f'127.0.0.1:{self.server.server_port}' or self.headers.get('Content-Type')!='application/json' or self.headers.get('Transfer-Encoding') or len(self.headers.get_all('Content-Length',[]))!=1:self.reject(403,'REQUEST_HEADERS');return
                n=int(self.headers.get('Content-Length','0'))
                if not 0<n<=16384:self.reject(400,'REQUEST_SIZE');return
                body=self.rfile.read(n);nonce=self.headers.get('X-SDD-Nonce','');ts=self.headers.get('X-SDD-Time','');signature=self.headers.get('X-SDD-Signature','')
                if len(body)!=n:self.reject(403,'REQUEST_TRUNCATED');return
                if not guard.verify(key,nonce,ts,signature,body):self.reject(403,'REQUEST_AUTH');return
                d=json.loads(body);result=store.rpc(d);payload=json.dumps(result,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()
                self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(payload)));self.send_header('X-SDD-Signature',sign(key,'response',nonce,payload,ts));self.end_headers();self.wfile.write(payload)
            except Exception:
                try:self.reject(400,'REQUEST_INVALID')
                except OSError:pass
    return LocalServer(('127.0.0.1',port),Handler)

def serve(cfg,project,a):
    secret=unlock_seed();tg=linked_bot(cfg)
    if len(secret)!=20:raise ValueError('TOTP inválido')
    report=None
    if a.report_file:
        p=a.report_file.resolve(strict=True)
        if p.suffix.lower()!='.html' or not p.is_file():raise ValueError('Solo informe HTML local')
        with p.open('rb') as f:report=f.read(5*1024*1024+1)
        if not 0<len(report)<=5*1024*1024:raise ValueError('Informe vacío o demasiado grande')
        print('Seleccionado informe HTML local de',len(report),'bytes. Puede contener información privada.')
        if input('¿Autorizar una transferencia, con TOTP, durante esta ejecución? [s/N]: ').lower()!='s':raise ValueError('Cancelado')
    key=secrets.token_bytes(32)
    store=Store(HOME/'security.sqlite3',cfg,project,secret,allow_away=a.allow_away,allow_questions=a.allow_agent_questions,max_hours=a.max_hours,report=report,revoke_file=HOME/'revoke.signal',allow_chat=a.allow_chat,allow_session_context=a.allow_session_context,allow_orchestrator_requests=a.allow_orchestrator_requests,notify_without_totp=a.notify_without_totp)
    server=make_server(store,key);stop=threading.Event()
    def worker():
        offset=0
        while not stop.is_set():
            try:
                for u in tg.call('getUpdates',{'offset':offset,'timeout':1 if store.mode!='normal' else 5,'allowed_updates':['message','callback_query']}):
                    offset=max(offset,u['update_id']+1)
                    if stop.is_set():return
                    handle_update(u,tg,store)
                if not stop.is_set():store.flush(tg)
            except Exception:
                if not stop.is_set():print('Aviso: Telegram no disponible. Sin autoaprobaciones.',flush=True);stop.wait(3)
    if not sys.stdin.isatty():server.server_close();raise ValueError('Inicia el puente en consola interactiva')
    print('Puente activo; modo normal. Proyecto '+project+'. Away '+('habilitable por TOTP' if a.allow_away else 'no permitido; solo Notify')+'.',flush=True)
    print('Clave EFÍMERA del canal (solo en el lanzador local de OpenCode, nunca Telegram):\n'+key.hex(),flush=True)
    th=threading.Thread(target=worker,daemon=True);th.start()
    if a.battery_alerts:
        battery_bot=Telegram(tg.token,tg.user)
        threading.Thread(target=monitor_battery,args=(stop,battery_bot.send),daemon=True).start()
        print('Avisos de batería habilitados: desconexión del cargador, 50 %, 25 % y 10 %.',flush=True)
    try:server.serve_forever(poll_interval=.3)
    except KeyboardInterrupt:pass
    finally:
        stop.set();server.server_close()
        with store.lock:store.disable('shutdown')
        # Do not close DB while the worker may still be in a Telegram request.
        th.join(timeout=2)
        if not th.is_alive():store.db.close()

def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='cmd',required=True)
    for name in ('setup','test','totp-status','totp-reset','revoke-all'):sub.add_parser(name)
    s=sub.add_parser('start');s.add_argument('--project',required=True,type=Path);s.add_argument('--allow-away',action='store_true');s.add_argument('--allow-agent-questions',action='store_true');s.add_argument('--max-hours',type=int,choices=range(1,25),default=8);s.add_argument('--report-file',type=Path);s.add_argument('--allow-chat',action='store_true');s.add_argument('--allow-chat-actions',action='store_true',help='Obsoleto: se rechaza en V2.3');s.add_argument('--notify-without-totp',action='store_true')
    s.add_argument('--battery-alerts',action='store_true',help='Linux: avisa por Telegram al desconectar el cargador y al bajar al 50, 25 o 10 por ciento.')
    s.add_argument('--allow-session-context',action='store_true',help='Permite a LFM3 usar texto reciente y filtrado de la sesión raíz para responder.')
    s.add_argument('--allow-orchestrator-requests',action='store_true',help='Permite /request en Away para enviar una petición al Orchestrator tras TOTP.')
    a=p.parse_args()
    if a.cmd=='start' and a.allow_chat_actions:
        p.error('--allow-chat-actions está deshabilitado en V2.3. Elimina esa opción; el chat informativo sigue disponible.')
    if a.cmd=='start' and a.battery_alerts and not LINUX:
        p.error('--battery-alerts solo está disponible en Linux.')
    if a.cmd=='start' and a.allow_session_context and not a.allow_chat:
        p.error('--allow-session-context requiere --allow-chat.')
    if a.cmd=='start' and a.allow_orchestrator_requests and not (a.allow_away and a.allow_chat):
        p.error('--allow-orchestrator-requests requiere --allow-away y --allow-chat.')
    if LINUX:
        if os.getuid()==0 or os.geteuid()==0:
            print('Ejecuta el puente como usuario normal, no root ni sudo.',file=sys.stderr);return 1
        os.umask(0o077)
    try:
        if LINUX and a.cmd in ('setup','start','totp-status','totp-reset'):linux_crypto()
        protect_state(create=a.cmd=='setup' and not HOME.exists())
        if a.cmd=='revoke-all':
            atomic(HOME/'revoke.signal',secrets.token_bytes(32));print('Revocación solicitada. Comprueba /status; no cancela procesos ni decisiones ya entregadas.');return 0
        if a.cmd=='totp-status':
            cfg=load();secret=unlock_seed()
            if len(secret)!=20:raise ValueError('TOTP inválido')
            with contextlib.closing(sqlite3.connect(HOME/'security.sqlite3')) as db:
                row=db.execute('SELECT locked_until FROM auth WHERE id=1').fetchone()
            print('TOTP configurado. Bloqueo temporal activo: '+('sí' if row[0]>time.time() else 'no'));return 0
        with exclusive():
            if a.cmd=='setup':setup()
            elif a.cmd=='test':linked_bot(load()).send('Prueba SDD Remote Hardened. No se ha activado ningún modo.');print('Mensaje enviado.')
            elif a.cmd=='totp-reset':
                load()
                if input('¿Restablecer TOTP localmente? Escribe RESTABLECER: ')!='RESTABLECER':raise ValueError('Cancelado')
                enroll()
            else:
                if not a.project.is_dir() or a.allow_agent_questions and not a.allow_away:raise ValueError('Proyecto u opciones inválidos')
                serve(load(),project_id(a.project),a)
    except PairingError as err:
        print(str(err),file=sys.stderr);return 1
    except (OSError,ValueError,RuntimeError,KeyError,sqlite3.Error,subprocess.SubprocessError):
        print('Operación no completada: comprueba permisos/ACL, configuración, frase de desbloqueo (Linux), dependencias, consola, puerto y conexión. No se muestran secretos.',file=sys.stderr);return 1
    return 0
if __name__=='__main__':raise SystemExit(main())
