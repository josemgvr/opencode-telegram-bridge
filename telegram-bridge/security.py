"""Security primitives: Windows DPAPI or Linux passphrase-protected AES-GCM."""
import base64, ctypes, hashlib, hmac, os, re, secrets, struct, time
from ctypes import wintypes

HEX32 = re.compile(r'[0-9a-f]{32}\Z')
HEX64 = re.compile(r'[0-9a-f]{64}\Z')

def hotp(secret, counter, digits=6):
    if counter < 0: raise ValueError('counter')
    mac=hmac.new(secret,struct.pack('>Q',counter),hashlib.sha1).digest()
    offset=mac[-1]&15
    return str((struct.unpack('>I',mac[offset:offset+4])[0]&0x7fffffff)%10**digits).zfill(digits)

def match_totp(secret, code, now, last=-1):
    if not isinstance(code,str) or not re.fullmatch(r'[0-9]{6}',code): return None
    step=int(now)//30
    matches=[c for c in range(max(0,step-1),step+2) if hmac.compare_digest(hotp(secret,c),code)]
    # Reject if *any* matching step was consumed; fail closed on rare collisions.
    return max(matches) if matches and min(matches)>last else None

def sign(key, direction, nonce, body, timestamp=''):
    prefix=f'SDD-REMOTE-V2\n{direction}\n{nonce}\n{timestamp}\n'.encode('ascii')
    return hmac.new(key,prefix+body,hashlib.sha256).hexdigest()

class ReplayGuard:
    def __init__(self): self.seen={}
    def verify(self,key,nonce,ts,signature,body,now=None,mono=None):
        now=time.time() if now is None else now; mono=time.monotonic() if mono is None else mono
        if not (isinstance(nonce,str) and HEX32.fullmatch(nonce) and isinstance(ts,str) and re.fullmatch(r'[0-9]{1,12}',ts) and isinstance(signature,str) and HEX64.fullmatch(signature)): return False
        if abs(now-int(ts))>30 or not hmac.compare_digest(sign(key,'request',nonce,body,ts),signature): return False
        self.seen={n:t for n,t in self.seen.items() if mono-t<=65}
        if nonce in self.seen or len(self.seen)>=10000:return False
        self.seen[nonce]=mono;return True

# DPAPI user scope, no UI. No insecure platform fallback.
def dpapi(data, decrypt=False):
    if os.name!='nt': raise RuntimeError('DPAPI requiere Windows')
    class Blob(ctypes.Structure):
        _fields_=[('cbData',wintypes.DWORD),('pbData',ctypes.POINTER(ctypes.c_ubyte))]
    crypt=ctypes.WinDLL('crypt32',use_last_error=True); kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    kernel.LocalFree.argtypes=[ctypes.c_void_p];kernel.LocalFree.restype=ctypes.c_void_p
    buf=(ctypes.c_ubyte*len(data)).from_buffer_copy(data); src=Blob(len(data),buf); out=Blob()
    if decrypt:
        f=crypt.CryptUnprotectData; f.argtypes=[ctypes.POINTER(Blob),ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(Blob)]
    else:
        f=crypt.CryptProtectData;f.argtypes=[ctypes.POINTER(Blob),wintypes.LPCWSTR,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(Blob)]
    f.restype=wintypes.BOOL
    try:
        if not f(ctypes.byref(src),None,None,None,None,1,ctypes.byref(out)):raise ctypes.WinError(ctypes.get_last_error())
        return ctypes.string_at(out.pbData,out.cbData)
    finally:
        ctypes.memset(buf,0,len(data))
        if out.pbData:
            ctypes.memset(out.pbData,0,out.cbData);kernel.LocalFree(ctypes.cast(out.pbData,ctypes.c_void_p))

def enrollment():
    secret=secrets.token_bytes(20)
    return secret,base64.b32encode(secret).decode('ascii')

# Defense in depth only. Never treat this as comprehensive DLP.
SENSITIVE=re.compile(r'(?i)(?:https?://|[a-z]:[\\/]|\\\\|(?:^|\s)/(?:home|users|mnt|tmp)/|\.env\b|(?:token|secret|password|contrase[ñn]a|api[_ -]?key|bearer|private key)\s*[:= ]|\b\d{6,}:[a-z0-9_-]{10,}|-----BEGIN|[A-Za-z0-9_+/=-]{36,}|[\w.+-]+@[\w.-]+\.[a-z]{2,}|[`<>\[\]{}]|[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069])')
def safe_question(text):
    return isinstance(text,str) and 1<=len(text)<=500 and not SENSITIVE.search(text)


# Linux encrypted seed envelope v1. The passphrase is never stored, and the
# format deliberately has no plaintext or machine-key fallback.
LINUX_MAGIC = b'SDD-TOTP-LINUX-v1\x00'

def linux_crypto():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
        from cryptography.exceptions import InvalidTag
    except ImportError:
        raise RuntimeError('Falta python3-cryptography en el intérprete seleccionado') from None
    return AESGCM, Scrypt, InvalidTag

def linux_key(passphrase, salt):
    if not isinstance(passphrase,str) or len(passphrase)<16 or len(passphrase.encode('utf8'))>1024:
        raise ValueError('Frase de desbloqueo inválida: mínimo 16 caracteres')
    _, Scrypt, _ = linux_crypto()
    return Scrypt(salt=salt,length=32,n=2**17,r=8,p=1).derive(passphrase.encode('utf8'))

def linux_encrypt(seed, passphrase):
    if not isinstance(seed,bytes) or len(seed)!=20:raise ValueError('Semilla TOTP inválida')
    AESGCM, _, _ = linux_crypto()
    salt=secrets.token_bytes(16);nonce=secrets.token_bytes(12)
    header=LINUX_MAGIC+salt+nonce
    return header+AESGCM(linux_key(passphrase,salt)).encrypt(nonce,seed,header)

def linux_decrypt(blob, passphrase):
    AESGCM, _, InvalidTag = linux_crypto()
    n=len(LINUX_MAGIC)
    if len(blob)!=n+16+12+20+16 or not blob.startswith(LINUX_MAGIC):
        raise ValueError('Formato de semilla Linux inválido')
    salt=blob[n:n+16];nonce=blob[n+16:n+28];header=blob[:n+28]
    try:return AESGCM(linux_key(passphrase,salt)).decrypt(nonce,blob[n+28:],header)
    except InvalidTag:raise ValueError('Frase incorrecta o semilla alterada') from None
