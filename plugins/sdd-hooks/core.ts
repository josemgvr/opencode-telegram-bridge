import { createHash, randomUUID } from "node:crypto"
import { mkdirSync, openSync, writeSync, closeSync } from "node:fs"
import { homedir } from "node:os"
import path from "node:path"

// Minimal shared journal used by the security plugin. No private workflow hooks.
export type Obj = Record<string, unknown>
export const hash = (x: string) => createHash("sha256").update(x).digest("hex")
export type Log = (kind: string, data?: Obj) => void
export function createJournal(directory: string, base = path.join(homedir(), ".opencode-sdd"), limit = 16*1024*1024) {
  const project = hash(process.platform === "win32" ? path.resolve(directory).toLowerCase() : path.resolve(directory)).slice(0,24)
  const folder = path.join(base, project)
  const run = randomUUID(); let fd: number | undefined, bytes = 0, warned = false, closed = false
  const warn = () => { if (!warned) { warned=true; console.warn("[sdd-hooks] Registro no disponible o límite alcanzado; auditoría incompleta.") } }
  try { mkdirSync(folder,{recursive:true,mode:0o700}); fd=openSync(path.join(folder,`${run}.jsonl`),"wx",0o600) } catch { warn() }
  const log: Log = (kind,data={}) => {
    if (closed || fd === undefined) return
    try {
      const line=Buffer.from(JSON.stringify({schema:1,run,at:new Date().toISOString(),kind,...data})+"\n")
      if (bytes+line.length > limit-512) {
        const last=Buffer.from(JSON.stringify({schema:1,run,at:new Date().toISOString(),kind:"journal.limit"})+"\n")
        if(bytes+last.length<=limit) writeSync(fd,last); closeSync(fd); fd=undefined; warn(); return
      }
      let offset=0; while(offset<line.length) { const n=writeSync(fd,line,offset,line.length-offset); if(n<=0) throw Error("write"); offset+=n }
      bytes+=line.length
    } catch { if(fd!==undefined) {try{closeSync(fd)}catch{};fd=undefined};warn() }
  }
  return {log,project,close(){closed=true;if(fd!==undefined){try{closeSync(fd)}catch{};fd=undefined}}}
}
