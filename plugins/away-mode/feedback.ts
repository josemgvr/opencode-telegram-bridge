type Data = Record<string,unknown>
export function failureCause(error: Data) {
  const message = `${error.type} ${error.message}`.toLowerCase()
  if (/end of life|retired|decommissioned/.test(message)) return 'retired'
  if (/free-limit|quota|free usage limit|credit.balance|insufficient.credit/.test(message)) return 'quota'
  if (/context.{0,20}(overflow|length|window|limit)|too many tokens/.test(message)) return 'context'
  if (/timed? out|timeout/.test(message) || [408,504].includes(Number(error.status))) return 'timeout'
  if ([401,403].includes(Number(error.status))) return 'auth'
  if (error.status===429) return 'rate'
  if (/model.{0,80}(unavailable|not found|no longer available)/.test(message)) return 'unavailable'
  if (/network|econn|connection|fetch failed|enotfound/.test(message)) return 'network'
  return Number(error.status)>=500?'server':'unknown'
}

// Only associate a completed root step with the exact inbox item submitted here.
// Never infer ownership from the latest assistant message or from user text.
export class Replies {
  private waiting = new Map<string,number>()
  private internal = new Set<string>()
  private current?: string
  private step?: string
  private text = ''
  private final = false
  private omitted = false
  private send: (ref:string, fields:Data)=>Promise<void>
  constructor(send: (ref:string, fields:Data)=>Promise<void>) { this.send=send }
  track(ref:string) { this.waiting.set(`msg_sdd_${ref}`,Date.now()+3600000) }
  clear() { this.waiting.clear();this.internal.clear();this.reset() }
  private reset() { this.current=this.step=undefined;this.text='';this.final=this.omitted=false }
  private async finish(result:string) {
    const key=this.current
    if(!key)return
    const fields:Data={result}
    if(result==='answer' && this.text)Object.assign(fields,{answer:this.text,shortened:this.omitted})
    this.waiting.delete(key)
    this.reset()
    await this.send(key.slice(8),fields)
  }
  async event(type:string,d:Data,sensitive:RegExp) {
    for(const [key,until] of this.waiting)if(Date.now()>=until){
      this.waiting.delete(key)
      if(this.current===key)this.reset()
    }
    if(!this.waiting.size){this.internal.clear();return}
    const inbox=String(d.inboxID)
    if(type==='session.inbox.enqueued'){
      const item=d.item as {type?:string}|undefined
      if((item?.type==='synthetic'||item?.type==='compaction')&&this.internal.size<128)this.internal.add(inbox)
      return
    }
    if(type.startsWith('session.inbox.')&&this.internal.delete(inbox))return
    if(type==='session.inbox.cancelled' && this.waiting.delete(inbox)){
      if(this.current===inbox)this.reset()
      await this.send(inbox.slice(8),{result:'cancelled'})
    }else if(type==='session.inbox.delivered'){
      const overlap=!!this.current && !this.final
      if(this.current)await this.finish(this.final?'answer':'ambiguous')
      if(this.waiting.has(inbox)){
        this.current=inbox
        if(overlap)await this.finish('ambiguous')
      }
    }else if(this.current){
      if(type==='session.step.started'){
        this.step=d.agent==='orchestrator' && typeof d.assistantMessageID==='string'?d.assistantMessageID:undefined
        this.text='';this.final=this.omitted=false
      }else if(type==='session.text.ended' && this.step && d.assistantMessageID===this.step && typeof d.text==='string'){
        if(d.text.length>32000 || /```|~~~|-----BEGIN/.test(d.text)){this.omitted=true;return}
        for(const line of d.text.split(/\r?\n/)){
          if(!line.trim())continue
          if(sensitive.test(line)||/[\\/@<>{}\[\]]|\b(?:totp|pin|secreto)\b|\d{3}[\s-]\d{3}/i.test(line)){this.omitted=true;continue}
          const next=(this.text+' '+line.trim()).trim().replace(/\s+/g,' ')
          if(next.length>490){this.text=next.slice(0,490);this.omitted=true;break}
          this.text=next
        }
      }else if(type==='session.step.ended' && this.step && d.assistantMessageID===this.step){
        this.final=d.finish==='stop'||d.finish==='length'
        if(d.finish==='length')this.omitted=true
      }else if(type==='session.execution.succeeded')await this.finish(this.final?'answer':'ambiguous')
      else if(type==='session.execution.failed')await this.finish('failed')
      else if(type==='session.execution.interrupted')await this.finish('cancelled')
    }
  }
}
