type Options = { signal: AbortSignal }
export interface StopAPI {
  list?(input:{directory:string;limit:number;cursor?:string},options:Options):Promise<{
    data:{id:string;parentID?:string;time?:{busy?:number;idle?:number}}[];cursor?:{next?:string}
  }>
  interrupt?(input:{sessionID:string;resume:false},options:Options):Promise<{interrupted:boolean}>
}

// The signed bridge never supplies target session IDs. Discover descendants locally,
// including children started before Away, and recheck ancestry just before interrupt.
export async function stopTree(api:StopAPI,directory:string,root:string,active:Set<string>,
  belongs:(sid:string)=>Promise<boolean>,current:()=>boolean,signal:AbortSignal) {
  const interrupted=new Set<string>(), pending=new Set<string>()
  let incomplete=false
  for(let pass=0;pass<2 && current();pass++){
    const targets=new Set([root,...active])
    try {
      if(!api.list)throw Error()
      let cursor:string|undefined
      do {
        signal.throwIfAborted()
        const page=await api.list({directory,limit:100,cursor},{signal})
        for(const s of page.data)if(s.parentID && s.time?.busy && s.time.busy>(s.time.idle??0))targets.add(s.id)
        cursor=page.cursor?.next
      }while(cursor)
    }catch{incomplete=true}
    for(const sessionID of targets){
      if(!current()||signal.aborted)return {count:interrupted.size,pending:pending.size+1}
      try{
        if(!await belongs(sessionID)){
          if(sessionID===root)return {count:interrupted.size,pending:pending.size+1}
          continue
        }
        if(!current()||!api.interrupt)throw Error()
        const result=await api.interrupt({sessionID,resume:false},{signal})
        if(typeof result.interrupted!=='boolean')throw Error()
        if(result.interrupted)interrupted.add(sessionID)
        pending.delete(sessionID)
      }catch{pending.add(sessionID)}
    }
  }
  return {count:interrupted.size,pending:pending.size+Number(incomplete)}
}
