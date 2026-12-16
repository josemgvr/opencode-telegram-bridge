import { test } from 'node:test'
import assert from 'node:assert/strict'
import { Replies, failureCause } from '../plugins/away-mode/feedback.ts'
import { stopTree } from '../plugins/away-mode/stop.ts'

test('reply is tied to exact inbox and unrelated output is excluded',async()=>{
 const out:unknown[]=[];const replies=new Replies(async(ref,fields)=>{out.push({ref,...fields})});const ref='a'.repeat(32);replies.track(ref);const sensitive=/SECRET/
 await replies.event('session.inbox.delivered',{inboxID:`msg_sdd_${ref}`},sensitive)
 await replies.event('session.step.started',{agent:'orchestrator',assistantMessageID:'response'},sensitive)
 await replies.event('session.text.ended',{assistantMessageID:'other',text:'not the reply'},sensitive)
 await replies.event('session.text.ended',{assistantMessageID:'response',text:'Demo complete.\nSECRET value'},sensitive)
 await replies.event('session.step.ended',{assistantMessageID:'response',finish:'stop'},sensitive)
 await replies.event('session.execution.succeeded',{},sensitive)
 assert.deepEqual(out,[{ref,result:'answer',answer:'Demo complete.',shortened:true}]);assert.equal(failureCause({status:429}),'rate')
})
test('stop discovers descendants but never interrupts unrelated session',async()=>{
 const calls:string[]=[];const api={async list(){return {data:[{id:'child',parentID:'root',time:{busy:2,idle:1}},{id:'other',parentID:'unrelated',time:{busy:2,idle:1}}]}},async interrupt(i:{sessionID:string;resume:false}){assert.equal(i.resume,false);calls.push(i.sessionID);return {interrupted:true}}}
 const result=await stopTree(api,'/demo','root',new Set(),async sid=>['root','child'].includes(sid),()=>true,new AbortController().signal)
 assert.deepEqual(result,{count:2,pending:0});assert.ok(calls.includes('child'));assert.ok(!calls.includes('other'))
})
