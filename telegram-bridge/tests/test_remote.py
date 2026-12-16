import sys,tempfile,time,unittest,json,secrets,threading,concurrent.futures,urllib.request,urllib.error,os
from unittest.mock import patch
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from remote import Store,valid_sender,handle_update,make_server,safe_chat,main,parse_otp
from security import hotp,match_totp,sign,ReplayGuard,safe_question,dpapi
SECRET=b'12345678901234567890'
class FakeTelegram:
    user=42
    def __init__(self):self.messages=[];self.calls=[];self.files=[]
    def send(self,text,buttons=None,*,force_reply=False):
        self.messages.append((text,buttons));self.last_force_reply=force_reply;return {"message_id":len(self.messages)}
    def call(self,method,data):self.calls.append((method,data))
    def document(self,data):self.files.append(data)
class PrimitiveTests(unittest.TestCase):
    def test_rfc6238_sha1_vectors(self):
        for ts,otp in [(59,'94287082'),(1111111109,'07081804'),(1111111111,'14050471'),(1234567890,'89005924'),(2000000000,'69279037'),(20000000000,'65353130')]:self.assertEqual(hotp(SECRET,ts//30,8),otp)
    def test_rfc4226_vectors(self):
        for i,v in enumerate(['755224','287082','359152','969429','338314','254676','287922','162583','399871','520489']):self.assertEqual(hotp(SECRET,i),v)
    def test_clock_window_replay(self):
        self.assertEqual(match_totp(SECRET,hotp(SECRET,99),3000),99);self.assertEqual(match_totp(SECRET,hotp(SECRET,101),3000),101);self.assertIsNone(match_totp(SECRET,hotp(SECRET,98),3000));self.assertIsNone(match_totp(SECRET,hotp(SECRET,100),3000,100))
    def test_otp_parser_preserves_zero_and_normalizes_grouped_codes(self):
        for text in ('012345','012 345','012\u00a0345','012\u202f345','012-345',' 012 345 '):
            self.assertEqual(parse_otp(text),'012345',repr(text))
        for text in ('12345','1234567','/otp 012345','012 345 x','１２３４５６','012\n345','012'+(' '*9)+'345',None):
            self.assertIsNone(parse_otp(text),repr(text))
    def test_wire_signature_replay_and_stale(self):
        key=b'x'*32;n='a'*32;body=b'{"op":"status"}';ts='100';g=ReplayGuard();sig=sign(key,'request',n,body,ts)
        self.assertFalse(g.verify(key,n,ts,sig,body+b'!',100,1));self.assertFalse(g.verify(key,n,ts,sig,body,131,1));self.assertFalse(g.verify(key,n,ts,sign(key,'response',n,body,ts),body,100,1));self.assertTrue(g.verify(key,n,ts,sig,body,100,1));self.assertFalse(g.verify(key,n,ts,sig,body,100,2))
    def test_redaction_examples(self):
        self.assertTrue(safe_question('¿Mantener la opción A? SÍ conserva el alcance.'))
        for text in ['Token: abc','C:\\Users\\Usuario','https://foo','a@b.com','x\nsecret','-----BEGIN KEY','a'*50,'texto\u202eoculto']:self.assertFalse(safe_question(text),text)
    @unittest.skipUnless(os.name=='nt','DPAPI solo Windows')
    def test_dpapi_windows_roundtrip(self):
        data=b'fixture sintetica';encrypted=dpapi(data);self.assertNotEqual(data,encrypted);self.assertEqual(dpapi(encrypted,True),data)
    def test_legacy_cli_action_flag_rejected_before_access_to_state(self):
        with patch('sys.argv',['remote.py','start','--project','demo','--allow-chat-actions']), patch('remote.protect_state') as protect, patch('sys.stderr'):
            with self.assertRaises(SystemExit) as result:main()
        self.assertEqual(result.exception.code,2);protect.assert_not_called()
    def test_sender(self):
        self.assertTrue(valid_sender({'id':42},{'id':42,'type':'private'},42))
        for s,c in [({'id':43},{'id':42,'type':'private'}),({'id':42},{'id':42,'type':'group'}),({'id':42,'is_bot':True},{'id':42,'type':'private'}),({'id':42},{'id':43,'type':'private'})]:self.assertFalse(valid_sender(s,c,42))
class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.wall=time.time();self.clock=patch('time.time',side_effect=lambda:self.wall);self.clock.start();self.addCleanup(self.clock.stop)
        self.tmp=tempfile.TemporaryDirectory();self.file=Path(self.tmp.name)/'security.sqlite';self.cfg={'budgets':{'max_minutes':60,'max_tokens':100},'notifications':{k:True for k in ('permission_request','scope_change','security_issue','unresolved_blocker','task_completed','critical_error','budget_limit','periodic_progress')}};self.s=Store(self.file,self.cfg,'project',SECRET,allow_away=True,allow_questions=True,report=b'<html>demo</html>',revoke_file=Path(self.tmp.name)/'revoke');self.tg=FakeTelegram();self.rid=secrets.token_hex(16)
    def tearDown(self):self.s.db.close();self.tmp.cleanup()
    def rpc(self,op,**kw):return self.s.rpc(dict(op=op,project='project',owner='owner',root='root',**kw))
    def start_request(self,mode='away'):
        a=secrets.token_hex(16);self.assertEqual(self.rpc('activation_request',id=a,mode=mode)['state'],'pending');self.s.flush(self.tg);return a
    def code(self):return hotp(SECRET,int(time.time())//30)
    def activate(self,mode='away'):
        a=self.start_request(mode);c=self.s.challenge(a);self.assertEqual(self.s.verify_otp(c,self.code()),'approved');self.assertEqual(self.rpc('activation_poll',id=a)['mode'],mode);self.wall+=30;return a
    def question(self,rid=None):
        rid=rid or self.rid;self.assertEqual(self.rpc('publish',id=rid,kind='scope_change',text='¿Mantener la alternativa A?',choices=True)['state'],'pending');self.s.flush(self.tg);return self.s.challenge(rid)
    def ask(self,kind='scope_change',**fields):
        ref=secrets.token_hex(16)
        params=dict(kind=kind,format='open',text='¿Cómo guardamos el historial?',recommendation='Solo local.',reason='Reduce el alcance.')
        params.update(fields)
        self.assertEqual(self.rpc('ask',id=ref,**params)['state'],'pending')
        self.s.flush(self.tg)
        return ref,len(self.tg.messages)
    def choose(self,ref,mid,choice):
        handle_update({'callback_query':{'id':'cb','from':{'id':42},'message':{'message_id':mid,'chat':{'id':42,'type':'private'}},'data':choice+':'+ref}},self.tg,self.s)
    def test_long_questions_isolate_answers_and_skip_chat(self):
        self.s.allow_chat=True;self.activate()
        a,ma=self.ask('clarification',text='Contexto. '*120+'¿Qué prefieres?')
        b,mb=self.ask('unresolved_blocker')
        self.assertIn('Respuesta recomendada: Solo local.',self.tg.messages[ma-1][0])
        self.assertIn('Por qué: Reduce el alcance.',self.tg.messages[ma-1][0])
        self.choose(b,ma,'r')
        self.assertFalse(self.s.challenges)
        self.message('No soy el operador',reply=ma,user=43)
        self.message('Otro mensaje',reply=999)
        self.assertEqual(self.rpc('poll',id=a)['state'],'pending')
        self.choose(b,mb,'r')
        self.assertTrue(self.tg.last_force_reply)
        otp=len(self.tg.messages)
        self.assertEqual(self.rpc('poll',id=b)['state'],'pending')
        answer='Prefiero guardarlo localmente.\n'+'Sin exportar. '*60+'Fin.'
        self.message(answer,reply=ma)
        self.assertEqual(self.rpc('poll',id=a),dict(state='claimed',kind='clarification',decision='answer',answer=answer))
        self.message(self.code(),reply=otp)
        self.assertEqual(self.rpc('poll',id=b)['answer'],'Solo local.')
        self.assertNotIn('answer',self.rpc('poll',id=b))
        self.assertFalse(self.s.chat)
        self.assertNotIn(answer,str(self.s.db.execute('SELECT * FROM audit').fetchall()))
    def test_edit_invalidates_old_confirmation_and_rejects_private_text(self):
        self.activate();ref,mid=self.ask(format='options',options=['Solo local.','Exportar.'])
        self.assertIsNone(self.s.challenge(ref))
        self.choose(ref,mid,'1');old=len(self.tg.messages)
        self.assertIn('Respuesta que vas a confirmar:\nExportar.',self.tg.messages[-1][0])
        self.choose(ref,mid,'e');edit=len(self.tg.messages)
        self.message('Token: privado',reply=edit)
        self.assertFalse(self.s.challenges)
        self.message('Dejar la exportación para después.',reply=edit)
        new=len(self.tg.messages)
        self.message(self.code(),reply=old)
        self.assertEqual(self.rpc('poll',id=ref)['state'],'pending')
        self.message(self.code(),reply=new)
        self.assertEqual(self.rpc('poll',id=ref)['answer'],'Dejar la exportación para después.')
    def test_consultation_expiry_rejection_and_revocation(self):
        self.s.allow_chat=True;self.activate()
        ref,mid=self.ask()
        self.choose(ref,mid,'n')
        self.assertEqual(self.rpc('poll',id=ref)['decision'],'no')
        ref,mid=self.ask('clarification')
        self.s.requests[ref]['expires']=0
        self.message('Ya no aplica',reply=mid)
        self.assertFalse(self.s.chat)
        self.assertEqual(self.rpc('poll',id=ref)['state'],'missing')
        ref,mid=self.ask()
        self.message('/stop');self.s.flush(self.tg)
        stop=next(k for k,r in self.s.requests.items() if r['kind']=='stop')
        self.message(self.code(),reply=self.click(stop))
        self.choose(ref,mid,'r')
        self.assertEqual(self.rpc('poll',id=ref)['state'],'missing')
        self.assertFalse(self.s.challenges)
    def test_consultation_requires_opt_in_and_matching_recommendation(self):
        args=dict(kind='clarification',format='options',text='¿Cuál?',options=['A','B'],recommendation='A',reason='Es más simple.')
        def denied(**changes):
            self.assertEqual(self.rpc('ask',id=secrets.token_hex(16),**(args|changes))['state'],'disabled')
        self.activate('notify');denied()
        self.s.disable();self.s.last_activation=-1e9;self.activate()
        denied(recommendation='C');denied(text='a. '*501);denied(reason='Clave: oculta')
        self.s.allow_questions=False;denied()
    def test_activation_requires_human(self):
        self.assertEqual(self.rpc('activate',mode='away')['mode'],'normal');a=self.start_request();self.assertEqual(self.rpc('activation_poll',id=a)['state'],'pending');c=self.s.challenge(a);self.assertEqual(self.s.verify_otp(c,self.code()),'approved');self.assertEqual(self.rpc('activation_poll',id=a)['state'],'active');self.assertEqual(self.rpc('activation_poll',id=a)['state'],'missing')
    def test_activation_disabled_locally(self):
        self.s.allow_away=False;self.assertEqual(self.rpc('activation_request',id=self.rid,mode='away')['state'],'disabled')
    def test_activation_wrong_owner(self):
        a=self.start_request();self.assertEqual(self.s.rpc(dict(op='activation_poll',project='project',owner='other',root='root',id=a))['state'],'missing')
    def test_activation_reject(self):
        a=self.start_request();self.assertTrue(self.s.reject(a));self.assertEqual(self.rpc('activation_poll',id=a)['state'],'rejected');self.assertEqual(self.s.mode,'normal')
    def test_question_otp_once(self):
        self.activate();c=self.question();self.assertEqual(self.rpc('poll',id=self.rid)['state'],'pending');self.assertEqual(self.s.verify_otp(c,self.code()),'approved');self.assertEqual(self.rpc('poll',id=self.rid)['decision'],'yes');self.assertNotIn('decision',self.rpc('poll',id=self.rid));self.assertEqual(self.rpc('ack',id=self.rid,ok=True)['state'],'applied');self.assertEqual(self.s.verify_otp(c,self.code()),'invalid')
    def test_reject_does_not_require_otp(self):
        self.activate();self.question();self.assertTrue(self.s.reject(self.rid));self.assertEqual(self.rpc('poll',id=self.rid)['decision'],'no')
    def test_native_permissions_never_remotely_approved(self):
        self.activate();self.cfg['remote_permissions']=[{'action':'shell','resource':'secret'}];self.assertEqual(self.rpc('publish',id=self.rid,kind='permission_request',text='secret',choices=True,action='shell',resources=['secret'],eligible=True)['state'],'notice');self.s.flush(self.tg);self.assertIsNone(self.s.challenge(self.rid));self.assertNotIn('secret',str(self.tg.messages));self.assertIsNone(self.tg.messages[-1][1])
    def test_notify_no_questions(self):
        self.activate('notify');self.assertEqual(self.rpc('publish',id=self.rid,kind='scope_change',text='hola',choices=True)['state'],'disabled')
    def test_orchestrator_request_requires_away_opt_in_and_bound_totp(self):
        self.s.allow_chat=True
        self.s.allow_orchestrator_requests=True
        self.activate('notify')
        text='Prepara la fase inicial de la demo.'
        self.assertEqual(self.s.request_orchestrator(text,100),'disabled')
        self.s.disable();self.s.last_activation=-1e9
        self.activate()
        self.message('/request '+text,mid=101)
        ref=next(rid for rid,r in self.s.requests.items() if r['kind']=='orchestrator_request')
        self.assertEqual(self.rpc('request_take')['state'],'empty')
        self.s.flush(self.tg)
        cid=self.s.challenge(ref)
        self.assertTrue(self.s.bind_challenge(cid,999))
        self.assertEqual(self.s.reply_challenge({'reply_to_message':{'message_id':998}}),None)
        self.assertEqual(self.s.verify_otp(cid,self.code()),'queued')
        self.assertEqual(self.rpc('request_take'),{'state':'claimed','id':ref,'text':text})
        self.assertEqual(self.rpc('request_take')['state'],'empty')
        self.assertEqual(self.rpc('request_check',id=ref)['state'],'valid')
        self.assertEqual(self.rpc('request_finish',id=ref,ok=True)['state'],'recorded')
        self.assertEqual(self.rpc('request_result',id=ref,result='answer',answer='Revisión terminada.')['state'],'recorded')
        self.assertEqual(self.rpc('request_result',id=ref,result='answer',answer='Repetida')['state'],'missing')
        self.s.flush(self.tg)
        self.assertIn(ref[:12],self.tg.messages[-1][0])
        self.assertIn('Revisión terminada.',self.tg.messages[-1][0])
        self.assertEqual(self.s.request_orchestrator(text,101),'duplicate')
        self.assertNotIn(text,str(self.s.db.execute('SELECT * FROM audit').fetchall()))
    def test_chat_off_invalidates_approved_orchestrator_request(self):
        self.s.allow_chat=True;self.s.allow_orchestrator_requests=True;self.activate()
        self.assertEqual(self.s.request_orchestrator('Prepara el plan.',100),'pending')
        ref=next(iter(self.s.requests))
        self.s.flush(self.tg)
        self.assertEqual(self.s.verify_otp(self.s.challenge(ref),self.code()),'queued')
        self.s.disable_chat()
        self.assertEqual(self.rpc('request_take')['state'],'disabled')
        self.assertEqual(self.rpc('request_check',id=ref)['state'],'missing')
    def test_stop_bound_otp_and_latch(self):
        self.s.allow_chat=True;self.s.allow_orchestrator_requests=True
        self.assertFalse(self.s.request_stop())
        self.activate()
        self.s.request_orchestrator('Revisa el plan.',100)
        self.message('/stop',mid=101);self.s.flush(self.tg)
        ref=next(k for k,r in self.s.requests.items() if r['kind']=='stop')
        self.assertEqual(self.rpc('stop_take',id=ref)['state'],'missing')
        mid=self.click(ref)
        self.message(self.code(),reply=mid+10)
        self.assertFalse(self.s.stopped)
        self.message(self.code(),reply=mid)
        self.assertEqual(self.rpc('status')['stop_id'],ref)
        self.assertEqual(self.s.request_orchestrator('Continúa.',102),'disabled')
        self.assertEqual(self.rpc('stop_take',id=ref)['state'],'claimed')
        self.assertEqual(self.rpc('stop_take',id=ref)['state'],'missing')
        self.assertEqual(self.rpc('stop_finish',id=ref,count=2,pending=1)['state'],'recorded')
        self.s.flush(self.tg)
        self.assertIn('Sin confirmar: 1',self.tg.messages[-1][0])
        self.assertFalse(self.s.requests_enabled())
        self.assertFalse(self.s.requests)
    def test_notices_strip_private_data_and_coalesce(self):
        self.activate('notify')
        for kind,expected in [('model_switch','cambio de modelo'),('critical_error','retiró')]:
            for state in ('notice','duplicate'):
                self.assertEqual(self.rpc('publish',id=secrets.token_hex(16),kind=kind,agent='tester',cause='retired',text='PRIVADO')['state'],state)
            self.s.flush(self.tg)
            self.assertIn(expected,self.tg.messages[-1][0])
            self.assertNotIn('PRIVADO',self.tg.messages[-1][0])
        self.assertFalse(self.s.request_stop())
    def test_redaction_and_optin(self):
        self.activate();self.s.allow_questions=False;self.assertEqual(self.rpc('publish',id=self.rid,kind='scope_change',text='hola',choices=True)['state'],'disabled');self.s.allow_questions=True;self.assertEqual(self.rpc('publish',id=self.rid,kind='scope_change',text='Token: abc',choices=True)['state'],'disabled');self.rpc('publish',id=self.rid,kind='critical_error',text='SECRET-DATA');self.s.flush(self.tg);self.assertNotIn('SECRET-DATA',str(self.tg.messages))
    def test_global_otp_replay_concurrent(self):
        self.activate();c1=self.question();r2=secrets.token_hex(16);c2=self.question(r2);code=self.code()
        with concurrent.futures.ThreadPoolExecutor(2) as ex:results=list(ex.map(lambda c:self.s.verify_otp(c,code),[c1,c2]))
        self.assertEqual(results.count('approved'),1)
    def test_rate_limit_persists(self):
        a=self.start_request();c=self.s.challenge(a);bad=next(f'{n:06d}' for n in range(10) if f'{n:06d}' not in [hotp(SECRET,int(time.time())//30+k) for k in (-1,0,1)])
        self.assertEqual(self.s.verify_otp(c,bad),'invalid');self.assertEqual(self.s.verify_otp(c,bad),'invalid');self.assertEqual(self.s.verify_otp(c,bad),'locked');self.s.db.close();self.s=Store(self.file,self.cfg,'project',SECRET,allow_away=True);a=self.start_request();c=self.s.challenge(a);self.assertEqual(self.s.verify_otp(c,self.code()),'locked')
    def test_replay_persists_restart(self):
        a=self.start_request();c=self.s.challenge(a);code=self.code();self.assertEqual(self.s.verify_otp(c,code),'approved');self.s.db.close();self.s=Store(self.file,self.cfg,'project',SECRET,allow_away=True);a=self.start_request();c=self.s.challenge(a);self.assertEqual(self.s.verify_otp(c,code),'reused');self.assertEqual(self.rpc('activation_poll',id=a)['state'],'pending');self.assertEqual(self.s.db.execute('SELECT failures FROM auth WHERE id=1').fetchone()[0],1)
    def test_challenge_expires(self):
        self.activate();c=self.question();self.s.challenges[c]['expires']=time.monotonic()-1;self.assertEqual(self.s.verify_otp(c,self.code()),'invalid')
    def test_revoke_local(self):
        self.activate();c=self.question();self.s.revoke_file.write_bytes(b'changed');self.assertEqual(self.s.verify_otp(c,self.code()),'invalid');self.assertEqual(self.s.mode,'normal')
    def test_heartbeat_and_max_session(self):
        self.activate();self.s.heartbeat=time.monotonic()-46;self.assertEqual(self.rpc('status')['mode'],'normal')
    def test_max_session(self):
        self.activate();self.s.deadline=time.monotonic()-1;self.assertEqual(self.rpc('status')['mode'],'normal')
    def test_periodic_report(self):
        self.activate();self.rpc('heartbeat',active=1,tokens=123,steps=2);self.s.last_progress=time.monotonic()-1801;self.s.flush(self.tg);self.assertIn('Informe periódico',self.tg.messages[-1][0]);self.assertIn('123',self.tg.messages[-1][0])
    def test_unauthorized_callback_and_otp(self):
        a=self.start_request();handle_update({'callback_query':{'id':'x','from':{'id':43},'message':{'chat':{'id':43,'type':'private'}},'data':'y:'+a}},self.tg,self.s);self.assertFalse(self.s.challenges)
        c=self.s.challenge(a);handle_update({'message':{'date':int(time.time()),'from':{'id':43},'chat':{'id':43,'type':'private'},'text':'/otp '+c+' '+self.code()}},self.tg,self.s);self.assertEqual(self.rpc('activation_poll',id=a)['state'],'pending')
    def test_report_requires_otp_and_single_snapshot(self):
        self.activate();rid=self.s.request_report();self.s.flush(self.tg);mid=self.click(rid)
        self.message(self.code(),reply=mid,mid=77);self.message(self.code(),reply=mid,mid=78)
        self.assertEqual(self.tg.files,[b'<html>demo</html>']);self.assertIsNone(self.s.request_report());self.assertTrue(any(x[0]=='deleteMessage' for x in self.tg.calls))
    def test_native_request_cross_scope_and_id_reuse(self):
        self.activate();c=self.question();self.s.verify_otp(c,self.code());self.assertEqual(self.s.rpc(dict(op='poll',project='project',owner='owner',root='other',id=self.rid))['mode'],'normal');self.rpc('poll',id=self.rid);self.rpc('ack',id=self.rid,ok=True)
        with self.assertRaises(ValueError):self.rpc('publish',id=self.rid,kind='scope_change',text='otra',choices=True)
    def test_diagnose_scope_read_only(self):
        self.assertEqual(self.rpc('diagnose'),{'protocol':23,'project_match':True})
        self.assertEqual(self.s.rpc(dict(op='diagnose',project='other',owner='owner',root='root')),{'protocol':23,'project_match':False})
        self.assertEqual(self.s.mode,'normal');self.assertFalse(self.s.requests)
        with self.assertRaises(ValueError):self.s.rpc(dict(op='activation_request',project='other',owner='owner',root='root',mode='notify',id=self.rid))
    def message(self,text,mid=99,reply=None,user=42):
        m={'date':int(time.time()),'from':{'id':user},'chat':{'id':user,'type':'private'},'message_id':mid,'text':text}
        if reply is not None:m['reply_to_message']={'message_id':reply}
        handle_update({'message':m},self.tg,self.s)
    def click(self,rid):
        handle_update({'callback_query':{'id':'callback','from':{'id':42},'message':{'chat':{'id':42,'type':'private'}},'data':'y:'+rid}},self.tg,self.s)
        self.assertTrue(self.tg.last_force_reply)
        return len(self.tg.messages)
    def test_six_digits_reply_only_and_no_identifier(self):
        rid=self.start_request();mid=self.click(rid)
        self.assertNotIn('/otp',self.tg.messages[-1][0]);self.assertNotIn(rid,self.tg.messages[-1][0])
        self.message(self.code(),reply=mid+10);self.assertEqual(self.rpc('activation_poll',id=rid)['state'],'pending')
        self.message(self.code(),reply=mid,user=43);self.assertEqual(self.rpc('activation_poll',id=rid)['state'],'pending')
        self.message(self.code());self.assertEqual(self.rpc('activation_poll',id=rid)['state'],'pending')
        self.message(self.code(),reply=mid);self.assertEqual(self.rpc('activation_poll',id=rid)['mode'],'away')
        self.message(self.code(),reply=mid);self.assertEqual(self.rpc('activation_poll',id=rid)['state'],'missing');self.assertFalse(self.s.chat)
    def test_away_otp_grouped_code_accepted(self):
        rid=self.start_request();mid=self.click(rid);code=self.code()
        self.message(code[:3]+'\u202f'+code[3:],reply=mid)
        self.assertIn('TOTP verificado',self.tg.messages[-1][0]);self.assertEqual(self.rpc('activation_poll',id=rid)['mode'],'away')
        self.assertEqual(self.s.db.execute('SELECT failures FROM auth WHERE id=1').fetchone()[0],0)
        self.assertFalse(self.s.chat)
    def test_repeat_button_does_not_invalidate_first_otp_prompt(self):
        rid=self.start_request();m1=self.click(rid);m2=self.click(rid);self.assertNotEqual(m1,m2)
        self.assertEqual(len(self.s.challenges),1)
        self.message(self.code(),reply=m1)
        self.assertEqual(self.rpc('activation_poll',id=rid)['mode'],'away')
        self.assertFalse(self.s.challenges)
    def test_standalone_code_reprompts_without_authorization_or_consumption(self):
        rid=self.start_request();mid=self.click(rid);cid=next(iter(self.s.challenges));deadline=self.s.challenges[cid]['expires']
        code=self.code();self.message(code,mid=101)
        self.assertEqual(self.rpc('activation_poll',id=rid)['state'],'pending')
        self.assertEqual(self.s.db.execute('SELECT last_step,failures FROM auth WHERE id=1').fetchone(),(-1,0))
        self.assertTrue(self.tg.last_force_reply);self.assertIn('Responde A ESTE mensaje',self.tg.messages[-1][0]);self.assertNotIn(code,self.tg.messages[-1][0])
        self.assertEqual(self.s.challenges[cid]['expires'],deadline);self.assertFalse(self.s.chat)
        newmid=len(self.tg.messages);self.assertNotEqual(newmid,mid)
        self.message(code,mid=102,reply=newmid);self.assertEqual(self.rpc('activation_poll',id=rid)['mode'],'away')
    def test_standalone_code_with_two_challenges_does_not_choose_one(self):
        self.activate();a=secrets.token_hex(16);b=secrets.token_hex(16);ca=self.question(a);cb=self.question(b);m1=self.click(a);m2=self.click(b)
        before=self.s.db.execute('SELECT last_step,failures FROM auth WHERE id=1').fetchone()
        self.message(self.code(),mid=101)
        self.assertFalse(self.tg.last_force_reply);self.assertEqual(self.s.challenges[ca]['message_id'],m1);self.assertEqual(self.s.challenges[cb]['message_id'],m2)
        self.assertEqual(self.rpc('poll',id=a)['state'],'pending');self.assertEqual(self.rpc('poll',id=b)['state'],'pending')
        self.assertEqual(self.s.db.execute('SELECT last_step,failures FROM auth WHERE id=1').fetchone(),before)
    def test_notify_then_away_reused_code_rejected_and_fresh_code_works(self):
        rid=self.start_request('notify');mid=self.click(rid);old=self.code();self.message(old,reply=mid,mid=101)
        self.assertEqual(self.rpc('activation_poll',id=rid)['mode'],'notify')
        self.rpc('disable');self.s.last_activation=-1e9
        rid=self.start_request('away');mid=self.click(rid);self.message(old,reply=mid,mid=102)
        self.assertIn('Código ya utilizado',self.tg.messages[-1][0]);self.assertEqual(self.rpc('activation_poll',id=rid)['state'],'pending')
        self.assertEqual(self.s.db.execute('SELECT failures FROM auth WHERE id=1').fetchone()[0],1)
        self.wall+=30;self.message(self.code(),reply=mid,mid=103)
        self.assertIn('TOTP verificado',self.tg.messages[-1][0]);self.assertEqual(self.rpc('activation_poll',id=rid)['mode'],'away')
    def test_revocation_command_works_even_when_replying_to_otp_prompt(self):
        rid=self.start_request();mid=self.click(rid);self.message('/revoke_all',reply=mid)
        self.assertFalse(self.s.requests);self.assertFalse(self.s.challenges);self.assertEqual(self.s.mode,'normal')
        self.assertIn('Modo normal',self.tg.messages[-1][0]);self.message(self.code(),reply=mid,mid=102)
        self.assertEqual(self.rpc('activation_poll',id=rid)['state'],'missing');self.assertFalse(self.s.chat)
    def test_prompt_id_cannot_be_bound_to_a_different_challenge(self):
        self.activate();a=secrets.token_hex(16);b=secrets.token_hex(16);ca=self.question(a);cb=self.question(b);mid=self.click(a)
        self.assertFalse(self.s.bind_challenge(cb,mid));self.assertEqual(self.s.reply_challenge({'reply_to_message':{'message_id':mid}}),ca)
    def test_multiple_challenges_exact_reply_and_replay(self):
        self.activate();a=secrets.token_hex(16);b=secrets.token_hex(16);self.question(a);self.question(b)
        m1=self.click(a);m2=self.click(b);self.assertNotEqual(m1,m2)
        self.message(self.code(),reply=m2);self.assertEqual(self.rpc('poll',id=b)['decision'],'yes');self.assertEqual(self.rpc('poll',id=a)['state'],'pending')
        self.message(self.code(),reply=m1);self.assertEqual(self.rpc('poll',id=a)['state'],'pending')
    def test_expired_reply_never_forwarded(self):
        self.activate();self.s.allow_chat=True;cid=self.question();mid=self.click(self.rid);self.s.challenges[cid]['expires']=time.monotonic()-1
        self.message(self.code(),reply=mid);self.assertFalse(self.s.chat);self.assertEqual(self.rpc('poll',id=self.rid)['state'],'pending')
    def test_chat_filter_rejects_secrets_otp_attachments(self):
        for text in ['123456','123 456','123\u202f456','/otp abc 123456','ABCD'*8,'@config','C:\\path','http://abc','Token: abc']:
            self.assertFalse(safe_chat(text),text)
        self.assertTrue(safe_chat('¿Cómo va el desarrollo?'))
    def test_chat_notify_only_read(self):
        self.s.allow_chat=True;self.s.allow_chat_actions=True;self.activate('notify')
        self.message('¿Cómo va el desarrollo?',mid=101);self.message('¿Cómo va el desarrollo?',mid=101);self.message('/do Inicia la tarea',mid=102)
        self.assertEqual(len(self.s.chat),1);self.assertFalse(self.s.requests)
        job=self.rpc('chat_claim');self.assertEqual(job['kind'],'read');self.assertEqual(self.rpc('chat_claim')['state'],'empty')
        self.assertEqual(self.rpc('chat_check',id=job['id'])['state'],'valid')
        self.assertEqual(self.rpc('chat_finish',id=job['id'],ok=True,answer='Hay dos sesiones observadas.')['state'],'recorded')
        self.s.flush(self.tg);self.assertIn('Hay dos sesiones',self.tg.messages[-1][0]);self.assertEqual(len(self.s.history),1)
    def test_do_disabled_even_with_old_flag_and_away(self):
        self.s.allow_chat=True;self.s.allow_chat_actions=True;self.activate()
        self.message('/do Continúa con la tarea',mid=100);self.assertFalse(self.s.requests);self.assertFalse(self.s.chat)
        self.assertIn('deshabilitadas',self.tg.messages[-1][0]);self.assertEqual(self.s.request_chat('Inicia tarea',101,True),'action_disabled')
        self.assertFalse(self.rpc('status')['chat_actions']);self.assertEqual(self.rpc('chat_claim')['state'],'empty')
    def test_legacy_action_cannot_claim_finish_or_authorize(self):
        self.s.allow_chat=True;self.activate();rid=secrets.token_hex(16)
        self.s.chat[rid]={'kind':'action','state':'queued','text':'fixture','expires':time.monotonic()+120}
        self.assertEqual(self.rpc('chat_claim')['state'],'empty');self.s.chat[rid]['state']='claimed'
        self.assertEqual(self.rpc('chat_check',id=rid)['state'],'missing');self.assertEqual(self.rpc('chat_finish',id=rid,ok=True)['state'],'missing')
        other=secrets.token_hex(16);self.s.new(other,'owner','root','chat_action','fixture',True);self.s.requests[other]['sent']=True
        self.assertIsNone(self.s.challenge(other));fake=secrets.token_hex(16);self.s.challenges[fake]={'rid':other,'expires':time.monotonic()+120,'message_id':80}
        self.assertEqual(self.s.verify_otp(fake,self.code()),'invalid')
        self.s.disable();self.assertFalse(self.s.chat);self.assertFalse(self.s.requests);self.assertEqual(self.rpc('chat_check',id=rid)['mode'],'normal')
    def test_legacy_otp_rejected_even_when_reply_conflicts(self):
        self.activate();a=secrets.token_hex(16);b=secrets.token_hex(16);ca=self.question(a);cb=self.question(b);m1=self.click(a);m2=self.click(b)
        self.message('/otp '+cb+' '+self.code(),reply=m1,mid=101)
        self.assertEqual(self.rpc('poll',id=a)['state'],'pending');self.assertEqual(self.rpc('poll',id=b)['state'],'pending')
        self.assertIn('antiguo deshabilitado',self.tg.messages[-1][0]);self.assertFalse(self.s.chat)
        self.message('/otp '+ca+' '+self.code(),mid=102);self.assertEqual(self.rpc('poll',id=a)['state'],'pending')
        self.message(self.code(),reply=m2,mid=103);self.assertEqual(self.rpc('poll',id=b)['decision'],'yes');self.assertEqual(self.rpc('poll',id=a)['state'],'pending')
    def test_chat_revoke_and_output_filter(self):
        self.s.allow_chat=True;self.activate();self.message('¿Estado?',mid=100);j=self.rpc('chat_claim');self.rpc('chat_finish',id=j['id'],ok=True,answer='Token: secreto');self.s.flush(self.tg);self.assertNotIn('secreto',self.tg.messages[-1][0]);self.assertFalse(self.s.history)
        self.message('¿Estado?',mid=101);j=self.rpc('chat_claim');self.message('/chat_off',mid=102);self.assertEqual(self.rpc('chat_finish',id=j['id'],ok=True,answer='Dato') ['state'],'missing');self.assertFalse(self.s.chat)
    def test_chat_limits_and_expiration(self):
        self.s.allow_chat=True;self.activate();self.assertEqual(self.s.request_chat('¿Estado?',100),'pending');j=self.rpc('chat_claim');self.s.chat[j['id']]['expires']=time.monotonic()-1;self.assertEqual(self.rpc('chat_check',id=j['id'])['state'],'missing');self.s.flush(self.tg);self.assertIn('caducada',self.tg.messages[-1][0])
        for i in range(101,108):
            self.assertEqual(self.s.request_chat('¿Estado?',i),'pending');j=self.rpc('chat_claim');self.rpc('chat_finish',id=j['id'],ok=True,answer='Estado observado')
        self.assertEqual(self.s.request_chat('¿Estado?',108),'limit')
    def test_notify_local_optin_away_still_totp(self):
        self.s.notify_without_totp=True;rid=secrets.token_hex(16);self.assertEqual(self.rpc('activation_request',id=rid,mode='notify')['state'],'pending');self.assertEqual(self.rpc('activation_poll',id=rid)['mode'],'notify')
        self.rpc('disable');self.s.last_activation=-1e9;rid=secrets.token_hex(16);self.rpc('activation_request',id=rid,mode='away');self.assertEqual(self.rpc('activation_poll',id=rid)['state'],'pending')
    def test_expiry_warning_once(self):
        self.activate();self.s.deadline=time.monotonic()+240;self.s.flush(self.tg);self.assertIn('caducará',self.tg.messages[-1][0]);n=len(self.tg.messages);self.s.flush(self.tg);self.assertEqual(n,len(self.tg.messages))
    def test_real_loopback_signed_rpc(self):
        key=b'k'*32;server=make_server(self.s,key,0);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            body=json.dumps(dict(op='status',project='project',owner='owner',root='root')).encode();n=secrets.token_hex(16);ts=str(int(time.time()));headers={'Content-Type':'application/json','X-SDD-Nonce':n,'X-SDD-Time':ts,'X-SDD-Signature':sign(key,'request',n,body,ts)};url=f'http://127.0.0.1:{server.server_port}/rpc';opener=urllib.request.build_opener(urllib.request.ProxyHandler({}));req=urllib.request.Request(url,body,headers)
            with opener.open(req,timeout=3) as r:data=r.read();self.assertEqual(r.headers['X-SDD-Signature'],sign(key,'response',n,data,ts));self.assertEqual(json.loads(data)['mode'],'normal')
            with self.assertRaises(urllib.error.HTTPError) as err:opener.open(req,timeout=3)
            self.assertEqual(err.exception.code,403)
        finally:server.shutdown();server.server_close();thread.join()
if __name__=='__main__':unittest.main()
