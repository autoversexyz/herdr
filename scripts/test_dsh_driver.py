"""Exercise the actual terminal/ACP boundary with a deterministic peer.

Run with HERDR_TEST_BIN=target/debug/herdr python3 -m unittest scripts.test_dsh_driver.
No installed DSH, credentials, network, or running Herdr server is used.
"""
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time
import unittest

FAKE = r'''import json, os, sys
trace = open(os.environ['DSH_TEST_TRACE'], 'a', buffering=1)
waiting = None
model = '["a","m"]'
effort = 'low'
def config_options():
    return [dict(id='model',currentValue=model,options=[dict(value='["a","m"]'),dict(value='["b","m"]')]),
            dict(id='reasoning_effort',currentValue=effort,options=[dict(value='low' if model=='["a","m"]' else 'high')])]
for line in sys.stdin:
    frame = json.loads(line)
    trace.write(json.dumps(frame)+'\n')
    method, ident = frame.get('method'), frame.get('id')
    def send(value):
        print(json.dumps(dict(jsonrpc='2.0', **value)), flush=True)
    def result(value):
        send(dict(id=ident,result=value))
    def answer(text, stop='end_turn', request=None):
        send(dict(method='session/update',params=dict(sessionId='fixture',update=dict(sessionUpdate='agent_message_chunk',content=dict(type='text',text=text)))))
        send(dict(id=request if request is not None else ident,result=dict(stopReason=stop)))
    if method == 'initialize':
        result(dict(protocolVersion=1, agentCapabilities=dict(sessionCapabilities=dict(close={},resume={}))))
    elif method in ('session/new','session/resume'):
        result(dict(sessionId='fixture',configOptions=config_options()))
    elif method == 'session/set_config_option':
        if frame['params']['configId']=='model':
            model=frame['params']['value']
            effort='low' if model=='["a","m"]' else 'high'
        else:
            effort=frame['params']['value']
        result(dict(configOptions=config_options()))
    elif method == 'session/prompt':
        text=frame['params']['prompt'][0]['text']
        if text == 'lost':
            sys.exit(1)
        elif text == 'ask':
            waiting=ident
            send(dict(id='permission-'+str(ident),method='session/request_permission',params=dict(sessionId='fixture',toolCall=dict(title='fixture permission'),options=[dict(optionId='yes',kind='allow_once'),dict(optionId='no',kind='reject_once')])) )
        elif text in ('ask-id','ask-noisy'):
            waiting=ident
            send(dict(method='session/update',params=dict(sessionId='fixture',update=dict(sessionUpdate='tool_call',toolCallId='call_1',title='Commit the fix',kind='execute',rawInput=dict(command='git commit -m fix')))))
            send(dict(id='permission-'+str(ident),method='session/request_permission',params=dict(sessionId='fixture',toolCall=dict(toolCallId='call_1'),options=[dict(optionId='yes',name='Allow once',kind='allow_once'),dict(optionId='always',name='Always allow',kind='allow_always'),dict(optionId='no',name='Reject',kind='reject_once')])))
            if text == 'ask-noisy':
                send(dict(method='session/update',params=dict(sessionId='fixture',update=dict(sessionUpdate='tool_call',toolCallId='call_2',title='later output'))))
        elif text == 'delay':
            waiting=ident
        else:
            answer('reply: '+text)
    elif method == 'session/cancel':
        answer('cancelled',stop='cancelled',request=waiting)
    elif method == 'session/close':
        result({})
    elif str(ident).startswith('permission-'):
        answer('permission '+frame['result']['outcome'].get('optionId','cancelled'),request=waiting)
'''

@unittest.skipUnless(os.name == 'posix' and os.environ.get('HERDR_TEST_BIN'), 'requires POSIX PTY and HERDR_TEST_BIN')
class DriverTests(unittest.TestCase):
    def setUp(self):
        import pty
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.script = self.root/'fake-dsh'
        self.script.write_text('#!'+sys.executable+'\n'+FAKE)
        self.script.chmod(0o700)
        self.journal = self.root/'evidence.json'
        self.trace = self.root/'trace.jsonl'
        self.env = {k:v for k,v in os.environ.items() if not k.startswith('HERDR_')}
        self.env.update(DSH_TEST_TRACE=str(self.trace),XDG_STATE_HOME=str(self.root/'state'))
        self.binary = str(Path(os.environ['HERDR_TEST_BIN']).resolve())
        self.master, self.slave = pty.openpty()
        self.addCleanup(os.close,self.master)
        self.addCleanup(os.close,self.slave)
        self.process = None
        self.output = b''

    def test_catalog_has_no_terminal_prompt_or_herdr_binding(self):
        proc = subprocess.run([self.binary,'agent','dsh','--catalog','--dsh-bin',str(self.script),
            '--model','["b","m"]','--effort','high'], capture_output=True,text=True,timeout=10,
            env={**self.env,'HERDR_PANE_ID':'must-not-contact-herdr'},cwd=self.root)
        self.assertEqual(proc.returncode,0,proc.stderr)
        value=json.loads(proc.stdout)
        self.assertEqual(value['config_options'][0]['currentValue'],'["b","m"]')
        self.assertEqual(value['config_options'][1]['currentValue'],'high')
        methods=[json.loads(line)['method'] for line in self.trace.read_text().splitlines()]
        self.assertEqual(methods,['initialize','session/new','session/set_config_option','session/set_config_option','session/close'])
        self.assertFalse(self.journal.exists())
        self.assertFalse((self.root/'state').exists())

    def test_invalid_catalog_selection_closes_empty_session(self):
        for extra in (['--model','m'],['--model','missing'],['--effort','high']):
            self.trace.write_text('')
            proc = subprocess.run([self.binary,'agent','dsh','--catalog','--dsh-bin',str(self.script),*extra],
                capture_output=True,text=True,timeout=10,env=self.env,cwd=self.root)
            self.assertNotEqual(proc.returncode,0)
            methods=[json.loads(line)['method'] for line in self.trace.read_text().splitlines()]
            self.assertEqual(methods,['initialize','session/new','session/close'])

    def start(self, extra=()):
        self.process = subprocess.Popen([self.binary,'agent','dsh','--dsh-bin',str(self.script),'--journal',str(self.journal),*extra],
            stdin=self.slave,stdout=self.slave,stderr=self.slave,env=self.env,cwd=self.root)
        self.addCleanup(self.cleanup_process)
        self.until(lambda: self.journal.exists())

    def cleanup_process(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:self.process.kill();self.process.wait()

    def drain(self):
        if select.select([self.master],[],[],.02)[0]:
            try:self.output += os.read(self.master,65536)
            except OSError:pass

    def until(self, predicate, timeout=10):
        deadline=time.monotonic()+timeout
        while time.monotonic()<deadline:
            self.drain()
            if predicate():return
        self.fail('timeout: '+self.output.decode(errors='replace')[-2000:])

    def state(self):
        try:return json.loads(self.journal.read_text())
        except (OSError,ValueError):return {}

    def calls(self):
        return [json.loads(line) for line in self.trace.read_text().splitlines()]

    def send(self,text):
        os.write(self.master,b'\x1b[200~'+text.encode()+b'\x1b[201~\r')

    def paste(self,text):
        os.write(self.master,b'\x1b[200~'+text.encode()+b'\x1b[201~')

    def last_answer(self):
        return self.state().get('last_permission_answer') or {}

    def test_multiline_prompt_and_settlement_are_not_terminal_echo(self):
        self.start()
        self.until(lambda:b'dsh> ' in self.output)
        self.send('hello\nworld')
        self.until(lambda:self.state().get('last_assistant_text')=='reply: hello\nworld')
        self.assertEqual(self.state()['last_user_text'],'hello\nworld')
        self.assertEqual(self.state()['stop_reason'],'end_turn')
        prompts=[v for v in self.calls() if v.get('method')=='session/prompt']
        self.assertEqual(len(prompts),1)
        self.assertEqual(prompts[0]['params']['prompt'][0]['text'],'hello\nworld')
        self.send('/exit')
        self.until(lambda:self.process.poll() is not None)
        self.assertEqual(self.process.returncode,0,self.output)
        self.assertEqual(self.state()['lifecycle'],'exited')
        self.assertEqual(len([v for v in self.calls() if v.get('method')=='session/close']),1)

    def test_permissions_require_explicit_input(self):
        self.start();self.until(lambda:b'dsh> ' in self.output)
        self.send('ask')
        self.until(lambda:self.state().get('lifecycle')=='blocked')
        self.assertFalse(any(str(v.get('id')).startswith('permission-') for v in self.calls()))
        os.write(self.master,b'2')
        self.until(lambda:self.state().get('last_assistant_text')=='permission no')
        self.assertEqual(self.state()['lifecycle'],'idle')

    def test_pending_permission_is_published_and_answered_only_by_identity(self):
        self.start();self.until(lambda:b'dsh> ' in self.output)
        self.send('ask-id')
        self.until(lambda:self.state().get('lifecycle')=='blocked')
        state=self.state()
        pending=state['pending_permission']
        self.assertEqual(state['pending_permission_count'],1)
        self.assertEqual(os.stat(self.journal).st_mode&0o777,0o600)
        self.assertEqual((pending['tool_call_id'],pending['title'],pending['kind'],pending['input']),
            ('call_1','Commit the fix','execute','git commit -m fix'))
        self.assertEqual([(o['key'],o['option_id'],o['name']) for o in pending['options']],
            [('1','yes','Allow once'),('2','no','Reject')])
        self.assertEqual(len(pending['digest']),64)
        self.until(lambda:b'Permission requested: Commit the fix (execute)' in self.output
            and b'1 - Allow once' in self.output and b'2 - Reject' in self.output)
        answer=dict(herdr_permission_answer=1,tool_call_id='call_1',digest=pending['digest'],option_id='yes')
        for field,value,reason in (('tool_call_id','call_2','tool_call_mismatch'),
                ('digest','0'*64,'digest_mismatch'),('option_id','always','option_mismatch')):
            self.paste(json.dumps({**answer,field:value}))
            self.until(lambda:self.last_answer().get('reason')==reason)
            self.assertEqual(self.state()['lifecycle'],'blocked')
            self.assertEqual(self.state()['pending_permission']['digest'],pending['digest'])
        self.assertFalse(any(str(v.get('id')).startswith('permission-') for v in self.calls()))
        self.paste(json.dumps(answer))
        self.until(lambda:self.state().get('last_assistant_text')=='permission yes')
        self.assertIsNone(self.state()['pending_permission'])
        self.assertEqual(self.state()['pending_permission_count'],0)
        self.assertEqual(self.last_answer().get('source'),'identity')
        # After the turn the answer is refused and never becomes prompt text.
        self.paste(json.dumps(answer))
        self.until(lambda:self.last_answer().get('reason')=='no_active_turn')
        self.send('hello')
        self.until(lambda:self.state().get('last_assistant_text')=='reply: hello')
        prompts=[v for v in self.calls() if v.get('method')=='session/prompt']
        self.assertEqual(prompts[-1]['params']['prompt'][0]['text'],'hello')
        self.assertEqual(len([v for v in self.calls() if str(v.get('id')).startswith('permission-')]),1)

    def test_a_digit_still_answers_an_identified_request(self):
        self.start();self.until(lambda:b'dsh> ' in self.output)
        self.send('ask-id')
        self.until(lambda:self.state().get('lifecycle')=='blocked')
        os.write(self.master,b'1')
        self.until(lambda:self.state().get('last_assistant_text')=='permission yes')
        self.assertEqual(self.last_answer().get('source'),'key')
        self.assertIsNone(self.state()['pending_permission'])

    def identity(self,pending,option_id):
        return json.dumps(dict(herdr_permission_answer=1,tool_call_id=pending['tool_call_id'],
            digest=pending['digest'],option_id=option_id))

    def permission_answers(self):
        return [v for v in self.calls() if str(v.get('id')).startswith('permission-')]

    def test_output_after_the_render_is_followed_by_a_fresh_render(self):
        self.start();self.until(lambda:b'dsh> ' in self.output)
        self.send('ask-noisy')
        self.until(lambda:b'[tool] later output' in self.output)
        def rendered_again():
            tail=self.output.split(b'[tool] later output',1)[1]
            return b'Permission requested: Commit the fix (execute)' in tail and b'2 - Reject' in tail
        self.until(rendered_again)
        self.assertEqual(self.state()['lifecycle'],'blocked')
        os.write(self.master,b'2')
        self.until(lambda:self.state().get('last_assistant_text')=='permission no')

    def test_a_digit_and_a_paste_in_one_write_answer_only_once(self):
        self.start();self.until(lambda:b'dsh> ' in self.output)
        self.send('ask-id')
        self.until(lambda:self.state().get('lifecycle')=='blocked')
        pending=self.state()['pending_permission']
        os.write(self.master,b'2\x1b[200~'+self.identity(pending,'yes').encode()+b'\x1b[201~')
        self.until(lambda:self.state().get('last_assistant_text')=='permission no')
        self.until(lambda:self.last_answer().get('status')=='refused')
        self.assertIn(self.last_answer()['reason'],('no_pending_permission','no_active_turn'))
        self.assertEqual(len(self.permission_answers()),1)
        self.send('hello')
        self.until(lambda:self.state().get('last_assistant_text')=='reply: hello')
        prompts=[v for v in self.calls() if v.get('method')=='session/prompt']
        self.assertEqual(prompts[-1]['params']['prompt'][0]['text'],'hello')

    def test_a_malformed_tag_while_idle_is_refused_and_never_typed(self):
        self.start();self.until(lambda:b'dsh> ' in self.output)
        refused=b'Permission answer refused: malformed_answer'
        self.paste('{"herdr_permission_answer":1')
        self.until(lambda:self.output.count(refused)==1)
        self.paste('please explain herdr_permission_answer')
        self.until(lambda:self.output.count(refused)==2)
        self.assertEqual(self.last_answer().get('reason'),'malformed_answer')
        self.send('hello')
        self.until(lambda:self.state().get('last_assistant_text')=='reply: hello')
        prompts=[v for v in self.calls() if v.get('method')=='session/prompt']
        self.assertEqual([p['params']['prompt'][0]['text'] for p in prompts],['hello'])

    def test_cancel_with_a_published_request_clears_it_and_refuses_its_identity(self):
        self.start();self.until(lambda:b'dsh> ' in self.output)
        self.send('ask-id')
        self.until(lambda:self.state().get('lifecycle')=='blocked')
        pending=self.state()['pending_permission']
        os.write(self.master,b'\x03')
        self.until(lambda:self.state().get('stop_reason')=='cancelled')
        self.assertIsNone(self.state()['pending_permission'])
        self.assertEqual(self.state()['pending_permission_count'],0)
        self.paste(self.identity(pending,'yes'))
        self.until(lambda:self.last_answer().get('reason')=='no_active_turn')
        self.assertEqual(self.permission_answers(),[])

    def test_cancel_does_not_resend_work(self):
        self.start();self.until(lambda:b'dsh> ' in self.output)
        self.send('delay');self.until(lambda:self.state().get('lifecycle')=='working')
        os.write(self.master,b'\x03')
        self.until(lambda:self.state().get('stop_reason')=='cancelled')
        self.assertEqual(len([v for v in self.calls() if v.get('method')=='session/prompt']),1)

    def test_cancelled_permission_cannot_receive_a_later_turns_choice(self):
        self.start();self.until(lambda:b'dsh> ' in self.output)
        self.send('ask');self.until(lambda:self.state().get('lifecycle')=='blocked')
        os.write(self.master,b'\x03')
        self.until(lambda:self.state().get('stop_reason')=='cancelled')
        self.send('ask');self.until(lambda:self.state().get('lifecycle')=='blocked')
        os.write(self.master,b'2')
        self.until(lambda:self.state().get('last_assistant_text')=='permission no')
        prompts=[v for v in self.calls() if v.get('method')=='session/prompt']
        choices=[v for v in self.calls() if str(v.get('id')).startswith('permission-')]
        self.assertEqual([v['id'] for v in choices],['permission-'+str(prompts[-1]['id'])])

    def test_lost_response_does_not_claim_acceptance_or_retry(self):
        self.start();self.until(lambda:b'dsh> ' in self.output)
        self.send('lost');self.until(lambda:self.process.poll() is not None)
        self.assertNotEqual(self.process.returncode,0)
        self.assertIsNone(self.state().get('last_user_text'))
        self.assertEqual(len([v for v in self.calls() if v.get('method')=='session/prompt']),1)

    def test_resume_does_not_send_initializer(self):
        self.start(('--resume','fixture'))
        self.until(lambda:b'dsh> ' in self.output)
        self.assertTrue(any(v.get('method')=='session/resume' for v in self.calls()))
        self.assertFalse(any(v.get('method') in ('session/new','session/prompt') for v in self.calls()))

if __name__ == '__main__':unittest.main()
