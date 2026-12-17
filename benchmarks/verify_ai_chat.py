#!/usr/bin/env python3
"""Compare AI chat requests, provider errors and responses against a loopback service."""
import argparse
import json
import subprocess
import tempfile
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call
from verify_org_read import OWNER,USER,seed

method='/bytebase.v1.AIService/Chat'
class Receiver(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_POST(self):
        payload=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        if self.path=='/claude':
            assert self.headers['x-api-key']=='fixture-private' and self.headers['anthropic-version']=='2023-06-01'
        elif self.path=='/gemini/models/local:generateContent':
            assert self.headers['x-goog-api-key']=='fixture-private'
        elif self.path=='/azure':
            assert self.headers['api-key']=='fixture-private' and 'Authorization' not in self.headers
        else:
            assert self.headers['Authorization']=='Bearer fixture-private' and 'api-key' not in self.headers
        self.server.events.append((self.path,payload))
        status,headers,body=self.server.reply
        self.send_response(status)
        for key,value in headers.items():self.send_header(key,value)
        self.end_headers()
        self.wfile.write(json.dumps(body,separators=(',',':')).encode())

def verify(urls,ports,http):
    seed(urls)
    records=[]
    def chat(label,request,subject=OWNER,rest=False):
        pairs=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            http.events=[]
            headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
            r=rest_call(port,'POST','/v1/ai/chat',request,headers) if rest else call(port,request,'',method,headers)
            audit=sql(url,'SELECT count(*) FROM audit_log')
            pairs.append((r,http.events,audit))
        for reply,events,audit in pairs:
            if label=='gemini tool':
                from uuid import UUID
                tool=reply['body']['toolCalls'][0]
                assert tool['id'].startswith('call_read_') and UUID(tool['id'][10:]).version==4
                tool['id']='call_read_<uuid>'
            assert audit=='0' and 'fixture-private' not in json.dumps(reply)
            # Map entries in protobuf have no wire ordering. Verify both valid encodings.
            for detail in reply['body'].get('details',[]):
                if detail.get('type')=='google.rpc.ErrorInfo':
                    import base64
                    def string(tag,value):
                        value=value.encode() if isinstance(value,str) else value
                        return bytes([tag,len(value)])+value
                    debug=detail['debug']
                    prefix=string(10,debug['reason'])+string(18,debug['domain'])
                    entries=[string(26,string(10,k)+string(18,v)) for k,v in debug['metadata'].items()]
                    assert len(entries)==2
                    assert base64.b64decode(detail.pop('value')+'===') in [prefix+b''.join(entries),prefix+b''.join(reversed(entries))]
        assert pairs[0]==pairs[1],(label,pairs)
        reply,events,_=pairs[0]
        assert len(events)==(0 if label in ('anonymous','missing','REST disabled','anonymous enabled') else 1)
        records.append(dict(name=label,reply=reply,providerRequests=events))
    def enable(provider,path):
        value=dict(enabled=True,endpoint=f'http://127.0.0.1:{http.server_port}'+path,provider=provider,apiKey='fixture-private',model='local')
        mask=','.join('value.ai.'+k for k in value)
        for port in ports:
            r=call(port,dict(setting=dict(name='settings/AI',value=dict(ai=value)),updateMask=mask,allowMissing=True),'','/bytebase.v1.SettingService/UpdateSetting',{'Authorization':'Bearer '+jwt(OWNER)})
            assert r['status']==200,r
    chat('anonymous',{},subject='')
    chat('missing',{})
    chat('REST disabled',{},rest=True)
    enable('OPEN_AI','/chat')
    def answer(reason='stop',**msg):
        http.reply=(200,{},dict(choices=[dict(finish_reason=reason,message=msg)],usage=dict(total_tokens=8,prompt_tokens=6,completion_tokens=2,prompt_tokens_details=dict(cached_tokens=0))))
    answer(content='Hi')
    request=dict(messages=[dict(role='AI_CHAT_MESSAGE_ROLE_USER',content='hello')])
    chat('anonymous enabled',request,subject='')
    chat('user',request,subject=USER)
    chat('empty',{})
    for reason in ['stop','length','content_filter','extra','']:
        answer(reason,content='answer')
        chat('reason '+reason,request)
    answer('stop',refusal='blocked')
    chat('refusal',request)
    tools=[dict(name='read',description='Read',parametersSchema='{"type":"object"}')]
    tool=dict(id='t1',type='function',function=dict(name='read',arguments='{}'))
    answer('tool_calls',tool_calls=[tool])
    chat('tools',dict(request,toolDefinitions=tools))
    answer(content='ok')
    assistant=dict(role='AI_CHAT_MESSAGE_ROLE_ASSISTANT',toolCalls=[dict(id='t1',name='read',arguments='{}')])
    result=dict(role='AI_CHAT_MESSAGE_ROLE_TOOL',toolCallId='t1',content='done')
    chat('continuation',dict(messages=[assistant,result]),rest=True)
    http.reply=(200,{},dict(choices=[]))
    chat('no choices',request)
    for status,headers,code in [(429,{'Retry-After-Ms':'1250'},'busy'),(503,{'X-Should-Retry':'false'},'down'),(400,{'X-Should-Retry':'true'},'invalid_value'),(429,{},'insufficient_quota')]:
        http.reply=(status,headers,dict(error=dict(code=code,param='tools')))
        chat(code,request)
    enable('OPEN_AI','/v1/responses')
    content=dict(type='message',content=[dict(type='output_text',text='abc'),dict(type='output_text',text=' def')])
    http.reply=(200,{},dict(status='completed',output=[content],usage=dict(total_tokens=8,input_tokens=5,output_tokens=3,input_tokens_details=dict(cached_tokens=1))))
    system=dict(role='AI_CHAT_MESSAGE_ROLE_SYSTEM',content='system')
    chat('responses text',dict(messages=[system,*request['messages']],toolDefinitions=tools))
    output=[dict(type='reasoning',encrypted_content='synthetic'),dict(type='function_call',call_id='t1',name='read',arguments='{}')]
    http.reply=(200,{},dict(status='completed',output=output))
    chat('responses tools',request)
    http.reply=(200,{},dict(status='completed',output=[content]))
    continuation=dict(assistant,toolCalls=[dict(assistant['toolCalls'][0],metadata=json.dumps(dict(responsesOutput=output)))])
    chat('replay',dict(messages=[continuation,result]))
    chat('manual tool input',dict(messages=[dict(assistant,content='tool'),result]))
    http.reply=(200,{},dict(status='completed',output=[dict(content,content=[dict(type='refusal',refusal='declined')])]))
    chat('responses refusal',request)
    http.reply=(200,{},dict(status='incomplete',incomplete_details=dict(reason='max_output_tokens')))
    chat('incomplete',request)
    http.reply=(200,{},dict(error=dict(message='failed')))
    chat('responses error',request)
    enable('CLAUDE','/claude')
    blocks=[dict(type='text',text='abc'),dict(type='text',text='def')]
    for reason in ['end_turn','max_tokens','refusal','other']:
        http.reply=(200,{},dict(stop_reason=reason,content=blocks,usage=dict(input_tokens=4,output_tokens=3,cache_creation_input_tokens=2,cache_read_input_tokens=1)))
        chat('claude '+reason,request)
    block=dict(type='tool_use',id='t1',name='read',input=dict(key=1))
    http.reply=(200,{},dict(stop_reason='tool_use',content=[block]))
    chat('claude tool',dict(messages=[system,*request['messages']],toolDefinitions=tools))
    http.reply=(200,{},dict(stop_reason='end_turn',content=blocks))
    chat('claude results',dict(messages=[assistant,result,result]))
    raw=dict(assistant,toolCalls=[dict(assistant['toolCalls'][0],metadata=json.dumps(dict(claudeContent=[block])))])
    chat('claude metadata',dict(messages=[raw,result]))
    http.reply=(429,{},dict(error=dict(details=dict(error_code='enforced_spend_limit_reached'))))
    chat('claude quota',request)
    enable('GEMINI','/gemini')
    for reason in ['STOP','MAX_TOKENS','MALFORMED_FUNCTION_CALL','SAFETY','UNKNOWN']:
        http.reply=(200,{},dict(candidates=[dict(finishReason=reason,content=dict(parts=[dict(text='hi')]))],
            usageMetadata=dict(totalTokenCount=13,promptTokenCount=3,candidatesTokenCount=4,cachedContentTokenCount=2,thoughtsTokenCount=1,toolUsePromptTokenCount=5)))
        chat('gemini '+reason,request)
    http.reply=(200,{},dict(promptFeedback=dict(blockReason='SAFETY')))
    chat('gemini blocked',dict(messages=[system]))
    function=dict(functionCall=dict(name='read',args=dict(a=1)),thoughtSignature='sig')
    http.reply=(200,{},dict(candidates=[dict(finishReason='STOP',content=dict(parts=[function]))]))
    chat('gemini tool',dict(messages=[system,*request['messages']],toolDefinitions=tools))
    http.reply=(200,{},dict(candidates=[]))
    raw=dict(assistant,toolCalls=[dict(assistant['toolCalls'][0],metadata=json.dumps(dict(geminiThoughtSignature='sig')))])
    chat('gemini replay',dict(messages=[raw,result,dict(result,content='[1]'),dict(result,content='{"data":1}')]))
    http.reply=(429,{'Retry-After':'1'},dict(error=dict(details=[{'@type':'type.googleapis.com/google.rpc.RetryInfo','retryDelay':'2.5s'}])))
    chat('gemini retry',request)
    enable('AZURE_OPENAI','/azure')
    answer(content='azure')
    chat('azure',request)
    return records


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',required=True,type=Path)
    parser.add_argument('--go',default='go')
    parser.add_argument('--go-binary',type=Path)
    parser.add_argument('--binary',type=Path,default=Path('target/release/bytebase-rust'))
    args=parser.parse_args()
    source=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-ai-chat-') as tmp,ThreadingHTTPServer(('127.0.0.1',0),Receiver) as http:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        worker=Thread(target=http.serve_forever,daemon=True)
        worker.start()
        try:
            with servers(root,go,args.binary.resolve(),prefix='ai-chat') as (urls,p,q):
                records=verify(urls,[p,q],http)
                desc=auth_descriptor(source,args.go,root)
                http.events=[]
                web=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/ai-chat.mjs',
                    f'http://127.0.0.1:{p}',f'http://127.0.0.1:{q}',desc],input=jwt(OWNER),text=True))
                assert len(http.events)==len(web)==4
        finally:
            http.shutdown()
            worker.join()
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/ai-chat-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)

if __name__=='__main__':
    main()
