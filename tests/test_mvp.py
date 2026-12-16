"""Safety and minimal HTTP integration tests for MollRay Developer MVP."""
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

ROOT=Path(__file__).resolve().parents[1]

def load(path,name):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

class AgentSafetyTests(unittest.TestCase):
    def setUp(self):
        self.agent=load('backend/agent.py','mollray_agent')
    def test_deny_unknown_command(self):
        with self.assertRaises(self.agent.ActionError):
            self.agent.dispatch({'action':'exec','command':'id'})
    def test_deny_unlisted_service(self):
        with self.assertRaises(self.agent.ActionError):
            self.agent.dispatch({'action':'service','name':'ssh','operation':'stop'})
    def test_deny_nginx_stop(self):
        with self.assertRaises(self.agent.ActionError):
            self.agent.dispatch({'action':'service','name':'nginx','operation':'stop'})
    def test_reject_bad_json(self):
        with self.assertRaises(self.agent.ActionError):
            self.agent.validate_xray('{bad json')
    def test_reject_wrong_root_type(self):
        with self.assertRaises(self.agent.ActionError):
            self.agent.validate_xray('[]')
    def test_valid_json_calls_xray_test(self):
        with patch.object(self.agent,'run',return_value={'ok':True,'message':'OK','code':0}) as command:
            result=self.agent.validate_xray('{"inbounds":[],"outbounds":[]}')
            self.assertTrue(result['ok'])
            self.assertIn('-test',command.call_args.args)
    def test_limit_site_html_size(self):
        with self.assertRaises(self.agent.ActionError):
            self.agent.update_site('x'*150001)

class WebTests(unittest.TestCase):
    def setUp(self):
        salt=b'0123456789abcdef'
        passwd=hashlib.pbkdf2_hmac('sha256',b'password',salt,600_000).hex()
        os.environ.update(MOLLRAY_PANEL_LOGIN='developer',MOLLRAY_PANEL_HASH=salt.hex()+':'+passwd,MOLLRAY_PANEL_PATH='/abc/xyz/',MOLLRAY_PANEL_PORT='0')
        self.module=load('backend/server.py','mollray_server')
        self.temp=tempfile.TemporaryDirectory()
        self.module.ROOT=Path(self.temp.name)
        (Path(self.temp.name)/'index.html').write_text('MOLLRAY_FRONTEND')
        self.httpd=self.module.Threaded(('127.0.0.1',0),self.module.Handler)
        self.port=self.httpd.server_address[1]
        self.worker=threading.Thread(target=self.httpd.serve_forever,daemon=True)
        self.worker.start()
    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.temp.cleanup()
    def call(self,method,path,body=None,headers=None):
        conn=http.client.HTTPConnection('127.0.0.1',self.port,timeout=5)
        conn.request(method,path,body=body,headers=headers or {})
        result=conn.getresponse()
        data=result.read()
        value=(result.status,dict(result.getheaders()),data)
        conn.close()
        return value
    def login(self):
        data=urlencode({'login':'developer','password':'password'})
        code,headers,_=self.call('POST','/abc/xyz/',data,{'Content-Type':'application/x-www-form-urlencoded','Origin':f'https://127.0.0.1:{self.port}'})
        self.assertEqual(code,303)
        return headers['Set-Cookie'].split(';')[0]
    def test_no_anonymous_access(self):
        status,_,body=self.call('GET','/abc/xyz/')
        self.assertEqual(status,200)
        self.assertNotIn(b'MOLLRAY_FRONTEND',body)
        status,_,_=self.call('GET','/abc/xyz/api/session')
        self.assertEqual(status,401)
        status,_,_=self.call('GET','/wrong/path/')
        self.assertEqual(status,404)
    def test_login_and_logout(self):
        cookie=self.login()
        status,_,body=self.call('GET','/abc/xyz/',headers={'Cookie':cookie})
        self.assertEqual(status,200)
        self.assertIn(b'MOLLRAY_FRONTEND',body)
        status,_,_=self.call('GET','/abc/xyz/logout',headers={'Cookie':cookie})
        self.assertEqual(status,303)
        status,_,_=self.call('GET','/abc/xyz/api/session',headers={'Cookie':cookie})
        self.assertEqual(status,401)
    def test_csrf(self):
        cookie=self.login()
        headers={'Cookie':cookie,'Content-Type':'application/json'}
        payload=b'{"name":"xray","operation":"restart"}'
        status,_,_=self.call('POST','/abc/xyz/api/service',payload,headers)
        self.assertEqual(status,403)
        status,_,body=self.call('GET','/abc/xyz/api/session',headers={'Cookie':cookie})
        csrf=json.loads(body)['csrf']
        with patch.object(self.module,'ask_agent',return_value={'ok':True,'message':'OK'}) as agent:
            status,_,_=self.call('POST','/abc/xyz/api/service',payload,{**headers,'X-MollRay-CSRF':csrf})
        self.assertEqual(status,200)
        self.assertTrue(agent.called)
    def test_reject_cross_origin(self):
        code,_,_=self.call('POST','/abc/xyz/',b'x',{'Origin':'https://malicious.invalid'})
        self.assertEqual(code,403)

if __name__=='__main__':
    unittest.main()
