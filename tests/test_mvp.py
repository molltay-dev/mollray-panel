"""Safety and minimal HTTP integration tests for MollRay Developer MVP."""
import hashlib
import http.client
import importlib.util
import json
import os
import sys
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'backend'))
import vault
# Never read or generate production keys when running tests during upgrade.
_test_keys=tempfile.TemporaryDirectory()
vault.KEYS=Path(_test_keys.name)
for name in ('panel.key','agent.key'):
    (vault.KEYS/name).write_bytes(os.urandom(32))

def load(path,name):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

class AgentSafetyTests(unittest.TestCase):
    def setUp(self):
        self.agent=load('backend/agent.py','mollray_agent')
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        state=patch.object(self.agent.subscriptions,'STATE',Path(temp.name)/'feeds.json')
        state.start()
        self.addCleanup(state.stop)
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


    def test_telemt_update_preserves_unrelated_users(self):
        with tempfile.TemporaryDirectory() as tmp:
            file=Path(tmp)/'telemt.toml'
            file.write_text('[server]\nport = 17443\n[server.api]\nenabled = true\n[censorship]\ntls_domain = "old.example"\n[access.users]\nhello = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"\nother = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"\n')
            with patch.object(self.agent,'TELEMT_CONFIG',file), patch.object(self.agent,'BACKUPS',Path(tmp)/'backups'), patch.object(self.agent,'run',return_value={'ok':True,'message':'active','code':0}):
                self.agent.telemt_apply({'domain':'new.example','port':18443,'secret':'c'*32})
                result=self.agent.telemt_read()
                self.assertEqual(result['domain'],'new.example')
                self.assertEqual(result['port'],18443)
                self.assertEqual(result['users']['hello'],'c'*32)
                self.assertEqual(result['users']['other'],'b'*32)
                self.assertIn('enabled = true',result['content'])
    def test_telemt_rejects_bad_secret(self):
        with self.assertRaises(self.agent.ActionError):
            self.agent.telemt_apply({'domain':'example.com','port':443,'secret':'invalid'})
    def test_reality_rejects_invalid_private_key(self):
        with patch.object(self.agent,'run') as command:
            with self.assertRaises(self.agent.ActionError):
                self.agent.reality_keys({'privateKey':'--invalid'})
            command.assert_not_called()
    def test_reality_public_key_parser(self):
        with patch.object(self.agent,'run',return_value={'ok':True,'message':'PrivateKey: '+ 'A'*43+'\nPassword (PublicKey): '+'B'*43+'\nHash32: C','code':0}) as command:
            result=self.agent.reality_keys({'privateKey':'A'*43})
            self.assertEqual(result['publicKey'],'B'*43)
            self.assertEqual(command.call_args.args[-2:],('-i','A'*43))


    def test_telemt_multiple_users_preserve_sections(self):
        with tempfile.TemporaryDirectory() as tmp:
            file=Path(tmp)/'telemt.toml'
            file.write_text('[server]\nport = 17443\n[censorship]\ntls_domain = "old.example"\n[access.users]\nhello = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"\n[other]\nenabled = true\n')
            with patch.object(self.agent,'TELEMT_CONFIG',file), patch.object(self.agent,'BACKUPS',Path(tmp)/'backups'), patch.object(self.agent,'run',return_value={'ok':True,'message':'active','code':0}):
                self.agent.telemt_apply({'domain':'new.example','port':18443,'users':{'alice':'a'*32,'bob':'b'*32}})
                result=self.agent.telemt_read()
                self.assertEqual(result['users'],{'alice':'a'*32,'bob':'b'*32})
                self.assertIn('[other]\nenabled = true',result['content'])
    def test_cert_rejects_traversal(self):
        with self.assertRaises(self.agent.ActionError):
            self.agent.prepare_certificate('../private')
    def test_certificate_names_only_fixed_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/'example.com').mkdir()
            (root/'example.com'/'fullchain.pem').write_text('CERT')
            (root/'example.com'/'privkey.pem').write_text('KEY')
            with patch.object(self.agent,'CERT_LIVE',root), patch.object(self.agent,'run',return_value={'ok':True,'message':'notAfter=Jan 1 00:00:00 2030 GMT\nDNS:example.com, DNS:www.example.com','code':0}):
                certs=self.agent.certificate_names()['certificates']
                self.assertEqual(certs[0]['domains'],['example.com','www.example.com'])
                self.assertNotIn('KEY',json.dumps(certs))


    def test_xray_stale_revision_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            file=Path(tmp)/'config.json'
            file.write_text('{"inbounds":[]}')
            with patch.object(self.agent,'XRAY_CONFIG',file), patch.object(self.agent,'validate_xray',return_value={'ok':True}), patch.object(self.agent,'run') as command:
                with self.assertRaises(self.agent.ActionError):
                    self.agent.apply_xray('{"outbounds":[]}',revision='old')
                self.assertEqual(file.read_text(),'{"inbounds":[]}')
                command.assert_not_called()
    def test_xray_rolls_back_restart_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            file=Path(tmp)/'config.json'
            file.write_text('{"inbounds":[]}')
            def command(*args,**kwargs):
                if args[:2]==('systemctl','restart'):
                    raise self.agent.ActionError('restart timed out')
                return {'ok':False,'message':'inactive','code':3}
            with patch.object(self.agent,'XRAY_CONFIG',file), patch.object(self.agent,'BACKUPS',Path(tmp)/'backups'), patch.object(self.agent,'validate_xray',return_value={'ok':True}), patch.object(self.agent,'run',side_effect=command):
                with self.assertRaises(self.agent.ActionError):
                    self.agent.apply_xray('{"outbounds":[]}')
                self.assertEqual(file.read_text(),'{"inbounds":[]}')


    def test_reality_matrix_rejects_unsupported_transport_before_core(self):
        for network in ('kcp','mkcp','ws','websocket','httpupgrade'):
            cfg={'inbounds':[{'tag':'test','streamSettings':{'network':network,'security':'reality'}}]}
            with self.subTest(network=network), patch.object(self.agent,'run') as command:
                with self.assertRaises(self.agent.ActionError):
                    self.agent.validate_xray(json.dumps(cfg))
                command.assert_not_called()
    def test_reality_matrix_accepts_core_supported_options(self):
        for network,security in [('tcp','reality'),('raw','reality'),('xhttp','reality'),('grpc','reality'),('kcp','tls'),('kcp','none')]:
            cfg={'inbounds':[{'streamSettings':{'network':network,'security':security}}]}
            with self.subTest(network=network,security=security), patch.object(self.agent,'run',return_value={'ok':True,'message':'OK','code':0}):
                self.assertTrue(self.agent.validate_xray(json.dumps(cfg))['ok'])
    def test_reality_host_normalization(self):
        for value in ('Example.COM','example.com:443','https://example.com/path?query=1'):
            self.assertEqual(self.agent.normalize_reality_host(value),'example.com')
        for value in ('localhost','127.0.0.1','[::1]','https://user@example.com','http://example.com','example.com:8080','name.internal','bad..example.com'):
            with self.subTest(value=value), self.assertRaises(self.agent.ActionError):
                self.agent.normalize_reality_host(value)
    def test_reality_dns_private_and_mixed_answers_blocked(self):
        import socket
        def row(ip): return (socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP,'',(ip,443))
        for answers in ([row('127.0.0.1')],[row('8.8.8.8'),row('192.168.1.1')]):
            with patch.object(self.agent.socket,'getaddrinfo',return_value=answers), patch.object(self.agent.socket,'socket') as connect:
                self.assertFalse(self.agent.probe_reality_host('example.com')['ok'])
                connect.assert_not_called()
        self.assertFalse(self.agent.public_address('::ffff:127.0.0.1'))
        self.assertFalse(self.agent.public_address('ff02::1'))
    def test_reality_scan_auto_checks_15_and_picks_success(self):
        hosts=list(self.agent.REALITY_TARGETS)
        self.assertEqual(len(set(hosts)),15)
        result=[{'host':h,'ok':i<2,'latencyMs':i+1} for i,h in enumerate(hosts)]
        from types import SimpleNamespace
        with patch.object(self.agent.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=json.dumps(result))) as worker:
            scan=self.agent.scan_reality({'mode':'auto'})
            self.assertIn(scan['selected'],result[:2])
            self.assertEqual(json.loads(worker.call_args.kwargs['input']),hosts)
            self.assertEqual(worker.call_args.kwargs['timeout'],24)
    def test_reality_custom_failure_and_busy(self):
        from types import SimpleNamespace
        result=[{'host':'example.com','ok':False,'latencyMs':10,'reason':'TLS error'}]
        with patch.object(self.agent.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=json.dumps(result))) as worker:
            scan=self.agent.scan_reality({'mode':'custom','host':'https://example.com/'})
            self.assertIsNone(scan['selected'])
            self.assertEqual(json.loads(worker.call_args.kwargs['input']),['example.com'])
        with self.agent.REALITY_PROBE_LOCK:
            with self.assertRaises(self.agent.ActionError):
                self.agent.scan_reality({'mode':'auto'})
    def test_reality_worker_timeout_releases_lock(self):
        import subprocess
        with patch.object(self.agent.subprocess,'run',side_effect=subprocess.TimeoutExpired('worker',24)):
            with self.assertRaises(self.agent.ActionError):
                self.agent.scan_reality({'mode':'auto'})
        self.assertFalse(self.agent.REALITY_PROBE_LOCK.locked())
    def test_reality_keypair_does_not_scan_sites(self):
        with patch.object(self.agent,'run',return_value={'ok':True,'message':'PrivateKey: '+'A'*43+'\nPassword (PublicKey): '+'B'*43,'code':0}), patch.object(self.agent,'scan_reality') as scan:
            result=self.agent.reality_keys({})
            self.assertEqual(result['privateKey'],'A'*43)
            self.assertEqual(result['publicKey'],'B'*43)
            self.assertRegex(result['shortId'],r'^[0-9a-f]{16}$')
            scan.assert_not_called()

class WebTests(unittest.TestCase):
    def setUp(self):
        salt=b'0123456789abcdef'
        passwd=hashlib.pbkdf2_hmac('sha256',b'password',salt,600_000).hex()
        os.environ.update(MOLLRAY_PANEL_LOGIN='developer',MOLLRAY_PANEL_HASH=salt.hex()+':'+passwd,MOLLRAY_PANEL_PATH='/abc/xyz/',MOLLRAY_PANEL_PORT='0')
        self.module=load('backend/server.py','mollray_server')
        self.temp=tempfile.TemporaryDirectory()
        self.module.ROOT=Path(self.temp.name)
        self.module.AUDIT=Path(self.temp.name)/'audit.log'
        state=patch.object(self.module.subscriptions,'STATE',Path(self.temp.name)/'feeds.json')
        state.start()
        self.addCleanup(state.stop)
        (Path(self.temp.name)/'index.html').write_text('MOLLRAY_FRONTEND')
        (Path(self.temp.name)/'style.css').write_bytes((ROOT/'frontend/style.css').read_bytes())
        (Path(self.temp.name)/'app.js').write_text('PRIVATE_APP')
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
    def test_login_uses_shared_stylesheet_without_exposing_app(self):
        code,headers,body=self.call('GET','/abc/xyz/')
        self.assertEqual(code,200)
        page=body.decode()
        self.assertIn('class="login-page"',page)
        self.assertIn('href="/abc/xyz/style.css"',page)
        self.assertIn('action="/abc/xyz/"',page)
        self.assertIn('autocomplete="username"',page)
        self.assertIn('autocomplete="current-password"',page)
        self.assertNotIn('<style>',page)
        self.assertNotIn('role="alert"',page)
        self.assertEqual(headers['Cache-Control'],'no-store')
        code,headers,body=self.call('GET','/abc/xyz/style.css')
        self.assertEqual(code,200)
        self.assertTrue(headers['Content-Type'].startswith('text/css'))
        self.assertIn(b'.login-card',body)
        self.assertEqual(body,(ROOT/'frontend/style.css').read_bytes())
        for path in ('/abc/xyz/app.js','/wrong/style.css'):
            code,_,body=self.call('GET',path)
            self.assertEqual(code,404)
            self.assertNotIn(b'PRIVATE_APP',body)
        code,_,_=self.call('GET','/abc/xyz/style.css',headers={'X-MollRay-Public':'1'})
        self.assertEqual(code,404)
    def test_login_errors_keep_same_theme_and_do_not_reflect_credentials(self):
        headers={'Content-Type':'application/x-www-form-urlencoded'}
        code,_,body=self.call('POST','/abc/xyz/',urlencode({'login':'неверный-логин','password':'private-test-password'}),headers)
        self.assertEqual(code,401)
        page=body.decode()
        self.assertIn('role="alert"',page)
        self.assertIn('Неверные данные.',page)
        self.assertIn('href="/abc/xyz/style.css"',page)
        self.assertNotIn('неверный-логин',page)
        self.assertNotIn('private-test-password',page)
        self.assertNotIn('<script>',self.module.login_page('<script>').decode())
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
    def test_split_routing_requires_auth_and_forwards_only_allowed_fields(self):
        path='/abc/xyz/api/routing'
        body={'revision':'test','rules':[{'outboundTag':'direct','port':'443'}],'domainStrategy':'AsIs','command':'id'}
        payload=json.dumps(body)
        self.assertEqual(self.call('GET',path)[0],401)
        self.assertEqual(self.call('POST',path+'/apply',payload,{'Content-Type':'application/json'})[0],401)
        cookie=self.login()
        headers={'Cookie':cookie,'Content-Type':'application/json'}
        self.assertEqual(self.call('POST',path+'/validate',payload,headers)[0],403)
        _,_,session=self.call('GET','/abc/xyz/api/session',headers={'Cookie':cookie})
        headers['X-MollRay-CSRF']=json.loads(session)['csrf']
        with patch.object(self.module,'ask_agent',return_value={'ok':True}) as agent:
            for endpoint,action in [('/validate','routing_validate'),('/apply','routing_apply')]:
                self.assertEqual(self.call('POST',path+endpoint,payload,headers)[0],200)
                agent.assert_called_with({'action':action,'revision':'test','rules':body['rules'],'domainStrategy':'AsIs'})
            self.assertEqual(self.call('GET',path,headers=headers)[0],200)
            agent.assert_called_with({'action':'routing_read'})
    def test_qr_requires_csrf_and_auth(self):
        payload=json.dumps({'value':'vless://example'}).encode()
        code,_,_=self.call('POST','/abc/xyz/api/qr',payload,{'Content-Type':'application/json'})
        self.assertEqual(code,401)
        cookie=self.login()
        code,_,_=self.call('POST','/abc/xyz/api/qr',payload,{'Cookie':cookie,'Content-Type':'application/json'})
        self.assertEqual(code,403)
    def test_qr_local_generation(self):
        import importlib.util
        if importlib.util.find_spec('qrcode') is None:
            self.skipTest('python3-qrcode not installed')
        cookie=self.login()
        _,_,body=self.call('GET','/abc/xyz/api/session',headers={'Cookie':cookie})
        csrf=json.loads(body)['csrf']
        code,_,body=self.call('POST','/abc/xyz/api/qr',json.dumps({'value':'vless://example'}),{'Cookie':cookie,'Content-Type':'application/json','X-MollRay-CSRF':csrf})
        self.assertEqual(code,200)
        self.assertTrue(json.loads(body)['image'].startswith('data:image/svg+xml;base64,'))
    def test_reality_scan_requires_auth_and_forwards_only_allowed_fields(self):
        payload=json.dumps({'mode':'custom','host':'example.com','command':'id'}).encode()
        code,_,_=self.call('POST','/abc/xyz/api/reality/scan',payload,{'Content-Type':'application/json'})
        self.assertEqual(code,401)
        cookie=self.login()
        headers={'Cookie':cookie,'Content-Type':'application/json'}
        code,_,_=self.call('POST','/abc/xyz/api/reality/scan',payload,headers)
        self.assertEqual(code,403)
        _,_,body=self.call('GET','/abc/xyz/api/session',headers={'Cookie':cookie})
        headers['X-MollRay-CSRF']=json.loads(body)['csrf']
        with patch.object(self.module,'ask_agent',return_value={'ok':True,'results':[]}) as agent:
            code,_,_=self.call('POST','/abc/xyz/api/reality/scan',payload,headers)
            self.assertEqual(code,200)
            agent.assert_called_once_with({'action':'reality_scan','mode':'custom','host':'example.com'})
    def test_reject_cross_origin(self):
        code,_,_=self.call('POST','/abc/xyz/',b'x',{'Origin':'https://malicious.invalid'})
        self.assertEqual(code,403)

if __name__=='__main__':
    unittest.main()
