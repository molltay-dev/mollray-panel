"""Optional integration tests against the actual pinned Xray release."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from test_mvp import load

XRAY = os.environ.get('MOLLRAY_TEST_XRAY')

@unittest.skipUnless(XRAY, 'Pinned Xray integration binary not supplied')
class XrayCoreMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.agent = load('backend/agent.py','mollray_core_agent')
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.cert = cls.root / 'cert.pem'
        cls.key = cls.root / 'key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes',
                        '-days','1','-subj','/CN=example.com','-keyout',str(cls.key),
                        '-out',str(cls.cert)],check=True,capture_output=True,timeout=10)
        with patch.object(cls.agent.shutil,'which',return_value=XRAY):
            cls.keys = cls.agent.reality_keys({})

    def test_real_key_derivation(self):
        with patch.object(self.agent.shutil,'which',return_value=XRAY):
            result=self.agent.reality_keys({'privateKey':self.keys['privateKey']})
        self.assertEqual(result['publicKey'],self.keys['publicKey'])

    def test_transport_security_matrix_with_real_core(self):
        transports = {
            'tcp':{},
            'raw':{},
            'kcp':{'kcpSettings':{'mtu':1350,'tti':50,'uplinkCapacity':5,'downlinkCapacity':20,'cwndMultiplier':1,'maxSendingWindow':2097152}},
            'ws':{'wsSettings':{'path':'/test'}},
            'grpc':{'grpcSettings':{'serviceName':'test','multiMode':False}},
            'xhttp':{'xhttpSettings':{'path':'/test','mode':'auto'}},
            'httpupgrade':{'httpupgradeSettings':{'path':'/test'}},
        }
        for network, transport in transports.items():
            for security in ('none','tls','reality'):
                expected=security!='reality' or network in self.agent.REALITY_NETWORKS
                stream={'network':network,'security':security,**transport}
                if security=='tls':
                    stream['tlsSettings']={'certificates':[{'certificateFile':str(self.cert),'keyFile':str(self.key)}]}
                if security=='reality':
                    stream['realitySettings']={'target':'example.com:443','serverNames':['example.com'],
                                               'privateKey':self.keys['privateKey'],'shortIds':[self.keys['shortId']]}
                config={'inbounds':[{'tag':'test','listen':'127.0.0.1','port':28443,'protocol':'vless',
                        'settings':{'decryption':'none','clients':[{'id':'00000000-0000-4000-8000-000000000001'}]},
                        'streamSettings':stream}], 'outbounds':[{'protocol':'freedom','tag':'direct'}]}
                path=self.root/'config.json'
                path.write_text(json.dumps(config))
                with self.subTest(network=network,security=security):
                    result=subprocess.run([XRAY,'run','-test','-config',str(path)],capture_output=True,text=True,timeout=15)
                    self.assertEqual(result.returncode==0,expected,result.stdout+result.stderr)

    def test_subscription_generated_vision_client_validates_with_real_core(self):
        import subscriptions
        from urllib.parse import urlsplit, parse_qs
        import base64
        cfg={'inbounds':[{'tag':'vision','listen':'0.0.0.0','port':28443,'protocol':'vless',
              'settings':{'decryption':'none','clients':[]},
              'streamSettings':{'network':'tcp','security':'reality',
                  'realitySettings':{'target':'example.com:443','serverNames':['example.com'],
                                     'privateKey':self.keys['privateKey'],'shortIds':[self.keys['shortId']]}}}],
             'outbounds':[{'protocol':'freedom','tag':'direct'}]}
        records=subscriptions.mutate(cfg,[],{'operation':'create','name':'CI','tags':['vision']},'panel.example.com','')
        feed=subscriptions.project(cfg,records,'panel.example.com',lambda private:self.keys['publicKey'])[0]
        link=urlsplit(base64.b64decode(feed['feed']).decode().strip())
        query=parse_qs(link.query)
        self.assertEqual(query['flow'],['xtls-rprx-vision'])
        client={'inbounds':[{'listen':'127.0.0.1','port':28080,'protocol':'socks'}],
                'outbounds':[{'protocol':'vless','settings':{'vnext':[{'address':link.hostname,'port':link.port,
                    'users':[{'id':link.username,'encryption':'none','flow':query['flow'][0]}]}]},
                    'streamSettings':{'network':'tcp','security':'reality',
                    'realitySettings':{'serverName':query['sni'][0],'fingerprint':query['fp'][0],
                        'password':query['pbk'][0],'shortId':query['sid'][0]}}}]}
        for name,value in [('subscription-server',cfg),('subscription-client',client)]:
            path=self.root/(name+'.json');path.write_text(json.dumps(value))
            result=subprocess.run([XRAY,'run','-test','-config',str(path)],capture_output=True,text=True,timeout=15)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)


    def test_json_subscription_client_configs_validate_with_real_core(self):
        import subscriptions
        cfg={'inbounds':[],'outbounds':[{'protocol':'freedom','tag':'direct'}]}
        for proto in ('vless','vmess','trojan'):
            for network in ('tcp','ws','grpc','xhttp','httpupgrade','kcp'):
                for security in ('none','tls','reality'):
                    tag=proto+'-'+network+'-'+security
                    stream={'network':network,'security':security}
                    if network=='ws':stream['wsSettings']={'path':'/test','headers':{'Host':'example.com'}}
                    if network=='grpc':stream['grpcSettings']={'serviceName':'test','multiMode':True,'authority':'example.com'}
                    if network=='xhttp':stream['xhttpSettings']={'path':'/test','mode':'stream-up','host':'example.com'}
                    if network=='httpupgrade':stream['httpupgradeSettings']={'path':'/test','host':'example.com'}
                    if security=='tls':stream['tlsSettings']={'serverName':'example.com','alpn':['h2']}
                    if security=='reality':stream['realitySettings']={'privateKey':self.keys['privateKey'],'serverNames':['example.com'],'shortIds':[self.keys['shortId']]}
                    settings={'clients':[]}
                    if proto=='vless':settings['decryption']='none'
                    cfg['inbounds'].append({'tag':tag,'protocol':proto,'port':28000+len(cfg['inbounds']),
                                            'settings':settings,'streamSettings':stream})
        tags=[x['tag'] for x in subscriptions.inventory(cfg)]
        records=subscriptions.mutate(cfg,[],{'operation':'create','name':'CI','tags':tags},'panel.example.com','')
        feed=subscriptions.project(cfg,records,'panel.example.com',lambda private:self.keys['publicKey'])[0]
        profiles=json.loads(subscriptions.json_feed(feed))
        self.assertEqual(len(profiles),len(tags))
        for profile in profiles:
            with self.subTest(profile=profile['remarks']):
                path=self.root/'json-subscription-client.json'
                path.write_text(json.dumps(profile))
                result=subprocess.run([XRAY,'run','-test','-config',str(path)],capture_output=True,text=True,timeout=15)
                self.assertEqual(result.returncode,0,result.stdout+result.stderr)


    def test_private_stats_socket_records_real_tunnel_traffic(self):
        import http.server
        import socket
        import threading
        import time
        import subscriptions
        def free_port():
            with socket.socket() as sock:
                sock.bind(('127.0.0.1',0))
                return sock.getsockname()[1]
        rid='a'*32
        uid='00000000-0000-4000-8000-000000000001'
        port=free_port()
        client_port=free_port()
        socket_path=str(self.root/'stats.sock')
        cfg={'log':{'loglevel':'warning'},
             'inbounds':[{'tag':'test','listen':'127.0.0.1','port':port,'protocol':'vless',
                        'settings':{'decryption':'none','clients':[{'id':uid,'email':'sub-'+rid}]}}],
             'outbounds':[{'protocol':'freedom','tag':'direct'}]}
        client={'log':{'loglevel':'warning'},'inbounds':[{'listen':'127.0.0.1','port':client_port,'protocol':'socks'}],
                'outbounds':[{'protocol':'vless','settings':{'vnext':[{'address':'127.0.0.1','port':port,
                    'users':[{'id':uid,'encryption':'none'}]}]}}]}
        class Target(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                payload=b'local-test-payload'*4096
                self.send_response(200)
                self.send_header('Content-Length',str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            def log_message(self,*args): pass
        with http.server.HTTPServer(('127.0.0.1',0),Target) as httpd:
            # Xray blocks private destinations by default. Allow this one test-only HTTP endpoint.
            cfg['outbounds'][0]['settings']={'finalRules':[{'action':'allow','ip':['127.0.0.1/32'],'port':httpd.server_port}]}
            worker=threading.Thread(target=httpd.serve_forever,daemon=True)
            worker.start()
            processes=[]
            try:
                with patch.object(self.agent,'STATS_SOCKET',socket_path),patch.object(self.agent.shutil,'which',return_value=XRAY):
                    self.agent.configure_subscription_stats(cfg,[{'id':rid,'trafficGb':1,'ipLimit':2}])
                    for name,value in [('stats-server',cfg),('stats-client',client)]:
                        path=self.root/(name+'.json')
                        path.write_text(json.dumps(value))
                        p=subprocess.Popen([XRAY,'run','-config',str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                        processes.append(p)
                    for attempt in range(40):
                        if any(p.poll() is not None for p in processes):
                            self.fail('Xray exited while preparing private stats test')
                        try:
                            with socket.create_connection(('127.0.0.1',client_port),timeout=.2): pass
                            if Path(socket_path).is_socket(): break
                        except OSError: pass
                        time.sleep(.1)
                    self.assertTrue(Path(socket_path).is_socket())
                    res=subprocess.run(['curl','-fsS','--max-time','10','--noproxy','','--proxy',
                         f'socks5h://127.0.0.1:{client_port}',f'http://127.0.0.1:{httpd.server_port}/'],
                         capture_output=True,timeout=12)
                    self.assertEqual(res.returncode,0,res.stderr.decode())
                    self.assertGreater(len(res.stdout),10000)
                    for attempt in range(30):
                        stats=self.agent.stats_command('statsquery','-pattern','user>>>sub-')
                        values={r['name']:int(r.get('value',0)) for r in stats.get('stat',[])}
                        if values.get('user>>>sub-'+rid+'>>>traffic>>>downlink',0)>10000: break
                        time.sleep(.1)
                    self.assertGreater(values.get('user>>>sub-'+rid+'>>>traffic>>>downlink',0),10000)
                    online=self.agent.stats_command('statsonlineiplist','-all')
                    self.assertIsInstance(online.get('users',[]),list)
            finally:
                for p in processes:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()
                httpd.shutdown()
                worker.join(timeout=2)


    def test_scoped_dns_and_psiphon_config_accepted_by_core(self):
        import egress
        cfg={'inbounds':[{'tag':'a','listen':'127.0.0.1','port':28443,'protocol':'socks'},
                         {'tag':'b','listen':'127.0.0.1','port':28444,'protocol':'socks'}],
             'outbounds':[{'tag':'direct','protocol':'freedom'}]}
        proxy={'configured':True,'state':'active','outbound':{'tag':'psiphon','protocol':'socks',
                 'settings':{'servers':[{'address':'127.0.0.1','port':1080}]}}}
        for outbound in (proxy['outbound'],egress.packet_outbound(False),egress.packet_outbound()):
            for servers in [['1.1.1.1'],['https://dns.google/dns-query'],['quic+local://dns.adguard-dns.com']]:
                with self.subTest(servers=servers,outbound=outbound):
                    new=egress.apply(cfg,{'servers':servers,'replaceDns':True,'dnsTags':['a'],'psiphonTags':['b']},{**proxy,'outbound':outbound})
                    path=self.root/'egress.json';path.write_text(json.dumps(new))
                    result=subprocess.run([XRAY,'run','-test','-config',str(path)],capture_output=True,text=True,timeout=15)
                    self.assertEqual(result.returncode,0,result.stdout+result.stderr)


    def test_split_routing_real_core_selects_first_rule_and_scopes_inbound(self):
        import egress
        import http.server
        import socket
        import threading
        import time

        def free_port():
            with socket.socket() as sock:
                sock.bind(('127.0.0.1',0))
                return sock.getsockname()[1]

        class Target(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                payload=b'routing-test-ok'
                self.send_response(200)
                self.send_header('Content-Length',str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            def log_message(self,*args): pass

        with http.server.HTTPServer(('127.0.0.1',0),Target) as httpd:
            worker=threading.Thread(target=httpd.serve_forever,daemon=True)
            worker.start()
            a,b=free_port(),free_port()
            while b==a: b=free_port()
            cfg={'log':{'loglevel':'warning'},
                 'inbounds':[{'tag':tag,'protocol':'socks','listen':'127.0.0.1','port':port} for tag,port in [('a',a),('b',b)]],
                 'outbounds':[{'tag':'direct','protocol':'freedom','settings':{'finalRules':[{'action':'allow','ip':['127.0.0.1/32'],'port':httpd.server_port}]}}]}
            request={'rules':[
                {'outboundTag':egress.SPLIT_BLOCK,'inboundTag':['a'],'port':str(httpd.server_port),'ip':['127.0.0.1']},
                {'outboundTag':'direct','port':str(httpd.server_port),'network':'tcp'},
                {'outboundTag':egress.SPLIT_BLOCK,'domain':['example.com','full:example.org','keyword:sample','regexp:^example[.]net$']},
            ]}
            result=egress.routing_apply(cfg,request)
            path=self.root/'split-route.json'
            path.write_text(json.dumps(result))
            checked=subprocess.run([XRAY,'run','-test','-config',str(path)],capture_output=True,text=True,timeout=15)
            self.assertEqual(checked.returncode,0,checked.stdout+checked.stderr)
            process=subprocess.Popen([XRAY,'run','-config',str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                for _ in range(40):
                    if process.poll() is not None: self.fail('Xray exited')
                    try:
                        with socket.create_connection(('127.0.0.1',a),timeout=.2): pass
                        with socket.create_connection(('127.0.0.1',b),timeout=.2): pass
                        break
                    except OSError: time.sleep(.1)
                def probe(port):
                    return subprocess.run(['curl','-fsS','--noproxy','','--max-time','4','--proxy',f'socks5h://127.0.0.1:{port}',f'http://127.0.0.1:{httpd.server_port}/'],capture_output=True,timeout=6)
                blocked=probe(a)
                allowed=probe(b)
                self.assertNotEqual(blocked.returncode,0)
                self.assertEqual(allowed.returncode,0,allowed.stderr.decode())
                self.assertEqual(allowed.stdout,b'routing-test-ok')
            finally:
                process.terminate()
                try: process.wait(timeout=5)
                except subprocess.TimeoutExpired: process.kill();process.wait()
                httpd.shutdown()
                worker.join(timeout=2)


    def test_wireguard_and_outline_compatible_real_local_transfer(self):
        import protocols
        import configparser
        import http.server
        import socket
        import threading
        import time

        def free_port(kind):
            with socket.socket(socket.AF_INET,kind) as sock:
                sock.bind(('127.0.0.1',0))
                return sock.getsockname()[1]
        class Target(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                payload=b'local-protocol-test'
                self.send_response(200)
                self.send_header('Content-Length',str(len(payload)))
                self.end_headers();self.wfile.write(payload)
            def log_message(self,*args): pass
        with http.server.HTTPServer(('127.0.0.1',0),Target) as httpd:
            thread=threading.Thread(target=httpd.serve_forever,daemon=True);thread.start()
            try:
                for kind in ('wireguard','outline-compatible'):
                    with self.subTest(kind=kind):
                        port=free_port(socket.SOCK_DGRAM if kind=='wireguard' else socket.SOCK_STREAM)
                        socks=free_port(socket.SOCK_STREAM)
                        while socks==port: socks=free_port(socket.SOCK_STREAM)
                        cfg={'outbounds':[{'tag':'direct','protocol':'freedom','settings':{
                            'redirect':'127.0.0.1:'+str(httpd.server_port),
                            'finalRules':[{'action':'allow','ip':['127.0.0.1/32'],'port':httpd.server_port}]}}]}
                        server,export=protocols.change(cfg,{'operation':'create','kind':kind,'name':'test','port':port},'127.0.0.1')
                        server['inbounds'][0]['listen']='127.0.0.1'
                        if kind=='wireguard':
                            ini=configparser.ConfigParser();ini.read_string(export['content'])
                            client_out={'protocol':'wireguard','settings':{'secretKey':ini['Interface']['PrivateKey'],
                                'address':ini['Interface']['Address'].split(', '),'noKernelTun':True,
                                'peers':[{'publicKey':ini['Peer']['PublicKey'],'preSharedKey':ini['Peer']['PresharedKey'],
                                    'endpoint':ini['Peer']['Endpoint'],'allowedIPs':['0.0.0.0/0','::/0']}]}}
                        else:
                            peer=server['inbounds'][0]['settings']['clients'][0]
                            client_out={'protocol':'shadowsocks','settings':{'servers':[{'address':'127.0.0.1','port':port,
                                        'method':peer['method'],'password':peer['password']}]}}
                        client={'inbounds':[{'port':socks,'listen':'127.0.0.1','protocol':'socks'}],'outbounds':[client_out]}
                        processes=[]
                        try:
                            for role,cfg in [('server',server),('client',client)]:
                                path=self.root/(kind+'-'+role+'.json');path.write_text(json.dumps(cfg))
                                check=subprocess.run([XRAY,'run','-test','-config',str(path)],capture_output=True,text=True,timeout=15)
                                self.assertEqual(check.returncode,0,check.stdout+check.stderr)
                                processes.append(subprocess.Popen([XRAY,'run','-config',str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL))
                            for _ in range(50):
                                if any(p.poll() is not None for p in processes):self.fail('Xray exited')
                                try:
                                    with socket.create_connection(('127.0.0.1',socks),timeout=.2):pass
                                    break
                                except OSError:time.sleep(.1)
                            result=subprocess.run(['curl','-fsS','--noproxy','','--max-time','12','--proxy',f'socks5h://127.0.0.1:{socks}','http://192.0.2.1:80/'],capture_output=True,timeout=15)
                            self.assertEqual(result.returncode,0,result.stderr.decode())
                            self.assertEqual(result.stdout,b'local-protocol-test')
                        finally:
                            for p in processes:
                                p.terminate()
                                try:p.wait(timeout=5)
                                except subprocess.TimeoutExpired:p.kill();p.wait()
            finally:
                httpd.shutdown();thread.join(timeout=2)

    def test_extended_routing_balancer_accepted_by_core(self):
        import egress
        cfg={'inbounds':[{'tag':'a','listen':'127.0.0.1','port':28081,'protocol':'socks'}],
             'outbounds':[{'tag':'direct','protocol':'freedom'},{'tag':'exit','protocol':'blackhole'}],
             'routing':{'balancers':[{'tag':'pool','selector':['exit'],'strategy':{'type':'random'}}]}}
        result=egress.routing_apply(cfg,{'rules':[{'balancerTag':'pool','comment':'Example','sourceIP':['127.0.0.1'],
                   'sourcePort':'1024-65535','protocol':['http'],'inboundTag':['a']}]})
        path=self.root/'advanced-rule.json';path.write_text(json.dumps(result))
        checked=subprocess.run([XRAY,'run','-test','-config',str(path)],capture_output=True,text=True,timeout=15)
        self.assertEqual(checked.returncode,0,checked.stdout+checked.stderr)
