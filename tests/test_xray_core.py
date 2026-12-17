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
