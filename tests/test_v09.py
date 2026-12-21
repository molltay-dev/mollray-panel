"""VPN protocol security, lifecycle, and routing workspace regressions."""
import base64
import configparser
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch,MagicMock
import hashlib
import shutil
import subprocess
import tomllib

from test_mvp import load
import protocols
import native_vpn as native
import egress
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

class ProtocolTests(unittest.TestCase):
    def test_wireguard_peer_keys_and_addresses_are_unique(self):
        old={'inbounds':[],'outbounds':[{'protocol':'freedom','tag':'direct'}]}
        req={'operation':'create','kind':'wireguard','port':51820,'name':'alice'}
        cfg,export=protocols.change(old,req,'vpn.example.org')
        self.assertEqual(old['inbounds'],[])
        item=cfg['inbounds'][0];tag=item['tag']
        parser=configparser.ConfigParser();parser.read_string(export['content'])
        peer=item['settings']['peers'][0]
        self.assertEqual(protocols.public_key(parser['Interface']['PrivateKey']),peer['publicKey'])
        self.assertEqual(parser['Peer']['PublicKey'],protocols.public_key(item['settings']['secretKey']))
        self.assertNotIn(parser['Interface']['PrivateKey'],json.dumps(cfg))
        self.assertNotIn(item['settings']['secretKey'],export['content'])
        self.assertTrue(export['once'])
        next_cfg,second=protocols.change(cfg,{'operation':'add_peer','tag':tag,'name':'bob'},'vpn.example.org')
        self.assertNotEqual(next_cfg['inbounds'][0]['settings']['peers'][1]['allowedIPs'],peer['allowedIPs'])
        info=protocols.managed(next_cfg)
        self.assertEqual(len(info[0]['clients']),2)
        self.assertNotIn('secretKey',json.dumps(info));self.assertNotIn('preSharedKey',json.dumps(info))
        removed,_=protocols.change(next_cfg,{'operation':'revoke_peer','tag':tag,'name':'alice'},'vpn.example.org')
        self.assertEqual(removed['inbounds'][0]['settings']['peers'][0]['email'],'bob')
        with self.assertRaises(ValueError):protocols.change(next_cfg,{'operation':'export_peer','tag':tag,'name':'alice'},'vpn.example.org')
    def test_outline_compatible_key_roundtrip_and_revoke(self):
        cfg,out=protocols.change({}, {'operation':'create','kind':'outline-compatible','port':8388,'name':'alice'},'vpn.example.org')
        item=cfg['inbounds'][0]
        token=out['content'].split('://')[1].split('@')[0]
        value=base64.urlsafe_b64decode(token+'='*(-len(token)%4)).decode()
        self.assertEqual(value,protocols.METHOD+':'+item['settings']['clients'][0]['password'])
        self.assertTrue(out['content'].endswith('/?outline=1#alice'))
        self.assertNotIn(item['settings']['clients'][0]['password'],json.dumps(protocols.managed(cfg)))
        again,export=protocols.change(cfg,{'operation':'export_peer','tag':item['tag'],'name':'alice'},'vpn.example.org')
        self.assertEqual(again,cfg);self.assertEqual(out,export)
        gone,_=protocols.change(cfg,{'operation':'revoke_peer','tag':item['tag'],'name':'alice'},'vpn.example.org')
        self.assertEqual(gone['inbounds'][0]['settings']['clients'],[])
    def test_revision_and_reference_guards(self):
        cfg,_=protocols.change({}, {'operation':'create','kind':'wireguard','port':51820,'name':'alice'},'vpn.example.org')
        tag=cfg['inbounds'][0]['tag']
        cfg['routing']={'rules':[{'inboundTag':[tag],'outboundTag':'direct'}]}
        with self.assertRaises(ValueError):protocols.change(cfg,{'operation':'delete','tag':tag},'vpn.example.org')
        for req in [{'operation':'create','kind':'wireguard','port':51820,'name':'alice'},
                    {'operation':'create','kind':'wireguard','port':True,'name':'alice'},
                    {'operation':'add_peer','tag':tag,'name':'abc\nPrivateKey = x'}]:
            with self.assertRaises(ValueError):protocols.change(cfg,req,'vpn.example.org')
        agent=load('backend/agent.py','mollray_v09_protocol_agent')
        with tempfile.TemporaryDirectory() as tmp:
            file=Path(tmp)/'config.json';raw=json.dumps(cfg).encode();file.write_bytes(raw)
            with patch.object(agent,'XRAY_CONFIG',file),patch.object(agent.subscriptions,'site_settings',return_value=('vpn.example.org','')),patch.object(agent,'apply_xray',return_value={'ok':True}) as apply:
                req={'action':'vpn_action','kind':'wireguard','operation':'add_peer','tag':tag,'name':'bob','revision':'wrong'}
                with self.assertRaises(agent.ActionError):agent.vpn_action(req)
                apply.assert_not_called()
                response=agent.vpn_action(dict(req,revision=hashlib.sha256(raw).hexdigest()))
                self.assertTrue(response['export']['once'])
                apply.assert_called_once()

class NativeTests(unittest.TestCase):
    def test_pki_has_separate_server_client_usage_and_signed_crl(self):
        ca_key,ca=native.issue_cert('Test CA')
        server_key,server=native.issue_cert('mollray-openvpn',ca,ca_key,server=True)
        client_key,client=native.issue_cert('test-client',ca,ca_key)
        self.assertTrue(ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        self.assertFalse(server.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        self.assertIn(ExtendedKeyUsageOID.SERVER_AUTH,server.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
        self.assertIn(ExtendedKeyUsageOID.CLIENT_AUTH,client.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
        self.assertNotEqual(native.secret_pem(server_key),native.secret_pem(client_key))
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            (directory/'ca.pem').write_bytes(native.cert_pem(ca));(directory/'ca.key').write_bytes(native.vault.seal(native.secret_pem(ca_key),'openvpn-ca'))
            crl=x509.load_pem_x509_crl(native.crl_bytes(directory,[str(client.serial_number)]))
            self.assertTrue(crl.is_signature_valid(ca.public_key()))
            self.assertEqual(crl[0].serial_number,client.serial_number)
            config=native.openvpn_config(directory,1194)
            for option in ['tls-version-min 1.2','verify-client-cert require','remote-cert-tls client','tls-crypt-v2','allow-compression no','crl-verify','user nobody','data-ciphers AES-256-GCM:CHACHA20-POLY1305:AES-128-GCM']:
                self.assertIn(option,config)
            self.assertNotIn('redirect-gateway',config);self.assertNotIn('script-security',config)
    def test_real_openvpn_tls_crypt_keys_and_client_export(self):
        if not shutil.which('openvpn'): self.skipTest('OpenVPN binary not installed')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            with patch.object(native,'ROOT',root):
                directory=native.folder('openvpn');directory.mkdir()
                ca_key,ca=native.issue_cert('Test CA')
                (directory/'ca.pem').write_bytes(native.cert_pem(ca));(directory/'ca.key').write_bytes(native.vault.seal(native.secret_pem(ca_key),'openvpn-ca'))
                native.cmd('openvpn','--genkey','tls-crypt-v2-server',str(directory/'tls-crypt-v2.key'))
                state={'port':1194,'clients':[],'revoked':[]}
                data=native.openvpn_add(state,'alice','vpn.example.org')
                self.assertIn('<tls-crypt-v2>',data['content'])
                self.assertIn('OpenVPN tls-crypt-v2 client key',data['content'])
                self.assertIn('remote-cert-tls server',data['content'])
                private=data['content'].split('<key>\n')[1].split('\n</key>')[0]
                self.assertNotIn(private,(directory/'state.json').read_text())
                self.assertTrue(data['once'])
    def test_awg_native_private_tunnel_does_not_inject_shell_hooks(self):
        private,public=protocols.keypair();state={'port':51821,'private':private,'clients':[{'name':'alice','public':public,'psk':protocols.b64(b'x'*32),'address':'10.79.0.2/32'}]}
        text=native.awg_render(state)
        self.assertIn('Address = 10.79.0.1/24',text);self.assertIn('AllowedIPs = 10.79.0.2/32',text)
        self.assertNotIn('PostUp',text);self.assertNotIn('0.0.0.0/0',text)
    def test_trust_link_is_explicit_and_excludes_external_qr_url(self):
        state={'host':'vpn.example.org','port':24443,'cert':'vpn.example.org','clients':[{'name':'alice'}]}
        request={'kind':'trusttunnel','operation':'export_link','name':'alice'}
        with patch.object(native,'read_state',return_value=state),patch.object(native,'system_active',return_value=True), \
                patch.object(native,'cmd',return_value=b'tt://?abc-123_\n\nQR: https://example.org/#tt=abc-123_\n') as command:
            result=native.action(request,'vpn.example.org',[])
            self.assertEqual(result['export'],{'type':'tt','content':'tt://?abc-123_'})
            self.assertEqual(command.call_args.args[-2:],('--format','deeplink'))
            for data in [b'not a link',b'tt://?a\ntt://?b',b'tt://?a bad']:
                command.return_value=data
                with self.assertRaises(ValueError): native.action(request,'vpn.example.org',[])
            command.reset_mock()
            with self.assertRaises(ValueError): native.trust_export(state,'bob',True)
            command.assert_not_called()

    def test_trust_config_uses_existing_cert_and_unprivileged_service(self):
        vpn,hosts,unit=native.trust_config(Path('/var/lib/mollray-vpn/trusttunnel'),24443,'vpn.example.org','vpn.example.org')
        parsed=tomllib.loads(vpn);self.assertFalse(parsed['allow_private_network_connections'])
        self.assertEqual(parsed['listen_address'],'0.0.0.0:24443')
        self.assertIn('http2',parsed['listen_protocols'])
        self.assertEqual(tomllib.loads(hosts)['main_hosts'][0]['hostname'],'vpn.example.org')
        self.assertIn('DynamicUser=yes',unit);self.assertIn('NoNewPrivileges=yes',unit);self.assertIn('LoadCredential=key.pem:',unit)
        with self.assertRaises(ValueError):native.trust_config(Path('/tmp/test'),24443,'vpn.example.org','../invalid')
    def test_native_subnets_do_not_overwrite_existing_routes(self):
        with patch.object(native,'cmd',return_value=b'[{"dst":"default"},{"dst":"10.78.0.0/16"}]'):
            with self.assertRaises(ValueError):native.check_private_subnet('10.78.0.0/24')
            native.check_private_subnet('10.79.0.0/24')
    def test_outline_never_sends_token_before_pin_validation(self):
        cert=b'fake-der';pin=hashlib.sha256(cert).hexdigest()
        with patch.object(native.http.client,'HTTPSConnection') as connect:
            conn=connect.return_value;conn.sock.getpeercert.return_value=cert
            response=conn.getresponse.return_value;response.status=200;response.read.return_value=b'{"accessKeys":[]}'
            settings={'port':5555,'path':'/abcdefghijklmnop','pin':'0'*64}
            with self.assertRaises(ValueError):native.outline_call(settings,'GET','/access-keys')
            conn.request.assert_not_called()
            native.outline_call(dict(settings,pin=pin),'GET','/access-keys')
            self.assertEqual(connect.call_args.args[0],'127.0.0.1')
            self.assertEqual(conn.request.call_args.args[:2],('GET','/abcdefghijklmnop/access-keys'))
    def test_outline_connection_rejects_bad_tokens_and_non_https(self):
        for url in ['http://example.org:5555/abcdefghijklmnop','https://example.org:5555/../../secret','https://a@b:5555/abcdefghijklmnop','https://example.org:5555/abcdefghijklmnop?secret=x']:
            with patch.object(native,'outline_call') as call:
                with self.assertRaises(ValueError):native.configure_outline(url,'0'*64)
                call.assert_not_called()

class WorkspaceTests(unittest.TestCase):
    def config(self):
        return {'inbounds':[{'tag':'a'}],'outbounds':[{'tag':'direct','protocol':'freedom'},{'tag':'exit','protocol':'blackhole'}],
                'routing':{'rules':[{'outboundTag':'direct','ip':['192.0.2.0/24']}],
                           'balancers':[{'tag':'pool','selector':['exit'],'strategy':{'type':'random'}}]},'dns':{'servers':['1.1.1.1']}}
    def test_rule_advanced_matchers_and_balancer(self):
        old=self.config()
        row={'balancerTag':'pool','comment':'Example','sourceIP':['192.0.2.4/24'],'sourcePort':'1024-65535','user':['alice'],'protocol':['tls'],'inboundTag':['a']}
        new=egress.routing_apply(old,{'rules':[row]})
        rule=new['routing']['rules'][-1]
        self.assertEqual(rule['sourceIP'],['192.0.2.0/24']);self.assertEqual(rule['balancerTag'],'pool')
        self.assertEqual(rule['user'],['alice']);self.assertEqual(rule['comment'],'Example')
        self.assertNotIn('outboundTag',rule)
        self.assertEqual(new['routing']['rules'][0],old['routing']['rules'][0])
        self.assertEqual(egress.routing_read(new)['balancers'],['pool'])
        with self.assertRaises(ValueError):egress.routing_apply(old,{'rules':[dict(row,outboundTag='direct')]})
    def test_workspace_preserves_inbounds_dns_and_references(self):
        old=self.config()
        out=old['outbounds']+[{'tag':'new','protocol':'blackhole'}]
        new=egress.workspace_apply(old,{'section':'outbounds','items':out})
        self.assertEqual(new['inbounds'],old['inbounds']);self.assertEqual(new['dns'],old['dns'])
        self.assertEqual(new['routing'],old['routing'])
        self.assertEqual(new['outbounds'][-1]['tag'],'new')
        for rows in [[old['outbounds'][1],old['outbounds'][0]],[old['outbounds'][0]],old['outbounds']+[{'tag':'exit','protocol':'freedom'}]]:
            with self.assertRaises(ValueError):egress.workspace_apply(old,{'section':'outbounds','items':rows})
        with self.assertRaises(ValueError):egress.workspace_apply(old,{'section':'balancers','items':[{'tag':'pool','selector':['missing']}]})


@unittest.skipUnless(os.environ.get('MOLLRAY_TEST_TRUST'),'TrustTunnel integration binary not supplied')
class TrustIntegrationTests(unittest.TestCase):
    def test_pinned_endpoint_tls_and_official_client_export(self):
        import socket
        import ssl
        import time
        binary=os.environ['MOLLRAY_TEST_TRUST']
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            with socket.socket() as sock:
                sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
            cert=directory/'cert.pem';key=directory/'key.pem'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost',
                '-addext','subjectAltName=DNS:localhost','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True,timeout=10)
            vpn,hosts,_=native.trust_config(directory,port,'localhost','localhost')
            vpn=vpn.replace('0.0.0.0:','127.0.0.1:').replace('/run/credentials/'+native.TRUST_UNIT+'/credentials.toml',str(directory/'credentials.toml'))
            hosts=hosts.replace('/run/credentials/'+native.TRUST_UNIT+'/cert.pem',str(cert)).replace('/run/credentials/'+native.TRUST_UNIT+'/key.pem',str(key))
            (directory/'vpn.toml').write_text(vpn);(directory/'hosts.toml').write_text(hosts)
            (directory/'credentials.toml').write_text(native.trust_credentials([{'name':'alice','password':'synthetic-test-password'}]))
            with (directory/'log').open('wb') as log:
                process=subprocess.Popen([binary,str(directory/'vpn.toml'),str(directory/'hosts.toml')],cwd=directory,stdout=log,stderr=subprocess.STDOUT)
                try:
                    context=ssl.create_default_context(cafile=str(cert));context.set_alpn_protocols(['h2'])
                    for _ in range(40):
                        if process.poll() is not None:self.fail((directory/'log').read_text(errors='replace')[-4000:])
                        try:
                            with socket.create_connection(('127.0.0.1',port),timeout=.5) as raw:
                                with context.wrap_socket(raw,server_hostname='localhost') as tls:
                                    self.assertEqual(tls.selected_alpn_protocol(),'h2')
                            break
                        except OSError: time.sleep(.15)
                    else:self.fail('TrustTunnel TLS listener unavailable')
                    exported=subprocess.run([binary,str(directory/'vpn.toml'),str(directory/'hosts.toml'),'-c','alice','-a','localhost:'+str(port),'--format','toml'],check=True,capture_output=True,timeout=10)
                    self.assertIn(b'alice',exported.stdout)
                    self.assertIn(b'synthetic-test-password',exported.stdout)
                    state={'host':'localhost','port':port,'cert':'localhost','clients':[{'name':'alice'}]}
                    with patch.object(native,'system_active',return_value=True),patch.object(native,'TRUST_BINARY',Path(binary)), \
                            patch.object(native,'trust_config',return_value=(vpn,hosts,'')):
                        link=native.trust_export(state,'alice',link=True)
                        self.assertRegex(link['content'],r'^tt://\?[A-Za-z0-9_-]+$')
                        self.assertEqual(native.trust_export(state,'alice')['filename'],'alice.toml')
                finally:
                    process.terminate()
                    try:process.wait(timeout=5)
                    except subprocess.TimeoutExpired:process.kill();process.wait()
