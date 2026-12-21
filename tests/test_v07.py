"""Regression tests for automatic component provisioning and scoped routing."""
import base64
import hashlib
import json
from pathlib import Path
import tempfile
import tomllib
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs,urlsplit
from test_mvp import load
import egress
import provision
import subscriptions

PATH='mollray-web/'+'a'*20
DOMAIN='panel.example.com'
NGINX='server {\n    listen 443 ssl;\n    # MOLLRAY_PUBLIC_FEEDS_V1\n    location @mollray_subscriptions { proxy_pass http://127.0.0.1:50000; }\n}\nserver {\n    listen 52791 ssl;\n    location / { return 404; }\n}\n'
PS={'configured':True,'state':'active','outbound':{'tag':'psiphon','protocol':'socks','settings':{'servers':[{'address':'127.0.0.1','port':1080}]}}}

def config():
    return {'inbounds':[{'tag':'a'},{'tag':'b'},{'tag':'c'}],
            'dns':{'hosts':{'example.org':'1.1.1.1'}},
            'outbounds':[{'tag':'direct','protocol':'freedom'},{'tag':'deny','protocol':'blackhole'}],
            'routing':{'rules':[{'type':'field','ip':['10.0.0.0/8'],'outboundTag':'deny'}]}}

class EgressTests(unittest.TestCase):
    def test_select_independent_inbounds_and_preserve_custom_rules(self):
        old=config()
        request={'servers':['1.1.1.1','https://dns.google/dns-query'],'replaceDns':True,'dnsTags':['a','b'],'psiphonTags':['b']}
        new=egress.apply(old,request,PS)
        self.assertEqual(new['outbounds'][:2],old['outbounds'])
        self.assertEqual(new['routing']['rules'][0],old['routing']['rules'][0])
        self.assertEqual(new['dns']['hosts'],old['dns']['hosts'])
        self.assertEqual(new['dns']['servers'],request['servers'])
        self.assertEqual(new['routing']['rules'][1]['inboundTag'],['a','b'])
        self.assertEqual(new['routing']['rules'][2]['inboundTag'],['b'])
        self.assertEqual(new['routing']['rules'][3]['outboundTag'],egress.BLOCK_TAG)
        self.assertEqual(egress.apply(new,request,PS),new)
        self.assertEqual(egress.read(new)['dnsTags'],['a','b'])
        self.assertEqual(egress.read(new)['psiphonTags'],['b'])
        cleared=egress.apply(new,{'servers':request['servers'],'dnsTags':[],'psiphonTags':[]},PS)
        self.assertEqual(cleared['routing']['rules'],old['routing']['rules'])
        self.assertEqual(cleared['outbounds'],old['outbounds'])
        self.assertEqual(cleared['dns']['servers'],request['servers'])
        self.assertNotIn('servers',old['dns'])
    def test_invalid_selection_and_resolver_and_unavailable_proxy(self):
        for req in ({'dnsTags':['missing']},{'psiphonTags':['a','a']},{'dnsTags':['a'],'servers':[]},
                    {'dnsTags':['a'],'servers':['1.1.1.1']},{'servers':['https://user:pass@dns.example/']},
                    {'servers':['tls://dns.example']},{'psiphonTags':['a']}):
            with self.subTest(req=req),self.assertRaises(ValueError):
                egress.apply(config(),req,{})
    def test_custom_script_and_managed_tag_collision_not_overwritten(self):
        cfg=config()
        cfg['routing']['script']='custom'
        with self.assertRaises(ValueError):egress.apply(cfg,{},PS)
        cfg=config()
        cfg['outbounds'].append({'tag':egress.PSIPHON_TAG,'protocol':'freedom'})
        with self.assertRaises(ValueError):egress.apply(cfg,{},PS)
    def test_revision_checked_inside_agent_lock(self):
        agent=load('backend/agent.py','mollray_egress_test')
        with tempfile.TemporaryDirectory() as tmp:
            file=Path(tmp)/'config.json';raw=json.dumps(config()).encode();file.write_bytes(raw)
            with patch.object(agent,'XRAY_CONFIG',file),patch.object(agent,'integration_status',return_value={'psiphon':PS,'provision':{}}),patch.object(agent,'apply_xray',return_value={'ok':True}) as apply:
                info=agent.egress_action({'action':'egress_read'})
                self.assertEqual(info['revision'],hashlib.sha256(raw).hexdigest())
                with self.assertRaises(agent.ActionError):
                    agent.egress_action({'action':'egress_apply','revision':'wrong'})
                apply.assert_not_called()
                agent.egress_action({'action':'egress_apply','revision':info['revision'],'psiphonTags':['a']})
                self.assertEqual(json.loads(apply.call_args.args[0])['routing']['rules'][1]['inboundTag'],['a'])

class ProvisionTests(unittest.TestCase):
    def test_web_config_private_listener_no_control_api_and_valid_toml(self):
        cfg=tomllib.loads(provision.make_web_config(DOMAIN,'8.8.8.8',18080,PATH,'a'*32))
        self.assertFalse(cfg['server']['api']['enabled'])
        self.assertEqual(cfg['server']['listeners'][0]['ip'],'127.0.0.1')
        self.assertEqual(cfg['web']['carrier'],'https')
        self.assertEqual(cfg['web']['vhosts'][0]['base_path'],PATH)
        self.assertEqual(cfg['web']['vhosts'][0]['profiles'][0]['secret_mode'],'dd')
        with self.assertRaises(ValueError):provision.make_web_config(DOMAIN,'127.0.0.1',18080,PATH,'a'*32)
    def test_nginx_route_idempotent_preserves_management_and_feeds(self):
        new=provision.web_route(NGINX,PATH,18080)
        self.assertEqual(provision.web_route(new,PATH,18080),new)
        self.assertIn('location ^~ /'+PATH+'/',new)
        self.assertIn('proxy_pass http://127.0.0.1:18080;',new)
        self.assertIn('proxy_set_header X-Forwarded-For $remote_addr;',new)
        self.assertIn('location @mollray_subscriptions',new)
        self.assertIn('listen 52791 ssl;',new)
        with self.assertRaises(ValueError):provision.web_route('custom nginx',PATH,18080)
        with self.assertRaises(ValueError):subscriptions.validate_path('/'+PATH+'/abcdefghijk')
    def test_managed_link_is_stable(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'web.toml';path.write_text(provision.make_web_config(DOMAIN,'8.8.8.8',18080,PATH,'a'*32))
            with patch.object(provision,'WEB_CONFIG',path),patch.object(provision,'active',return_value=True):
                status=provision.managed_web_status()
            link=status['vhosts'][0]['links'][0]['url']
            query=parse_qs(urlsplit(link).query)
            self.assertEqual(query['server'],[DOMAIN+'/'+PATH])
            token=query['secret'][0]
            self.assertEqual(base64.urlsafe_b64decode(token+'='*(-len(token)%4)),b'\x70\xdd'+bytes.fromhex('a'*32))
    def test_existing_public_psiphon_never_started(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'psiphon'
            path.write_text('BIND=0.0.0.0\nSOCKS_PORT=1080\n')
            with patch.object(provision,'PSIPHON_ENV',path),patch.object(provision,'command') as cmd:
                with self.assertRaises(provision.ProvisionError):provision.install_psiphon()
                cmd.assert_not_called()
            path.write_text('BIND=127.0.0.1\nSOCKS_PORT=1080\n')
            with patch.object(provision,'PSIPHON_ENV',path),patch.object(provision,'active',return_value=True),patch.object(provision,'psiphon_probe') as probe,patch.object(provision,'command') as cmd:
                provision.install_psiphon()
                probe.assert_called_once_with('127.0.0.1',1080)
                cmd.assert_not_called()
    def test_install_job_separate_from_update(self):
        with patch.object(provision,'active',return_value=False),patch.object(provision,'command') as cmd:
            self.assertTrue(provision.start()['ok'])
            self.assertIn('--no-block',cmd.call_args.args)
            self.assertEqual(cmd.call_args.args[-2:],('/usr/bin/python3','/opt/mollray/provision.py'))
    def test_one_component_failure_does_not_skip_other(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            with patch.object(provision,'ROOT',root),patch.object(provision,'STATUS',root/'status.json'),patch.object(provision,'install_web',side_effect=provision.ProvisionError('DNS error')),patch.object(provision,'install_psiphon',return_value='OK'):
                provision.install_components()
                state=provision.read_status()
            self.assertEqual(state['web']['state'],'failed')
            self.assertEqual(state['psiphon']['state'],'success')


    def test_web_probe_rejects_decoy_even_if_status_200(self):
        from unittest.mock import MagicMock
        response=MagicMock()
        response.status=200
        response.getheader.return_value='text/html'
        response.read.return_value=b'<html>site</html>'
        with patch.object(provision.http.client,'HTTPConnection') as conn:
            conn.return_value.getresponse.return_value=response
            with self.assertRaises(provision.ProvisionError):
                provision.web_probe(DOMAIN,PATH,18080,'a'*32)
            response.getheader.return_value=provision.RECOVERY_MEDIA
            response.read.return_value=json.dumps({'v':1,'bootstrap':'a'*43}).encode()
            provision.web_probe(DOMAIN,PATH,18080,'a'*32)
            args=conn.return_value.request.call_args
            import hmac
            expected=base64.urlsafe_b64encode(hmac.new(b'\xdd'+bytes.fromhex('a'*32),b'tdesktop-web-proxy-bridge-v2\n'+DOMAIN.encode()+b'\n'+PATH.encode(),hashlib.sha256).digest()).decode().rstrip('=')
            self.assertEqual(args.args[1],'/'+PATH+'/?bridge='+expected)
            self.assertEqual(args.kwargs['headers']['Accept'],provision.RECOVERY_MEDIA)

    def test_psiphon_probe_uses_socks_remote_dns_and_no_bypass(self):
        with patch.object(provision,'command') as cmd:
            provision.psiphon_probe('127.0.0.1',29080)
            self.assertIn('socks5h://127.0.0.1:29080',cmd.call_args.args)
            self.assertEqual(cmd.call_args.args[1:5],('-q','-fsS','--noproxy',''))
        with patch.object(provision,'command',side_effect=provision.ProvisionError('curl failed')):
            with self.assertRaises(provision.ProvisionError):provision.psiphon_probe('127.0.0.1',29080)

    def test_active_psiphon_is_not_healthy_without_https(self):
        with patch.object(provision,'psiphon_endpoint',return_value=('127.0.0.1',1080)),patch.object(provision,'active',return_value=True),patch.object(provision,'psiphon_probe',side_effect=provision.ProvisionError('no tunnel')) as probe,patch.object(provision.time,'sleep'):
            with self.assertRaises(provision.ProvisionError):provision.wait_psiphon()
            self.assertEqual(probe.call_count,5)


    @unittest.skipUnless(__import__('os').environ.get('MOLLRAY_TEST_TELEMT'),'real Telemt binary not configured')
    def test_real_telemt_authenticates_web_recovery_at_nested_path(self):
        import os
        import socket
        import subprocess
        import time
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            site=root/'site';site.mkdir()
            (site/'index.html').write_text('<html>Test site</html>')
            with socket.socket() as sock:
                sock.bind(('127.0.0.1',0))
                port=sock.getsockname()[1]
            cfg=root/'web.toml'
            cfg.write_text(provision.make_web_config(DOMAIN,'8.8.8.8',port,PATH,'a'*32).replace('/var/www/mollray',str(site)))
            with (root/'telemt.log').open('wb') as log:
                process=subprocess.Popen([os.environ['MOLLRAY_TEST_TELEMT'],'run',str(cfg)],cwd=root,stdout=log,stderr=subprocess.STDOUT)
                try:
                    provision.wait_web(port,DOMAIN,PATH,'a'*32)
                    self.assertIsNone(process.poll())
                except Exception:
                    # Do not expose recovery capabilities or user secrets from live VPS;
                    # this isolated fixture contains only synthetic credentials.
                    print((root/'telemt.log').read_text(errors='replace')[-6000:])
                    raise
                finally:
                    process.terminate()
                    try: process.wait(timeout=5)
                    except subprocess.TimeoutExpired: process.kill();process.wait()


    def test_https_wait_retries_transient_nginx_failure(self):
        with patch.object(provision,'web_probe',side_effect=[provision.ProvisionError('HTTP 404'),None]) as probe,patch.object(provision.time,'sleep'):
            provision.wait_web(18080,DOMAIN,PATH,'a'*32,tls=True)
            self.assertEqual(probe.call_count,2)
            self.assertTrue(probe.call_args.kwargs['tls'])

    def test_local_socket_diagnostics_distinguish_tcp_udp_and_other_process(self):
        agent=load('backend/agent.py','mollray_health')
        cfg={'inbounds':[{'tag':'udp','protocol':'vless','port':8443,'streamSettings':{'network':'kcp'}},
                         {'tag':'tcp','protocol':'trojan','port':8443,'streamSettings':{'network':'xhttp'}},
                         {'tag':'wrong','protocol':'trojan','port':2058},
                         {'tag':'range','protocol':'vmess','port':'3000-3001'}]}
        lines='udp UNCONN 0 0 *:8443 *:* users:(("xray",pid=100,fd=4))\ntcp LISTEN 0 4096 *:8443 *:* users:(("xray",pid=100,fd=5))\ntcp LISTEN 0 4096 *:2058 *:* users:(("nginx",pid=101,fd=5))'
        with tempfile.TemporaryDirectory() as tmp:
            file=Path(tmp)/'config.json';file.write_text(json.dumps(cfg))
            with patch.object(agent,'XRAY_CONFIG',file),patch.object(agent,'run',side_effect=[{'ok':True,'message':'active'},{'ok':True,'message':lines}]):
                data=agent.xray_health()
        self.assertEqual(data['state'],'active')
        self.assertEqual(data['inbounds'][0]['result'],'Xray слушает UDP')
        self.assertEqual(data['inbounds'][1]['result'],'Xray слушает TCP')
        self.assertIn('не найден',data['inbounds'][2]['result'])
        self.assertIn('Нестандартный порт',data['inbounds'][3]['result'])


class SplitRoutingTests(unittest.TestCase):
    def test_scoped_ordered_rules_and_normalization(self):
        old=config()
        rules=[
            {'outboundTag':egress.SPLIT_BLOCK,'domain':['Example.COM','full:test.example','example.com'],'inboundTag':['a']},
            {'outboundTag':'direct','ip':['192.0.2.3/24','2001:db8::1'],'port':'443, 8000-8100','network':'tcp'},
        ]
        new=egress.routing_apply(old,{'rules':rules,'domainStrategy':'IPOnDemand'})
        self.assertEqual(new['routing']['rules'][0],old['routing']['rules'][0])
        self.assertEqual(new['routing']['rules'][1]['domain'],['domain:example.com','full:test.example'])
        self.assertEqual(new['routing']['rules'][2]['ip'],['192.0.2.0/24','2001:db8::1'])
        self.assertEqual(new['routing']['rules'][2]['port'],'443,8000-8100')
        self.assertEqual(new['outbounds'][:2],old['outbounds'])
        self.assertEqual(new['outbounds'][-1],{'tag':egress.SPLIT_BLOCK,'protocol':'blackhole'})
        self.assertEqual(new['inbounds'],old['inbounds'])
        self.assertEqual(new['dns'],old['dns'])
        info=egress.routing_read(new)
        self.assertEqual(info['domainStrategy'],'IPOnDemand')
        self.assertEqual(len(info['manual']),1)
        self.assertEqual(info['default']['tag'],'direct')
        self.assertEqual(egress.routing_apply(new,{'rules':info['rules'],'domainStrategy':'IPOnDemand'}),new)
        cleared=egress.routing_apply(new,{'rules':[]})
        self.assertEqual(cleared['routing']['rules'],old['routing']['rules'])
        self.assertEqual(cleared['outbounds'],old['outbounds'])
        self.assertNotIn('domainStrategy',old['routing'])

    def test_priority_and_psiphon_target_without_whole_inbound(self):
        old=config()
        new=egress.routing_apply(old,{'rules':[{'outboundTag':egress.PSIPHON_TAG,'domain':['example.com'],'network':'tcp'}]},PS)
        self.assertTrue(any(o['tag']==egress.PSIPHON_TAG for o in new['outbounds']))
        self.assertFalse(egress.routing_read(new)['psiphonFallback'])
        self.assertEqual(egress.read(new)['psiphonTags'],[])
        new=egress.apply(new,{'servers':['1.1.1.1'],'replaceDns':True,'dnsTags':['a'],'psiphonTags':['b']},PS)
        order=[r.get('ruleTag') for r in new['routing']['rules']]
        self.assertEqual(order,[None,egress.PREFIX+'dns-rule',egress.SPLIT_PREFIX+'1',egress.PREFIX+'psiphon-rule',egress.PREFIX+'udp-rule'])
        changed=egress.routing_apply(new,{'rules':[{'outboundTag':egress.SPLIT_DIRECT,'port':'443','inboundTag':['b']}]},PS)
        self.assertEqual([r.get('ruleTag') for r in changed['routing']['rules']],order)
        kept=egress.apply(new,{'servers':['1.1.1.1'],'dnsTags':['a'],'psiphonTags':[]},PS)
        self.assertTrue(any(o['tag']==egress.PSIPHON_TAG for o in kept['outbounds']))
        self.assertFalse(egress.routing_read(kept)['psiphonFallback'])

    def test_reject_invalid_or_catchall_rules(self):
        for row in [
            {'outboundTag':'direct'},
            {'outboundTag':'missing','port':'443'},
            {'outboundTag':'direct','inboundTag':['missing']},
            {'outboundTag':'direct','port':'70000'},
            {'outboundTag':'direct','port':'443-80'},
            {'outboundTag':'direct','domain':['https://example.com/']},
            {'outboundTag':'direct','domain':['ext:file:category']},
            {'outboundTag':'direct','ip':['not-an-ip']},
            {'outboundTag':'direct','network':'quic'},
            {'outboundTag':'direct','port':'443','webhook':{'url':'https://example.org/'}},
            {'outboundTag':egress.PSIPHON_TAG,'port':'443'},
        ]:
            with self.subTest(row=row),self.assertRaises(ValueError):
                egress.routing_apply(config(),{'rules':[row]})

    def test_conflicts_manual_references_and_secret_free_read(self):
        cfg=config()
        cfg['outbounds'].append({'tag':'custom','protocol':'socks','settings':{'servers':[{'password':'PRIVATE'}]}})
        self.assertNotIn('PRIVATE',json.dumps(egress.routing_read(cfg)))
        cfg['outbounds'].append({'tag':egress.SPLIT_DIRECT,'protocol':'socks'})
        with self.assertRaises(ValueError):egress.routing_apply(cfg,{'rules':[]})
        cfg=config()
        cfg['outbounds'].append({'tag':egress.SPLIT_BLOCK,'protocol':'blackhole'})
        cfg['routing']['rules'].append({'outboundTag':egress.SPLIT_BLOCK,'port':'123'})
        self.assertIn(egress.SPLIT_BLOCK,[o['tag'] for o in egress.routing_apply(cfg,{'rules':[]})['outbounds']])
        cfg['routing']['script']='custom'
        with self.assertRaises(ValueError):egress.routing_apply(cfg,{'rules':[]})

    def test_agent_validate_and_save_use_same_revision(self):
        agent=load('backend/agent.py','mollray_split_routing_test')
        with tempfile.TemporaryDirectory() as tmp:
            file=Path(tmp)/'config.json';raw=json.dumps(config()).encode();file.write_bytes(raw)
            with patch.object(agent,'XRAY_CONFIG',file),patch.object(agent,'integration_status',return_value={'psiphon':PS}),patch.object(agent,'validate_xray',return_value={'ok':True}) as validate,patch.object(agent,'apply_xray',return_value={'ok':True}) as save:
                info=agent.routing_action({'action':'routing_read'})
                self.assertEqual(info['revision'],hashlib.sha256(raw).hexdigest())
                body={'revision':info['revision'],'rules':[{'outboundTag':'direct','port':'443'}]}
                with self.assertRaises(agent.ActionError):agent.routing_action(dict(body,action='routing_apply',revision='wrong'))
                agent.routing_action(dict(body,action='routing_validate'))
                save.assert_not_called()
                self.assertEqual(file.read_bytes(),raw)
                agent.routing_action(dict(body,action='routing_apply'))
                self.assertEqual(validate.call_args.args[0],save.call_args.args[0])
                self.assertEqual(save.call_args.args[1],info['revision'])


class PsiphonV2Tests(unittest.TestCase):
    legacy='VERSION=1.9\nINSTANCE=1\nBIND=127.0.0.1\nSOCKS_PORT=31080\nPUBLISH_HTTP=0\n'
    socks='VERSION=2.2\nMODE=socks\nBIND=127.0.0.1\nSOCKS_PORT=31080\n'
    packet='VERSION=2.2\nMODE=packet\nTUN_DEV=vps-psiphon\nTUN_ADDR=10.9.1.2\nEGRESS_REGION=DE\n'

    def setUp(self):
        from contextlib import ExitStack
        self.stack=ExitStack()
        self.addCleanup(self.stack.close)
        root=Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.env=root/'psiphon'
        self.config=root/'config.json'
        self.stack.enter_context(patch.object(provision,'PSIPHON_ENV',self.env))
        self.stack.enter_context(patch.object(provision,'XRAY_CONFIG',self.config))

    def test_packet_status_is_not_a_socks_proxy(self):
        agent=load('backend/agent.py','mollray_psiphon_v2_test')
        self.env.write_text(self.packet+'SENSITIVE=not-public\n')
        with patch.object(agent,'PSIPHON_ENV',self.env),patch.object(agent,'TELEMT_CONFIG',self.config), \
                patch.object(agent,'run',return_value={'message':'active'}),patch.object(provision,'job_status',return_value={}), \
                patch.object(provision,'managed_web_status',return_value=None):
            data=agent.integration_status()['psiphon']
            self.assertEqual(data['mode'],'packet')
            self.assertEqual(data['region'],'DE')
            self.assertNotIn('not-public',json.dumps(data))
            self.assertEqual(data['outbound']['streamSettings']['sockopt'],{'interface':'vps-psiphon','domainStrategy':'ForceIPv4v6'})
            self.assertNotIn('sendThrough',data['outbound'])
            for bad in [self.packet.replace('vps-psiphon','eth0'),self.packet+'MODE=socks\n',self.packet.replace('packet','other')]:
                self.env.write_text(bad)
                self.assertIsNone(agent.integration_status()['psiphon']['outbound'])

    def test_packet_probe_forces_interface_and_disables_proxy(self):
        with patch.object(provision,'command') as cmd:
            provision.psiphon_probe()
            args=cmd.call_args.args
            self.assertEqual(args[args.index('--interface')+1],'if!vps-psiphon')
            self.assertEqual(args[args.index('--proxy')+1],'')
            self.assertEqual(args[1],'-q')

    def test_packet_inbound_and_split_keep_manual_rules_and_refresh_stale_outbound(self):
        packet={**PS,'outbound':egress.packet_outbound()}
        request={'psiphonTags':['b']}
        old=egress.apply(config(),request,PS)
        new=egress.apply(old,request,packet)
        self.assertEqual(old['routing'],new['routing'])
        self.assertEqual(egress.apply(new,request,packet),new)
        self.assertEqual(new['routing']['rules'][-1]['outboundTag'],egress.BLOCK_TAG)
        self.assertEqual(egress.apply(new,request,PS),old)
        rules={'rules':[{'outboundTag':egress.PSIPHON_TAG,'domain':['example.com']}]}
        split=egress.routing_apply(old,rules,packet)
        out=[o for o in split['outbounds'] if o.get('tag')==egress.PSIPHON_TAG]
        self.assertEqual(out,[egress.packet_outbound(tag=egress.PSIPHON_TAG)])
        self.assertEqual(egress.routing_read(config(),packet)['targets'][-1]['protocol'],'freedom')
        out[0]['streamSettings']['sockopt']['interface']='eth0'
        with self.assertRaises(ValueError): egress.apply(split,request,PS)
        with self.assertRaises(ValueError): egress.routing_apply(split,rules,PS)

    def simulate(self,initial,expected,choice='auto',tun=True):
        if initial: self.env.write_text(initial)
        else: self.env.unlink(missing_ok=True)
        args=[]
        def execute(*argv,**kwargs):
            if argv[0]!='/bin/bash': return
            args.extend(argv[2:])
            self.env.write_text((self.packet if expected=='packet' else self.socks)+'IMAGE='+provision.PSIPHON_IMAGE+'\n')
        with patch.object(provision,'command',side_effect=execute),patch.object(provision,'active',return_value=True), \
                patch.object(provision,'packet_available',return_value=tun),patch.object(provision.shutil,'which',return_value='/usr/bin/docker'), \
                patch.object(provision,'download_psiphon_installer',return_value='pinned.sh'),patch.object(provision,'wait_psiphon') as wait:
            provision.install_psiphon(choice)
            wait.assert_called_once_with(expected)
        return args

    def test_clean_install_arguments_never_mix_the_two_modes(self):
        self.assertEqual(self.simulate(None,'packet'),['--packet','--image',provision.PSIPHON_IMAGE,'--bulk-test-mb','0'])
        args=self.simulate(None,'socks',tun=False)
        self.assertEqual(args[:-1],['--socks','--image',provision.PSIPHON_IMAGE,'--bulk-test-mb','0','--bind-loopback','--no-http','--socks-port'])
        self.assertGreater(int(args[-1]),1023)
        with self.assertRaises(provision.ProvisionError): self.simulate(None,'packet','packet',tun=False)

    def test_switch_legacy_image_to_digest_without_changing_mode(self):
        self.assertEqual(self.simulate(self.packet+'IMAGE=swarupsengupta2007/psiphon:latest\n','packet'),['--update'])
        with self.assertRaises(provision.ProvisionError):
            self.simulate(self.packet+'IMAGE=custom/image:latest\n','packet')

    def test_existing_v2_update_preserves_path_no_extra_flags(self):
        self.assertEqual(self.simulate(self.packet.replace('2.2','2.1'),'packet'),['--update'])
        self.assertEqual(self.simulate(self.socks.replace('2.2','2.0'),'socks',tun=False),['--update'])
        with self.assertRaises(provision.ProvisionError): self.simulate(self.socks,'packet','packet')
        self.env.write_text(self.packet.replace('2.2','2.3'))
        with patch.object(provision,'active',return_value=False),patch.object(provision,'command') as cmd:
            with self.assertRaises(provision.ProvisionError): provision.install_psiphon()
            cmd.assert_not_called()

    def test_upgrade_v1_requires_one_path_and_preserves_xray(self):
        with self.assertRaises(provision.ProvisionError): self.simulate(self.legacy,'socks')
        self.assertEqual(self.simulate(self.legacy,'packet','packet'),['--update','--packet'])
        socks={'protocol':'socks','settings':{'servers':[{'address':'127.0.0.1','port':31080}]}}
        tun=egress.packet_outbound(False)
        for out,expected in [([socks],'socks'),([tun],'packet'),([socks,tun],None)]:
            config=json.dumps({'outbounds':out})
            self.config.write_text(config)
            if expected:
                self.assertEqual(self.simulate(self.legacy,expected),['--update','--'+expected])
            with self.assertRaises(provision.ProvisionError):
                self.simulate(self.legacy,'packet','socks' if expected=='packet' else 'packet')
            self.assertEqual(self.config.read_text(),config)

    def test_integrations_action_allowlist_and_separate_job(self):
        with patch.object(provision,'active',return_value=False),patch.object(provision,'command') as command:
            with self.assertRaises(provision.ProvisionError): provision.start('--update')
            command.assert_not_called()
            provision.start('packet')
            self.assertEqual(command.call_args.args[-2:],('--psiphon','packet'))
        root=self.env.parent
        with patch.object(provision,'ROOT',root),patch.object(provision,'STATUS',root/'status.json'), \
                patch.object(provision,'install_web') as web,patch.object(provision,'install_psiphon',return_value='ok') as ps:
            provision.install_components('socks')
            web.assert_not_called()
            ps.assert_called_once_with('socks')

    def test_corrupted_installer_rejected(self):
        with patch.object(provision,'download',side_effect=lambda url,path,limit:path.write_bytes(b'wrong')):
            with self.assertRaises(provision.ProvisionError):
                provision.download_psiphon_installer(self.env.parent)

    def test_pinned_installer_sha_and_shell_syntax(self):
        import os,subprocess
        if not os.environ.get('GITHUB_ACTIONS'): self.skipTest('Network integration on GitHub Actions only')
        script=provision.download_psiphon_installer(self.env.parent)
        subprocess.run(['bash','-n',str(script)],check=True,timeout=10)
        self.assertNotIn(':latest',script.read_text())
        self.assertIn(provision.PSIPHON_IMAGE,script.read_text())
        self.assertIn('VERSION='+provision.PSIPHON_VERSION+'\n',script.read_text())
