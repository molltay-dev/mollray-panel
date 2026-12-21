"""v0.5 subscription, update, metric and deployment regression tests."""
import base64
import copy
import http.client
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit, parse_qs

import test_mvp as mvp
from test_mvp import load
import subscriptions as subs
import updater
import metrics
import deploy

DOMAIN='panel.example.com'
EXISTING='00000000-0000-4000-8000-000000000001'
KEY='A'*43
PUB='B'*43

def config():
    result={'inbounds':[],'outbounds':[{'protocol':'freedom','tag':'direct'}]}
    for tag,proto,port,network,security in [
        ('raw','vless',8443,'tcp','reality'),
        ('ws','vless',8444,'ws','tls'),
        ('trojan','trojan',8445,'grpc','tls'),
        ('vmess','vmess',8446,'tcp','none'),
    ]:
        stream={'network':network,'security':security}
        if security=='reality':
            stream['realitySettings']={'privateKey':KEY,'target':'example.com:443','serverNames':['example.com'],'shortIds':['abcd']}
        if security=='tls': stream['tlsSettings']={'serverName':DOMAIN,'alpn':['h2']}
        if network=='ws': stream['wsSettings']={'path':'/ws','headers':{'Host':DOMAIN}}
        if network=='grpc': stream['grpcSettings']={'serviceName':'test','multiMode':True}
        settings={'clients':[{'id':EXISTING}]} if proto!='trojan' else {'clients':[{'password':'existing-secret'}]}
        if proto=='vless': settings['decryption']='none'
        result['inbounds'].append({'tag':tag,'protocol':proto,'port':port,'settings':settings,'streamSettings':stream})
    return result

def create_record(cfg,tags=None,path=''):
    return subs.mutate(cfg,[],{'operation':'create','name':'Тест','path':path,'tags':tags or ['raw','ws','trojan','vmess']},DOMAIN,'/secret/admin/')

class SubscriptionTests(unittest.TestCase):
    def test_create_projects_only_owned_clients_and_correct_flow(self):
        cfg=config()
        records=create_record(cfg)
        record=records[0]
        self.assertRegex(record['path'],r'^/v2/api/[A-Za-z0-9]{15}$')
        self.assertNotEqual(record['uuid'],EXISTING)
        self.assertEqual(cfg['inbounds'][0]['settings']['clients'][1]['flow'],'xtls-rprx-vision')
        self.assertEqual(cfg['inbounds'][1]['settings']['clients'][1]['flow'],'')
        self.assertEqual(cfg['inbounds'][2]['settings']['clients'][1]['password'],record['password'])
        projected=subs.project(cfg,records,DOMAIN,lambda private:PUB)
        lines=base64.b64decode(projected[0]['feed']).decode().splitlines()
        self.assertEqual(len(lines),4)
        self.assertNotIn(KEY,'\n'.join(lines))
        self.assertNotIn(EXISTING,'\n'.join(lines))
        self.assertNotIn('existing-secret','\n'.join(lines))
        raw=parse_qs(urlsplit(lines[0]).query)
        self.assertEqual(raw['pbk'],[PUB])
        self.assertEqual(raw['flow'],['xtls-rprx-vision'])
        self.assertNotIn('flow',parse_qs(urlsplit(lines[1]).query))
        self.assertEqual(parse_qs(urlsplit(lines[2]).query)['mode'],['multi'])
        self.assertTrue(lines[3].startswith('vmess://'))
        self.assertEqual(projected[0]['count'],4)
    def test_edit_preserves_uuid_removes_old_client_and_changes_path(self):
        cfg=config()
        records=create_record(cfg)
        old=records[0]
        updated=subs.mutate(cfg,records,{'operation':'edit','id':old['id'],'name':'Новое',
                            'path':'/custom/feed/abcdefghijklmno','tags':['ws'],'enabled':True},DOMAIN,'/secret/admin/')
        self.assertEqual(updated[0]['uuid'],old['uuid'])
        self.assertEqual(updated[0]['path'],'/custom/feed/abcdefghijklmno')
        self.assertEqual(len(cfg['inbounds'][0]['settings']['clients']),1)
        self.assertEqual(len(cfg['inbounds'][1]['settings']['clients']),2)
        self.assertEqual(len(cfg['inbounds'][2]['settings']['clients']),1)
        self.assertEqual(cfg['inbounds'][0]['settings']['clients'][0]['id'],EXISTING)
    def test_disable_and_delete_revoke_credentials(self):
        cfg=config()
        records=create_record(cfg)
        old=records[0]
        disabled=subs.mutate(cfg,records,{'operation':'edit','id':old['id'],'name':'Test','tags':old['tags'],'enabled':False},DOMAIN,'')
        self.assertEqual(subs.project(cfg,disabled,DOMAIN,lambda private:PUB)[0]['feed'],'')
        self.assertTrue(all(len(i['settings']['clients'])==1 for i in cfg['inbounds']))
        self.assertEqual(subs.mutate(cfg,disabled,{'operation':'delete','id':old['id']},DOMAIN,''),[])
    def test_missing_inbound_not_recreated_and_no_stale_link(self):
        cfg=config()
        records=create_record(cfg,['raw','ws'])
        cfg['inbounds'].pop(0)
        projected=subs.project(cfg,records,DOMAIN,lambda private:PUB)
        self.assertEqual(projected[0]['missing'],['raw'])
        self.assertEqual(projected[0]['count'],1)
        self.assertNotIn(b':8443',base64.b64decode(projected[0]['feed']))
    def test_duplicate_path_and_invalid_paths(self):
        cfg=config()
        records=create_record(cfg,['raw'])
        for path in ('/../abcdefghijklmno','/a%2fb/abcdefghijklmno','/short','/secret/admin/abcdefghijklmno','/a/abcdefghijklmno?x=1'):
            with self.subTest(path=path),self.assertRaises(subs.SubscriptionError):
                subs.validate_path(path,'/secret/admin/')
        with self.assertRaises(subs.SubscriptionError):
            subs.mutate(cfg,records,{'operation':'create','name':'duplicate','path':records[0]['path'],'tags':['ws']},DOMAIN,'')
    def test_public_plaintext_vless_trojan_not_eligible(self):
        cfg=config()
        for inbound in cfg['inbounds']:
            if inbound['protocol'] in ('vless','trojan'):
                inbound['streamSettings']['security']='none'
        self.assertEqual({i['tag'] for i in subs.inventory(cfg)},{'vmess'})
    def test_duplicate_tags_and_advanced_encryption_not_eligible(self):
        cfg=config()
        duplicate=copy.deepcopy(cfg['inbounds'][0]);cfg['inbounds'].append(duplicate)
        cfg['inbounds'][1]['settings']['decryption']='advanced'
        tags={i['tag'] for i in subs.inventory(cfg)}
        self.assertEqual(tags,{'trojan','vmess'})
        with self.assertRaises(subs.SubscriptionError):create_record(cfg,['raw'])
    def test_inventory_all_shows_unavailable_inbounds_with_reasons(self):
        cfg=config()
        cfg['inbounds'][0]['streamSettings']['security']='none'
        cfg['inbounds'].append({'tag':'socks','protocol':'socks','port':9000})
        rows=subs.admin_list(cfg,[],DOMAIN)['inbounds']
        self.assertEqual(len(rows),5)
        self.assertFalse(rows[0]['eligible'])
        self.assertIn('защиту',rows[0]['reason'])
        self.assertFalse(rows[-1]['eligible'])
        self.assertTrue(rows[1]['eligible'])
        self.assertEqual({i['tag'] for i in subs.inventory(cfg)},{'ws','trojan','vmess'})
    def test_subscription_can_select_more_than_30_inbounds(self):
        cfg=config()
        template=cfg['inbounds'][1]
        cfg['inbounds']=[dict(copy.deepcopy(template),tag='node-'+str(i),port=10000+i) for i in range(45)]
        records=create_record(cfg,[i['tag'] for i in cfg['inbounds']])
        result=subs.project(cfg,records,DOMAIN,lambda private:PUB)
        self.assertEqual(result[0]['count'],45)
        self.assertEqual(len(json.loads(subs.json_feed(result[0]))),45)
    def test_json_feed_has_only_client_config_and_no_server_secrets(self):
        cfg=config()
        record=subs.project(cfg,create_record(cfg),DOMAIN,lambda private:PUB)[0]
        body=subs.json_feed(record)
        profiles=json.loads(body)
        self.assertEqual(len(profiles),4)
        self.assertNotIn(KEY.encode(),body)
        self.assertNotIn(EXISTING.encode(),body)
        self.assertNotIn(b'existing-secret',body)
        self.assertNotIn(b'privateKey',body)
        self.assertEqual(profiles[0]['remarks'],'raw')
        self.assertEqual(profiles[0]['inbounds'][0]['listen'],'127.0.0.1')
        self.assertEqual(profiles[0]['outbounds'][0]['streamSettings']['realitySettings']['password'],PUB)
        self.assertEqual(profiles[0]['outbounds'][0]['settings']['vnext'][0]['users'][0]['flow'],'xtls-rprx-vision')
        self.assertEqual(profiles[1]['outbounds'][0]['streamSettings']['wsSettings']['path'],'/ws')
        self.assertTrue(profiles[2]['outbounds'][0]['streamSettings']['grpcSettings']['multiMode'])
        self.assertEqual(profiles[3]['outbounds'][0]['protocol'],'vmess')
    def test_vmess_xhttp_and_grpc_parameters_preserved(self):
        cfg=config()
        vm=cfg['inbounds'][-1]
        for transport,settings in [('xhttp',{'path':'/test','host':DOMAIN,'mode':'stream-up'}),('grpc',{'serviceName':'api','authority':DOMAIN,'multiMode':True})]:
            with self.subTest(transport=transport):
                node=copy.deepcopy(vm)
                node['streamSettings']={'network':transport,'security':'tls',transport+'Settings':settings}
                link=subs.build_link(node,{'id':EXISTING},DOMAIN,lambda private:PUB)
                result=subs.client_config_from_link(link)['outbounds'][0]['streamSettings']
                self.assertEqual(result[transport+'Settings'],settings)
    def test_limit_values_validate_and_expiry_removes_credentials(self):
        cfg=config()
        records=create_record(cfg,['raw'])
        r=records[0]
        updated=subs.mutate(cfg,records,{'operation':'edit','id':r['id'],'name':'Expired','tags':['raw'],'expires':'2000-01-01','trafficGb':12,'hwidLimit':2,'ipLimit':3},DOMAIN,'')
        self.assertEqual(subs.limit_reason(updated[0]),'Срок подписки истёк')
        self.assertEqual(len(cfg['inbounds'][0]['settings']['clients']),1)
        self.assertEqual(subs.project(cfg,updated,DOMAIN,lambda private:PUB)[0]['count'],0)
        for payload in ({'trafficGb':-1},{'hwidLimit':True},{'expires':'2025-02-29'},{'ipLimit':101}):
            with self.assertRaises(subs.SubscriptionError):subs.limits_for(payload)
    def test_hwid_enrollment_only_new_device_is_denied(self):
        record={'id':'a'*32,'hwidLimit':2}
        self.assertEqual(subs.authorize_device(record,'device1',True),(None,False))
        self.assertEqual(record['devices'],[])
        self.assertEqual(subs.authorize_device(record,'device1'),(None,True))
        self.assertEqual(subs.authorize_device(record,'device2'),(None,True))
        self.assertEqual(subs.authorize_device(record,'device3'),('Превышен лимит HWID',False))
        self.assertEqual(subs.authorize_device(record,'device1'),(None,False))
        self.assertNotIn('device1',str(record['devices']))
        self.assertEqual(subs.authorize_device(record,''),('Клиент не передал HWID',False))
    def test_counter_checkpoint_accumulates_across_generations_and_reset(self):
        record={'id':'a'*32,'trafficGb':1,'ipLimit':2}
        subs.update_counters(record,'first',100,200,1)
        subs.update_counters(record,'first',150,250,3)
        self.assertEqual((record['usageUp'],record['usageDown']),(150,250))
        self.assertEqual(subs.limit_reason(record),'Превышен лимит IP')
        subs.update_counters(record,'second',10,20,0)
        self.assertEqual((record['usageUp'],record['usageDown']),(160,270))
        self.assertEqual(subs.limit_reason(record),'Превышен лимит IP')
        record.update(usageUp=0,usageDown=0,ipPeakViolation=0)
        subs.update_counters(record,'second',11,21,1)
        self.assertEqual((record['usageUp'],record['usageDown']),(1,1))
        record.update(usageUp=1000000000)
        self.assertEqual(subs.limit_reason(record),'Лимит трафика исчерпан')
    def test_warning_feeds_no_real_credentials(self):
        reason='Лимит трафика исчерпан'
        line=base64.b64decode(subs.warning_feed(reason)).decode().strip()
        profile=json.loads(base64.b64decode(line.split('://',1)[1]))
        self.assertEqual(profile['add'],'0.0.0.0')
        self.assertEqual(profile['ps'],'🚨 '+reason)
        self.assertEqual(json.loads(subs.warning_feed(reason,True))[0]['outbounds'][0]['protocol'],'blackhole')
    def test_stats_configuration_does_not_replace_custom_api_or_policy(self):
        agent=load('backend/agent.py','mollray_v06_agent')
        cfg=config()
        records=create_record(cfg,['raw'])
        records[0]['trafficGb']=1
        cfg['policy']={'levels':{'0':{'connIdle':20}}}
        agent.configure_subscription_stats(cfg,records)
        self.assertEqual(cfg['api']['listen'],agent.STATS_SOCKET)
        self.assertEqual(cfg['api']['services'],['StatsService'])
        self.assertEqual(cfg['policy']['levels']['0']['connIdle'],20)
        self.assertTrue(cfg['policy']['levels']['0']['statsUserOnline'])
        cfg['api']={'tag':'existing','listen':'127.0.0.1:8080','services':['HandlerService']}
        with self.assertRaises(agent.ActionError):agent.configure_subscription_stats(cfg,records)
        self.assertEqual(cfg['api']['tag'],'existing')
    def test_stats_parser_keeps_traffic_and_counts_distinct_ips(self):
        agent=load('backend/agent.py','mollray_stats_parser')
        rid='a'*32
        records=[{'id':rid,'trafficGb':1,'ipLimit':1}]
        cfg={'api':{'listen':agent.STATS_SOCKET}}
        samples=[{'stat':[{'name':'user>>>sub-'+rid+'>>>traffic>>>uplink','value':'12'},{'name':'user>>>sub-'+rid+'>>>traffic>>>downlink','value':'34'}]},
                 {'users':[{'email':'sub-'+rid,'ips':[{'ip':'1.1.1.1'},{'ip':'1.1.1.1'},{'ip':'8.8.8.8'}]}]}]
        with patch.object(agent,'run',return_value={'message':'b'*32}),patch.object(agent,'stats_command',side_effect=samples):
            self.assertTrue(agent.sample_subscription_stats(cfg,records))
        self.assertEqual(records[0]['usageUp'],12)
        self.assertEqual(records[0]['usageDown'],34)
        self.assertEqual(records[0]['onlineIps'],2)
        self.assertEqual(subs.limit_reason(records[0]),'Превышен лимит IP')
    def test_client_profiles_assign_per_config_and_ordinary_subset(self):
        cfg=config()
        records=create_record(cfg)
        record=records[0]
        record.update(subs.route_assignment({'routeProfile':'ru','routeOverrides':{'ws':'ch'}},record,record['tags']))
        projected=subs.project(cfg,records,DOMAIN,lambda private:PUB)[0]
        profiles=json.loads(subs.json_feed(projected))
        by_tag={p['remarks']:p for p in profiles}
        self.assertIn('domain:ru',by_tag['raw']['routing']['rules'][0]['domain'])
        self.assertIn('domain:ch',by_tag['ws']['routing']['rules'][0]['domain'])
        self.assertEqual(by_tag['ws']['routing']['rules'][-1]['outboundTag'],'proxy')
        self.assertNotIn(KEY,json.dumps(profiles))
        with self.assertRaises(subs.SubscriptionError):subs.ordinary_routing(projected)
        selected=subs.select_feed_node(projected,'ws')
        self.assertEqual(len(json.loads(subs.json_feed(selected))),1)
        link=subs.ordinary_routing(selected,'incy')
        self.assertTrue(link.startswith('incy://routing/onadd/'))
        routing=json.loads(base64.b64decode(link[len('incy://routing/onadd/'):]))
        self.assertIn('domain:ch',routing['DirectSites'])
        with self.assertRaises(subs.SubscriptionError):subs.select_feed_node(projected,'missing')
    def test_personal_profile_redirect_and_delete_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(subs,'STATE',Path(tmp)/'feeds.json'),patch.object(subs.grp,'getgrnam',return_value=__import__('types').SimpleNamespace(gr_gid=123)),patch.object(subs.os,'chown'):
                response=subs.save_profile({'operation':'create','name':'Test','default':'Block','rules':[{'action':'Redirect','domains':['example.org'],'ips':[],'target':'example.net:443'}]},[])
                profile=response['profiles'][-1]
                client={'inbounds':[{}],'outbounds':[{'tag':'proxy','protocol':'vless'}]}
                subs.apply_client_profile(client,profile)
                self.assertEqual(client['outbounds'][-1]['settings']['redirect'],'example.net:443')
                self.assertEqual(client['routing']['rules'][-1]['outboundTag'],'block')
                with self.assertRaises(subs.SubscriptionError):subs.ordinary_routing({'routeProfile':profile['id']})
                with self.assertRaises(subs.SubscriptionError):subs.save_profile({'operation':'delete','id':profile['id']},[{'routeProfile':profile['id']}])
                subs.save_profile({'operation':'delete','id':profile['id']},[])
                self.assertNotIn(profile['id'],subs.profile_map())
    def test_atomic_publish_restricted_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            state=Path(tmp)/'data'/'feeds.json'
            from types import SimpleNamespace
            with patch.object(subs,'STATE',state),patch.object(subs.grp,'getgrnam',return_value=SimpleNamespace(gr_gid=123)),patch.object(subs.os,'chown'):
                subs.publish([{'path':'/v2/api/abcdefghijklmno','enabled':True,'feed':'YQ=='}])
                self.assertEqual(state.stat().st_mode & 0o777,0o640)
                self.assertEqual(state.parent.stat().st_mode & 0o777,0o750)
                self.assertEqual(subs.find_public('/v2/api/abcdefghijklmno')['feed'],'YQ==')
                self.assertIsNone(subs.find_public('/v2/api/wrong'))
    def test_agent_apply_rolls_back_if_feed_publish_fails(self):
        agent=load('backend/agent.py','mollray_v05_agent')
        with tempfile.TemporaryDirectory() as tmp:
            cfg=config();raw=json.dumps(cfg)
            file=Path(tmp)/'xray.json';file.write_text(raw)
            records=create_record(cfg,['raw'])
            with patch.object(agent,'XRAY_CONFIG',file),patch.object(agent,'BACKUPS',Path(tmp)/'backups'),patch.object(agent,'validate_xray',return_value={'ok':True}),patch.object(agent,'run',return_value={'ok':True,'message':'active','code':0}),patch.object(agent,'reality_keys',return_value={'publicKey':PUB}),patch.object(subs,'STATE',Path(tmp)/'feeds.json'),patch.object(subs,'site_settings',return_value=(DOMAIN,'')),patch.object(subs,'publish',side_effect=OSError('disk full')):
                with self.assertRaises(agent.ActionError):
                    agent.apply_xray(json.dumps(cfg),subscription_records=records)
                self.assertEqual(file.read_text(),raw)

class PublicWebTests(unittest.TestCase):
    call=mvp.WebTests.call
    login=mvp.WebTests.login
    tearDown=mvp.WebTests.tearDown
    def setUp(self):
        mvp.WebTests.setUp(self)
        self.module.SITE_DOMAIN=DOMAIN
        cfg=config()
        self.record=subs.project(cfg,create_record(cfg,['raw']),DOMAIN,lambda private:PUB)[0]
        subs.STATE.write_bytes(subs.vault.seal(json.dumps([self.record]).encode(),'feeds.json'))
    def test_public_feed_only_not_admin(self):
        headers={'X-MollRay-Public':'1'}
        code,head,body=self.call('GET',self.record['path'],headers=headers)
        self.assertEqual(code,200)
        self.assertEqual(body.decode(),self.record['feed'])
        self.assertEqual(head['Cache-Control'],'no-store')
        self.assertIn('profile-title',head)
        code,_,body=self.call('HEAD',self.record['path'],headers=headers)
        self.assertEqual((code,body),(200,b''))
        for method,path in [('GET','/abc/xyz/'),('GET','/abc/xyz/api/session'),('GET','/abc/xyz/api/xray'),('POST','/abc/xyz/api/service'),('GET','/v2/api/invalid')]:
            code,_,_=self.call(method,path,headers=headers)
            self.assertEqual(code,404)
        code,_,_=self.call('GET',self.record['path'])
        self.assertEqual(code,404)
    def test_json_public_feed_and_head_and_existing_base64(self):
        headers={'X-MollRay-Public':'1'}
        path=self.record['path']+'?format=json'
        code,response,body=self.call('GET',path,headers=headers)
        self.assertEqual(code,200)
        self.assertTrue(response['Content-Type'].startswith('application/json'))
        self.assertEqual(response['Cache-Control'],'no-store')
        self.assertEqual(json.loads(body),json.loads(subs.json_feed(self.record)))
        code,response,body=self.call('HEAD',path,headers=headers)
        self.assertEqual((code,body),(200,b''))
        self.assertTrue(response['Content-Type'].startswith('application/json'))
        code,_,body=self.call('GET',self.record['path'],headers=headers)
        self.assertEqual(body.decode(),self.record['feed'])
        code,_,_=self.call('GET',path)
        self.assertEqual(code,404)
        code,_,_=self.call('GET','/abc/xyz/api/xray?format=json',headers=headers)
        self.assertEqual(code,404)
    def test_incy_json_url_can_be_decrypted(self):
        from incy_link_encoder import decrypt_link
        result=self.module.encrypted_subscription({'id':self.record['id'],'provider':'incy','format':'json'})
        self.assertEqual(decrypt_link(result['link']).url,'https://'+DOMAIN+self.record['path']+'?format=json')
        with self.assertRaises(ValueError):
            self.module.encrypted_subscription({'id':self.record['id'],'provider':'incy','format':'invalid'})
    def test_expired_public_feed_returns_warning_and_usage(self):
        self.record.update(expires='2000-01-01',trafficGb=10,usageUp=42,usageDown=58,feed='')
        subs.STATE.write_bytes(subs.vault.seal(json.dumps([self.record]).encode(),'feeds.json'))
        headers={'X-MollRay-Public':'1'}
        code,response,body=self.call('GET',self.record['path'],headers=headers)
        self.assertEqual(code,200)
        self.assertIn('upload=42; download=58; total=10000000000',response['subscription-userinfo'])
        link=base64.b64decode(body).decode().strip()
        self.assertEqual(json.loads(base64.b64decode(link.split('://',1)[1]))['ps'],'🚨 Срок подписки истёк')
        code,response,body=self.call('GET',self.record['path']+'?format=json',headers=headers)
        self.assertEqual(code,200)
        self.assertEqual(json.loads(body)[0]['outbounds'][0]['protocol'],'blackhole')
    def test_hwid_denied_feed_only_returns_warning(self):
        self.record.update(hwidLimit=1)
        subs.STATE.write_bytes(subs.vault.seal(json.dumps([self.record]).encode(),'feeds.json'))
        with patch.object(self.module,'ask_agent',return_value={'ok':True,'reason':'Превышен лимит HWID'}) as agent:
            code,response,body=self.call('GET',self.record['path'],headers={'X-MollRay-Public':'1','X-HWID':'device2'})
        self.assertEqual(code,200)
        self.assertEqual(response['x-hwid-max-devices-reached'],'true')
        self.assertNotEqual(body.decode(),self.record['feed'])
        agent.assert_called_once_with({'action':'subscription_access','path':self.record['path'],'hwid':'device2','head':False})
    def test_local_happ4_uses_official_4096_bit_key_without_network(self):
        with patch.object(self.module.urllib.request,'build_opener') as opener:
            result=self.module.encrypted_subscription({'id':self.record['id'],'provider':'happ4'})
            opener.assert_not_called()
        self.assertTrue(result['link'].startswith('happ://crypt4/'))
        self.assertEqual(len(base64.b64decode(result['link'].split('crypt4/',1)[1])),512)
    def test_public_route_header_and_per_node_export(self):
        self.record.update(routeProfile='ru',routeOverrides={'raw':'ch'})
        subs.STATE.write_bytes(subs.vault.seal(json.dumps([self.record]).encode(),'feeds.json'))
        headers={'X-MollRay-Public':'1','User-Agent':'INCY'}
        code,response,body=self.call('GET',self.record['path']+'?node=raw',headers=headers)
        self.assertEqual(code,200)
        self.assertTrue(response['routing'].startswith('incy://routing/onadd/'))
        profile=json.loads(base64.b64decode(response['routing'][len('incy://routing/onadd/'):]))
        self.assertIn('domain:ch',profile['DirectSites'])
        code,response,body=self.call('GET',self.record['path']+'?format=json',headers=headers)
        self.assertEqual(code,200)
        self.assertIn('domain:ch',json.loads(body)[0]['routing']['rules'][0]['domain'])
        self.assertEqual(self.call('GET',self.record['path']+'?node=missing',headers=headers)[0],404)
        from incy_link_encoder import decrypt_link
        result=self.module.encrypted_subscription({'id':self.record['id'],'provider':'incy','node':'raw'})
        self.assertEqual(decrypt_link(result['link']).url,'https://'+DOMAIN+self.record['path']+'?node=raw')
    def test_incy_real_official_encoder(self):
        from incy_link_encoder import decrypt_link
        result=self.module.encrypted_subscription({'id':self.record['id'],'provider':'incy'})
        self.assertTrue(result['link'].startswith('incy://crypt1/'))
        decoded=decrypt_link(result['link'])
        self.assertEqual(decoded.url,'https://'+DOMAIN+self.record['path'])
    def test_happ_explicit_consent_and_official_response(self):
        from unittest.mock import MagicMock
        with patch.object(self.module.urllib.request,'build_opener') as opener:
            with self.assertRaises(ValueError):
                self.module.encrypted_subscription({'id':self.record['id'],'provider':'happ'})
            opener.assert_not_called()
            response=MagicMock()
            response.__enter__.return_value.read.return_value=b'{"encrypted_link":"happ://crypt5/example"}'
            opener.return_value.open.return_value=response
            result=self.module.encrypted_subscription({'id':self.record['id'],'provider':'happ','consent':True})
            self.assertEqual(result['link'],'happ://crypt5/example')
            request=opener.return_value.open.call_args.args[0]
            self.assertEqual(request.full_url,'https://crypto.happ.su/api-v2.php')
            self.assertEqual(json.loads(request.data),{'url':'https://'+DOMAIN+self.record['path']})
    def test_public_marker_cannot_forward_admin_even_with_cookie(self):
        cookie=self.login()
        code,_,_=self.call('GET','/abc/xyz/api/subscriptions',headers={'Cookie':cookie,'X-MollRay-Public':'1'})
        self.assertEqual(code,404)
    def test_update_start_requires_csrf_and_forwards_sha_only(self):
        body=json.dumps({'sha':'a'*40,'url':'https://evil.example','command':'id'})
        code,_,_=self.call('POST','/abc/xyz/api/update/start',body,{'Content-Type':'application/json'})
        self.assertEqual(code,401)
        cookie=self.login()
        headers={'Cookie':cookie,'Content-Type':'application/json'}
        code,_,_=self.call('POST','/abc/xyz/api/update/start',body,headers)
        self.assertEqual(code,403)
        _,_,data=self.call('GET','/abc/xyz/api/session',headers={'Cookie':cookie})
        headers['X-MollRay-CSRF']=json.loads(data)['csrf']
        with patch.object(self.module,'ask_agent',return_value={'ok':True}) as agent:
            code,_,_=self.call('POST','/abc/xyz/api/update/start',body,headers)
            self.assertEqual(code,200)
            agent.assert_called_once_with({'action':'update_start','sha':'a'*40})

class DeploymentTests(unittest.TestCase):
    def test_nginx_migration_idempotent_and_preserves_admin(self):
        old='server {\n    listen 443 ssl;\n    root /var/www/mollray;\n    index index.html;\n    location / { try_files $uri $uri/ =404; }\n}\nserver {\n    listen 52791 ssl;\n    location / { return 404; }\n}\n'
        migrated=deploy.migrate_text(old,54157)
        self.assertIn('proxy_set_header X-MollRay-Public 1;',migrated)
        self.assertIn('proxy_pass http://127.0.0.1:54157;',migrated)
        self.assertIn('location / { return 404; }',migrated)
        self.assertEqual(deploy.migrate_text(migrated,54157),migrated)
        with self.assertRaises(ValueError):deploy.migrate_text('custom config',54157)
    def test_update_gate_requires_exact_main_ci_and_sha(self):
        sha='a'*40
        latest={'sha':sha,'commit':{'message':'test'}}
        successful={'workflow_runs':[{'head_sha':sha,'head_branch':'main','status':'completed','conclusion':'success'}]}
        with patch.object(updater,'installed_commit',return_value='b'*40),patch.object(updater,'github_json',side_effect=[latest,successful]):
            check=updater.check()
            self.assertTrue(check['installable'])
        with patch.object(updater,'installed_commit',return_value='b'*40),patch.object(updater,'github_json',side_effect=[latest,{'workflow_runs':[]}]):
            self.assertFalse(updater.check()['installable'])
        with self.assertRaises(updater.UpdateError):updater.start('main')
        with patch.object(updater,'running',return_value=False),patch.object(updater,'check',return_value={'latest':sha,'installable':True}),patch.object(updater,'write_state'),patch.object(updater.subprocess,'run') as command:
            with self.assertRaises(updater.UpdateError):updater.start('b'*40)
            command.assert_not_called()
            updater.start(sha)
            argv=command.call_args.args[0]
            self.assertEqual(argv[-3:],['/usr/bin/python3','/opt/mollray/updater.py',sha])
            self.assertIn('--no-block',argv)
    def test_update_shell_restores_system_path_for_old_worker(self):
        import subprocess
        import os
        import shutil
        script=(Path(__file__).resolve().parents[1]/'update.sh').read_text()
        # Run the actual shell initialization, but never touch the installed VPS.
        startup,marker,_=script.partition('umask 077')
        self.assertTrue(marker)
        env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8'}
        result=subprocess.run(['/bin/bash','-c',startup+'\nprintf "%s" "$PATH"'],env=env,check=True,capture_output=True,text=True)
        path=result.stdout
        self.assertIn('/usr/sbin',path.split(':'))
        self.assertIn('/sbin',path.split(':'))
        self.assertTrue(all(os.path.isabs(p) for p in path.split(':')))
        if Path('/usr/sbin/nginx').is_file():
            self.assertEqual(shutil.which('nginx',path=path),'/usr/sbin/nginx')
    def test_update_worker_supplies_admin_path_and_reports_exit_code(self):
        import subprocess
        sha='a'*40
        def command(argv,**kwargs):
            if argv[0]=='git':
                return subprocess.CompletedProcess(argv,0,stdout=sha if 'rev-parse' in argv else '',stderr='')
            self.assertEqual(argv,['/bin/bash','update.sh'])
            self.assertIn('/usr/sbin',kwargs['env']['PATH'].split(':'))
            self.assertEqual(kwargs['env']['MOLLRAY_UPDATE_COMMIT'],sha)
            return subprocess.CompletedProcess(argv,127)
        with patch.object(updater,'check',return_value={'latest':sha,'installable':True}),patch.object(updater,'write_state') as state,patch.object(updater.subprocess,'run',side_effect=command):
            with self.assertRaisesRegex(updater.UpdateError,'127'):
                updater.worker(sha)
            self.assertEqual(state.call_args.args[0]['state'],'failed')
            self.assertIn('127',state.call_args.args[0]['message'])
    def test_existing_web_and_psiphon_detection_never_executes_env(self):
        agent=load('backend/agent.py','mollray_integrations_test')
        with tempfile.TemporaryDirectory() as tmp:
            telemt=Path(tmp)/'telemt.toml'
            psiphon=Path(tmp)/'psiphon'
            telemt.write_text('[access.users]\nalice = "0123456789abcdef0123456789abcdef"\n[[server.listeners]]\nip = "127.0.0.1"\nport = 18080\ntransport = "web"\n[web]\nenabled = true\n[[web.vhosts]]\nhost = "proxy.example.com"\nbase_path = "telegram/web"\n[[web.vhosts.profiles]]\nuser = "alice"\nsecret_mode = "dd"\n')
            psiphon.write_text('BIND=127.0.0.1\nSOCKS_PORT=1080\nVERSION=1.5\nEGRESS_REGION=DE\nUNTRUSTED=$(touch /tmp/mollray-test-bad)\n')
            with patch.object(agent,'TELEMT_CONFIG',telemt),patch.object(agent,'PSIPHON_ENV',psiphon),patch.object(agent.provision,'managed_web_status',return_value=None),patch.object(agent.provision,'job_status',return_value={}),patch.object(agent,'run',return_value={'message':'active'}) as command:
                data=agent.integration_status()
                command.assert_called_once_with('systemctl','is-active','vps-psiphon',timeout=5)
                self.assertEqual(data['psiphon']['outbound']['settings']['servers'][0],{'address':'127.0.0.1','port':1080})
                link=data['telemtWeb']['vhosts'][0]['links'][0]['url']
                q=parse_qs(urlsplit(link).query)
                self.assertEqual(q['server'],['proxy.example.com/telegram/web'])
                token=q['secret'][0]
                self.assertEqual(base64.urlsafe_b64decode(token+'='*(-len(token)%4)),b'\x70\xdd'+bytes.fromhex('0123456789abcdef0123456789abcdef'))
                psiphon.write_text('BIND=0.0.0.0\nSOCKS_PORT=1080\n')
                self.assertIsNone(agent.integration_status()['psiphon']['outbound'])
    def test_expiry_monitor_does_not_start_stopped_xray(self):
        agent=load('backend/agent.py','mollray_stopped_test')
        with tempfile.TemporaryDirectory() as tmp:
            file=Path(tmp)/'xray.json'
            cfg=config()
            records=create_record(cfg,['raw'])
            records[0]['expires']='2000-01-01'
            file.write_text(json.dumps(cfg))
            with patch.object(agent,'XRAY_CONFIG',file),patch.object(agent,'BACKUPS',Path(tmp)/'backups'),patch.object(subs,'STATE',Path(tmp)/'feeds.json'),patch.object(subs,'load',return_value=records),patch.object(subs,'site_settings',return_value=(DOMAIN,'')),patch.object(subs,'publish'),patch.object(agent,'validate_xray',return_value={'ok':True}),patch.object(agent,'run',return_value={'ok':False,'message':'inactive','code':3}) as command:
                agent.enforce_subscription_limits()
                self.assertEqual(len(json.loads(file.read_text())['inbounds'][0]['settings']['clients']),1)
                self.assertFalse(any(c.args[:2]==('systemctl','restart') for c in command.call_args_list))
                self.assertFalse(any(c.args[:2]==('systemctl','enable') for c in command.call_args_list))
    def test_metrics_actual_linux_fields(self):
        sample=metrics.sample()
        self.assertGreater(sample['memory']['total'],0)
        self.assertGreater(sample['cores'],0)
        self.assertIn('network',sample)
        self.assertIn('cpuPercent',sample)
        self.assertGreater(sample['disk']['total'],0)
