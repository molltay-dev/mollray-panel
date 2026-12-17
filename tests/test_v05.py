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
        subs.STATE.write_text(json.dumps([self.record]))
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
    def test_metrics_actual_linux_fields(self):
        sample=metrics.sample()
        self.assertGreater(sample['memory']['total'],0)
        self.assertGreater(sample['cores'],0)
        self.assertIn('network',sample)
        self.assertIn('cpuPercent',sample)
        self.assertGreater(sample['disk']['total'],0)
