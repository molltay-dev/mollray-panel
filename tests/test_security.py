import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import test_mvp
import vault


class StorageTests(unittest.TestCase):
    def test_isolation_tamper_and_missing_key(self):
        data=b'example password'
        first=vault.seal(data,'feeds.json')
        self.assertNotEqual(first,vault.seal(data,'feeds.json'))
        self.assertNotIn(data,first)
        self.assertEqual(vault.unseal(first,'feeds.json'),data)
        for bad,purpose in [(first,'routing-profiles.json'),(data,'feeds.json'),(first[:-6]+b'AAAAAA','feeds.json')]:
            with self.assertRaises(ValueError): vault.unseal(bad,purpose)
        with tempfile.TemporaryDirectory() as tmp,patch.object(vault,'KEYS',Path(tmp)):
            with self.assertRaises(ValueError): vault.seal(data,'feeds.json')
            self.assertEqual(list(Path(tmp).iterdir()),[])

    def test_migration_repeat_and_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            files=[(root/'feeds.json','feeds.json'),(root/'ca.key','openvpn-ca'),(root/'admin-password','admin-password')]
            for p,_ in files: p.write_bytes(b'["synthetic"]')
            with patch.object(vault,'files',return_value=files),patch.object(os,'fchown'):
                vault.migrate(root/'first')
                vault.migrate(root/'second')
                self.assertEqual((root/'second').read_bytes(),b'')
                for p,purpose in files:
                    self.assertNotIn(b'synthetic',p.read_bytes())
                    self.assertEqual(vault.unseal(p.read_bytes(),purpose),b'["synthetic"]')
                vault.rollback(root/'first')
                for p,_ in files: self.assertEqual(p.read_bytes(),b'["synthetic"]')

    def test_failed_migration_can_restore_earlier_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            a,b=root/'one',root/'bad.json'
            a.write_bytes(b'sensitive')
            b.write_bytes(b'{')
            with patch.object(vault,'files',return_value=[(a,'outline'),(b,'openvpn')]),patch.object(os,'fchown'):
                with self.assertRaises(ValueError): vault.migrate(root/'changes')
                vault.rollback(root/'changes')
                self.assertEqual(a.read_bytes(),b'sensitive')
                self.assertEqual(b.read_bytes(),b'{')

    def test_config_backup(self):
        agent=test_mvp.load('backend/agent.py','backup_test')
        with tempfile.TemporaryDirectory() as tmp,patch.object(agent,'BACKUPS',Path(tmp)/'backups'):
            src=Path(tmp)/'config'
            src.write_bytes(b'private-data')
            dest=Path(agent.make_backup(src,'xray'))
            self.assertEqual(dest.stat().st_mode&0o777,0o600)
            self.assertNotIn(b'private-data',dest.read_bytes())
            self.assertEqual(vault.unseal(dest.read_bytes(),'backup/'+dest.name),src.read_bytes())


class SessionTests(unittest.TestCase):
    setUp=test_mvp.WebTests.setUp
    tearDown=test_mvp.WebTests.tearDown
    call=test_mvp.WebTests.call
    login=test_mvp.WebTests.login

    def test_revoke_and_audit(self):
        other=self.login()
        cookie=self.login()
        url='/abc/xyz/api/security'
        headers={'Cookie':cookie,'Content-Type':'application/json'}
        self.assertEqual(self.call('GET',url)[0],401)
        code,_,body=self.call('GET',url,headers=headers)
        self.assertEqual(code,200)
        info=json.loads(body)
        self.assertEqual(len(info['sessions']),2)
        token=json.loads(self.call('GET','/abc/xyz/api/session',headers=headers)[2])['csrf']
        for secret in [cookie.split('=')[1],other.split('=')[1],token,'password']:
            self.assertNotIn(secret,body.decode())
        payload=json.dumps({'id':next(x['id'] for x in info['sessions'] if not x['current'])})
        self.assertEqual(self.call('POST',url+'/revoke',payload,headers)[0],403)
        headers['X-MollRay-CSRF']=token
        self.assertEqual(self.call('POST',url+'/revoke',payload,headers)[0],200)
        self.assertEqual(self.call('GET',url,headers={'Cookie':other})[0],401)
        self.assertEqual(self.call('GET',url,headers=headers)[0],200)
        other=self.login()
        self.assertEqual(self.call('POST',url+'/revoke','{"id":"others"}',headers)[0],200)
        self.assertEqual(self.call('GET',url,headers={'Cookie':other})[0],401)
        self.assertEqual(self.module.recent_events()[0]['event'],'revoke_others')
        self.assertNotIn(b'revoke_others',self.module.AUDIT.read_bytes())
        self.assertEqual(self.module.AUDIT.stat().st_mode&0o777,0o600)
        self.assertNotIn(cookie.split('=')[1],str(self.module.SESSIONS))
        with patch.object(self.module.time,'time',return_value=10**11):
            self.assertEqual(self.call('GET',url,headers=headers)[0],401)

    def test_secret_free_admin_log(self):
        cookie=self.login()
        headers={'Cookie':cookie,'Content-Type':'application/json'}
        headers['X-MollRay-CSRF']=json.loads(self.call('GET','/abc/xyz/api/session',headers=headers)[2])['csrf']
        with patch.object(self.module,'ask_agent',return_value={'ok':True}):
            self.call('POST','/abc/xyz/api/site/save','{"content":"private-payload"}',headers)
        entries=self.module.recent_events()
        self.assertNotIn('private-payload',str(entries))
        self.assertEqual(entries[0]['event'],'site_write')


class InstallTests(unittest.TestCase):
    def test_key_setup_preserves_existing_keys(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp,patch.object(vault,'KEYS',Path(tmp)/'keys'), \
                patch.object(vault,'files',return_value=[]),patch.object(vault.grp,'getgrnam',return_value=SimpleNamespace(gr_gid=123)), \
                patch.object(os,'chown'),patch.object(os,'fchown'):
            vault.setup()
            before=vault.key('audit')
            self.assertNotEqual(before,vault.key('outline'))
            self.assertEqual((vault.KEYS/'panel.key').stat().st_mode&0o777,0o640)
            self.assertEqual((vault.KEYS/'agent.key').stat().st_mode&0o777,0o600)
            vault.setup()
            self.assertEqual(before,vault.key('audit'))
            (vault.KEYS/'agent.key').unlink()
            with self.assertRaises(ValueError): vault.setup()

    @unittest.skipUnless(os.environ.get('GITHUB_ACTIONS'),'download pinned installers on CI')
    def test_pinned_bootstrap_scripts(self):
        import subprocess,re,hashlib
        text=(test_mvp.ROOT/'install.sh').read_text()
        scripts=re.findall(r'fetch_verified (https://raw\.githubusercontent\.com/\S+) (\w+\.sh) ([a-f0-9]{64})',text)
        self.assertEqual(len(scripts),2)
        with tempfile.TemporaryDirectory() as tmp:
            for url,name,digest in scripts:
                self.assertRegex(url,r'/[a-f0-9]{40}/')
                script=Path(tmp)/name
                subprocess.run(['curl','-fsSL','--retry','3',url,'-o',str(script)],check=True,timeout=60)
                self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(),digest)
                subprocess.run(['bash','-n',str(script)],check=True)
            edit=next(line for line in text.splitlines() if 'sed -i' in line and 'fetch_file' in line)
            subprocess.run(['bash','-ec',edit],env={'STAGE':tmp,'PATH':os.environ['PATH']},check=True)
            self.assertIn('fetch_file() { cp -- "$MOLLRAY_ARCHIVE" "$2"; }',(Path(tmp)/'telemt.sh').read_text())
            subprocess.run(['sh','-n',tmp+'/telemt.sh'],check=True)
