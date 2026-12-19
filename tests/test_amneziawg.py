"""AmneziaWG 1.0–3.1 safety, compatibility and server/client parity tests."""
import base64
import configparser
import json
import os
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from test_mvp import load  # sets the test runner's backend import path

import amneziawg
import native_vpn as native
import protocols


class ProfilesTest(unittest.TestCase):
    def test_preset_matrix_and_server_client_parity(self):
        for version in amneziawg.VERSIONS:
            with self.subTest(version=version):
                profile=amneziawg.presets(version)
                state={'port':51821,'private':protocols.keypair()[0],'clients':[],'profile':profile}
                server=native.awg_render(state)
                self.assertIn('[Interface]',server)
                self.assertIn('ListenPort = 51821',server)
                with patch.object(native,'awg_apply') as apply:
                    exported=native.awg_add(state,'alice','vpn.example.org',True)
                    apply.assert_called_once()
                client=exported['content']
                self.assertTrue(exported['once'])
                self.assertEqual(exported['filename'],'alice.conf')
                self.assertIn('Endpoint = vpn.example.org:51821',client)
                self.assertIn('AllowedIPs = 10.79.0.0/24',client)
                self.assertNotIn(state['private'],client)
                self.assertNotIn('PrivateKey',json.dumps(state['clients']))
                prefix=amneziawg.render_params(state)
                self.assertIn(prefix,server)
                self.assertIn(prefix,client)
                parser=configparser.ConfigParser();parser.read_string(client)
                self.assertEqual(protocols.public_key(parser['Interface']['PrivateKey']),state['clients'][0]['public'])
                self.assertIn(version,amneziawg.VERSIONS)
                self.assertEqual(set(profile['params'])-set(amneziawg.FIELDS[version]),set())
                if version in ('3.0','3.1'):
                    self.assertIn('HeaderProtectionKey',server)
                    self.assertIn('S3 = 16',server)
                else:
                    self.assertNotIn('HeaderProtectionKey',server)
                self.assertNotIn(profile['params'].get('HeaderProtectionKey','unused-value'),json.dumps(amneziawg.export_profile(state)))

    def test_dynamic_ranges_and_cps_formats(self):
        base=amneziawg.presets('2.0')['params']
        base.update(H1='1000-1100',H2='1200-1300',H3='1400-1500',H4='1600-1700',
                    I1='<b 0xaabbcc><t><r 20><rc 7><rd 9>',I2='<r 30>')
        normalized=amneziawg.normalize('2.0',base)
        self.assertEqual(normalized['I1'],base['I1'])
        self.assertEqual(normalized['H1'],'1000-1100')
        for field,value in [
            ('I1','<r 1001>'),('I1','<r 1>PostUp = rm -rf /'),
            ('I1','<b 0xabc>'),('I1','<r -1>'),('Jc','-1'),
            ('S1','65536'),('H1','4294967296'),('H1','1000-1300'),
            ('Jmin','5000'),('Jmax','0')
        ]:
            with self.subTest(field=field,value=value),self.assertRaises(ValueError):
                amneziawg.normalize('2.0',dict(base,**{field:value}))
        with self.assertRaises(ValueError):
            amneziawg.normalize('1.0',dict(amneziawg.presets('1.0')['params'],I1='<r 10>'))
        with self.assertRaises(ValueError):
            amneziawg.normalize('1.5',dict(amneziawg.presets('1.5')['params'],H1='10-20'))
        with self.assertRaises(ValueError):
            amneziawg.normalize('3.0',dict(amneziawg.presets('3.0')['params'],RandomTrailers='on'))

    def test_31_header_protection_constraints_and_cookie_switch(self):
        base=amneziawg.presets('3.1')['params']
        self.assertEqual(base['H1'],'1')
        self.assertEqual(len(base64.b64decode(base['HeaderProtectionKey'])),32)
        self.assertEqual(base['DisableCookies'],'off')
        self.assertEqual(base['RandomTrailers'],'off')
        changed=amneziawg.normalize('3.1',dict(base,RandomTrailers='on',DisableCookies='on'))
        self.assertEqual(changed['RandomTrailers'],'on')
        with self.assertRaises(ValueError):
            amneziawg.normalize('3.1',dict(base,S3='11'))
        with self.assertRaises(ValueError):
            amneziawg.normalize('3.1',dict(base,H2='400'))
        with self.assertRaises(ValueError):
            amneziawg.normalize('3.1',dict(base,RandomTrailers='on',S4='32'))
        with self.assertRaises(ValueError):
            amneziawg.normalize('3.1',dict(base,HeaderProtectionKey='bad!!'))
        with self.assertRaises(ValueError):
            amneziawg.normalize('3.1',dict(base,ContentPaddingAddition='100-65536'))
        with self.assertRaises(ValueError):
            amneziawg.normalize('3.1',dict(base,RandomTrailers='maybe'))
        self.assertNotEqual(amneziawg.presets('3.1')['params']['HeaderProtectionKey'],base['HeaderProtectionKey'])

    def test_version_gate(self):
        for version in ('1.0','1.5','2.0','3.0','3.1'):
            self.assertTrue(amneziawg.compatibility(version,'amneziawg-tools v3.1.20260812'))
        for version,tool in [('2.0','amneziawg-tools v1.0.20250704'),('3.0','amneziawg-tools v1.0.20250901'),
                             ('3.1','amneziawg-tools v3.0.20260805'),('3.1','wireguard-tools v1.0')]:
            with self.subTest(version=version,tool=tool),self.assertRaises(ValueError):
                amneziawg.compatibility(version,tool)
        self.assertTrue(amneziawg.compatibility('2.0','amneziawg-tools v1.0.20250901'))


class NativeIntegrationTest(unittest.TestCase):
    def make_state(self):
        return {'port':51821,'private':protocols.keypair()[0],'clients':[], 'profile':amneziawg.presets('3.1')}

    def test_profile_change_must_reissue_peers(self):
        state=self.make_state()
        state['clients']=[{'name':'alice','public':protocols.keypair()[1],'psk':protocols.b64(b'a'*32),'address':'10.79.0.2/32'}]
        with patch.object(native,'awg_apply') as apply:
            with self.assertRaisesRegex(ValueError,'отзовите всех клиентов'):
                native.awg_profile_apply(state,None,'2.0')
            apply.assert_not_called()
        empty=dict(state,clients=[])
        with patch.object(native,'awg_apply') as apply:
            native.awg_profile_apply(empty,None,'2.0')
            changed=apply.call_args.args[0]
            self.assertEqual(changed['profile']['version'],'2.0')
            self.assertNotIn('HeaderProtectionKey',changed['profile']['params'])
        with patch.object(native,'awg_apply') as apply:
            update=dict(state['profile']['params'],S1='30',S2='30',S3='30',S4='30')
            update.pop('HeaderProtectionKey')
            native.awg_profile_apply(empty,update,'3.1')
            self.assertEqual(apply.call_args.args[0]['profile']['params']['HeaderProtectionKey'],
                             empty['profile']['params']['HeaderProtectionKey'])
        with patch.object(native,'awg_apply') as apply:
            old=dict(empty);old.pop('profile')
            native.awg_profile_apply(old,None,'1.0')
            self.assertEqual(apply.call_args.args[0]['profile']['version'],'1.0')

    def test_old_profile_preserves_legacy_files(self):
        private=protocols.keypair()[0]
        state={'private':private,'port':51821,'clients':[]}
        text=native.awg_render(state)
        self.assertNotIn('Jc =',text)
        self.assertNotIn('HeaderProtectionKey',text)
        self.assertIsNone(amneziawg.export_profile(state))

    def test_server_read_never_exposes_secrets(self):
        state=self.make_state()
        with patch.object(native,'read_state',side_effect=lambda kind:state if kind=='amneziawg' else None), \
             patch.object(native,'system_active',return_value=False), \
             patch.object(native,'package_installed',return_value=False), \
             patch.object(native,'install_state',return_value={}):
            result=native.status()
        data=next(x for x in result if x['kind']=='amneziawg')
        self.assertEqual(data['profile']['version'],'3.1')
        self.assertEqual(data['profile']['params']['HeaderProtectionKey'],'(скрыт)')
        self.assertNotIn(state['private'],json.dumps(result))
        self.assertNotIn(state['profile']['params']['HeaderProtectionKey'],json.dumps(result))

    def test_interface_runtime_handshake_stats_privacy(self):
        pub=protocols.keypair()[1]
        def run(*args,**kw):
            if args[-1]=='latest-handshakes': return (pub+'\t1500000000\n').encode()
            if args[-1]=='transfer': return (pub+'\t1024\t2048\n').encode()
            return b''
        with patch.object(native,'system_active',return_value=True),patch.object(native,'cmd',side_effect=run):
            data=native.awg_runtime()
        self.assertEqual(data[pub],{'lastHandshake':1500000000,'rxBytes':1024,'txBytes':2048})
        self.assertNotIn('private',json.dumps(data))

    def test_apply_rolls_back_server_file_if_core_probe_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            file=Path(tmp)/'mollray-awg.conf';file.write_text('old contents',encoding='utf-8')
            old=self.make_state();new=dict(old)
            old.pop('profile')
            file.write_text(native.awg_render(old))
            with patch.object(native,'AWG_CONFIG',file),\
                 patch.object(native,'package_installed',return_value=True),\
                 patch.object(native,'read_state',return_value=old),\
                 patch.object(native,'awg_tools_ready'),\
                 patch.object(native,'system_active',return_value=True),\
                 patch.object(native,'cmd',side_effect=lambda *a,**kw:b'') as command,\
                 patch.object(native,'write_state') as write,\
                 patch.object(native.subprocess,'run') as rollback:
                with self.assertRaisesRegex(ValueError,'не применил параметр'):
                    native.awg_apply(new)
                self.assertEqual(file.read_text(),native.awg_render(old))
                write.assert_not_called()
                self.assertTrue(any(c.args[:2]==('awg','showconf') for c in command.call_args_list))

class InstallerTests(unittest.TestCase):
    def test_failure_output_is_temporary_bounded_and_replaced_on_retry(self):
        error=subprocess.CalledProcessError(2,['make'],output=b'x'*20000,
            stderr=b'go: https://user:pass@proxy.example/mod?key=abc\nAuthorization: Bearer priv\ncompile failed')
        with tempfile.TemporaryDirectory() as tmp, patch.object(native,'ROOT',Path(tmp)), \
                patch.object(native,'AWG_INSTALL_LOG',Path(tmp)/'install.log'), \
                patch.object(native,'UPDATE_LOCK',Path(tmp)/'lock'), \
                patch.object(native,'build_amneziawg',side_effect=[error,None]), \
                patch('sys.stderr') as journal:
            self.assertFalse(native.install('amneziawg'))
            state=native.install_state('amneziawg')
            self.assertEqual(state['state'],'failed')
            self.assertIn('compile failed',state['log'])
            self.assertIn('compile failed',str(journal.write.call_args_list))
            self.assertLessEqual(len(state['log']),12001)
            for secret in ['user:pass','abc','priv']:
                self.assertNotIn(secret,state['log'])
            self.assertEqual(native.AWG_INSTALL_LOG.stat().st_mode & 0o777,0o600)
            self.assertNotIn('compile failed',(Path(tmp)/'amneziawg/install.json').read_text())
            self.assertTrue(native.install('amneziawg'))
            self.assertNotIn('compile failed',native.install_state('amneziawg')['log'])
            native.AWG_INSTALL_LOG.unlink()
            self.assertEqual(native.install_state('amneziawg')['state'],'success')

    def test_interruption_preserves_the_last_stage_only_for_awg(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(native,'ROOT',Path(tmp)), \
                patch.object(native,'AWG_INSTALL_LOG',Path(tmp)/'install.log'), \
                patch.object(native,'system_active',return_value=False):
            native.AWG_INSTALL_LOG.write_text('building')
            for kind in ['amneziawg','trusttunnel']:
                native.atomic(native.folder(kind)/'install.json',b'{"state":"running"}')
                status=native.install_state(kind)
                self.assertEqual(status['state'],'failed')
                self.assertEqual(status.get('log'),'building' if kind=='amneziawg' else None)
        error=subprocess.TimeoutExpired(['make'],5,stderr=b'module timeout')
        self.assertIn('module timeout',native.awg_diagnostics(error))

@unittest.skipUnless(os.environ.get('MOLLRAY_TEST_AWG'), 'Pinned amneziawg-tools unavailable')
class RealParserTests(unittest.TestCase):
    def test_official_go_engine_build_and_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            source=Path(tmp)/'amneziawg-go'
            try:
                native.clone_official('go',native.AWG_GO_TAG,native.AWG_GO_SHA,source)
                binary=native.build_awg_go(source)
            except subprocess.CalledProcessError as error:
                self.fail(native.awg_diagnostics(error))
            self.assertIn(native.AWG_GO_TAG,native.cmd(str(binary),'--version').decode())

    def test_official_awg_31_keys_match_cryptography_and_quick_strip(self):
        import subprocess
        awg=os.environ['MOLLRAY_TEST_AWG']
        quick=os.environ['MOLLRAY_TEST_AWG_QUICK']
        profile=amneziawg.presets('3.1')
        key=protocols.keypair()[0]
        expected=protocols.public_key(key)
        actual=subprocess.run([awg,'pubkey'],input=(key+'\n').encode(),check=True,capture_output=True,timeout=5).stdout.decode().strip()
        self.assertEqual(expected,actual)
        state={'private':key,'port':51821,'clients':[],'profile':profile}
        with tempfile.TemporaryDirectory() as tmp:
            file=Path(tmp)/'mollray-awg.conf'
            file.write_text(native.awg_render(state))
            result=subprocess.run([quick,'strip',str(file)],capture_output=True,timeout=10)
            self.assertEqual(result.returncode,0,result.stderr.decode())
            text=result.stdout.decode()
            for line in amneziawg.render_params(state).splitlines():
                self.assertIn(line,text)
            self.assertNotIn('Address =',text)

if __name__=='__main__': unittest.main()
