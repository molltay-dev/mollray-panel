"""Native service provisioning for OpenVPN and TrustTunnel.

No unreviewed installer, arbitrary shell command, or change to the host's
global routing/firewall is accepted. Dedicated instances use fixed paths.
"""
import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

import protocols
import provision
import amneziawg
import vault

ROOT=Path('/var/lib/mollray-vpn')
OPENVPN_CONFIG=Path('/etc/openvpn/server/mollray.conf')
OPENVPN_UNIT='openvpn-server@mollray.service'
TRUST_UNIT='mollray-trusttunnel.service'
TRUST_UNIT_FILE=Path('/etc/systemd/system/mollray-trusttunnel.service')
TRUST_BINARY=Path('/opt/mollray/trusttunnel_endpoint')
TRUST_RELEASE='v1.3.1'
TRUST_ASSETS={
    'x86_64': '29fd330eafab37eb8ab668dcbd57aa8f99b46e26b268e5dc9b416a483fadca97',
    'aarch64': 'b82795893d50ea1ffe92fe5712d14282a024e87ee968cca25afdc4cb0aae6238',
}
OPENVPN_PREFIX='10.78.0.0/24'
AWG_CONFIG=Path('/etc/amnezia/amneziawg/mollray-awg.conf')
AWG_UNIT='awg-quick@mollray-awg.service'
AWG_INSTANCE_UNIT=Path('/etc/systemd/system/awg-quick@mollray-awg.service')
AWG_TOOLS_TAG='v3.1.20260812'
AWG_TOOLS_SHA='ee0f0a9aa34ff0a0da4b3433b9512781cfe02843'
AWG_GO_TAG='v3.1.20260828'
AWG_GO_SHA='b5928efb6ca19f0153958460c3d141f04abc5c2e'
AWG_INSTALL_LOG=Path('/run/mollray-amneziawg-install.log')
UPDATE_LOCK=Path('/run/lock/mollray-update.lock')
OUTLINE_FILE='outline.json'
INSTALLABLE=('openvpn','trusttunnel','amneziawg')

def folder(kind):
    if kind not in INSTALLABLE: raise ValueError('Неизвестный движок.')
    path=ROOT/kind
    if ROOT.is_symlink() or path.is_symlink(): raise ValueError('Недопустимый каталог VPN.')
    return path

def atomic(path,data,mode=0o600):
    if path.is_symlink(): raise ValueError('Нельзя заменить символическую ссылку.')
    provision.atomic(path,data,mode)

def read_state(kind):
    path=folder(kind)/'state.json'
    if not path.exists(): return None
    state=json.loads(vault.unseal(path.read_bytes(),kind))
    if not isinstance(state,dict): raise ValueError('Повреждён реестр VPN.')
    return state

def write_state(kind,state):
    atomic(folder(kind)/'state.json',vault.seal(json.dumps(state,ensure_ascii=False).encode(),kind))

def package_installed(name):
    return shutil.which(name) is not None

def cmd(*args,timeout=20,stdin=None):
    """Fixed argv only; do not expose process output that may contain keys."""
    try:
        result=subprocess.run(args,input=stdin,capture_output=True,timeout=timeout,check=False)
    except (OSError,subprocess.TimeoutExpired) as error:
        raise ValueError(Path(args[0]).name+': команда недоступна или превышен таймаут.') from error
    if result.returncode:
        raise ValueError(Path(args[0]).name+': код '+str(result.returncode)+'. Проверьте журнал службы.')
    return result.stdout

def system_active(unit):
    return provision.active(unit)

def install_state(kind):
    path=folder(kind)/'install.json'
    try: result=json.loads(path.read_text())
    except (OSError,ValueError): return {}
    if result.get('state')=='running' and not system_active('mollray-vpn-install-'+kind+'.service'):
        result.update(state='failed',message='Задача прервана.')
    if kind=='amneziawg':
        try: result['log']=AWG_INSTALL_LOG.read_text(errors='replace')
        except OSError:
            if result.get('state')=='failed' and result.get('temporaryLog'):
                result['message']='Установка не удалась. Чтобы получить новый журнал, повторите установку.'
    return result

def start_install(kind):
    if kind not in INSTALLABLE: raise ValueError('Неизвестный движок.')
    unit='mollray-vpn-install-'+kind
    if system_active(unit+'.service'): return {'ok':True,'message':'Установка уже выполняется.'}
    cmd('systemd-run','--unit='+unit,'--collect','--no-block','--property=RuntimeMaxSec=900',
        '/usr/bin/python3','/opt/mollray/native_vpn.py','--install',kind,timeout=10)
    return {'ok':True,'message':'Установка запущена.'}

def awg_diagnostics(error):
    """Only for installer subprocesses. Never capture VPN configuration commands."""
    if not isinstance(error,(subprocess.CalledProcessError,subprocess.TimeoutExpired)):
        return ''
    parts=[]
    for data in (error.stdout,error.stderr):
        if not data: continue
        text=data.decode(errors='replace') if isinstance(data,bytes) else data
        text=re.sub(r'(?i)([a-z][\w+.-]*://)[^/\s]+@',r'\1***@',text)
        text=re.sub(r'(?i)(https?://[^\s?#]+)[?#]\S+',r'\1?***',text)
        text=re.sub(r'(?im)\b((?:proxy-)?authorization|password|token|secret|api[_-]?key)\s*[:=].*',r'\1=***',text)
        parts.append(text.strip()[-3500:])
    return '\n'.join(parts).strip()

def install(kind):
    import fcntl
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    os.chmod(ROOT,0o711 if read_state('openvpn') else 0o700)
    directory=folder(kind);directory.mkdir(mode=0o700,exist_ok=True)
    status=directory/'install.json'
    lines=[]
    def progress(message):
        if kind!='amneziawg': return
        lines.append(time.strftime('%H:%M:%S ')+message)
        atomic(AWG_INSTALL_LOG,('\n'.join(lines)[-12000:]+'\n').encode())
        print(message,file=sys.stderr,flush=True)
    progress('Установка AmneziaWG. Ожидание блокировки обновлений.')
    atomic(status,json.dumps({'state':'running','message':'Установка выполняется.'}).encode())
    try:
        with UPDATE_LOCK.open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            if kind=='trusttunnel':
                fetch_trust_binary()
            elif kind=='amneziawg':
                build_amneziawg(progress)
            else:
                package=binary='openvpn'
                if not package_installed(binary):
                    # Only signed packages already available in configured OS repositories.
                    env=dict(os.environ,DEBIAN_FRONTEND='noninteractive')
                    for args in [('apt-get','update'),('apt-get','install','-y','--no-install-recommends',package)]:
                        subprocess.run(args,env=env,check=True,timeout=350,stdin=subprocess.DEVNULL)
                if not package_installed(binary): raise ValueError('Пакет не установил нужный исполняемый файл.')
        result={'state':'success','message':'Движок установлен. Создайте экземпляр в панели.'}
    except (OSError,ValueError,subprocess.SubprocessError,tarfile.TarError) as error:
        if kind=='amneziawg':
            if isinstance(error,subprocess.CalledProcessError):
                message=f'{error.cmd[0]} завершился с кодом {error.returncode}.'
            elif isinstance(error,subprocess.TimeoutExpired):
                message=f'{error.cmd[0]}: превышен таймаут {error.timeout} с.'
            else: message=str(error)[:300]
            progress(message)
            detail=awg_diagnostics(error)
            if detail: progress(detail)
            result={'state':'failed','message':'Ошибка установки. См. журнал ниже.','temporaryLog':True}
        else:
            result={'state':'failed','message':str(error)[:200]+'; см. journalctl -u mollray-vpn-install-'+kind+'.service'}
    else: progress(result['message'])
    atomic(status,json.dumps(result,ensure_ascii=False).encode())
    return result['state']=='success'

def clone_official(name,tag,commit,destination):
    """Only build an exact reviewed upstream commit; never execute install.sh."""
    repository={'tools':'amneziawg-tools','go':'amneziawg-go'}[name]
    url='https://github.com/amnezia-vpn/'+repository+'.git'
    subprocess.run(['git','clone','--quiet','--depth','1','--branch',tag,'--single-branch',
                    url,str(destination)],check=True,capture_output=True,timeout=150)
    head=cmd('git','-C',str(destination),'rev-parse','HEAD',timeout=10).decode().strip()
    if head!=commit: raise ValueError('SHA исходного кода '+repository+' не совпадает.')

def build_awg_go(source):
    # Upstream make derives version.go from the verified tag before compiling.
    env=dict(os.environ,GOTOOLCHAIN='local',GOFLAGS='-trimpath -p=1',GOMAXPROCS='1')
    # A transient system service may have neither HOME nor a Go build cache.
    if not env.get('HOME'): env['HOME']=str(Path.home())
    subprocess.run(['make','generate-version-and-build'],cwd=source,env=env,
                   check=True,capture_output=True,timeout=450)
    binary=source/'amneziawg-go'
    version=cmd(str(binary),'--version',timeout=5).decode(errors='replace').splitlines()
    if not version or version[0]!='amneziawg-go '+AWG_GO_TAG:
        raise ValueError('Проверка версии amneziawg-go не прошла.')
    return binary

def build_amneziawg(progress):
    """Explicit installation action. Do not overwrite another provider's files."""
    needed=('awg','awg-quick','amneziawg-go')
    progress('Проверка установленных инструментов.')
    present=[shutil.which(x) for x in needed]
    if all(present):
        amneziawg.compatibility('3.1',cmd('awg','--version',timeout=5).decode(errors='replace'))
        version=cmd('amneziawg-go','--version',timeout=5).decode(errors='replace')
        if not re.search(r'3\.1(?:\.|\b)',version): raise ValueError('Установлен старый amneziawg-go; обновите вручную.')
        return
    if any(present):
        raise ValueError('Обнаружена неполная или старая установка AWG. Обновите все три бинарника вручную: awg, awg-quick, amneziawg-go.')
    env=dict(os.environ,DEBIAN_FRONTEND='noninteractive')
    for args in [('apt-get','update'),('apt-get','install','-y','--no-install-recommends','git','make','gcc','libc6-dev','golang-go','ca-certificates')]:
        progress(' '.join(args))
        subprocess.run(args,env=env,check=True,capture_output=True,stdin=subprocess.DEVNULL,timeout=350)
    go_version=cmd('go','version',timeout=5).decode(errors='replace')
    progress(go_version.strip())
    v=re.search(r'go([0-9]+)\.([0-9]+)',go_version)
    if not v or (int(v.group(1)),int(v.group(2)))<(1,25):
        raise ValueError('Для сборки AmneziaWG 3.1 нужен Go ≥1.25; обновите Go и повторите установку.')
    with tempfile.TemporaryDirectory() as tmp:
        base=Path(tmp);tools=base/'amneziawg-tools';go=base/'amneziawg-go'
        progress('Загрузка и проверка amneziawg-tools '+AWG_TOOLS_TAG)
        clone_official('tools',AWG_TOOLS_TAG,AWG_TOOLS_SHA,tools)
        progress('Загрузка и проверка amneziawg-go '+AWG_GO_TAG)
        clone_official('go',AWG_GO_TAG,AWG_GO_SHA,go)
        progress('Сборка awg (make).')
        subprocess.run(['make','-C',str(tools/'src'),'-j2','wg'],check=True,capture_output=True,timeout=180)
        progress('Сборка amneziawg-go (make → go build) и проверка версии.')
        engine=build_awg_go(go)
        progress('Установка в /usr/local/bin и проверка бинарников.')
        pending=[('awg',tools/'src'/'wg'),('awg-quick',tools/'src'/'wg-quick'/'linux.bash'),
                 ('amneziawg-go',engine)]
        for name,path in pending:
            if not path.is_file() or path.stat().st_size==0 or (Path('/usr/local/bin')/name).exists():
                raise ValueError('Невозможно безопасно установить '+name+'.')
        installed=[]
        try:
            for name,path in pending:
                destination=Path('/usr/local/bin')/name
                atomic(destination,path.read_bytes(),0o755)
                installed.append(destination)
            amneziawg.compatibility('3.1',cmd('/usr/local/bin/awg','--version',timeout=5).decode(errors='replace'))
            version=cmd('/usr/local/bin/amneziawg-go','--version',timeout=5).decode(errors='replace')
            if not re.search(r'3\.1(?:\.|\b)',version):
                raise ValueError('Проверка версии amneziawg-go не прошла.')
        except Exception:
            for path in installed: path.unlink(missing_ok=True)
            raise

def awg_ensure_unit():
    path=shutil.which('awg-quick')
    if not path: raise ValueError('Нет awg-quick.')
    if not path.startswith(('/usr/bin/','/usr/local/bin/')):
        raise ValueError('Непроверенный путь awg-quick.')
    unit=f"""[Unit]
Description=mollray AmneziaWG managed interface
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={path} up mollray-awg
ExecStop={path} down mollray-awg
TimeoutStartSec=40
TimeoutStopSec=30
[Install]
WantedBy=multi-user.target
"""
    if AWG_INSTANCE_UNIT.exists():
        if AWG_INSTANCE_UNIT.read_text()!=unit:
            raise ValueError('Служба AmneziaWG была изменена вручную, не перезаписываем.')
        return False
    atomic(AWG_INSTANCE_UNIT,unit.encode(),0o644)
    cmd('systemctl','daemon-reload',timeout=10)
    return True

def fetch_trust_binary():
    arch=platform.machine()
    if arch not in TRUST_ASSETS: raise ValueError('Архитектура TrustTunnel не поддерживается.')
    if TRUST_BINARY.exists():
        version=cmd(str(TRUST_BINARY),'--version').decode(errors='replace')
        if TRUST_RELEASE.removeprefix('v') in version: return
        raise ValueError('Обнаружена другая версия TrustTunnel. Автоматически не перезаписываем.')
    asset='trusttunnel-'+TRUST_RELEASE+'-linux-'+arch+'.tar.gz'
    with tempfile.TemporaryDirectory() as tmp:
        archive=Path(tmp)/asset
        provision.download('https://github.com/TrustTunnel/TrustTunnel/releases/download/'+TRUST_RELEASE+'/'+asset,archive,100_000_000)
        if hashlib.sha256(archive.read_bytes()).hexdigest()!=TRUST_ASSETS[arch]:
            raise ValueError('SHA256 TrustTunnel не совпадает.')
        with tarfile.open(archive,'r:gz') as tar:
            rows=[m for m in tar.getmembers() if Path(m.name).name=='trusttunnel_endpoint' and m.isfile() and m.size<150_000_000]
            if len(rows)!=1: raise ValueError('В архиве отсутствует единственный endpoint.')
            atomic(TRUST_BINARY,tar.extractfile(rows[0]).read(),0o755)
    try: cmd(str(TRUST_BINARY),'--version')
    except ValueError:
        TRUST_BINARY.unlink(missing_ok=True)
        raise

def port_available(port,tcp=False,udp=True):
    sockets=[]
    try:
        for enabled,kind in [(tcp,socket.SOCK_STREAM),(udp,socket.SOCK_DGRAM)]:
            if enabled:
                sock=socket.socket(socket.AF_INET,kind);sockets.append(sock)
                sock.bind(('0.0.0.0',port))
    except OSError as error:
        raise ValueError('Порт уже занят или недоступен.') from error
    finally:
        for sock in sockets: sock.close()

def check_private_subnet(cidr):
    wanted=ipaddress.ip_network(cidr)
    routes=json.loads(cmd('ip','-j','-4','route','show','table','all'))
    for row in routes:
        dst=row.get('dst','default')
        if dst in ('default','0.0.0.0/0'): continue
        try: existing=ipaddress.ip_network(dst,strict=False)
        except ValueError: continue
        if wanted.overlaps(existing): raise ValueError('Подсеть VPN пересекается с существующей маршрутизацией: '+str(existing))

def secret_pem(key):
    return key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())

def cert_pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)

def issue_cert(name,issuer_cert=None,issuer_key=None,server=False):
    key=ec.generate_private_key(ec.SECP256R1())
    subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])
    now=datetime.now(timezone.utc)
    ca=issuer_cert is None
    cert=(x509.CertificateBuilder().subject_name(subject).issuer_name(subject if ca else issuer_cert.subject)
          .public_key(key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(days=3650 if ca else 365))
          .add_extension(x509.BasicConstraints(ca=ca,path_length=0 if ca else None),critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,data_encipherment=False,
                      key_agreement=False,key_cert_sign=ca,crl_sign=ca,encipher_only=False,decipher_only=False),critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),critical=False))
    if not ca:
        cert=cert.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False)
        cert=cert.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),critical=False)
    return key,cert.sign(key if ca else issuer_key,hashes.SHA256())

def load_ca(directory):
    return (x509.load_pem_x509_certificate((directory/'ca.pem').read_bytes()),
            serialization.load_pem_private_key(vault.unseal((directory/'ca.key').read_bytes(),'openvpn-ca'),password=None))

def crl_bytes(directory,revoked):
    ca,key=load_ca(directory)
    now=datetime.now(timezone.utc)
    crl=x509.CertificateRevocationListBuilder().issuer_name(ca.subject).last_update(now-timedelta(minutes=1)).next_update(now+timedelta(days=365))
    for serial in revoked:
        crl=crl.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(int(serial)).revocation_date(now).build())
    return crl.sign(key,hashes.SHA256()).public_bytes(serialization.Encoding.PEM)

def openvpn_config(directory,port):
    return f"""port {port}
proto udp4
dev mollray-ovpn
dev-type tun
topology subnet
server 10.78.0.0 255.255.255.0
ca {directory}/ca.pem
cert {directory}/server.pem
key {directory}/server.key
dh none
tls-crypt-v2 {directory}/tls-crypt-v2.key
tls-version-min 1.2
verify-client-cert require
remote-cert-tls client
data-ciphers AES-256-GCM:CHACHA20-POLY1305:AES-128-GCM
auth SHA256
allow-compression no
crl-verify {directory}/crl.pem
keepalive 10 60
user nobody
group nogroup
persist-key
persist-tun
explicit-exit-notify 1
verb 3
"""

def start_openvpn(port):
    if read_state('openvpn') or OPENVPN_CONFIG.exists(): raise ValueError('OpenVPN уже существует; чужой конфиг не перезаписывается.')
    if not package_installed('openvpn'): raise ValueError('Сначала установите OpenVPN.')
    if not Path('/dev/net/tun').is_char_device(): raise ValueError('На VPS недоступен TUN.')
    port_available(port)
    check_private_subnet(OPENVPN_PREFIX)
    directory=folder('openvpn')
    directory.mkdir(mode=0o700,parents=True,exist_ok=True)
    # CRL must be readable after privileges are dropped. Individual keys remain 0600.
    ROOT.chmod(0o711);directory.chmod(0o711)
    ca_key,ca=issue_cert('mollray OpenVPN CA')
    key,cert=issue_cert('mollray-openvpn',ca,ca_key,server=True)
    for name,value in [('ca.pem',cert_pem(ca)),('ca.key',vault.seal(secret_pem(ca_key),'openvpn-ca')),('server.pem',cert_pem(cert)),('server.key',secret_pem(key))]:
        atomic(directory/name,value)
    atomic(directory/'crl.pem',crl_bytes(directory,[]),0o644)
    cmd('openvpn','--genkey','tls-crypt-v2-server',str(directory/'tls-crypt-v2.key'))
    (directory/'tls-crypt-v2.key').chmod(0o600)
    atomic(OPENVPN_CONFIG,openvpn_config(directory,port).encode())
    try:
        cmd('systemctl','enable','--now',OPENVPN_UNIT)
        if not system_active(OPENVPN_UNIT): raise ValueError('OpenVPN не запущен.')
        write_state('openvpn',{'port':port,'clients':[],'revoked':[]})
    except Exception:
        subprocess.run(['systemctl','disable','--now',OPENVPN_UNIT],check=False,timeout=20,capture_output=True)
        OPENVPN_CONFIG.unlink(missing_ok=True)
        raise

def openvpn_add(state,name,host):
    directory=folder('openvpn')
    if len(state['clients'])>=100 or any(c['name']==name for c in state['clients']): raise ValueError('Имя занято или достигнут лимит.')
    ca,ca_key=load_ca(directory)
    key,cert=issue_cert('client-'+secrets.token_hex(12),ca,ca_key)
    with tempfile.TemporaryDirectory() as tmp:
        tls=Path(tmp)/'tls.key'
        cmd('openvpn','--tls-crypt-v2',str(directory/'tls-crypt-v2.key'),'--genkey','tls-crypt-v2-client',str(tls))
        tls_key=tls.read_text()
    content=f"""client
dev tun
proto udp4
remote {host} {state['port']}
nobind
persist-key
persist-tun
remote-cert-tls server
verify-x509-name mollray-openvpn name
tls-version-min 1.2
data-ciphers AES-256-GCM:CHACHA20-POLY1305:AES-128-GCM
auth SHA256
allow-compression no
verb 3
<ca>
{cert_pem(ca).decode().strip()}
</ca>
<cert>
{cert_pem(cert).decode().strip()}
</cert>
<key>
{secret_pem(key).decode().strip()}
</key>
<tls-crypt-v2>
{tls_key.strip()}
</tls-crypt-v2>
"""
    state['clients'].append({'name':name,'serial':str(cert.serial_number),'expires':(datetime.now(timezone.utc)+timedelta(days=365)).date().isoformat()})
    write_state('openvpn',state)
    return {'filename':name+'.ovpn','content':content,'once':True}

def openvpn_revoke(state,name):
    client=next((x for x in state['clients'] if x['name']==name),None)
    if not client: raise ValueError('Клиент не найден.')
    directory=folder('openvpn');old=(directory/'crl.pem').read_bytes()
    state['revoked'].append(client['serial']);state['clients'].remove(client)
    atomic(directory/'crl.pem',crl_bytes(directory,state['revoked']),0o644)
    was_active=system_active(OPENVPN_UNIT)
    try:
        if was_active:
            cmd('systemctl','restart',OPENVPN_UNIT)
            if not system_active(OPENVPN_UNIT): raise ValueError('OpenVPN не запущен.')
        write_state('openvpn',state)
    except Exception:
        atomic(directory/'crl.pem',old,0o644)
        if was_active: subprocess.run(['systemctl','restart',OPENVPN_UNIT],check=False,timeout=20,capture_output=True)
        raise

def trust_paths():
    return folder('trusttunnel')

def trust_config(directory,port,host,cert_name):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}',cert_name): raise ValueError('Некорректное имя сертификата.')
    vpn=f"""listen_address = "0.0.0.0:{port}"
ipv6_available = true
allow_private_network_connections = false
credentials_file = "{directory}/credentials.toml"
ping_enable = true
[listen_protocols.http2]
[forward_protocol]
direct = {{}}
"""
    hosts=f"""[[main_hosts]]
hostname = "{host}"
cert_chain_path = "/run/credentials/{TRUST_UNIT}/cert.pem"
private_key_path = "/run/credentials/{TRUST_UNIT}/key.pem"
"""
    # Run as a dedicated dynamic user; the private config is delivered by PID1.
    # Paths in vpn.toml point at the credential directory instead of root-owned files.
    vpn=vpn.replace(str(directory)+'/credentials.toml','/run/credentials/'+TRUST_UNIT+'/credentials.toml')
    unit=f"""[Unit]
Description=mollray TrustTunnel endpoint
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
DynamicUser=yes
StateDirectory=mollray-trusttunnel
WorkingDirectory=/var/lib/mollray-trusttunnel
LoadCredential=vpn.toml:{directory}/vpn.toml
LoadCredential=hosts.toml:{directory}/hosts.toml
LoadCredential=credentials.toml:{directory}/credentials.toml
LoadCredential=cert.pem:/etc/letsencrypt/live/{cert_name}/fullchain.pem
LoadCredential=key.pem:/etc/letsencrypt/live/{cert_name}/privkey.pem
ExecStart={TRUST_BINARY} %d/vpn.toml %d/hosts.toml
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
[Install]
WantedBy=multi-user.target
"""
    return vpn,hosts,unit

def trust_credentials(clients):
    return ''.join('[[client]]\nusername = '+json.dumps(c['name'])+'\npassword = '+json.dumps(c['password'])+'\n' for c in clients)

def trust_probe(host,port):
    context=ssl.create_default_context()
    context.set_alpn_protocols(['h2'])
    deadline=time.monotonic()+6
    while time.monotonic()<deadline:
        try:
            with socket.create_connection(('127.0.0.1',port),timeout=1) as raw:
                with context.wrap_socket(raw,server_hostname=host) as tls:
                    if tls.selected_alpn_protocol()=='h2': return
        except OSError: pass
        time.sleep(.25)
    raise ValueError('TrustTunnel не прошёл проверку TLS/HTTP2; проверьте сертификат и журнал.')

def start_trust(port,host,cert_name,name):
    if read_state('trusttunnel') or TRUST_UNIT_FILE.exists(): raise ValueError('TrustTunnel уже настроен.')
    if not TRUST_BINARY.is_file(): raise ValueError('Сначала установите TrustTunnel.')
    protocols.endpoint(host,port)
    port_available(port,tcp=True,udp=False)
    directory=trust_paths();directory.mkdir(mode=0o700,parents=True,exist_ok=True)
    vpn,hosts,unit=trust_config(directory,port,host,cert_name)
    state={'port':port,'host':host,'cert':cert_name,'clients':[{'name':name,'password':secrets.token_urlsafe(32)}]}
    for filename,value in [('vpn.toml',vpn),('hosts.toml',hosts),('credentials.toml',trust_credentials(state['clients']))]:
        atomic(directory/filename,value.encode())
    atomic(TRUST_UNIT_FILE,unit.encode(),0o644)
    try:
        cmd('systemctl','daemon-reload')
        cmd('systemctl','enable','--now',TRUST_UNIT)
        trust_probe(host,port)
        write_state('trusttunnel',state)
    except Exception:
        subprocess.run(['systemctl','disable','--now',TRUST_UNIT],check=False,capture_output=True,timeout=20)
        TRUST_UNIT_FILE.unlink(missing_ok=True)
        subprocess.run(['systemctl','daemon-reload'],check=False,capture_output=True,timeout=10)
        raise
    return trust_export(state,name)

def trust_export(state,name,link=False):
    if not system_active(TRUST_UNIT): raise ValueError('Запустите TrustTunnel перед экспортом.')
    if not any(x['name']==name for x in state['clients']): raise ValueError('Клиент не найден.')
    directory=trust_paths()
    vpn,hosts,_=trust_config(directory,state['port'],state['host'],state['cert'])
    vpn=vpn.replace('/run/credentials/'+TRUST_UNIT+'/credentials.toml',str(directory/'credentials.toml'))
    hosts=hosts.replace('/run/credentials/'+TRUST_UNIT+'/cert.pem','/etc/letsencrypt/live/'+state['cert']+'/fullchain.pem').replace('/run/credentials/'+TRUST_UNIT+'/key.pem','/etc/letsencrypt/live/'+state['cert']+'/privkey.pem')
    with tempfile.TemporaryDirectory() as tmp:
        config=Path(tmp)/'vpn.toml';config.write_text(vpn)
        tls=Path(tmp)/'hosts.toml';tls.write_text(hosts)
        result=cmd(str(TRUST_BINARY),str(config),str(tls),'-c',name,'-a',protocols.endpoint(state['host'],state['port']),'--format','deeplink' if link else 'toml')
    if not result or len(result)>100_000: raise ValueError('Не получен клиентский конфиг.')
    if link:
        # The CLI also prints a web QR URL containing the same credentials.
        links=[line.strip() for line in result.splitlines() if re.fullmatch(rb'tt://\?[A-Za-z0-9_-]+',line.strip())]
        if len(links)!=1: raise ValueError('TrustTunnel не вернул корректную ссылку tt://.')
        return {'content':links[0].decode('ascii'),'type':'tt'}
    return {'filename':name+'.toml','content':result.decode('utf-8')}

def trust_modify(state,name,remove=False):
    clients=state['clients']
    match=next((x for x in clients if x['name']==name),None)
    if remove:
        if match is None: raise ValueError('Клиент не найден.')
        if len(clients)==1: raise ValueError('Остановите службу, если хотите отключить последнего клиента.')
        clients.remove(match)
    else:
        if match or len(clients)>=100: raise ValueError('Имя занято или достигнут лимит.')
        clients.append({'name':name,'password':secrets.token_urlsafe(32)})
    directory=trust_paths();file=directory/'credentials.toml';old=file.read_bytes()
    atomic(file,trust_credentials(clients).encode())
    active=system_active(TRUST_UNIT)
    try:
        if active:
            cmd('systemctl','restart',TRUST_UNIT)
            trust_probe(state['host'],state['port'])
        write_state('trusttunnel',state)
    except Exception:
        atomic(file,old)
        if active: subprocess.run(['systemctl','restart',TRUST_UNIT],check=False,capture_output=True,timeout=20)
        raise
    if not remove and active: return trust_export(state,name)
    return None

def awg_tools_ready(profile):
    """Check user-space configuration parser, not just the executable name."""
    version=profile.get('version') if profile else '1.0'
    if not package_installed('awg') or not package_installed('awg-quick'):
        raise ValueError('Установите awg и awg-quick от AmneziaWG.')
    result=cmd('awg','--version',timeout=5).decode(errors='replace')
    amneziawg.compatibility(version,result)

def awg_runtime():
    """Only publish safe, non-secret handshake and transfer counters."""
    if not system_active(AWG_UNIT): return {}
    def parse(name):
        lines=cmd('awg','show','mollray-awg',name,timeout=5).decode(errors='replace')
        return [row.split('\t') for row in lines.splitlines() if row.strip()]
    try:
        handshakes={row[0]:int(row[1]) for row in parse('latest-handshakes') if len(row)==2 and re.fullmatch(r'[0-9]+',row[1])}
        transfers={row[0]:(int(row[1]),int(row[2])) for row in parse('transfer') if len(row)==3 and row[1].isdigit() and row[2].isdigit()}
        return {key:{'lastHandshake':handshakes.get(key,0),'rxBytes':transfers.get(key,(0,0))[0],
                     'txBytes':transfers.get(key,(0,0))[1]} for key in set(handshakes)|set(transfers)}
    except (ValueError,OSError):
        return {}

def awg_profile_apply(state,params,version=None):
    if not state: raise ValueError('Экземпляр AmneziaWG отсутствует.')
    old=state
    original=state.get('profile') or {}
    selected=version or original.get('version') or '1.0'
    if selected not in amneziawg.VERSIONS: raise ValueError('Неизвестная версия AmneziaWG.')
    if selected!=original.get('version'):
        if params is not None: raise ValueError('При смене версии используются безопасные стандартные настройки, затем их можно изменить.')
        profile=amneziawg.presets(selected)
    else:
        if not isinstance(params,dict): raise ValueError('Ожидается объект параметров.')
        updated=dict(params)
        oldkey=(original.get('params') or {}).get('HeaderProtectionKey')
        if oldkey and 'HeaderProtectionKey' not in updated:
            updated['HeaderProtectionKey']=oldkey
        profile={'version':selected,'params':amneziawg.normalize(selected,updated)}
    modified=dict(old,profile=profile)
    if amneziawg.changed(old,modified):
        if old.get('clients'):
            raise ValueError('Сначала отзовите всех клиентов: после смены профиля нужны новые конфигурации с синхронными параметрами.')
        awg_apply(modified)
    return {'ok':True,'message':'Параметры AmneziaWG сохранены.'}

def awg_render(state):
    result=f"""[Interface]
PrivateKey = {state['private']}
Address = 10.79.0.1/24
ListenPort = {state['port']}
{amneziawg.render_params(state)}"""
    for c in state['clients']:
        result+=f"\n[Peer]\nPublicKey = {c['public']}\nPresharedKey = {c['psk']}\nAllowedIPs = {c['address']}\n"
    return result

def awg_apply(state,first=False):
    if not package_installed('awg') or not package_installed('awg-quick'): raise ValueError('Установите совместимый AmneziaWG.')
    awg_tools_ready(state.get('profile'))
    old=AWG_CONFIG.read_bytes() if AWG_CONFIG.exists() else None
    if first and old is not None: raise ValueError('Обнаружен существующий конфиг; не перезаписываем.')
    if not first and old is None: raise ValueError('Управляемый конфиг отсутствует.')
    if not first and old!=awg_render(read_state('amneziawg')).encode(): raise ValueError('Конфиг AmneziaWG изменён вручную; не перезаписываем.')
    was_active=system_active(AWG_UNIT)
    unit_created=False
    if first: unit_created=awg_ensure_unit()
    atomic(AWG_CONFIG,awg_render(state).encode())
    try:
        # The installed awg-quick parser checks interface configuration first.
        cmd('awg-quick','strip',str(AWG_CONFIG),timeout=10)
        if first:
            cmd('systemctl','enable','--now',AWG_UNIT)
        elif was_active:
            cmd('systemctl','restart',AWG_UNIT)
        if (first or was_active) and not system_active(AWG_UNIT): raise ValueError('AmneziaWG не запущен.')
        if first or was_active:
            live=cmd('awg','showconf','mollray-awg',timeout=5).decode(errors='replace')
            for line in amneziawg.render_params(state).splitlines():
                key,value=line.split(' = ',1)
                if not re.search(r'(?im)^'+re.escape(key)+r'\s*=\s*'+re.escape(value)+r'\s*$',live):
                    raise ValueError('Работающий AmneziaWG не применил параметр '+key+'. Проверьте версию ядра/userspace.')
        write_state('amneziawg',state)
    except Exception:
        if old is None:
            subprocess.run(['systemctl','disable','--now',AWG_UNIT],check=False,capture_output=True,timeout=20)
            AWG_CONFIG.unlink(missing_ok=True)
            if unit_created:
                AWG_INSTANCE_UNIT.unlink(missing_ok=True)
                subprocess.run(['systemctl','daemon-reload'],check=False,capture_output=True,timeout=10)
        else:
            atomic(AWG_CONFIG,old)
            if was_active: subprocess.run(['systemctl','restart',AWG_UNIT],check=False,capture_output=True,timeout=20)
        raise

def awg_add(state,name,host,first=False):
    if any(c['name']==name for c in state['clients']) or len(state['clients'])>=100: raise ValueError('Имя занято или достигнут лимит.')
    used={c['address'] for c in state['clients']}
    address=next((f'10.79.0.{n}/32' for n in range(2,255) if f'10.79.0.{n}/32' not in used),None)
    if address is None: raise ValueError('Адреса исчерпаны.')
    private,public=protocols.keypair();psk=protocols.b64(secrets.token_bytes(32))
    state['clients'].append({'name':name,'public':public,'psk':psk,'address':address})
    awg_apply(state,first)
    content=f"""[Interface]
PrivateKey = {private}
Address = {address}
{amneziawg.render_params(state)}
[Peer]
PublicKey = {protocols.public_key(state['private'])}
PresharedKey = {psk}
Endpoint = {protocols.endpoint(host,state['port'])}
AllowedIPs = 10.79.0.0/24
PersistentKeepalive = 25
"""
    return {'filename':name+'.conf','content':content,'once':True}

def outline_settings():
    path=ROOT/OUTLINE_FILE
    return json.loads(vault.unseal(path.read_bytes(),'outline')) if path.exists() else None

def configure_outline(url,fingerprint):
    if not isinstance(url,str) or len(url)>512 or not isinstance(fingerprint,str): raise ValueError('Некорректный адрес API.')
    u=urllib.parse.urlsplit(url)
    pin=fingerprint.replace(':','').lower()
    if u.scheme!='https' or not u.hostname or not u.port or u.username or u.password or u.query or u.fragment or not re.fullmatch(r'/[A-Za-z0-9_-]{16,128}/?',u.path) or not re.fullmatch(r'[a-f0-9]{64}',pin):
        raise ValueError('Нужны apiUrl и certSha256 из установленного Outline Server.')
    # Intentionally connect only to localhost; no browser-visible admin token.
    settings={'port':u.port,'path':u.path.rstrip('/'),'pin':pin}
    outline_call(settings,'GET','/server')
    atomic(ROOT/OUTLINE_FILE,vault.seal(json.dumps(settings).encode(),'outline'))
    return {'ok':True,'message':'Локальный Outline API проверен по SHA256 сертификата.'}

def outline_call(settings,method,path,body=None):
    if not re.fullmatch(r'/server|/access-keys(?:/[0-9A-Za-z_-]{1,64})?',path): raise ValueError('Операция API не разрешена.')
    if method not in ('GET','POST','DELETE'): raise ValueError('Неизвестная операция.')
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.check_hostname=False;ctx.verify_mode=ssl.CERT_NONE
    conn=http.client.HTTPSConnection('127.0.0.1',settings['port'],timeout=5,context=ctx)
    try:
        conn.connect()
        if not hmac.compare_digest(hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest(),settings['pin']):
            raise ValueError('Сертификат Outline не соответствует отпечатку.')
        conn.request(method,settings['path']+path,body=json.dumps(body) if body is not None else None,headers={'Content-Type':'application/json'})
        response=conn.getresponse();data=response.read(500001)
        if not 200<=response.status<300 or len(data)>500000: raise ValueError('Outline API: HTTP '+str(response.status))
        return json.loads(data) if data else {}
    finally: conn.close()

def outline_action(request):
    if request.get('operation')=='configure':
        return configure_outline(request.get('url'),request.get('fingerprint'))
    settings=outline_settings()
    if not settings: raise ValueError('Подключите локальный Outline Server.')
    action=request.get('operation')
    if action=='create':
        result=outline_call(settings,'POST','/access-keys',{'name':protocols.label(request.get('name')),'method':protocols.METHOD})
        return {'ok':True,'export':{'filename':'','content':result['accessUrl']},'message':'Ключ Outline создан.'}
    key=request.get('name')
    if not isinstance(key,str) or not re.fullmatch(r'[0-9A-Za-z_-]{1,64}',key): raise ValueError('Неизвестный ID ключа.')
    if action=='revoke':
        outline_call(settings,'DELETE','/access-keys/'+key)
        return {'ok':True,'message':'Ключ Outline отозван.'}
    if action=='export':
        row=outline_call(settings,'GET','/access-keys/'+key)
        return {'ok':True,'export':{'filename':'','content':row['accessUrl']}}
    raise ValueError('Неизвестная операция.')

def status():
    result=[]
    for kind,unit,available in [('openvpn',OPENVPN_UNIT,package_installed('openvpn')),
                                ('amneziawg',AWG_UNIT,package_installed('awg') and package_installed('awg-quick')),
                                ('trusttunnel',TRUST_UNIT,TRUST_BINARY.is_file())]:
        state=read_state(kind)
        live=awg_runtime() if kind=='amneziawg' and state else {}
        rows=[]
        for x in state.get('clients',[]) if state else []:
            item={'name':x['name'],'address':x.get('address',''),'expires':x.get('expires','')}
            if kind=='amneziawg': item.update(live.get(x['public'],{}))
            rows.append(item)
        record={'kind':kind,'installed':available,'configured':bool(state),'active':system_active(unit),
                'port':state.get('port') if state else None,'clients':rows,'install':install_state(kind)}
        if kind=='amneziawg':
            record['profile']=amneziawg.export_profile(state) if state else None
            if available:
                try:
                    record['toolsVersion']=cmd('awg','--version',timeout=5).decode(errors='replace').strip()[:100]
                    if state and state.get('profile'): amneziawg.compatibility(state['profile']['version'],record['toolsVersion'])
                except ValueError as error: record['compatibilityError']=str(error)
        result.append(record)
    outline={'kind':'outline','configured':False,'clients':[]}
    settings=outline_settings()
    if settings:
        outline['configured']=True
        try:
            data=outline_call(settings,'GET','/access-keys')
            outline['active']=True
            outline['clients']=[{'name':str(x.get('id')),'label':x.get('name',''),'port':x.get('port')} for x in data.get('accessKeys',[])]
        except (ValueError,OSError,http.client.HTTPException):
            outline['active']=False;outline['error']='Локальный Outline API недоступен или сертификат изменился.'
    result.append(outline)
    return result

def renew_trust():
    state=read_state('trusttunnel')
    if state and Path(os.environ.get('RENEWED_LINEAGE','')).name==state['cert'] and system_active(TRUST_UNIT):
        cmd('systemctl','restart',TRUST_UNIT)

def action(request,host,certs):
    kind=request.get('kind');operation=request.get('operation')
    if kind=='outline': return outline_action(request)
    if kind not in INSTALLABLE: raise ValueError('Неизвестный движок.')
    if kind=='amneziawg' and operation=='profile_defaults':
        version=request.get('version','3.1')
        return {'ok':True,'profile':amneziawg.presets(version),'message':'Новый шаблон AmneziaWG; параметры ещё не применены.'}
    if operation=='install': return start_install(kind)
    state=read_state(kind)
    if kind=='amneziawg' and operation=='profile':
        return awg_profile_apply(state,request.get('params'),request.get('version'))
    if operation in ('start','stop'):
        if not state: raise ValueError('Экземпляр не настроен.')
        unit={'openvpn':OPENVPN_UNIT,'amneziawg':AWG_UNIT,'trusttunnel':TRUST_UNIT}[kind]
        cmd('systemctl','enable' if operation=='start' else 'disable','--now',unit)
        if operation=='start' and not system_active(unit): raise ValueError('Служба не запустилась.')
        if operation=='start' and kind=='trusttunnel': trust_probe(state['host'],state['port'])
        return {'ok':True,'message':'Состояние службы изменено.'}
    name=protocols.label(request.get('name'))
    export=None
    if operation=='create':
        if state: raise ValueError('Служба уже настроена.')
        port=protocols.valid_port(request.get('port'));protocols.endpoint(host,port)
        if kind=='openvpn':
            start_openvpn(port);export=openvpn_add(read_state(kind),name,host)
        elif kind=='amneziawg':
            port_available(port)
            check_private_subnet('10.79.0.0/24')
            if not package_installed('awg') or not package_installed('awg-quick'): raise ValueError('Установите совместимый AmneziaWG.')
            version=request.get('version','3.1')
            profile=amneziawg.presets(version)
            if 'params' in request: profile['params']=amneziawg.normalize(version,request['params'])
            export=awg_add({'port':port,'private':protocols.keypair()[0],'clients':[],'profile':profile},name,host,True)
        else:
            cert=next((c['name'] for c in certs if host in c.get('domains',[])),None)
            if not cert: raise ValueError('Нет сертификата Certbot для публичного домена.')
            export=start_trust(port,host,cert,name)
    elif not state: raise ValueError('Экземпляр не настроен.')
    elif operation=='add_peer':
        if kind=='openvpn': export=openvpn_add(state,name,host)
        elif kind=='amneziawg': export=awg_add(state,name,host)
        else: export=trust_modify(state,name)
    elif operation=='revoke_peer':
        if kind=='openvpn': openvpn_revoke(state,name)
        elif kind=='amneziawg':
            client=next((x for x in state['clients'] if x['name']==name),None)
            if not client: raise ValueError('Клиент не найден.')
            state['clients'].remove(client);awg_apply(state)
        else: trust_modify(state,name,True)
    elif operation in ('export_peer','export_link') and kind=='trusttunnel':
        export=trust_export(state,name,link=operation=='export_link')
        return {'ok':True,'message':'Ссылка готова.' if operation=='export_link' else 'Конфиг готов.','export':export}
    else: raise ValueError('Неизвестная операция.')
    return {'ok':True,'message':'Изменения сохранены.','export':export}

if __name__=='__main__':
    if os.geteuid()!=0 or len(sys.argv)!=3 or sys.argv[1]!='--install' or sys.argv[2] not in INSTALLABLE:
        raise SystemExit('Invalid arguments')
    sys.exit(0 if install(sys.argv[2]) else 1)
