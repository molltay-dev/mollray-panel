#!/usr/bin/env python3
"""Managed optional components, provisioned in a separate systemd job.

No external installer is run from a browser request or an unverified mutable ref.
The existing native Telemt service and Xray routing are not modified here.
"""
import base64
import hashlib
import hmac
import http.client
import ssl
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import urllib.parse
import urllib.request

import deploy
import subscriptions

ROOT=Path('/var/lib/mollray-integrations')
WEB_CONFIG=ROOT/'web.toml'
STATUS=ROOT/'status.json'
WEB_BINARY=Path('/opt/mollray/telemt-web')
WEB_UNIT=Path('/etc/systemd/system/mollray-web.service')
JOB='mollray-integrations.service'
PSIPHON_ENV=Path('/etc/default/vps-psiphon')
TELEMT_VERSION='3.5.17'
TELEMT_ASSETS={
    'x86_64':('telemt-x86_64-linux-gnu.tar.gz','0570762ddcd79530d666b09e955b955bb52c9e134cc8b8ed1a0f50ad28d58a0e'),
    'aarch64':('telemt-aarch64-linux-gnu.tar.gz','f0d3d06d029f2b21dc66a44069bcc7bd20d32fcb34b5867c5250cee647785de6'),
}
PSIPHON_REF='135945ce4cbd45a4e5769082f9cc11fb9d9a25ff'
PSIPHON_BLOB='6a1360cefba609e1fc7a23135812e7c41013a8f8'

class ProvisionError(ValueError):
    pass

def command(*args,timeout=30):
    result=subprocess.run(args,check=False,timeout=timeout,stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,env={**os.environ,'DEBIAN_FRONTEND':'noninteractive'})
    if result.returncode:
        # Keep upstream output in the root journal, not the public/admin API.
        print(result.stdout[-6000:],flush=True)
        raise ProvisionError(f'{Path(args[0]).name}: код {result.returncode}; подробности в журнале mollray-integrations.')
    return result.stdout.strip()

def active(unit):
    return subprocess.run(['systemctl','is-active','--quiet',unit],timeout=5).returncode==0

def atomic(path,data,mode=0o600):
    path.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.mollray-')
    try:
        with os.fdopen(fd,'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp,mode)
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def read_status():
    try: return json.loads(STATUS.read_text())
    except (OSError,ValueError): return {}

def set_status(component,state,message):
    data=read_status()
    data[component]={'state':state,'message':message,'updated':int(time.time())}
    atomic(STATUS,json.dumps(data,ensure_ascii=False).encode())

REPORT_PROGRESS=False

def phase(component,message):
    if REPORT_PROGRESS: set_status(component,'running',message)

def job_status():
    data=read_status()
    running=active(JOB)
    if not running:
        for item in data.values():
            if item.get('state') in ('running','queued'):
                item.update(state='interrupted',message='Задача прервана; повторите установку.')
    return {'active':running,'components':data}

def start():
    if active(JOB): return {'ok':True,'message':'Установка компонентов уже выполняется.'}
    command('systemd-run','--unit=mollray-integrations','--collect','--no-block',
            '--property=Type=exec','--property=RuntimeMaxSec=1800',
            '/usr/bin/python3','/opt/mollray/provision.py',timeout=10)
    return {'ok':True,'message':'Установка WEB и Psiphon запущена. Статус доступен в панели.'}

def download(url,path,limit):
    with urllib.request.urlopen(url,timeout=30) as response,path.open('wb') as out:
        total=0
        while True:
            chunk=response.read(65536)
            if not chunk: break
            total+=len(chunk)
            if total>limit: raise ProvisionError('Слишком большой файл загрузки.')
            out.write(chunk)

def fetch_web_binary(tmp):
    asset=TELEMT_ASSETS.get(platform.machine())
    if not asset: raise ProvisionError('Нет проверенной сборки Telemt для этой архитектуры.')
    name,digest=asset
    archive=tmp/name
    download('https://github.com/telemt/telemt/releases/download/'+TELEMT_VERSION+'/'+name,archive,80_000_000)
    if hashlib.sha256(archive.read_bytes()).hexdigest()!=digest:
        raise ProvisionError('SHA256 Telemt не совпадает.')
    with tarfile.open(archive,'r:gz') as tar:
        matches=[m for m in tar.getmembers() if Path(m.name).name=='telemt' and m.isfile() and m.size<=100_000_000]
        if len(matches)!=1: raise ProvisionError('Бинарник Telemt не найден в архиве.')
        atomic(WEB_BINARY,tar.extractfile(matches[0]).read(),0o755)

def public_ipv4(domain):
    addresses={row[4][0] for row in socket.getaddrinfo(domain,443,socket.AF_INET,socket.SOCK_STREAM)}
    if len(addresses)!=1 or not ipaddress.ip_address(next(iter(addresses))).is_global:
        raise ProvisionError('WEB требует один публичный IPv4 в DNS домена (прямой A-записью, без CDN).')
    address=next(iter(addresses))
    # Do not silently use a CDN's address as the relay's advertised address.
    local=json.loads(command('ip','-j','-4','address','show'))
    assigned={item['local'] for interface in local for item in interface.get('addr_info',[]) if 'local' in item}
    if address not in assigned:
        raise ProvisionError('A-запись не принадлежит интерфейсу VPS. Для WEB нужен прямой публичный IPv4.')
    return address

def make_web_config(domain,address,port,path,secret):
    # All interpolated strings are generated locally or validated by caller.
    if not re.fullmatch(r'[A-Za-z0-9.-]+',domain) or not re.fullmatch(r'mollray-web/[a-z0-9]{20}',path):
        raise ProvisionError('Некорректный WEB host/path.')
    if not ipaddress.IPv4Address(address).is_global or type(port) is not int or not 1024<=port<=65535 or not re.fullmatch(r'[0-9a-f]{32}',secret):
        raise ProvisionError('Некорректный WEB endpoint.')
    return f"""[general]
use_middle_proxy = true
log_level = "normal"
[general.modes]
classic = true
secure = true
tls = false
[general.links]
show = ["mollray"]
[server]
port = {port}
[server.api]
enabled = false
[[server.listeners]]
ip = "127.0.0.1"
port = {port}
transport = "web"
proxy_protocol = false
web_client_ip_source = "x_forwarded_for"
web_trusted_proxy_cidrs = ["127.0.0.1/32"]
[access.users]
mollray = "{secret}"
[web]
enabled = true
carrier = "https"
[[web.vhosts]]
host = "{domain}"
base_path = "{path}"
public_addr = "{address}:443"
[web.vhosts.decoy]
mode = "static_directory"
directory = "/var/www/mollray"
index = "index.html"
[[web.vhosts.profiles]]
user = "mollray"
secret_mode = "dd"
max_sessions = 8
max_streams = 512
max_streams_per_session = 64
"""

def web_route(text,path,port):
    if not re.fullmatch(r'mollray-web/[a-z0-9]{20}',path) or not 1024<=port<=65535:
        raise ProvisionError('Некорректный WEB маршрут.')
    marker='    # MOLLRAY_PUBLIC_FEEDS_V1'
    if text.count(marker)!=1: raise ProvisionError('Не найден публичный HTTPS vhost MollRay.')
    start='    # MOLLRAY_WEB_BEGIN\n'
    end='    # MOLLRAY_WEB_END\n'
    if start in text or end in text:
        if text.count(start)!=1 or text.count(end)!=1: raise ProvisionError('Повреждён WEB блок Nginx.')
        a=text.index(start); b=text.index(end,a)+len(end)
        text=text[:a]+text[b:]
    if '/'+path+'/' in text: raise ProvisionError('WEB путь уже используется.')
    block=f"""    # MOLLRAY_WEB_BEGIN
    location ^~ /{path}/ {{
        access_log off;
        proxy_pass http://127.0.0.1:{port};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header Upgrade $http_upgrade;
        # Fixed HTTPS carrier uses ordinary HTTP, not an unconditional Upgrade.
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_next_upstream off;
        client_max_body_size 16m;
        proxy_read_timeout 65s;
        proxy_send_timeout 65s;
        client_body_timeout 65s;
    }}
    location = /{path} {{ return 404; }}
    # MOLLRAY_WEB_END
"""
    return text.replace(marker,block+marker,1)

def web_settings():
    cfg=tomllib.loads(WEB_CONFIG.read_text())
    vhost=cfg['web']['vhosts'][0]
    return vhost['host'],vhost['base_path'],cfg['server']['port'],cfg['access']['users']['mollray']

RECOVERY_MEDIA='application/vnd.telemt.web-recovery+json'

def web_probe(domain,path,port,secret,tls=False):
    """Authenticate against the published WEB recovery contract, not the decoy.
    Never log the capability or returned bootstrap. The TLS probe also verifies
    SNI, certificate, Nginx routing and forwarding through the actual vhost.
    """
    context=b'tdesktop-web-proxy-bridge-v2\n'+domain.encode()+b'\n'+path.encode()
    digest=hmac.new(b'\xdd'+bytes.fromhex(secret),context,hashlib.sha256).digest()
    capability=base64.urlsafe_b64encode(digest).decode().rstrip('=')
    if tls:
        class LocalHTTPS(http.client.HTTPSConnection):
            def connect(self):
                raw=socket.create_connection(('127.0.0.1',self.port),self.timeout)
                try: self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
                except Exception: raw.close();raise
        conn=LocalHTTPS(domain,443,timeout=5,context=ssl.create_default_context())
    else:
        conn=http.client.HTTPConnection('127.0.0.1',port,timeout=3)
    try:
        conn.request('GET','/'+path+'/?bridge='+capability,headers={
            'Host':domain,'X-Forwarded-For':'127.0.0.1','Accept':RECOVERY_MEDIA,
            'User-Agent':'MollRay-Health/0.7.1'})
        response=conn.getresponse()
        body=response.read(1025)
        if response.status!=200 or response.getheader('Content-Type','').split(';')[0]!=RECOVERY_MEDIA:
            raise ProvisionError('WEB '+('HTTPS' if tls else 'backend')+': HTTP '+str(response.status)+' без recovery-ответа.')
        data=json.loads(body)
        if len(body)>1024 or data.get('v')!=1 or not re.fullmatch(r'[A-Za-z0-9_-]{43}',data.get('bootstrap','')):
            raise ProvisionError('WEB: неверный recovery-ответ.')
    finally:
        conn.close()

def wait_web(port,domain,path,secret,tls=False):
    error='listener недоступен'
    for _ in range(25):
        try:
            if tls: web_probe(domain,path,port,secret,tls=True)
            else: web_probe(domain,path,port,secret)
            return
        except (OSError,ValueError,TypeError,http.client.HTTPException) as exc:
            error=str(exc) if isinstance(exc,ProvisionError) else type(exc).__name__
        time.sleep(1)
    raise ProvisionError('WEB '+('Nginx/HTTPS' if tls else 'backend')+': '+error+'. См. журнал установки.')

def install_web():
    phase('web','Проверка DNS и адреса VPS.')
    domain,_=subscriptions.site_settings()
    address=public_ipv4(domain)
    if WEB_CONFIG.exists():
        old_domain,path,port,secret=web_settings()
        if old_domain!=domain: raise ProvisionError('Домен WEB изменился; требуется ручная миграция.')
    else:
        path='mollray-web/'+secrets.token_hex(10)
        secret=secrets.token_hex(16)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0))
            port=sock.getsockname()[1]
    if any(r['path']=='/'+path or r['path'].startswith('/'+path+'/') for r in subscriptions.load()):
        raise ProvisionError('WEB путь пересекается с подпиской.')
    old_nginx=deploy.NGINX.read_text()
    new_nginx=web_route(old_nginx,path,port)
    config=make_web_config(domain,address,port,path,secret).encode()
    if WEB_CONFIG.exists() and WEB_CONFIG.read_bytes()==config and WEB_BINARY.exists() and old_nginx==new_nginx and active('mollray-web'):
        phase('web','Проверка уже установленного WEB.')
        wait_web(port,domain,path,secret)
        wait_web(port,domain,path,secret,tls=True)
        return 'WEB: backend и HTTPS recovery проверены; ключ сохранён.'
    # Separate instance avoids altering native Telemt users, ports and service.
    phase('web','Проверка и загрузка бинарника Telemt.')
    with tempfile.TemporaryDirectory() as tmp:
        if not WEB_BINARY.exists(): fetch_web_binary(Path(tmp))
    old_config=WEB_CONFIG.read_bytes() if WEB_CONFIG.exists() else None
    old_unit=WEB_UNIT.read_bytes() if WEB_UNIT.exists() else None
    was_active=active('mollray-web')
    try:
        atomic(WEB_CONFIG,config,0o640)
        # DynamicUser has no access to the root registry; use a separate credential copy.
        unit="""[Unit]
Description=MollRay Telegram WEB Proxy
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
DynamicUser=yes
StateDirectory=mollray-web
WorkingDirectory=/var/lib/mollray-web
LoadCredential=web.toml:/var/lib/mollray-integrations/web.toml
ExecStart=/opt/mollray/telemt-web run %d/web.toml
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
LimitNOFILE=65536
[Install]
WantedBy=multi-user.target
"""
        atomic(WEB_UNIT,unit.encode(),0o644)
        command('systemctl','daemon-reload')
        phase('web','Запуск службы Telemt и проверка backend.')
        command('systemctl','restart','mollray-web')
        wait_web(port,domain,path,secret)
        phase('web','Проверка конфигурации Nginx и HTTPS.')
        deploy.replace_file(deploy.NGINX,new_nginx)
        command('nginx','-t')
        command('systemctl','reload','nginx')
        # nginx reload is asynchronous; wait for new workers to accept the route.
        wait_web(port,domain,path,secret,tls=True)
        command('systemctl','enable','mollray-web')
    except Exception:
        # Save service diagnostics before removing an unsuccessful unit.
        try: subprocess.run(['journalctl','-u','mollray-web','-n','40','--no-pager'],check=False,timeout=10)
        except (OSError,subprocess.SubprocessError): pass
        subprocess.run(['systemctl','stop','mollray-web'],check=False)
        deploy.replace_file(deploy.NGINX,old_nginx)
        subprocess.run(['nginx','-t'],check=False)
        subprocess.run(['systemctl','reload','nginx'],check=False)
        if old_config is None: WEB_CONFIG.unlink(missing_ok=True)
        else: atomic(WEB_CONFIG,old_config,0o640)
        if old_unit is None: WEB_UNIT.unlink(missing_ok=True)
        else: atomic(WEB_UNIT,old_unit,0o644)
        subprocess.run(['systemctl','daemon-reload'],check=False)
        subprocess.run(['systemctl','restart' if was_active else 'stop','mollray-web'],check=False)
        raise
    return 'WEB: authenticated recovery через backend и HTTPS работает. Передача Telegram требует клиентской проверки.'

def psiphon_endpoint():
    fields=dict(line.split('=',1) for line in PSIPHON_ENV.read_text().splitlines() if re.fullmatch(r'(BIND|SOCKS_PORT|PUBLISH_HTTP)=[A-Za-z0-9.:_-]+',line))
    try:
        addr=ipaddress.ip_address(fields.get('BIND',''))
        private=addr.is_loopback or (addr.version==4 and any(addr in ipaddress.ip_network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))) or (addr.version==6 and addr in ipaddress.ip_network('fc00::/7'))
        port=int(fields.get('SOCKS_PORT','0'))
        if not private or not 1<=port<=65535: raise ValueError()
    except ValueError as error:
        raise ProvisionError('Psiphon не имеет безопасного приватного SOCKS-адреса.') from error
    return str(addr),port

def psiphon_probe(address,port):
    """Real HTTPS transfer over SOCKS, with remote DNS and no environment bypass."""
    host='['+address+']' if ':' in address else address
    try:
        command('curl','-fsS','--noproxy','','--proxy','socks5h://'+host+':'+str(port),
                '--connect-timeout','8','--max-time','15','-o','/dev/null',
                'https://example.com/',timeout=18)
    except (OSError,ValueError,subprocess.SubprocessError) as error:
        raise ProvisionError('SOCKS Psiphon не передал HTTPS-трафик. См. journalctl -u vps-psiphon.') from error

def wait_psiphon():
    address,port=psiphon_endpoint()
    for _ in range(5):
        if active('vps-psiphon'):
            try:
                psiphon_probe(address,port)
                return
            except ProvisionError: pass
        time.sleep(3)
    raise ProvisionError('Psiphon не прошёл сквозную SOCKS/HTTPS проверку. См. journalctl -u vps-psiphon.')

def download_psiphon_installer(tmp):
    script=tmp/'psiphon_install.sh'
    download('https://raw.githubusercontent.com/Chara-Freedom/vps-psiphon/'+PSIPHON_REF+'/psiphon_install.sh',script,2_000_000)
    data=script.read_bytes()
    blob=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
    if blob!=PSIPHON_BLOB: raise ProvisionError('Идентификатор upstream installer не совпадает.')
    return script

def install_psiphon():
    phase('psiphon','Проверка текущей установки и SOCKS.')
    existing=PSIPHON_ENV.exists()
    if existing:
        address,port=psiphon_endpoint()
        if active('vps-psiphon'):
            try:
                psiphon_probe(address,port)
                return 'Psiphon уже работает: HTTPS через SOCKS проверен.'
            except ProvisionError: pass
    phase('psiphon','Проверка TUN и Docker.')
    if not Path('/dev/net/tun').exists():
        subprocess.run(['modprobe','tun'],check=False,timeout=10)
    if not Path('/dev/net/tun').is_char_device(): raise ProvisionError('На VPS недоступен /dev/net/tun.')
    import shutil
    if not shutil.which('docker'):
        command('apt-get','update',timeout=300)
        command('apt-get','install','-y','--no-install-recommends','docker.io',timeout=600)
    command('systemctl','enable','--now','docker',timeout=60)
    if existing:
        # Retry an interrupted installation using the upstream repair mode, which
        # preserves stored settings; do not overwrite existing configuration.
        try:
            command('systemctl','enable','--now','vps-psiphon',timeout=60)
            wait_psiphon()
            return 'Psiphon запущен, HTTPS через SOCKS проверен.'
        except (OSError,ValueError,subprocess.SubprocessError): pass
    with tempfile.TemporaryDirectory() as tmp:
        phase('psiphon','Установка или восстановление Psiphon.')
        script=download_psiphon_installer(Path(tmp))
        args=['--update'] if existing else ['--bind-loopback','--no-http','--bulk-test-mb','0']
        if not existing:
            # 1080 is frequently already occupied by an Xray inbound. Allocate
            # one free loopback port and persist it through upstream settings.
            with socket.socket() as sock:
                sock.bind(('127.0.0.1',0))
                args+=['--socks-port',str(sock.getsockname()[1])]
        command('/bin/bash',str(script),*args,timeout=600)
    wait_psiphon()
    return 'Psiphon установлен, HTTPS через SOCKS проверен; маршруты Xray не изменены.'

def managed_web_status():
    if not WEB_CONFIG.exists(): return None
    domain,path,port,secret=web_settings()
    token=base64.urlsafe_b64encode(b'\x70\xdd'+bytes.fromhex(secret)).decode().rstrip('=')
    return {'configured':True,'active':active('mollray-web'),'carrier':'https',
            'listeners':[{'ip':'127.0.0.1','port':port}],
            'vhosts':[{'host':domain,'path':path,'links':[{'user':'mollray','url':'tg://webproxy?'+urllib.parse.urlencode({'server':domain+'/'+path,'secret':token})}]}]}

def main():
    with open('/run/lock/mollray-update.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        global REPORT_PROGRESS
        REPORT_PROGRESS=True
        try: install_components()
        finally: REPORT_PROGRESS=False

def install_components():
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    os.chmod(ROOT,0o700)
    for name in ('web','psiphon'):
        set_status(name,'queued','Ожидает проверки.')
    for name,fn in [('web',install_web),('psiphon',install_psiphon)]:
        set_status(name,'running','Установка и проверка компонента.')
        try: set_status(name,'success',fn())
        except (OSError,ValueError,KeyError,TypeError,tarfile.TarError,subprocess.SubprocessError) as error:
            print(name+': '+str(error),flush=True)
            set_status(name,'failed',str(error)[:240])

if __name__=='__main__':
    if os.geteuid()!=0: raise SystemExit('root required')
    if sys.argv[1:]==['--start']: start()
    elif not sys.argv[1:]: main()
    else: raise SystemExit('unknown argument')
