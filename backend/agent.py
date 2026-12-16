#!/usr/bin/env python3
"""Privileged local agent. Only allowlisted operations over a group-owned Unix socket."""
import json
import hashlib
import time
import re
import tomllib
import secrets
import socket
import ssl
import ipaddress
import urllib.parse
import concurrent.futures
import os
import pathlib
import grp
import sys
import shutil
import socketserver
import stat
import subprocess
import tempfile
import threading
from datetime import datetime, timezone
import subscriptions
import updater

SOCKET = pathlib.Path('/run/mollray/agent.sock')
XRAY_CONFIG = pathlib.Path('/usr/local/etc/xray/config.json')
SITE_HTML = pathlib.Path('/var/www/mollray/index.html')
BACKUPS = pathlib.Path('/var/lib/mollray/backups')
SERVICES = ('nginx', 'xray', 'telemt')
LOCK = threading.RLock()
MAX_BYTES = 300_000

class ActionError(Exception):
    pass

def run(*args, timeout=15, check=False):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ActionError(f'Не удалось выполнить команду: {args[0]} ({type(error).__name__})') from error
    output = (result.stdout + '\n' + result.stderr).strip()[-5000:]
    if check and result.returncode:
        raise ActionError(output or f'{args[0]}: код {result.returncode}')
    return {'ok': result.returncode == 0, 'message': output, 'code': result.returncode}

def atomic_write(path, data, *, retain_metadata=True):
    path.parent.mkdir(parents=True, exist_ok=True)
    original = path.stat() if path.exists() else None
    fd, filename = tempfile.mkstemp(prefix='.mollray-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if original and retain_metadata:
            os.chown(filename, original.st_uid, original.st_gid)
            os.chmod(filename, stat.S_IMODE(original.st_mode))
        else:
            os.chmod(filename, 0o644)
        os.replace(filename, path)
    finally:
        if os.path.exists(filename):
            os.unlink(filename)

def validate_xray(config):
    if not isinstance(config, str) or not config or len(config.encode('utf-8')) > 200_000:
        raise ActionError('Конфигурация должна быть непустой и не более 200 КБ.')
    try:
        data = json.loads(config)
    except json.JSONDecodeError as error:
        raise ActionError(f'Ошибка JSON: строка {error.lineno}, столбец {error.colno}.') from error
    if not isinstance(data, dict):
        raise ActionError('Корень Xray JSON должен быть объектом.')
    validate_stream_compatibility(data)
    binary = shutil.which('xray') or '/usr/local/bin/xray'
    with tempfile.TemporaryDirectory(prefix='mollray-xray-') as directory:
        draft = pathlib.Path(directory) / 'config.json'
        draft.write_text(config, encoding='utf-8')
        os.chmod(draft, 0o600)
        result = run(binary, 'run', '-test', '-config', str(draft), timeout=20)
    return result

def make_backup(path, key):
    BACKUPS.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(BACKUPS, 0o700)
    name = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    target = BACKUPS / (key + '-' + name)
    if path.exists():
        shutil.copy2(path, target)
        os.chmod(target, 0o600)
    copies = sorted(BACKUPS.glob(key + '-*'), reverse=True)
    for old in copies[10:]:
        old.unlink(missing_ok=True)
    return str(target) if path.exists() else None

def apply_xray(config, revision=None, subscription_records=None):
    tested = validate_xray(config)
    if not tested['ok']:
        raise ActionError('Xray отклонил конфигурацию: ' + tested['message'])
    with LOCK:
        previous = XRAY_CONFIG.read_bytes() if XRAY_CONFIG.exists() else None
        current_revision = hashlib.sha256(previous or b'').hexdigest()
        if revision is not None and revision != current_revision:
            raise ActionError('Конфигурация изменилась на сервере. Обновите страницу перед сохранением.')
        records = subscriptions.load() if subscription_records is None else subscription_records
        projection = None
        if records or subscription_records is not None:
            domain, _ = subscriptions.site_settings()
            projection = subscriptions.project(json.loads(config), records, domain,
                                               lambda private: reality_keys({'privateKey': private})['publicKey'])
        was_active = run('systemctl', 'is-active', 'xray', timeout=5)['ok']
        backup = make_backup(XRAY_CONFIG, 'xray')
        atomic_write(XRAY_CONFIG, config.encode('utf-8'))
        try:
            run('systemctl', 'restart', 'xray', timeout=20, check=True)
            time.sleep(0.5)
            run('systemctl', 'is-active', 'xray', timeout=5, check=True)
            if projection is not None:
                make_backup(subscriptions.STATE, 'subscriptions')
                subscriptions.publish(projection)
        except (ActionError, OSError, ValueError) as error:
            if previous is None:
                XRAY_CONFIG.unlink(missing_ok=True)
            else:
                atomic_write(XRAY_CONFIG, previous)
            try:
                run('systemctl', 'restart' if was_active else 'stop', 'xray', timeout=20, check=True)
            except ActionError as rollback_error:
                raise ActionError('Конфигурация восстановлена, но восстановить состояние Xray не удалось: ' + str(rollback_error)) from error
            raise ActionError('Xray не запустился; предыдущая конфигурация восстановлена. ' + str(error))
        message = 'Конфигурация применена, Xray перезапущен.'
        try:
            enabled = run('systemctl', 'enable', 'xray', timeout=10)
            if not enabled['ok']:
                message += ' Не удалось включить автозапуск.'
        except ActionError:
            message += ' Не удалось включить автозапуск.'
    return {'ok': True, 'message': message, 'backup': backup, 'revision': hashlib.sha256(config.encode('utf-8')).hexdigest()}

def subscription_action(request):
    with LOCK:
        if not XRAY_CONFIG.is_file():
            raise ActionError('Конфиг Xray отсутствует.')
        raw = XRAY_CONFIG.read_bytes()
        config = json.loads(raw)
        records = subscriptions.load()
        domain, panel_path = subscriptions.site_settings()
        if request.get('action') == 'subscriptions_list':
            return subscriptions.admin_list(config, records, domain)
        changed = subscriptions.mutate(config, records, request, domain, panel_path)
        result = apply_xray(json.dumps(config, ensure_ascii=False, indent=2),
                            hashlib.sha256(raw).hexdigest(), subscription_records=changed)
        return {**subscriptions.admin_list(config, subscriptions.load(), domain),
                'message': result['message'] + ' Подписки обновлены.'}

def update_site(content):
    if not isinstance(content, str) or not content or len(content.encode('utf-8')) > 150_000:
        raise ActionError('HTML должен быть непустым и не более 150 КБ.')
    with LOCK:
        backup = make_backup(SITE_HTML, 'site')
        atomic_write(SITE_HTML, content.encode('utf-8'))
    return {'ok': True, 'message': 'HTML сайта сохранён.', 'backup': backup}

def status():
    result = {}
    for name in SERVICES:
        state = run('systemctl', 'is-active', name, timeout=5)
        result[name] = state['message'].split('\n')[0] if state['message'] else 'unknown'
    components = {}
    for name in ('mollray-panel','mollray-agent','certbot.timer'):
        state = run('systemctl', 'is-active', name, timeout=5)
        components[name] = state['message'].split('\n')[0] if state['message'] else 'unknown'
    return {'ok': True, 'services': result, 'components': components, 'xray_config_exists': XRAY_CONFIG.is_file(), 'site_exists': SITE_HTML.is_file()}

TELEMT_CONFIG = pathlib.Path('/etc/telemt/telemt.toml')

def telemt_read():
    if not TELEMT_CONFIG.is_file():
        raise ActionError('Telemt не установлен или конфигурация отсутствует.')
    raw = TELEMT_CONFIG.read_text(encoding='utf-8')
    data = tomllib.loads(raw)
    return {'ok': True, 'content': raw, 'port': data.get('server', {}).get('port', 443), 'domain': data.get('censorship', {}).get('tls_domain', ''), 'users': data.get('access', {}).get('users', {})}

def telemt_apply(request):
    domain, port, secret = request.get('domain'), request.get('port'), request.get('secret')
    if not isinstance(domain, str) or not re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?', domain) or '.' not in domain:
        raise ActionError('Некорректный TLS-домен.')
    if type(port) is not int or not 1 <= port <= 65535:
        raise ActionError('Некорректный порт.')
    users = request.get('users')
    if users is None:
        if not isinstance(secret, str) or not re.fullmatch(r'[0-9a-fA-F]{32}', secret):
            raise ActionError('Секрет: 32 шестнадцатеричных символа.')
    elif not isinstance(users, dict) or not 1 <= len(users) <= 200 or any(
        not isinstance(k, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', k)
        or not isinstance(v, str) or not re.fullmatch(r'[0-9a-fA-F]{32}', v)
        for k, v in users.items()
    ):
        raise ActionError('Нужно от 1 до 200 пользователей с уникальными именами и 32 hex-символами секрета.')
    with LOCK:
        current = telemt_read()
        raw = current['content']
        updates = [('server', 'port', str(port)), ('censorship', 'tls_domain', json.dumps(domain))]
        if users is None:
            updates.append(('access.users', 'hello', json.dumps(secret.lower())))
        for section, key, value in updates:
            pattern = r'(?m)^[ \t]*\[' + re.escape(section) + r'\][ \t]*(?:#.*)?$'
            match = re.search(pattern, raw)
            if not match:
                raise ActionError('Не найдена секция ' + section)
            start = match.end()
            end_match = re.search(r'(?m)^[ \t]*\[', raw[start:])
            end = start + end_match.start() if end_match else len(raw)
            body = raw[start:end]
            body, count = re.subn(r'(?m)^[ \t]*' + key + r'[ \t]*=.*$', lambda m: key + ' = ' + value, body)
            if not count:
                body = '\n' + key + ' = ' + value + '\n' + body
            raw = raw[:start] + body + raw[end:]
        if users is not None:
            match = re.search(r'(?m)^[ \t]*\[access\.users\][ \t]*(?:#.*)?$', raw)
            if not match:
                raise ActionError('Не найдена секция access.users')
            start = match.end()
            next_section = re.search(r'(?m)^[ \t]*\[', raw[start:])
            end = start + next_section.start() if next_section else len(raw)
            body = '\n' + '\n'.join(json.dumps(k) + ' = ' + json.dumps(v.lower()) for k, v in users.items()) + '\n\n'
            raw = raw[:start] + body + raw[end:]
        parsed = tomllib.loads(raw)
        if users is not None and parsed.get('access', {}).get('users') != {k: v.lower() for k, v in users.items()}:
            raise ActionError('Проверка таблицы пользователей не пройдена.')
        backup = make_backup(TELEMT_CONFIG, 'telemt')
        atomic_write(TELEMT_CONFIG, raw.encode())
        try:
            run('systemctl', 'restart', 'telemt', timeout=20, check=True)
            run('systemctl', 'is-active', 'telemt', check=True)
        except ActionError:
            atomic_write(TELEMT_CONFIG, current['content'].encode())
            run('systemctl', 'restart', 'telemt')
            raise ActionError('Telemt не запустился; конфигурация восстановлена.')
    return {'ok': True, 'message': 'Telemt настроен и перезапущен.', 'backup': backup}

CERT_LIVE = pathlib.Path('/etc/letsencrypt/live')
XRAY_TLS = pathlib.Path('/etc/mollray-xray-tls')
CERT_HOOK = pathlib.Path('/etc/letsencrypt/renewal-hooks/deploy/mollray-xray')

def certificate_names():
    result = []
    for path in sorted(CERT_LIVE.glob('*')):
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', path.name):
            continue
        if not (path / 'fullchain.pem').is_file() or not (path / 'privkey.pem').is_file():
            continue
        info = run('openssl', 'x509', '-in', str(path / 'fullchain.pem'), '-noout', '-enddate', '-ext', 'subjectAltName', timeout=5)
        if not info['ok']:
            continue
        domains = re.findall(r'DNS:([^,\s]+)', info['message'])
        result.append({'name': path.name, 'domains': domains, 'expires': next((x.partition('=')[2] for x in info['message'].splitlines() if x.startswith('notAfter=')), '')})
    return {'ok': True, 'certificates': result}

def xray_cert_group():
    user = run('systemctl', 'show', '-p', 'User', '--value', 'xray.service', check=True)['message'].strip()
    if user in ('', 'root'):
        return 0
    if user != 'xray':
        raise ActionError('Автоматическое копирование ключа разрешено только для отдельного пользователя xray или root.')
    group = run('systemctl', 'show', '-p', 'Group', '--value', 'xray.service', check=True)['message'].strip()
    if group not in ('', 'xray'):
        raise ActionError('Для автонастройки TLS требуется группа xray.')
    return grp.getgrnam('xray').gr_gid

def write_protected(path, data, gid, mode):
    fd, filename = tempfile.mkstemp(prefix='.mollray-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(filename, 0, gid)
        os.chmod(filename, mode)
        os.replace(filename, path)
    finally:
        if os.path.exists(filename):
            os.unlink(filename)

def prepare_certificate(name, install_hook=True):
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', name):
        raise ActionError('Некорректное имя сертификата.')
    source = CERT_LIVE / name
    if not (source / 'fullchain.pem').is_file() or not (source / 'privkey.pem').is_file():
        raise ActionError('Сертификат не найден.')
    gid = xray_cert_group()
    destination = XRAY_TLS / name
    for folder in (XRAY_TLS, destination):
        if folder.is_symlink():
            raise ActionError('Недопустимый каталог TLS.')
        folder.mkdir(exist_ok=True, mode=0o750)
        os.chown(folder, 0, gid)
        os.chmod(folder, 0o750)
    for file in ('fullchain.pem', 'privkey.pem'):
        write_protected(destination / file, (source / file).read_bytes(), gid, 0o640)
    if install_hook:
        CERT_HOOK.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        write_protected(CERT_HOOK, b'#!/bin/sh\nexec /usr/bin/python3 /opt/mollray/agent.py --renew-certificates\n', 0, 0o755)
    return {'ok': True, 'certificateFile': str(destination / 'fullchain.pem'), 'keyFile': str(destination / 'privkey.pem'), 'message': 'Сертификат скопирован с закрытыми правами для Xray. Обновление Certbot подключено.'}

def renew_certificates():
    if not XRAY_TLS.is_dir():
        return
    renewed = os.environ.get('RENEWED_LINEAGE')
    if not renewed:
        return
    name = pathlib.Path(renewed).name
    if not (XRAY_TLS / name).is_dir():
        return
    prepare_certificate(name, install_hook=False)
    if run('systemctl', 'is-active', 'xray.service')['ok']:
        run('systemctl', 'restart', 'xray.service', timeout=20, check=True)

# The installed Xray remains the final authority; this matrix mirrors
# Xray 26.11.9 for the transports exposed by the visual editor.
REALITY_NETWORKS = frozenset(('tcp', 'raw', 'grpc', 'xhttp', 'splithttp'))
VISUAL_NETWORKS = REALITY_NETWORKS | frozenset(('kcp', 'mkcp', 'ws', 'websocket', 'httpupgrade'))
REALITY_TARGETS = (
    'www.google.com', 'dl.google.com', 'www.microsoft.com',
    'login.microsoftonline.com', 'www.apple.com', 'www.cloudflare.com',
    'github.com', 'www.wikipedia.org', 'www.mozilla.org',
    'www.adobe.com', 'www.intel.com', 'www.nvidia.com',
    'www.samsung.com', 'www.oracle.com', 'www.amazon.com',
)
REALITY_PROBE_LOCK = threading.Lock()

def validate_stream_compatibility(config):
    for inbound in config.get('inbounds') or []:
        if not isinstance(inbound, dict):
            continue
        stream = inbound.get('streamSettings') or {}
        if not isinstance(stream, dict):
            continue
        network = (stream.get('network') or 'tcp')
        security = (stream.get('security') or 'none')
        if not isinstance(network, str) or not isinstance(security, str):
            continue
        network, security = network.lower(), security.lower()
        tag = str(inbound.get('tag', 'inbound'))[:100]
        if network in VISUAL_NETWORKS and security == 'reality' and network not in REALITY_NETWORKS:
            raise ActionError(f'{tag}: REALITY доступен только для TCP/RAW, XHTTP и gRPC, а не {network}.')

def normalize_reality_host(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 512:
        raise ActionError('Укажите DNS-имя HTTPS-сайта.')
    value = value.strip()
    try:
        # Accept a DNS name, name:443 or an HTTPS URL; only the origin is tested.
        parsed = urllib.parse.urlsplit(value if '://' in value else 'https://' + value)
        if parsed.scheme != 'https' or parsed.username is not None or parsed.password is not None or parsed.port not in (None, 443):
            raise ValueError()
        host = (parsed.hostname or '').rstrip('.').encode('idna').decode('ascii').lower()
        labels = host.split('.')
        if len(host) > 253 or len(labels) < 2 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in labels):
            raise ValueError()
        if labels[-1].isdigit() or labels[-1] in ('localhost', 'local', 'internal', 'invalid', 'test', 'example', 'onion'):
            raise ValueError()
        return host
    except (ValueError, UnicodeError):
        raise ActionError('Нужно публичное DNS-имя или https://URL на порту 443, без логина и пароля.')

def public_address(value):
    addr = ipaddress.ip_address(value.split('%')[0])
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global and not (addr.is_multicast or addr.is_reserved or addr.is_loopback or addr.is_link_local)

def probe_reality_host(host):
    started = time.monotonic()
    def result(ok, reason, **extra):
        return {'host': host, 'ok': ok, 'reason': reason, 'latencyMs': round((time.monotonic() - started) * 1000), **extra}
    try:
        addresses = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    except OSError:
        return result(False, 'DNS: адрес не найден')
    # Never connect to a private or special-use address, including mixed DNS answers.
    if not addresses or any(not public_address(row[4][0]) for row in addresses):
        return result(False, 'DNS: непубличный или специальный IP')
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(['h2'])
    deadline = started + 6
    last_reason = 'TCP: соединение не установлено'
    seen = set()
    for family, kind, proto, _, sockaddr in sorted(addresses, key=lambda row: row[0] != socket.AF_INET):
        if sockaddr in seen:
            continue
        seen.add(sockaddr)
        remaining = deadline - time.monotonic()
        if remaining <= 0 or len(seen) > 4:
            break
        try:
            # Connect to the checked numeric address, not a second DNS lookup.
            with socket.socket(family, kind, proto) as sock:
                sock.settimeout(min(2.5, remaining))
                sock.connect(sockaddr)
                sock.settimeout(max(0.1, min(2.5, deadline - time.monotonic())))
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    if tls.version() != 'TLSv1.3':
                        last_reason = 'TLS 1.3 не согласован'
                        continue
                    if tls.selected_alpn_protocol() != 'h2':
                        last_reason = 'HTTP/2 (ALPN h2) не согласован'
                        continue
                    cert = tls.getpeercert()
                    return result(True, 'TLS 1.3, h2, сертификат проверен',
                                  tlsVersion=tls.version(), alpn='h2',
                                  certificateExpires=cert.get('notAfter', ''),
                                  target=host + ':443', serverName=host)
        except ssl.SSLCertVerificationError:
            last_reason = 'Сертификат не доверен или не соответствует домену'
        except ssl.SSLError:
            last_reason = 'TLS 1.3: ошибка рукопожатия'
        except OSError:
            last_reason = 'TCP/TLS: тайм-аут или соединение отклонено'
    return result(False, last_reason)

def scan_reality_worker(hosts):
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        return list(pool.map(probe_reality_host, hosts))

def scan_reality(request):
    mode = request.get('mode', 'auto')
    if mode == 'auto':
        hosts = list(REALITY_TARGETS)
    elif mode == 'custom':
        hosts = [normalize_reality_host(request.get('host'))]
    else:
        raise ActionError('Неизвестный режим подбора цели.')
    if not REALITY_PROBE_LOCK.acquire(blocking=False):
        raise ActionError('Проверка целей уже выполняется.')
    try:
        # Isolate DNS/SSL worker so even a stuck resolver cannot hold the agent indefinitely.
        try:
            proc = subprocess.run([sys.executable, str(pathlib.Path(__file__).resolve()), '--probe-reality'],
                                  input=json.dumps(hosts), capture_output=True, text=True, timeout=24)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise ActionError('Проверка целей не завершилась за 24 секунды.') from error
        if proc.returncode:
            raise ActionError('Не удалось выполнить проверку TLS-целей.')
        results = json.loads(proc.stdout)
        successful = sorted((item for item in results if item['ok']), key=lambda item: item['latencyMs'])
        # Avoid always choosing the same first domain; choose among the fastest five.
        selected = secrets.choice(successful[:5]) if successful else None
        return {'ok': True, 'results': results, 'selected': selected, 'message': f'Проверено {len(results)}, подходят {len(successful)}.'}
    finally:
        REALITY_PROBE_LOCK.release()

def reality_keys(request):
    binary = shutil.which('xray') or '/usr/local/bin/xray'
    private = request.get('privateKey')
    args = [binary, 'x25519']
    if private is not None:
        if not isinstance(private, str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}', private):
            raise ActionError('Некорректный privateKey.')
        args += ['-i', private]
    result = run(*args, check=True)
    values = {}
    for line in result['message'].splitlines():
        if ':' in line:
            k, v = line.split(':', 1)
            values[k.lower().replace(' ', '')] = v.strip()
    public = values.get('publickey') or values.get('password(publickey)') or values.get('password')
    if not public or not re.fullmatch(r'[A-Za-z0-9_-]{43}', public):
        raise ActionError('Не удалось прочитать публичный ключ Xray.')
    if private is not None:
        return {'ok': True, 'publicKey': public}
    private = values.get('privatekey')
    if not private or not re.fullmatch(r'[A-Za-z0-9_-]{43}', private):
        raise ActionError('Не удалось прочитать приватный ключ Xray.')
    return {'ok': True, 'privateKey': private, 'publicKey': public, 'shortId': secrets.token_hex(8)}

def reality_generate():
    # Keep the older combined endpoint compatible with the previous frontend.
    scan = scan_reality({'mode': 'auto'})
    if not scan['selected']:
        raise ActionError('Не найдена доступная TLS 1.3 / h2 цель.')
    keys = reality_keys({})
    return {**keys, 'target': scan['selected']['target'], 'serverName': scan['selected']['serverName']}

def dispatch(request):
    if not isinstance(request, dict):
        raise ActionError('Некорректный запрос.')
    action = request.get('action')
    if action == 'status': return status()
    if action in ('subscriptions_list','subscription_save'): return subscription_action(request)
    if action == 'update_check': return updater.check()
    if action == 'update_status': return updater.status()
    if action == 'update_start': return updater.start(request.get('sha'))
    if action == 'certificates': return certificate_names()
    if action == 'certificate_prepare':
        with LOCK: return prepare_certificate(request.get('name'))
    if action == 'reality_generate': return reality_generate()
    if action == 'reality_scan': return scan_reality(request)
    if action == 'reality_keypair': return reality_keys({})
    if action == 'reality_public': return reality_keys(request)
    if action == 'telemt_read': return telemt_read()
    if action == 'telemt_apply': return telemt_apply(request)
    if action == 'xray_read':
        if not XRAY_CONFIG.is_file(): raise ActionError('Конфиг Xray не найден.')
        raw = XRAY_CONFIG.read_bytes()
        return {'ok': True, 'content': raw.decode('utf-8'), 'revision': hashlib.sha256(raw).hexdigest()}
    if action == 'xray_validate': return validate_xray(request.get('content'))
    if action == 'xray_apply': return apply_xray(request.get('content'), request.get('revision'))
    if action == 'site_read':
        if not SITE_HTML.is_file(): raise ActionError('HTML сайта не найден.')
        return {'ok': True, 'content': SITE_HTML.read_text(encoding='utf-8')}
    if action == 'site_write': return update_site(request.get('content'))
    if action == 'nginx_test': return run('nginx', '-t', timeout=10)
    if action == 'service':
        name, operation = request.get('name'), request.get('operation')
        if name not in SERVICES: raise ActionError('Служба не разрешена.')
        if operation not in ('start', 'stop', 'restart', 'reload'): raise ActionError('Действие не разрешено.')
        if name == 'nginx' and operation != 'reload': raise ActionError('Nginx: разрешена только перезагрузка конфигурации.')
        if name == 'nginx':
            check = run('nginx', '-t', timeout=10)
            if not check['ok']: raise ActionError(check['message'])
        result = run('systemctl', operation, name, timeout=25)
        if result['ok'] and name != 'nginx' and operation == 'start':
            run('systemctl', 'enable', name, timeout=10)
        return result
    if action == 'logs':
        name = request.get('name')
        if name not in SERVICES and name not in ('mollray-panel', 'mollray-agent'):
            raise ActionError('Журнал не разрешён.')
        result = run('journalctl', '-u', name, '-n', '75', '--no-pager', '--output=short-iso', timeout=10)
        return {'ok': result['ok'], 'content': result['message'][-18000:]}
    raise ActionError('Неизвестная операция.')

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(35)
        raw = self.rfile.readline(MAX_BYTES + 1)
        if not raw or len(raw) > MAX_BYTES:
            reply = {'ok': False, 'error': 'Недопустимый размер запроса.'}
        else:
            try:
                reply = dispatch(json.loads(raw))
            except (ActionError, ValueError, UnicodeError, OSError) as error:
                reply = {'ok': False, 'error': str(error)[:2000]}
            except Exception as error:
                print('Agent unexpected error:', repr(error), flush=True)
                reply = {'ok': False, 'error': 'Внутренняя ошибка агента.'}
        self.wfile.write(json.dumps(reply, ensure_ascii=False).encode('utf-8') + b'\n')

class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

def main():
    SOCKET.parent.mkdir(parents=True, exist_ok=True)
    SOCKET.unlink(missing_ok=True)
    old_umask = os.umask(0o117)
    try:
        with Server(str(SOCKET), Handler) as server:
            group = grp.getgrnam('mollray').gr_gid
            os.chown(SOCKET, 0, group)
            os.chmod(SOCKET, 0o660)
            print('MollRay agent ready', flush=True)
            server.serve_forever()
    finally:
        os.umask(old_umask)
        SOCKET.unlink(missing_ok=True)

if __name__ == '__main__':
    if sys.argv[1:] == ['--probe-reality']:
        hosts = json.load(sys.stdin)
        if not isinstance(hosts, list) or not 1 <= len(hosts) <= len(REALITY_TARGETS):
            raise SystemExit('Invalid probe list')
        print(json.dumps(scan_reality_worker([normalize_reality_host(host) for host in hosts])))
    elif sys.argv[1:] == ['--renew-certificates']:
        renew_certificates()
    else:
        main()
