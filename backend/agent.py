#!/usr/bin/env python3
"""Privileged local agent. Only allowlisted operations over a group-owned Unix socket."""
import json
import re
import tomllib
import secrets
import os
import pathlib
import grp
import shutil
import socketserver
import stat
import subprocess
import tempfile
import threading
from datetime import datetime, timezone

SOCKET = pathlib.Path('/run/mollray/agent.sock')
XRAY_CONFIG = pathlib.Path('/usr/local/etc/xray/config.json')
SITE_HTML = pathlib.Path('/var/www/mollray/index.html')
BACKUPS = pathlib.Path('/var/lib/mollray/backups')
SERVICES = ('nginx', 'xray', 'telemt')
LOCK = threading.Lock()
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

def apply_xray(config):
    tested = validate_xray(config)
    if not tested['ok']:
        raise ActionError('Xray отклонил конфигурацию: ' + tested['message'])
    with LOCK:
        previous = XRAY_CONFIG.read_bytes() if XRAY_CONFIG.exists() else None
        backup = make_backup(XRAY_CONFIG, 'xray')
        atomic_write(XRAY_CONFIG, config.encode('utf-8'))
        result = run('systemctl', 'restart', 'xray', timeout=20)
        if not result['ok']:
            if previous is None:
                XRAY_CONFIG.unlink(missing_ok=True)
            else:
                atomic_write(XRAY_CONFIG, previous)
            run('systemctl', 'restart', 'xray', timeout=20)
            raise ActionError('Xray не запустился; конфигурация восстановлена. ' + result['message'])
    # Applying a valid config also enables Xray after reboot; the initial installer leaves it disabled.
    run('systemctl', 'enable', 'xray', timeout=10)
    return {'ok': True, 'message': 'Конфигурация применена, Xray перезапущен.', 'backup': backup}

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
    return {'ok': True, 'services': result, 'xray_config_exists': XRAY_CONFIG.is_file(), 'site_exists': SITE_HTML.is_file()}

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
    if not isinstance(secret, str) or not re.fullmatch(r'[0-9a-fA-F]{32}', secret):
        raise ActionError('Секрет: 32 шестнадцатеричных символа.')
    with LOCK:
        current = telemt_read()
        raw = current['content']
        for section, key, value in [('server', 'port', str(port)), ('censorship', 'tls_domain', json.dumps(domain)), ('access.users', 'hello', json.dumps(secret.lower()))]:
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
        tomllib.loads(raw)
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

def dispatch(request):
    if not isinstance(request, dict):
        raise ActionError('Некорректный запрос.')
    action = request.get('action')
    if action == 'status': return status()
    if action == 'telemt_read': return telemt_read()
    if action == 'telemt_apply': return telemt_apply(request)
    if action == 'xray_read':
        if not XRAY_CONFIG.is_file(): raise ActionError('Конфиг Xray не найден.')
        return {'ok': True, 'content': XRAY_CONFIG.read_text(encoding='utf-8')}
    if action == 'xray_validate': return validate_xray(request.get('content'))
    if action == 'xray_apply': return apply_xray(request.get('content'))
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
    main()

            match = re.search(pattern, raw)
            if not match:
                raise ActionError('Не найдена секция ' + section)
            start = match.end()
            end_match = re.search(r'(?m)^\s*\[', raw[start:])
            end = start + end_match.start() if end_match else len(raw)
            body = raw[start:end]
            body, count = re.subn(r'(?m)^[ \t]*' + key + r'[ \t]*=.*
    if not isinstance(request, dict):
        raise ActionError('Некорректный запрос.')
    action = request.get('action')
    if action == 'status': return status()
    if action == 'xray_read':
        if not XRAY_CONFIG.is_file(): raise ActionError('Конфиг Xray не найден.')
        return {'ok': True, 'content': XRAY_CONFIG.read_text(encoding='utf-8')}
    if action == 'xray_validate': return validate_xray(request.get('content'))
    if action == 'xray_apply': return apply_xray(request.get('content'))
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
    main()
, key + ' = ' + value, body)
            if not count: body = '\n' + key + ' = ' + value + '\n' + body
            raw = raw[:start] + body + raw[end:]
        tomllib.loads(raw)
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

def dispatch(request):
    if not isinstance(request, dict):
        raise ActionError('Некорректный запрос.')
    action = request.get('action')
    if action == 'status': return status()
    if action == 'xray_read':
        if not XRAY_CONFIG.is_file(): raise ActionError('Конфиг Xray не найден.')
        return {'ok': True, 'content': XRAY_CONFIG.read_text(encoding='utf-8')}
    if action == 'xray_validate': return validate_xray(request.get('content'))
    if action == 'xray_apply': return apply_xray(request.get('content'))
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
    main()
