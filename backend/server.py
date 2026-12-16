#!/usr/bin/env python3
"""Authenticated developer-only interface for MollRay; listener is loopback-only."""
import base64
import io
import hashlib
import hmac
import http.cookies
import http.server
import json
import os
import pathlib
import secrets
import socket
import socketserver
import threading
import time
import urllib.parse

LOGIN = os.environ['MOLLRAY_PANEL_LOGIN']
SALT_HEX, KEY_HEX = os.environ['MOLLRAY_PANEL_HASH'].split(':', 1)
SALT = bytes.fromhex(SALT_HEX)
PASSWORD_KEY = bytes.fromhex(KEY_HEX)
BASE = os.environ['MOLLRAY_PANEL_PATH']
PORT = int(os.environ['MOLLRAY_PANEL_PORT'])
ROOT = pathlib.Path('/opt/mollray/frontend')
AGENT_SOCKET = '/run/mollray/agent.sock'
SESSIONS = {}
ATTEMPTS = {}
ACCESS_LOCK = threading.Lock()
LOGIN_HTML = '''<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>MollRay — вход</title><style>body{font:16px system-ui;background:#0b1019;color:#e8eef8;display:grid;place-items:center;min-height:100vh;margin:0}form{background:#131c2a;padding:36px;border:1px solid #253247;border-radius:16px;width:min(420px,90vw);display:grid;gap:14px}h1{color:#70e1c0}input,button{padding:13px;border-radius:8px;font:inherit}input{background:#0b1019;color:#e8eef8;border:1px solid #253247}button{background:#70e1c0;color:#09241e;border:0;font-weight:700;cursor:pointer}.error{color:#ff9d9d}</style></head><body><form method="post"><h1>◈ MollRay</h1><p>Панель разработчика</p><input name="login" placeholder="Логин" autocomplete="username" required><input name="password" placeholder="Пароль" type="password" autocomplete="current-password" required><button type="submit">Войти</button><p class="error">{error}</p></form></body></html>'''

class AgentError(Exception):
    pass

def ask_agent(payload):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(35)
            sock.connect(AGENT_SOCKET)
            sock.sendall(json.dumps(payload, ensure_ascii=False).encode('utf-8') + b'\n')
            result = bytearray()
            while b'\n' not in result:
                chunk = sock.recv(65536)
                if not chunk: break
                result.extend(chunk)
                if len(result) > 400_000: raise AgentError('Слишком длинный ответ агента.')
        if not result: raise AgentError('Агент недоступен.')
        return json.loads(result.split(b'\n', 1)[0])
    except (OSError, ValueError) as error:
        raise AgentError(f'Агент не отвечает: {type(error).__name__}') from error

def get_session(cookie_header):
    cookie = http.cookies.SimpleCookie()
    try: cookie.load(cookie_header or '')
    except Exception: return None
    token = cookie.get('mollray_session')
    if not token: return None
    with ACCESS_LOCK:
        record = SESSIONS.get(token.value)
        if not record: return None
        if record['expires'] < time.time():
            SESSIONS.pop(token.value, None)
            return None
        return record

class Threaded(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'
    def respond(self, code, body=b'', kind='text/html; charset=utf-8', extra=None):
        self.send_response(code)
        for k, v in {'Content-Type': kind, 'Content-Length': str(len(body)), 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin', 'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'"}.items():
            self.send_header(k, v)
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)
    def jsend(self, code, data):
        self.respond(code, json.dumps(data, ensure_ascii=False).encode('utf-8'), 'application/json; charset=utf-8')
    def session(self):
        return get_session(self.headers.get('Cookie'))
    def route(self):
        pathname = urllib.parse.urlsplit(self.path).path
        if not pathname.startswith(BASE): return None
        return pathname[len(BASE):]
    def do_GET(self):
        suffix = self.route()
        if suffix is None: return self.respond(404, b'Not found', 'text/plain; charset=utf-8')
        session = self.session()
        if suffix.startswith('api/'):
            if not session: return self.jsend(401, {'ok': False, 'error': 'Нужна авторизация.'})
            route = suffix[4:]
            if route == 'session': return self.jsend(200, {'ok': True, 'csrf': session['csrf']})
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            params = {'certificates': {'action': 'certificates'}, 'telemt': {'action': 'telemt_read'}, 'status': {'action': 'status'}, 'xray': {'action': 'xray_read'}, 'site': {'action': 'site_read'}, 'logs': {'action': 'logs', 'name': query.get('service', ['xray'])[0]}}
            if route not in params: return self.jsend(404, {'ok': False, 'error': 'Адрес не найден.'})
            try: result = ask_agent(params[route])
            except AgentError as error: return self.jsend(503, {'ok': False, 'error': str(error)})
            return self.jsend(200 if result.get('ok') else 400, result)
        if not session:
            return self.respond(200, LOGIN_HTML.replace('{error}', '').encode('utf-8'))
        if suffix == 'logout':
            raw_cookie = http.cookies.SimpleCookie()
            try: raw_cookie.load(self.headers.get('Cookie', ''))
            except Exception: pass
            with ACCESS_LOCK:
                token = raw_cookie.get('mollray_session')
                if token: SESSIONS.pop(token.value, None)
            cookie = self.make_cookie('', maxage=0)
            return self.respond(303, b'', extra={'Location': BASE, 'Set-Cookie': cookie})
        files = {'': ('index.html', 'text/html; charset=utf-8'), 'index.html': ('index.html', 'text/html; charset=utf-8'), 'style.css': ('style.css', 'text/css; charset=utf-8'), 'app.js': ('app.js', 'application/javascript; charset=utf-8')}
        if suffix not in files: return self.respond(404, b'Not found', 'text/plain; charset=utf-8')
        name, kind = files[suffix]
        try: data = (ROOT / name).read_bytes()
        except OSError: return self.respond(503, b'Frontend not found', 'text/plain; charset=utf-8')
        return self.respond(200, data, kind)
    def make_cookie(self, value, maxage=None):
        cookie = http.cookies.SimpleCookie()
        cookie['mollray_session'] = value
        cookie['mollray_session']['path'] = BASE
        cookie['mollray_session']['httponly'] = True
        cookie['mollray_session']['secure'] = True
        cookie['mollray_session']['samesite'] = 'Strict'
        if maxage is not None: cookie['mollray_session']['max-age'] = maxage
        return cookie.output(header='').strip()
    def read_body(self):
        try: length = int(self.headers.get('Content-Length', '0'))
        except ValueError: raise ValueError('Content-Length неверный.')
        if length < 1 or length > 250_000: raise ValueError('Неверный размер запроса.')
        return self.rfile.read(length)
    def same_origin(self):
        origin = self.headers.get('Origin')
        if not origin: return True
        host = self.headers.get('Host', '')
        return origin == 'https://' + host
    def do_POST(self):
        suffix = self.route()
        if suffix is None: return self.respond(404, b'Not found', 'text/plain; charset=utf-8')
        if not self.same_origin(): return self.jsend(403, {'ok': False, 'error': 'Проверка Origin не пройдена.'})
        if suffix == '':
            with ACCESS_LOCK:
                now = time.time()
                key = self.headers.get('X-Real-IP', self.client_address[0])[:100]
                stamps = [t for t in ATTEMPTS.get(key, []) if t > now - 600]
                if len(stamps) >= 8:
                    ATTEMPTS[key] = stamps
                    return self.respond(429, LOGIN_HTML.replace('{error}', 'Слишком много попыток. Повторите позже.').encode('utf-8'))
                stamps.append(now)
                ATTEMPTS[key] = stamps
            try:
                raw = self.read_body()
                if self.headers.get('Content-Type', '').split(';')[0].strip() != 'application/x-www-form-urlencoded': raise ValueError('Неверный тип данных.')
                fields = urllib.parse.parse_qs(raw.decode('utf-8', 'replace'))
                user = fields.get('login', [''])[0]
                password = fields.get('password', [''])[0]
            except ValueError:
                return self.respond(400, LOGIN_HTML.replace('{error}', 'Некорректный запрос.').encode('utf-8'))
            computed = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), SALT, 600_000)
            if not (hmac.compare_digest(user, LOGIN) and hmac.compare_digest(computed, PASSWORD_KEY)):
                return self.respond(401, LOGIN_HTML.replace('{error}', 'Неверные данные.').encode('utf-8'))
            token = secrets.token_urlsafe(32)
            with ACCESS_LOCK:
                SESSIONS[token] = {'expires': time.time() + 8 * 3600, 'csrf': secrets.token_urlsafe(32)}
                ATTEMPTS.pop(key, None)
            return self.respond(303, b'', extra={'Location': BASE, 'Set-Cookie': self.make_cookie(token)})
        if not suffix.startswith('api/'): return self.jsend(404, {'ok': False, 'error': 'Адрес не найден.'})
        session = self.session()
        if not session: return self.jsend(401, {'ok': False, 'error': 'Нужна авторизация.'})
        if not hmac.compare_digest(self.headers.get('X-MollRay-CSRF', ''), session['csrf']):
            return self.jsend(403, {'ok': False, 'error': 'CSRF token неверный.'})
        if self.headers.get('Content-Type', '').split(';')[0].strip() != 'application/json':
            return self.jsend(415, {'ok': False, 'error': 'Нужен JSON.'})
        try:
            request = json.loads(self.read_body())
            if not isinstance(request, dict): raise ValueError('Ожидался JSON-объект.')
        except (ValueError, UnicodeError) as error:
            return self.jsend(400, {'ok': False, 'error': str(error)})
        if suffix == 'api/qr':
            value = request.get('value')
            if not isinstance(value, str) or not value or len(value.encode('utf-8')) > 1800:
                return self.jsend(400, {'ok': False, 'error': 'Ссылка должна занимать не более 1800 байт.'})
            try:
                import qrcode
                import qrcode.image.svg
                img = qrcode.make(value, image_factory=qrcode.image.svg.SvgPathImage, box_size=6, border=4)
                output = io.BytesIO()
                img.save(output)
                return self.jsend(200, {'ok': True, 'image': 'data:image/svg+xml;base64,' + base64.b64encode(output.getvalue()).decode('ascii')})
            except ImportError:
                return self.jsend(503, {'ok': False, 'error': 'Для QR-кодов установите python3-qrcode на VPS.'})
            except qrcode.exceptions.DataOverflowError:
                return self.jsend(400, {'ok': False, 'error': 'Ссылка слишком длинная для QR.'})
        paths = {'certificate/prepare': 'certificate_prepare', 'reality/generate': 'reality_generate', 'reality/scan': 'reality_scan', 'reality/keypair': 'reality_keypair', 'reality/public': 'reality_public', 'telemt/apply': 'telemt_apply', 'xray/validate': 'xray_validate', 'xray/apply': 'xray_apply', 'site/save': 'site_write', 'nginx/test': 'nginx_test', 'service': 'service'}
        action = paths.get(suffix[4:])
        if not action: return self.jsend(404, {'ok': False, 'error': 'Операция не найдена.'})
        payload = {'action': action}
        if action == 'reality_public': payload['privateKey'] = request.get('privateKey')
        if action == 'reality_scan':
            payload['mode'] = request.get('mode', 'auto')
            payload['host'] = request.get('host')
        if action == 'certificate_prepare': payload['name'] = request.get('name')
        if action == 'telemt_apply':
            for key in ('domain', 'port', 'secret', 'users'): payload[key] = request.get(key)
        if action in ('xray_validate', 'xray_apply', 'site_write'): payload['content'] = request.get('content')
        if action == 'xray_apply': payload['revision'] = request.get('revision')
        if action == 'service':
            payload['name'] = request.get('name')
            payload['operation'] = request.get('operation')
        try: result = ask_agent(payload)
        except AgentError as error: return self.jsend(503, {'ok': False, 'error': str(error)})
        return self.jsend(200 if result.get('ok') else 400, result)
    def log_message(self, *args):
        pass

if __name__ == '__main__':
    if not BASE.startswith('/') or not BASE.endswith('/') or BASE.count('/') < 3:
        raise SystemExit('MOLLRAY_PANEL_PATH неверный.')
    with Threaded(('127.0.0.1', PORT), Handler) as httpd:
        print('MollRay UI listening on 127.0.0.1:' + str(PORT), flush=True)
        httpd.serve_forever()
