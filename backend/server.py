#!/usr/bin/env python3
"""Authenticated developer-only interface for mollray; listener is loopback-only."""
import base64
import io
import ipaddress
import vault
import hashlib
import html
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
import urllib.request
import urllib.error
import metrics
import subscriptions

LOGIN = os.environ['MOLLRAY_PANEL_LOGIN']
SALT_HEX, KEY_HEX = os.environ['MOLLRAY_PANEL_HASH'].split(':', 1)
SALT = bytes.fromhex(SALT_HEX)
PASSWORD_KEY = bytes.fromhex(KEY_HEX)
BASE = os.environ['MOLLRAY_PANEL_PATH']
PORT = int(os.environ['MOLLRAY_PANEL_PORT'])
SITE_DOMAIN = os.environ.get('MOLLRAY_SITE_DOMAIN','')
ROOT = pathlib.Path('/opt/mollray/frontend')
AGENT_SOCKET = '/run/mollray/agent.sock'
SESSIONS = {}
ATTEMPTS = {}
ACCESS_LOCK = threading.Lock()
LOGIN_HTML = '''<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>mollray — Вход</title>
  <link rel="stylesheet" href="{base}style.css">
</head>
<body class="login-page">
  <header class="login-header">
    <div class="brand">◈ mollray <small>DEVELOPER</small></div>
    <span class="login-header-caption">Панель управления</span>
  </header>
  <main class="login-main">
    <section class="box login-card" aria-labelledby="login-title">
      <div class="login-card-heading">
        <h1 id="login-title">Вход в панель</h1>
        <p class="muted">Введите логин и пароль администратора.</p>
      </div>
      {error}
      <form method="post" action="{base}" class="login-form">
        <label class="field" for="login">
          <span>Логин</span>
          <input id="login" name="login" type="text" autocomplete="username" autocapitalize="none" autocorrect="off" spellcheck="false" required>
        </label>
        <label class="field" for="password">
          <span>Пароль</span>
          <input id="password" name="password" type="password" autocomplete="current-password" required>
        </label>
        <button type="submit" class="primary">Войти</button>
      </form>
    </section>
    <p class="login-footer muted">mollray · Developer</p>
  </main>
</body>
</html>'''

def login_page(error=''):
    # No reflected credentials or request URL in the document.
    message = '<p class="alert error login-error" role="alert">'+html.escape(error)+'</p>' if error else ''
    return LOGIN_HTML.replace('{base}',html.escape(BASE,quote=True)).replace('{error}',message).encode('utf-8')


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

def encrypted_subscription(request):
    record=next((r for r in subscriptions.load() if r['id']==request.get('id')),None)
    if not record:
        raise ValueError('Подписка отсутствует.')
    if not SITE_DOMAIN or not SITE_DOMAIN.isascii() or any(c in SITE_DOMAIN for c in '/:@?#'):
        raise ValueError('Не настроен публичный домен.')
    url='https://'+SITE_DOMAIN+record['path']
    format=request.get('format','links')
    if format not in ('links','json'): raise ValueError('Неизвестный формат подписки.')
    query={}
    if format=='json': query['format']='json'
    if request.get('node'):
        node=request['node']
        if not isinstance(node,str) or node not in record['tags']: raise ValueError('Подключение не найдено.')
        query['node']=node
    if query: url+='?'+urllib.parse.urlencode(query)
    provider=request.get('provider')
    if provider=='incy':
        from incy_link_encoder import encrypt_link
        return {'ok':True,'link':encrypt_link(url,name=record['name'])}
    if provider=='happ4':
        # Official, deprecated RSA-4096 format; local fallback, never mislabeled as crypt5.
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        public=serialization.load_pem_public_key(b"""-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAlBetA0wjbaj+h7oJ/d/h
pNrXvAcuhOdFGEFcfCxSWyLzWk4SAQ05gtaEGZyetTax2uqagi9HT6lapUSUe2S8
nMLJf5K+LEs9TYrhhBdx/B0BGahA+lPJa7nUwp7WfUmSF4hir+xka5ApHjzkAQn6
cdG6FKtSPgq1rYRPd1jRf2maEHwiP/e/jqdXLPP0SFBjWTMt/joUDgE7v/IGGB0L
Q7mGPAlgmxwUHVqP4bJnZ//5sNLxWMjtYHOYjaV+lixNSfhFM3MdBndjpkmgSfmg
D5uYQYDL29TDk6Eu+xetUEqry8ySPjUbNWdDXCglQWMxDGjaqYXMWgxBA1UKjUBW
wbgr5yKTJ7mTqhlYEC9D5V/LOnKd6pTSvaMxkHXwk8hBWvUNWAxzAf5JZ7EVE3jt
0j682+/hnmL/hymUE44yMG1gCcWvSpB3BTlKoMnl4yrTakmdkbASeFRkN3iMRewa
IenvMhzJh1fq7xwX94otdd5eLB2vRFavrnhOcN2JJAkKTnx9dwQwFpGEkg+8U613
+Tfm/f82l56fFeoFN98dD2mUFLFZoeJ5CG81ZeXrH83niI0joX7rtoAZIPWzq3Y1
Zb/Zq+kK2hSIhphY172Uvs8X2Qp2ac9UoTPM71tURsA9IvPNvUwSIo/aKlX5KE3I
VE0tje7twWXL5Gb1sfcXRzsCAwEAAQ==
-----END PUBLIC KEY-----""")
        encrypted=public.encrypt(url.encode('utf-8'),padding.PKCS1v15())
        return {'ok':True,'link':'happ://crypt4/'+base64.b64encode(encrypted).decode('ascii')}
    if provider!='happ' or request.get('consent') is not True:
        raise ValueError('Для Happ нужно подтвердить передачу URL официальному сервису.')
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):
            return None
    req=urllib.request.Request('https://crypto.happ.su/api-v2.php',
        data=json.dumps({'url':url}).encode(),headers={'Content-Type':'application/json','Accept':'application/json, text/plain, */*','User-Agent':'mollray/0.6'},method='POST')
    try:
        # Only the selected public subscription URL is sent; never keys or admin URL.
        with urllib.request.build_opener(NoRedirect()).open(req,timeout=12) as response:
            raw=response.read(32769)
        if len(raw)>32768: raise ValueError()
        data=raw.decode().strip()
        try: data=json.loads(data)
        except ValueError: pass
        def links(value):
            if isinstance(value,str):
                if value.startswith('happ://crypt5/') and len(value)<=8192 and not any(c.isspace() for c in value):
                    yield value
            elif isinstance(value,dict):
                for v in value.values(): yield from links(v)
            elif isinstance(value,list):
                for v in value: yield from links(v)
        link=next(links(data),None)
        if not link:
            raise ValueError('Happ вернул ответ без crypt5. Можно выбрать локальный crypt4.')
        return {'ok':True,'link':link}
    except urllib.error.HTTPError as error:
        raise ValueError(f'Happ API: HTTP {error.code}. Можно выбрать локальный crypt4.') from error
    except (OSError,RecursionError) as error:
        raise ValueError('Happ API недоступен: '+type(error).__name__+'. Можно выбрать локальный crypt4.') from error

AUDIT=pathlib.Path('/var/lib/mollray-audit/events')
AUDIT_LOCK=threading.Lock()
SESSION_LIMIT=32

def audit(event,status,ip):
    record={'time':int(time.time()),'event':event,'code':status,'ip':ip}
    try:
        with AUDIT_LOCK:
            line=vault.seal(json.dumps(record).encode(),'audit')+b'\n'
            if AUDIT.exists() and AUDIT.stat().st_size>=262144:
                AUDIT.replace(AUDIT.with_suffix('.previous'))
            fd=os.open(AUDIT,os.O_APPEND|os.O_CREAT|os.O_WRONLY|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'ab') as stream: stream.write(line)
    except (OSError,ValueError):
        print('mollray: журнал действий недоступен',flush=True)

def recent_events():
    with AUDIT_LOCK:
        lines=[]
        for path in (AUDIT.with_suffix('.previous'),AUDIT):
            if path.exists(): lines.extend(path.read_bytes().splitlines())
        return [json.loads(vault.unseal(line,'audit')) for line in reversed(lines[-100:])]

def prune(now):
    for token,row in list(SESSIONS.items()):
        if row['expires']<=now: del SESSIONS[token]
    for ip,stamps in list(ATTEMPTS.items()):
        if not stamps or stamps[-1]<=now-600: del ATTEMPTS[ip]

def client_ip(handler):
    try: return str(ipaddress.ip_address(handler.headers.get('X-Real-IP',handler.client_address[0])))
    except ValueError: return handler.client_address[0]

def session_key(token):
    return hashlib.sha256(token.encode()).digest()

def security_state(current):
    with ACCESS_LOCK:
        prune(time.time())
        rows=[{**{k:r[k] for k in ('id','ip','created','last','expires','device')},'current':r is current}
              for r in SESSIONS.values()]
    report=ROOT.parent/'dependency-report'
    packages=report.read_text().split() if report.is_file() else []
    try: return {'ok':True,'sessions':rows,'events':recent_events(),'packages':packages}
    except (OSError,ValueError):
        return {'ok':True,'sessions':rows,'events':[],'warning':'Не удалось проверить журнал действий.'}


def get_session(cookie_header):
    cookie = http.cookies.SimpleCookie()
    try: cookie.load(cookie_header or '')
    except Exception: return None
    token = cookie.get('mollray_session')
    if not token: return None
    with ACCESS_LOCK:
        record = SESSIONS.get(session_key(token.value))
        if not record: return None
        if record['expires'] < time.time():
            SESSIONS.pop(session_key(token.value), None)
            return None
        record['last']=int(time.time())
        return record

class Threaded(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'
    def respond(self, code, body=b'', kind='text/html; charset=utf-8', extra=None):
        if getattr(self,'audit_event',None):
            audit(self.audit_event,code,client_ip(self))
        self.send_response(code)
        for k, v in {'Content-Type': kind, 'Content-Length': str(len(body)), 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer', 'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'"}.items():
            self.send_header(k, v)
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD': self.wfile.write(body)
    def jsend(self, code, data):
        self.respond(code, json.dumps(data, ensure_ascii=False).encode('utf-8'), 'application/json; charset=utf-8')
    def session(self):
        return get_session(self.headers.get('Cookie'))
    def route(self):
        pathname = urllib.parse.urlsplit(self.path).path
        if not pathname.startswith(BASE): return None
        return pathname[len(BASE):]
    def public_feed(self):
        # This marker is overwritten by nginx in the dedicated public named
        # location. It always disables all administrative routing.
        parsed=urllib.parse.urlsplit(self.path)
        path=parsed.path
        if not path.isascii():
            return self.respond(404,b'Not found','text/plain; charset=utf-8')
        try: record=subscriptions.find_public(path)
        except (OSError,ValueError):
            return self.respond(503,b'Unavailable','text/plain; charset=utf-8')
        if not record: return self.respond(404,b'Not found','text/plain; charset=utf-8')
        query=urllib.parse.parse_qs(parsed.query)
        if 'node' in query:
            try:
                if len(query['node'])!=1: raise ValueError()
                record=subscriptions.select_feed_node(record,query['node'][0])
            except (ValueError,TypeError,KeyError):
                return self.respond(404,b'Not found','text/plain; charset=utf-8')
        title='base64:'+base64.b64encode(record['name'].encode()).decode()
        headers={'profile-title':title,'profile-update-interval':'12','subscription-userinfo':subscriptions.usage_header(record)}
        json_format=urllib.parse.parse_qs(parsed.query).get('format')==['json']
        reason=subscriptions.limit_reason(record)
        if record.get('hwidLimit',0):
            headers['subscription-always-hwid-enable']='true'
            if not reason:
                try:
                    access=ask_agent({'action':'subscription_access','path':path,'hwid':self.headers.get('X-HWID',''),
                                      'head':self.command=='HEAD'})
                    if not access.get('ok'): raise AgentError('Device enrollment unavailable')
                    reason=access.get('reason')
                except AgentError:
                    return self.respond(503,b'Unavailable','text/plain; charset=utf-8')
            if reason=='Превышен лимит HWID':
                headers['x-hwid-max-devices-reached']='true'
        if reason:
            body=subscriptions.warning_feed(reason,json_format)
            kind='application/json; charset=utf-8' if json_format else 'text/plain; charset=utf-8'
            return self.respond(200,body,kind,headers)
        if json_format:
            try: body=subscriptions.json_feed(record)
            except (ValueError,TypeError,KeyError,UnicodeError):
                return self.respond(503,b'JSON subscription unavailable','text/plain; charset=utf-8')
            return self.respond(200,body,'application/json; charset=utf-8',headers)
        try:
            routing=subscriptions.ordinary_routing(record,'incy' if 'incy' in self.headers.get('User-Agent','').lower() else 'happ')
            if routing: headers['routing']=routing
        except (ValueError,OSError,TypeError,KeyError):
            return self.respond(200,subscriptions.warning_feed('Выберите JSON-подписку для этой маршрутизации'),'text/plain; charset=utf-8',headers)
        return self.respond(200,record['feed'].encode('ascii'),'text/plain; charset=utf-8',headers)
    def do_HEAD(self):
        if self.headers.get('X-MollRay-Public')=='1': return self.public_feed()
        return self.respond(404,b'Not found','text/plain; charset=utf-8')
    def do_GET(self):
        if self.headers.get('X-MollRay-Public')=='1': return self.public_feed()
        suffix = self.route()
        if suffix is None: return self.respond(404, b'Not found', 'text/plain; charset=utf-8')
        session = self.session()
        if suffix.startswith('api/'):
            if not session: return self.jsend(401, {'ok': False, 'error': 'Нужна авторизация.'})
            route = suffix[4:]
            if route == 'session': return self.jsend(200, {'ok': True, 'csrf': session['csrf']})
            if route == 'security': return self.jsend(200,security_state(session))
            if route == 'metrics':
                try: return self.jsend(200,metrics.sample())
                except (OSError,ValueError,KeyError) as error: return self.jsend(503,{'ok':False,'error':'Не удалось прочитать метрики Linux.'})
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            params = {'routing/workspace': {'action':'workspace_read'}, 'vpn': {'action':'vpn_read'}, 'profiles': {'action':'profiles_list'}, 'routing': {'action':'routing_read'}, 'xray/health': {'action':'xray_health'}, 'egress': {'action':'egress_read'}, 'integrations': {'action':'integrations'}, 'subscriptions': {'action':'subscriptions_list'}, 'update/check': {'action':'update_check'}, 'update/status': {'action':'update_status'}, 'certificates': {'action': 'certificates'}, 'telemt': {'action': 'telemt_read'}, 'status': {'action': 'status'}, 'xray': {'action': 'xray_read'}, 'site': {'action': 'site_read'}, 'logs': {'action': 'logs', 'name': query.get('service', ['xray'])[0]}}
            if route not in params: return self.jsend(404, {'ok': False, 'error': 'Адрес не найден.'})
            try: result = ask_agent(params[route])
            except AgentError as error: return self.jsend(503, {'ok': False, 'error': str(error)})
            return self.jsend(200 if result.get('ok') else 400, result)
        # The shared stylesheet contains only static presentation, no private
        # data. Keep application JS and every management endpoint authenticated.
        if not session:
            if suffix == 'style.css':
                try: data = (ROOT / 'style.css').read_bytes()
                except OSError: return self.respond(503, b'Frontend not found', 'text/plain; charset=utf-8')
                return self.respond(200, data, 'text/css; charset=utf-8')
            if suffix in ('','index.html','logout'):
                return self.respond(200, login_page())
            return self.respond(404, b'Not found', 'text/plain; charset=utf-8')
        if suffix == 'logout':
            self.audit_event='logout'
            raw_cookie = http.cookies.SimpleCookie()
            try: raw_cookie.load(self.headers.get('Cookie', ''))
            except Exception: pass
            with ACCESS_LOCK:
                token = raw_cookie.get('mollray_session')
                if token: SESSIONS.pop(session_key(token.value), None)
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
        if self.headers.get('X-MollRay-Public')=='1': return self.respond(404,b'Not found','text/plain; charset=utf-8')
        suffix = self.route()
        if suffix is None: return self.respond(404, b'Not found', 'text/plain; charset=utf-8')
        if not self.same_origin(): return self.jsend(403, {'ok': False, 'error': 'Проверка Origin не пройдена.'})
        if suffix == '':
            self.audit_event='login'
            with ACCESS_LOCK:
                now = time.time()
                prune(now)
                key=client_ip(self)
                if key not in ATTEMPTS and len(ATTEMPTS)>=4096:
                    return self.respond(429,login_page('Слишком много попыток. Повторите позже.'))
                stamps = [t for t in ATTEMPTS.get(key, []) if t > now - 600]
                if len(stamps) >= 8:
                    ATTEMPTS[key] = stamps
                    return self.respond(429, login_page('Слишком много попыток. Повторите позже.'))
                stamps.append(now)
                ATTEMPTS[key] = stamps
            try:
                raw = self.read_body()
                if self.headers.get('Content-Type', '').split(';')[0].strip() != 'application/x-www-form-urlencoded': raise ValueError('Неверный тип данных.')
                fields = urllib.parse.parse_qs(raw.decode('utf-8', 'replace'))
                user = fields.get('login', [''])[0]
                password = fields.get('password', [''])[0]
            except ValueError:
                return self.respond(400, login_page('Некорректный запрос.'))
            computed = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), SALT, 600_000)
            if not (hmac.compare_digest(user.encode('utf-8'), LOGIN.encode('utf-8')) and hmac.compare_digest(computed, PASSWORD_KEY)):
                return self.respond(401, login_page('Неверные данные.'))
            token = secrets.token_urlsafe(32)
            with ACCESS_LOCK:
                if len(SESSIONS)>=SESSION_LIMIT:
                    del SESSIONS[min(SESSIONS,key=lambda k:SESSIONS[k]['last'])]
                now=int(time.time())
                SESSIONS[session_key(token)]={'id':secrets.token_hex(16),'created':now,'last':now,
                    'expires':now+8*3600,'csrf':secrets.token_urlsafe(32),'ip':key,
                    'device':self.headers.get('User-Agent','')[:140]}
                ATTEMPTS.pop(key, None)
            return self.respond(303, b'', extra={'Location': BASE, 'Set-Cookie': self.make_cookie(token)})
        if not suffix.startswith('api/'): return self.jsend(404, {'ok': False, 'error': 'Адрес не найден.'})
        session = self.session()
        if not session: return self.jsend(401, {'ok': False, 'error': 'Нужна авторизация.'})
        self.audit_event='request'
        csrf=self.headers.get('X-MollRay-CSRF','')
        if not csrf.isascii() or not hmac.compare_digest(csrf,session['csrf']):
            return self.jsend(403, {'ok': False, 'error': 'CSRF token неверный.'})
        if self.headers.get('Content-Type', '').split(';')[0].strip() != 'application/json':
            return self.jsend(415, {'ok': False, 'error': 'Нужен JSON.'})
        try:
            request = json.loads(self.read_body())
            if not isinstance(request, dict): raise ValueError('Ожидался JSON-объект.')
        except (ValueError, UnicodeError) as error:
            return self.jsend(400, {'ok': False, 'error': str(error)})
        if suffix=='api/security/revoke':
            target=request.get('id')
            self.audit_event='revoke_others' if target=='others' else 'revoke_session'
            with ACCESS_LOCK:
                if not any(row is session for row in SESSIONS.values()):
                    return self.jsend(401,{'ok':False,'error':'Сессия истекла.'})
                remove=[k for k,row in SESSIONS.items() if row is not session and target in ('others',row['id'])]
                if not remove and target!='others':
                    return self.jsend(404,{'ok':False,'error':'Другая сессия не найдена.'})
                for k in remove: del SESSIONS[k]
            return self.jsend(200,{'ok':True,'message':'Завершено сессий — '+str(len(remove))})
        if suffix == 'api/subscription/crypto':
            self.audit_event='subscription_crypto'
            try: return self.jsend(200,encrypted_subscription(request))
            except (ValueError,OSError) as error: return self.jsend(400,{'ok':False,'error':str(error)})
            except ImportError: return self.jsend(503,{'ok':False,'error':'Не установлен официальный кодировщик INCY или python3-cryptography.'})
        if suffix == 'api/qr':
            self.audit_event='qr'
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
        paths = {'routing/workspace/validate':'workspace_validate','routing/workspace/apply':'workspace_apply','vpn/action': 'vpn_action', 'profiles/save': 'profiles_save', 'routing/validate': 'routing_validate', 'routing/apply': 'routing_apply', 'integrations/start': 'integrations_start', 'egress/apply': 'egress_apply', 'subscription/save': 'subscription_save', 'update/start': 'update_start', 'certificate/prepare': 'certificate_prepare', 'reality/generate': 'reality_generate', 'reality/scan': 'reality_scan', 'reality/keypair': 'reality_keypair', 'reality/public': 'reality_public', 'telemt/apply': 'telemt_apply', 'xray/validate': 'xray_validate', 'xray/apply': 'xray_apply', 'site/save': 'site_write', 'nginx/test': 'nginx_test', 'service': 'service'}
        action = paths.get(suffix[4:])
        if not action: return self.jsend(404, {'ok': False, 'error': 'Операция не найдена.'})
        self.audit_event=action
        if action in ('vpn_action','service') and request.get('operation') in (
                'create','install','add_peer','revoke_peer','export_peer','export_link','start','stop','restart','reload','delete','profile','configure','export','revoke'):
            self.audit_event+='.'+request['operation']
        payload = {'action': action}
        if action == 'integrations_start' and 'psiphonMode' in request:
            if request['psiphonMode'] not in ('auto','packet','socks'):
                return self.jsend(400,{'ok':False,'error':'Неизвестный режим Psiphon.'})
            payload['psiphonMode']=request['psiphonMode']
        if action in ('workspace_validate','workspace_apply'):
            for key in ('revision','section','items'):
                if key in request: payload[key]=request[key]
        if action == 'vpn_action':
            for key in ('operation','kind','revision','port','name','tag','url','fingerprint','version','params'):
                if key in request: payload[key]=request[key]
        if action == 'profiles_save':
            for key in ('operation','id','name','default','rules'):
                if key in request: payload[key]=request[key]
        if action in ('routing_validate','routing_apply'):
            for key in ('revision','rules','domainStrategy'):
                if key in request: payload[key]=request[key]
        if action == 'egress_apply':
            for key in ('revision','servers','dnsTags','psiphonTags','replaceDns'):
                if key in request: payload[key]=request[key]
        if action == 'subscription_save':
            for key in ('operation','id','name','path','tags','enabled','trafficGb','expires','hwidLimit','ipLimit','routeProfile','routeOverrides'):
                if key in request: payload[key]=request[key]
        if action == 'update_start': payload['sha']=request.get('sha')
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
        print('mollray UI listening on 127.0.0.1:' + str(PORT), flush=True)
        httpd.serve_forever()
