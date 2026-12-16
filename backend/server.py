#!/usr/bin/env python3
"""Minimal MollRay login + static frontend server, loopback only."""
import hashlib, hmac, http.cookies, http.server, os, pathlib, secrets, socketserver, time, urllib.parse
LOGIN=os.environ['MOLLRAY_PANEL_LOGIN']
SALT_HEX, KEY_HEX=os.environ['MOLLRAY_PANEL_HASH'].split(':')
SALT=bytes.fromhex(SALT_HEX); KEY=bytes.fromhex(KEY_HEX)
BASE=os.environ['MOLLRAY_PANEL_PATH']
PORT=int(os.environ['MOLLRAY_PANEL_PORT'])
ROOT=pathlib.Path('/opt/mollray/frontend').resolve()
SESSIONS={}
HTML_LOGIN='''<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>MollRay — вход</title><style>body{font:16px system-ui;background:#0c1323;color:#f5f8ff;display:grid;place-items:center;min-height:100vh;margin:0}form{background:#152139;padding:32px;border-radius:20px;min-width:min(320px,80vw);display:grid;gap:14px}input,button{padding:14px;border:0;border-radius:8px}button{background:#24d0bc;font-weight:700;cursor:pointer}p{color:#ffb5b5}</style><form method="post"><h1>MollRay</h1><input name="login" placeholder="Логин" autocomplete="username" required><input name="password" placeholder="Пароль" type="password" autocomplete="current-password" required><button>Войти</button>{error}</form></html>'''
class Threaded(socketserver.ThreadingMixIn, http.server.HTTPServer): daemon_threads=True
class Handler(http.server.BaseHTTPRequestHandler):
    def respond(self, code, payload=b'', kind='text/html; charset=utf-8', headers=None):
        self.send_response(code)
        self.send_header('Content-Type', kind)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'")
        if headers:
            for k,v in headers.items(): self.send_header(k,v)
        self.end_headers(); self.wfile.write(payload)
    def authed(self):
        cookie=http.cookies.SimpleCookie()
        try: cookie.load(self.headers.get('Cookie',''))
        except Exception: return False
        val=cookie.get('mollray_session')
        if not val: return False
        expiry=SESSIONS.get(val.value,0)
        if expiry < time.time(): SESSIONS.pop(val.value,None); return False
        return True
    def do_GET(self):
        target=urllib.parse.urlsplit(self.path).path
        if not target.startswith(BASE): return self.respond(404,b'Not found','text/plain; charset=utf-8')
        if not self.authed(): return self.respond(200,HTML_LOGIN.replace('{error}', '').encode())
        suffix=target[len(BASE):]
        if suffix=='logout':
            c=http.cookies.SimpleCookie(); c['mollray_session']=''; c['mollray_session']['path']=BASE; c['mollray_session']['max-age']=0; c['mollray_session']['httponly']=True; c['mollray_session']['secure']=True; c['mollray_session']['samesite']='Strict'
            return self.respond(302,b'',headers={'Location':BASE,'Set-Cookie':c.output(header='').strip()})
        files={'':'index.html','index.html':'index.html','style.css':'style.css','app.js':'app.js'}
        if suffix not in files: return self.respond(404,b'Not found','text/plain; charset=utf-8')
        file=ROOT/files[suffix]
        try: content=file.read_bytes()
        except OSError: return self.respond(503,b'Frontend is not deployed','text/plain; charset=utf-8')
        typ='text/html; charset=utf-8' if suffix in ('','index.html') else ('text/css; charset=utf-8' if suffix=='style.css' else 'application/javascript; charset=utf-8')
        return self.respond(200,content,typ)
    def do_POST(self):
        if urllib.parse.urlsplit(self.path).path != BASE: return self.respond(404,b'Not found','text/plain; charset=utf-8')
        n=int(self.headers.get('Content-Length','0'))
        if n>4096 or n<=0: return self.respond(400,b'Bad request','text/plain; charset=utf-8')
        obj=urllib.parse.parse_qs(self.rfile.read(n).decode('utf-8','replace'))
        login=obj.get('login',[''])[0]; pw=obj.get('password',[''])[0]
        key=hashlib.pbkdf2_hmac('sha256',pw.encode(),SALT,600_000)
        if not (hmac.compare_digest(login,LOGIN) and hmac.compare_digest(key,KEY)):
            time.sleep(1)
            return self.respond(401,HTML_LOGIN.replace('{error}', '<p>Неверные данные</p>').encode())
        token=secrets.token_urlsafe(32); SESSIONS[token]=time.time()+12*3600
        c=http.cookies.SimpleCookie(); c['mollray_session']=token; c['mollray_session']['path']=BASE; c['mollray_session']['httponly']=True; c['mollray_session']['secure']=True; c['mollray_session']['samesite']='Strict'
        self.respond(303,b'',headers={'Location':BASE,'Set-Cookie':c.output(header='').strip()})
    def log_message(self, fmt,*args): pass
if __name__=='__main__':
    ROOT.mkdir(exist_ok=True,parents=True)
    with Threaded(('127.0.0.1',PORT),Handler) as server: server.serve_forever()
