#!/usr/bin/env python3
"""Idempotent migration of the installer-generated HTTPS vhost only."""
from pathlib import Path
import os
import re
import subprocess
import tempfile

NGINX=Path('/etc/nginx/sites-available/mollray.conf')
ENV=Path('/etc/mollray/panel.env')

def panel_port():
    for line in ENV.read_text().splitlines():
        if line.startswith('MOLLRAY_PANEL_PORT='):
            value=line.partition('=')[2]
            if value.isascii() and value.isdigit() and 1<=int(value)<=65535:
                return int(value)
    raise ValueError('Не найден loopback-порт панели.')

def migrate_text(text,port):
    # Keep random management paths out of the default access log on upgrade.
    text=re.sub(r'(?m)^(    location \^~ /[A-Za-z0-9]{20}/[A-Za-z0-9]{20}/ \{\n)(?=        proxy_pass http://127\.0\.0\.1:)',
                r'\1        access_log off;\n',text)
    marker='    # MOLLRAY_PUBLIC_FEEDS_V1'
    if marker in text:
        if f'proxy_pass http://127.0.0.1:{port};' not in text:
            raise ValueError('Порт существующего маршрута подписок нужно проверить вручную.')
        return text
    # Match the generated site's static fallback, not the administrative vhost.
    old='    root /var/www/mollray;\n    index index.html;\n    location / { try_files $uri $uri/ =404; }\n}'
    if text.count(old)!=1 or not re.search(r'listen 443 ssl;',text):
        raise ValueError('Не удалось однозначно определить HTTPS-сайт MollRay; Nginx оставлен без изменений.')
    new=f"""    root /var/www/mollray;
    index index.html;
    location / {{ try_files $uri $uri/ @mollray_subscriptions; }}
{marker}
    location @mollray_subscriptions {{
        limit_except GET {{ deny all; }}
        access_log off;
        proxy_pass http://127.0.0.1:{port};
        proxy_set_header Host $http_host;
        proxy_set_header X-MollRay-Public 1;
        proxy_set_header Cookie "";
        proxy_set_header Authorization "";
        proxy_connect_timeout 3s;
        proxy_read_timeout 10s;
    }}
}}"""
    text=text.replace(old,new,1)
    return text

def replace_file(path,content):
    original=path.stat()
    fd,temp=tempfile.mkstemp(prefix='.mollray-nginx-',dir=path.parent)
    try:
        with os.fdopen(fd,'w') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(temp,original.st_uid,original.st_gid)
        os.chmod(temp,original.st_mode & 0o777)
        os.replace(temp,path)
    finally:
        if os.path.exists(temp): os.unlink(temp)

def main():
    old=NGINX.read_text()
    new=migrate_text(old,panel_port())
    if new==old:
        return
    replace_file(NGINX,new)
    try:
        subprocess.run(['nginx','-t'],check=True,timeout=10)
        subprocess.run(['systemctl','reload','nginx'],check=True,timeout=20)
    except (OSError,subprocess.SubprocessError):
        replace_file(NGINX,old)
        subprocess.run(['nginx','-t'],check=False,timeout=10)
        subprocess.run(['systemctl','reload','nginx'],check=False,timeout=20)
        raise

if __name__=='__main__':
    main()
