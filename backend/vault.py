"""Authenticated local storage. Keys never travel over the panel API."""
import base64
import grp
import json
import os
from pathlib import Path
import secrets
import stat
import sys
import tempfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEYS=Path('/etc/mollray-keys')
PREFIX=b'mollray:aesgcm:1:'
SHARED={'feeds.json','routing-profiles.json','audit'}
BACKUPS=Path('/var/lib/mollray/backups')
VPN=Path('/var/lib/mollray-vpn')
FEEDS=Path('/var/lib/mollray-subscriptions')
PASSWORD=Path('/etc/mollray/admin-password')

def key(purpose):
    path=KEYS/('panel.key' if purpose in SHARED else 'agent.key')
    if path.is_symlink() or not path.is_file():
        raise ValueError('Ключ хранилища недоступен. Восстановите ключи из резервной копии.')
    value=path.read_bytes()
    if len(value)!=32: raise ValueError('Повреждён ключ хранилища.')
    return value

def seal(data,purpose):
    nonce=secrets.token_bytes(12)
    value=AESGCM(key(purpose)).encrypt(nonce,data,PREFIX+purpose.encode())
    return PREFIX+base64.b64encode(nonce+value)

def unseal(data,purpose):
    if not data.startswith(PREFIX): raise ValueError('Ожидался зашифрованный файл mollray.')
    try:
        raw=base64.b64decode(data[len(PREFIX):],validate=True)
        if len(raw)<28: raise ValueError()
        return AESGCM(key(purpose)).decrypt(raw[:12],raw[12:],PREFIX+purpose.encode())
    except (InvalidTag,ValueError) as error:
        raise ValueError('Не удалось проверить целостность данных или ключ хранилища.') from error

def replace(path,data,mode=0o600,gid=None):
    fd,name=tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as stream:
            stream.write(data)
            stream.flush()
            if gid is not None: os.fchown(fd,0,gid)
            os.fchmod(fd,mode)
            os.fsync(fd)
        os.replace(name,path)
    finally:
        Path(name).unlink(missing_ok=True)

def files():
    for name in ('feeds.json','routing-profiles.json'): yield FEEDS/name,name
    for kind in ('openvpn','amneziawg','trusttunnel'): yield VPN/kind/'state.json',kind
    yield VPN/'outline.json','outline'
    yield VPN/'openvpn/ca.key','openvpn-ca'
    yield PASSWORD,'admin-password'
    for path in BACKUPS.glob('*'):
        if path.name.partition('-')[0] in ('subscriptions','xray','telemt','site'):
            yield path,'backup/'+path.name

def setup():
    gid=grp.getgrnam('mollray').gr_gid
    if KEYS.is_symlink(): raise ValueError('Недопустимый каталог ключей.')
    if not KEYS.exists():
        if any(p.is_file() and p.read_bytes().startswith(PREFIX) for p,_ in files()):
            raise ValueError('Существующие данные требуют восстановления ключей.')
        with tempfile.TemporaryDirectory(dir=KEYS.parent) as tmp:
            directory=Path(tmp)/'keys'
            directory.mkdir(mode=0o700)
            replace(directory/'panel.key',AESGCM.generate_key(256),0o640,gid)
            replace(directory/'agent.key',AESGCM.generate_key(256))
            os.chown(directory,0,gid)
            os.chmod(directory,0o710)
            directory.rename(KEYS)
    for purpose in ('audit','agent'): key(purpose)
    if os.path.samefile(KEYS/'panel.key',KEYS/'agent.key'):
        raise ValueError('Ключи должны быть раздельными.')

def migrate(manifest):
    # The rollback journal records names only. No unencrypted staging copies.
    with manifest.open('x') as log:
        for path,purpose in files():
            if path.is_symlink() or path.parent.is_symlink(): raise ValueError('Ссылка вместо файла данных.')
            if not path.exists(): continue
            data=path.read_bytes()
            if data.startswith(PREFIX):
                unseal(data,purpose)
                continue
            if purpose in SHARED or path.suffix=='.json': json.loads(data)
            encrypted=seal(data,purpose)
            if unseal(encrypted,purpose)!=data: raise ValueError('Ошибка проверки хранилища.')
            log.write(json.dumps([str(path),purpose])+'\n')
            log.flush()
            os.fsync(log.fileno())
            info=path.stat()
            replace(path,encrypted,stat.S_IMODE(info.st_mode)&0o640 if purpose in SHARED else 0o600,info.st_gid)

def rollback(manifest):
    allowed=dict(files())
    for line in manifest.read_text().splitlines():
        filename,purpose=json.loads(line)
        path=Path(filename)
        if allowed.get(path)!=purpose: raise ValueError('Некорректный журнал миграции.')
        data=path.read_bytes()
        if data.startswith(PREFIX):
            info=path.stat()
            replace(path,unseal(data,purpose),stat.S_IMODE(info.st_mode),info.st_gid)

if __name__=='__main__':
    if os.geteuid()!=0: raise SystemExit('root required')
    if sys.argv[1:]==['setup']: setup()
    elif len(sys.argv)==3 and sys.argv[1] in ('migrate','rollback'):
        (migrate if sys.argv[1]=='migrate' else rollback)(Path(sys.argv[2]))
    elif len(sys.argv)==3 and sys.argv[1]=='read':
        path=Path(sys.argv[2])
        purpose=dict(files()).get(path)
        if not purpose: raise SystemExit('Unknown file')
        sys.stdout.buffer.write(unseal(path.read_bytes(),purpose))
    else: raise SystemExit('Invalid arguments')
