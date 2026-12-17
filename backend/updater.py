#!/usr/bin/env python3
"""Explicit, commit-pinned update from the single trusted MollRay repository.

Runs outside the agent/panel systemd cgroups, so restart does not kill the job.
No user-supplied command, URL, ref, or filename is accepted.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

REPO='molltay-dev/mollray-panel'
REMOTE='https://github.com/'+REPO+'.git'
API='https://api.github.com/repos/'+REPO
INSTALLED=Path('/opt/mollray/COMMIT')
STATE_DIR=Path('/var/lib/mollray-update')
STATE=STATE_DIR/'status.json'
UNIT='mollray-update.service'
LOCK=threading.Lock()
SHA=re.compile(r'[0-9a-f]{40}')

class UpdateError(ValueError):
    pass

def github_json(suffix):
    req=urllib.request.Request(API+suffix,headers={'Accept':'application/vnd.github+json','User-Agent':'MollRay-Update','X-GitHub-Api-Version':'2022-11-28'})
    try:
        with urllib.request.urlopen(req,timeout=6) as response:
            data=response.read(500_001)
        if len(data)>500_000: raise UpdateError('Слишком большой ответ GitHub.')
        return json.loads(data)
    except (OSError,ValueError) as error:
        raise UpdateError('GitHub недоступен или ограничил запросы.') from error

def installed_commit():
    try: value=INSTALLED.read_text().strip()
    except OSError: return None
    return value if SHA.fullmatch(value) else None

def check():
    latest=github_json('/commits/main')
    sha=latest.get('sha','')
    if not SHA.fullmatch(sha): raise UpdateError('Не удалось проверить SHA основной ветки.')
    runs=github_json('/actions/workflows/check.yml/runs?head_sha='+sha+'&event=push&per_page=5').get('workflow_runs',[])
    run=next((r for r in runs if r.get('head_sha')==sha and r.get('head_branch')=='main'),None)
    ci='unknown' if not run else (run.get('conclusion') if run.get('status')=='completed' else run.get('status'))
    installed=installed_commit()
    return {'ok':True,'installed':installed,'latest':sha,'available':installed!=sha,
            'ci':ci,'installable':ci=='success' and installed!=sha,
            'message':str(latest.get('commit',{}).get('message','')).split('\n')[0][:200]}

def write_state(value):
    STATE_DIR.mkdir(parents=True,mode=0o700,exist_ok=True)
    os.chmod(STATE_DIR,0o700)
    fd,tmp=tempfile.mkstemp(prefix='.status-',dir=STATE_DIR)
    try:
        with os.fdopen(fd,'w') as stream:
            json.dump(value,stream,ensure_ascii=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp,0o600)
        os.replace(tmp,STATE)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def running():
    result=subprocess.run(['systemctl','is-active',UNIT],capture_output=True,text=True,timeout=5)
    return result.stdout.strip() in ('active','activating','reloading','deactivating')

def status():
    try: state=json.loads(STATE.read_text())
    except FileNotFoundError: state={'state':'idle'}
    active=running()
    if state.get('state') in ('queued','running') and not active and time.time()-state.get('updated',0)>15:
        state=dict(state,state='interrupted',message='Задача остановилась без финального отчёта. Проверьте журнал mollray-update.service.')
    return {'ok':True,'installed':installed_commit(),'job':state,'active':active}

def start(expected):
    if not isinstance(expected,str) or not SHA.fullmatch(expected):
        raise UpdateError('Некорректный SHA обновления.')
    with LOCK:
        if running(): raise UpdateError('Обновление уже выполняется.')
        current=check()
        if current['latest']!=expected: raise UpdateError('Ветка main изменилась. Проверьте обновления заново.')
        if not current['installable']: raise UpdateError('Нет нового коммита с успешной CI.')
        write_state({'state':'queued','sha':expected,'updated':time.time(),'message':'Задача передана systemd.'})
        try:
            subprocess.run(['systemd-run','--unit=mollray-update','--collect','--no-block',
                            '--property=Type=exec','--property=RuntimeMaxSec=600',
                            '/usr/bin/python3','/opt/mollray/updater.py',expected],
                            check=True,capture_output=True,text=True,timeout=8)
        except (OSError,subprocess.SubprocessError) as error:
            write_state({'state':'failed','sha':expected,'updated':time.time(),'message':'Не удалось запустить службу обновления.'})
            raise UpdateError('Не удалось запустить службу обновления.') from error
    return {'ok':True,'message':'Обновление запущено. Панель может временно отключиться; после входа статус останется доступен.'}

def worker(expected):
    if not SHA.fullmatch(expected): raise UpdateError('Invalid commit')
    def record(state,message):
        write_state({'state':state,'sha':expected,'updated':time.time(),'message':message})
    record('running','Загрузка проверенного коммита.')
    # Ignore machine/global git config, credential helpers, hooks and user aliases.
    env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin','HOME':'/nonexistent','LANG':'C.UTF-8',
         'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_TERMINAL_PROMPT':'0'}
    try:
        # Re-check trusted branch and CI immediately before installing code as root.
        current=check()
        if current['latest']!=expected or not current['installable']:
            raise UpdateError('Коммит больше не является подтверждённым обновлением main.')
        with tempfile.TemporaryDirectory(prefix='mollray-release-',dir='/var/tmp') as directory:
            def git(*args):
                return subprocess.run(['git','-c','core.hooksPath=/dev/null','-c','protocol.file.allow=never',*args],
                                      cwd=directory,env=env,check=True,timeout=90,capture_output=True,text=True).stdout.strip()
            git('init','--quiet')
            git('fetch','--depth=1',REMOTE,expected)
            if git('rev-parse','FETCH_HEAD')!=expected:
                raise UpdateError('SHA загруженного коммита не совпадает.')
            git('checkout','--detach','--quiet',expected)
            record('running','Проверки, резервная копия и установка.')
            result=subprocess.run(['/bin/bash','update.sh'],cwd=directory,env={**env,'MOLLRAY_UPDATE_COMMIT':expected},timeout=420)
            if result.returncode:
                raise UpdateError(f'Скрипт обновления завершился с кодом {result.returncode}. Подробности: journalctl -u mollray-update.service -n 100 --no-pager. При сбое после установки предусмотрен откат.')
            if installed_commit()!=expected:
                raise UpdateError('Проверка установленного SHA не пройдена.')
        record('success','Обновление успешно установлено.')
    except (OSError,ValueError,subprocess.SubprocessError) as error:
        record('failed',str(error)[:350] if isinstance(error,UpdateError) else 'Ошибка загрузки или выполнения. См. журнал mollray-update.service.')
        raise

if __name__=='__main__':
    if len(sys.argv)!=2 or not SHA.fullmatch(sys.argv[1]) or os.geteuid()!=0:
        raise SystemExit('Run only as root with verified SHA')
    worker(sys.argv[1])
