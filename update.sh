#!/usr/bin/env bash
# Safe in-place upgrade of an installed developer panel.
set -Eeuo pipefail
umask 077
cd -- "$(dirname -- "$0")"
[[ $EUID -eq 0 ]] || { echo 'Запустите от root.' >&2; exit 1; }
[[ -f /etc/mollray/panel.env && -d /opt/mollray/frontend ]] || { echo 'Панель не установлена.' >&2; exit 1; }
command -v node >/dev/null || { echo 'Для проверки JavaScript нужен nodejs (apt install nodejs).' >&2; exit 1; }
exec 9>/run/lock/mollray-update.lock
flock -n 9 || { echo 'Обновление уже выполняется.' >&2; exit 1; }

echo 'Проверяем исходники до изменения системы...'
python3 -m py_compile backend/agent.py backend/server.py
node --check frontend/app.js
python3 -m unittest discover -s tests -v
bash -n install.sh
for f in frontend/index.html frontend/style.css frontend/app.js; do
    [[ -s $f ]] || exit 1
done

BACKUP=$(mktemp -d /root/mollray-backup.XXXXXXXX)
cp -a /opt/mollray/. "$BACKUP/"
rollback=0
restore() {
    code=$?
    trap - EXIT
    if (( rollback )); then
        echo 'Ошибка проверки новой версии. Восстанавливаем предыдущие файлы.' >&2
        cp -a "$BACKUP/." /opt/mollray/
        systemctl restart mollray-agent mollray-panel || true
    fi
    exit "$code"
}
trap restore EXIT
rollback=1

install -m 0755 backend/agent.py backend/server.py /opt/mollray/
install -m 0644 frontend/index.html frontend/style.css frontend/app.js /opt/mollray/frontend/
systemctl restart mollray-agent mollray-panel

# Check an actual request to the agent, then HTTP login page.
python3 - <<'PY'
import os, socket, time, json, urllib.request
env = {}
with open('/etc/mollray/panel.env') as f:
    for line in f:
        if '=' in line:
            k,v=line.strip().split('=',1)
            env[k]=v
for attempt in range(10):
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
            s.settimeout(20)
            s.connect('/run/mollray/agent.sock')
            s.sendall(b'{"action":"status"}\n')
            with s.makefile('rb') as f:
                result=json.loads(f.readline())
            if not result.get('ok'):
                raise RuntimeError('Agent status failed')
        url='http://127.0.0.1:'+env['MOLLRAY_PANEL_PORT']+env['MOLLRAY_PANEL_PATH']
        with urllib.request.urlopen(url,timeout=3) as r:
            assert r.status==200 and b'MollRay' in r.read()
        break
    except (OSError,ValueError,RuntimeError,AssertionError) as err:
        if attempt==9: raise
        time.sleep(1)
PY
systemctl is-active --quiet mollray-agent mollray-panel
rollback=0
echo "Обновление завершено. Резервная копия: $BACKUP"
