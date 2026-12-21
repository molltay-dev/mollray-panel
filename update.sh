#!/usr/bin/env bash
# Transactional upgrade of an installed developer panel; no proxy core changes.
set -Eeuo pipefail
# A previous in-panel updater starts this script with PATH=/usr/bin:/bin.
# Restore a fixed trusted system PATH before looking up nginx or other admin tools.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin
umask 077
trap 'rc=$?; printf "Ошибка update.sh: строка %s, код %s\n" "$LINENO" "$rc" >&2' ERR
cd -- "$(dirname -- "$0")"
[[ $EUID -eq 0 ]] || { echo 'Запустите от root.' >&2; exit 1; }
[[ -f /etc/mollray/panel.env && -d /opt/mollray/frontend ]] || { echo 'Панель не установлена.' >&2; exit 1; }
for tool in node git nginx python3 systemctl flock; do
    command -v "$tool" >/dev/null || { echo "Не найдена необходимая команда: $tool" >&2; exit 1; }
done
python3 -c 'import qrcode; from cryptography.hazmat.primitives.ciphers.aead import AESGCM' || { echo 'Нужны python3-cryptography и python3-qrcode.' >&2; exit 1; }
apt-get --simulate check
# Keep the administrator's package policy. Never upgrade the host silently.
pending=$(LC_ALL=C apt list --upgradable 2>/dev/null | awk -F/ '/^(python3-cryptography|python3-qrcode|openssl|libssl3(t64)?|nginx|curl|git|docker.io|openvpn|certbot)\// {print $1}')
if [[ -n $pending ]]; then printf 'Есть обновления пакетов ОС\n%s\n' "$pending"; fi
COMMIT=$(git rev-parse HEAD)
[[ $COMMIT =~ ^[0-9a-f]{40}$ ]] || exit 1
[[ -z ${MOLLRAY_UPDATE_COMMIT:-} || $COMMIT == "$MOLLRAY_UPDATE_COMMIT" ]] || { echo 'SHA не совпадает.' >&2; exit 1; }
git diff --quiet HEAD -- backend frontend tests install.sh update.sh || { echo 'Есть локальные изменения исходников. Обновление отменено.' >&2; exit 1; }
exec 9>/run/lock/mollray-update.lock
flock -n 9 || { echo 'Обновление уже выполняется.' >&2; exit 1; }

echo 'Проверяем исходники до изменения системы...'
python3 -m compileall -q backend
node --check frontend/app.js
python3 -m unittest discover -s tests -v
bash -n install.sh
nginx -t
for f in frontend/index.html frontend/style.css frontend/app.js; do
    [[ -s $f ]] || exit 1
done

BACKUP=$(mktemp -d /root/mollray-backup.XXXXXXXX)
mkdir "$BACKUP/app"
cp -a /opt/mollray/. "$BACKUP/app/"
cp -a /etc/nginx/sites-available/mollray.conf "$BACKUP/nginx.conf"
DROPIN=/etc/systemd/system/mollray-panel.service.d/90-mollray-audit.conf
if [[ -f $DROPIN ]]; then cp -a "$DROPIN" "$BACKUP/old-dropin"; fi
rollback=0
restore() {
    code=$?
    trap - EXIT
    if (( rollback )); then
        echo 'Ошибка проверки новой версии. Восстанавливаем предыдущие файлы и Nginx.' >&2
        systemctl stop mollray-panel mollray-agent || true
        if [[ -f "$BACKUP/migration" ]]; then
            python3 backend/vault.py rollback "$BACKUP/migration" || { echo "Не удалось восстановить данные. Службы остановлены. Журнал в $BACKUP" >&2; exit 1; }
        fi
        if [[ -f "$BACKUP/old-dropin" ]]; then cp -a "$BACKUP/old-dropin" "$DROPIN"; else rm -f "$DROPIN"; fi
        systemctl daemon-reload
        for f in dependency-report vault.py subscriptions.py metrics.py updater.py deploy.py provision.py egress.py protocols.py native_vpn.py amneziawg.py COMMIT; do
            [[ -e "$BACKUP/app/$f" ]] || rm -f "/opt/mollray/$f"
        done
        [[ -d "$BACKUP/app/incy_link_encoder" ]] || rm -rf /opt/mollray/incy_link_encoder
        cp -a "$BACKUP/app/." /opt/mollray/
        cp -a "$BACKUP/nginx.conf" /etc/nginx/sites-available/mollray.conf
        nginx -t && systemctl reload nginx || true
        systemctl restart mollray-agent mollray-panel || true
    fi
    exit "$code"
}
trap restore EXIT
python3 backend/vault.py setup
rollback=1
systemctl stop mollray-panel mollray-agent
python3 backend/vault.py migrate "$BACKUP/migration"
install -d -m 0700 -o mollray -g mollray /var/lib/mollray-audit
install -d -m 0755 "$(dirname "$DROPIN")"
printf '[Service]\nReadWritePaths=/var/lib/mollray-audit\n' > "$DROPIN"
systemctl daemon-reload

install -m 0755 backend/vault.py backend/agent.py backend/server.py backend/subscriptions.py backend/metrics.py backend/updater.py backend/deploy.py backend/provision.py backend/egress.py backend/protocols.py backend/native_vpn.py backend/amneziawg.py /opt/mollray/
install -d -m 0755 /opt/mollray/incy_link_encoder
install -m 0644 backend/incy_link_encoder/__init__.py backend/incy_link_encoder/_keymat.py backend/incy_link_encoder/LICENSE /opt/mollray/incy_link_encoder/
install -m 0644 frontend/index.html frontend/style.css frontend/app.js /opt/mollray/frontend/
printf '%s\n' "$pending" > /opt/mollray/dependency-report
chmod 0644 /opt/mollray/dependency-report
systemctl restart mollray-agent mollray-panel

# Check an actual request to the agent and the loopback HTTP login page.
python3 - <<'PY'
import socket, time, json, urllib.request, urllib.error
env = {}
with open('/etc/mollray/panel.env') as f:
    for line in f:
        if '=' in line:
            k,v=line.strip().split('=',1)
            env[k]=v
for attempt in range(10):
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
            s.settimeout(30)
            s.connect('/run/mollray/agent.sock')
            s.sendall(b'{"action":"status"}\n')
            with s.makefile('rb') as f:
                result=json.loads(f.readline())
            if not result.get('ok'):
                raise RuntimeError('Agent status failed')
        url='http://127.0.0.1:'+env['MOLLRAY_PANEL_PORT']+env['MOLLRAY_PANEL_PATH']
        with urllib.request.urlopen(url,timeout=3) as r:
            assert r.status==200 and b'mollray' in r.read().lower()
        # Even the management path is inaccessible through the public feed router.
        req=urllib.request.Request(url,headers={'X-MollRay-Public':'1'})
        try:
            urllib.request.urlopen(req,timeout=3)
            raise RuntimeError('Public route isolation check failed')
        except urllib.error.HTTPError as error:
            assert error.code==404
        break
    except (OSError,ValueError,RuntimeError,AssertionError) as err:
        if attempt==9: raise
        time.sleep(1)
PY
python3 /opt/mollray/deploy.py
systemctl is-active --quiet mollray-agent mollray-panel nginx
printf '%s\n' "$COMMIT" > /opt/mollray/.COMMIT.new
chmod 0644 /opt/mollray/.COMMIT.new
mv -f /opt/mollray/.COMMIT.new /opt/mollray/COMMIT
rollback=0
python3 /opt/mollray/provision.py --start || echo 'Не удалось запустить установку компонентов; повторите в панели.' >&2
echo "Обновление завершено. Резервная копия: $BACKUP"
