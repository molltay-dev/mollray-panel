#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

# mollray Panel bootstrap. Supported: fresh Debian 12/13 and Ubuntu 24.04 VPS.
# Installs dependencies, provisions HTTPS and a random-path protected panel.
# Telemt includes WEB Proxy mode; it is not exposed until routing and configuration are defined.

APP_DIR=/opt/mollray
CONFIG_DIR=/etc/mollray
WEB_DIR=/var/www/mollray
NGINX_SITE=/etc/nginx/sites-available/mollray.conf
SERVICE_FILE=/etc/systemd/system/mollray-panel.service
AGENT_SERVICE=/etc/systemd/system/mollray-agent.service
PANEL_ENV="$CONFIG_DIR/panel.env"

if [[ ${EUID} -ne 0 ]]; then echo 'Ошибка: запустите от root (sudo bash install.sh).' >&2; exit 1; fi
if [[ ! -r /etc/os-release ]]; then echo 'Неизвестная ОС.' >&2; exit 1; fi
source /etc/os-release
if [[ $ID != debian && $ID != ubuntu ]]; then echo 'Поддерживаются только Debian/Ubuntu.' >&2; exit 1; fi
if ! command -v systemctl >/dev/null; then echo 'Требуется systemd.' >&2; exit 1; fi
if ! command -v apt-get >/dev/null; then echo 'Требуется apt.' >&2; exit 1; fi
if [[ ! -t 0 ]]; then echo 'Нужен интерактивный терминал.' >&2; exit 1; fi

log() { printf '\n[МоллРэй] %s\n' "$*"; }
fail() { printf 'Ошибка: %s\n' "$*" >&2; exit 1; }
random_chars() { local n="$1"; python3 - "$n" <<'PY'
import secrets, string, sys
n = int(sys.argv[1])
abc = string.ascii_letters + string.digits
print(''.join(secrets.choice(abc) for _ in range(n)))
PY
}

log 'Установка mollray (работает только на подготовленном VPS без конфликтующего сайта Nginx).'
read -rp 'Домен (например panel.example.com): ' DOMAIN
DOMAIN=${DOMAIN,,}
[[ $DOMAIN =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ && $DOMAIN == *.* && ${#DOMAIN} -le 253 && $DOMAIN != *..* ]] || fail 'Некорректный домен.'
read -rp 'DNS: 1) A/AAAA напрямую на VPS; 2) балансировщик/CDN [1/2]: ' DNS_MODE
[[ $DNS_MODE == 1 || $DNS_MODE == 2 ]] || fail 'Введите 1 или 2.'
if [[ $DNS_MODE == 1 ]]; then
  read -rp 'Проверили, что A/AAAA указывает на VPS, а порт 80 доступен извне? [yes/no]: ' ACK
else
  printf '%s\n' 'Важно: балансировщик/CDN должен направлять /.well-known/acme-challenge/ на этот VPS по HTTP:80.'
  printf '%s\n' 'Иначе HTTP-01 не сработает — используйте DNS-01 вручную у DNS-провайдера.'
  read -rp 'Проверили, что challenge достигает VPS? [yes/no]: ' ACK
fi
[[ ${ACK,,} =~ ^(y|yes)$ ]] || fail 'Установка отменена: подготовьте DNS/маршрутизацию.'
read -rp 'Email для уведомлений Let’s Encrypt (обязателен): ' CERT_EMAIL
[[ $CERT_EMAIL =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]] || fail 'Некорректный email.'
read -rp 'Порт панели [20000-60000] (Enter — случайный): ' PANEL_PORT
if [[ -z $PANEL_PORT ]]; then PANEL_PORT=$((20000 + $(od -An -N4 -tu4 /dev/urandom) % 40001)); fi
[[ $PANEL_PORT =~ ^[0-9]+$ ]] || fail 'Порт должен быть числом.'
(( PANEL_PORT >= 20000 && PANEL_PORT <= 60000 )) || fail 'Порт должен быть 20000–60000.'
if command -v ss >/dev/null && ss -ltnH | awk '{print $4}' | grep -Eq ":${PANEL_PORT}$"; then fail 'Порт занят.'; fi
[[ ! -e $PANEL_ENV ]] || fail 'Панель уже установлена. Скрипт не перезаписывает существующие учётные данные.'
if [[ -e $NGINX_SITE ]]; then
  grep -Fxq "    server_name $DOMAIN;" "$NGINX_SITE" && ! grep -q 'ssl_certificate' "$NGINX_SITE" || fail "Конфигурация Nginx уже существует: $NGINX_SITE"
  log 'Обнаружена незавершённая HTTP-установка для этого домена.'
fi
read -rp 'Продолжить установку пакетов и настройку сервисов? [yes/no]: ' CONFIRM
[[ ${CONFIRM,,} =~ ^(y|yes)$ ]] || fail 'Отменено.'

log 'Обновление репозиториев и установка Nginx, Certbot, Python.'
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nginx certbot curl ca-certificates python3 python3-qrcode python3-cryptography openssl iproute2 tar unzip git nodejs
command -v python3 >/dev/null || fail 'Python не найден.'
if ss -ltnH | awk '{print $4}' | grep -Eq ":${PANEL_PORT}$"; then fail 'Порт панели занят.'; fi

# Validate web server configuration before touching it.
if [[ -f /etc/nginx/sites-enabled/default ]]; then
  log 'Отключение default nginx (файл не удаляется).'
  rm -f /etc/nginx/sites-enabled/default
fi
install -d -m 0755 "$WEB_DIR" /var/lib/letsencrypt /var/lib/letsencrypt/.well-known /var/lib/letsencrypt/.well-known/acme-challenge
chmod 0755 /var/lib/letsencrypt /var/lib/letsencrypt/.well-known /var/lib/letsencrypt/.well-known/acme-challenge
install -d -m 0700 "$CONFIG_DIR"
install -d -m 0755 "$APP_DIR"
cat > "$WEB_DIR/index.html" <<'HTML'
<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Welcome</title><style>body{font-family:system-ui;max-width:680px;margin:12vh auto;padding:24px;color:#243041}h1{font-size:2rem}</style></head><body><h1>Сайт работает</h1><p>Это стартовая страница Nginx. Управление сайтом появится в панели mollray.</p></body></html>
HTML
chmod 0644 "$WEB_DIR/index.html"
cat > "$NGINX_SITE" <<NGINX
server {
    listen 80;
    listen [::]:80;
    server_name $DOMAIN;
    root $WEB_DIR;
    index index.html;
    location ^~ /.well-known/acme-challenge/ {
        alias /var/lib/letsencrypt/.well-known/acme-challenge/;
        default_type text/plain;
        try_files \$uri =404;
    }
    location / { try_files \$uri \$uri/ =404; }
}
NGINX
# Challenge directory uses root, so alias challenge path must be rooted at intended location.
# Replace alias with root directive to preserve URI suffix.
sed -i 's|alias /var/lib/letsencrypt/.well-known/acme-challenge/;|root /var/lib/letsencrypt;|' "$NGINX_SITE"
ln -sfn "$NGINX_SITE" /etc/nginx/sites-enabled/mollray.conf
nginx -t
systemctl enable --now nginx
systemctl reload nginx

log "Получение сертификата для $DOMAIN через HTTP-01."
if [[ -s /etc/letsencrypt/live/$DOMAIN/fullchain.pem && -s /etc/letsencrypt/live/$DOMAIN/privkey.pem ]]; then
  log "Используем существующий сертификат $DOMAIN."
else
certbot certonly --webroot -w /var/lib/letsencrypt --non-interactive --agree-tos -m "$CERT_EMAIL" --keep-until-expiring -d "$DOMAIN" || fail 'Certbot не выдал сертификат. Проверьте DNS/80, затем повторите настройку вручную; Nginx оставлен на HTTP.'
fi

log 'Проверка установщиков и архивов Xray и Telemt.'
STAGE=$(mktemp -d)
trap 'rm -rf -- "$STAGE"' EXIT
fetch_verified() {
    curl -q --proto '=https' --proto-redir '=https' -fsSL --retry 3 "$1" -o "$STAGE/$2"
    printf '%s  %s\n' "$3" "$STAGE/$2" | sha256sum --check --status || fail "SHA-256 не совпадает для $2."
}
case "$(uname -m)" in
    x86_64)
        XRAY_ARCH=64
        XRAY_HASH=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82
        TELEMT_ARCH=x86_64
        TELEMT_HASH=0570762ddcd79530d666b09e955b955bb52c9e134cc8b8ed1a0f50ad28d58a0e ;;
    aarch64|arm64)
        XRAY_ARCH=arm64-v8a
        XRAY_HASH=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be
        TELEMT_ARCH=aarch64
        TELEMT_HASH=f0d3d06d029f2b21dc66a44069bcc7bd20d32fcb34b5867c5250cee647785de6 ;;
    *) fail 'Для этой архитектуры отсутствуют проверенные архивы.' ;;
esac
fetch_verified https://raw.githubusercontent.com/XTLS/Xray-install/9d3ad49a3294d4c1d042f1fb6a16360b4d1befd1/install-release.sh xray.sh 91fd40e9b6f222b5819f3ba91f0bfb4bb8c4d425a7c0ffe9d8b155d25ed79609
fetch_verified "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-$XRAY_ARCH.zip" xray.zip "$XRAY_HASH"
bash "$STAGE/xray.sh" install --local "$STAGE/xray.zip"
systemctl disable --now xray.service 2>/dev/null || true
TELEMT_PORT=17443
if ss -ltnH | awk '{print $4}' | grep -Eq ":$TELEMT_PORT$"; then
  log 'ВНИМАНИЕ: порт 17443 занят, пропускаем установку Telemt.'
else
  fetch_verified https://raw.githubusercontent.com/telemt/telemt/dac7aeeeda55951cf03a229ee9357e2af558d45e/install.sh telemt.sh ec61f3ec917a1a20b5ac6725cf60cb35884e44c882524d63cc65bd7266b06a8f
  fetch_verified "https://github.com/telemt/telemt/releases/download/3.5.17/telemt-$TELEMT_ARCH-linux-gnu.tar.gz" telemt.tar.gz "$TELEMT_HASH"
  # Use only the verified local archive, including on v3 CPUs.
  sed -i '/^fetch_file() {$/,/^}$/c\fetch_file() { cp -- "$MOLLRAY_ARCHIVE" "$2"; }' "$STAGE/telemt.sh"
  grep -Fqx 'fetch_file() { cp -- "$MOLLRAY_ARCHIVE" "$2"; }' "$STAGE/telemt.sh" || fail 'Не удалось подключить архив Telemt.'
  MOLLRAY_ARCHIVE="$STAGE/telemt.tar.gz" sh "$STAGE/telemt.sh" 3.5.17 --lang ru --domain "$DOMAIN" --port "$TELEMT_PORT" || log 'ВНИМАНИЕ: Telemt не удалось установить.'
fi
systemctl disable --now telemt.service 2>/dev/null || true

log 'Подготовка веб-приложения панели.'
PANEL_LOGIN=$(random_chars 20)
PANEL_PASSWORD=$(random_chars 20)
PANEL_PATH1=$(random_chars 20)
PANEL_PATH2=$(random_chars 20)
PANEL_PATH="/$PANEL_PATH1/$PANEL_PATH2/"
# PBKDF2 with random salt and constant-time comparison at runtime (600k iterations).
HASH=$(PANEL_PASSWORD="$PANEL_PASSWORD" python3 - <<'PY'
import hashlib, os, secrets
salt=secrets.token_bytes(16)
key=hashlib.pbkdf2_hmac('sha256',os.environ['PANEL_PASSWORD'].encode(),salt,600_000)
print(salt.hex()+':'+key.hex())
PY
)
cat > "$PANEL_ENV" <<ENV
MOLLRAY_PANEL_LOGIN=$PANEL_LOGIN
MOLLRAY_PANEL_HASH=$HASH
MOLLRAY_PANEL_PATH=$PANEL_PATH
MOLLRAY_PANEL_PORT=$PANEL_PORT
MOLLRAY_SITE_DOMAIN=$DOMAIN
ENV
chmod 0600 "$PANEL_ENV"
# Fetch all application files from one immutable commit of the trusted repository.
COMMIT=$(curl -fsSL --retry 3 https://api.github.com/repos/molltay-dev/mollray-panel/commits/main | python3 -c 'import json,sys; print(json.load(sys.stdin)["sha"])')
[[ $COMMIT =~ ^[0-9a-f]{40}$ ]] || fail 'GitHub не вернул корректный SHA.'
SOURCE="https://raw.githubusercontent.com/molltay-dev/mollray-panel/$COMMIT"
for f in vault.py server.py agent.py subscriptions.py metrics.py updater.py deploy.py provision.py egress.py protocols.py amneziawg.py native_vpn.py; do
  curl -fsSL --retry 3 "$SOURCE/backend/$f" -o "$APP_DIR/$f"
  chmod 0755 "$APP_DIR/$f"
done
install -d -m 0755 "$APP_DIR/incy_link_encoder"
for f in __init__.py _keymat.py LICENSE; do
  curl -fsSL --retry 3 "$SOURCE/backend/incy_link_encoder/$f" -o "$APP_DIR/incy_link_encoder/$f"
  chmod 0644 "$APP_DIR/incy_link_encoder/$f"
done
if ! id mollray >/dev/null 2>&1; then
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin mollray
fi
install -d -m 0755 "$APP_DIR/frontend"
for f in index.html style.css app.js; do
  curl -fsSL --retry 3 "$SOURCE/frontend/$f" -o "$APP_DIR/frontend/$f"
  chmod 0644 "$APP_DIR/frontend/$f"
done
printf '%s\n' "$COMMIT" > "$APP_DIR/COMMIT"
chmod 0644 "$APP_DIR/COMMIT"
python3 -m compileall -q "$APP_DIR"
python3 "$APP_DIR/vault.py" setup
python3 "$APP_DIR/vault.py" migrate "$STAGE/migration"
install -d -m 0700 -o mollray -g mollray /var/lib/mollray-audit
node --check "$APP_DIR/frontend/app.js"
cat > "$SERVICE_FILE" <<SERVICE
[Unit]
Description=mollray Panel (loopback only)
After=network.target
[Service]
Type=simple
EnvironmentFile=$PANEL_ENV
ExecStart=/usr/bin/python3 $APP_DIR/server.py
User=mollray
Group=mollray
WorkingDirectory=$APP_DIR
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/lib/mollray-audit
ProtectHome=true
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_UNIX
[Install]
WantedBy=multi-user.target
SERVICE
cat > "$AGENT_SERVICE" <<SERVICE
[Unit]
Description=mollray allowlisted privileged local agent
After=local-fs.target
[Service]
Type=simple
ExecStart=/usr/bin/python3 $APP_DIR/agent.py
User=root
Group=root
RuntimeDirectory=mollray
RuntimeDirectoryMode=0755
UMask=0077
Restart=on-failure
RestartSec=3
PrivateTmp=true
ProtectHome=true
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
SERVICE
systemctl daemon-reload
systemctl enable --now mollray-agent
systemctl enable --now mollray-panel

# Panel is only reachable by nginx on selected public port, TLS enabled.
cat > "$NGINX_SITE" <<NGINX
server {
    listen 80;
    listen [::]:80;
    server_name $DOMAIN;
    location ^~ /.well-known/acme-challenge/ {
        root /var/lib/letsencrypt;
        default_type text/plain;
        try_files \$uri =404;
    }
    location / { return 301 https://\$host\$request_uri; }
}
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name $DOMAIN;
    ssl_certificate /etc/letsencrypt/live/$DOMAIN/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$DOMAIN/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    root $WEB_DIR;
    index index.html;
    location / { try_files \$uri \$uri/ =404; }
}
server {
    listen $PANEL_PORT ssl;
    listen [::]:$PANEL_PORT ssl;
    server_name $DOMAIN;
    ssl_certificate /etc/letsencrypt/live/$DOMAIN/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$DOMAIN/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    location = / { return 404; }
    location / {
        return 404;
    }
    location ^~ $PANEL_PATH {
        access_log off;
        proxy_pass http://127.0.0.1:$PANEL_PORT;
        proxy_http_version 1.1;
        proxy_set_header Host \$http_host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_connect_timeout 3s;
        proxy_read_timeout 60s;
    }
}
NGINX
# Nginx and app cannot listen on same port; patch loopback port of the app to a random free port.
BACKEND_PORT=$(python3 - <<'PY'
import socket
s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1]);s.close()
PY
)
sed -i "s/^MOLLRAY_PANEL_PORT=.*/MOLLRAY_PANEL_PORT=$BACKEND_PORT/" "$PANEL_ENV"
sed -i "s|proxy_pass http://127.0.0.1:$PANEL_PORT;|proxy_pass http://127.0.0.1:$BACKEND_PORT;|" "$NGINX_SITE"
systemctl restart mollray-panel
systemctl is-active --quiet mollray-agent || fail 'Агент не запустился. Проверьте: journalctl -u mollray-agent -n 50'
systemctl is-active --quiet mollray-panel || fail 'Панель не запустилась. Проверьте: journalctl -u mollray-panel -n 50'
nginx -t
systemctl reload nginx
python3 "$APP_DIR/deploy.py"
install -d -m 0755 /etc/letsencrypt/renewal-hooks/deploy
cat >/etc/letsencrypt/renewal-hooks/deploy/mollray-nginx <<'HOOK'
#!/bin/sh
/usr/sbin/nginx -t && /usr/bin/systemctl reload nginx
HOOK
chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/mollray-nginx

log 'Запуск отдельной задачи установки WEB Proxy и Psiphon.'
python3 "$APP_DIR/provision.py" --start || log 'Не удалось запустить задачу; повторите в панели.'

log 'Установка завершена.'
printf '\nАдрес: https://%s:%s%s\nЛогин: %s\nПароль: %s\n' "$DOMAIN" "$PANEL_PORT" "$PANEL_PATH" "$PANEL_LOGIN" "$PANEL_PASSWORD"
printf '\nСохраните пароль в менеджере паролей. Панель хранит только хеш.\n'
unset PANEL_PASSWORD
printf 'Важно: для доступа нужен TCP %s, для сайта 80/443. На CDN нестандартный порт может не проксироваться.\n' "$PANEL_PORT"
printf 'Xray и native Telemt исходно остановлены. WEB и Psiphon устанавливаются отдельной службой; проверьте статус в панели.\n'
