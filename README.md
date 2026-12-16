# MollRay Panel — Developer MVP v0.2

**Минимально рабочая панель для разработчика**, рассчитанная на установку на один чистый VPS. Здесь уже есть **настоящие операции с системой**, а не localStorage-демо. Простой режим пока отложен.

## Что работает

- 🔐 Вход по 20-символьным случайным логину и паролю, HTTPS и случайный URL из двух сегментов. CSRF-защита, HttpOnly/Secure/SameSite cookie, лимит ошибок входа.
- 📊 Живые статусы `nginx`, `xray`, `telemt` через systemd.
- 🧩 **Редактор Xray config.json**: открыть, изменить, проверить через `xray run -test -config`, применить, создать резервную копию и выполнить откат, если Xray не запустился.
- 🌐 **Редактор HTML сайта Nginx**, сохранение на VPS и резервная копия.
- ▶️ Запуск, остановка и перезапуск Xray/Telemt. Для Nginx разрешён только reload после `nginx -t`.
- 📋 Журналы Nginx/Xray/Telemt и служб MollRay (последние 75 строк).
- 🛡️ Раздельные процессы: панель работает от непривилегированного `mollray`, ограниченный root-агент принимает запросы только через локальный Unix-сокет `/run/mollray/agent.sock`. **Публичный API управления не нужен**: браузер общается только с авторизованным интерфейсом на том же домене.

**Пока нет:** автоматического создания VLESS/REALITY, MTProto/WEB Proxy из формы, WireGuard/AmneziaWG, DNS и маршрутов, подписок, multi-hop или multi-VPS. Для Xray сейчас **ручной JSON-редактор**, а не готовые мастера. План: [docs/DEVELOPER_ROADMAP.ru.md](docs/DEVELOPER_ROADMAP.ru.md).

## Перед установкой

**Рекомендуется тестовый чистый VPS.** Поддерживаются Debian 12/13 и Ubuntu 24.04 с systemd. Нужны root и работающее DNS-имя. На VPS не должно быть важных сайтов на Nginx — скрипт меняет его конфигурацию и отключает стандартный сайт `default`.

Порты: TCP **80** для HTTP-01 Let's Encrypt, TCP **443** для сайта и отдельный HTTPS-порт **20000–60000** для Developer UI. Укажите нужные правила во внешнем firewall провайдера. **Настоятельно рекомендуется ограничить доступ к порту панели своим IP или через VPN**. Скрипт специально не меняет SSH/firewall автоматически, чтобы не заблокировать вам доступ.

Для прямого DNS нужна A-запись (и корректная AAAA, если она есть). Через CDN/балансировщик challenge `/.well-known/acme-challenge/*` должен достигать этого VPS по HTTP:80. DNS-01 ещё не реализован. CDN может **не пропускать нестандартный порт панели**.

## Установка

```bash
sudo -i
apt-get update && apt-get install -y git
git clone https://github.com/molltay-dev/mollray-panel.git
cd mollray-panel
bash install.sh
```

Скрипт спрашивает домен, прямой DNS либо CDN, email для Certbot, порт панели и подтверждение. Затем ставит Nginx, Certbot, Xray Core, Telemt и MollRay. Telemt WEB Proxy — функция самого Telemt, а не отдельный скачиваемый пакет. **Xray и Telemt после установки остановлены**, чтобы не открывать ещё не настроенные слушатели.

В конце будут показаны реальные реквизиты:

```text
Адрес: https://panel.example.com:39124/AAAAAAAAAAAAAAAAAAAA/BBBBBBBBBBBBBBBBBBBB/
Логин: <20 случайных символов>
Пароль: <20 случайных символов>
```

Пример выше — **не действующие данные**. Настоящие реквизиты сохраните; root-only копия пароля находится в `/etc/mollray/admin-password`, переменные процесса — в `/etc/mollray/panel.env`.

Сайт: `https://ваш-домен/`. Панель: **точный** URL с портом и двумя сегментами, напечатанный установщиком.

## Управление и диагностика

```bash
systemctl status mollray-agent mollray-panel nginx xray telemt
journalctl -u mollray-agent -n 80 --no-pager
journalctl -u mollray-panel -n 80 --no-pager
nginx -t
certbot certificates
certbot renew --dry-run
```

Файлы: `/usr/local/etc/xray/config.json` (Xray), `/var/www/mollray/index.html` (статический сайт), `/etc/nginx/sites-available/mollray.conf` (Nginx), `/var/lib/mollray/backups/` (до 10 последних резервных копий каждого изменяемого файла).

**Важно:** при ошибке Certbot или других системных операций установщик может оставить частично настроенный Nginx и не поддерживает безопасный повторный запуск поверх недоустановленной системы. Для первого теста используйте снимок VPS. Автоматическое обновление панели, MFA, расширенный аудит и проверка безопасности перед публичным production-развёртыванием ещё не готовы. Скрипты сторонних установщиков Xray и Telemt загружаются из их GitHub-репозиториев; их версии пока не зафиксированы.

## Проверка кода

```bash
python3 -m unittest discover -s tests -v
python3 -m compileall -q backend
node --check frontend/app.js    # если установлен Node.js
bash -n install.sh
```

Юнит- и интеграционные тесты выполняются без реального Xray. Полное развёртывание на VPS пока **не проверено** — после первого тестового запуска будем дорабатывать по фактическим логам. Ни VPN, ни random-path, ни шифрование сами по себе не гарантируют анонимность.
