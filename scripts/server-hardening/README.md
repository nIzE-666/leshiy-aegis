# Серверный харденинг Leshiy-AEGIS (Entry → Exit VPS)

Боевой набор для защиты Linux VPS (Ubuntu 24.04+ / Debian 12+, ядро 5.10+) под **Leshiy-AEGIS** от инфраструктурных и DPI/ТСПУ-угроз 2026 года.

## Какие угрозы 2026 года закрывает этот набор

| Угроза 2026 года | Файл в наборе | Как нейтрализуется |
|---|---|---|
| **DPI-анализ `ClientHello` у немодифицированных клиентов (Android / iOS без root и jailbreak)** | [`aegis_wsize_desync.bpf.c`](./aegis_wsize_desync.bpf.c) + [`Makefile`](./Makefile) | eBPF `sock_ops` зажимает начальное приёмное окно TCP в `SYN-ACK` (`BPF_SOCK_OPS_RWND_INIT`) и на `BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB` (`TCP_WINDOW_CLAMP`), заставляя ОС клиента дробить `ClientHello` на мелкие сегменты. После приёма ~2 КБ (завершения `ClientHello`) окно автоматически восстанавливается до 4 МБ (`wssize_fixer` на стороне сервера), а перехват отключается — нулевой overhead на скорости скачивания. |
| **Блокировка и шейпинг QUIC/UDP по фиксированному порту 443** | [`aegis-server-harden.sh`](./aegis-server-harden.sh) | Двухстековый (IPv4 + IPv6) `nftables` `redirect` перенаправляет диапазон UDP-портов `--hop-range` (по умолчанию `20000-40000`) на QUIC-порт `leshiy` (`443`), с `notrack` на loopback и тюнингом таймаутов/ёмкости `conntrack`. |
| **`/32`-бан Entry VPS при случайной утечке прямого egress-трафика (баг конфига)** | [`aegis-server-harden.sh`](./aegis-server-harden.sh) (`--role entry`) | Железный файрвол **`Ingress ≠ Egress`** (`output policy drop`): разрешает Entry-серверу новые исходящие соединения **только** на `lo` (`127.0.0.1:8443`), явный `--exit-ip` и опциональные флаги обслуживания (`--allow-dns`, `--allow-updates`, `--allow-ntp`, `--allow-ssh-out`). Любой другой выход жёстко дропается и логируется с префиксом `[AEGIS-EGRESS-BLOCK]`. |
| **ASN↔SNI несоответствие, `dest IP leak` и антибот чужих доноров** | [`setup-self-steal.sh`](./setup-self-steal.sh) + [`self-steal-nginx.conf.tpl`](./self-steal-nginx.conf.tpl) | Локальный **Self-Steal Nginx** на `127.0.0.1:8443` (TLS 1.3 + HTTP/2) с пулом из **4+ собственных поддоменов** (`cdn`, `static`, `api`, `assets`), реальной статикой (HTML/CSS/JS/JSON), `ssl_reject_handshake` на чужие SNI/IP, единым loopback-origin `127.0.0.1:8080` для QUIC `masquerade_origin` и автообновлением Let's Encrypt. |

---

## Архитектура защищённой пары `Entry → Exit`

```text
  Android / iOS / Desktop (без root)
        │
        │  TCP/443 (REALITY + eBPF wsize desync на ClientHello)
        │  UDP/20000-40000 ──(nftables redirect)──▶ UDP/443 (QUIC/HTTP-3)
        ▼
┌──────────────────────────────────────────────────────────┐
│  ENTRY VPS (внешний IP: <ENTRY_IP>, домен: example.com)  │
│                                                          │
│  [eBPF sock_ops]  aegis_wsize_desync (/sys/fs/cgroup)    │
│  [nftables]       UDP 20000-40000 -> :443 (IPv4 + IPv6)  │
│                   lo -> notrack                          │
│                   output policy DROP (Ingress != Egress) │
│                                                          │
│  leshiy (:443) ──(активный пробинг / REALITY dest)──▶    │
│       └──▶ Self-Steal Nginx (127.0.0.1:8443 TLS 1.3)     │
│            + QUIC masquerade (127.0.0.1:8080 HTTP)       │
│            Пул SNI: cdn / static / api / assets          │
│                                                          │
│  leshiy ──(ТОЛЬКО на <EXIT_IP>:443 QUIC connector)───────┼──┐
└──────────────────────────────────────────────────────────┘  │
                                                              │
                                                              ▼
                                           ┌──────────────────────────────┐
                                           │  EXIT VPS (<EXIT_IP>)        │
                                           │  nftables input: ONLY        │
                                           │  <ENTRY_IP> -> :443 + SSH    │
                                           │  BBR + fq + 16 MiB + ICMP    │
                                           └──────────────┬───────────────┘
                                                          ▼
                                                 Открытый интернет
```

---

## Пошаговая настройка за 5 минут

### Предварительные требования

1. **Два VPS** на Ubuntu 24.04 LTS (или Debian 12+):
   - **Exit VPS** (`<EXIT_IP>`) — чистый сервер выхода в интернет.
   - **Entry VPS** (`<ENTRY_IP>`) — сервер приёма клиентов и маскировки.
2. **Собственный домен** (например, `example.com`) с A/AAAA-записями минимум для 4 поддоменов, указывающими на `<ENTRY_IP>`:
   - `cdn.example.com`
   - `static.example.com`
   - `api.example.com`
   - `assets.example.com`
3. Установленный `leshiy` на обоих серверах (см. корневой `README.md` / `scripts/install.sh`).

---

### Шаг 1. Подготовка и харденинг Exit VPS (1 минута)

На **Exit VPS**:

1. Запустите `leshiy` в роли `exit` (неинтерактивно с обязательными `--host` и `--dest`, либо интерактивно через `-i`) и сохраните выданный connector URI (`leshiy://...`):
   ```bash
   # Неинтерактивный режим (требует --host и --dest):
   leshiy quickstart --host <EXIT_IP>:443 --dest www.microsoft.com:443 --role exit --quic-listen 0.0.0.0:443

   # Или интерактивный мастер:
   leshiy quickstart -i --role exit
   ```
2. Проверьте правила файрвола и `sysctl` в режиме `--dry-run` (проверяет синтаксис через `nft -c -f`, автоопределяет SSH-порт и печатает diff без изменения хоста), затем примените харденинг (ограничив доступ к туннельным портам **только** с IP вашего Entry VPS):

```bash
cd /path/to/leshiy-aegis/scripts/server-hardening

# Предпросмотр + валидация nft -c -f + diff без изменений (root не нужен)
./aegis-server-harden.sh --role exit --entry-ip <ENTRY_IP> --quic-port 443 --dry-run

# Боевое применение (автобэкап в /var/backups/leshiy-aegis/<timestamp>/,
# валидация nft -c -f до изменений, автооткат по ERR trap, BBR + fq + 16 MiB + nftables)
sudo apt-get update && sudo apt-get install -y nftables
sudo ./aegis-server-harden.sh --role exit --entry-ip <ENTRY_IP> --quic-port 443
```

---

### Шаг 2. Развёртывание Self-Steal Nginx на Entry VPS (2 минуты)

На **Entry VPS** (до включения жёсткого `output policy drop`, пока доступен Let's Encrypt):

```bash
cd /path/to/leshiy-aegis/scripts/server-hardening
sudo apt-get update && sudo apt-get install -y nginx certbot nftables clang make linux-tools-common "linux-tools-$(uname -r)"
```

#### Вариант A (рекомендуемый — DNS-01, порт 80 не открывается вообще)

Пример для Cloudflare (`sudo apt-get install -y python3-certbot-dns-cloudflare`):

```bash
# Подготовьте /etc/letsencrypt/cloudflare.ini (права 0600):
# dns_cloudflare_api_token = <ваш_токен>

# Предпросмотр
./setup-self-steal.sh \
  --domain example.com \
  --subdomains cdn,static,api,assets \
  --email ops@example.com \
  --challenge dns --dns-plugin cloudflare \
  --dns-credentials /etc/letsencrypt/cloudflare.ini \
  --dry-run

# Развёртывание
sudo ./setup-self-steal.sh \
  --domain example.com \
  --subdomains cdn,static,api,assets \
  --email ops@example.com \
  --challenge dns --dns-plugin cloudflare \
  --dns-credentials /etc/letsencrypt/cloudflare.ini
```

#### Вариант B (HTTP-01 webroot — если нет API DNS-провайдера)

```bash
sudo ./setup-self-steal.sh \
  --domain example.com \
  --subdomains cdn,static,api,assets \
  --email ops@example.com \
  --challenge webroot
```

Скрипт создаст статические сайты-прикрытия в `/var/www/aegis-self-steal/`, поднимет Nginx строго на `127.0.0.1:8443` (TLS 1.3 + HTTP/2) и `127.0.0.1:8080` (HTTP для QUIC masquerade), установит deploy-hook обновления сертификатов в `/etc/letsencrypt/renewal-hooks/deploy/99-leshiy-aegis-reload.sh` и выведет готовый блок для `/etc/leshiy/server.toml`:

```toml
listen = "0.0.0.0:443"
dest   = "127.0.0.1:8443"
server_names = ["cdn.example.com", "static.example.com", "api.example.com", "assets.example.com"]

quic_listen       = "0.0.0.0:443"
quic_domain       = "cdn.example.com"
quic_cert_path    = "/etc/leshiy/certs/fullchain.pem"
quic_key_path     = "/etc/leshiy/certs/privkey.pem"
masquerade_origin = "127.0.0.1:8080"

# Каскад на Exit VPS (обязательно для Entry!)
connector = "leshiy://<EXIT_URI>"
```

Перезапустите `leshiy`:

```bash
sudo systemctl restart leshiy
```

---

### Шаг 3. Сборка и подключение eBPF `aegis_wsize_desync` на Entry VPS (1 минута)

Программа полностью self-contained — не требует `vmlinux.h` и `libbpf-dev`, собирается штатным `clang`:

```bash
cd /path/to/leshiy-aegis/scripts/server-hardening

# Сборка и проверка ELF/BTF секций
make
make verify

# Загрузка в ядро и подключение к cgroup v2 (/sys/fs/cgroup)
sudo make load

# Закрепление в systemd (автозагрузка до старта leshiy.service после ребута)
sudo make install-systemd
```

#### Живая настройка без перезапуска (`aegis_cfg` map)

По умолчанию программа сразу активна на порту `443` (`init_rwnd=1`, `clamp=1280 B`, `unclamp_at=2048 B`, `restore=4 MiB`). Параметры можно менять на лету:

```bash
# Пример: нестандартный порт 8443 или агрессивный MSS=128 для компактных non-PQ ClientHello
sudo make set-config PORT=443 CLAMP_WSIZE=1280 UNCLAMP_BYTES=2048 RESTORE_WSIZE=4194304 LISTEN_MSS=0

# Временный обход без отключения программы (для диагностики)
sudo make disable
sudo make enable

# Просмотр счётчиков (сколько соединений зажато и восстановлено)
sudo make status
```

---

### Шаг 4. Включение жёсткого файрвола `Ingress ≠ Egress` + Port Hopping на Entry VPS (1 минута)

> **Автозащита от потери SSH и безопасное применение:**
> - **Автоопределение SSH-порта:** если `--ssh-port` не задан, скрипт автоматически собирает порты из `sshd -T`, `/etc/ssh/sshd_config*`, активных сокетов `sshd` и `$SSH_CONNECTION` и гарантированно разрешает их в `nftables` до включения `output policy drop`. При необходимости можно задать порт(ы) явно через `--ssh-port <PORT[,PORT...]>`.
> - **Атомарная проверка до изменений:** сначала рендерятся файлы и проверяется `nft -c -f`; только после успешной проверки создаётся бэкап текущего `nft list ruleset` и живых `sysctl`-параметров в `/var/backups/leshiy-aegis/<UTC-timestamp>/` (и симлинк `latest`).
> - **Автооткат (`ERR` trap):** при любой ошибке посередине применения `trap` автоматически восстанавливает прежние `sysctl` и таблицу `inet leshiy_aegis`, не трогая чужие таблицы файрвола.

```bash
cd /path/to/leshiy-aegis/scripts/server-hardening

# 1. Проверьте генерируемый nftables-конфиг, nft -c -f и diff в dry-run (без изменений хоста)
./aegis-server-harden.sh \
  --role entry \
  --exit-ip <EXIT_IP> \
  --quic-port 443 \
  --hop-range 20000-40000 \
  --allow-ntp \
  --dry-run

# 2. Примените боевой lockdown (разрешены только lo, <EXIT_IP> и NTP для точности часов REALITY)
sudo ./aegis-server-harden.sh \
  --role entry \
  --exit-ip <EXIT_IP> \
  --quic-port 443 \
  --hop-range 20000-40000 \
  --allow-ntp
```

> **Примечание по `--allow-ntp`:** протокол REALITY проверяет расхождение времени (`max_time_diff_secs = 120`). Флаг `--allow-ntp` открывает только UDP/123 для `chrony`/`systemd-timesyncd`, не открывая DNS или HTTP/HTTPS наружу. Для максимальной строгости можно опустить даже `--allow-ntp`.

#### Окно обслуживания на Entry VPS (обновление ОС / продление Certbot)

Скрипт полностью идемпотентен. На время `apt upgrade` или `certbot renew` временно откройте нужные флаги, затем сразу закройте обратно:

```bash
# Открыть окно обслуживания (DNS + HTTP/HTTPS + HTTP-01 при webroot)
sudo ./aegis-server-harden.sh --role entry --exit-ip <EXIT_IP> \
  --quic-port 443 --hop-range 20000-40000 --allow-dns --allow-updates

sudo apt-get update && sudo apt-get upgrade -y
sudo certbot renew

# Вернуть строгий Ingress != Egress lockdown
sudo ./aegis-server-harden.sh --role entry --exit-ip <EXIT_IP> \
  --quic-port 443 --hop-range 20000-40000 --allow-ntp
```

---

## Шаг 5. Проверка боевой защиты (Checklist)

1. **Проверка железного `Ingress ≠ Egress` на Entry VPS** — прямой выход в интернет должен **немедленно блокироваться**:
   ```bash
   curl -m 3 https://1.1.1.1
   # Ожидается: таймаут / ошибка соединения

   sudo journalctl -k -n 20 | grep AEGIS-EGRESS-BLOCK
   # Ожидается: запись ядра [AEGIS-EGRESS-BLOCK] с заблокированным пакетом
   ```

2. **Проверка Self-Steal Nginx и защиты от перебора SNI**:
   ```bash
   # Валидный поддомен из пула -> HTTP/2 200, TLSv1.3, без версии Nginx
   curl -sI --resolve cdn.example.com:8443:127.0.0.1 https://cdn.example.com:8443/
   curl -s  --resolve api.example.com:8443:127.0.0.1 https://api.example.com:8443/v1/health

   # Неизвестный SNI -> TLS handshake alert (сертификат не утекает!)
   openssl s_client -connect 127.0.0.1:8443 -servername unknown.invalid </dev/null
   ```

3. **Проверка eBPF `aegis_wsize_desync`**:
   ```bash
   sudo make status
   # После подключения клиента счётчики rwnd_init_hits, passive_clamps и
   # window_restores должны расти (а setsockopt_errors == 0).
   ```

4. **Проверка счётчиков UDP Port Hopping и `sysctl`**:
   ```bash
   sudo nft list table inet leshiy_aegis
   sysctl net.ipv4.tcp_congestion_control net.core.default_qdisc net.ipv4.ping_group_range
   # Ожидается: bbr, fq, 0 2147483647
   ```

---

## Удаление и аварийный откат (`--uninstall` / `--rollback`)

Удаление затрагивает **только** таблицу `table inet leshiy_aegis`, `/etc/nftables.d/leshiy-aegis.nft` и `/etc/sysctl.d/99-leshiy-aegis.conf` — сторонние таблицы файрвола (`ufw`, `docker`, `fail2ban` и др.) и сервисы не затрагиваются.

```bash
# Предпросмотр удаления без изменений
./aegis-server-harden.sh --uninstall --dry-run

# Чистое удаление таблицы leshiy_aegis и sysctl 99-leshiy-aegis.conf
sudo ./aegis-server-harden.sh --uninstall

# Или откат с восстановлением предыдущих sysctl-значений и состояния таблицы из бэкапа:
sudo ./aegis-server-harden.sh --rollback --restore-backup
# (можно указать конкретный каталог: --restore-backup /var/backups/leshiy-aegis/<timestamp>)

# Отключить и выгрузить eBPF-программу
sudo make unload
sudo systemctl disable --now aegis-wsize-desync.service 2>/dev/null || true
```
