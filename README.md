# Leshiy-AEGIS

**Защищённый Pure-Rust VPN/прокси-туннель с 4-этажным харденингом против российского ТСПУ/DPI образца 2026 года.**

> **English summary:** **Leshiy-AEGIS** (`nIzE-666/leshiy-aegis`) is a hardened personal fork of [bigunmd/leshiy](https://github.com/bigunmd/leshiy) (by Mikhail Bigun, `AGPL-3.0-only`) focused on surviving 2026 Russian TSPU/DPI censorship regimes in pure Rust (`#![forbid(unsafe_code)]` in core crates). It adds a 4-tier transport survival stack — **L1** QUICv2 (RFC 9369) + HMAC Port Hopping + GF(2⁸) RS-FEC, **L2** REALITY PQ/Classic + Aparecium active-probe hardening + Rootless Userspace Desync + Early Padding + VIP QoS, **L3** `<14 KiB` Micro-Session Pool over Session Continuity, and **L4** Multipath DNS / TCP-53 (RFC 7766) + Ed25519 Fountain Bootstrap — alongside strict `Ingress ≠ Egress` (`BlackholeEgress` + `nftables`), eBPF `SYN-ACK wsize` desync, an Android 1-tap 43-RU-apps anti-ban preset, and a deterministic local TSPU simulator (`leshiy-tspu-lab`). See [`docs/FEATURE_READINESS.md`](docs/FEATURE_READINESS.md) for the honest `Stable` vs. `Experimental` status matrix, [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for attributions, and [`docs/AEGIS_ARCHITECTURE_RU.md`](docs/AEGIS_ARCHITECTURE_RU.md) for the full Russian architecture & operations manual.

---

> ### Лицензия и благодарность (`AGPL-3.0-only`)
>
> **Leshiy-AEGIS** — это форк и специализированное развитие оригинального проекта **[bigunmd/leshiy](https://github.com/bigunmd/leshiy)**, созданного **Михаилом Бигуном (Mikhail Bigun)**.
> Огромная благодарность автору за чистую Pure-Rust архитектуру без C-стека TLS, `#![forbid(unsafe_code)]` в основных крейтах, гибрид REALITY + HTTP/3-QUIC, встроенную цепочку `Entry → Exit`, кроссплатформенный TUN-движок и нативный клиент Android.
>
> Как и оригинал, проект распространяется под лицензией **GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)** — см. [`LICENSE`](LICENSE). Расширения протокола обратно совместимы с базовым `leshiy` через согласование capability-битов внутри зашифрованного рукопожатия (`leshiy-core/src/version.rs`).

---

## Содержание

- [Архитектура 4 этажей выживания](#архитектура-4-этажей-выживания)
- [Что добавлено в Leshiy-AEGIS поверх базового Leshiy](#что-добавлено-в-leshiy-aegis-поверх-базового-leshiy)
- [Быстрый старт](#быстрый-старт)
  - [1. Готовые сборки (Actions / Releases) или локальная сборка](#1-готовые-сборки-actions--releases-или-локальная-сборка)
  - [2. Развёртывание пары `Entry → Exit` VPS](#2-развёртывание-пары-entry--exit-vps)
  - [3. Локальный симулятор ТСПУ-2026 (`leshiy-tspu-lab`)](#3-локальный-симулятор-тспу-2026-leshiy-tspu-lab)
  - [4. Полная документация](#4-полная-документация)
- [Безопасность и статус проекта](#безопасность-и-статус-проекта)
- [Лицензия и атрибуции](#лицензия-и-атрибуции)

---

## Архитектура 4 этажей выживания

Сеть на разных операторах и в разное время ведёт себя по-разному: дома открыт скоростной UDP, в метро включается UDP Blackout, на мобильном LTE срабатывает «тихая заморозка» TCP после 16 КБ, а при жёстком белом списке (СЗС) наружу выходят только DNS-запросы. **Leshiy-AEGIS** каскадно спускается по 4 этажам защиты, сохраняя логическую сессию приложений:

```text
  Приложения (Браузер, мессенджеры, SSH, звонки) → TUN (MTU 1340 + DNS AAAA-Guard)
                                      │
          ┌───────────────────────────▼───────────────────────────┐
          │   Session Continuity («Неубиваемая нить») + VIP QoS   │
          │   seq: u64 + RetransmitRing 512 КБ + HMAC Resume      │
          └──┬──────────────────┬─────────────────┬────────────┬──┘
             ▼                  ▼                 ▼            ▼
    ┌─────────────────┐ ┌──────────────┐ ┌──────────────┐ ┌──────────────────┐
    │  ЭТАЖ 1 (L1)    │ │  ЭТАЖ 2 (L2) │ │  ЭТАЖ 3 (L3) │ │  ЭТАЖ 4 (L4)     │
    │  QUICv2 RFC9369 │ │  REALITY TLS │ │  <14 КБ      │ │  Multipath DNS   │
    │  + Port Hopping │ │  PQ/Classic  │ │  Micro-      │ │  UDP/53 → TCP/53 │
    │  + GF(2⁸) FEC   │ │  + Desync    │ │  Session     │ │  + Ed25519       │
    │                 │ │  + Padding   │ │  Pool        │ │    Fountain      │
    │  [Макс. скор.]  │ │ [No UDP/DPI] │ │ [16КБ Freeze]│ │ [Белый список]   │
    └─────────────────┘ └──────────────┘ └──────────────┘ └──────────────────┘
```

---

## Что добавлено в Leshiy-AEGIS поверх базового Leshiy

| Компонент / Этаж | Базовый `bigunmd/leshiy` | Добавлено в **Leshiy-AEGIS** |
| --- | --- | --- |
| **L1: QUIC-транспорт** (`leshiy-quic`) | QUICv1 (`0x00000001`), фиксированный UDP-порт | **QUICv2 (RFC 9369, `0x6b3343cf`)**, детерминированный **HKDF/HMAC-SHA256 Port Hopping** (`20000–40000`) + экстренный прыжок от 420-с 4-tuple бана, потоковый адаптивный **`GF(2^8)` Reed-Solomon FEC** (`K=2..8, P=0..2`, восстановление 1–2 потерь за 0 RTT) |
| **L2: REALITY TLS + Desync + Шейпинг** (`leshiy-tls`, `leshiy-reality`, `leshiy-core`) | PQ-профиль (`yandex`/`chrome`), цельный `ClientHello`, фиксированный keepalive, общая очередь | Когерентные **PQ** (`yandex`, `chrome_pq`, `firefox_pq`) и односегментные **Classic** (`chrome_classic`, `firefox_classic`, `< 600 Б`) профили; **Aparecium-fix** (валидный `ServerHello`, сертификатный флайт и replay-консистентность через Self-Steal); **Rootless Userspace Desync** (`tls_record_split`, `tcp_write_split`, `combined`) без root/WinDivert; **Bidirectional Early Padding** (`12` кадров × `64..=768 Б` CSPRNG) + keepalive-джиттер `±35%`; двухуровневый **VIP QoS** (`VIP_BURST_LIMIT=8`) |
| **L3: Непрерывность сессии и Micro-Session Pool** (`leshiy-core`, `leshiy-reality`) | Разрыв/зависание носителя обрывает потоки | **`<14 КБ` Micro-Session Pool** (`CAP_MICRO_POOL`) поверх **Session Continuity** (`CAP_SESSION_RESUME`, `RetransmitRing` 512 КБ, аутентифицированный HMAC-SHA256 `Resume`/`ResumeAck` с ростом `epoch`) — ротация TCP-носителей ниже 16-КБ порога тихой заморозки ТСПУ (`L4-25` / `L4-8`) без обрыва приложений |
| **L4: Аварийный канал под белые списки** (`leshiy-dns`) | Отсутствует | **Multipath DNS-туннель** (Base32 `QNAME` / `TXT` + `ReplayWindow`) с автоэскалацией на **TCP/53 (RFC 7766)** при `TC=1` или потерях + **Ed25519 Fountain-Code Bootstrap** для доставки подписанных манифестов серверов даже при 50%+ потерях DNS |
| **Изоляция Entry и eBPF-харденинг** (`leshiy-reality`, `scripts/server-hardening/`) | Прямой egress доступен при ошибке конфига, базовый `install.sh` | Программный предохранитель **`BlackholeEgress`** (запрет прямого TCP/UDP/ICMP с Entry-узла), файрвол **`Ingress ≠ Egress`** (`nftables` `output policy drop` + Port Hopping `20000-40000 → :443`), **Self-Steal Nginx** на 4+ своих поддоменов и **eBPF `SYN-ACK wsize` desync** (`aegis_wsize_desync.bpf.c` — фрагментация `ClientHello` для любых клиентов без root с возвратом окна до 4 МБ после 2 КБ) |
| **TUN-движок и Android-клиент** (`leshiy-tun`, `apps/android/`) | MTU 1400, ручной выбор исключений | Безопасный **MTU `1340`** против чёрных дыр LTE/NAT64, локальный **DNS AAAA-Guard** (0-RTT пустой `NOERROR` при IPv4-only VPN), **Doze-aware Keepalive**, двойной DNS (`9.9.9.9` / `1.1.1.1`) и кнопка **«Исключить банки и сервисы РФ (Анти-бан)»** (**43 RU-приложения в 1 тап**) |
| **Стенд проверки ТСПУ** (`leshiy-tspu-lab`) | Отсутствует | Локальный детерминированный симулятор **7 режимов ТСПУ-2026 + активный TLS-зонд `Aparecium`** (8 автоматических сценариев `selftest`, ручной `run`-прокси и `probe` для реального Entry VPS) |
| **CI / Релизы форка** (`.github/workflows/`) | Сборка завязана на ключи подписи upstream | Готовые артефакты **Android Debug APK** (`android-ci`) и **Windows/Linux Desktop** (`desktop-ci`) на каждый пуш без секретов подписи; теги `v*`, `android-v*`, `desktop-v*` публикуют релизы форка |

---

## Быстрый старт

### 1. Готовые сборки (Actions / Releases) или локальная сборка

#### Скачать готовые сборки из репозитория (`nIzE-666/leshiy-aegis`)
- **[GitHub Actions](https://github.com/nIzE-666/leshiy-aegis/actions)** (обновляются автоматически на каждый пуш в `main` / `master`):
  - **Android APK:** вкладка **Actions → `android-ci`** → артефакт `leshiy-aegis-android-debug-apk`.
  - **Windows / Linux Desktop:** вкладка **Actions → `desktop-ci`** → артефакты `leshiy-aegis-desktop-windows` (`.exe`/`.msi` с проверенным `wintun.dll`) и `leshiy-aegis-desktop-linux` (`.deb`, `.rpm`, `.AppImage`).
- **[GitHub Releases](https://github.com/nIzE-666/leshiy-aegis/releases) и скрипты установки форка:** при публикации тегов `vX.Y.Z` (CLI/сервер + Docker-образ `ghcr.io/nize-666/leshiy-aegis`), `android-vX.Y.Z` и `desktop-vX.Y.Z` готовые сборки и инсталляторы выкладываются в `nIzE-666/leshiy-aegis`:
  ```bash
  # Установка сервера (Linux VPS, нативно или --docker -> ghcr.io/nize-666/leshiy-aegis)
  curl -fsSL https://github.com/nIzE-666/leshiy-aegis/releases/latest/download/install.sh | sudo sh

  # Установка CLI-клиента без root (~/.local/bin/leshiy)
  curl -fsSL https://github.com/nIzE-666/leshiy-aegis/releases/latest/download/install-client.sh | sh
  ```
  > Инсталляторы по умолчанию используют исключительно `nIzE-666/leshiy-aegis` и **никогда** не откатываются скрытно на upstream (для явного тестирования совместимости с оригиналом предусмотрен флаг `--upstream-leshiy`).

> **Важно для Android:** сразу после импорта ссылки `leshiy://...` откройте **Раздельное туннелирование → Приложения** и нажмите **«Исключить банки и сервисы РФ (Анти-бан)»** — это в 1 тап исключит из VPN до 43 установленных российских банков, госсервисов и операторов, защищая ваш VPS от `/32`-бана.

#### Собрать локально из исходников
Требуется актуальный Rust (edition 2024):

```bash
# Сборка всех крейтов (CLI, сервер, helper, стенд leshiy-tspu-lab)
cargo build --release --locked

# Или только бинарник leshiy (сервер + CLI-клиент)
cargo build --release --locked -p leshiy

# Интерактивное подключение (SOCKS5-прокси без root или системный TUN VPN)
./target/release/leshiy connect -i
```

---

### 2. Развёртывание пары `Entry → Exit` VPS

Для защиты от `/32`-банов и активного пробинга рекомендуется связка из двух Linux VPS (Ubuntu 24.04+ / Debian 12+, ядро 5.10+) с собственным доменом и 4 поддоменами (`cdn`, `static`, `api`, `assets`):

1. **Exit VPS** — поднимите сервер в роли `exit` (неинтерактивный `quickstart` требует `--host` и `--dest`; либо используйте интерактивный мастер `-i`), сохраните connector URI и примените файрвол:
   ```bash
   # Неинтерактивный режим (с обязательными --host и --dest):
   leshiy quickstart \
     --host <EXIT_IP>:443 \
     --dest www.microsoft.com:443 \
     --role exit \
     --quic-listen 0.0.0.0:443

   # Или интерактивный мастер:
   leshiy quickstart -i --role exit

   cd scripts/server-hardening
   ./aegis-server-harden.sh --role exit --entry-ip <ENTRY_IP> --quic-port 443 --dry-run
   sudo ./aegis-server-harden.sh --role exit --entry-ip <ENTRY_IP> --quic-port 443
   ```
2. **Entry VPS** — поднимите локальный **Self-Steal Nginx** (`./setup-self-steal.sh`), укажите `dest = "127.0.0.1:8443"` и `connector = "leshiy://<EXIT_URI>"` в `/etc/leshiy/server.toml`, соберите и загрузите **eBPF `SYN-ACK wsize` desync** (`make && sudo make load && sudo make install-systemd`), затем включите строгий режим **`Ingress ≠ Egress`** + Port Hopping (скрипт автоматически определяет порт SSH, делает бэкап в `/var/backups/leshiy-aegis/`, валидирует `nft -c -f` до применения и поддерживает безопасный `--uninstall`):
   ```bash
   cd scripts/server-hardening
   ./aegis-server-harden.sh \
     --role entry \
     --exit-ip <EXIT_IP> \
     --quic-port 443 \
     --hop-range 20000-40000 \
     --allow-ntp \
     --dry-run

   sudo ./aegis-server-harden.sh \
     --role entry \
     --exit-ip <EXIT_IP> \
     --quic-port 443 \
     --hop-range 20000-40000 \
     --allow-ntp
   ```

Полная пошаговая инструкция, параметры `certbot` (DNS-01/HTTP-01), проверка eBPF, автобэкапы и восстановление доступа описаны в **[`scripts/server-hardening/README.md`](scripts/server-hardening/README.md)**.

---

### 3. Локальный симулятор ТСПУ-2026 (`leshiy-tspu-lab`)

Проверьте локально (на `127.0.0.1`, без root и без реального цензора), что все 8 встроенных сценариев обхода ТСПУ-2026 проходят:

```bash
# Прогон всех 8 сценариев (7 режимов ТСПУ-2026 + активный TLS-зонд Aparecium)
cargo run -p leshiy-tspu-lab -- selftest

# То же самое быстрее в release-профиле или в JSON-формате
cargo run --release -p leshiy-tspu-lab -- selftest --json
```

Проверяемые сценарии `selftest`:
1. `quicv1-block` — блокировка QUICv1 + 420-с 4-tuple бан → проходит **QUICv2 + Port Hopping**.
2. `udp-blackout` — 100% потеря UDP → автоматический уход на **L2 REALITY TCP**.
3. `tcp-16kb-freeze` — тихая заморозка TCP после 16 КБ без RST/FIN → **`<14 КБ` Micro-Session Pool** поверх **Session Continuity**.
4. `siberian-burst` — «Сибирская волна» (`> 3` `ClientHello` / 400 мс + штраф за смену JA4) → контроль всплесков и стабильный JA4.
5. `sni-unfrag-rst` — немедленный RST на цельный SNI → **Rootless `TlsRecordSplit` / `Combined` Desync**.
6. `pq-2seg-drop` — тихий дроп 2-сегментного PQ `ClientHello` (`> 1400 Б`) → откат на односегментный **Classic TLS-профиль**.
7. `mobile-whitelist-dns` — белый список + 50% потерь UDP DNS + `TC=1` → автоэскалация на **TCP/53 (RFC 7766)** и сборка **Ed25519 Fountain-Code** манифеста.
8. `aparecium-probe` — активный и replay TLS-пробинг проверяет валидный `ServerHello`, отсутствие 0-байтных обрывов и реалистичный размер сертификата.

Также можно проверить свой реальный Entry VPS зондом `Aparecium`:

```bash
cargo run --release -p leshiy-tspu-lab -- probe --target <ENTRY_IP>:443 --sni cdn.example.com
```

---

### 4. Полная документация

- **[`docs/AEGIS_ARCHITECTURE_RU.md`](docs/AEGIS_ARCHITECTURE_RU.md)** — детальное устройство всех 4 этажей, схемы протоколов, настройки TUN/Android, ручные прогоны `leshiy-tspu-lab`, выпуск собственных релизов и контрольный чек-лист перед запуском.
- **[`docs/FEATURE_READINESS.md`](docs/FEATURE_READINESS.md)** — честная матрица готовности всех компонентов (`Stable` / `Field Tested` / `Tested` / `Integrated` / `Implemented` / `Experimental`), разбор компромиссов `<14 КБ` Micro-Session Pool и требования к полевому тестированию на реальных мобильных сетях РФ.
- **[`scripts/server-hardening/README.md`](scripts/server-hardening/README.md)** — руководство по харденингу `Entry → Exit` VPS (`aegis-server-harden.sh`, `setup-self-steal.sh`, eBPF `aegis_wsize_desync.bpf.c`).
- **[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)** — лицензии и атрибуции оригинального `bigunmd/leshiy` и сторонних архитектурных/алгоритмических источников.

---

## Безопасность и статус проекта

- **Честное разделение `Stable` и `Experimental`.** Базовый транспорт (`REALITY`, `QUICv1`, `Entry → Exit`, `TUN`), унаследованный от `bigunmd/leshiy`, имеет статус **`Stable`**, тогда как расширения AEGIS (`L1`/`L2` — **`Tested`**, `L3` Session Continuity / Micro-Session Pool, `L4` DNS-туннель и eBPF desync — **`Experimental`**) требуют полевой проверки на реальных операторах связи РФ — подробная таблица в **[`docs/FEATURE_READINESS.md`](docs/FEATURE_READINESS.md)**.
- **Личный форк без независимого криптоаудита.** Несмотря на Pure-Rust реализацию (`#![forbid(unsafe_code)]` в базовых крейтах), наследие ревью и тестов оригинального `bigunmd/leshiy` и локальный стенд `leshiy-tspu-lab`, проект **не проходил стороннего криптографического аудита** и систематического полевого тестирования на всех операторах связи.
- **Оценивайте свою модель угроз.** Если факт использования средств обхода блокировок несёт для вас серьёзные риски, используйте независимо аудитрованные и проверенные временем решения.
- **Харденинг снижает риск, но не гарантирует анонимность.** `Ingress ≠ Egress`, `BlackholeEgress`, Self-Steal и исключение российских приложений на Android заметно уменьшают вероятность детектирования и `/32`-бана VPS, однако не заменяют операционную безопасность (OpSec) и не являются средством анонимизации.
- **Публичность изменений (`AGPL-3.0-only`).** Если вы модифицируете серверную часть и предоставляете к ней доступ другим пользователям по сети, лицензия обязывает предоставить им исходный код ваших изменений.

---

## Лицензия и атрибуции

Проект распространяется под лицензией **[GNU AGPL-3.0-only](LICENSE)**.

Оригинальная кодовая база: **[bigunmd/leshiy](https://github.com/bigunmd/leshiy)** © Mikhail Bigun (`AGPL-3.0-only`). Все модификации Leshiy-AEGIS публикуются под той же лицензией `AGPL-3.0-only`. Полный перечень атрибуций, архитектурных/алгоритмических источников и лицензий сторонних проектов приведён в **[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)**.
