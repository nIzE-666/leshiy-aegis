# Leshiy-AEGIS: архитектура, защита от ТСПУ 2026 и практическое руководство

> **Лицензия, атрибуция и уведомление о модификации (`AGPL-3.0-only`, §5(a))**
>
> **Leshiy-AEGIS** (`nIzE-666/leshiy-aegis`) — специализированный форк и развитие оригинального проекта **[Leshiy (`bigunmd/leshiy`)](https://github.com/bigunmd/leshiy)** версии **`v1.17.2`** (© **Михаил Бигун / Mikhail Bigun**, `AGPL-3.0-only`), модифицированный участниками **Leshiy-AEGIS (2026-12)**.
> Огромная благодарность автору `bigunmd/leshiy` за чистую Pure-Rust архитектуру без C-стека TLS, `#![forbid(unsafe_code)]`, REALITY + HTTP/3-QUIC, встроенную цепочку `Entry → Exit`, кроссплатформенный TUN-движок и нативный клиент Android.
>
> Как и оригинальный проект, **Leshiy-AEGIS** распространяется под лицензией **GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)** (см. корневой [`LICENSE`](../LICENSE) и [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md)). Все изменения протокола остаются обратно совместимыми через согласование capability-битов внутри зашифрованного хендшейка (`leshiy-core/src/version.rs`), а все зависимости контролируются через `cargo-deny` (`deny.toml`).

---

## Содержание

1. [Чем Leshiy-AEGIS отличается от ванильного `bigunmd/leshiy`](#1-чем-leshiy-aegis-отличается-от-ванильного-bigunmdleshiy)
2. [4-этажная архитектура выживания под ТСПУ 2026](#2-4-этажная-архитектура-выживания-под-тспу-2026)
   - [Этаж 1 (L1): QUICv2 + Port Hopping + Адаптивный RS-FEC](#этаж-1-l1-quicv2--port-hopping--адаптивный-rs-fec)
   - [Этаж 2 (L2): REALITY PQ/Classic + Aparecium-fix + Rootless Desync + Early Padding + VIP QoS](#этаж-2-l2-reality-pqclassic--aparecium-fix--rootless-desync--early-padding--vip-qos)
   - [Этаж 3 (L3): `<14 КБ` Micro-Session Pool поверх Session Continuity («Неубиваемая нить»)](#этаж-3-l3-14-кб-micro-session-pool-поверх-session-continuity-неубиваемая-нить)
   - [Этаж 4 (L4): Multipath DNS / TCP-53 (RFC 7766) + Fountain-Code Bootstrap](#этаж-4-l4-multipath-dns--tcp-53-rfc-7766--fountain-code-bootstrap)
3. [Харденинг TUN-движка и мобильных клиентов (`leshiy-tun` и Android)](#3-харденинг-tun-движка-и-мобильных-клиентов-leshiy-tun-и-android)
4. [Пошаговая инструкция развёртывания](#4-пошаговая-инструкция-развёртывания)
   - [Шаг 1. Entry + Exit VPS (Self-Steal + eBPF + `Ingress ≠ Egress`)](#шаг-1-entry--exit-vps-self-steal--ebpf--ingress--egress)
   - [Шаг 2. Android APK + пресет «43 РФ-банка и приложения в 1 тап»](#шаг-2-android-apk--пресет-43-рф-банка-и-приложения-в-1-тап)
   - [Шаг 3. ПК-клиент (Windows / Linux) и релизы в форке](#шаг-3-пк-клиент-windows--linux-и-релизы-в-форке)
   - [Шаг 4. Локальный стенд `leshiy-tspu-lab`: проверка всех 7 сценариев ТСПУ](#шаг-4-локальный-стенд-leshiy-tspu-lab-проверка-всех-7-сценариев-тспу)
5. [Диагностика и контрольный чек-лист](#5-диагностика-и-контрольный-чек-лист)

---

## 1. Чем Leshiy-AEGIS отличается от ванильного `bigunmd/leshiy`

Оригинальный `bigunmd/leshiy` — отличная база с маскировкой под HTTPS, но в 2025–2026 годах ТСПУ в РФ перешёл к новым методам блокировки:
- разбор **QUICv1 Initial** + 420-секундный бан по 4-tuple (`src_ip:src_port ↔ dst_ip:dst_port`) с обновлением таймера на каждый повтор (модель FOCI 2026);
- полный **UDP Blackout** на мобильных операторах;
- **«тихая заморозка» TCP после 16 КБ** без `RST` и `FIN` (`L4-25` на ШПД / `L4-8` на LTE);
- **«Сибирская волна»** (май–июнь 2026): заморозка при всплеске `> 3` `ClientHello` за 400 мс и эскалация бана `30 с → 120 с`, если клиент меняет JA4 во время заморозки;
- **сброс двухсегментного постквантового `ClientHello`** (`> 1400 Б` у `X25519MLKEM768`) и RST по нефрагментированному SNI;
- **активный и полупассивный TLS-пробинг `Aparecium`** (проверка валидности `ServerHello`, размера сертификатного флайта, replay-консистентности);
- **мобильный «белый список» (СЗС)**, режущий прямые TCP/UDP-подключения к VPS;
- **`/32`-баны IP серверов** из-за утечек через российские банковские/госприложения (`TRANSPORT_VPN` / `tun0`) и прямого egress с Entry-узла.

**Leshiy-AEGIS** закрывает каждый из этих векторов, сохраняя обратную совместимость с базовым протоколом `leshiy`:

| Область | Ванильный `bigunmd/leshiy` | `nIzE-666/leshiy-aegis` |
|---|---|---|
| **QUIC-транспорт (`leshiy-quic`)** | QUICv1 (`0x00000001`), фиксированный UDP-порт | **QUICv2 (RFC 9369, `0x6b3343cf`)**, детерминированный **HKDF/HMAC-SHA256 Port Hopping** (`20000–40000`) + экстренный прыжок, потоковый **GF(2^8) RS-FEC** `(K=2..8, P=0..2)` |
| **TLS / REALITY (`leshiy-tls`)** | PQ-профиль `yandex` / `chrome`, цельный `ClientHello` | Когерентные **PQ** (`yandex`, `chrome_pq`, `firefox_pq`) и **Classic** (`chrome_classic`, `firefox_classic`) профили + **Rootless Userspace Desync** (`tls_record_split`, `tcp_write_split`, `combined`) без root/WinDivert |
| **Защита от фриза 16 КБ и обрывов (`leshiy-core`)** | Переподключение разрывает открытые TCP-потоки | **Session Continuity («Неубиваемая нить»)** (`CAP_SESSION_RESUME`, `RetransmitRing` 512 КБ, HMAC-SHA256 `Resume`/`ResumeAck`) + **`<14 КБ` Micro-Session Pool** (`CAP_MICRO_POOL`) |
| **Трафик-шейпинг и задержки (`leshiy-core`)** | Фиксированный keepalive 15 с, общая очередь записи | **Bidirectional Early Padding** (`CAP_EARLY_PADDING`, 12 кадров × 64–768 Б CSPRNG), **keepalive-джиттер ±35%**, двухуровневый **VIP QoS** (`CAP_QOS_VIP`, `VIP_BURST_LIMIT=8`) |
| **Аварийный канал под белые списки (`leshiy-dns`)** | Отсутствует | Новый крейт **`leshiy-dns`**: **Multipath DNS-туннель** с автоэскалацией на **TCP/53 (RFC 7766)** при `TC=1`/потерях + **Ed25519 Fountain-Code Bootstrap** для доставки свежих манифестов серверов |
| **TUN-движок (`leshiy-tun`)** | MTU 1400, AAAA-запросы идут в туннель | `AEGIS_SAFE_MTU = 1340`, `clamp_tun_mtu()` (`1280..=1420`), локальный **DNS AAAA-Guard** (`TunConfig::aegis_default()`) — мгновенный синтез пустого `NOERROR` на `AAAA` при IPv4-only VPN |
| **Серверный харденинг (`scripts/server-hardening/`)** | Базовый `install.sh` | Готовый боевой набор: **`aegis-server-harden.sh`** (файрвол `Ingress ≠ Egress` + `nftables` Port Hopping), **`setup-self-steal.sh`** (Nginx на 4+ своих поддоменов), **eBPF `aegis_wsize_desync.bpf.c`** |
| **Android-клиент (`apps/android/`)** | MTU 1400, ручной выбор приложений, частый keepalive | **MTU 1340** по умолчанию, резервные DNS (`9.9.9.9` + `1.1.1.1`), **Doze-aware Keepalive** (не будит модем ночью), кнопка **«Исключить банки и сервисы РФ (Анти-бан)»** (43 пакета в 1 тап) |
| **Стенд проверки ТСПУ (`leshiy-tspu-lab`)** | Отсутствует | Новый крейт **`leshiy-tspu-lab`**: детерминированный локальный симулятор **всех 7 режимов ТСПУ 2026 + 8-й тест `Aparecium` active probe** |
| **CI / Релизы (`.github/workflows/`)** | Завязано на ключи подписи `bigunmd/leshiy` | Адаптировано под форк: готовый **Android Debug APK** и **Windows/Linux Desktop** артефакты на каждый пуш в `main`/`master`; **fail-closed подпись `MINISIGN_SECRET_KEY` + `MINISIGN_PUBKEY` обязательна для Stable-релизов (`v2.0.0+`)** и опциональна с предупреждением только для пререлизов (`v2.0.0-beta.1`, `*-rc*`) |

---

## 2. 4-этажная архитектура выживания под ТСПУ 2026

**Главная идея Leshiy-AEGIS:** сеть не бывает одинаково «плохой» везде — дома по Wi-Fi работает скоростной UDP, в метро оператор включает UDP Blackout, на мобильном LTE режут TCP после 16 КБ, а при жёстком белом списке (СЗС) наружу просачиваются только DNS-запросы. Поэтому архитектура построена как **4-этажный каскад**: при деградации верхнего этажа трафик уходит ниже, а открытые приложения защищает сквозной слой непрерывности сессии.

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│  Приложения (Браузер, Telegram, SSH, звонки) → TUN (MTU 1340 + AAAA-Guard)   │
└───────────────────────────────────────┬──────────────────────────────────────┘
                                        │
        ┌───────────────────────────────▼───────────────────────────────┐
        │   Session Continuity («Неубиваемая нить», CAP_SESSION_RESUME) │
        │   Monotonic seq: u64 + RetransmitRing (512 КБ) + VIP QoS      │
        └──┬────────────────────┬───────────────────┬────────────────┬──┘
           │                    │                   │                │
           ▼                    ▼                   ▼                ▼
┌───────────────────┐ ┌──────────────────┐ ┌────────────────┐ ┌─────────────────┐
│  ЭТАЖ 1 (L1)      │ │  ЭТАЖ 2 (L2)     │ │  ЭТАЖ 3 (L3)   │ │  ЭТАЖ 4 (L4)    │
│  QUICv2 (RFC 9369)│ │  REALITY TLS 1.3 │ │  <14 КБ Micro- │ │  Multipath DNS  │
│  + Port Hopping   │ │  PQ / Classic    │ │  Session Pool  │ │  UDP/53 →       │
│  (20000-40000)    │ │  + Rootless      │ │  (ротация TCP  │ │  TCP/53 RFC7766 │
│  + GF(2^8) RS-FEC │ │    Desync        │ │  до 16 КБ      │ │  + Fountain     │
│                   │ │  + Early Padding │ │  лимита ТСПУ)  │ │    Bootstrap    │
│  [Макс. скорость] │ │  [UDP Blackout]  │ │  [16КБ Freeze] │ │  [Белый список] │
└───────────────────┘ └──────────────────┘ └────────────────┘ └─────────────────┘
```

---

### Этаж 1 (L1): QUICv2 + Port Hopping + Адаптивный RS-FEC

*Реализация:* [`crates/leshiy-quic/src/quicv2.rs`](../crates/leshiy-quic/src/quicv2.rs), [`hopping.rs`](../crates/leshiy-quic/src/hopping.rs), [`fec.rs`](../crates/leshiy-quic/src/fec.rs).

**Простым языком:**
Когда UDP не вырублен наглухо, HTTP/3 поверх QUIC даёт самую высокую скорость и мгновенное переключение между Wi-Fi и LTE. Но классический QUICv1 на порту `443` ТСПУ научился легко вскрывать (расшифровывая `Initial`-пакет известной солью из RFC 9001) и вешать 7-минутный (420 с) бан на связку «IP:порт клиента ↔ IP:порт сервера». Этаж L1 ломает и разбор `Initial`, и 420-секундную блокировку, и потери пакетов в мобильной сети.

**Технические детали:**
- **Честный RFC 9369 QUICv2 (`0x6b3343cf`):** поверх `quinn 0.11` и `rustls 0.23` реализованы `QuicV2ClientConfig` / `QuicV2ServerConfig` и адаптер `QuicV2UdpSocket` без единой строки `unsafe`. Используются соль и HKDF-метки QUICv2 (`"quicv2 key"`, `"quicv2 iv"`, `"quicv2 hp"`, `"quicv2 ku"`) и повёрнутые биты типа пакетов длинного заголовка (`+1 mod 4` на отправке, `-1 mod 4` на приёме). Старые DPI-парсеры, заточенные под `QUICv1 (0x00000001)`, не могут расшифровать `Initial` и пропускают трафик.
- **Детерминированный Port Hopping (`PortHopper`):** из 32-байтного общего секрета через `HKDF-SHA256` (`leshiy-quic-port-hop-v1`) и `HMAC-SHA256` вычисляется расписание целевых UDP-портов по временным слотам в диапазоне `20000..=40000` (на Entry VPS они прозрачно сворачиваются в локальный `:443` правилом `nftables redirect`). Если путь зависает (например, поймал 420-секундный 4-tuple бан), `PortHopper` делает мгновенный **экстренный неповторяющийся прыжок** на новый порт внутри слота, уводя поток из-под бана.
- **Потоковый адаптивный `GF(2^8)` Reed-Solomon FEC (`FecEncoder` / `FecDecoder`):** чистый безопасный Rust (`std`-only, полином `0x11D`, генератор `α = 2`). Систематическое кодирование блоков из `K ∈ 2..=8` информационных датаграмм + `P ∈ 0..=2` датаграмм чётности:
  - `P = 0`: режим обхода (`0x00`, 1 байт префикса, нулевой overhead на чистой сети);
  - `P = 1`: XOR-чётность — восстанавливает любую 1 потерянную датаграмму за **0 RTT**;
  - `P = 2`: XOR + Вандермонд (`P_0 = ⊕ S_i`, `P_1 = ⊕ α^i · S_i`) — восстанавливает любые **1–2 потерянные датаграммы** переменной длины за **0 RTT** без ретрансмитов.

---

### Этаж 2 (L2): REALITY PQ/Classic + Aparecium-fix + Rootless Desync + Early Padding + VIP QoS

*Реализация:* [`crates/leshiy-tls/src/fingerprint.rs`](../crates/leshiy-tls/src/fingerprint.rs), [`client_hello.rs`](../crates/leshiy-tls/src/client_hello.rs), [`desync.rs`](../crates/leshiy-tls/src/desync.rs), [`crates/leshiy-core/src/shaping.rs`](../crates/leshiy-core/src/shaping.rs), [`mux.rs`](../crates/leshiy-core/src/mux.rs).

**Простым языком:**
Когда мобильный оператор включает UDP Blackout, Leshiy-AEGIS работает по TCP/443, притворяясь обычным браузером, открывающим ваш собственный HTTPS-сайт. При этом клиент умеет «разрезать» `ClientHello` пополам без root-прав (чтобы DPI не собрал домен), автоматически откатывается с крупного постквантового рукопожатия на компактное классическое (если провайдер режет пакеты > 1400 байт), подмешивает шум в первые пакеты (против анализа «TLS внутри TLS») и пропускает DNS/звонки вне очереди мимо тяжёлых скачиваний.

**Технические детали:**
- **Когерентные PQ и Classic TLS-профили:**
  - Постквантовые профили `Profile::yandex()` (дефолт — подлинный JA4 Яндекс Браузера `t13d1516h2_8daaf6152771_d8a2da3f94cd`), `Profile::chrome_pq()`, `Profile::firefox_pq()` с гибридным обменом ключами `X25519MLKEM768` (`0x11EC`, 1216 Б key_share).
  - Классические односегментные профили `Profile::chrome_classic()` и `Profile::firefox_classic()` (только `X25519`, `< 600 Б`), гарантированно проходящие через DPI-фильтры, сбрасывающие 2-сегментный PQ `ClientHello` (`> 1400 Б`).
  - В профилях Chromium корректно рандомизируются GREASE и перемешиваются расширения (как `ShuffleChromeTLSExtensions`), а в профилях Firefox сохраняется строгий порядок NSS без GREASE. Во время кратковременной заморозки клиент не «дёргает» случайные JA4, избегая эскалации бана `30 с → 120 с` (Сибирская волна).
- **Aparecium-fix (защита от активного и полупассивного пробинга):**
  - В паре с локальным **Self-Steal Nginx** (`127.0.0.1:8443`) неавторизованный `ClientHello` (и его повторный replay) всегда получает валидный `ServerHello`, реалистичный зашифрованный сертификатный флайт (`300..=32768 Б`) настоящего домена на том же IP/ASN, без 0-байтных обрывов и расхождений между пробами.
- **Rootless Userspace DPI Desync (`DesyncMode`):** работает на **Android, Windows, Linux, macOS и iOS без root и без WinDivert**:
  - `tls_record_split`: разрезает `ClientHello` на 2–3 корректных RFC 8446 TLS-записи (`HANDSHAKE`, `0x0301`) — на 5-м байте и ровно посередине имени SNI, так что ни одна отдельная TLS-запись не содержит полное доменное имя;
  - `tcp_write_split`: две раздельные записи `write_all` + `flush` с паузой 10 мс и `TCP_NODELAY` ровно по середине SNI;
  - `combined`: объединяет TLS-фрагментацию с пофрагментным `flush()` и случайной паузой 8–15 мс (метод FOCI 2025).
  - *Бонус со стороны сервера:* eBPF-программа [`aegis_wsize_desync.bpf.c`](../scripts/server-hardening/aegis_wsize_desync.bpf.c) зажимает начальное TCP-окно в `SYN-ACK`, заставляя стек ОС любого клиента (даже без клиентского desync) фрагментировать `ClientHello`, а после первых 2 КБ возвращает окно 4 МБ с нулевым влиянием на скорость.
- **Bidirectional Early Padding (`CAP_EARLY_PADDING`, `1 << 5`):** первые `12` исходящих кадров новой сессии или нового носителя сопровождаются некритичными кадрами `FrameType::Padding` случайной длины `64..=768 Б` (заполнено `OsRng`). Это разрушает классификаторы TLS-in-TLS, смотрящие на длины первых TLS-записей.
- **Джиттер Keepalive (`±35%`):** `KeepaliveConfig::aegis_default()` варьирует интервал пинга от `9.75 с` до `20.25 с` (база 15 с), убирая периодический «метроном» на графике трафика.
- **Двухуровневый VIP QoS (`CAP_QOS_VIP`, `1 << 6`):** писатель мультиплексора разделяет потоки на **VIP-очередь** (UDP-датаграммы, ICMP, DNS-порты `:53`/`:853`, управляющие кадры `Open`/`Close`/`Ping`/`Pong`/`WindowUpdate`) и **Bulk-очередь** (обычный TCP). VIP-кадры обгоняют забитый канал загрузки с защитой от голодания Bulk (`VIP_BURST_LIMIT = 8`).

---

### Этаж 3 (L3): `<14 КБ` Micro-Session Pool поверх Session Continuity («Неубиваемая нить»)

*Реализация:* [`crates/leshiy-core/src/continuity.rs`](../crates/leshiy-core/src/continuity.rs), [`version.rs`](../crates/leshiy-core/src/version.rs).

**Простым языком:**
Самая коварная блокировка 2026 года — **тихая заморозка после 16 КБ** (`L4-25` на домашнем интернете / `L4-8` на LTE): соединение вроде бы открылось, но после первых 16 килобайт пакеты перестают проходить в обе стороны, причём ни `RST`, ни `FIN` не приходит. Обычный VPN либо «висит» до таймаута, либо переподключается, убивая все открытые вкладки, звонки, SSH и скачивания.
**«Неубиваемая нить»** решает это радикально: поверх короткоживущих TCP-соединений (каждое живёт **меньше 14 КБ** — ниже 16-килобайтного триггера ТСПУ!) держится единая непрерывная логическая сессия. TCP-носители ротируются в фоне один за другим, а ваши приложения вообще не замечают переключения.

**Технические детали:**
- **Capability-биты:** `CAP_SESSION_RESUME` (`1 << 7`) и `CAP_MICRO_POOL` (`1 << 8`).
- **Сквозная нумерация и буфер потерь:** каждый исходящий кадр оборачивается в `SeqEnvelope` (`seq: u64`, 8-байтный заголовок) и сохраняется в ограниченном кольцевом буфере `RetransmitRing` (по умолчанию **512 КБ**).
- **Бесшовная миграция носителя (`ContinuityController::swap_carrier`):**
  1. При достижении порога ротации (`< 14 КБ` в режиме Micro-Session Pool) или обрыве/заморозке текущего носителя `ContinuityReader` / `ContinuityWriter` встают на паузу (до `migrate_timeout = 15 с`), **не закрывая `Mux` и ни один его `Stream`**.
  2. Поднимается свежий носитель (новый TCP/REALITY сокет или QUIC-поток).
  3. Стороны выполняют аутентифицированный обмен:
     - `Resume` (`60 Б`): `session_id (16 Б) || epoch (4 Б) || last_recv_seq (8 Б) || HMAC-SHA256 (32 Б)` — проверка подписи в постоянном времени (`subtle::ConstantTimeEq`) и строгий рост `epoch` исключают подмену и replay.
     - `ResumeAck` (`29 Б`): `session_id (16 Б) || epoch (4 Б) || peer_last_recv_seq (8 Б) || accepted (1 Б)`.
  4. Все неподтверждённые кадры с `seq > peer_last_recv_seq` мгновенно доотправляются из `RetransmitRing`, после чего поток продолжается ровно с того же байта.

---

### Этаж 4 (L4): Multipath DNS / TCP-53 (RFC 7766) + Fountain-Code Bootstrap

*Реализация:* [`crates/leshiy-dns/`](../crates/leshiy-dns/src/lib.rs) (`codec.rs`, `crypto.rs`, `fountain.rs`, `transport.rs`).

**Простым языком:**
Аварийный «парашют» на случай жёсткого мобильного «белого списка» (реестр СЗС), когда мобильный оператор блокирует любые прямые IP-соединения к зарубежным VPS, но оставляет рабочими DNS-резолверы. Этаж L4 позволяет: (1) поддерживать текстовый мессенджер/аварийную связь прямо через DNS-запросы, и (2) получить новый свежий адрес резервного Entry-сервера даже при 50% потерях DNS-пакетов.

**Технические детали:**
- **Multipath DNS-туннель (`DnsTunnelClient` / `DnsTunnelServer`):**
  - Исходящие данные кодируются в метки `Base32` внутри `QNAME`, ответы возвращаются в `TXT RDATA` (с поддержкой EDNS0).
  - Полная аутентифицированная криптография сессии (`DnsSessionCrypto`) со скользящим окном защиты от повторов (`ReplayWindow`) и флагами `INIT`/`DATA`/`ACK`/`POLL`/`MORE`/`CLOSE`.
  - **Мультипутевая маршрутизация:** клиент параллельно использует несколько `ResolverEndpoint` с мониторингом здоровья (`ResolverHealthSnapshot`).
  - **Автоэскалация на TCP/53 (RFC 7766):** если операторский DPI режет UDP-ответы, завышает потери или принудительно выставляет флаг обрезки `TC=1`, транспорт автоматически переключается на DNS-over-TCP (`TCP/53`), сохраняя доставку.
- **Ed25519 Fountain-Code Bootstrap (`FountainEncoder` / `FountainDecoder`, `SignedManifest`):**
  - Актуальный манифест серверов (`ServerManifest` с `ManifestEntry`: IP, порты, SNI, ключи) подписывается ключом **Ed25519** оператора (`SignedManifest`) и нарезается на поток безразмерных фонтанных капель (`FountainDroplet`).
  - Клиент запрашивает капли через `fetch_bootstrap_manifest()` (`build_fountain_query`) — порядок доставки и потери до 50%+ пакетов не имеют значения: как только собрано достаточно любых капель, декодер восстанавливает исходный манифест, проверяет подпись **Ed25519** (подменить манифест невозможно даже при скомпрометированном DNS-резолвере!) и мгновенно переключает клиент на рабочий Entry-сервер.

---

## 3. Харденинг TUN-движка и мобильных клиентов (`leshiy-tun` и Android)

Даже идеальный транспорт бесполезен, если на мобильном телефоне «виснут» приложения или садится батарея за ночь. В Leshiy-AEGIS усилены оба уровня:

1. **Безопасный MTU (`1340`) против «чёрных дыр» LTE/NAT64:**
   - В `leshiy-tun` добавлены `AEGIS_SAFE_MTU = 1340`, `MIN_TUN_MTU = 1280`, `MAX_TUN_MTU = 1420` и `clamp_tun_mtu()` (автоматически применяется в `TunEngine::run_with_reattach`).
   - В Android-приложении `DEFAULT_TUNNEL_MTU = 1340` включён по умолчанию (`AppPrefs.kt`), что исключает молчаливые зависания на 464XLAT/NAT64-сетях МТС, Билайн, МегаФон и Т2 при добавлении накладных расходов TLS/QUIC/Padding.
   - Обратная совместимость: `TunConfig::default().mtu` по-прежнему `1400`, а новый профиль **`TunConfig::aegis_default()`** включает `mtu = 1340` и `suppress_aaaa_when_v4_only = true`.

2. **Локальный DNS AAAA-Guard (`crates/leshiy-tun/src/dns_guard.rs`):**
   - Когда VPN работает в режиме IPv4-only (`tun_addr6 == None`), мобильные приложения (Instagram, WhatsApp, Telegram) запрашивают `AAAA` параллельно с `A`, получают IPv6-адрес и затем **зависают на 30–180 секунд**, безуспешно пытаясь подключиться по заблокированному IPv6.
   - При включённом `suppress_aaaa_when_v4_only` (активен в `TunConfig::aegis_default()` и автоматически отключается при dual-stack `.with_ipv6()`) `leshiy-tun` перехватывает стандартные UDP/53 `AAAA`-запросы (включая EDNS0 `OPT`) **локально за 0 RTT** без открытия датаграммной ассоциации в туннеле и возвращает валидный RFC 1035 ответ `NOERROR` (`QR=1, RA=1, RCODE=0, QDCOUNT=1, ANCOUNT=0`) с сохранением Transaction ID, `RD` и секции Question. Приложения мгновенно переходят на IPv4. Запросы `A`, `TXT`, `HTTPS` и нестандартные порты проходят через туннель полностью без изменений.

3. **Экономичный Doze-aware Keepalive на Android (`KeepalivePingReceiver.kt`):**
   - При выключенном экране/ночью не устраивает «будильниковый шторм» модема (откат до `20 мин`, а в Deep Doze / Battery Saver — `45 мин` без пробуждения CPU, максимум `2` пробуждения за непрерывный сон), но при включении экрана (после `> 5 мин` сна) или смене сети мгновенно проверяет и восстанавливает туннель.

4. **Двойной внутритуннельный DNS на Android:**
   - Основной `9.9.9.9` (Quad9) + резервный `1.1.1.1` (Cloudflare), оба жёстко маршрутизируются внутрь туннеля.

---

## 4. Пошаговая инструкция развёртывания

### Шаг 1. Entry + Exit VPS (Self-Steal + eBPF + `Ingress ≠ Egress`)

Для устойчивости к `/32`-банам и активному пробингу рекомендуется пара из двух недорогих VPS на **Ubuntu 24.04 LTS / Debian 12+** (ядро 5.10+):
- **Entry VPS** (`<ENTRY_IP>`) — принимает клиентов, держит собственный домен с 4+ поддоменами (`cdn`, `static`, `api`, `assets` на вашем домене `example.com`) и **физически не может ходить в открытый интернет** (`Ingress ≠ Egress`).
- **Exit VPS** (`<EXIT_IP>`) — принимает трафик **только** с `<ENTRY_IP>` и выпускает его в интернет.

#### 1.1. Настройка и харденинг Exit VPS

```bash
# 1. Установите leshiy (или соберите из исходников этого форка: cargo build --release --locked -p leshiy)
# Примечание: /releases/latest зарезервирован для подписанных Stable-релизов (v2.0.0+);
# для публичной беты указывайте явный тег v2.0.0-beta.1 (и --allow-unsigned-prerelease, если пререлиз не подписан):
curl -fsSL https://github.com/nIzE-666/leshiy-aegis/releases/download/v2.0.0-beta.1/install.sh -o install.sh
sudo -E sh install.sh --version v2.0.0-beta.1 --allow-unsigned-prerelease
# Для подписанных Stable-релизов v2.0.0+:
# curl -fsSL https://github.com/nIzE-666/leshiy-aegis/releases/latest/download/install.sh -o install.sh && sudo -E sh install.sh

# 2. Инициализируйте роль Exit (обязательны --host, --dest и --quic-listen; сохраните connector URI leshiy://...)
sudo leshiy quickstart \
  --role exit \
  --host 203.0.113.10 \
  --dest www.microsoft.com:443 \
  --quic-listen 0.0.0.0:443

# 3. Примените серверный харденинг (сначала проверьте в --dry-run!)
cd /path/to/leshiy-aegis/scripts/server-hardening
./aegis-server-harden.sh --role exit --entry-ip <ENTRY_IP> --quic-port 443 --dry-run

sudo apt-get update && sudo apt-get install -y nftables
sudo ./aegis-server-harden.sh --role exit --entry-ip <ENTRY_IP> --quic-port 443
```

#### 1.2. Self-Steal Nginx на Entry VPS (4 собственных поддомена)

На **Entry VPS** убедитесь, что A/AAAA-записи `cdn.example.com`, `static.example.com`, `api.example.com`, `assets.example.com` указывают на `<ENTRY_IP>`, затем (до включения жёсткого `output policy drop`!):

```bash
cd /path/to/leshiy-aegis/scripts/server-hardening
sudo apt-get update && sudo apt-get install -y \
  nginx certbot nftables clang make linux-tools-common "linux-tools-$(uname -r)"

# Рекомендуемый вариант — DNS-01 (порт 80 не открывается вообще; пример для Cloudflare):
# sudo apt-get install -y python3-certbot-dns-cloudflare
# /etc/letsencrypt/cloudflare.ini (chmod 600): dns_cloudflare_api_token = <ВАШ_ТОКЕН>
sudo ./setup-self-steal.sh \
  --domain example.com \
  --subdomains cdn,static,api,assets \
  --email ops@example.com \
  --challenge dns --dns-plugin cloudflare \
  --dns-credentials /etc/letsencrypt/cloudflare.ini

# Альтернатива без DNS API — HTTP-01 webroot:
# sudo ./setup-self-steal.sh --domain example.com --subdomains cdn,static,api,assets \
#   --email ops@example.com --challenge webroot
```

Пропишите в `/etc/leshiy/server.toml` на Entry VPS (подставив connector URI от Exit VPS):

```toml
listen = "0.0.0.0:443"
dest   = "127.0.0.1:8443"
server_names = [
  "cdn.example.com",
  "static.example.com",
  "api.example.com",
  "assets.example.com",
]

quic_listen       = "0.0.0.0:443"
quic_domain       = "cdn.example.com"
quic_cert_path    = "/etc/leshiy/certs/fullchain.pem"
quic_key_path     = "/etc/leshiy/certs/privkey.pem"
masquerade_origin = "127.0.0.1:8080"

# Каскад на Exit VPS
connector = "leshiy://<EXIT_URI>"
```

Перезапустите службу: `sudo systemctl restart leshiy`.

#### 1.3. Сборка и автозапуск eBPF `aegis_wsize_desync.bpf.c` на Entry VPS

Программа не требует `vmlinux.h` и `libbpf-dev` — собирается штатным `clang`:

```bash
cd /path/to/leshiy-aegis/scripts/server-hardening
make
make verify
sudo make load
sudo make install-systemd   # автозагрузка при ребуте до старта leshiy.service
sudo make status            # проверка счётчиков зажатых/восстановленных соединений
```

#### 1.4. Включение файрвола `Ingress ≠ Egress` + Port Hopping (`20000-40000 → 443`)

> **Осторожно с SSH:** если ваш SSH работает на нестандартном порту, обязательно добавьте `--ssh-port <PORT>`.

```bash
cd /path/to/leshiy-aegis/scripts/server-hardening

# Предпросмотр правил nftables и sysctl без изменений
./aegis-server-harden.sh \
  --role entry \
  --exit-ip <EXIT_IP> \
  --quic-port 443 \
  --hop-range 20000-40000 \
  --allow-ntp \
  --dry-run

# Боевое применение (разрешены только lo, <EXIT_IP> и NTP для часов REALITY)
sudo ./aegis-server-harden.sh \
  --role entry \
  --exit-ip <EXIT_IP> \
  --quic-port 443 \
  --hop-range 20000-40000 \
  --allow-ntp
```

Проверка, что Entry-сервер физически не может «протечь» в интернет напрямую:
```bash
curl -m 3 https://1.1.1.1                           # Должен отвалиться по таймауту!
sudo journalctl -k -n 10 | grep AEGIS-EGRESS-BLOCK  # В логах ядра видна блокировка
```

*(На время `apt upgrade` или `certbot renew` временно добавляйте `--allow-dns --allow-updates`, после обновления сразу возвращайте строгий режим без этих флагов. Подробности см. в [`scripts/server-hardening/README.md`](../scripts/server-hardening/README.md).)*

---

### Шаг 2. Android APK + пресет «43 РФ-банка и приложения в 1 тап»

#### Где взять готовый APK
1. **Прямо из GitHub Actions (быстрее всего):** после каждого пуша в `main` / `master` в репозитории `nIzE-666/leshiy-aegis` автоматически отрабатывает workflow **`android-ci`**. Откройте вкладку **Actions → `android-ci` → последний успешный запуск → Artifacts** и скачайте архив **`leshiy-aegis-android-debug-apk`** (хранится 30 дней).
2. **Из релиза по тегу:** пуш тега `android-vX.Y.Z` запускает `android-release` и создаёт черновик релиза с APK под каждый ABI (`arm64-v8a` для большинства смартфонов, `armeabi-v7a`, `x86_64`) и универсальным APK (работает даже без секретов keystore/minisign!).
3. **Собрать локально:**
   ```bash
   rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
   cargo install cargo-ndk --locked
   ./scripts/build-android-jni.sh
   (cd apps/android && ./gradlew --no-daemon assembleDebug)
   # Готовый APK: apps/android/app/build/outputs/apk/debug/*.apk
   ```

#### Первичная настройка и анти-бан пресет в 1 тап
1. Установите APK, импортируйте вашу ссылку `leshiy://...` (через QR-код или буфер обмена).
2. В настройках туннеля уже выставлен безопасный **MTU `1340`** и двойной внутритуннельный DNS (`9.9.9.9`, `1.1.1.1`).
3. **Обязательно включите анти-бан исключение для российских приложений:**
   - Откройте **Раздельное туннелирование (Split Tunneling) → Приложения**.
   - Нажмите кнопку **«Исключить банки и сервисы РФ (Анти-бан)»**.
   - Приложение автоматически переведёт список в режим «Исключить» и мягко добавит все установленные на телефоне пакеты из встроенного списка **43 российских приложений** ([`RuPresetApps.kt`](../apps/android/app/src/main/java/dev/leshiy/data/RuPresetApps.kt)), не затирая ваши собственные исключения:
     - **Банки и платежи (10):** СберБанк Онлайн, Т-Банк, Альфа-Банк, ВТБ Онлайн, Газпромбанк, Райффайзен, Совкомбанк/Халва, Ozon Банк, Mir Pay, СБПэй.
     - **Госсервисы (6):** Госуслуги, Госуслуги Авто, Госключ, Налоги ФЛ (ФНС), ФССП, Мос.ру.
     - **Маркетплейсы, карты и ритейл (14):** Ozon, Wildberries, Avito, Яндекс Go / Маркет / Карты / Навигатор / Еда / Музыка / Браузер, 2ГИС, ВкусВилл, Пятёрочка, Магнит.
     - **Мессенджеры, видео и операторы (13):** VK, VK Видео, MAX, Одноклассники, RuTube, RuStore, Кинопоиск, Почта России, РЖД, Мой МТС, МегаФон, Билайн, T2 / Tele2.
   - *Зачем это критично:* через `VpnService.Builder.addDisallowedApplication()` сокеты этих приложений вообще не попадают в `tun0` — банки и Госуслуги работают стабильно напрямую, а их телеметрия не видит и не репортит IP вашего VPS.

---

### Шаг 3. ПК-клиент (Windows / Linux) и релизы в форке

#### Скачивание готовых сборок из GitHub Actions
После каждого пуша в `main` / `master` workflow **`desktop-ci`** автоматически собирает готовые пакеты без каких-либо секретов подписи:
- **Windows:** Actions → `desktop-ci` → артефакт **`leshiy-aegis-desktop-windows`** (установщики NSIS `.exe` / `.msi` с уже встроенным официальным Authenticode-проверенным `wintun.dll` и sidecar `leshiy-helper.exe`).
- **Linux:** Actions → `desktop-ci` → артефакт **`leshiy-aegis-desktop-linux`** (пакеты `.deb`, `.rpm`, `.AppImage` с `leshiy-helper`).

#### Использование CLI-клиента на Linux / macOS
```bash
# Сборка CLI-бинарника из исходников:
cargo build --release -p leshiy

# Локальный SOCKS5-прокси (без root):
./target/release/leshiy connect "leshiy://<ВАША_ССЫЛКА>"

# Полноценный системный TUN VPN (требует root / CAP_NET_ADMIN):
sudo ./target/release/leshiy tun "leshiy://<ВАША_ССЫЛКА>"
```

#### Выпуск собственных релизов в форке `nIzE-666/leshiy-aegis`
Все 3 релизных workflow адаптированы под форк (`scripts/RELEASE.md`):
- **Политика подписи `minisign` (fail-closed на Stable):** для стабильных тегов без дефиса (`v2.0.0`, `android-v2.0.0`) секреты **`MINISIGN_SECRET_KEY` и `MINISIGN_PUBKEY` строго обязательны** (workflow завершается ошибкой, если секреты отсутствуют или совпадают с ключом upstream `bigunmd/leshiy`). Для **пререлизов** (`v2.0.0-beta.1`, `v2.0.0-rc.1`, `android-v2.0.0-beta.1`) `MINISIGN_SECRET_KEY` опционален с предупреждением в логе CI (публикуется неподписанный GitHub Prerelease с `make_latest: false`, без перезаписи `:latest` в GHCR). Секреты `ANDROID_KEYSTORE_B64` и `WINDOWS_CERTIFICATE` остаются опциональными.
- `git tag v2.0.0-beta.1 && git push origin v2.0.0-beta.1` (пререлиз) или `git tag v2.0.0 && git push origin v2.0.0` (подписанный Stable) → собирает статические сервер/CLI-бинарники (Linux musl x86_64/arm64 + macOS), публикует GitHub Release (указатель `latest` обновляется только на Stable `v2.0.0+`) и пушит multi-arch Docker-образ в `ghcr.io/nize-666/leshiy-aegis` (автоматически приводится к нижнему регистру для GHCR).
- `git tag android-v2.0.0-beta.1 && git push origin android-v2.0.0-beta.1` (или `android-v2.0.0` со всеми секретами подписи) → собирает релизные APK (подписанные, если задан `ANDROID_KEYSTORE_B64`, иначе unsigned) в draft-релиз с `make_latest: false`.
- `git tag desktop-v2.0.0-beta.1 && git push origin desktop-v2.0.0-beta.1` (или `desktop-v2.0.0`) → собирает установщики Windows/Linux/macOS в draft-релиз с `make_latest: false`.

---

### Шаг 4. Локальный стенд `leshiy-tspu-lab`: проверка всех 7 сценариев ТСПУ

Крейт [`crates/leshiy-tspu-lab`](../crates/leshiy-tspu-lab/) позволяет локально (на `127.0.0.1`, без root и без реального цензора) воспроизвести все 7 боевых режимов ТСПУ 2026 года + активный пробинг `Aparecium` и доказать работоспособность каждого этажа защиты.

#### 4.1. Полный автоматический прогон всех сценариев одной командой

```bash
# Красивая сводная таблица PASS/FAIL по всем 7 режимам ТСПУ + Aparecium Probe:
cargo run --release -p leshiy-tspu-lab -- selftest

# То же самое в машиночитаемом JSON (удобно для логов и CI):
cargo run --release -p leshiy-tspu-lab -- selftest --json

# Полный набор модульных и интеграционных тестов стенда:
cargo test -p leshiy-tspu-lab
```

**Какие сценарии проверяет `selftest`:**
1. **`quicv1-block`** — ТСПУ блокирует QUICv1 (`0x00000001`) с 420-секундным баном 4-tuple → `QUICv2` (`0x6b3343cf`) + Port Hopping проходят.
2. **`udp-blackout`** — 100% потеря UDP на мобильной сети → автоматический уход на L2 REALITY TCP.
3. **`tcp-16kb-freeze`** — тихая заморозка TCP без RST/FIN после 16 КБ (`L4-25` ШПД / `L4-8` LTE) → `<14 КБ` Micro-Session Pool поверх Session Continuity продолжает поток без обрыва.
4. **`siberian-burst`** — Сибирская волна (`> 3` ClientHello за 400 мс → заморозка 30 с, смена JA4 → бан 120 с) → защита от всплесков и стабильный JA4.
5. **`sni-unfrag-rst`** — немедленный TCP RST по нефрагментированному SNI в одной TLS-записи → `DesyncMode::TlsRecordSplit` / `Combined` проходит без RST.
6. **`pq-2seg-drop`** — тихий дроп 2-сегментного постквантового `ClientHello` (`> 1400 Б`) → откат на когерентный односегментный `chrome_classic` / `firefox_classic` проходит.
7. **`mobile-whitelist-dns`** — мобильный «белый список» (прямые TCP/UDP заблокированы, 50% потерь UDP DNS + принудительный `TC=1`) → `leshiy-dns` автоматически эскалируется на TCP/53 (RFC 7766) и собирает подписанный Ed25519 Fountain-Code манифест.
8. **`aparecium-probe`** — активный и replay TLS-пробинг проверяет валидность `ServerHello`, отсутствие 0-байтных разрывов, совпадение метрик при повторе и реалистичный размер сертификатного флайта (`300..=32768 Б`).

#### 4.2. Проверка вашего реального Entry VPS зондом `Aparecium`

После развёртывания Entry VPS запустите с локальной машины активный пробинг своего сервера:

```bash
cargo run --release -p leshiy-tspu-lab -- probe \
  --target <ENTRY_IP>:443 \
  --sni cdn.example.com
```

Успешный результат: `valid_server_hello = true`, `zero_byte_disconnect = false`, `replay_consistent = true`, `has_realistic_cert_size = true`, `passed = true`.

#### 4.3. Запуск локального ТСПУ-прокси для ручных экспериментов

Можно поднять прокси-имитатор перед локальным сервером `leshiy` в любом режиме (`16kb`, `16kb-lte`, `quicv1-block`, `burst`, `sni-rst`, `pq-drop`, `udp-blackout`, `whitelist-dns`, `passthrough`):

```bash
# Пример: имитация мобильного ТСПУ с тихим фризом после 16 КБ / 8 пакетов (LTE L4-8)
cargo run --release -p leshiy-tspu-lab -- run \
  --mode 16kb-lte \
  --listen 127.0.0.1:9443 \
  --upstream 127.0.0.1:443 \
  --stats-interval-secs 5

# Пример: имитация мобильного белого списка с 50% потерями UDP DNS и TC=1
cargo run --release -p leshiy-tspu-lab -- run \
  --mode whitelist-dns \
  --listen 127.0.0.1:5353 \
  --upstream 127.0.0.1:5300 \
  --listen-tcp 127.0.0.1:5353 \
  --upstream-tcp 127.0.0.1:5300 \
  --dns-loss-pct 50 \
  --force-tc1
```

---

## 5. Диагностика и контрольный чек-лист

Перед выходом в боевую эксплуатацию проверьте 6 пунктов:

- [ ] **Entry VPS (`Ingress ≠ Egress`):** `curl -m 3 https://1.1.1.1` на Entry-сервере падает по таймауту, а `journalctl -k | grep AEGIS-EGRESS-BLOCK` фиксирует блокировку.
- [ ] **Self-Steal + `Aparecium`:** `leshiy-tspu-lab probe --target <ENTRY_IP>:443 --sni cdn.example.com` возвращает `passed = true` для всех 4 поддоменов.
- [ ] **eBPF wsize desync:** `sudo make status` на Entry VPS показывает загруженную программу `aegis_wsize_desync` в `/sys/fs/cgroup` и растущие счётчики `clamped` / `restored`.
- [ ] **Port Hopping:** `sudo nft list table inet leshiy_aegis` показывает `redirect to :443` для `udp dport 20000-40000` на IPv4 и IPv6.
- [ ] **Android:** MTU `1340`, включён анти-бан пресет **«Исключить банки и сервисы РФ»**, российские банки и Госуслуги работают при активном VPN.
- [ ] **Тесты всего воркспейса:** `cargo test --all` и `cargo run -p leshiy-tspu-lab -- selftest` проходят без единой ошибки.
