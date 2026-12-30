<div align="center">

<img src="assets/logo.png" alt="Логотип HPW" width="112" height="112" />

# HPW (`new_hpw`)

**Клиентская оболочка на чистом Rust без внешних зависимостей** для прокси- и туннельных ядер с изолированным UI на Tauri v2, системным WFP Kill Switch, постоянным Wintun TUN-шлюзом, бесшовным A/B-переключением и постквантовой криптографией.

<p>
  <a href="README.md">English</a> ·
  <b>Русский</b> ·
  <a href="README.zh-CN.md">简体中文</a>
</p>

<p>
  <a href="https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest">
    <img src="https://img.shields.io/github/v/release/Mesokiiii/hpv-HightProtectWork?style=for-the-badge&color=84cc16&labelColor=111815" alt="Последний релиз" />
  </a>
  <a href="https://github.com/Mesokiiii/hpv-HightProtectWork/releases">
    <img src="https://img.shields.io/github/downloads/Mesokiiii/hpv-HightProtectWork/total?style=for-the-badge&color=22c55e&labelColor=111815" alt="Всего скачиваний" />
  </a>
  <a href="https://github.com/Mesokiiii/hpv-HightProtectWork/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/Mesokiiii/hpv-HightProtectWork/ci.yml?branch=main&style=for-the-badge&label=CI&labelColor=111815" alt="Статус CI" />
  </a>
  <img src="https://img.shields.io/badge/core%20deps-0%20crates-a3ff12?style=for-the-badge&labelColor=111815" alt="Ноль внешних крейтов в ядре" />
  <a href="LICENSE">
    <img src="https://img.shields.io/github/license/Mesokiiii/hpv-HightProtectWork?style=for-the-badge&color=38bdf8&labelColor=111815" alt="Лицензия MIT" />
  </a>
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-6366f1?style=for-the-badge&labelColor=111815" alt="Windows и Linux" />
</p>

<p>
  <a href="#скачать">Скачать</a> ·
  <a href="#почему-hpw">Преимущества</a> ·
  <a href="#протоколы-и-возможности">Протоколы</a> ·
  <a href="#архитектура">Архитектура</a> ·
  <a href="#сборка-из-исходников">Сборка</a> ·
  <a href="partner-kit/README.ru.md">Partner Kit</a> ·
  <a href="SECURITY.md">Безопасность</a> ·
  <a href="https://github.com/Mesokiiii/hpv-HightProtectWork/discussions">Обсуждения</a>
</p>

</div>

> [!IMPORTANT]
> **HPW — это не VPN-сервис, а исключительно клиентская оболочка.** Проект не предоставляет, не продаёт и не содержит встроенных серверов, подписок или доступа к сети. Приложение работает только с конфигурациями, которые пользователь добавляет самостоятельно.

---

## Почему HPW?

Большинство десктопных прокси/VPN-клиентов постоянно держат тяжёлый Electron/WebView в оперативной памяти и тянут сотни сторонних зависимостей. **HPW (`new_hpw`)** спроектирован ради минимальной поверхности атаки, отсутствия окон утечек и ультранизкого потребления ресурсов:

| Преимущество | Реализация в HPW |
|---|---|
| **Ноль зависимостей в ядре** | В корневом `Cargo.toml` секция `[dependencies]` **полностью пуста** (только `std` и прямой OS FFI). Интерфейс Tauri v2 изолирован в отдельном `[workspace]`. |
| **0 Б ОЗУ интерфейса в фоне** | При закрытии окна WebView2 полностью выгружается (`0 Б` RAM), а в трее остаётся нативный Win32-процесс `hpw-tray.exe` (`< 1.5 МБ` ОЗУ) с открытием по одинарному клику. |
| **WFP Kill Switch и Lockdown** | Ядерный файрвол Windows Filtering Platform: реальный Wintun `NET_LUID`, блокировка утечек IPv4/IPv6, DNS/DoT/DoQ (53/853), DHCP/NDP, фильтрация по AppId `xray.exe`, атомарные транзакции `replace_live`, `watchdog` и баннер **Lockdown**. |
| **Бесшовное A/B-переключение и TUN** | Демон `hpwd` переключает серверы без обрыва Wintun TUN и утечки реального IP; встроен нативный Xray-core TUN, приоритетный **Telegram Guard**, DPI-фрагментация и автолечение сети (`new_hpw net-heal`). |
| **Постквантовая криптография** | Собственные pure-Rust реализации `ML-KEM-1024 + X25519 + Dual-AEAD` (экспериментальный handshake/echo демон `--serve`) и гибридной оффлайн-подписи обновлений `Ed25519 + WOTS+/Merkle` (`SHA3-512 + BLAKE3`, защита от отката SemVer). |
| **Аудируемая модульная кодовая база** | Строгая декомпозиция (`<= 150` строк на `.rs`-файл), принудительно проверяемая как жёсткий гейт в CI без единого предупреждения компилятора (`-D warnings`). |

---

## Скачать

Официальные подписанные релизные сборки публикуются в **[GitHub Releases](https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest)**:

| Файл | Платформа | Описание |
|---|---|---|
| [`hpw-setup-win64.exe`](https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest/download/hpw-setup-win64.exe) | Windows x64 | Самораспаковывающийся установщик и автообновление (UAC по требованию, регистрация `newhpw://`, ярлыки на рабочем столе и в меню «Пуск») |
| [`hpw-win64-portable.zip`](https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest/download/hpw-win64-portable.zip) | Windows x64 | Portable-архив — распакуйте и запустите `hpw-ui.exe` без установки |
| [`hpw-linux-x86_64.tar.gz`](https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest) | Linux x86_64 | Статические `musl`-бинарники (`new_hpw`, `hpwd`) |
| [`manifest.nhpwsig`](https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest/download/manifest.nhpwsig) | Все | Постквантово подписанный манифест релиза (`Ed25519` + `WOTS+/Merkle`) |
| [`SHA256SUMS.txt`](https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest/download/SHA256SUMS.txt) | Все | Контрольные суммы SHA-256 для всех файлов релиза |

---

## Протоколы и возможности

- **Активный транспорт (Xray-core):** `VLESS` (TCP / XHTTP / gRPC / WebSocket / **XTLS Reality**), `VMess`, `Trojan`, `Shadowsocks`
- **Запланированные транспорты (пока не включены):** парсеры URI для `PqNative`, `WireGuard` и `Hysteria2` реализованы, но запуск живого клиентского туннеля для них в `hpwd` запланирован и пока не активен.
- **Экспериментальный PQ-демон (`--serve`):** pure-Rust режим `X25519 + ML-KEM-1024 + Dual-AEAD` (`new_hpw --serve <bind_addr> <psk_hex>`) сейчас работает как экспериментальный сервер рукопожатия и mux/echo, а не полноценный выходной VPN-шлюз.
- **Туннель и маршрутизация:** нативный Xray-core TUN (`wintun.dll`), режим системного прокси, раздельное туннелирование (`geoip` / `geosite` / подписанные `.hpwroute`), приоритетный Telegram Guard, обход LAN, DPI-фрагментация, настройка DNS и MTU
- **Защита от утечек:** ядерный Windows Filtering Platform (WFP) Kill Switch с атомарной сменой серверов (`replace_live`) и аварийным режимом **Lockdown**
- **Экосистема для провайдеров ([`partner-kit/`](partner-kit/README.ru.md)):** готовая интеграция с **Remnawave, Marzban, PasarGuard и 3x-ui**, ссылки `HPW-Crypt v1` (`newhpw://crypt1/`), пакеты тем `.hpwtheme` в CSS/SVG-песочнице, подписанные маршруты `.hpwroute` и несвязываемая привязка устройств (HWID). **Модель угроз:** Tier A (`crypt1`) обеспечивает **обфускацию ссылки + подпись Ed25519**, а *не* конфиденциальность от реверс-инжиниринга вшитого ключа эпохи клиента; полноценное постквантовое шифрование подписок обеспечивает **Tier B** (`ML-KEM-1024 + X25519`).

---

## Архитектура

```mermaid
flowchart LR
    UI["hpw-ui.exe (Tauri v2, 0 Б RAM в фоне)"] -->|"Named Pipe IPC (MIC SACL)"| Daemon["hpwd (Ядро на чистом Rust)"]
    Tray["hpw-tray.exe (Win32, < 1.5 МБ RAM)"] -->|"Named Pipe IPC"| Daemon
    CLI["new_hpw CLI"] --> Daemon
    Daemon -->|"Атомарный replace_live"| WFP["WFP Kill Switch и Lockdown"]
    Daemon -->|"Бесшовный A/B-переход"| Core["Xray-core TUN / Постквантовый туннель"]
    Core -->|"Постоянный Wintun"| Net["Шифрованный трафик"]
    Updater["PQ-автообновление (Ed25519 + WOTS+/Merkle)"] -->|"Проверка и SFX-апгрейд"| Daemon
```

- **Ядро без внешних зависимостей:** корневой `Cargo.toml` имеет пустую секцию `[dependencies]` (только `std` и прямой OS FFI). Десктопный UI на Tauri v2 (`ui/hpw-ui/src-tauri`) вынесен в отдельный `[workspace]`, поэтому зависимости интерфейса не попадают в ядро.
- **Защищённый IPC и минимальные права:** `hpw-ui.exe` и `hpwd.exe` запускаются с правами `asInvoker` и запрашивают UAC только при включении TUN / Kill Switch; обмен идёт по Named Pipe с меткой целостности Medium-IL MIC SACL (`S:(ML;;NW;;;ME)`).
- **Постквантовые автообновления:** манифесты релизов подписываются гибридной схемой `Ed25519 + WOTS+/Merkle`, проверяются по вшитому на этапе компиляции публичному ключу, двойному хэшу (`SHA3-512 + BLAKE3`) и строгой защите от отката версий (anti-downgrade SemVer). На Windows обновление выполняется через самодостаточный SFX-установщик с сохранением пользовательских данных.

---

## Сборка из исходников

### Windows (x86_64)

Требования: стабильный тулчейн Rust (`rustup`) и Visual Studio C++ Build Tools.

```powershell
# Запуск юнит-тестов ядра
cargo test --lib

# Сборка бинарников ядра (new_hpw.exe, hpwd.exe, hpw-tray.exe, hpw-setup-stub.exe)
cargo build --release --bins

# Сборка изолированного UI на Tauri v2 (hpw-ui.exe)
cargo build --release --manifest-path ui/hpw-ui/src-tauri/Cargo.toml
```

### Linux (x86_64 static `musl`)

```bash
sudo apt-get update && sudo apt-get install -y musl-tools
rustup target add x86_64-unknown-linux-musl

cargo test --lib
cargo build --release --target x86_64-unknown-linux-musl --bin new_hpw --bin hpwd
```

---

## Подпись и выпуск релизов

<details>
<summary><strong>Локальная упаковка Windows SFX, постквантовая подпись манифеста и секреты GitHub Actions</strong></summary>

### Локальная упаковка SFX-установщика и Portable ZIP (Windows)

Поместите `hpw-ui.exe`, `hpwd.exe`, `hpw-tray.exe`, `new_hpw.exe`, `xray.exe`, `geoip.dat`, `geosite.dat` и `wintun.dll` в папку `stage_dist/`, затем соберите установщик и архив:

```powershell
target\release\new_hpw.exe release pack-sfx `
  --stub target\release\hpw-setup-stub.exe `
  --dir stage_dist `
  --out release_out\hpw-setup-win64.exe `
  --zip-out release_out\hpw-win64-portable.zip

# Проверка целостности встроенного архива
release_out\hpw-setup-win64.exe --verify-only
```

При использовании Authenticode-подписи подпишите отдельные `.exe` внутри `stage_dist/` до запуска `pack-sfx`, а затем подпишите итоговый `release_out\hpw-setup-win64.exe` **после** упаковки (и повторно выполните `--verify-only`).

### Постквантовая подпись манифеста

Сгенерируйте оффлайн-ключ (`Ed25519 + WOTS+/Merkle`) один раз, затем подписывайте `manifest.nhpwsig` для каждого релиза:

```bash
# Разовая генерация оффлайн-ключа (НЕ добавляйте приватный ключ в git!)
new_hpw release keygen --out /path/to/hpw_release_key.json

# Подпись манифеста релиза
new_hpw release sign \
  --key /path/to/hpw_release_key.json \
  --version 0.3.0 \
  --channel stable \
  --base-url "https://github.com/Mesokiiii/hpv-HightProtectWork/releases/download/v0.3.0" \
  --asset release_out/hpw-setup-win64.exe \
  --asset release_out/hpw-win64-portable.zip \
  --asset release_out/hpw-linux-x86_64.tar.gz \
  --out release_out/manifest.nhpwsig
```

### Автоматические релизы в GitHub Actions

Отправка тега версии (`git tag v0.3.0 && git push origin v0.3.0`) или ручной запуск воркфлоу **Release** (`workflow_dispatch` с параметром `version`) собирает артефакты для Windows и Linux и публикует GitHub Release через [`.github/workflows/release.yml`](.github/workflows/release.yml).

> [!WARNING]
> **Подписывайте `manifest.nhpwsig` оффлайн.** Ключи `WOTS+ / Merkle` строго stateful (одноразовые листья). Не храните неизменяемый `HPW_RELEASE_KEY_JSON` в секретах GitHub Actions — повторное использование листа между релизами нарушает постквантовую стойкость подписи. По умолчанию CI пропускает подпись манифеста: скачайте опубликованные файлы, подпишите их локально через `new_hpw release sign` с обновлением состояния ключа и прикрепите `manifest.nhpwsig` к релизу.

| Необязательный секрет / переменная CI | Назначение |
|---|---|
| `WINDOWS_CERT_PFX_B64` | Base64-кодированный сертификат Authenticode `.pfx` (подпись `signtool.exe` для бинарников и `hpw-setup-win64.exe` через `https://timestamp.digicert.com`) |
| `WINDOWS_CERT_PASSWORD` | Пароль от сертификата `WINDOWS_CERT_PFX_B64` |
| `XRAY_WINDOWS_ZIP_SHA256` *(var)* | Закреплённый SHA-256 (64 hex) для `Xray-windows-64.zip` (жёсткая fail-closed проверка загрузки) |
| `WINTUN_ZIP_SHA256` *(var)* | Закреплённый SHA-256 (64 hex) для `wintun-<ver>.zip` (в дополнение к обязательной проверке Authenticode для `wintun.dll`) |
| `HPW_RELEASE_KEY_JSON` *(не рекомендуется)* | Используется только при ручном запуске с флагом `allow_unsafe_stateless_wots=true` — рекомендуется оффлайн-подпись |

</details>

---

## Присоединяйтесь к разработке и безопасности

Мы будем рады участникам — особенно **специалистам по криптографии, аудиторам безопасности и системным Rust-разработчикам**.

- **Криптография и аудит безопасности:** независимое ревью наших pure-Rust реализаций `ML-KEM-1024`, `X25519`, `Ed25519`, `WOTS+/Merkle`, `Dual-AEAD` и `HPW-Crypt v1`, проверка constant-time, устойчивость к атакам по сторонним каналам и фаззинг.
- **Сети и транспорты:** низкоуровневая оптимизация TUN и релея, обход DPI, маршрутизация/`nftables` под Linux и совместимость протоколов.
- **Кроссплатформенность и UI:** сборки под Linux/macOS, улучшение интерфейса и локализации.

Ознакомьтесь с [`CONTRIBUTING.md`](CONTRIBUTING.md) перед отправкой Pull Request, следите за историей версий в [`CHANGELOG.md`](CHANGELOG.md), а об уязвимостях сообщайте приватно согласно [`SECURITY.md`](SECURITY.md).

---

## История звёзд

<div align="center">
  <a href="https://star-history.com/#Mesokiiii/hpv-HightProtectWork&Date">
    <img src="https://api.star-history.com/svg?repos=Mesokiiii/hpv-HightProtectWork&type=Date" alt="График звёзд GitHub" width="680" />
  </a>
</div>

---

## Лицензия

Проект распространяется под лицензией **[MIT License](LICENSE)**. Если проект оказался полезным, поставьте ему ⭐ на GitHub!
