<p align="center">
  <a href="README.md">English</a> |
  <b>Русский</b> |
  <a href="README.zh-CN.md">简体中文</a>
</p>

# HPW (`new_hpw`)

**Клиентская оболочка** на чистом Rust с нулевыми внешними зависимостями для работы с прокси- и туннельными ядрами, с изолированным десктопным интерфейсом Tauri v2, бесшовным A/B-переключением, постоянным Wintun TUN-шлюзом и постквантовой системой автообновлений.

> [!IMPORTANT]
> **HPW — это не VPN-сервис, а исключительно клиентская оболочка.** Проект не предоставляет, не продаёт и не содержит встроенных серверов, подписок или доступа к сети. Приложение работает только с конфигурациями, которые пользователь добавляет самостоятельно.

## Скачать

Официальные релизные сборки публикуются в [GitHub Releases](https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest):

| Файл | Описание |
|---|---|
| `hpw-setup-win64.exe` | Самораспаковывающийся установщик Windows x64 (запуск с правами администратора UAC, автоматическая регистрация протокола `newhpw://`, ярлыки на рабочем столе и в меню «Пуск») |
| `hpw-win64-portable.zip` | Portable-архив для Windows x64 (не требует установки) |
| `hpw-linux-x86_64.tar.gz` | Статические `musl`-бинарники для Linux x86_64 (`new_hpw`, `hpwd`) |
| `manifest.nhpwsig` | Постквантово подписанный манифест релиза (`Ed25519` + `WOTS+/Merkle`) |
| `SHA256SUMS.txt` | Контрольные суммы SHA-256 для всех файлов релиза |

## Архитектура

- **Ядро без внешних зависимостей:** корневой `Cargo.toml` имеет пустую секцию `[dependencies]` (только `std` и прямой OS FFI). Десктопный UI на Tauri v2 (`ui/hpw-ui/src-tauri`) вынесен в отдельный `[workspace]`, поэтому зависимости интерфейса не попадают в ядро.
- **Бесшовное A/B-переключение и постоянный Wintun TUN-шлюз:** фоновый демон (`hpwd`) выполняет атомарное переключение исходящих туннелей без утечки реального IP и сохраняет интерфейс `wintun.dll` и таблицу маршрутизации при смене серверов, с самовосстановлением сети после сбоев (`new_hpw net-heal`).
- **Поддерживаемые протоколы:** VLESS (TCP / XHTTP / gRPC / WS / Reality), VMess, Trojan, Shadowsocks и Hysteria2, а также собственный постквантовый гибридный туннель (`X25519 + ML-KEM-1024 + Dual-AEAD`).
- **Постквантовые автообновления:** манифесты релизов подписываются гибридной схемой `Ed25519 + WOTS+/Merkle`, проверяются по вшитому на этапе компиляции публичному ключу, двойному хэшу (`SHA3-512 + BLAKE3`) и строгой защите от отката версий (anti-downgrade SemVer). На Windows обновление выполняется через самодостаточный SFX-установщик, что позволяет обновлять старые версии даже после масштабного рефакторинга архитектуры с сохранением пользовательских данных.
- **Экосистема для VPN-провайдеров ([`partner-kit/`](partner-kit/README.md)):** зашифрованные и подписанные ссылки подключения `HPW-Crypt v1` (`newhpw://crypt1/`), подписанные пакеты тем `.hpwtheme` в изолированной CSS/SVG-песочнице, подписанные правила маршрутизации `.hpwroute` и несвязываемая привязка устройств (HWID) для каждого провайдера отдельно.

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

## Подпись и выпуск релизов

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
  --version 0.1.0 \
  --channel stable \
  --base-url "https://github.com/Mesokiiii/hpv-HightProtectWork/releases/download/v0.1.0" \
  --asset release_out/hpw-setup-win64.exe \
  --asset release_out/hpw-win64-portable.zip \
  --asset release_out/hpw-linux-x86_64.tar.gz \
  --out release_out/manifest.nhpwsig
```

### Автоматические релизы в GitHub Actions

Отправка тега версии (`git tag v0.1.0 && git push origin v0.1.0`) или ручной запуск воркфлоу **Release** (`workflow_dispatch` с параметром `version`) собирает артефакты для Windows и Linux и публикует GitHub Release через [`.github/workflows/release.yml`](.github/workflows/release.yml).

Необязательные секреты репозитория для автоматической подписи в CI:

| Секрет | Назначение |
|---|---|
| `WINDOWS_CERT_PFX_B64` | Base64-кодированный сертификат Authenticode `.pfx` (включает подпись `signtool.exe` для всех бинарников и `hpw-setup-win64.exe`) |
| `WINDOWS_CERT_PASSWORD` | Пароль от сертификата `WINDOWS_CERT_PFX_B64` |
| `HPW_RELEASE_KEY_JSON` | JSON-файл гибридного ключа подписи `Ed25519 + WOTS+/Merkle` (включает автоматическую генерацию и загрузку `manifest.nhpwsig`) |

## Присоединяйтесь к разработке

Мы будем рады участникам — особенно **специалистам по криптографии, аудиторам безопасности и системным Rust-разработчикам**.

Направления, где помощь особенно ценна:
- **Криптография и аудит безопасности:** независимое ревью наших pure-Rust реализаций `ML-KEM-1024`, `X25519`, `Ed25519`, `WOTS+/Merkle`, `Dual-AEAD` и `HPW-Crypt v1`, проверка constant-time, устойчивость к атакам по сторонним каналам и фаззинг.
- **Сети и транспорты:** низкоуровневая оптимизация TUN и релея, обход DPI, маршрутизация/`nftables` под Linux и совместимость протоколов.
- **Кроссплатформенность и UI:** сборки под Linux/macOS, улучшение интерфейса и локализации.

Открывайте [Issues](https://github.com/Mesokiiii/hpv-HightProtectWork/issues) и присылайте Pull Request. Просим сохранять ключевые принципы ядра: ноль внешних зависимостей в корневом `Cargo.toml` и компактные модули (`<= 150` строк на `.rs`-файл).
