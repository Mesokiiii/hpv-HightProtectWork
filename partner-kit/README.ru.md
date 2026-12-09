<p align="center">
  <a href="README.md">English</a> |
  <b>Русский</b> |
  <a href="README.zh-CN.md">简体中文</a>
</p>

# Набор интеграции для партнёров `new_hpw`

Подключите свой сервис (Remnawave, Marzban, PasarGuard, 3x-ui или собственный биллинг / Telegram-бот) к клиентской оболочке `new_hpw` за **10 минут** — с криптографической проверкой подлинности (Ed25519), компактными зашифрованными deep-link ссылками (`newhpw://crypt1/`), подписанными темами и правилами маршрутизации, а также опциональной сборкой брендированных portable-архивов под Windows.

---

## 1. Быстрый старт через `new_hpw partner` CLI

### Шаг 1 — Генерация Ed25519-ключа провайдера
```bash
new_hpw partner keygen --provider-id acme-vpn --out ./keys
```
Создаёт:
- `keys/provider.key.hex` — 32-байтный приватный seed Ed25519 (**храните в секрете**, права `0600` на Linux/macOS)
- `keys/provider.pub.json` — публичный ключ + готовый HTTP-заголовок `X-HPW-Provider-PubKey: ed25519:<b64url>`

### Шаг 2 — Выпуск зашифрованной и подписанной ссылки `newhpw://crypt1/`
```bash
new_hpw partner encrypt-link \
  --key ./keys/provider.key.hex \
  --url "https://sub.acme-vpn.example/v1/user-token" \
  --mirror "https://m1.acme-vpn.example/v1/user-token" \
  --policy "HIDE_SUB_URL,MIRROR_FAILOVER,HWID_HASHED_SCOPED,PREFER_PQ_TUNNEL" \
  --expire 86400 \
  --title "Acme PQ" \
  --provider-id "acme-vpn"
```
Команда выводит точную длину URI и проверяет совместимость с QR-кодом (`<= 512 chars OK`). Для автоматизации в ботах добавьте `--json`, а если ваш публичный ключ уже вшит в `partner_bootstrap.json`, используйте `--no-inline-pk`.

### Шаг 3 — Упаковка подписанных тем (`.hpwtheme`) и маршрутов (`.hpwroute`)
```bash
# Структура папки темы: my-theme/theme.css + опционально my-theme/assets/*.png|svg|woff2
new_hpw partner pack-theme \
  --key ./keys/provider.key.hex \
  --id acme-dark \
  --src ./my-theme \
  --out ./dist/acme-dark.hpwtheme

# JSON-массив правил: [{"kind":"domain_suffix","expr":"local.bank","action":"direct"}]
new_hpw partner pack-routing \
  --key ./keys/provider.key.hex \
  --in ./routes.json \
  --out ./dist/acme-routes.hpwroute
```
Каждая команда печатает точный заголовок `X-HPW-Theme-Hash: blake3:<64-hex>` или `X-HPW-Routing-Hash: blake3:<64-hex>` для вставки в панель или Nginx.

### Шаг 4 — Проверка ссылки `crypt1` или файла `partner_bootstrap.json`
```bash
new_hpw partner verify "newhpw://crypt1/..."
new_hpw partner verify ./partner_bootstrap.json --json
```

### Шаг 5 — Сборка кобрендингового portable-архива для Windows
```bash
new_hpw partner build-bundle \
  --bootstrap ./partner_bootstrap.json \
  --release-dir ./release-win64 \
  --out ./dist/Acme-new_hpw-portable.zip
```
Проверяет Ed25519-подпись внутри `partner_bootstrap.json` и упаковывает официальные бинарники `new_hpw` (`hpw-ui.exe`, `hpwd.exe`, `hpw-tray.exe`, `new_hpw.exe`, `xray.exe`, `wintun.dll`, `geoip.dat`, `geosite.dat`) вместе с `partner_bootstrap.json`.

---

## 2. HTTP-заголовки ответа подписки

| Заголовок | Пример значения | Назначение |
|---|---|---|
| `X-HPW-Provider-PubKey` | `ed25519:<b64url>` | Закрепляет Ed25519-ключ подписи провайдера |
| `X-HPW-Policy` | `0x00020510` | 32-битная битовая маска политик провайдера |
| `X-HPW-Mirrors` | `https://m1.example/s,https://m2.example/s` | До 4 резервных HTTPS-зеркал (failover) |
| `Profile-Theme-Url` | `https://cdn.example/acme.hpwtheme` | URL подписанного пакета темы `.hpwtheme` |
| `X-HPW-Theme-Hash` | `blake3:<64-hex>` | BLAKE3-хэш для `.hpwtheme` |
| `Routing-Url` | `https://cdn.example/acme.hpwroute` | URL подписанного пакета правил `.hpwroute` |
| `X-HPW-Routing-Hash` | `blake3:<64-hex>` | BLAKE3-хэш для `.hpwroute` |
| `X-HPW-Manifest-Url` | `https://example/.well-known/hpw-provider.json` | Подписанный манифест провайдера |
| `X-HPW-Hwid-Reset-Url` | `https://t.me/YourSupportBot?start=hwid` | Ссылка для самостоятельного сброса слотов устройств |
| `X-HPW-Hwid-Used` / `X-HPW-Hwid-Limit` | `2` / `5` | Индикатор активных / максимальных устройств в UI |

Готовые конфиги для панелей см. в [`panels/remnawave_headers.txt`](panels/remnawave_headers.txt) и [`panels/marzban_3xui_nginx.conf`](panels/marzban_3xui_nginx.conf).

---

## 3. Нативные энкодеры `crypt1` для ботов и бэкенда

Генерируйте ссылки `newhpw://crypt1/...` напрямую из Telegram-бота или биллинга без вызова CLI:
- **Node.js (0 npm-зависимостей, Node 18+):** [`encoders/encode_crypt1.mjs`](encoders/encode_crypt1.mjs)
- **Python 3 (`pip install cryptography`):** [`encoders/encode_crypt1.py`](encoders/encode_crypt1.py)

Обе реализации байт-в-байт совместимы с `src/protocol/partner/tier_a.rs` (`X25519 + FIPS-202 SHA3-512 KDF + RFC 8439 ChaCha20-Poly1305 + RFC 8032 Ed25519`).

---

## 4. Страница онбординга без внешних CDN

Разместите [`setup.html`](setup.html) на своём домене (`https://go.yourservice.example/setup.html`):
- Принимает `?crypt1=<payload>` или `?url=<https-sub-url>` (либо `#newhpw://...`)
- Определяет ОС (Windows / Linux / macOS / Android / iOS) и встроенный браузер Telegram (показывает подсказку «Открыть во внешнем браузере», если Telegram блокирует кастомные схемы)
- Открывает `newhpw://crypt1/...` или `newhpw://add/<url>` в 1 клик, с запасными кнопками скачивания и ручного копирования.
