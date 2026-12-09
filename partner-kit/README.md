<p align="center">
  <b>English</b> |
  <a href="README.ru.md">Русский</a> |
  <a href="README.zh-CN.md">简体中文</a>
</p>

# `new_hpw` Partner Integration Kit

Integrate your VPN service (Remnawave, Marzban, PasarGuard, 3x-ui, or custom billing/Telegram bot) with `new_hpw` in **10 minutes** — with cryptographic authenticity (Ed25519), encrypted compact deep-links (`newhpw://crypt1/`), signed themes & split-routing bundles, and optional co-branded portable Windows ZIP builds.

---

## 1. Quickstart with the `new_hpw partner` CLI

### Step 1 — Generate your Ed25519 provider identity
```bash
new_hpw partner keygen --provider-id acme-vpn --out ./keys
```
Outputs:
- `keys/provider.key.hex` — 32-byte Ed25519 private seed (**keep secret**, mode `0600` on Linux/macOS)
- `keys/provider.pub.json` — public key + ready-to-paste `X-HPW-Provider-PubKey: ed25519:<b64url>` header

### Step 2 — Mint an encrypted, signed `newhpw://crypt1/` onboarding link
```bash
new_hpw partner encrypt-link \
  --key ./keys/provider.key.hex \
  --url "https://sub.acme-vpn.example/v1/user-token" \
  --mirror "https://m1.acme-vpn.example/v1/user-token" \
  --policy "HIDE_SUB_URL,MIRROR_FAILOVER,HWID_HASHED_SCOPED,PREFER_PQ_TUNNEL" \
  --expire 86400 \
  --title "Acme PQ VPN" \
  --provider-id "acme-vpn"
```
Reports exact URI length and QR-code compatibility (`<= 512 chars OK`). Pass `--json` for bot automation or `--no-inline-pk` when your pubkey is already pinned via `partner_bootstrap.json`.

### Step 3 — Pack signed Theme (`.hpwtheme`) & Routing (`.hpwroute`) bundles
```bash
# Theme directory layout: my-theme/theme.css + optional my-theme/assets/*.png|svg|woff2
new_hpw partner pack-theme \
  --key ./keys/provider.key.hex \
  --id acme-dark \
  --src ./my-theme \
  --out ./dist/acme-dark.hpwtheme

# Routing JSON array: [{"kind":"domain_suffix","expr":"local.bank","action":"direct"}]
new_hpw partner pack-routing \
  --key ./keys/provider.key.hex \
  --in ./routes.json \
  --out ./dist/acme-routes.hpwroute
```
Each command prints the exact `X-HPW-Theme-Hash: blake3:<64-hex>` or `X-HPW-Routing-Hash: blake3:<64-hex>` header to paste into your panel/Nginx config.

### Step 4 — Verify any `crypt1` link or `partner_bootstrap.json`
```bash
new_hpw partner verify "newhpw://crypt1/..."
new_hpw partner verify ./partner_bootstrap.json --json
```

### Step 5 — Build a co-branded portable Windows ZIP
```bash
new_hpw partner build-bundle \
  --bootstrap ./partner_bootstrap.json \
  --release-dir ./release-win64 \
  --out ./dist/AcmeVPN-new_hpw-portable.zip
```
Verifies the Ed25519 signature in `partner_bootstrap.json` and packages official `new_hpw` binaries (`hpw-ui.exe`, `hpwd.exe`, `hpw-tray.exe`, `new_hpw.exe`, `xray.exe`, `wintun.dll`, `geoip.dat`, `geosite.dat`) alongside `partner_bootstrap.json`.

---

## 2. Subscription Response Headers

| Header | Example Value | Purpose |
|---|---|---|
| `X-HPW-Provider-PubKey` | `ed25519:<b64url>` | Pins provider Ed25519 signing key |
| `X-HPW-Policy` | `0x00020510` | 32-bit provider policy bitmask |
| `X-HPW-Mirrors` | `https://m1.example/s,https://m2.example/s` | Up to 4 HTTPS failover mirrors |
| `Profile-Theme-Url` | `https://cdn.example/acme.hpwtheme` | Signed `.hpwtheme` bundle URL |
| `X-HPW-Theme-Hash` | `blake3:<64-hex>` | BLAKE3 pin for `.hpwtheme` |
| `Routing-Url` | `https://cdn.example/acme.hpwroute` | Signed `.hpwroute` bundle URL |
| `X-HPW-Routing-Hash` | `blake3:<64-hex>` | BLAKE3 pin for `.hpwroute` |
| `X-HPW-Manifest-Url` | `https://example/.well-known/hpw-provider.json` | Signed provider manifest |
| `X-HPW-Hwid-Reset-Url` | `https://t.me/YourSupportBot?start=hwid` | Self-service device slot reset link |
| `X-HPW-Hwid-Used` / `X-HPW-Hwid-Limit` | `2` / `5` | Active / max devices badge in UI |

See [`panels/remnawave_headers.txt`](panels/remnawave_headers.txt) and [`panels/marzban_3xui_nginx.conf`](panels/marzban_3xui_nginx.conf) for copy-paste panel configs.

---

## 3. Native Bot / Backend `crypt1` Encoders

Generate `newhpw://crypt1/...` links directly in your Telegram bot or billing backend without shelling out:
- **Node.js (zero npm dependencies, Node 18+):** [`encoders/encode_crypt1.mjs`](encoders/encode_crypt1.mjs)
- **Python 3 (`pip install cryptography`):** [`encoders/encode_crypt1.py`](encoders/encode_crypt1.py)

Both match `src/protocol/partner/tier_a.rs` byte-for-byte (`X25519 + FIPS-202 SHA3-512 KDF + RFC 8439 ChaCha20-Poly1305 + RFC 8032 Ed25519`).

---

## 4. Zero-CDN Onboarding Redirect Page

Host [`setup.html`](setup.html) on your domain (`https://go.yourvpn.example/setup.html`):
- Accepts `?crypt1=<payload>` or `?url=<https-sub-url>` (or `#newhpw://...`)
- Detects OS (Windows / Linux / macOS / Android / iOS) and Telegram In-App Browser (shows "Open in External Browser" instructions when Telegram blocks custom schemes)
- Launches `newhpw://crypt1/...` or `newhpw://add/<url>` in 1 click, with fallback download and manual copy buttons.
