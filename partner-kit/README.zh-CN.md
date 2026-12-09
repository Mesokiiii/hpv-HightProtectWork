<p align="center">
  <a href="README.md">English</a> |
  <a href="README.ru.md">Русский</a> |
  <b>简体中文</b>
</p>

# `new_hpw` 合作伙伴集成套件

在 **10 分钟内**将您的面板或服务（Remnawave、Marzban、PasarGuard、3x-ui 或自研计费系统 / Telegram 机器人）接入 `new_hpw` 客户端外壳——支持 Ed25519 密码学鉴权、紧凑型加密深链接（`newhpw://crypt1/`）、签名主题包与分流规则包，以及可选的联合品牌 Windows 便携版 ZIP 打包。

---

## 1. 使用 `new_hpw partner` CLI 快速上手

### 第 1 步 — 生成 Ed25519 服务商密钥对
```bash
new_hpw partner keygen --provider-id acme-vpn --out ./keys
```
输出文件：
- `keys/provider.key.hex` — 32 字节 Ed25519 私钥种子（**务必保密**，Linux/macOS 自动设为 `0600` 权限）
- `keys/provider.pub.json` — 公钥及可直接粘贴的响应头 `X-HPW-Provider-PubKey: ed25519:<b64url>`

### 第 2 步 — 签发加密且带签名的 `newhpw://crypt1/` 导入链接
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
命令会输出准确的 URI 长度并校验二维码兼容性（`<= 512 chars OK`）。机器人自动化可附加 `--json`；若公钥已通过 `partner_bootstrap.json` 预置，可加 `--no-inline-pk`。

### 第 3 步 — 打包签名主题（`.hpwtheme`）与分流规则（`.hpwroute`）
```bash
# 主题目录结构：my-theme/theme.css + 可选 my-theme/assets/*.png|svg|woff2
new_hpw partner pack-theme \
  --key ./keys/provider.key.hex \
  --id acme-dark \
  --src ./my-theme \
  --out ./dist/acme-dark.hpwtheme

# 路由规则 JSON 数组：[{"kind":"domain_suffix","expr":"local.bank","action":"direct"}]
new_hpw partner pack-routing \
  --key ./keys/provider.key.hex \
  --in ./routes.json \
  --out ./dist/acme-routes.hpwroute
```
两条命令都会打印精确的 `X-HPW-Theme-Hash: blake3:<64-hex>` 或 `X-HPW-Routing-Hash: blake3:<64-hex>` 响应头，可直接复制到面板或 Nginx 配置中。

### 第 4 步 — 校验 `crypt1` 链接或 `partner_bootstrap.json`
```bash
new_hpw partner verify "newhpw://crypt1/..."
new_hpw partner verify ./partner_bootstrap.json --json
```

### 第 5 步 — 打包联合品牌 Windows 便携版 ZIP
```bash
new_hpw partner build-bundle \
  --bootstrap ./partner_bootstrap.json \
  --release-dir ./release-win64 \
  --out ./dist/Acme-new_hpw-portable.zip
```
自动校验 `partner_bootstrap.json` 的 Ed25519 签名，并将官方 `new_hpw` 二进制文件（`hpw-ui.exe`、`hpwd.exe`、`hpw-tray.exe`、`new_hpw.exe`、`xray.exe`、`wintun.dll`、`geoip.dat`、`geosite.dat`）与 `partner_bootstrap.json` 一起打包。

---

## 2. 订阅响应头说明

| 响应头 | 示例值 | 用途 |
|---|---|---|
| `X-HPW-Provider-PubKey` | `ed25519:<b64url>` | 固定服务商 Ed25519 签名公钥 |
| `X-HPW-Policy` | `0x00020510` | 32 位服务商策略位掩码 |
| `X-HPW-Mirrors` | `https://m1.example/s,https://m2.example/s` | 最多 4 个 HTTPS 故障转移镜像 |
| `Profile-Theme-Url` | `https://cdn.example/acme.hpwtheme` | 签名主题包 `.hpwtheme` 下载地址 |
| `X-HPW-Theme-Hash` | `blake3:<64-hex>` | `.hpwtheme` 的 BLAKE3 校验值 |
| `Routing-Url` | `https://cdn.example/acme.hpwroute` | 签名分流包 `.hpwroute` 下载地址 |
| `X-HPW-Routing-Hash` | `blake3:<64-hex>` | `.hpwroute` 的 BLAKE3 校验值 |
| `X-HPW-Manifest-Url` | `https://example/.well-known/hpw-provider.json` | 已签名的服务商元数据清单 |
| `X-HPW-Hwid-Reset-Url` | `https://t.me/YourSupportBot?start=hwid` | 用户自助重置设备配额链接 |
| `X-HPW-Hwid-Used` / `X-HPW-Hwid-Limit` | `2` / `5` | 界面展示的当前在线 / 最大设备数 |

可直接复制的面板配置示例见 [`panels/remnawave_headers.txt`](panels/remnawave_headers.txt) 与 [`panels/marzban_3xui_nginx.conf`](panels/marzban_3xui_nginx.conf)。

---

## 3. 原生机器人 / 后端 `crypt1` 编码器

无需调用外部进程，直接在 Telegram 机器人或计费后端生成 `newhpw://crypt1/...` 链接：
- **Node.js（零 npm 依赖，Node 18+）：** [`encoders/encode_crypt1.mjs`](encoders/encode_crypt1.mjs)
- **Python 3（`pip install cryptography`）：** [`encoders/encode_crypt1.py`](encoders/encode_crypt1.py)

两套实现均与 `src/protocol/partner/tier_a.rs` 逐字节兼容（`X25519 + FIPS-202 SHA3-512 KDF + RFC 8439 ChaCha20-Poly1305 + RFC 8032 Ed25519`）。

---

## 4. 零外部 CDN 引导跳转页

将 [`setup.html`](setup.html) 部署到您的域名（例如 `https://go.yourservice.example/setup.html`）：
- 支持 `?crypt1=<payload>` 或 `?url=<https-sub-url>`（以及 `#newhpw://...`）
- 自动识别操作系统（Windows / Linux / macOS / Android / iOS）与 Telegram 内置浏览器（当 Telegram 拦截自定义协议时自动提示“在外部浏览器中打开”）
- 一键唤起 `newhpw://crypt1/...` 或 `newhpw://add/<url>`，并提供客户端下载与手动复制兜底按钮。
