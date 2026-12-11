<div align="center">

<img src="assets/logo.png" alt="HPW 图标" width="112" height="112" />

# HPW (`new_hpw`)

**零外部依赖的纯 Rust 代理与 VPN 客户端外壳（Shell）**，配备隔离的 Tauri v2 桌面端界面、内核级 WFP Kill Switch、持久化 Wintun TUN 网关、无感 A/B 节点热切换以及抗量子混合加密架构。

<p>
  <a href="README.md">English</a> ·
  <a href="README.ru.md">Русский</a> ·
  <b>简体中文</b>
</p>

<p>
  <a href="https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest">
    <img src="https://img.shields.io/github/v/release/Mesokiiii/hpv-HightProtectWork?style=for-the-badge&color=84cc16&labelColor=111815" alt="最新版本" />
  </a>
  <a href="https://github.com/Mesokiiii/hpv-HightProtectWork/releases">
    <img src="https://img.shields.io/github/downloads/Mesokiiii/hpv-HightProtectWork/total?style=for-the-badge&color=22c55e&labelColor=111815" alt="总下载量" />
  </a>
  <a href="https://github.com/Mesokiiii/hpv-HightProtectWork/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/Mesokiiii/hpv-HightProtectWork/ci.yml?branch=main&style=for-the-badge&label=CI&labelColor=111815" alt="CI 状态" />
  </a>
  <img src="https://img.shields.io/badge/core%20deps-0%20crates-a3ff12?style=for-the-badge&labelColor=111815" alt="核心零依赖" />
  <a href="LICENSE">
    <img src="https://img.shields.io/github/license/Mesokiiii/hpv-HightProtectWork?style=for-the-badge&color=38bdf8&labelColor=111815" alt="MIT 许可证" />
  </a>
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-6366f1?style=for-the-badge&labelColor=111815" alt="支持 Windows 与 Linux" />
</p>

<p>
  <a href="#下载">下载</a> ·
  <a href="#为什么选择-hpw">核心优势</a> ·
  <a href="#支持的协议与特性">协议矩阵</a> ·
  <a href="#核心架构">核心架构</a> ·
  <a href="#从源码构建">源码构建</a> ·
  <a href="partner-kit/README.zh-CN.md">Partner Kit</a> ·
  <a href="SECURITY.md">安全策略</a> ·
  <a href="https://github.com/Mesokiiii/hpv-HightProtectWork/discussions">社区讨论</a>
</p>

</div>

> [!IMPORTANT]
> **HPW 不是 VPN 服务，而仅是一款客户端外壳软件。** 本项目不提供、不出售也不内置任何服务器、节点订阅或网络接入服务，所有连接配置均需由用户自行提供。

---

## 为什么选择 HPW？

市面上大多数桌面代理客户端长期在后台驻留笨重的 Electron/WebView 进程，并引入数百个第三方依赖包。**HPW (`new_hpw`)** 从零打造，专注极小攻击面、零泄漏窗口与极致内存占用：

| 核心优势 | HPW 工程标准 |
|---|---|
| **零依赖纯 Rust 核心** | 根目录 `Cargo.toml` 的 `[dependencies]` **完全为空**（仅使用 `std` 与原生系统 FFI），Tauri v2 界面位于独立 `[workspace]`。 |
| **后台界面 0 字节内存** | 关闭窗口后自动完全卸载 WebView2（UI 占 `0 B` 内存），交由原生 Win32 托盘 `hpw-tray.exe`（`< 1.5 MB` 内存）接管，单击即刻唤醒。 |
| **WFP 内核级 Kill Switch 与锁定模式** | 基于 Windows Filtering Platform：真实 Wintun `NET_LUID`、双栈 IPv4/IPv6 + DNS/DoT/DoQ (53/853) + DHCP/NDP 防泄漏、`xray.exe` AppId 过滤、原子 `replace_live` 切换、`watchdog` 监控及 UI **Lockdown** 锁定横幅。 |
| **无感 A/B 切换与持久化 TUN** | 守护进程 `hpwd` 支持无缝原子切节点不掉线、不泄真实 IP；集成原生 Xray-core TUN、高优先级 **Telegram Guard**、DPI 分片及网络自愈（`new_hpw net-heal`）。 |
| **抗量子密码学与安全更新** | 纯 Rust 实现 `ML-KEM-1024 + X25519 + Dual-AEAD` 混合隧道，发布清单采用 `Ed25519 + WOTS+/Merkle` 双重签名与 `SHA3-512 + BLAKE3` 双哈希防降级校验。 |
| **可审计的模块化代码库** | 严格控制单个 `.rs` 源文件不超过 `150` 行，CI 强制通过 `-D warnings` 零警告检查。 |

---

## 下载

官方签名发布版本托管于 **[GitHub Releases](https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest)**：

| 文件 | 平台 | 说明 |
|---|---|---|
| [`hpw-setup-win64.exe`](https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest/download/hpw-setup-win64.exe) | Windows x64 | 自解压安装程序与就地升级器（按需 UAC、自动注册 `newhpw://` 协议与快捷方式） |
| [`hpw-win64-portable.zip`](https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest/download/hpw-win64-portable.zip) | Windows x64 | 便携版压缩包，解压即运行 `hpw-ui.exe`，无需安装 |
| [`hpw-linux-x86_64.tar.gz`](https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest) | Linux x86_64 | 静态链接 `musl` 二进制文件（`new_hpw`、`hpwd`） |
| [`manifest.nhpwsig`](https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest/download/manifest.nhpwsig) | 全平台 | 抗量子混合签名发布清单（`Ed25519` + `WOTS+/Merkle`） |
| [`SHA256SUMS.txt`](https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest/download/SHA256SUMS.txt) | 全平台 | 所有发布产物的 SHA-256 校验和 |

---

## 支持的协议与特性

- **代理与抗审查协议：** `VLESS`（TCP / XHTTP / gRPC / WebSocket / **XTLS Reality**）、`VMess`、`Trojan`、`Shadowsocks`、`Hysteria2`
- **原生抗量子混合模式：** 零依赖纯 Rust 实现的 `X25519 + ML-KEM-1024 + Dual-AEAD`
- **隧道与智能分流：** 原生 Xray-core TUN（`wintun.dll`）、系统代理模式、智能分流（`geoip` / `geosite` / 签名 `.hpwroute`）、Priority-0 Telegram Guard、局域网直连、DPI 分片、自定义 DNS 与 MTU
- **防泄漏保护：** Windows Filtering Platform（WFP）内核级 Kill Switch，支持节点切换原子事务（`replace_live`）与断线 **Lockdown** 保护
- **服务商集成生态（[`partner-kit/`](partner-kit/README.zh-CN.md)）：** 开箱即用适配 **Remnawave、Marzban、PasarGuard 与 3x-ui**，支持加密签名 `HPW-Crypt v1` 导入链接（`newhpw://crypt1/`）、沙箱隔离 `.hpwtheme` CSS/SVG 主题包、签名分流规则包 `.hpwroute` 及按服务商隔离的不可关联 HWID 认证

---

## 核心架构

```mermaid
flowchart LR
    UI["hpw-ui.exe (Tauri v2, 后台 0 B 内存)"] -->|"Named Pipe IPC (MIC SACL)"| Daemon["hpwd (零依赖纯 Rust 守护进程)"]
    Tray["hpw-tray.exe (Win32, < 1.5 MB 内存)"] -->|"Named Pipe IPC"| Daemon
    CLI["new_hpw CLI"] --> Daemon
    Daemon -->|"原子 replace_live"| WFP["WFP Kill Switch 与 Lockdown"]
    Daemon -->|"无感 A/B 热切换"| Core["Xray-core TUN / 原生抗量子隧道"]
    Core -->|"持久化 Wintun"| Net["加密出站连接"]
    Updater["抗量子自动更新 (Ed25519 + WOTS+/Merkle)"] -->|"校验并 SFX 升级"| Daemon
```

- **零依赖核心引擎：** 根目录 `Cargo.toml` 的 `[dependencies]` 为空（仅使用 `std` 与原生系统 FFI）。Tauri v2 桌面界面（`ui/hpw-ui/src-tauri`）独立于单独的 `[workspace]`，确保 UI 依赖绝不污染核心引擎。
- **最小权限与 IPC 加固：** `hpw-ui.exe` 与 `hpwd.exe` 默认以 `asInvoker` 运行，仅在启用 TUN/Kill Switch 时按需提权；命名管道采用 Medium-IL MIC SACL（`S:(ML;;NW;;;ME)`）防护。
- **抗量子混合签名自动更新：** 发布清单采用 `Ed25519 + WOTS+/Merkle` 双重签名，绑定编译期内置信任锚，使用 `SHA3-512 + BLAKE3` 双哈希校验并执行严格的 SemVer 防降级策略。Windows 端通过自包含 SFX 安装器就地升级并完整保留用户配置。

---

## 从源码构建

### Windows (x86_64)

环境要求：Rust 稳定版工具链（`rustup`）与 Visual Studio C++ Build Tools。

```powershell
# 运行核心库单元测试
cargo test --lib

# 构建核心二进制文件 (new_hpw.exe, hpwd.exe, hpw-tray.exe, hpw-setup-stub.exe)
cargo build --release --bins

# 构建隔离的 Tauri v2 桌面端 (hpw-ui.exe)
cargo build --release --manifest-path ui/hpw-ui/src-tauri/Cargo.toml
```

### Linux (x86_64 静态 `musl`)

```bash
sudo apt-get update && sudo apt-get install -y musl-tools
rustup target add x86_64-unknown-linux-musl

cargo test --lib
cargo build --release --target x86_64-unknown-linux-musl --bin new_hpw --bin hpwd
```

---

## 签名与发布

<details>
<summary><strong>本地 Windows SFX 打包、抗量子清单签名与 GitHub Actions Secrets 配置</strong></summary>

### 本地打包 Windows SFX 安装器与便携版 ZIP

将 `hpw-ui.exe`、`hpwd.exe`、`hpw-tray.exe`、`new_hpw.exe`、`xray.exe`、`geoip.dat`、`geosite.dat` 和 `wintun.dll` 放入 `stage_dist/` 目录后执行打包：

```powershell
target\release\new_hpw.exe release pack-sfx `
  --stub target\release\hpw-setup-stub.exe `
  --dir stage_dist `
  --out release_out\hpw-setup-win64.exe `
  --zip-out release_out\hpw-win64-portable.zip

# 校验内置负载完整性
release_out\hpw-setup-win64.exe --verify-only
```

若使用 Authenticode 代码签名，请先在执行 `pack-sfx` 前为 `stage_dist/` 中的各可执行文件签名，再于 `pack-sfx` **之后**为最终的 `release_out\hpw-setup-win64.exe` 签名（签名后再次运行 `--verify-only` 校验）。

### 抗量子发布清单签名

离线生成一次混合签名密钥（`Ed25519 + WOTS+/Merkle`），随后为每次发布生成并签名 `manifest.nhpwsig`：

```bash
# 一次性离线生成密钥（切勿将私钥提交至 Git！）
new_hpw release keygen --out /path/to/hpw_release_key.json

# 为发布清单签名
new_hpw release sign \
  --key /path/to/hpw_release_key.json \
  --version 0.2.1 \
  --channel stable \
  --base-url "https://github.com/Mesokiiii/hpv-HightProtectWork/releases/download/v0.2.1" \
  --asset release_out/hpw-setup-win64.exe \
  --asset release_out/hpw-win64-portable.zip \
  --asset release_out/hpw-linux-x86_64.tar.gz \
  --out release_out/manifest.nhpwsig
```

### GitHub Actions 自动发布

推送版本标签（`git tag v0.2.1 && git push origin v0.2.1`）或手动触发 **Release** 工作流（`workflow_dispatch` 并填写 `version`）后，[`.github/workflows/release.yml`](.github/workflows/release.yml) 将自动构建 Windows 与 Linux 产物并发布至 GitHub Release。

| 可选 CI Secret | 用途 |
|---|---|
| `WINDOWS_CERT_PFX_B64` | Base64 编码的 CA Authenticode `.pfx` 证书（自动使用 `signtool.exe` 为二进制文件及 `hpw-setup-win64.exe` 签名） |
| `WINDOWS_CERT_PASSWORD` | `WINDOWS_CERT_PFX_B64` 的证书密码 |
| `HPW_RELEASE_KEY_JSON` | `Ed25519 + WOTS+/Merkle` 混合发布签名密钥 JSON（自动生成并上传 `manifest.nhpwsig`） |

</details>

---

## 参与贡献与安全审计

诚挚欢迎开发者加入共建——尤其期待**密码学研究者、安全审计专家与底层 Rust 系统工程师**的参与。

- **密码学与安全审计：** 独立审计纯 Rust 实现的 `ML-KEM-1024`、`X25519`、`Ed25519`、`WOTS+/Merkle`、`Dual-AEAD` 与 `HPW-Crypt v1`，包括恒定时间验证、侧信道防护与模糊测试（Fuzzing）。
- **网络与传输层：** 低延迟 TUN 与中继优化、抗 DPI 传输协议、Linux `nftables`/分流路由以及协议互通。
- **跨平台与界面：** Linux/macOS 打包适配、界面体验优化与多语言本地化。

提交 Pull Request 前请阅读 [`CONTRIBUTING.md`](CONTRIBUTING.md)，版本历史见 [`CHANGELOG.md`](CHANGELOG.md)，安全漏洞请遵循 [`SECURITY.md`](SECURITY.md) 私密上报。

---

## Star 趋势

<div align="center">
  <a href="https://star-history.com/#Mesokiiii/hpv-HightProtectWork&Date">
    <img src="https://api.star-history.com/svg?repos=Mesokiiii/hpv-HightProtectWork&type=Date" alt="Star History 图表" width="680" />
  </a>
</div>

---

## 开源许可证

本项目基于 **[MIT License](LICENSE)** 开源。如果 HPW 对你有帮助，欢迎点亮一颗 ⭐！
