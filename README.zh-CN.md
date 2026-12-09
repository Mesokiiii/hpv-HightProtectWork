<p align="center">
  <a href="README.md">English</a> |
  <a href="README.ru.md">Русский</a> |
  <b>简体中文</b>
</p>

# HPW (`new_hpw`)

零外部依赖的纯 Rust 代理/隧道核心**客户端外壳（Shell）**，配备隔离的 Tauri v2 桌面端界面、无感 A/B 节点热切换、持久化 Wintun TUN 网关以及抗量子混合签名自动更新系统。

> [!IMPORTANT]
> **HPW 不是 VPN 服务，而仅是一款客户端外壳软件。** 本项目不提供、不出售也不内置任何服务器、节点订阅或网络接入服务，所有连接配置均需由用户自行提供。

## 下载

官方发布版本托管于 [GitHub Releases](https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest)：

| 文件 | 说明 |
|---|---|
| `hpw-setup-win64.exe` | Windows x64 自解压安装程序（内置 UAC 管理员提权清单、自动注册 `newhpw://` 协议、自动创建桌面与开始菜单快捷方式） |
| `hpw-win64-portable.zip` | Windows x64 便携版压缩包（免安装） |
| `hpw-linux-x86_64.tar.gz` | Linux x86_64 静态链接 `musl` 二进制文件（`new_hpw`、`hpwd`） |
| `manifest.nhpwsig` | 抗量子混合签名发布清单（`Ed25519` + `WOTS+/Merkle`） |
| `SHA256SUMS.txt` | 所有发布文件的 SHA-256 校验和 |

## 核心架构

- **零依赖核心引擎：** 根目录 `Cargo.toml` 的 `[dependencies]` 为空（仅使用 `std` 与原生系统 FFI）。Tauri v2 桌面界面（`ui/hpw-ui/src-tauri`）独立于单独的 `[workspace]`，确保 UI 依赖绝不污染核心引擎。
- **无感 A/B 切换与持久化 Wintun TUN 网关：** 后台守护进程（`hpwd`）实现原子级 A/B 出站无缝切换，切换节点时不中断 `wintun.dll` 虚拟网卡与路由表、不泄露真实 IP，并支持异常后网络自愈（`new_hpw net-heal`）。
- **协议支持：** 支持 VLESS（TCP / XHTTP / gRPC / WS / Reality）、VMess、Trojan、Shadowsocks 与 Hysteria2，同时内置原生抗量子混合隧道模式（`X25519 + ML-KEM-1024 + Dual-AEAD`）。
- **抗量子混合签名自动更新：** 发布清单采用 `Ed25519 + WOTS+/Merkle` 双重签名，绑定编译期内置信任锚，使用 `SHA3-512 + BLAKE3` 双哈希校验并执行严格的 SemVer 防降级策略。Windows 端通过自包含 SFX 安装器执行升级，即使未来发生大规模架构重构，旧版本仍可平滑升级并完整保留用户配置。
- **服务商集成生态（[`partner-kit/`](partner-kit/README.zh-CN.md)）：** 支持加密签名的 `HPW-Crypt v1` 导入链接（`newhpw://crypt1/`）、沙箱隔离的 `.hpwtheme` CSS/SVG 主题包、签名分流规则包 `.hpwroute` 以及按服务商隔离、不可关联的设备指纹认证（HWID）。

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

## 签名与发布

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
  --version 0.1.0 \
  --channel stable \
  --base-url "https://github.com/Mesokiiii/hpv-HightProtectWork/releases/download/v0.1.0" \
  --asset release_out/hpw-setup-win64.exe \
  --asset release_out/hpw-win64-portable.zip \
  --asset release_out/hpw-linux-x86_64.tar.gz \
  --out release_out/manifest.nhpwsig
```

### GitHub Actions 自动发布

推送版本标签（`git tag v0.1.0 && git push origin v0.1.0`）或手动触发 **Release** 工作流（`workflow_dispatch` 并填写 `version`）后，[`.github/workflows/release.yml`](.github/workflows/release.yml) 将自动构建 Windows 与 Linux 产物并发布至 GitHub Release。

可在仓库 Secrets 中配置以下可选密钥以启用 CI 自动签名：

| Secret | 用途 |
|---|---|
| `WINDOWS_CERT_PFX_B64` | Base64 编码的 CA Authenticode `.pfx` 证书（自动使用 `signtool.exe` 为二进制文件及 `hpw-setup-win64.exe` 签名） |
| `WINDOWS_CERT_PASSWORD` | `WINDOWS_CERT_PFX_B64` 的证书密码 |
| `HPW_RELEASE_KEY_JSON` | `Ed25519 + WOTS+/Merkle` 混合发布签名密钥 JSON（自动生成并上传 `manifest.nhpwsig`） |

## 参与贡献

诚挚欢迎开发者加入共建——尤其期待**密码学研究者、安全审计专家与底层 Rust 系统工程师**的参与。

特别欢迎以下方向的贡献：
- **密码学与安全审计：** 独立审计纯 Rust 实现的 `ML-KEM-1024`、`X25519`、`Ed25519`、`WOTS+/Merkle`、`Dual-AEAD` 与 `HPW-Crypt v1`，包括恒定时间验证、侧信道防护与模糊测试（Fuzzing）。
- **网络与传输层：** 低延迟 TUN 与中继优化、抗 DPI 传输协议、Linux `nftables`/分流路由以及协议互通。
- **跨平台与界面：** Linux/macOS 打包适配、界面体验优化与多语言本地化。

欢迎提交 [Issue](https://github.com/Mesokiiii/hpv-HightProtectWork/issues) 或 Pull Request。请保持核心引擎的架构约定：根目录 `Cargo.toml` 零外部依赖，且单个 `.rs` 文件不超过 `150` 行。
