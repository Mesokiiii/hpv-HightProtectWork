# HPW Sandboxed Theme Authoring Specification

HPW supports zero-trust custom themes distributed by VPN subscriptions (`Profile-Theme-Url` / `X-Theme-Url` HTTPS response headers, `<= 512 B` printable ASCII) or installed locally in the **Themes (Sandboxed)** panel.

Every theme bundle passes through a **7-layer Rust sandbox** before touching disk or the WebView. Themes can completely restyle the dashboard, profiles, navigation, typography, and brand graphics without executing JavaScript, exfiltrating telemetry, or tampering with security confirmations.

---

## 1. Design Token Reference (`--hpw-*`)

HPW defines its stylesheet cascade in `styles/tokens.css`:

```css
@layer reset, base, components, theme, security;
```

Author your theme by overriding `:root` CSS Custom Properties (`--hpw-*`). Do **not** use `!important` or target protected security dialogs.

| Token | Role | Default |
|---|---|---|
| `--hpw-bg` | Root window & viewport background | `#0e121a` |
| `--hpw-surface` | Primary cards, titlebar, sidebar | `#141a27` |
| `--hpw-surface-2` | Elevated pills, table stripes, switches | `#1b2436` |
| `--hpw-surface-hover` | Interactive hover surface | `#222e45` |
| `--hpw-border` | Subtle 1 px structural divider | `rgba(148, 163, 184, 0.16)` |
| `--hpw-border-strong` | Emphasized input/card border | `rgba(148, 163, 184, 0.30)` |
| `--hpw-text` | Primary foreground text | `#eef3fb` |
| `--hpw-text-muted` | Secondary labels & metadata | `#8fa1ba` |
| `--hpw-accent` | Primary interactive highlight | `#38bdf8` |
| `--hpw-accent-2` | Secondary gradient / PQ highlight | `#818cf8` |
| `--hpw-accent-soft` | Translucent accent fill | `rgba(56, 189, 248, 0.14)` |
| `--hpw-success` | Connected / verified PQ state | `#34d399` |
| `--hpw-success-soft` | Translucent success fill | `rgba(52, 211, 153, 0.14)` |
| `--hpw-warn` | Transitional / caution state | `#fbbf24` |
| `--hpw-danger` | Destructive / error / close hover | `#f87171` |
| `--hpw-radius-sm` | Compact badge/input radius | `6px` |
| `--hpw-radius-md` | Standard card/tab radius | `10px` |
| `--hpw-radius-lg` | Panel/hero container radius | `16px` |
| `--hpw-btn-radius` | Button corner radius | `10px` |
| `--hpw-btn-bg` | Default button background | `#1e293b` |
| `--hpw-btn-bg-hover` | Button hover background | `#28364d` |
| `--hpw-btn-text` | Button foreground color | `#f8fafc` |
| `--hpw-connect-bg` | Hero Connect idle gradient | `linear-gradient(...)` |
| `--hpw-connect-bg-active` | Hero Connect active gradient | `linear-gradient(...)` |
| `--hpw-connect-glow` | Hero Connect idle halo shadow | `0 0 28px ...` |
| `--hpw-connect-glow-active` | Hero Connect active halo shadow | `0 0 34px ...` |
| `--hpw-brand-logo` | Titlebar emblem image URL (`hpw-theme://`) | `none` |
| `--hpw-hero-bg` | Hero Connect panel background | `radial-gradient(...)` |
| `--hpw-font-sans` | UI sans-serif stack (system or `.woff2`) | System UI stack |
| `--hpw-font-mono` | Telemetry & code monospace stack | System Mono stack |

---

## 2. Theme Asset URLs & Allowed Formats

Inside `theme.css`, reference bundled assets using same-theme URLs:

```css
:root {
  --hpw-brand-logo: url("hpw-theme://obsidian-pq/shield.svg");
}
```

During installation, `url("shield.svg")`, `url("assets/shield.svg")`, and `url("hpw-theme://<this_id>/shield.svg")` are normalized to canonical `url("hpw-theme://<this_id>/<safe_asset>")`. On Windows WebView2, the custom protocol handler rewrites `url("hpw-theme://` to `url("http://hpw-theme.localhost/` on the fly so one CSS bundle works unchanged on Windows, Linux, and macOS.

### Allowed Extensions & Magic-Byte Validation

| Extension | Content-Type | Required Binary / Structural Signature |
|---|---|---|
| `.css` | `text/css; charset=utf-8` | Valid UTF-8, zero NUL bytes, passes Layer 3 CSS sanitizer |
| `.svg` | `image/svg+xml` | Valid UTF-8 `<svg>...</svg>`, strict image-mode sanitizer (zero scripts/handlers/external refs) |
| `.png` | `image/png` | PNG header `\x89PNG\r\n\x1A\n` + `IEND` trailer |
| `.webp` | `image/webp` | `RIFF....WEBP` container header |
| `.woff2` | `font/woff2` | `wOF2` header |

---

## 3. Hard Resource Quotas

| Limit | Maximum Value |
|---|---|
| `MAX_CSS_BYTES` (`theme.css`) | **128 KiB** (`131,072` bytes) |
| `MAX_ASSET_BYTES` (any single asset) | **512 KiB** (`524,288` bytes) |
| `MAX_THEME_TOTAL_BYTES` (CSS + all assets) | **2 MiB** (`2,097,152` bytes) |
| `MAX_ASSETS_PER_THEME` | **32** files |
| `MAX_THEME_ID_LEN` | **48** ASCII chars (`[a-z0-9][a-z0-9_-]*`) |
| `MAX_ASSET_NAME_LEN` | **64** ASCII chars (`[a-z0-9_-]+.<ext>`) |
| Subscription Header URL (`Profile-Theme-Url` / `X-Theme-Url`) | **512 bytes**, `https://` only, printable ASCII |

Subscription themes are automatically isolated under `"sub-" + blake3(sub_key)[..16 hex]` and can never overwrite or delete built-in `"default"` or `"obsidian-pq"`.

---

## 4. What the 7-Layer Sandbox Blocks

1. **Layer 1 — ID & Filename Validation (`InvalidId`, `InvalidAssetName`)**: Rejects path separators (`/`, `\`), traversal (`..`), leading dots, double extensions, non-ASCII bytes, and Windows reserved device names (`con`, `prn`, `aux`, `nul`, `com1..9`, `lpt1..9`).
2. **Layer 2 — Hard Byte & File Quotas (`QuotaExceeded`)**: Enforces the 128 KiB / 512 KiB / 2 MiB / 32-file ceilings before writing to disk.
3. **Layer 3 — Single-Pass O(N) CSS Sanitizer (`UnsafeCss`)**:
   - Strips `/* ... */` comments (rejects unclosed `/*`).
   - Hard-rejects **any `\` backslash escape** (prevents CSS hex-escape bypasses like `\75 rl(...)`).
   - Hard-rejects `@import`, `@namespace`, `@charset`, `expression(`, `-moz-binding`, `behavior:`, `javascript:`, `vbscript:`, `<script`, `</style`.
   - Hard-rejects every external/unsafe URL scheme inside `url(...)` and `image-set(...)` / `-webkit-image-set(...)`: `http:`, `https:`, `//`, `file:`, `ftp:`, `data:`, `blob:`, `about:`, `javascript:`, `vbscript:`, `..`, and cross-theme `hpw-theme://<other_id>/`.
   - Hard-rejects any case-insensitive reference to the 6 **Protected Security Selectors**:
     - `data-hpw-locked`
     - `hpw-security-modal`
     - `hpw-killswitch-confirm`
     - `hpw-import-confirm`
     - `hpw-update-verify`
     - `hpw-trust-banner`
4. **Layer 4 — Binary Magic & SVG XSS/XXE/SSRF Sandbox (`UnsafeAsset`)**: Rejects spoofed file extensions and strips/blocks dangerous SVG constructs: `<script`, `<foreignobject`, `<iframe`, `<object`, `<embed`, `<applet`, `<meta`, `<link`, `<base`, `<style`, `javascript:`, `vbscript:`, `data:`, `http://`, `https://`, `//` (only inert `xmlns="http://www.w3.org/2000/svg"` is allowed), `<!entity`, `<!doctype`, `<![cdata[`, `&#`, and any `on[a-z]+=` event handler.
5. **Layer 5 — Atomic Staging**: Validates CSS + every asset in full before atomic rename into the theme directory; built-ins `"default"` and `"obsidian-pq"` are immutable.
6. **Layer 6 — Filesystem Jail & Symlink Rejection (`SymlinkRejected`)**: Checks `symlink_metadata()` across root/theme/assets/target and verifies `canonicalize()` prefix containment with bounded reads.
7. **Layer 7 — Isolated Protocol Serving & CSS Cascade Lock**:
   - Served exclusively through `hpw-theme://` with `Content-Security-Policy: default-src 'none'; sandbox`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.
   - `<link id="hpw-theme-link">` loads strictly **before** `styles/security-locks.css` (`@layer security`). Because third-party themes are kept unlayered and CSS Cascade Level 5 reverses `!important` layer precedence, `@layer security { ... !important }` mathematically overrides even hostile unlayered `!important` rules!
