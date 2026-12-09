//! Offline built-in themes embedded as static bytes so `ThemeStore` works
//! with zero disk state and zero network access.

/// Always-available built-in theme identifiers.
pub const BUILTIN_THEMES: &[&str] = &["default", "obsidian-pq"];

/// Minimal clean override stylesheet for the `"default"` baseline theme.
pub const DEFAULT_CSS: &[u8] = br#":root {
  --hpw-bg: #0e121a;
  --hpw-surface: #151b26;
  --hpw-surface-2: #1c2433;
  --hpw-surface-hover: #222c3e;
  --hpw-border: rgba(148, 163, 184, 0.16);
  --hpw-border-strong: rgba(148, 163, 184, 0.30);
  --hpw-text: #f1f5f9;
  --hpw-text-muted: #94a3b8;
  --hpw-accent: #38bdf8;
  --hpw-accent-2: #818cf8;
  --hpw-accent-soft: rgba(56, 189, 248, 0.14);
  --hpw-success: #22c55e;
  --hpw-success-soft: rgba(34, 197, 94, 0.14);
  --hpw-warn: #f59e0b;
  --hpw-warn-soft: rgba(245, 158, 11, 0.14);
  --hpw-danger: #ef4444;
  --hpw-danger-soft: rgba(239, 68, 68, 0.14);
  --hpw-radius-sm: 6px;
  --hpw-radius-md: 10px;
  --hpw-radius-lg: 16px;
  --hpw-btn-radius: 10px;
}
"#;

/// Cyberpunk dark-emerald post-quantum theme referencing its isolated `shield.svg`.
pub const OBSIDIAN_PQ_CSS: &[u8] = br#":root {
  --hpw-bg: #060b0a;
  --hpw-surface: #0b1412;
  --hpw-surface-2: #101e1b;
  --hpw-surface-hover: #152824;
  --hpw-border: rgba(16, 185, 129, 0.22);
  --hpw-border-strong: rgba(52, 211, 153, 0.42);
  --hpw-text: #ecfdf5;
  --hpw-text-muted: #6ee7b7;
  --hpw-accent: #10b981;
  --hpw-accent-2: #06b6d4;
  --hpw-accent-soft: rgba(16, 185, 129, 0.16);
  --hpw-success: #34d399;
  --hpw-success-soft: rgba(52, 211, 153, 0.18);
  --hpw-warn: #fbbf24;
  --hpw-warn-soft: rgba(251, 191, 36, 0.16);
  --hpw-danger: #fb7185;
  --hpw-danger-soft: rgba(251, 113, 133, 0.16);
  --hpw-radius-sm: 6px;
  --hpw-radius-md: 12px;
  --hpw-radius-lg: 18px;
  --hpw-btn-radius: 12px;
  --hpw-btn-bg: linear-gradient(135deg, #059669, #0891b2);
  --hpw-btn-bg-hover: linear-gradient(135deg, #10b981, #06b6d4);
  --hpw-btn-text: #04130f;
  --hpw-connect-bg: radial-gradient(circle at 35% 30%, #10b981, #065f46);
  --hpw-connect-bg-active: radial-gradient(circle at 35% 30%, #34d399, #047857);
  --hpw-connect-glow: 0 0 28px rgba(16, 185, 129, 0.35);
  --hpw-connect-glow-active: 0 0 42px rgba(52, 211, 153, 0.58);
  --hpw-brand-logo: url("hpw-theme://obsidian-pq/shield.svg");
  --hpw-hero-bg: radial-gradient(circle at 50% 0%, rgba(16, 185, 129, 0.16), transparent 68%);
  --hpw-shadow-sm: 0 4px 14px rgba(0, 0, 0, 0.45);
  --hpw-shadow-md: 0 12px 32px rgba(0, 0, 0, 0.65);
}
"#;

/// Static sanitized vector shield badge for the built-in `"obsidian-pq"` theme.
pub const OBSIDIAN_PQ_SHIELD_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <defs>
    <linearGradient id="pq-g" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#34d399"/>
      <stop offset="100%" stop-color="#06b6d4"/>
    </linearGradient>
  </defs>
  <path d="M32 5L54 14V31C54 45.2 44.6 55.6 32 60C19.4 55.6 10 45.2 10 31V14L32 5Z" fill="#0b1412" stroke="url(#pq-g)" stroke-width="3"/>
  <path d="M24 31V25C24 20.6 27.6 17 32 17C36.4 17 40 20.6 40 25V31" stroke="#34d399" stroke-width="3" stroke-linecap="round"/>
  <rect x="21" y="30" width="22" height="15" rx="4" fill="#10b981"/>
  <circle cx="32" cy="37.5" r="2.5" fill="#060b0a"/>
</svg>
"##;

/// Returns `true` if `theme_id` is a protected built-in theme.
#[inline]
pub fn is_builtin(theme_id: &str) -> bool {
    matches!(theme_id, "default" | "obsidian-pq")
}

/// Resolves a built-in theme stylesheet (`asset_name = None`) or embedded static asset.
pub fn resolve_builtin(theme_id: &str, asset_name: Option<&str>) -> Option<&'static [u8]> {
    match (theme_id, asset_name) {
        ("default", None) => Some(DEFAULT_CSS),
        ("obsidian-pq", None) => Some(OBSIDIAN_PQ_CSS),
        ("obsidian-pq", Some("shield.svg")) => Some(OBSIDIAN_PQ_SHIELD_SVG),
        _ => None,
    }
}
