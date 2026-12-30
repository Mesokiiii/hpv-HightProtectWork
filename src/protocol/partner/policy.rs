//! 64-bit partner policy flags separating provider-writable bits (`0..=31`)
//! from client-attested provenance bits (`32..=63`).

/// Bitfield governing UI locks, sync behavior, device auth, transport defaults,
/// and client-local cryptographic provenance.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PolicyFlags(pub u64);

impl PolicyFlags {
    pub const HIDE_SETTINGS: u64 = 1 << 0;
    pub const LOCK_SERVER_EDIT: u64 = 1 << 1;
    pub const LOCK_ROUTING_EDIT: u64 = 1 << 2;
    pub const LOCK_THEME_DEFAULT: u64 = 1 << 3;
    pub const HIDE_SUB_URL: u64 = 1 << 4;
    pub const SUPPRESS_EXPIRY_NAG: u64 = 1 << 5;
    pub const SHOW_RENEW_CTA: u64 = 1 << 6;
    pub const ALLOW_PROFILE_EXPORT: u64 = 1 << 7;

    pub const UPDATE_ALWAYS: u64 = 1 << 8;
    pub const UPDATE_ON_FAIL: u64 = 1 << 9;
    pub const MIRROR_FAILOVER: u64 = 1 << 10;
    pub const REQUIRE_SIGNED_BODY: u64 = 1 << 11;
    pub const AUTO_LOWEST_RTT: u64 = 1 << 12;
    pub const PRUNE_STALE_NODES: u64 = 1 << 13;
    pub const PREFER_IPV6: u64 = 1 << 14;
    pub const BACKGROUND_SYNC: u64 = 1 << 15;

    pub const HWID_REQUIRED: u64 = 1 << 16;
    pub const HWID_HASHED_SCOPED: u64 = 1 << 17;
    pub const SEND_DEVICE_META: u64 = 1 << 18;
    pub const HIDE_ENDPOINTS: u64 = 1 << 20;
    pub const DISABLE_CONFIG_EXPORT: u64 = 1 << 21;
    pub const DISABLE_LOGS_SECRETS: u64 = 1 << 22;
    pub const ONE_TIME_CLAIM: u64 = 1 << 23;

    pub const PREFER_TUN_MODE: u64 = 1 << 24;
    pub const DEFAULT_KILLSWITCH: u64 = 1 << 25;
    pub const PREFER_PQ_TUNNEL: u64 = 1 << 26;
    pub const ALLOW_ONLY_VERIFIED_MIRRORS: u64 = 1 << 27;
    pub const REQUIRE_TIER_B_BODY: u64 = 1 << 28;
    pub const APPLY_SIGNED_ROUTING: u64 = 1 << 30;
    pub const APPLY_SIGNED_THEME: u64 = 1 << 31;

    pub const PROV_IMPORTED_CRYPT1: u64 = 1 << 32;
    pub const PROV_KEY_PINNED: u64 = 1 << 33;
    pub const PROV_BOOTSTRAP_ORIGIN: u64 = 1 << 34;
    pub const PROV_PQ_LINK_USED: u64 = 1 << 35;

    /// Mask of bits permitted in untrusted provider-supplied metadata.
    pub const PROVIDER_WRITABLE_MASK: u64 = 0x0000_0000_FFFF_FFFF;

    /// Constructs flags from untrusted provider input, clearing bits `32..=63`.
    #[inline]
    pub const fn from_provider_raw(raw: u64) -> Self { Self(raw & Self::PROVIDER_WRITABLE_MASK) }

    /// Returns `true` if every bit in `mask` is set.
    #[inline]
    pub const fn has(self, mask: u64) -> bool { (self.0 & mask) == mask }

    /// Returns a copy with all bits in `mask` enabled.
    #[inline]
    pub const fn with(self, mask: u64) -> Self { Self(self.0 | mask) }

    /// Parses comma-separated flag names (case-insensitive, `-` or `_`), `0x` hex, or decimal masks.
    /// Rejects `+` prefixes and upper 32-bit client provenance bits.
    pub fn parse_csv(spec: &str) -> Result<Self, String> {
        let mut bits = 0u64;
        for tok in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
                if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!("invalid hex policy flag: '{tok}'"));
                }
                bits |= u64::from_str_radix(hex, 16)
                    .map_err(|_| format!("invalid hex policy flag: '{tok}'"))?;
            } else if tok.bytes().all(|b| b.is_ascii_digit()) {
                bits |= tok.parse::<u64>().map_err(|_| format!("invalid decimal policy flag: '{tok}'"))?;
            } else {
                bits |= FLAG_TABLE.iter().find(|(n, _)| flag_name_eq(n, tok)).map(|(_, b)| *b)
                    .ok_or_else(|| format!("unknown policy flag: '{tok}'"))?;
            }
        }
        if (bits & !Self::PROVIDER_WRITABLE_MASK) != 0 {
            return Err("provider policy cannot set client provenance bits".into());
        }
        Ok(Self(bits))
    }

    /// Parses provider-supplied CSV/hex/decimal policy, rejecting `PROV_*` and upper-32 bits.
    pub fn parse_provider_csv(spec: &str) -> Result<Self, String> {
        Self::parse_csv(spec)
    }

    /// Returns canonical names of all known flags currently set.
    pub fn to_names(self) -> Vec<&'static str> {
        FLAG_TABLE.iter().filter(|&&(_, b)| (self.0 & b) == b).map(|&(n, _)| n).collect()
    }
}

#[inline]
fn flag_name_eq(canon: &str, input: &str) -> bool {
    canon.len() == input.len() && canon.bytes().zip(input.bytes()).all(|(a, b)| {
        a.eq_ignore_ascii_case(&(if b == b'-' { b'_' } else { b }))
    })
}

const FLAG_TABLE: &[(&str, u64)] = &[
    ("HIDE_SETTINGS", PolicyFlags::HIDE_SETTINGS),
    ("LOCK_SERVER_EDIT", PolicyFlags::LOCK_SERVER_EDIT),
    ("LOCK_ROUTING_EDIT", PolicyFlags::LOCK_ROUTING_EDIT),
    ("LOCK_THEME_DEFAULT", PolicyFlags::LOCK_THEME_DEFAULT),
    ("HIDE_SUB_URL", PolicyFlags::HIDE_SUB_URL),
    ("SUPPRESS_EXPIRY_NAG", PolicyFlags::SUPPRESS_EXPIRY_NAG),
    ("SHOW_RENEW_CTA", PolicyFlags::SHOW_RENEW_CTA),
    ("ALLOW_PROFILE_EXPORT", PolicyFlags::ALLOW_PROFILE_EXPORT),
    ("UPDATE_ALWAYS", PolicyFlags::UPDATE_ALWAYS),
    ("UPDATE_ON_FAIL", PolicyFlags::UPDATE_ON_FAIL),
    ("MIRROR_FAILOVER", PolicyFlags::MIRROR_FAILOVER),
    ("REQUIRE_SIGNED_BODY", PolicyFlags::REQUIRE_SIGNED_BODY),
    ("AUTO_LOWEST_RTT", PolicyFlags::AUTO_LOWEST_RTT),
    ("PRUNE_STALE_NODES", PolicyFlags::PRUNE_STALE_NODES),
    ("PREFER_IPV6", PolicyFlags::PREFER_IPV6),
    ("BACKGROUND_SYNC", PolicyFlags::BACKGROUND_SYNC),
    ("HWID_REQUIRED", PolicyFlags::HWID_REQUIRED),
    ("HWID_HASHED_SCOPED", PolicyFlags::HWID_HASHED_SCOPED),
    ("SEND_DEVICE_META", PolicyFlags::SEND_DEVICE_META),
    ("HIDE_ENDPOINTS", PolicyFlags::HIDE_ENDPOINTS),
    ("DISABLE_CONFIG_EXPORT", PolicyFlags::DISABLE_CONFIG_EXPORT),
    ("DISABLE_LOGS_SECRETS", PolicyFlags::DISABLE_LOGS_SECRETS),
    ("ONE_TIME_CLAIM", PolicyFlags::ONE_TIME_CLAIM),
    ("PREFER_TUN_MODE", PolicyFlags::PREFER_TUN_MODE),
    ("DEFAULT_KILLSWITCH", PolicyFlags::DEFAULT_KILLSWITCH),
    ("PREFER_PQ_TUNNEL", PolicyFlags::PREFER_PQ_TUNNEL),
    ("ALLOW_ONLY_VERIFIED_MIRRORS", PolicyFlags::ALLOW_ONLY_VERIFIED_MIRRORS),
    ("REQUIRE_TIER_B_BODY", PolicyFlags::REQUIRE_TIER_B_BODY),
    ("APPLY_SIGNED_ROUTING", PolicyFlags::APPLY_SIGNED_ROUTING),
    ("APPLY_SIGNED_THEME", PolicyFlags::APPLY_SIGNED_THEME),
    ("PROV_IMPORTED_CRYPT1", PolicyFlags::PROV_IMPORTED_CRYPT1),
    ("PROV_KEY_PINNED", PolicyFlags::PROV_KEY_PINNED),
    ("PROV_BOOTSTRAP_ORIGIN", PolicyFlags::PROV_BOOTSTRAP_ORIGIN),
    ("PROV_PQ_LINK_USED", PolicyFlags::PROV_PQ_LINK_USED),
];
