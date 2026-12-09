//! Runtime CPU feature detection via x86_64 `__cpuid` with O(1) caching & portable fallback.

use std::sync::OnceLock;

/// Detected hardware instruction-set extensions (cached after first probe).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuFeatures {
    pub sse2: bool,
    pub avx2: bool,
    pub aesni: bool,
    pub pclmul: bool,
    pub shani: bool,
    pub bmi2: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct ExtraFeatures {
    ssse3: bool,
    sse41: bool,
    sse42: bool,
    adx: bool,
}

static FEATURES: OnceLock<CpuFeatures> = OnceLock::new();
static EXTRA: OnceLock<ExtraFeatures> = OnceLock::new();

impl CpuFeatures {
    /// Returns cached hardware ISA capabilities (O(1) atomic read after first call).
    #[inline]
    pub fn detect() -> Self {
        cpu_features()
    }
}

/// Returns the cached `CpuFeatures` for the running processor (O(1) after first call).
#[inline]
pub fn cpu_features() -> CpuFeatures {
    *FEATURES.get_or_init(detect_impl)
}

/// Returns `true` if x86_64 SSSE3 (`pshufb`) is supported.
#[inline]
pub fn has_ssse3() -> bool {
    EXTRA.get_or_init(detect_extra_impl).ssse3
}

/// Returns `true` if x86_64 SSE4.1 is supported.
#[inline]
pub fn has_sse41() -> bool {
    EXTRA.get_or_init(detect_extra_impl).sse41
}

/// Returns `true` if x86_64 SSE4.2 (hardware CRC32C) is supported; `false` on other targets.
#[inline]
pub fn has_sse42() -> bool {
    EXTRA.get_or_init(detect_extra_impl).sse42
}

/// Returns `true` if x86_64 ADX (`adcx`/`adox`) is supported.
#[inline]
pub fn has_adx() -> bool {
    EXTRA.get_or_init(detect_extra_impl).adx
}

#[cfg(target_arch = "x86_64")]
fn detect_impl() -> CpuFeatures {
    use core::arch::x86_64::{__cpuid, __cpuid_count};

    let max_leaf = __cpuid(0).eax;
    let mut feat = CpuFeatures::default();
    let mut osxsave = false;

    if max_leaf >= 1 {
        let leaf1 = __cpuid(1);
        feat.sse2 = (leaf1.edx & (1 << 26)) != 0;
        feat.pclmul = (leaf1.ecx & (1 << 1)) != 0;
        feat.aesni = (leaf1.ecx & (1 << 25)) != 0;
        osxsave = (leaf1.ecx & (1 << 27)) != 0;
    }

    if max_leaf >= 7 {
        let leaf7 = __cpuid_count(7, 0);
        let hw_avx2 = (leaf7.ebx & (1 << 5)) != 0;
        feat.avx2 = osxsave && hw_avx2 && std::arch::is_x86_feature_detected!("avx2");
        feat.bmi2 = (leaf7.ebx & (1 << 8)) != 0;
        feat.shani = (leaf7.ebx & (1 << 29)) != 0;
    }

    feat
}

#[cfg(not(target_arch = "x86_64"))]
fn detect_impl() -> CpuFeatures {
    CpuFeatures::default()
}

#[cfg(target_arch = "x86_64")]
fn detect_extra_impl() -> ExtraFeatures {
    use core::arch::x86_64::{__cpuid, __cpuid_count};

    let max_leaf = __cpuid(0).eax;
    let mut ex = ExtraFeatures::default();
    if max_leaf >= 1 {
        let leaf1 = __cpuid(1);
        ex.ssse3 = (leaf1.ecx & (1 << 9)) != 0;
        ex.sse41 = (leaf1.ecx & (1 << 19)) != 0;
        ex.sse42 = (leaf1.ecx & (1 << 20)) != 0;
    }
    if max_leaf >= 7 {
        let leaf7 = __cpuid_count(7, 0);
        ex.adx = (leaf7.ebx & (1 << 19)) != 0;
    }
    ex
}

#[cfg(not(target_arch = "x86_64"))]
fn detect_extra_impl() -> ExtraFeatures {
    ExtraFeatures::default()
}
